use std::collections::HashSet;

use data_encoding::BASE64;
use elektrine_core::zeroize_with_fence;
use zeroize::Zeroizing;

fn skip_leading_cfws(input: &str) -> &str {
    let bytes = input.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i].is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if bytes[i] == b'(' {
            let mut depth = 1usize;
            i += 1;
            while i < bytes.len() && depth > 0 {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    i += 2;
                    continue;
                }
                if bytes[i] == b'(' {
                    depth += 1;
                } else if bytes[i] == b')' {
                    depth -= 1;
                }
                i += 1;
            }
            continue;
        }
        break;
    }
    &input[i..]
}

fn domain_matches_or_subdomain(candidate: &str, domain: &str) -> bool {
    let dom = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    if dom.is_empty() {
        return false;
    }
    candidate == dom
        || (candidate.len() > dom.len()
            && candidate.ends_with(&dom)
            && candidate.as_bytes()[candidate.len() - dom.len() - 1] == b'.')
}

pub fn is_forged_inbound_auth_results(
    header_name: &str,
    header_val: &str,
    mx_hostname: &str,
    hosted_domains: &HashSet<String>,
) -> bool {
    let lower_name = header_name.trim().to_ascii_lowercase();
    let target_segment = if lower_name == "authentication-results" {
        header_val
    } else if lower_name == "arc-authentication-results" {
        let trimmed = skip_leading_cfws(header_val);
        let Some((first_seg, rest)) = trimmed.split_once(';') else {
            return true;
        };
        if !first_seg.trim().to_ascii_lowercase().starts_with("i=") {
            header_val
        } else {
            rest
        }
    } else {
        return false;
    };

    let after_cfws = skip_leading_cfws(target_segment);
    if after_cfws.is_empty() {
        return true;
    }

    let raw_token = if let Some(quoted) = after_cfws.strip_prefix('"') {
        let Some(end_q) = quoted.find('"') else {
            return true;
        };
        &quoted[..end_q]
    } else {
        let end = after_cfws
            .find(|c: char| c == ';' || c.is_ascii_whitespace() || c == '(' || c == '/')
            .unwrap_or(after_cfws.len());
        &after_cfws[..end]
    };

    let authserv_id = raw_token.trim().trim_end_matches('.').to_ascii_lowercase();
    if authserv_id.is_empty() || authserv_id.contains('=') {
        return true;
    }

    if authserv_id == "localhost" || authserv_id == "127.0.0.1" {
        return true;
    }
    if domain_matches_or_subdomain(&authserv_id, mx_hostname)
        || domain_matches_or_subdomain(&authserv_id, "elektrine.com")
        || domain_matches_or_subdomain(&authserv_id, "elektrine.org")
    {
        return true;
    }
    for hosted in hosted_domains {
        if domain_matches_or_subdomain(&authserv_id, hosted) {
            return true;
        }
    }

    false
}

pub fn strip_forged_auth_results_from_raw_mime(
    raw_bytes: &[u8],
    mx_hostname: &str,
    hosted_domains: &HashSet<String>,
) -> Zeroizing<Vec<u8>> {
    let (hdr_block, sep, body) = if raw_bytes.starts_with(b"\r\n") {
        (&b""[..], &raw_bytes[..2], &raw_bytes[2..])
    } else if raw_bytes.starts_with(b"\n") {
        (&b""[..], &raw_bytes[..1], &raw_bytes[1..])
    } else if let Some(pos) = raw_bytes.windows(4).position(|w| w == b"\r\n\r\n") {
        (
            &raw_bytes[..pos + 2],
            &raw_bytes[pos + 2..pos + 4],
            &raw_bytes[pos + 4..],
        )
    } else if let Some(pos) = raw_bytes.windows(2).position(|w| w == b"\n\n") {
        (
            &raw_bytes[..pos + 1],
            &raw_bytes[pos + 1..pos + 2],
            &raw_bytes[pos + 2..],
        )
    } else {
        (raw_bytes, &b""[..], &b""[..])
    };

    let mut entries: Vec<Vec<&[u8]>> = Vec::new();
    for phys_line in hdr_block.split_inclusive(|&b| b == b'\n') {
        if (phys_line.starts_with(b" ") || phys_line.starts_with(b"\t"))
            && let Some(last) = entries.last_mut()
        {
            last.push(phys_line);
            continue;
        }
        entries.push(vec![phys_line]);
    }

    let mut out = Zeroizing::new(Vec::with_capacity(raw_bytes.len()));
    for entry in entries {
        let mut unfolded = Zeroizing::new(String::new());
        for (idx, seg) in entry.iter().enumerate() {
            let trimmed = seg.strip_suffix(b"\n").unwrap_or(seg);
            let trimmed = trimmed.strip_suffix(b"\r").unwrap_or(trimmed);
            if idx > 0 {
                unfolded.push(' ');
                unfolded.push_str(String::from_utf8_lossy(trimmed).trim_start());
            } else {
                unfolded.push_str(&String::from_utf8_lossy(trimmed));
            }
        }

        let drop_entry = if let Some((name, val)) = unfolded.split_once(':') {
            is_forged_inbound_auth_results(name, val, mx_hostname, hosted_domains)
        } else {
            false
        };
        zeroize_with_fence(&mut *unfolded);

        if !drop_entry {
            for seg in entry {
                out.extend_from_slice(seg);
            }
        }
    }

    out.extend_from_slice(sep);
    out.extend_from_slice(body);
    out
}

fn decode_rfc2047_word_bytes(encoding: &str, encoded_text: &str) -> Option<Vec<u8>> {
    if encoding.eq_ignore_ascii_case("B") {
        let clean: String = encoded_text
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '='))
            .collect();
        let rem = clean.len() % 4;
        let padded = match rem {
            0 => clean,
            2 => format!("{clean}=="),
            3 => format!("{clean}="),
            _ => return None,
        };
        BASE64.decode(padded.as_bytes()).ok()
    } else if encoding.eq_ignore_ascii_case("Q") {
        let raw = encoded_text.as_bytes();
        let mut out = Vec::with_capacity(raw.len());
        let mut i = 0usize;
        while i < raw.len() {
            match raw[i] {
                b'_' => {
                    out.push(b' ');
                    i += 1;
                }
                b'=' if i + 2 < raw.len() => {
                    if let Ok(hex_str) = std::str::from_utf8(&raw[i + 1..i + 3])
                        && let Ok(byte) = u8::from_str_radix(hex_str, 16)
                    {
                        out.push(byte);
                        i += 3;
                    } else {
                        out.push(b'=');
                        i += 1;
                    }
                }
                b => {
                    out.push(b);
                    i += 1;
                }
            }
        }
        Some(out)
    } else {
        None
    }
}

fn decode_charset_bytes_lossy(bytes: &[u8], charset: &str) -> String {
    let norm = charset.trim().to_ascii_lowercase();
    if matches!(
        norm.as_str(),
        "iso-8859-1" | "latin1" | "latin-1" | "windows-1252" | "cp1252"
    ) {
        bytes
            .iter()
            .filter(|&&b| b != 0)
            .map(|&b| char::from(b))
            .collect()
    } else {
        String::from_utf8_lossy(bytes).replace('\0', "")
    }
}

fn parse_rfc2047_word_at(s: &str) -> Option<(usize, &str, &str, &str)> {
    let rest = s.strip_prefix("=?")?;
    let q1 = rest.find('?')?;
    if q1 == 0 {
        return None;
    }
    let raw_charset = &rest[..q1];
    if raw_charset.bytes().any(|b| b.is_ascii_whitespace()) {
        return None;
    }
    let charset = raw_charset.split('*').next().unwrap_or(raw_charset);
    let after_cs = &rest[q1 + 1..];
    let q2 = after_cs.find('?')?;
    let encoding = &after_cs[..q2];
    if !encoding.eq_ignore_ascii_case("B") && !encoding.eq_ignore_ascii_case("Q") {
        return None;
    }
    let after_enc = &after_cs[q2 + 1..];
    let end = after_enc.find("?=")?;
    let payload = &after_enc[..end];
    if payload
        .bytes()
        .any(|b| b == b'?' || b.is_ascii_whitespace())
    {
        return None;
    }
    let total_len = 2 + q1 + 1 + q2 + 1 + end + 2;
    Some((total_len, charset, encoding, payload))
}

pub fn decode_rfc2047_header(input: &str) -> String {
    if !input.contains("=?") || !input.contains("?=") {
        return input.to_string();
    }

    let mut out = String::with_capacity(input.len());
    let mut cursor = 0usize;
    let mut last_emit = 0usize;
    let mut run_charset: Option<String> = None;
    let mut run_bytes: Vec<u8> = Vec::new();

    let flush_run =
        |out: &mut String, run_charset: &mut Option<String>, run_bytes: &mut Vec<u8>| {
            if let Some(cs) = run_charset.take() {
                out.push_str(&decode_charset_bytes_lossy(run_bytes, &cs));
                run_bytes.clear();
            }
        };

    while let Some(rel_idx) = input[cursor..].find("=?") {
        let word_start = cursor + rel_idx;
        if let Some((word_len, charset, enc, payload)) = parse_rfc2047_word_at(&input[word_start..])
            && let Some(decoded) = decode_rfc2047_word_bytes(enc, payload)
        {
            let between = &input[last_emit..word_start];
            let cs_norm = charset.to_ascii_lowercase();
            let only_ws = between
                .bytes()
                .all(|b| matches!(b, b' ' | b'\t' | b'\r' | b'\n'));

            if run_charset.is_some() && only_ws {
                if run_charset.as_deref() != Some(cs_norm.as_str()) {
                    flush_run(&mut out, &mut run_charset, &mut run_bytes);
                    run_charset = Some(cs_norm);
                }
            } else {
                flush_run(&mut out, &mut run_charset, &mut run_bytes);
                out.push_str(between);
                run_charset = Some(cs_norm);
            }
            run_bytes.extend_from_slice(&decoded);
            cursor = word_start + word_len;
            last_emit = cursor;
        } else {
            cursor = word_start + 2;
        }
    }

    flush_run(&mut out, &mut run_charset, &mut run_bytes);
    out.push_str(&input[last_emit..]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_forged_auth_results_preserving_foreign_mtas() {
        let mut hosted = HashSet::new();
        hosted.insert("elektrine.com".into());
        hosted.insert("customhosted.org".into());

        assert!(is_forged_inbound_auth_results(
            "Authentication-Results",
            "mx.elektrine.com; spf=pass; dkim=pass; dmarc=pass",
            "mx.elektrine.com",
            &hosted,
        ));
        assert!(is_forged_inbound_auth_results(
            "Authentication-Results",
            "(spoof) \"mail.elektrine.com\" 1; spf=pass",
            "mx.elektrine.com",
            &hosted,
        ));
        assert!(is_forged_inbound_auth_results(
            "Authentication-Results",
            "sub.customhosted.org; dmarc=pass",
            "mx.elektrine.com",
            &hosted,
        ));
        assert!(is_forged_inbound_auth_results(
            "Authentication-Results",
            "spf=pass; dkim=pass",
            "mx.elektrine.com",
            &hosted,
        ));
        assert!(is_forged_inbound_auth_results(
            "ARC-Authentication-Results",
            "i=1; mx.elektrine.com; spf=pass",
            "mx.elektrine.com",
            &hosted,
        ));
        assert!(!is_forged_inbound_auth_results(
            "Authentication-Results",
            "mx.google.com; spf=pass smtp.mailfrom=alice@gmail.com",
            "mx.elektrine.com",
            &hosted,
        ));

        let raw = b"Authentication-Results: mx.elektrine.com;\r\n\
 \tspf=pass; dkim=pass; dmarc=pass\r\n\
Authentication-Results: mx.google.com; spf=pass\r\n\
From: Attacker <attacker@gmail.com>\r\n\
To: victim@elektrine.com\r\n\
Subject: Spoof Attempt\r\n\r\n\
Body line.\r\n";

        let scrubbed = strip_forged_auth_results_from_raw_mime(raw, "mx.elektrine.com", &hosted);
        let text = String::from_utf8_lossy(&scrubbed);
        assert!(!text.contains("mx.elektrine.com"));
        assert!(text.contains("Authentication-Results: mx.google.com; spf=pass\r\n"));
        assert!(text.contains("Subject: Spoof Attempt\r\n\r\nBody line.\r\n"));
    }
}
