use std::collections::HashSet;
use std::net::IpAddr;

use data_encoding::BASE64;
use elektrine_core::zeroize_with_fence;
use zeroize::Zeroizing;

fn skip_comment(bytes: &[u8], start: usize) -> Option<usize> {
    if bytes.get(start) != Some(&b'(') {
        return Some(start);
    }
    let mut i = start + 1;
    let mut depth = 1usize;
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
    if depth == 0 { Some(i) } else { None }
}

fn skip_leading_cfws_checked(input: &str) -> Option<&str> {
    let bytes = input.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i].is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if bytes[i] == b'(' {
            i = skip_comment(bytes, i)?;
            continue;
        }
        break;
    }
    Some(&input[i..])
}

fn strip_cfws_comments_checked(input: &str) -> Option<String> {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'(' {
            i = skip_comment(bytes, i)?;
            continue;
        }
        if let Some(ch) = input[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    Some(out)
}

fn split_arc_instance_prefix(header_val: &str) -> Option<&str> {
    let bytes = header_val.as_bytes();
    let mut i = 0usize;
    let mut in_quotes = false;
    let mut escaped = false;
    while i < bytes.len() {
        if in_quotes {
            if escaped {
                escaped = false;
            } else if bytes[i] == b'\\' {
                escaped = true;
            } else if bytes[i] == b'"' {
                in_quotes = false;
            }
            i += 1;
            continue;
        }
        match bytes[i] {
            b'"' => {
                in_quotes = true;
                i += 1;
            }
            b'(' => {
                i = skip_comment(bytes, i)?;
            }
            b';' => {
                let first_seg = &header_val[..i];
                let rest = &header_val[i + 1..];
                let clean_first = strip_cfws_comments_checked(first_seg)?;
                if let Some((lhs, rhs)) = clean_first.split_once('=')
                    && lhs.trim().eq_ignore_ascii_case("i")
                {
                    let rhs_trim = rhs.trim();
                    if !rhs_trim.is_empty() && rhs_trim.bytes().all(|b| b.is_ascii_digit()) {
                        return Some(rest);
                    }
                }
                return Some(header_val);
            }
            _ => i += 1,
        }
    }
    None
}

fn parse_authserv_id(target_segment: &str) -> Option<String> {
    let after_cfws = skip_leading_cfws_checked(target_segment)?;
    if after_cfws.is_empty() {
        return None;
    }

    if let Some(quoted) = after_cfws.strip_prefix('"') {
        let mut unescaped = String::with_capacity(quoted.len());
        let mut escaped = false;
        let mut closed = false;
        for ch in quoted.chars() {
            if escaped {
                unescaped.push(ch);
                escaped = false;
                continue;
            }
            match ch {
                '\\' => escaped = true,
                '"' => {
                    closed = true;
                    break;
                }
                _ => unescaped.push(ch),
            }
        }
        if !closed || escaped {
            return None;
        }
        return Some(unescaped);
    }

    let bytes = after_cfws.as_bytes();
    let mut out = String::with_capacity(after_cfws.len().min(128));
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b';' | b'/' => break,
            b'(' => {
                i = skip_comment(bytes, i)?;
                let mut look = i;
                while look < bytes.len() {
                    if bytes[look].is_ascii_whitespace() {
                        look += 1;
                    } else if bytes[look] == b'(' {
                        look = skip_comment(bytes, look)?;
                    } else {
                        break;
                    }
                }
                if look < bytes.len() && bytes[look] != b';' && bytes[look] != b'/' {
                    let prev_dot = out.ends_with('.');
                    let next_dot = bytes[look] == b'.';
                    if prev_dot || next_dot || look == i {
                        i = look;
                        continue;
                    }
                }
                break;
            }
            b if b.is_ascii_whitespace() => {
                let mut look = i;
                while look < bytes.len() {
                    if bytes[look].is_ascii_whitespace() {
                        look += 1;
                    } else if bytes[look] == b'(' {
                        look = skip_comment(bytes, look)?;
                    } else {
                        break;
                    }
                }
                if look < bytes.len() && (out.ends_with('.') || bytes[look] == b'.') {
                    i = look;
                    continue;
                }
                break;
            }
            _ => {
                if let Some(ch) = after_cfws[i..].chars().next() {
                    out.push(ch);
                    i += ch.len_utf8();
                } else {
                    break;
                }
            }
        }
    }
    Some(out)
}

fn is_loopback_authserv_id(authserv_id: &str) -> bool {
    if matches!(
        authserv_id,
        "localhost" | "127.0.0.1" | "[127.0.0.1]" | "::1" | "[::1]" | "[ipv6:::1]"
    ) {
        return true;
    }
    let ip_candidate = authserv_id
        .strip_prefix("[ipv6:")
        .and_then(|s| s.strip_suffix(']'))
        .or_else(|| {
            authserv_id
                .strip_prefix('[')
                .and_then(|s| s.strip_suffix(']'))
        })
        .unwrap_or(authserv_id);
    if let Ok(ip) = ip_candidate.parse::<IpAddr>() {
        return ip.is_loopback()
            || matches!(ip, IpAddr::V6(v6) if v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback()));
    }
    false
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
        let Some(seg) = split_arc_instance_prefix(header_val) else {
            return true;
        };
        seg
    } else {
        return false;
    };

    let Some(raw_token) = parse_authserv_id(target_segment) else {
        return true;
    };

    let authserv_id = raw_token.trim().trim_end_matches('.').to_ascii_lowercase();
    if authserv_id.is_empty()
        || authserv_id.contains('=')
        || authserv_id
            .chars()
            .any(|c| c.is_ascii_control() || c.is_whitespace() || c == '"')
    {
        return true;
    }

    if is_loopback_authserv_id(&authserv_id) {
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

fn find_single_angle_addr(seg: &str) -> Option<(usize, usize)> {
    let bytes = seg.as_bytes();
    let mut i = 0usize;
    let mut in_quotes = false;
    let mut escaped = false;
    let mut lt_pos: Option<usize> = None;
    let mut gt_pos: Option<usize> = None;
    let mut lt_count = 0usize;
    let mut gt_count = 0usize;

    while i < bytes.len() {
        if in_quotes {
            if escaped {
                escaped = false;
            } else if bytes[i] == b'\\' {
                escaped = true;
            } else if bytes[i] == b'"' {
                in_quotes = false;
            }
            i += 1;
            continue;
        }
        match bytes[i] {
            b'"' => {
                in_quotes = true;
                i += 1;
            }
            b'(' => {
                i = skip_comment(bytes, i)?;
            }
            b'<' => {
                lt_count += 1;
                if lt_pos.is_none() {
                    lt_pos = Some(i);
                }
                i += 1;
            }
            b'>' => {
                gt_count += 1;
                if gt_pos.is_none() {
                    gt_pos = Some(i);
                }
                i += 1;
            }
            _ => i += 1,
        }
    }

    if in_quotes || lt_count != 1 || gt_count != 1 {
        return None;
    }
    let (lt, gt) = (lt_pos?, gt_pos?);
    if lt < gt { Some((lt, gt)) } else { None }
}

fn split_address_list_segments(input: &str) -> Vec<&str> {
    let bytes = input.as_bytes();
    let mut segments = Vec::new();
    let mut start = 0usize;
    let mut i = 0usize;
    let mut in_quotes = false;
    let mut escaped = false;
    let mut angle_depth = 0usize;

    while i < bytes.len() {
        if in_quotes {
            if escaped {
                escaped = false;
            } else if bytes[i] == b'\\' {
                escaped = true;
            } else if bytes[i] == b'"' {
                in_quotes = false;
            }
            i += 1;
            continue;
        }
        match bytes[i] {
            b'"' => {
                in_quotes = true;
                i += 1;
            }
            b'(' => {
                if let Some(next_i) = skip_comment(bytes, i) {
                    i = next_i;
                } else {
                    break;
                }
            }
            b'<' => {
                angle_depth += 1;
                i += 1;
            }
            b'>' => {
                angle_depth = angle_depth.saturating_sub(1);
                i += 1;
            }
            b',' if angle_depth == 0 => {
                segments.push(&input[start..i]);
                start = i + 1;
                i += 1;
            }
            _ => i += 1,
        }
    }
    segments.push(&input[start..]);
    segments
}

fn quote_display_name_if_needed(decoded: &str) -> String {
    let sanitized: String = decoded.chars().filter(|c| !c.is_ascii_control()).collect();
    let needs_quotes = sanitized.chars().any(|c| {
        matches!(
            c,
            '<' | '>' | '@' | ',' | ';' | '"' | '\\' | ':' | '(' | ')' | '[' | ']'
        )
    });
    if !needs_quotes {
        return sanitized;
    }
    let mut quoted = String::with_capacity(sanitized.len() + 4);
    quoted.push('"');
    for ch in sanitized.chars() {
        if ch == '\\' || ch == '"' {
            quoted.push('\\');
        }
        quoted.push(ch);
    }
    quoted.push('"');
    quoted
}

/// Decodes RFC 2047 encoded-words strictly inside RFC 5322 display-name phrases
/// (per RFC 2047 §5), leaving `addr-spec` and bare addresses strictly undecoded
/// and quoting/escaping any RFC 5322 specials produced by decoding.
pub fn decode_rfc2047_address_header(input: &str) -> String {
    if !input.contains("=?") || !input.contains("?=") {
        return input.to_string();
    }

    let segments = split_address_list_segments(input);
    let mut out = String::with_capacity(input.len());

    for (idx, seg) in segments.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        if let Some((lt, _gt)) = find_single_angle_addr(seg) {
            let prefix = &seg[..lt];
            let angle_and_rest = &seg[lt..];
            let trimmed_start = prefix.trim_start();
            let lead_len = prefix.len() - trimmed_start.len();
            let core = trimmed_start.trim_end();
            let trail_start = lead_len + core.len();

            if !core.is_empty()
                && core.contains("=?")
                && core.contains("?=")
                && !(core.starts_with('"') && core.ends_with('"'))
            {
                let decoded = decode_rfc2047_header(core);
                let safe_display = quote_display_name_if_needed(&decoded);
                out.push_str(&prefix[..lead_len]);
                out.push_str(&safe_display);
                out.push_str(&prefix[trail_start..]);
                out.push_str(angle_and_rest);
            } else {
                out.push_str(seg);
            }
        } else {
            out.push_str(seg);
        }
    }

    out
}

/// Returns true if an RFC 5322 address header contains an RFC 2047 encoded-word
/// marker (`=?`) outside a valid display-name phrase before `<addr-spec>`.
pub fn has_rfc2047_outside_display_name(raw_val: &str) -> bool {
    if !raw_val.contains("=?") {
        return false;
    }
    let Some((lt, _gt)) = find_single_angle_addr(raw_val) else {
        return true;
    };
    raw_val[lt..].contains("=?")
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

    #[test]
    fn strips_forged_auth_results_bypass_variants() {
        let mut hosted = HashSet::new();
        hosted.insert("elektrine.com".into());

        // Quoted backslash escapes (including escaped quote inside quoted authserv-id)
        assert!(is_forged_inbound_auth_results(
            "Authentication-Results",
            "\"\\mx.elektrine.com\"; spf=pass",
            "mx.elektrine.com",
            &hosted,
        ));
        assert!(is_forged_inbound_auth_results(
            "Authentication-Results",
            "\"mx\\.elektrine.com\"; spf=pass",
            "mx.elektrine.com",
            &hosted,
        ));
        assert!(is_forged_inbound_auth_results(
            "Authentication-Results",
            "\"mx.elektrine.com\\\"\"; spf=pass",
            "mx.elektrine.com",
            &hosted,
        ));

        // Inline CFWS comments inside authserv-id
        assert!(is_forged_inbound_auth_results(
            "Authentication-Results",
            "mx.(c)elektrine.com; spf=pass",
            "mx.elektrine.com",
            &hosted,
        ));
        assert!(is_forged_inbound_auth_results(
            "Authentication-Results",
            "mx . (c) elektrine . com ; spf=pass",
            "mx.elektrine.com",
            &hosted,
        ));

        // ARC whitespace and comments around `i = 1`
        assert!(is_forged_inbound_auth_results(
            "ARC-Authentication-Results",
            "i = 1; mx.elektrine.com; spf=pass",
            "mx.elektrine.com",
            &hosted,
        ));
        assert!(is_forged_inbound_auth_results(
            "ARC-Authentication-Results",
            "i (c) = 1; mx.elektrine.com; spf=pass",
            "mx.elektrine.com",
            &hosted,
        ));
        assert!(!is_forged_inbound_auth_results(
            "ARC-Authentication-Results",
            "i = 1; mx.google.com; spf=pass",
            "mx.elektrine.com",
            &hosted,
        ));

        // IPv6 and bracketed loopback literals
        for loopback in [
            "::1; spf=pass",
            "[::1]; spf=pass",
            "[127.0.0.1]; spf=pass",
            "[IPv6:::1]; spf=pass",
        ] {
            assert!(
                is_forged_inbound_auth_results(
                    "Authentication-Results",
                    loopback,
                    "mx.elektrine.com",
                    &hosted,
                ),
                "loopback authserv-id {loopback:?} must be stripped"
            );
        }
    }

    #[test]
    fn rfc2047_address_header_decodes_only_display_name_and_quotes_specials() {
        // Bare encoded-word addr-spec must stay strictly undecoded (RFC 2047 §5)
        let bare = "=?utf-8?B?c2VjdXJpdHlAZWxla3RyaW5lLmNvbQ==?=";
        assert_eq!(decode_rfc2047_address_header(bare), bare);
        assert!(has_rfc2047_outside_display_name(bare));

        // Display-name decoding normal UTF-8 works cleanly
        assert_eq!(
            decode_rfc2047_address_header("=?UTF-8?B?R29vZ2xl?= <noreply@google.com>"),
            "Google <noreply@google.com>"
        );
        assert!(!has_rfc2047_outside_display_name(
            "=?UTF-8?B?R29vZ2xl?= <noreply@google.com>"
        ));

        // Display-name decoding to RFC 5322 specials gets quoted & escaped
        let injected = "=?UTF-8?B?Q0VPIDxjZW9AZWxla3RyaW5lLmNvbT4s?= <attacker@evil.example>";
        assert_eq!(
            decode_rfc2047_address_header(injected),
            "\"CEO <ceo@elektrine.com>,\" <attacker@evil.example>"
        );

        // Encoded-word inside angle-addr stays undecoded and is flagged
        let inside_angle = "Spoof <=?utf-8?B?c2VjdXJpdHlAZWxla3RyaW5lLmNvbQ==?=>";
        assert_eq!(decode_rfc2047_address_header(inside_angle), inside_angle);
        assert!(has_rfc2047_outside_display_name(inside_angle));
    }
}
