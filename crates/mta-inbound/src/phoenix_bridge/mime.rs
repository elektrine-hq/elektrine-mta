use super::*;

#[derive(Debug, Default)]
pub(crate) struct RspamdVerdict {
    pub(crate) ran: bool,
    pub(crate) reject: bool,
    pub(crate) score: f64,
    pub(crate) spf: Option<String>,
    pub(crate) dkim: Option<String>,
    pub(crate) dmarc: Option<String>,
    pub(crate) dkim_domains: Vec<String>,
}

pub(crate) fn normalize_dkim_domain_candidate(raw: &str) -> Option<String> {
    let head = raw.split(':').next().unwrap_or(raw);
    let cleaned = head.trim().trim_end_matches('.').to_ascii_lowercase();
    if cleaned.is_empty() || !cleaned.contains('.') || cleaned.chars().any(|c| c.is_whitespace()) {
        None
    } else {
        Some(cleaned)
    }
}

pub(crate) fn extract_rspamd_dkim_domains(val: &JsonValue) -> Vec<String> {
    let mut domains: Vec<String> = Vec::new();
    let mut push_unique = |cand: &str| {
        if let Some(norm) = normalize_dkim_domain_candidate(cand)
            && !domains.contains(&norm)
        {
            domains.push(norm);
        }
    };

    if let Some(opts) = val
        .get("symbols")
        .and_then(|s| s.get("R_DKIM_ALLOW"))
        .and_then(|sym| sym.get("options"))
        .and_then(|o| o.as_array())
    {
        for opt in opts {
            if let Some(s) = opt.as_str() {
                push_unique(s);
            }
        }
    }

    if let Some(sigs) = val.get("dkim-sigs").and_then(|s| s.as_array()) {
        for sig in sigs {
            let res_ok = sig.get("result").and_then(|r| r.as_str()).is_some_and(|r| {
                let r = r.trim();
                r.eq_ignore_ascii_case("allow") || r.eq_ignore_ascii_case("pass")
            });
            if res_ok && let Some(dom) = sig.get("domain").and_then(|d| d.as_str()) {
                push_unique(dom);
            }
        }
    }

    domains
}

pub(crate) async fn check_rspamd_verdict<S: AsRef<str>>(
    sock_path: &PathBuf,
    remote_ip: IpAddr,
    helo: &str,
    mail_from: &str,
    rcpt_tos: &[S],
    raw_msg: &[u8],
) -> Result<RspamdVerdict, AirlockError> {
    const RSPAMD_IO_TIMEOUT: Duration = Duration::from_secs(10);
    const RSPAMD_MAX_RESP_BYTES: usize = 1_048_576;

    let mut stream = tokio::time::timeout(RSPAMD_IO_TIMEOUT, UnixStream::connect(sock_path))
        .await
        .map_err(|_| {
            AirlockError::RspamdIpc(io::Error::new(
                io::ErrorKind::TimedOut,
                "Rspamd Unix socket connect timed out",
            ))
        })?
        .map_err(AirlockError::RspamdIpc)?;
    let clean = |s: &str| -> String { s.chars().filter(|&c| !c.is_ascii_control()).collect() };
    let mut rcpt_headers = String::new();
    for r in rcpt_tos {
        let cleaned = clean(r.as_ref());
        if !cleaned.is_empty() {
            rcpt_headers.push_str("Rcpt: ");
            rcpt_headers.push_str(&cleaned);
            rcpt_headers.push_str("\r\n");
        }
    }
    let req = format!(
        "POST /checkv2 HTTP/1.1\r\n\
         Host: localhost\r\n\
         Connection: close\r\n\
         IP: {remote_ip}\r\n\
         Helo: {}\r\n\
         From: {}\r\n\
         {rcpt_headers}\
         Content-Length: {}\r\n\r\n",
        clean(helo),
        clean(mail_from),
        raw_msg.len()
    );
    let (status_code, resp_body, _) = tokio::time::timeout(
        RSPAMD_IO_TIMEOUT,
        write_and_read_http_response_bounded(
            &mut stream,
            req.as_bytes(),
            raw_msg,
            RSPAMD_MAX_RESP_BYTES,
        ),
    )
    .await
    .map_err(|_| {
        AirlockError::RspamdIpc(io::Error::new(
            io::ErrorKind::TimedOut,
            "Rspamd IPC request/response timed out",
        ))
    })?
    .map_err(|err| {
        AirlockError::RspamdIpc(io::Error::other(format!(
            "Rspamd HTTP response failed: {err}"
        )))
    })?;
    if !(200..=299).contains(&status_code) {
        return Err(AirlockError::RspamdIpc(io::Error::other(format!(
            "Rspamd returned non-2xx HTTP status {status_code}"
        ))));
    }
    let val = serde_json::from_slice::<JsonValue>(&resp_body).map_err(|e| {
        AirlockError::RspamdIpc(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid JSON response from Rspamd: {e}"),
        ))
    })?;

    let action = val
        .get("action")
        .and_then(|a| a.as_str())
        .unwrap_or("no action");
    let score = val.get("score").and_then(|s| s.as_f64()).unwrap_or(0.0);
    let symbols = val.get("symbols");

    let sym_verdict =
        |pass_syms: &[&str], fail_syms: &[&str], soft_syms: &[&str]| -> Option<String> {
            let obj = symbols?.as_object()?;
            if pass_syms.iter().any(|k| obj.contains_key(*k)) {
                Some("pass".into())
            } else if fail_syms.iter().any(|k| obj.contains_key(*k)) {
                Some("fail".into())
            } else if soft_syms.iter().any(|k| obj.contains_key(*k)) {
                Some("softfail".into())
            } else {
                None
            }
        };

    let virus_detected = symbols
        .and_then(|s| s.as_object())
        .is_some_and(|obj| obj.contains_key("CLAM_VIRUS"));

    Ok(RspamdVerdict {
        ran: true,
        reject: action == "reject" || virus_detected,
        score,
        spf: sym_verdict(&["R_SPF_ALLOW"], &["R_SPF_FAIL"], &["R_SPF_SOFTFAIL"]),
        dkim: sym_verdict(&["R_DKIM_ALLOW"], &["R_DKIM_REJECT"], &["R_DKIM_TEMPFAIL"]),
        dmarc: sym_verdict(
            &["DMARC_POLICY_ALLOW"],
            &["DMARC_POLICY_REJECT", "DMARC_POLICY_QUARANTINE"],
            &["DMARC_POLICY_SOFTFAIL"],
        ),
        dkim_domains: extract_rspamd_dkim_domains(&val),
    })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExtractedMimeAttachment {
    pub filename: String,
    pub content_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content_id: Option<String>,
    pub disposition: String,
    pub encoding: String,
    pub data: String,
    pub size: usize,
}

impl Drop for ExtractedMimeAttachment {
    fn drop(&mut self) {
        self.filename.zeroize();
        self.content_type.zeroize();
        if let Some(ref mut cid) = self.content_id {
            cid.zeroize();
        }
        self.disposition.zeroize();
        self.data.zeroize();
        compiler_fence(Ordering::SeqCst);
    }
}

pub struct ParsedInboundMime {
    pub from: Option<String>,
    pub all_from_headers: Vec<String>,
    pub has_multiple_from_headers: bool,
    pub reply_to: Option<String>,
    pub to: Option<String>,
    pub cc: Option<String>,
    pub subject: Option<String>,
    pub message_id: Option<String>,
    pub in_reply_to: Option<String>,
    pub references: Option<String>,
    pub text_body: Option<Zeroizing<String>>,
    pub html_body: Option<Zeroizing<String>>,
    pub snippet: String,
    pub headers_map: JsonMap<String, JsonValue>,
    pub attachments: Vec<ExtractedMimeAttachment>,
}

impl Drop for ParsedInboundMime {
    fn drop(&mut self) {
        if let Some(ref mut v) = self.from {
            v.zeroize();
        }
        for v in &mut self.all_from_headers {
            v.zeroize();
        }
        if let Some(ref mut v) = self.reply_to {
            v.zeroize();
        }
        if let Some(ref mut v) = self.to {
            v.zeroize();
        }
        if let Some(ref mut v) = self.cc {
            v.zeroize();
        }
        if let Some(ref mut v) = self.subject {
            v.zeroize();
        }
        if let Some(ref mut v) = self.message_id {
            v.zeroize();
        }
        if let Some(ref mut v) = self.in_reply_to {
            v.zeroize();
        }
        if let Some(ref mut v) = self.references {
            v.zeroize();
        }
        if let Some(ref mut tb) = self.text_body {
            tb.zeroize();
        }
        if let Some(ref mut hb) = self.html_body {
            hb.zeroize();
        }
        self.snippet.zeroize();
        zeroize_json_map(&mut self.headers_map);
        compiler_fence(Ordering::SeqCst);
    }
}

pub fn parse_rfc5322_for_phoenix(raw_bytes: &[u8]) -> ParsedInboundMime {
    parse_rfc5322_for_phoenix_with_policy(raw_bytes, true, "mx.elektrine.com", &HashSet::new())
}

pub fn parse_rfc5322_for_phoenix_with_policy(
    raw_bytes: &[u8],
    strip_forged_auth_results: bool,
    mx_hostname: &str,
    hosted_domains: &HashSet<String>,
) -> ParsedInboundMime {
    let (hdr_bytes, body_bytes) = split_headers_and_body(raw_bytes);
    let unfolded = unfold_headers(hdr_bytes);

    let mut headers_map = JsonMap::new();
    let mut from = None;
    let mut all_from_headers = Vec::new();
    let mut reply_to = None;
    let mut to = None;
    let mut cc = None;
    let mut subject = None;
    let mut message_id = None;
    let mut in_reply_to = None;
    let mut references = None;
    let mut top_content_type = String::new();
    let mut top_cte = String::new();
    let mut top_disp = String::new();

    for (raw_name, raw_val) in &unfolded {
        let lower = raw_name.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "x-originating-ip" | "x-forwarded-for" | "x-real-ip" | "x-client-ip"
        ) {
            continue;
        }
        if strip_forged_auth_results
            && is_forged_inbound_auth_results(raw_name, raw_val, mx_hostname, hosted_domains)
        {
            continue;
        }
        match lower.as_str() {
            "from" => {
                let decoded_from = crate::auth_headers::decode_rfc2047_address_header(raw_val);
                if from.is_none() {
                    from = Some(decoded_from);
                }
                all_from_headers.push(raw_val.clone());
            }
            "reply-to" if reply_to.is_none() => {
                let decoded_rt = crate::auth_headers::decode_rfc2047_address_header(raw_val);
                if !decoded_rt.trim().is_empty() {
                    reply_to = Some(decoded_rt);
                }
            }
            "to" if to.is_none() => {
                to = Some(crate::auth_headers::decode_rfc2047_address_header(raw_val))
            }
            "cc" if cc.is_none() => {
                cc = Some(crate::auth_headers::decode_rfc2047_address_header(raw_val))
            }
            "subject" if subject.is_none() => {
                subject = Some(crate::auth_headers::decode_rfc2047_header(raw_val))
            }
            "message-id" if message_id.is_none() => message_id = Some(raw_val.clone()),
            "in-reply-to" if in_reply_to.is_none() => in_reply_to = Some(raw_val.clone()),
            "references" if references.is_none() => references = Some(raw_val.clone()),
            "content-type" if top_content_type.is_empty() => top_content_type = raw_val.clone(),
            "content-transfer-encoding" if top_cte.is_empty() => {
                top_cte = normalize_cte(raw_val);
            }
            "content-disposition" if top_disp.is_empty() => top_disp = raw_val.clone(),
            _ => {}
        }

        headers_map
            .entry(raw_name.clone())
            .or_insert_with(|| JsonValue::String(raw_val.clone()));
    }

    let has_multiple_from_headers =
        all_from_headers.len() > 1 || has_multiple_raw_from_headers(hdr_bytes);
    let mut text_body: Option<Zeroizing<String>> = None;
    let mut html_body: Option<Zeroizing<String>> = None;
    let mut attachments = Vec::new();

    extract_mime_parts_recursive(
        &top_content_type,
        &top_cte,
        &top_disp,
        body_bytes,
        &mut text_body,
        &mut html_body,
        &mut attachments,
        0,
    );

    let snippet = build_preview_snippet(
        text_body.as_ref().map(|z| z.as_str()),
        html_body.as_ref().map(|z| z.as_str()),
    );

    ParsedInboundMime {
        from,
        all_from_headers,
        has_multiple_from_headers,
        reply_to,
        to,
        cc,
        subject,
        message_id,
        in_reply_to,
        references,
        text_body,
        html_body,
        snippet,
        headers_map,
        attachments,
    }
}

pub(crate) fn split_headers_and_body(raw: &[u8]) -> (&[u8], &[u8]) {
    let crlf = raw.windows(4).position(|w| w == b"\r\n\r\n");
    let lf = raw.windows(2).position(|w| w == b"\n\n");
    match (crlf, lf) {
        (Some(c), Some(l)) if c <= l => (&raw[..c + 2], &raw[c + 4..]),
        (Some(_), Some(l)) => (&raw[..l + 1], &raw[l + 2..]),
        (Some(c), None) => (&raw[..c + 2], &raw[c + 4..]),
        (None, Some(l)) => (&raw[..l + 1], &raw[l + 2..]),
        (None, None) => (raw, b""),
    }
}

pub(crate) fn unfold_headers(hdr_bytes: &[u8]) -> Vec<(String, String)> {
    let bounded = if hdr_bytes.len() > MAX_SMTP_HEADER_BLOCK_BYTES {
        &hdr_bytes[..MAX_SMTP_HEADER_BLOCK_BYTES]
    } else {
        hdr_bytes
    };
    let mut lines: Vec<String> = Vec::new();
    for raw_line in bounded.split(|&b| b == b'\n') {
        let trimmed_cr = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
        if trimmed_cr.is_empty() {
            continue;
        }
        let s = String::from_utf8_lossy(trimmed_cr);
        if (s.starts_with(' ') || s.starts_with('\t'))
            && let Some(last) = lines.last_mut()
        {
            last.push(' ');
            last.push_str(s.trim());
            continue;
        }
        lines.push(s.into_owned());
    }

    let mut out = Vec::with_capacity(lines.len());
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let name = k
                .trim_matches(|c: char| c.is_whitespace() || matches!(c, '\x0b' | '\x0c'))
                .to_string();
            if !name.is_empty() {
                out.push((name, v.trim().to_string()));
            }
        }
    }
    out
}

pub(crate) fn has_multiple_raw_from_headers(hdr_bytes: &[u8]) -> bool {
    let mut from_count = 0usize;
    let mut unfolded_lines: Vec<String> = Vec::new();
    for raw_line in hdr_bytes.split(|&b| b == b'\n') {
        let trimmed_cr = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
        if trimmed_cr.is_empty() {
            continue;
        }
        let s = String::from_utf8_lossy(trimmed_cr);
        if (s.starts_with(' ') || s.starts_with('\t'))
            && let Some(last) = unfolded_lines.last_mut()
        {
            last.push(' ');
            last.push_str(s.trim());
            continue;
        }
        unfolded_lines.push(s.into_owned());
    }
    for line in &unfolded_lines {
        if let Some((k, _)) = line.split_once(':') {
            let trimmed_name =
                k.trim_matches(|c: char| c.is_whitespace() || matches!(c, '\x0b' | '\x0c'));
            if trimmed_name.eq_ignore_ascii_case("from") {
                from_count += 1;
                if from_count > 1 {
                    return true;
                }
            }
        }
    }
    false
}

pub(crate) fn split_mime_header_segments(header_val: &str) -> Vec<&str> {
    let mut segments = Vec::new();
    let mut start = 0usize;
    let mut in_quotes = false;
    let mut escaped = false;
    for (i, ch) in header_val.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_quotes => {
                escaped = true;
            }
            '"' => {
                in_quotes = !in_quotes;
            }
            ';' if !in_quotes => {
                segments.push(&header_val[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }
    segments.push(&header_val[start..]);
    segments
}

pub(crate) fn unquote_mime_param_value_checked(raw_val: &str) -> (String, bool) {
    let trimmed = raw_val.trim();
    if let Some(rest) = trimmed.strip_prefix('"') {
        let mut out = String::with_capacity(rest.len());
        let mut escaped = false;
        for (i, ch) in rest.char_indices() {
            if escaped {
                out.push(ch);
                escaped = false;
                continue;
            }
            match ch {
                '\\' => escaped = true,
                '"' => {
                    if i + ch.len_utf8() == rest.len() {
                        return (out, true);
                    }
                    break;
                }
                _ => out.push(ch),
            }
        }
        return (trimmed.to_string(), false);
    }
    (trimmed.to_string(), true)
}

pub(crate) fn unquote_mime_param_value(raw_val: &str) -> String {
    unquote_mime_param_value_checked(raw_val).0
}

pub(crate) fn extract_mime_param_raw<'a>(header_val: &'a str, param_name: &str) -> Option<&'a str> {
    for seg in split_mime_header_segments(header_val).into_iter().skip(1) {
        if let Some((k, v)) = seg.split_once('=')
            && k.trim().eq_ignore_ascii_case(param_name)
        {
            let trimmed = v.trim();
            if !trimmed.is_empty() {
                return Some(trimmed);
            }
        }
    }
    None
}

pub(crate) fn extract_mime_param(header_val: &str, param_name: &str) -> Option<String> {
    extract_mime_param_raw(header_val, param_name)
        .map(unquote_mime_param_value)
        .filter(|s| !s.is_empty())
}

pub(crate) fn is_valid_rfc2231_charset(cs: &str) -> bool {
    cs.bytes().all(|b| {
        b.is_ascii_graphic()
            && !matches!(
                b,
                b'(' | b')'
                    | b'<'
                    | b'>'
                    | b'@'
                    | b','
                    | b';'
                    | b':'
                    | b'\\'
                    | b'"'
                    | b'/'
                    | b'['
                    | b']'
                    | b'?'
                    | b'='
                    | b'\''
            )
    })
}

pub(crate) fn is_valid_rfc2231_lang(lang: &str) -> bool {
    lang.bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

pub(crate) fn percent_decode_bytes(input: &str) -> Vec<u8> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3])
            && let Ok(val) = u8::from_str_radix(hex_str, 16)
        {
            out.push(val);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    out
}

pub(crate) fn decode_rfc2231_payload(val: &str, allow_charset_split: bool) -> Option<String> {
    let (charset, encoded) = if allow_charset_split
        && let Some((cs, rest)) = val.split_once('\'')
        && let Some((lang, payload)) = rest.split_once('\'')
        && is_valid_rfc2231_charset(cs)
        && is_valid_rfc2231_lang(lang)
    {
        (cs.to_ascii_lowercase(), payload)
    } else {
        ("utf-8".to_string(), val)
    };

    let bytes = percent_decode_bytes(encoded);
    let decoded = if matches!(
        charset.as_str(),
        "iso-8859-1" | "latin1" | "latin-1" | "windows-1252" | "cp1252"
    ) {
        bytes
            .into_iter()
            .filter(|&b| b != 0)
            .map(char::from)
            .collect()
    } else {
        String::from_utf8_lossy(&bytes).replace('\0', "")
    };

    let clean = decoded.trim();
    if clean.is_empty() {
        None
    } else {
        Some(clean.to_string())
    }
}

pub(crate) fn decode_rfc2231_value(raw_val: &str) -> Option<String> {
    let (unquoted, closed_or_unquoted) = unquote_mime_param_value_checked(raw_val);
    decode_rfc2231_payload(&unquoted, closed_or_unquoted)
}

pub(crate) fn extract_mime_filename(header_val: &str, base_param: &str) -> Option<String> {
    let ext_key = format!("{base_param}*");
    if let Some(ext_val) = extract_mime_param_raw(header_val, &ext_key)
        && let Some(decoded) = decode_rfc2231_value(ext_val)
    {
        return Some(decoded);
    }

    let prefix = format!("{base_param}*");
    let mut segments: Vec<(usize, bool, String, bool)> = Vec::new();
    for seg in split_mime_header_segments(header_val).into_iter().skip(1) {
        if let Some((k, v)) = seg.split_once('=') {
            let k_trim = k.trim();
            if k_trim.len() > prefix.len()
                && k_trim
                    .as_bytes()
                    .get(..prefix.len())
                    .is_some_and(|b| b.eq_ignore_ascii_case(prefix.as_bytes()))
            {
                let suffix = &k_trim[prefix.len()..];
                let (idx_str, is_ext) = match suffix.strip_suffix('*') {
                    Some(s) => (s, true),
                    None => (suffix, false),
                };
                if let Ok(idx) = idx_str.parse::<usize>() {
                    let (unquoted, closed) = unquote_mime_param_value_checked(v);
                    segments.push((idx, is_ext, unquoted, closed));
                }
            }
        }
    }
    if !segments.is_empty() {
        segments.sort_by_key(|(idx, _, _, _)| *idx);
        let any_ext = segments.iter().any(|(_, is_ext, _, _)| *is_ext);
        if any_ext {
            let mut combined = String::new();
            let mut allow_charset_split = false;
            for (i, (_, is_ext, val, closed)) in segments.into_iter().enumerate() {
                if i == 0 {
                    allow_charset_split = is_ext && closed;
                }
                if is_ext {
                    combined.push_str(&val);
                } else {
                    for b in val.bytes() {
                        combined.push_str(&format!("%{b:02X}"));
                    }
                }
            }
            if let Some(decoded) = decode_rfc2231_payload(&combined, allow_charset_split) {
                return Some(decoded);
            }
        } else {
            let joined: String = segments.into_iter().map(|(_, _, v, _)| v).collect();
            let decoded = crate::auth_headers::decode_rfc2047_header(&joined);
            if !decoded.trim().is_empty() {
                return Some(decoded.trim().to_string());
            }
        }
    }

    extract_mime_param(header_val, base_param)
        .map(|raw| crate::auth_headers::decode_rfc2047_header(&raw))
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

#[inline]
pub(crate) fn windows1252_byte_to_char(b: u8) -> char {
    match b {
        0x80 => '\u{20AC}',
        0x82 => '\u{201A}',
        0x83 => '\u{0192}',
        0x84 => '\u{201E}',
        0x85 => '\u{2026}',
        0x86 => '\u{2020}',
        0x87 => '\u{2021}',
        0x88 => '\u{02C6}',
        0x89 => '\u{2030}',
        0x8A => '\u{0160}',
        0x8B => '\u{2039}',
        0x8C => '\u{0152}',
        0x8E => '\u{017D}',
        0x91 => '\u{2018}',
        0x92 => '\u{2019}',
        0x93 => '\u{201C}',
        0x94 => '\u{201D}',
        0x95 => '\u{2022}',
        0x96 => '\u{2013}',
        0x97 => '\u{2014}',
        0x98 => '\u{02DC}',
        0x99 => '\u{2122}',
        0x9A => '\u{0161}',
        0x9B => '\u{203A}',
        0x9C => '\u{0153}',
        0x9E => '\u{017E}',
        0x9F => '\u{0178}',
        _ => char::from(b),
    }
}

pub(crate) fn decode_text_bytes_with_charset(
    bytes: &[u8],
    content_type_hdr: &str,
) -> Zeroizing<String> {
    let charset = extract_mime_param(content_type_hdr, "charset")
        .unwrap_or_default()
        .to_ascii_lowercase();
    if matches!(charset.as_str(), "iso-8859-1" | "latin1" | "latin-1") {
        let s: String = bytes
            .iter()
            .filter(|&&b| b != 0)
            .map(|&b| char::from(b))
            .collect();
        return Zeroizing::new(s);
    }
    if matches!(charset.as_str(), "windows-1252" | "cp1252") {
        let s: String = bytes
            .iter()
            .filter(|&&b| b != 0)
            .map(|&b| windows1252_byte_to_char(b))
            .collect();
        return Zeroizing::new(s);
    }
    match std::str::from_utf8(bytes) {
        Ok(valid) => Zeroizing::new(valid.replace('\0', "")),
        Err(_) => Zeroizing::new(String::from_utf8_lossy(bytes).replace('\0', "")),
    }
}

pub(crate) fn append_body_slot(slot: &mut Option<Zeroizing<String>>, next_part: Zeroizing<String>) {
    match slot {
        None => *slot = Some(next_part),
        Some(existing) => {
            if !existing.is_empty() && !next_part.is_empty() {
                existing.push_str("\n\n");
            }
            existing.push_str(&next_part);
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn extract_mime_parts_recursive(
    content_type_hdr: &str,
    cte_hdr: &str,
    disp_hdr: &str,
    body: &[u8],
    text_body: &mut Option<Zeroizing<String>>,
    html_body: &mut Option<Zeroizing<String>>,
    out: &mut Vec<ExtractedMimeAttachment>,
    depth: usize,
) {
    if depth > 8 || out.len() >= 50 {
        return;
    }

    let effective_ct = if content_type_hdr.trim().is_empty() {
        "text/plain; charset=utf-8"
    } else {
        content_type_hdr
    };
    let mime_essence = effective_ct
        .split(';')
        .next()
        .unwrap_or("text/plain")
        .trim()
        .to_ascii_lowercase();

    if mime_essence.starts_with("multipart/") {
        let Some(boundary) = extract_mime_param(effective_ct, "boundary") else {
            return;
        };
        let is_pgp_encrypted = mime_essence == "multipart/encrypted";
        let delim = format!("--{boundary}");
        let end_delim = format!("--{boundary}--");

        for part in split_multipart_parts(body, delim.as_bytes(), end_delim.as_bytes()) {
            let (p_hdr_bytes, p_body) = split_headers_and_body(part);
            let p_hdrs = unfold_headers(p_hdr_bytes);
            let mut p_ct = String::from("text/plain");
            let mut p_disp = String::new();
            let mut p_cte = String::new();
            let mut p_cid: Option<String> = None;

            for (k, v) in &p_hdrs {
                match k.to_ascii_lowercase().as_str() {
                    "content-type" => p_ct = v.clone(),
                    "content-disposition" => p_disp = v.clone(),
                    "content-transfer-encoding" => p_cte = normalize_cte(v),
                    "content-id" => {
                        let cleaned = v.trim().trim_start_matches('<').trim_end_matches('>');
                        if !cleaned.is_empty() {
                            p_cid = Some(cleaned.to_string());
                        }
                    }
                    _ => {}
                }
            }

            let p_essence = p_ct
                .split(';')
                .next()
                .unwrap_or("application/octet-stream")
                .trim()
                .to_ascii_lowercase();

            if p_essence.starts_with("multipart/") {
                extract_mime_parts_recursive(
                    &p_ct,
                    &p_cte,
                    &p_disp,
                    p_body,
                    text_body,
                    html_body,
                    out,
                    depth + 1,
                );
                continue;
            }

            let disp_type = p_disp
                .split(';')
                .next()
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();
            let filename = extract_mime_filename(&p_disp, "filename")
                .or_else(|| extract_mime_filename(&p_ct, "name"));

            let is_body_text = (p_essence == "text/plain" || p_essence == "text/html")
                && disp_type != "attachment"
                && filename.is_none();

            if is_body_text && !is_pgp_encrypted {
                let mut decoded = decode_transfer_encoding(&p_cte, p_body);
                let text = decode_text_bytes_with_charset(&decoded, &p_ct);
                zeroize_with_fence(&mut *decoded);
                if p_essence == "text/plain" {
                    append_body_slot(text_body, text);
                } else {
                    append_body_slot(html_body, text);
                }
                continue;
            }

            let mut decoded = decode_transfer_encoding(&p_cte, p_body);
            if decoded.len() > 25 * 1_048_576 {
                zeroize_with_fence(&mut *decoded);
                continue;
            }
            let idx = out.len();
            let encoded_b64 = BASE64.encode(&decoded);
            let dec_len = decoded.len();
            zeroize_with_fence(&mut *decoded);
            out.push(ExtractedMimeAttachment {
                filename: filename.unwrap_or_else(|| format!("attachment_{idx}")),
                content_type: p_essence,
                content_id: p_cid,
                disposition: if disp_type.is_empty() {
                    "attachment".into()
                } else {
                    disp_type
                },
                encoding: "base64".into(),
                size: dec_len,
                data: encoded_b64,
            });
            if out.len() >= 50 {
                break;
            }
        }
        return;
    }

    if depth == 0 {
        let disp_type = disp_hdr
            .split(';')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        let filename = extract_mime_filename(disp_hdr, "filename")
            .or_else(|| extract_mime_filename(effective_ct, "name"));
        let is_attachment = disp_type == "attachment"
            || filename.is_some()
            || (mime_essence != "text/plain" && mime_essence != "text/html");

        let mut decoded = decode_transfer_encoding(cte_hdr, body);
        if !is_attachment {
            let text = decode_text_bytes_with_charset(&decoded, effective_ct);
            zeroize_with_fence(&mut *decoded);
            if mime_essence == "text/html" {
                *html_body = Some(text);
            } else {
                *text_body = Some(text);
            }
        } else if !content_type_hdr.trim().is_empty() && decoded.len() <= 25 * 1_048_576 {
            let encoded_b64 = BASE64.encode(&decoded);
            let dec_len = decoded.len();
            zeroize_with_fence(&mut *decoded);
            out.push(ExtractedMimeAttachment {
                filename: filename.unwrap_or_else(|| "attachment_0".into()),
                content_type: mime_essence,
                content_id: None,
                disposition: if disp_type.is_empty() {
                    "attachment".into()
                } else {
                    disp_type
                },
                encoding: "base64".into(),
                size: dec_len,
                data: encoded_b64,
            });
        } else {
            zeroize_with_fence(&mut *decoded);
        }
    }
}

const PREVIEW_SNIPPET_MAX_CHARS: usize = 200;

struct StreamingSnippetCollector {
    out: String,
    chars_written: usize,
    pending_space: bool,
    max_chars: usize,
}

impl StreamingSnippetCollector {
    fn new(max_chars: usize) -> Self {
        Self {
            out: String::with_capacity(max_chars.min(256)),
            chars_written: 0,
            pending_space: false,
            max_chars,
        }
    }

    #[inline]
    fn is_full(&self) -> bool {
        self.chars_written >= self.max_chars
    }

    #[inline]
    fn push_char(&mut self, ch: char) {
        if self.is_full() {
            return;
        }
        if ch.is_whitespace() {
            if self.chars_written > 0 {
                self.pending_space = true;
            }
            return;
        }
        if self.pending_space {
            self.out.push(' ');
            self.chars_written += 1;
            self.pending_space = false;
            if self.is_full() {
                return;
            }
        }
        self.out.push(ch);
        self.chars_written += 1;
    }

    fn finish(self) -> String {
        self.out
    }
}

pub(crate) fn strip_html_tags_for_snippet(html: &str) -> Zeroizing<String> {
    let mut collector = StreamingSnippetCollector::new(PREVIEW_SNIPPET_MAX_CHARS);
    stream_html_into_snippet(html, &mut collector);
    Zeroizing::new(collector.finish())
}

fn stream_html_into_snippet(html: &str, collector: &mut StreamingSnippetCollector) {
    let bytes = html.as_bytes();
    let mut i = 0usize;
    let mut in_tag = false;
    let mut skip_until_close: Option<&'static [u8]> = None;

    while i < bytes.len() && !collector.is_full() {
        if let Some(close_seq) = skip_until_close {
            if bytes[i..].len() >= close_seq.len()
                && bytes[i..i + close_seq.len()].eq_ignore_ascii_case(close_seq)
            {
                i += close_seq.len();
                skip_until_close = None;
                in_tag = true;
                continue;
            }
            i += 1;
            continue;
        }

        if in_tag {
            if bytes[i] == b'>' {
                in_tag = false;
                collector.push_char(' ');
            }
            i += 1;
            continue;
        }

        if bytes[i] == b'<' {
            if bytes[i..].len() >= 7 && bytes[i..i + 7].eq_ignore_ascii_case(b"<script") {
                skip_until_close = Some(b"</script");
                i += 7;
                continue;
            }
            if bytes[i..].len() >= 6 && bytes[i..i + 6].eq_ignore_ascii_case(b"<style") {
                skip_until_close = Some(b"</style");
                i += 6;
                continue;
            }
            in_tag = true;
            i += 1;
            continue;
        }

        if bytes[i] == b'&' {
            let rest = &html[i..];
            if let Some((entity_len, decoded_ch)) = match_html_entity(rest) {
                collector.push_char(decoded_ch);
                i += entity_len;
                continue;
            }
        }

        if let Some(ch) = html[i..].chars().next() {
            collector.push_char(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
}

#[inline]
fn match_html_entity(rest: &str) -> Option<(usize, char)> {
    let bytes = rest.as_bytes();
    if bytes.len() >= 6 && bytes[..6].eq_ignore_ascii_case(b"&nbsp;") {
        Some((6, ' '))
    } else if bytes.len() >= 5 && bytes[..5].eq_ignore_ascii_case(b"&amp;") {
        Some((5, '&'))
    } else if bytes.len() >= 4 && bytes[..4].eq_ignore_ascii_case(b"&lt;") {
        Some((4, '<'))
    } else if bytes.len() >= 4 && bytes[..4].eq_ignore_ascii_case(b"&gt;") {
        Some((4, '>'))
    } else if bytes.len() >= 6 && bytes[..6].eq_ignore_ascii_case(b"&quot;") {
        Some((6, '"'))
    } else if bytes.len() >= 5 && &bytes[..5] == b"&#39;" {
        Some((5, '\''))
    } else {
        None
    }
}

pub fn build_preview_snippet(text_body: Option<&str>, html_body: Option<&str>) -> String {
    if let Some(t) = text_body {
        let mut collector = StreamingSnippetCollector::new(PREVIEW_SNIPPET_MAX_CHARS);
        for ch in t.chars() {
            collector.push_char(ch);
            if collector.is_full() {
                break;
            }
        }
        let res = collector.finish();
        if !res.is_empty() {
            return res;
        }
    }

    if let Some(h) = html_body {
        return (*strip_html_tags_for_snippet(h)).clone();
    }

    String::new()
}

pub fn truncate_references_utf8(references: Option<&str>) -> Option<String> {
    let trimmed = references?.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.len() <= 512 {
        return Some(trimmed.to_string());
    }

    let mut ids: Vec<&str> = Vec::new();
    let mut rest = trimmed;
    while let Some(lt) = rest.find('<') {
        let after_lt = &rest[lt + 1..];
        let Some(gt_rel) = after_lt.find('>') else {
            break;
        };
        let token = &rest[lt..lt + 1 + gt_rel + 1];
        if !token[1..token.len() - 1]
            .chars()
            .any(|c| c.is_whitespace() || c == '<' || c == '>')
        {
            ids.push(token);
        }
        rest = &after_lt[gt_rel + 1..];
    }

    if !ids.is_empty() {
        let mut chosen: Vec<&str> = Vec::new();
        let mut total_bytes = 0usize;
        for &id in ids.iter().rev() {
            let added = id.len() + usize::from(!chosen.is_empty());
            if total_bytes + added > 512 && !chosen.is_empty() {
                break;
            }
            if id.len() <= 512 {
                chosen.push(id);
                total_bytes += added;
            }
        }
        if !chosen.is_empty() {
            chosen.reverse();
            return Some(chosen.join(" "));
        }
    }

    let mut start = trimmed.len().saturating_sub(512);
    while start < trimmed.len() && !trimmed.is_char_boundary(start) {
        start += 1;
    }
    Some(trimmed[start..].to_string())
}

pub(crate) fn split_multipart_parts<'a>(
    body: &'a [u8],
    delim: &[u8],
    end_delim: &[u8],
) -> Vec<&'a [u8]> {
    let mut parts = Vec::new();
    let mut cursor = 0usize;
    let mut current_start: Option<usize> = None;

    while cursor < body.len() {
        let line_end = body[cursor..]
            .iter()
            .position(|&b| b == b'\n')
            .map(|p| cursor + p + 1)
            .unwrap_or(body.len());
        let line = &body[cursor..line_end];
        let trimmed = line.strip_suffix(b"\n").unwrap_or(line);
        let trimmed = trimmed.strip_suffix(b"\r").unwrap_or(trimmed);
        let trimmed = trimmed.trim_ascii_end();

        if trimmed == end_delim || trimmed.starts_with(end_delim) {
            if let Some(start) = current_start {
                let end = cursor
                    .checked_sub(2)
                    .filter(|&e| body.get(e..cursor) == Some(b"\r\n"))
                    .or_else(|| {
                        cursor
                            .checked_sub(1)
                            .filter(|&e| body.get(e..cursor) == Some(b"\n"))
                    })
                    .unwrap_or(cursor);
                if end >= start {
                    parts.push(&body[start..end]);
                }
            }
            break;
        } else if trimmed == delim {
            if let Some(start) = current_start {
                let end = cursor
                    .checked_sub(2)
                    .filter(|&e| body.get(e..cursor) == Some(b"\r\n"))
                    .or_else(|| {
                        cursor
                            .checked_sub(1)
                            .filter(|&e| body.get(e..cursor) == Some(b"\n"))
                    })
                    .unwrap_or(cursor);
                if end >= start {
                    parts.push(&body[start..end]);
                }
            }
            current_start = Some(line_end);
        }
        cursor = line_end;
    }
    parts
}

pub(crate) fn normalize_cte(raw: &str) -> String {
    raw.split([';', '('])
        .next()
        .unwrap_or("")
        .trim()
        .trim_matches(|c| matches!(c, '"' | '\''))
        .trim()
        .to_ascii_lowercase()
}

pub(crate) fn decode_base64_lenient(raw: &[u8]) -> Option<Vec<u8>> {
    let mut vals = Vec::with_capacity(raw.len());
    for &b in raw {
        let v = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            _ => continue,
        };
        vals.push(v);
    }
    if vals.is_empty() {
        return None;
    }
    let mut out = Vec::with_capacity((vals.len() * 3) / 4);
    let (chunks, rem) = vals.as_chunks::<4>();
    for c in chunks {
        out.push((c[0] << 2) | (c[1] >> 4));
        out.push((c[1] << 4) | (c[2] >> 2));
        out.push((c[2] << 6) | c[3]);
    }
    if rem.len() == 2 {
        out.push((rem[0] << 2) | (rem[1] >> 4));
    } else if rem.len() == 3 {
        out.push((rem[0] << 2) | (rem[1] >> 4));
        out.push((rem[1] << 4) | (rem[2] >> 2));
    }
    zeroize_with_fence(&mut vals);
    Some(out)
}

pub(crate) fn decode_transfer_encoding(cte: &str, raw: &[u8]) -> Zeroizing<Vec<u8>> {
    match cte {
        "base64" => Zeroizing::new(decode_base64_lenient(raw).unwrap_or_else(|| raw.to_vec())),
        "quoted-printable" => Zeroizing::new(decode_quoted_printable(raw)),
        _ => Zeroizing::new(raw.to_vec()),
    }
}

pub(crate) fn decode_quoted_printable(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0usize;
    while i < input.len() {
        if input[i] == b'=' {
            if input.get(i + 1..i + 3) == Some(b"\r\n") {
                i += 3;
                continue;
            }
            if input.get(i + 1) == Some(&b'\n') {
                i += 2;
                continue;
            }
            if i + 2 < input.len()
                && let (Some(hi), Some(lo)) = (
                    (input[i + 1] as char).to_digit(16),
                    (input[i + 2] as char).to_digit(16),
                )
            {
                out.push(((hi << 4) | lo) as u8);
                i += 3;
                continue;
            }
        }
        out.push(input[i]);
        i += 1;
    }
    out
}
