use super::*;

#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub(crate) enum StringOrVec {
    One(String),
    Many(Vec<String>),
}

impl StringOrVec {
    pub(crate) fn into_vec(self) -> Vec<String> {
        match self {
            Self::One(s) => {
                if s.trim().is_empty() {
                    Vec::new()
                } else {
                    vec![s]
                }
            }
            Self::Many(v) => v.into_iter().filter(|s| !s.trim().is_empty()).collect(),
        }
    }
}

pub(crate) fn decode_fixed_b64<const N: usize>(
    val: &JsonValue,
    field: &str,
) -> Result<[u8; N], SendHttpError> {
    let raw = val.get(field).and_then(JsonValue::as_str).ok_or_else(|| {
        SendHttpError::Status(400, format!("sealed_envelope missing field '{field}'"))
    })?;
    let decoded = BASE64
        .decode(raw.trim().as_bytes())
        .map_err(|_| SendHttpError::Status(400, format!("invalid base64 in '{field}'")))?;
    decoded
        .try_into()
        .map_err(|_| SendHttpError::Status(400, format!("unexpected byte length in '{field}'")))
}

#[derive(Default, Deserialize)]
pub(crate) struct SendApiRequest {
    pub(crate) from: Option<String>,
    pub(crate) sender: Option<String>,
    pub(crate) to: Option<StringOrVec>,
    pub(crate) cc: Option<StringOrVec>,
    pub(crate) bcc: Option<StringOrVec>,
    pub(crate) header_to: Option<StringOrVec>,
    pub(crate) header_cc: Option<StringOrVec>,
    pub(crate) reply_to: Option<String>,
    pub(crate) subject: Option<String>,
    pub(crate) message_id: Option<String>,
    pub(crate) in_reply_to: Option<String>,
    pub(crate) references: Option<StringOrVec>,
    pub(crate) text_body: Option<String>,
    pub(crate) text: Option<String>,
    pub(crate) html_body: Option<String>,
    pub(crate) html: Option<String>,
    pub(crate) raw_base64: Option<String>,
    pub(crate) headers: Option<JsonMap<String, JsonValue>>,
    pub(crate) min_delay_ms: Option<u64>,
    #[serde(default)]
    pub(crate) attachments: Vec<SendApiAttachment>,
}

#[derive(Default, Deserialize, Zeroize)]
pub(crate) struct SendApiAttachment {
    #[serde(default)]
    pub(crate) filename: String,
    #[serde(default)]
    pub(crate) content_type: String,
    #[serde(default)]
    pub(crate) encoding: String,
    #[serde(default)]
    pub(crate) data: String,
    #[serde(default)]
    pub(crate) content_id: Option<String>,
}

pub(crate) fn strip_privacy_leaking_client_headers_in_ram(crlf_mime: &[u8]) -> Zeroizing<Vec<u8>> {
    if crlf_mime.starts_with(b"\r\n") {
        return Zeroizing::new(crlf_mime.to_vec());
    }

    let (header_block, body_tail) = match crlf_mime.windows(4).position(|w| w == b"\r\n\r\n") {
        Some(pos) => (&crlf_mime[..pos + 2], &crlf_mime[pos + 2..]),
        None => (crlf_mime, &b""[..]),
    };

    let mut out = Zeroizing::new(Vec::with_capacity(crlf_mime.len()));
    let mut dropping_current = false;
    let mut idx = 0usize;

    while idx < header_block.len() {
        let line_end = match header_block[idx..].windows(2).position(|w| w == b"\r\n") {
            Some(rel) => idx + rel + 2,
            None => header_block.len(),
        };
        let line_full = &header_block[idx..line_end];
        let line_no_crlf = line_full.strip_suffix(b"\r\n").unwrap_or(line_full);

        let is_continuation = matches!(line_no_crlf.first(), Some(b' ' | b'\t'));
        if !is_continuation {
            dropping_current = if let Some(colon_pos) = line_no_crlf.iter().position(|&b| b == b':')
            {
                let name = std::str::from_utf8(&line_no_crlf[..colon_pos])
                    .unwrap_or("")
                    .trim();
                is_stripped_outbound_client_header(name)
            } else {
                false
            };
        }

        if !dropping_current {
            out.extend_from_slice(line_full);
        }
        idx = line_end;
    }

    out.extend_from_slice(body_tail);
    out
}

pub(crate) fn is_stripped_outbound_client_header(name: &str) -> bool {
    name.eq_ignore_ascii_case("bcc")
        || name.eq_ignore_ascii_case("received")
        || name.eq_ignore_ascii_case("x-originating-ip")
        || name.eq_ignore_ascii_case("x-forwarded-for")
        || name.eq_ignore_ascii_case("x-real-ip")
        || name.eq_ignore_ascii_case("x-client-ip")
        || name.eq_ignore_ascii_case("user-agent")
        || name.eq_ignore_ascii_case("x-mailer")
        || name.eq_ignore_ascii_case("x-elektrine-trace-id")
        || name.eq_ignore_ascii_case("x-elektrine-recipient-type")
        || name.eq_ignore_ascii_case("x-elektrine-recipient")
        || name.eq_ignore_ascii_case("x-elektrine-original-to")
        || name.eq_ignore_ascii_case("x-elektrine-original-cc")
        || name.eq_ignore_ascii_case("x-elektrine-origin")
        || name.eq_ignore_ascii_case("x-elektrine-origin-ts")
        || name.eq_ignore_ascii_case("x-elektrine-origin-sig")
}

pub(crate) fn format_post_hold_quantized_utc_date(min_delay_ms: u64) -> String {
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    let release_secs = (now_ms.saturating_add(min_delay_ms) / 1000) as i64;
    let quantized_minute_secs = release_secs - release_secs.rem_euclid(60);
    format_rfc5322_utc_at_secs(quantized_minute_secs)
}

pub(crate) fn replace_or_insert_date_header_in_ram(
    crlf_mime: &[u8],
    new_date_val: &str,
) -> Zeroizing<Vec<u8>> {
    if crlf_mime.starts_with(b"\r\n") {
        let mut out = Zeroizing::new(Vec::with_capacity(crlf_mime.len() + 64));
        out.extend_from_slice(format!("Date: {new_date_val}\r\n").as_bytes());
        out.extend_from_slice(crlf_mime);
        return out;
    }

    let (header_block, body_tail) = match crlf_mime.windows(4).position(|w| w == b"\r\n\r\n") {
        Some(pos) => (&crlf_mime[..pos + 2], &crlf_mime[pos + 2..]),
        None => (crlf_mime, &b""[..]),
    };

    let mut out = Zeroizing::new(Vec::with_capacity(crlf_mime.len() + 64));
    let mut dropping_date = false;
    let mut emitted_date = false;
    let mut idx = 0usize;

    while idx < header_block.len() {
        let line_end = match header_block[idx..].windows(2).position(|w| w == b"\r\n") {
            Some(rel) => idx + rel + 2,
            None => header_block.len(),
        };
        let line_full = &header_block[idx..line_end];
        let line_no_crlf = line_full.strip_suffix(b"\r\n").unwrap_or(line_full);

        let is_continuation = matches!(line_no_crlf.first(), Some(b' ' | b'\t'));
        if !is_continuation {
            dropping_date = if let Some(colon_pos) = line_no_crlf.iter().position(|&b| b == b':') {
                let name = std::str::from_utf8(&line_no_crlf[..colon_pos])
                    .unwrap_or("")
                    .trim();
                name.eq_ignore_ascii_case("date")
            } else {
                false
            };
            if dropping_date && !emitted_date {
                out.extend_from_slice(format!("Date: {new_date_val}\r\n").as_bytes());
                emitted_date = true;
            }
        }

        if !dropping_date {
            out.extend_from_slice(line_full);
        }
        idx = line_end;
    }

    if !emitted_date {
        out.extend_from_slice(format!("Date: {new_date_val}\r\n").as_bytes());
    }
    out.extend_from_slice(body_tail);
    out
}

pub(crate) fn collect_unique_recipients(req: &SendApiRequest) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for field in [&req.to, &req.cc, &req.bcc] {
        if let Some(list) = field.clone() {
            for item in list.into_vec() {
                for split_addr in split_address_list(&item) {
                    let bare = extract_angle_or_bare_email(&split_addr);
                    let key = bare.to_ascii_lowercase();
                    if !bare.is_empty() && bare.contains('@') && seen.insert(key) {
                        out.push(bare);
                    }
                }
            }
        }
    }
    out
}

pub(crate) fn split_address_list(raw: &str) -> Vec<String> {
    let mut parts = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut prev_esc = false;

    for ch in raw.chars() {
        if prev_esc {
            cur.push(ch);
            prev_esc = false;
            continue;
        }
        if ch == '\\' {
            cur.push(ch);
            prev_esc = true;
            continue;
        }
        if ch == '"' {
            in_quotes = !in_quotes;
            cur.push(ch);
            continue;
        }
        if ch == ',' && !in_quotes {
            if !cur.trim().is_empty() {
                parts.push(cur.trim().to_string());
            }
            cur.clear();
        } else {
            cur.push(ch);
        }
    }
    if !cur.trim().is_empty() {
        parts.push(cur.trim().to_string());
    }
    parts
}

pub(crate) fn build_structured_mime(
    req: &mut SendApiRequest,
    fallback_domain: &str,
) -> Result<(Zeroizing<Vec<u8>>, String), String> {
    let from_hdr = req
        .from
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "missing From address".to_string())?;

    let to_hdr = req
        .header_to
        .clone()
        .or_else(|| req.to.clone())
        .map(|t| t.into_vec().join(", "))
        .unwrap_or_default();
    let cc_hdr = req
        .header_cc
        .clone()
        .or_else(|| req.cc.clone())
        .map(|c| c.into_vec().join(", "))
        .unwrap_or_default();

    let from_domain = extract_email_domain(&extract_angle_or_bare_email(from_hdr))
        .unwrap_or_else(|| fallback_domain.to_string());

    let message_id = req
        .message_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ensure_angle_brackets)
        .unwrap_or_else(|| generate_msg_id(&from_domain));

    let effective_delay_ms = req.min_delay_ms.unwrap_or(0).min(MAX_OUTBOUND_MIN_DELAY_MS);
    let date_hdr = if effective_delay_ms > 0 {
        format_post_hold_quantized_utc_date(effective_delay_ms)
    } else {
        format_rfc5322_utc_now()
    };
    let subject_raw = req.subject.as_deref().unwrap_or("");
    let subject_encoded = encode_rfc2047_if_needed(&sanitize_crlf(subject_raw));

    let text_part = req
        .text_body
        .take()
        .or_else(|| req.text.take())
        .filter(|s| !s.is_empty());
    let html_part = req
        .html_body
        .take()
        .or_else(|| req.html.take())
        .filter(|s| !s.is_empty());

    let mut headers_buf = Zeroizing::new(String::with_capacity(1024));
    headers_buf.push_str(&format!("From: {}\r\n", encode_address_header(from_hdr)));
    if !to_hdr.is_empty() {
        headers_buf.push_str(&format!("To: {}\r\n", encode_address_header(&to_hdr)));
    }
    if !cc_hdr.is_empty() {
        headers_buf.push_str(&format!("Cc: {}\r\n", encode_address_header(&cc_hdr)));
    }
    if let Some(ref rt) = req.reply_to
        && !rt.trim().is_empty()
    {
        headers_buf.push_str(&format!("Reply-To: {}\r\n", encode_address_header(rt)));
    }
    headers_buf.push_str(&format!("Subject: {subject_encoded}\r\n"));
    headers_buf.push_str(&format!("Date: {date_hdr}\r\n"));
    headers_buf.push_str(&format!("Message-ID: {message_id}\r\n"));

    let mut emitted_lower = HashSet::from([
        "from".to_string(),
        "to".to_string(),
        "cc".to_string(),
        "bcc".to_string(),
        "reply-to".to_string(),
        "subject".to_string(),
        "date".to_string(),
        "message-id".to_string(),
        "mime-version".to_string(),
        "content-type".to_string(),
        "content-transfer-encoding".to_string(),
    ]);

    if let Some(ref irt) = req.in_reply_to
        && !irt.trim().is_empty()
    {
        headers_buf.push_str(&format!("In-Reply-To: {}\r\n", sanitize_crlf(irt.trim())));
        emitted_lower.insert("in-reply-to".into());
    }
    if let Some(ref refs) = req.references {
        let joined = refs.clone().into_vec().join(" ");
        if !joined.trim().is_empty() {
            headers_buf.push_str(&format!("References: {}\r\n", sanitize_crlf(joined.trim())));
            emitted_lower.insert("references".into());
        }
    }

    if let Some(ref custom_map) = req.headers {
        for (k, v) in custom_map {
            let clean_k = sanitize_header_name(k);
            if clean_k.is_empty()
                || is_stripped_outbound_client_header(&clean_k)
                || emitted_lower.contains(&clean_k.to_ascii_lowercase())
            {
                continue;
            }
            let val_str = match v {
                JsonValue::String(s) => s.clone(),
                JsonValue::Array(arr) => arr
                    .iter()
                    .filter_map(JsonValue::as_str)
                    .collect::<Vec<_>>()
                    .join(" "),
                other => other.to_string(),
            };
            if !val_str.trim().is_empty() {
                headers_buf.push_str(&format!("{clean_k}: {}\r\n", sanitize_crlf(val_str.trim())));
                emitted_lower.insert(clean_k.to_ascii_lowercase());
            }
        }
    }

    headers_buf.push_str("MIME-Version: 1.0\r\n");

    let mut out = Zeroizing::new(Vec::with_capacity(4096));

    struct DecodedMimeAttachment {
        filename: String,
        content_type: String,
        content_id: Option<String>,
        bytes: Zeroizing<Vec<u8>>,
    }
    let mut decoded_attachments: Vec<DecodedMimeAttachment> =
        Vec::with_capacity(req.attachments.len());
    for att in &mut req.attachments {
        let raw_bytes = Zeroizing::new(
            if att.encoding.eq_ignore_ascii_case("base64") || att.encoding.is_empty() {
                let compact: Zeroizing<String> = Zeroizing::new(
                    att.data
                        .chars()
                        .filter(|c| !c.is_ascii_whitespace())
                        .collect(),
                );
                BASE64
                    .decode(compact.as_bytes())
                    .map_err(|_| format!("invalid base64 data for attachment {}", att.filename))?
            } else {
                att.data.as_bytes().to_vec()
            },
        );
        let ct = if att.content_type.trim().is_empty() {
            "application/octet-stream".to_string()
        } else {
            sanitize_crlf(att.content_type.trim())
        };
        let scrubbed = if ct.eq_ignore_ascii_case("image/jpeg") {
            Zeroizing::new(strip_jpeg_exif_in_ram(&raw_bytes))
        } else {
            raw_bytes
        };
        let fname = if att.filename.trim().is_empty() {
            "attachment.bin".to_string()
        } else {
            sanitize_crlf(&att.filename.replace('"', ""))
        };
        let cid = att
            .content_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ensure_angle_brackets);
        att.zeroize();
        decoded_attachments.push(DecodedMimeAttachment {
            filename: fname,
            content_type: ct,
            content_id: cid,
            bytes: scrubbed,
        });
    }

    if decoded_attachments.is_empty() {
        write_body_entity(
            &mut headers_buf,
            &mut out,
            text_part.as_deref(),
            html_part.as_deref(),
        )?;
    } else {
        let mixed_boundary = random_mime_boundary("mixed")?;
        headers_buf.push_str(&format!(
            "Content-Type: multipart/mixed; boundary=\"{mixed_boundary}\"\r\n\r\n"
        ));
        out.extend_from_slice(headers_buf.as_bytes());

        out.extend_from_slice(format!("--{mixed_boundary}\r\n").as_bytes());
        let mut sub_hdrs = Zeroizing::new(String::new());
        write_body_entity(
            &mut sub_hdrs,
            &mut out,
            text_part.as_deref(),
            html_part.as_deref(),
        )?;
        if !out.ends_with(b"\r\n") {
            out.extend_from_slice(b"\r\n");
        }

        for mut decoded in decoded_attachments {
            let fname = decoded.filename;
            let ct = decoded.content_type;
            let cid = decoded.content_id;
            let b64 = Zeroizing::new(BASE64_MIME.encode(&decoded.bytes));
            zeroize_with_fence(&mut *decoded.bytes);
            let name_params = format_mime_filename_params("name", &fname);
            let disp_params = format_mime_filename_params("filename", &fname);
            out.extend_from_slice(format!("--{mixed_boundary}\r\n").as_bytes());
            out.extend_from_slice(format!("Content-Type: {ct}; {name_params}\r\n").as_bytes());
            if let Some(cid_val) = cid {
                out.extend_from_slice(
                    format!(
                        "Content-Disposition: inline; {disp_params}\r\n\
                         Content-ID: {cid_val}\r\n"
                    )
                    .as_bytes(),
                );
            } else {
                out.extend_from_slice(
                    format!("Content-Disposition: attachment; {disp_params}\r\n").as_bytes(),
                );
            }
            out.extend_from_slice(b"Content-Transfer-Encoding: base64\r\n\r\n");
            out.extend_from_slice(b64.as_bytes());
            out.extend_from_slice(b"\r\n");
        }
        out.extend_from_slice(format!("--{mixed_boundary}--\r\n").as_bytes());
    }

    Ok((out, message_id))
}

pub(crate) fn format_mime_filename_params(param_name: &str, filename: &str) -> String {
    let clean: String = filename
        .chars()
        .filter(|&c| c != '"' && c != '\\' && c != '\r' && c != '\n' && c != '\0')
        .collect();
    let effective = if clean.trim().is_empty() {
        "attachment.bin"
    } else {
        clean.trim()
    };

    if effective.is_ascii() {
        return format!("{param_name}=\"{effective}\"");
    }

    let mut pct = String::with_capacity(effective.len() * 3);
    for &b in effective.as_bytes() {
        let is_attr_char = b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'!' | b'#' | b'$' | b'&' | b'+' | b'-' | b'.' | b'^' | b'_' | b'`' | b'|' | b'~'
            );
        if is_attr_char {
            pct.push(char::from(b));
        } else {
            pct.push_str(&format!("%{b:02X}"));
        }
    }
    format!("{param_name}*=utf-8''{pct}")
}

pub(crate) fn encode_quoted_printable(input: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    const MAX_LINE_LEN: usize = 75;

    let normalized = normalize_crlf_in_ram(input);
    let bytes = normalized.as_slice();
    let mut out = String::with_capacity(bytes.len() + bytes.len() / 8 + 16);
    let mut line_len: usize = 0;
    let mut i: usize = 0;

    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\r' && i + 1 < bytes.len() && bytes[i + 1] == b'\n' {
            out.push_str("\r\n");
            line_len = 0;
            i += 2;
            continue;
        }

        let next_is_eol = i + 1 == bytes.len()
            || (bytes[i + 1] == b'\r' && i + 2 < bytes.len() && bytes[i + 2] == b'\n');

        let starts_from_line =
            line_len == 0 && i + 5 <= bytes.len() && &bytes[i..i + 5] == b"From ";
        let starts_dot_line = line_len == 0 && b == b'.';

        let must_encode = match b {
            b' ' | b'\t' => next_is_eol,
            b'=' => true,
            33..=126 => starts_from_line || starts_dot_line,
            _ => true,
        };

        if must_encode {
            if line_len + 3 > MAX_LINE_LEN {
                out.push_str("=\r\n");
                line_len = 0;
            }
            out.push('=');
            out.push(char::from(HEX[(b >> 4) as usize]));
            out.push(char::from(HEX[(b & 0x0F) as usize]));
            line_len += 3;
        } else {
            if line_len + 1 > MAX_LINE_LEN {
                out.push_str("=\r\n");
                line_len = 0;
            }
            out.push(char::from(b));
            line_len += 1;
        }

        i += 1;
    }

    out
}

pub(crate) fn write_body_entity(
    headers_buf: &mut String,
    out: &mut Vec<u8>,
    text_opt: Option<&str>,
    html_opt: Option<&str>,
) -> Result<(), String> {
    match (text_opt, html_opt) {
        (Some(txt), Some(html)) => {
            let alt_boundary = random_mime_boundary("alt")?;
            headers_buf.push_str(&format!(
                "Content-Type: multipart/alternative; boundary=\"{alt_boundary}\"\r\n\r\n"
            ));
            out.extend_from_slice(headers_buf.as_bytes());

            let txt_qp = Zeroizing::new(encode_quoted_printable(txt.as_bytes()));
            out.extend_from_slice(
                format!(
                    "--{alt_boundary}\r\n\
                     Content-Type: text/plain; charset=utf-8\r\n\
                     Content-Transfer-Encoding: quoted-printable\r\n\r\n"
                )
                .as_bytes(),
            );
            out.extend_from_slice(txt_qp.as_bytes());
            out.extend_from_slice(b"\r\n");

            let html_qp = Zeroizing::new(encode_quoted_printable(html.as_bytes()));
            out.extend_from_slice(
                format!(
                    "--{alt_boundary}\r\n\
                     Content-Type: text/html; charset=utf-8\r\n\
                     Content-Transfer-Encoding: quoted-printable\r\n\r\n"
                )
                .as_bytes(),
            );
            out.extend_from_slice(html_qp.as_bytes());
            out.extend_from_slice(format!("\r\n--{alt_boundary}--\r\n").as_bytes());
        }
        (None, Some(html)) => {
            let html_qp = Zeroizing::new(encode_quoted_printable(html.as_bytes()));
            headers_buf.push_str(
                "Content-Type: text/html; charset=utf-8\r\n\
                 Content-Transfer-Encoding: quoted-printable\r\n\r\n",
            );
            out.extend_from_slice(headers_buf.as_bytes());
            out.extend_from_slice(html_qp.as_bytes());
            if !html_qp.ends_with("\r\n") {
                out.extend_from_slice(b"\r\n");
            }
        }
        (txt_maybe, None) => {
            let txt = txt_maybe.unwrap_or("");
            let txt_qp = Zeroizing::new(encode_quoted_printable(txt.as_bytes()));
            headers_buf.push_str(
                "Content-Type: text/plain; charset=utf-8\r\n\
                 Content-Transfer-Encoding: quoted-printable\r\n\r\n",
            );
            out.extend_from_slice(headers_buf.as_bytes());
            out.extend_from_slice(txt_qp.as_bytes());
            if !txt_qp.ends_with("\r\n") {
                out.extend_from_slice(b"\r\n");
            }
        }
    }
    Ok(())
}

pub(crate) fn random_mime_boundary(kind: &str) -> Result<String, String> {
    let mut rnd = [0u8; 12];
    getrandom::fill(&mut rnd).map_err(|_| "CSPRNG unavailable".to_string())?;
    Ok(format!("elektrine-{kind}-{}", HEXUPPER.encode(&rnd)))
}

pub(crate) fn generate_msg_id(domain: &str) -> String {
    let mut rnd = [0u8; 16];
    let _ = getrandom::fill(&mut rnd);
    let hex = HEXUPPER.encode(&rnd).to_ascii_lowercase();
    zeroize_with_fence(&mut rnd);
    format!("<{hex}@{domain}>")
}

pub(crate) fn ensure_angle_brackets(s: &str) -> String {
    let clean = sanitize_crlf(s.trim());
    if clean.starts_with('<') && clean.ends_with('>') {
        clean
    } else {
        format!("<{clean}>")
    }
}

pub(crate) fn encode_rfc2047_if_needed(s: &str) -> String {
    if s.is_ascii() {
        return s.to_string();
    }
    let mut words = Vec::new();
    let mut chunk = String::new();
    for ch in s.chars() {
        if chunk.len() + ch.len_utf8() > 42 {
            words.push(format!("=?UTF-8?B?{}?=", BASE64.encode(chunk.as_bytes())));
            chunk.clear();
        }
        chunk.push(ch);
    }
    if !chunk.is_empty() {
        words.push(format!("=?UTF-8?B?{}?=", BASE64.encode(chunk.as_bytes())));
    }
    words.join("\r\n ")
}

pub(crate) fn encode_address_header(raw: &str) -> String {
    let clean = sanitize_crlf(raw.trim());
    if clean.is_ascii() {
        return clean;
    }
    split_address_list(&clean)
        .into_iter()
        .map(|item| {
            if let (Some(lt), Some(gt)) = (item.rfind('<'), item.rfind('>'))
                && lt < gt
            {
                let disp = item[..lt].trim().trim_matches('"');
                let addr = item[lt + 1..gt].trim();
                if !disp.is_empty() && !disp.is_ascii() {
                    return format!("{} <{addr}>", encode_rfc2047_if_needed(disp));
                }
            }
            item
        })
        .collect::<Vec<_>>()
        .join(", ")
}

pub(crate) fn extract_angle_or_bare_email(raw: &str) -> String {
    let clean = sanitize_crlf(raw.trim());
    let candidate = if let (Some(lt), Some(gt)) = (clean.rfind('<'), clean.rfind('>'))
        && lt < gt
    {
        clean[lt + 1..gt].trim().to_string()
    } else {
        clean.trim_matches(&['<', '>', '"', ' '][..]).to_string()
    };
    if candidate.is_empty()
        || candidate.len() > 320
        || candidate
            .bytes()
            .any(|b| b <= 0x20 || b == 0x7f || matches!(b, b'<' | b'>' | b'"' | b'\\' | b';'))
        || candidate.matches('@').count() != 1
    {
        return String::new();
    }
    candidate
}

pub(crate) fn extract_email_domain(addr: &str) -> Option<String> {
    let (_, dom) = addr.rsplit_once('@')?;
    let clean = dom.trim().trim_end_matches('.').to_ascii_lowercase();
    if clean.is_empty() { None } else { Some(clean) }
}

pub(crate) fn normalize_crlf_in_ram(input: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::with_capacity(input.len() + 64));
    let mut i = 0usize;
    while i < input.len() {
        if input[i] == b'\r' && input.get(i + 1) == Some(&b'\n') {
            out.extend_from_slice(b"\r\n");
            i += 2;
        } else if input[i] == b'\r' || input[i] == b'\n' {
            out.extend_from_slice(b"\r\n");
            i += 1;
        } else {
            out.push(input[i]);
            i += 1;
        }
    }
    if !out.ends_with(b"\r\n") {
        out.extend_from_slice(b"\r\n");
    }
    out
}

pub(crate) fn extract_header_value(mime: &[u8], target_lower: &str) -> Option<String> {
    let header_end = mime
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or(mime.len());
    let hdr_str = String::from_utf8_lossy(&mime[..header_end]);
    for line in hdr_str.lines() {
        if let Some((k, v)) = line.split_once(':')
            && k.trim().eq_ignore_ascii_case(target_lower)
        {
            return Some(v.trim().to_string());
        }
    }
    None
}

pub(crate) fn has_existing_dkim_for_domain(mime: &[u8], domain: &str) -> bool {
    let target_domain = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    if target_domain.is_empty() {
        return false;
    }

    let header_end = mime
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .or_else(|| mime.windows(2).position(|w| w == b"\n\n"))
        .unwrap_or(mime.len());
    let hdr_str = String::from_utf8_lossy(&mime[..header_end]);

    let mut unfolded: Vec<String> = Vec::new();
    for raw_line in hdr_str.split('\n') {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if line.is_empty() {
            break;
        }
        if line.starts_with(' ') || line.starts_with('\t') {
            if let Some(last) = unfolded.last_mut() {
                last.push(' ');
                last.push_str(line.trim());
            }
        } else {
            unfolded.push(line.to_string());
        }
    }

    for header in unfolded {
        let Some((name, value)) = header.split_once(':') else {
            continue;
        };
        if !name.trim().eq_ignore_ascii_case("dkim-signature") {
            continue;
        }
        for tag in value.split(';') {
            let Some((tag_name, tag_val)) = tag.split_once('=') else {
                continue;
            };
            if tag_name.trim().eq_ignore_ascii_case("d") {
                let d_val: String = tag_val
                    .chars()
                    .filter(|c| !c.is_ascii_whitespace())
                    .collect();
                if d_val
                    .trim_end_matches('.')
                    .eq_ignore_ascii_case(&target_domain)
                {
                    return true;
                }
            }
        }
    }
    false
}

pub(crate) async fn outbound_rspamd_rejects(
    sock_path: &Path,
    mail_from: &str,
    rcpt_to: &str,
    signed_mime: &[u8],
) -> bool {
    tokio::time::timeout(Duration::from_secs(10), async {
        let Ok(mut stream) = UnixStream::connect(sock_path).await else {
            return false;
        };
        let req = format!(
            "POST /checkv2 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nFrom: {}\r\nRcpt: {}\r\nContent-Length: {}\r\n\r\n",
            sanitize_crlf(mail_from),
            sanitize_crlf(rcpt_to),
            signed_mime.len()
        );
        if stream.write_all(req.as_bytes()).await.is_err() {
            return false;
        }
        if stream.write_all(signed_mime).await.is_err() {
            return false;
        }
        if stream.flush().await.is_err() {
            return false;
        }
        let mut resp = Zeroizing::new(Vec::new());
        if stream.take(256 * 1024).read_to_end(&mut resp).await.is_err() {
            return false;
        }
        if let Some(body_idx) = resp.windows(4).position(|w| w == b"\r\n\r\n")
            && let Ok(val) = serde_json::from_slice::<JsonValue>(&resp[body_idx + 4..])
        {
            let action_reject = val.get("action").and_then(|a| a.as_str()) == Some("reject");
            let clam_virus = val
                .get("symbols")
                .and_then(|s| s.as_object())
                .is_some_and(|obj| obj.contains_key("CLAM_VIRUS"));
            return action_reject || clam_virus;
        }
        let text = String::from_utf8_lossy(&resp);
        text.contains("\"action\":\"reject\"") || text.contains("CLAM_VIRUS")
    })
    .await
    .unwrap_or(false)
}

pub(crate) fn sanitize_crlf(s: &str) -> String {
    s.chars().filter(|&c| c != '\r' && c != '\n').collect()
}

pub(crate) fn sanitize_header_name(s: &str) -> String {
    s.chars()
        .filter(|&c| c.is_ascii_graphic() && c != ':')
        .collect()
}

pub(crate) fn format_iso8601_utc_now() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let hour = rem / 3600;
    let minute = (rem % 3600) / 60;
    let second = rem % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u32;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let mut y = i64::from(yoe) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    if m <= 2 {
        y += 1;
    }
    format!("{y:04}-{m:02}-{d:02}T{hour:02}:{minute:02}:{second:02}Z")
}
