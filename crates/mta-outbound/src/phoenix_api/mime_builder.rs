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
    pub(crate) stealth_send: Option<bool>,
    #[serde(default)]
    pub(crate) stealth_window_ms: Option<u64>,
    #[serde(default)]
    pub(crate) require_dkim: bool,
    #[serde(default)]
    pub(crate) attachments: Vec<SendApiAttachment>,
}

pub(crate) const MIN_STEALTH_WINDOW_MS: u64 = 60_000;
pub(crate) const DEFAULT_STEALTH_WINDOW_MS: u64 = 300_000;
pub(crate) const MAX_STEALTH_WINDOW_MS: u64 = 900_000;
pub(crate) const MAX_STEALTH_HOLD_MS: u64 = 1_350_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct StealthReleasePlan {
    pub(crate) hold_ms: u64,
    pub(crate) release_at_ms: u64,
    pub(crate) date_epoch_secs: i64,
    pub(crate) window_ms: u64,
}

pub(crate) fn compute_stealth_release_plan(
    now_ms: u64,
    requested_window_ms: u64,
    min_delay_ms: Option<u64>,
) -> Result<StealthReleasePlan, String> {
    let window_ms = requested_window_ms.clamp(MIN_STEALTH_WINDOW_MS, MAX_STEALTH_WINDOW_MS);
    let boundary_ms = ((now_ms / window_ms).saturating_add(1)).saturating_mul(window_ms);
    let max_jitter_ms = window_ms / 2;
    let jitter_ms = if max_jitter_ms == 0 {
        0
    } else {
        let mut rnd = [0u8; 8];
        getrandom::fill(&mut rnd)
            .map_err(|_| "CSPRNG failure planning stealth release".to_string())?;
        u64::from_le_bytes(rnd) % (max_jitter_ms.saturating_add(1))
    };

    let min_floor_ms =
        now_ms.saturating_add(min_delay_ms.unwrap_or(0).min(MAX_OUTBOUND_MIN_DELAY_MS));
    let raw_release_ms = boundary_ms.saturating_add(jitter_ms).max(min_floor_ms);
    let hold_ms = raw_release_ms
        .saturating_sub(now_ms)
        .min(MAX_STEALTH_HOLD_MS);
    let release_at_ms = now_ms.saturating_add(hold_ms);

    let window_secs = i64::try_from((window_ms / 1000).max(60)).unwrap_or(60);
    let rel_secs = i64::try_from(release_at_ms / 1000).unwrap_or(i64::MAX);
    let date_epoch_secs = rel_secs - rel_secs.rem_euclid(window_secs);

    Ok(StealthReleasePlan {
        hold_ms,
        release_at_ms,
        date_epoch_secs,
        window_ms,
    })
}

pub(crate) fn format_quantized_utc_date_secs(epoch_secs: i64) -> String {
    format_rfc5322_utc_at_secs(epoch_secs)
}

pub(crate) fn build_stealth_cover_mime(
    from_addr: &str,
    to_addr: &str,
    date_epoch_secs: i64,
    target_bucket_bytes: usize,
) -> Result<Zeroizing<Vec<u8>>, String> {
    let bucket = target_bucket_bytes.clamp(1024, 65_536).next_power_of_two();
    let mut id_bytes = [0u8; 16];
    getrandom::fill(&mut id_bytes).map_err(|_| "CSPRNG failure generating cover ID".to_string())?;
    let from_domain =
        extract_email_domain(from_addr).unwrap_or_else(|| "elektrine.com".to_string());
    let msg_id = format!("<cover-{}@{}>", HEXUPPER.encode(&id_bytes), from_domain);
    let date_hdr = format_quantized_utc_date_secs(date_epoch_secs);

    let header = format!(
        "From: <{from_addr}>\r\nTo: <{to_addr}>\r\nSubject: [cover]\r\nDate: {date_hdr}\r\nMessage-ID: {msg_id}\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\nX-Elektrine-Cover: 1\r\n\r\n"
    );
    let header_bytes = header.as_bytes();
    let remaining = bucket.saturating_sub(header_bytes.len().saturating_add(2));
    let raw_len = (remaining / 4) * 3;
    let mut noise = Zeroizing::new(vec![0u8; raw_len.max(64)]);
    getrandom::fill(&mut noise).map_err(|_| "CSPRNG failure generating cover body".to_string())?;
    let mut b64 = Zeroizing::new(BASE64.encode(&noise));
    b64.truncate(remaining);
    while b64.len() < remaining {
        b64.push('A');
    }

    let mut out = Zeroizing::new(Vec::with_capacity(bucket));
    out.extend_from_slice(header_bytes);
    out.extend_from_slice(b64.as_bytes());
    out.extend_from_slice(b"\r\n");
    Ok(out)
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
        || name.eq_ignore_ascii_case("sender")
        || name.eq_ignore_ascii_case("return-path")
        || name.eq_ignore_ascii_case("delivered-to")
        || name.eq_ignore_ascii_case("x-original-to")
        || name.eq_ignore_ascii_case("authentication-results")
        || name.eq_ignore_ascii_case("arc-authentication-results")
        || name.eq_ignore_ascii_case("arc-message-signature")
        || name.eq_ignore_ascii_case("arc-seal")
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

#[cfg(test)]
pub(crate) fn build_structured_mime(
    req: &mut SendApiRequest,
    fallback_domain: &str,
) -> Result<(Zeroizing<Vec<u8>>, String), String> {
    build_structured_mime_with_date_override(req, fallback_domain, None)
}

pub(crate) fn build_structured_mime_with_date_override(
    req: &mut SendApiRequest,
    fallback_domain: &str,
    override_date: Option<&str>,
) -> Result<(Zeroizing<Vec<u8>>, String), String> {
    let from_hdr = req
        .from
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "missing From address".to_string())?;
    let parsed_from_email = parse_strict_single_mailbox(from_hdr)
        .map_err(|e| format!("invalid From header: {e}"))?;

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

    let from_domain =
        extract_email_domain(&parsed_from_email).unwrap_or_else(|| fallback_domain.to_string());

    let message_id = match req
        .message_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ensure_angle_brackets)
    {
        Some(id) => id,
        None => generate_msg_id(&from_domain)?,
    };

    let effective_delay_ms = req.min_delay_ms.unwrap_or(0).min(MAX_OUTBOUND_MIN_DELAY_MS);
    let date_hdr = if let Some(forced_date) = override_date {
        forced_date.to_string()
    } else if effective_delay_ms > 0 {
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
    let encoded_from_hdr = encode_address_header(from_hdr);
    let unfolded_encoded_from = encoded_from_hdr
        .replace("\r\n\t", " ")
        .replace("\r\n ", " ");
    let emitted_from_email = parse_strict_single_mailbox(&unfolded_encoded_from)
        .map_err(|e| format!("emitted From header failed single-mailbox validation: {e}"))?;
    if !emitted_from_email.eq_ignore_ascii_case(&parsed_from_email) {
        return Err("emitted From header address does not match parsed From address".to_string());
    }
    headers_buf.push_str(&format!("From: {encoded_from_hdr}\r\n"));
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
        let media_type = ct.split(';').next().unwrap_or(&ct).trim();
        let is_jpeg = media_type.eq_ignore_ascii_case("image/jpeg")
            || media_type.eq_ignore_ascii_case("image/jpg")
            || raw_bytes.starts_with(&[0xFF, 0xD8, 0xFF]);
        let scrubbed = if is_jpeg {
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

pub(crate) fn generate_msg_id(domain: &str) -> Result<String, String> {
    let mut rnd = [0u8; 16];
    getrandom::fill(&mut rnd).map_err(|_| "CSPRNG unavailable".to_string())?;
    let hex = HEXUPPER.encode(&rnd).to_ascii_lowercase();
    zeroize_with_fence(&mut rnd);
    Ok(format!("<{hex}@{domain}>"))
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

fn decode_rfc2047_q_word(payload: &str) -> Result<Vec<u8>, String> {
    let bytes = payload.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'_' => {
                out.push(b' ');
                i += 1;
            }
            b'=' => {
                if i + 2 >= bytes.len() {
                    return Err("truncated RFC 2047 Q-encoding escape".to_string());
                }
                let hi = (bytes[i + 1] as char)
                    .to_digit(16)
                    .ok_or_else(|| "invalid RFC 2047 Q-encoding hex digit".to_string())?;
                let lo = (bytes[i + 2] as char)
                    .to_digit(16)
                    .ok_or_else(|| "invalid RFC 2047 Q-encoding hex digit".to_string())?;
                out.push(((hi << 4) | lo) as u8);
                i += 3;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    Ok(out)
}

fn validate_rfc2047_display_name(display: &str) -> Result<(), String> {
    let mut rest = display;
    let mut combined_decoded = Vec::new();
    while let Some(start) = rest.find("=?") {
        let after_start = &rest[start + 2..];
        let Some(end_rel) = after_start.find("?=") else {
            return Err("unterminated RFC 2047 encoded-word in display name".to_string());
        };
        let token = &after_start[..end_rel];
        let mut parts = token.splitn(3, '?');
        let charset = parts.next().unwrap_or("");
        let encoding = parts.next().unwrap_or("");
        let payload = parts.next().ok_or_else(|| {
            "malformed RFC 2047 encoded-word in display name".to_string()
        })?;
        if charset.is_empty() {
            return Err("empty charset in RFC 2047 encoded-word".to_string());
        }
        let decoded = if encoding.eq_ignore_ascii_case("b") {
            let mut padded = payload.to_string();
            while padded.len() % 4 != 0 {
                padded.push('=');
            }
            BASE64
                .decode(padded.as_bytes())
                .map_err(|_| "invalid base64 in RFC 2047 encoded-word".to_string())?
        } else if encoding.eq_ignore_ascii_case("q") {
            decode_rfc2047_q_word(payload)?
        } else {
            return Err("unsupported encoding in RFC 2047 encoded-word".to_string());
        };
        if decoded
            .iter()
            .any(|&b| matches!(b, b'<' | b'>' | b'@' | b'\r' | b'\n' | b'\0'))
        {
            return Err(
                "RFC 2047 display name decodes to forbidden address syntax characters".to_string(),
            );
        }
        combined_decoded.extend_from_slice(&decoded);
        rest = &after_start[end_rel + 2..];
    }
    if combined_decoded
        .iter()
        .any(|&b| matches!(b, b'<' | b'>' | b'@' | b'\r' | b'\n' | b'\0'))
    {
        return Err(
            "RFC 2047 display name decodes to forbidden address syntax characters".to_string(),
        );
    }
    Ok(())
}

/// Strictly parses a single RFC 5322 mailbox (`addr-spec` or `display-name <addr-spec>`).
/// Fails closed on multi-address lists, group syntax, comments outside quotes,
/// multiple or unbalanced angle brackets, trailing text after `>`, unquoted `@`
/// in display names, and RFC 2047 display names decoding to `<`, `>`, or `@`.
pub(crate) fn parse_strict_single_mailbox(raw: &str) -> Result<String, String> {
    if raw.bytes().any(|b| matches!(b, b'\r' | b'\n' | b'\0')) {
        return Err("mailbox contains forbidden control characters".to_string());
    }
    let s = raw.trim();
    if s.is_empty() {
        return Err("empty mailbox address".to_string());
    }

    let total_lt = s.matches('<').count();
    let total_gt = s.matches('>').count();
    if total_lt > 1 || total_gt > 1 || total_lt != total_gt {
        return Err("mailbox contains multiple or unbalanced angle brackets".to_string());
    }

    let mut in_quotes = false;
    let mut escaped = false;
    let mut lt_pos: Option<usize> = None;
    let mut gt_pos: Option<usize> = None;
    let mut saw_quote = false;

    for (idx, ch) in s.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if in_quotes {
            match ch {
                '\\' => escaped = true,
                '"' => in_quotes = false,
                _ => {}
            }
            continue;
        }
        match ch {
            '"' => {
                in_quotes = true;
                saw_quote = true;
            }
            ',' | ';' => {
                return Err("mailbox contains multiple addresses or group separator".to_string());
            }
            '(' | ')' => {
                return Err("mailbox contains forbidden RFC 5322 comment".to_string());
            }
            '<' => {
                lt_pos = Some(idx);
            }
            '>' => {
                gt_pos = Some(idx);
            }
            _ => {}
        }
    }
    if in_quotes || escaped {
        return Err("mailbox contains unclosed quoted string".to_string());
    }

    let addr = match (total_lt, lt_pos, gt_pos) {
        (1, Some(lt), Some(gt)) if lt < gt => {
            if !s[gt + 1..].trim().is_empty() {
                return Err("mailbox contains trailing text after closing angle bracket".to_string());
            }
            let display = s[..lt].trim();
            // Reject unquoted `@` in display name.
            let mut disp_in_quotes = false;
            let mut disp_escaped = false;
            for ch in display.chars() {
                if disp_escaped {
                    disp_escaped = false;
                    continue;
                }
                if disp_in_quotes {
                    match ch {
                        '\\' => disp_escaped = true,
                        '"' => disp_in_quotes = false,
                        _ => {}
                    }
                    continue;
                }
                match ch {
                    '"' => disp_in_quotes = true,
                    '@' => {
                        return Err(
                            "mailbox display name contains unquoted '@' character".to_string(),
                        );
                    }
                    _ => {}
                }
            }
            validate_rfc2047_display_name(display)?;
            s[lt + 1..gt].trim()
        }
        (0, None, None) => {
            if saw_quote || s.chars().any(char::is_whitespace) {
                return Err("bare mailbox contains quotes or whitespace".to_string());
            }
            s
        }
        _ => {
            return Err("mailbox contains malformed angle brackets".to_string());
        }
    };

    if addr.is_empty()
        || addr.len() > 320
        || addr.bytes().any(|b| {
            b <= 0x20
                || b >= 0x7f
                || matches!(b, b'<' | b'>' | b'"' | b'\\' | b';' | b',' | b'(' | b')')
        })
    {
        return Err("mailbox address contains invalid characters".to_string());
    }
    let Some((local, domain)) = addr.split_once('@') else {
        return Err("mailbox address missing '@'".to_string());
    };
    if domain.contains('@') || local.is_empty() || local.len() > 64 {
        return Err("mailbox address has invalid local-part or multiple '@'".to_string());
    }
    let clean_dom = domain.trim_end_matches('.');
    if clean_dom.is_empty()
        || clean_dom.starts_with('.')
        || clean_dom.contains("..")
        || !clean_dom
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
    {
        return Err("mailbox address has invalid domain".to_string());
    }
    Ok(addr.to_string())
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

fn dkim_header_value_matches_domain(unfolded_value: &str, target_domain: &str) -> bool {
    for tag in unfolded_value.split(';') {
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
                .eq_ignore_ascii_case(target_domain)
            {
                return true;
            }
        }
    }
    false
}

/// Strips any pre-existing (untrusted/client-supplied) `DKIM-Signature` headers
/// whose `d=` tag matches `domain`, preserving other domains' signatures and
/// the message body intact.
pub(crate) fn strip_dkim_signatures_for_domain_in_ram(
    crlf_mime: &[u8],
    domain: &str,
) -> Zeroizing<Vec<u8>> {
    let target_domain = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    if target_domain.is_empty() || crlf_mime.starts_with(b"\r\n") {
        return Zeroizing::new(crlf_mime.to_vec());
    }

    let (header_block, body_tail) = match crlf_mime.windows(4).position(|w| w == b"\r\n\r\n") {
        Some(pos) => (&crlf_mime[..pos + 2], &crlf_mime[pos + 2..]),
        None => (crlf_mime, &b""[..]),
    };

    let mut out = Zeroizing::new(Vec::with_capacity(crlf_mime.len()));
    let mut idx = 0usize;
    while idx < header_block.len() {
        let mut hdr_end = match header_block[idx..].windows(2).position(|w| w == b"\r\n") {
            Some(rel) => idx + rel + 2,
            None => header_block.len(),
        };
        while hdr_end < header_block.len() && matches!(header_block[hdr_end], b' ' | b'\t') {
            hdr_end = match header_block[hdr_end..]
                .windows(2)
                .position(|w| w == b"\r\n")
            {
                Some(rel) => hdr_end + rel + 2,
                None => header_block.len(),
            };
        }

        let raw_hdr = &header_block[idx..hdr_end];
        let mut drop_hdr = false;
        let hdr_lossy = String::from_utf8_lossy(raw_hdr);
        let unfolded = hdr_lossy
            .replace("\r\n\t", " ")
            .replace("\r\n ", " ")
            .replace("\r\n", "");
        if let Some((name, value)) = unfolded.split_once(':')
            && name.trim().eq_ignore_ascii_case("dkim-signature")
            && dkim_header_value_matches_domain(value, &target_domain)
        {
            drop_hdr = true;
        }
        if !drop_hdr {
            out.extend_from_slice(raw_hdr);
        }
        idx = hdr_end;
    }

    out.extend_from_slice(body_tail);
    out
}

#[cfg(test)]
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
        if dkim_header_value_matches_domain(value, &target_domain) {
            return true;
        }
    }
    false
}

pub(crate) fn extract_mime_multipart_boundary(content_type: &str) -> Option<(String, String)> {
    let mut parts = content_type.split(';');
    let media_type = parts.next()?.trim().to_ascii_lowercase();
    if !media_type.starts_with("multipart/") {
        return None;
    }
    for param in parts {
        let Some((k, v)) = param.split_once('=') else {
            continue;
        };
        if k.trim().eq_ignore_ascii_case("boundary") {
            let b = v.trim().trim_matches('"').trim();
            if !b.is_empty() && b.len() <= 200 {
                return Some((media_type, b.to_string()));
            }
        }
    }
    None
}

fn unfold_mime_header_value(header_block: &[u8], target_lower: &str) -> Option<String> {
    let hdr_str = std::str::from_utf8(header_block).ok()?;
    let mut current_name: Option<String> = None;
    let mut current_val = String::new();
    for raw_line in hdr_str.split('\n') {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if line.is_empty() {
            break;
        }
        if line.starts_with(' ') || line.starts_with('\t') {
            if current_name.is_some() {
                current_val.push(' ');
                current_val.push_str(line.trim());
            }
        } else {
            if let Some(ref name) = current_name
                && name.eq_ignore_ascii_case(target_lower)
            {
                return Some(current_val);
            }
            if let Some((k, v)) = line.split_once(':') {
                current_name = Some(k.trim().to_string());
                current_val = v.trim().to_string();
            } else {
                current_name = None;
                current_val.clear();
            }
        }
    }
    if let Some(ref name) = current_name
        && name.eq_ignore_ascii_case(target_lower)
    {
        return Some(current_val);
    }
    None
}

/// Scrubs EXIF/GPS metadata from base64-encoded JPEG parts inside an unsigned
/// raw RFC 5322/MIME message (`raw_base64`). Never modifies `multipart/signed`
/// subtrees so PGP/MIME and S/MIME signatures remain intact.
pub(crate) fn strip_jpeg_exif_in_raw_mime_parts(crlf_mime: &[u8]) -> Zeroizing<Vec<u8>> {
    Zeroizing::new(strip_jpeg_exif_in_mime_entity(crlf_mime, 0))
}

fn strip_jpeg_exif_in_mime_entity(entity: &[u8], depth: usize) -> Vec<u8> {
    const MAX_MIME_DEPTH: usize = 8;
    if depth >= MAX_MIME_DEPTH {
        return entity.to_vec();
    }
    let Some(sep_pos) = entity.windows(4).position(|w| w == b"\r\n\r\n") else {
        return entity.to_vec();
    };
    let header_block = &entity[..sep_pos + 2];
    let body = &entity[sep_pos + 4..];

    let content_type = unfold_mime_header_value(header_block, "content-type").unwrap_or_default();
    if let Some((media_type, boundary)) = extract_mime_multipart_boundary(&content_type) {
        if media_type == "multipart/signed" {
            return entity.to_vec();
        }
        let delim = format!("--{boundary}");
        let delim_bytes = delim.as_bytes();
        let mut out = Vec::with_capacity(entity.len());
        out.extend_from_slice(&entity[..sep_pos + 4]);

        let mut cursor = 0usize;
        let mut modified = false;
        while cursor < body.len() {
            let Some(rel_pos) = body[cursor..]
                .windows(delim_bytes.len())
                .position(|w| w == delim_bytes)
            else {
                out.extend_from_slice(&body[cursor..]);
                break;
            };
            let abs_pos = cursor + rel_pos;
            out.extend_from_slice(&body[cursor..abs_pos]);
            let after_delim = abs_pos + delim_bytes.len();
            if body.get(after_delim..after_delim + 2) == Some(b"--") {
                out.extend_from_slice(&body[abs_pos..]);
                break;
            }
            let part_start = if body.get(after_delim..after_delim + 2) == Some(b"\r\n") {
                after_delim + 2
            } else {
                out.extend_from_slice(&body[abs_pos..]);
                break;
            };
            out.extend_from_slice(&body[abs_pos..part_start]);

            // Find next boundary line (`\r\n--boundary`).
            let next_delim_marker = format!("\r\n--{boundary}");
            let next_marker_bytes = next_delim_marker.as_bytes();
            let Some(rel_end) = body[part_start..]
                .windows(next_marker_bytes.len())
                .position(|w| w == next_marker_bytes)
            else {
                let scrubbed_part = strip_jpeg_exif_in_mime_entity(&body[part_start..], depth + 1);
                if scrubbed_part != body[part_start..] {
                    modified = true;
                }
                out.extend_from_slice(&scrubbed_part);
                break;
            };
            let part_end = part_start + rel_end;
            let part_slice = &body[part_start..part_end];
            let scrubbed_part = strip_jpeg_exif_in_mime_entity(part_slice, depth + 1);
            if scrubbed_part != part_slice {
                modified = true;
            }
            out.extend_from_slice(&scrubbed_part);
            // Emit the `\r\n` preceding the next boundary; next iteration consumes `--boundary`.
            out.extend_from_slice(b"\r\n");
            cursor = part_end + 2;
        }
        return if modified { out } else { entity.to_vec() };
    }

    let cte = unfold_mime_header_value(header_block, "content-transfer-encoding")
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    if cte != "base64" {
        return entity.to_vec();
    }

    let media_type = content_type
        .split(';')
        .next()
        .unwrap_or(&content_type)
        .trim();
    let compact: Zeroizing<Vec<u8>> = Zeroizing::new(
        body.iter()
            .copied()
            .filter(|b| !b.is_ascii_whitespace())
            .collect(),
    );
    let Ok(decoded) = BASE64.decode(&compact).map(Zeroizing::new) else {
        return entity.to_vec();
    };
    let is_jpeg = media_type.eq_ignore_ascii_case("image/jpeg")
        || media_type.eq_ignore_ascii_case("image/jpg")
        || decoded.starts_with(&[0xFF, 0xD8, 0xFF]);
    if !is_jpeg {
        return entity.to_vec();
    }
    let scrubbed = Zeroizing::new(strip_jpeg_exif_in_ram(&decoded));
    if *scrubbed == *decoded {
        return entity.to_vec();
    }
    let re_encoded = Zeroizing::new(BASE64_MIME.encode(&scrubbed));
    let mut out = Vec::with_capacity(sep_pos + 4 + re_encoded.len() + 2);
    out.extend_from_slice(&entity[..sep_pos + 4]);
    out.extend_from_slice(re_encoded.as_bytes());
    if !re_encoded.ends_with("\r\n") {
        out.extend_from_slice(b"\r\n");
    }
    out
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
