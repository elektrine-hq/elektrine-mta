use super::*;

pub(crate) fn zeroize_json_value(val: &mut JsonValue) {
    match val {
        JsonValue::String(s) => zeroize_with_fence(s),
        JsonValue::Array(arr) => {
            for item in arr.iter_mut() {
                zeroize_json_value(item);
            }
            arr.clear();
        }
        JsonValue::Object(map) => zeroize_json_map(map),
        _ => {}
    }
}

pub(crate) fn zeroize_json_map(map: &mut JsonMap<String, JsonValue>) {
    let owned = std::mem::take(map);
    for (mut k, mut v) in owned {
        zeroize_with_fence(&mut k);
        zeroize_json_value(&mut v);
    }
}

pub(crate) fn pad_v2_payload_json_bytes(
    mut map: JsonMap<String, JsonValue>,
    kind: &str,
) -> Result<Zeroizing<Vec<u8>>, AirlockError> {
    let base_elektrine = json!({
        "purpose": "elektrine-private-mailbox",
        "version": 2,
        "kind": kind,
    });
    map.insert("elektrine".into(), base_elektrine);

    let initial_res =
        serde_json::to_vec(&map).map_err(|e| AirlockError::Io(io::Error::other(e.to_string())));
    let mut initial_bytes = match initial_res {
        Ok(b) => Zeroizing::new(b),
        Err(err) => {
            zeroize_json_map(&mut map);
            return Err(err);
        }
    };
    let initial_len = initial_bytes.len();
    zeroize_with_fence(&mut *initial_bytes);

    let target_len = padme_length(initial_len, 512);
    let mut diff = target_len - initial_len;
    if diff < 9 {
        let next_target = padme_length(initial_len + 9, 512);
        diff = next_target - initial_len;
    }
    let pad_chars = diff - 9;
    let pad_str = " ".repeat(pad_chars);

    map.insert(
        "elektrine".into(),
        json!({
            "purpose": "elektrine-private-mailbox",
            "version": 2,
            "kind": kind,
            "pad": pad_str,
        }),
    );

    let out_res = serde_json::to_vec(&map)
        .map(Zeroizing::new)
        .map_err(|e| AirlockError::Io(io::Error::other(e.to_string())));
    zeroize_json_map(&mut map);
    out_res
}

pub(crate) fn seal_json_map_for_edge(
    map: JsonMap<String, JsonValue>,
    kind: &str,
    edge_seal: &EdgeSealConfig,
) -> Result<(JsonValue, usize), AirlockError> {
    match edge_seal {
        EdgeSealConfig::HybridPqV4 {
            epoch,
            x25519_pub,
            mlkem768_ek,
            ..
        } => {
            let mut inner = map;
            inner.insert(
                "elektrine".into(),
                json!({
                    "purpose": "elektrine-private-mailbox",
                    "version": 4,
                    "kind": kind,
                }),
            );
            let ser_res = serde_json::to_vec(&inner)
                .map_err(|e| AirlockError::Io(io::Error::other(e.to_string())));
            zeroize_json_map(&mut inner);
            let mut payload_bytes = Zeroizing::new(ser_res?);
            let floor = if kind == "preview" {
                HEADER_BLOB_LEN
            } else {
                BODY_BLOB_LEN
            };
            let sealed_res = seal_mailbox_hybrid_v4_blob(
                *epoch,
                x25519_pub,
                mlkem768_ek,
                &payload_bytes,
                kind,
                floor,
            );
            zeroize_with_fence(&mut *payload_bytes);
            let sealed = sealed_res.map_err(|e| {
                AirlockError::Io(io::Error::other(format!("hybrid v4 edge seal failed: {e}")))
            })?;
            let blob_len = sealed.blob.len();
            let env = json!({
                "version": 4,
                "format": "hybrid_x25519_mlkem768_xchacha20",
                "kind": kind,
                "aad_context": {
                    "kind": kind,
                    "purpose": "elektrine-private-mailbox",
                    "suite": "hybrid_x25519_mlkem768_xchacha20",
                    "version": 4
                },
                "epk_x25519": BASE64.encode(&sealed.epk_x25519),
                "ct_mlkem768": BASE64.encode(&sealed.ct_mlkem768),
                "nonce": BASE64.encode(&sealed.nonce),
                "tag": BASE64.encode(&sealed.tag),
                "ctx_tag": BASE64.encode(&sealed.ctx_tag),
                "blob": BASE64.encode(&sealed.blob),
            });
            Ok((env, blob_len))
        }
        EdgeSealConfig::RsaOaepV2 { rsa_spki_pem, .. } => {
            let mut map = map;
            let rsa_pk = match parse_rsa_public_key_pem(rsa_spki_pem) {
                Ok(pk) => pk,
                Err(e) => {
                    zeroize_json_map(&mut map);
                    return Err(AirlockError::Io(io::Error::other(format!(
                        "invalid RSA SPKI PEM: {e}"
                    ))));
                }
            };
            let mut padded = pad_v2_payload_json_bytes(map, kind)?;
            let caller_aad = format!(
                "{{\"content_algorithm\":\"AES-256-GCM\",\"key_algorithm\":\"RSA-OAEP-SHA256\",\"kind\":\"{kind}\",\"purpose\":\"elektrine-private-mailbox\",\"version\":2}}"
            );
            let sealed_res = seal_mailbox_rsa_v2(&rsa_pk, &padded, caller_aad.as_bytes());
            zeroize_with_fence(&mut *padded);
            let sealed = sealed_res.map_err(|e| {
                AirlockError::Io(io::Error::other(format!("rsa v2 edge seal failed: {e}")))
            })?;
            let ct_len = sealed.ciphertext.len();
            let env = json!({
                "version": 2,
                "content_algorithm": "AES-256-GCM",
                "key_algorithm": "RSA-OAEP-SHA256",
                "aad_context": {
                    "content_algorithm": "AES-256-GCM",
                    "key_algorithm": "RSA-OAEP-SHA256",
                    "kind": kind,
                    "purpose": "elektrine-private-mailbox",
                    "version": 2
                },
                "encrypted_key": BASE64.encode(&sealed.encrypted_key),
                "iv": BASE64.encode(&sealed.iv),
                "tag": BASE64.encode(&sealed.tag),
                "ciphertext": BASE64.encode(&sealed.ciphertext),
            });
            Ok((env, ct_len))
        }
    }
}

pub(crate) struct EdgeSealedWebhookParts {
    pub(crate) client_encrypted_payload: JsonValue,
    pub(crate) client_encrypted_preview: JsonValue,
    pub(crate) attachments: JsonMap<String, JsonValue>,
}

pub(crate) fn seal_parsed_mime_for_recipient_inner(
    edge_seal: &EdgeSealConfig,
    parsed: &ParsedInboundMime,
    mail_from: &str,
    rcpt: &str,
    raw_source_b64: &str,
    franking_stamp: Option<&JsonValue>,
    raw_already_scrubbed: bool,
) -> Result<EdgeSealedWebhookParts, AirlockError> {
    let from_str = parsed.from.as_deref().unwrap_or(mail_from);
    let to_str = parsed.to.as_deref().unwrap_or(rcpt);
    let subject_str = parsed.subject.as_deref().unwrap_or("");
    let header_date = parsed
        .headers_map
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("date"))
        .and_then(|(_, v)| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let received_at = crate::attestation::format_utc_iso8601(SystemTime::now());

    let mut att_list = Vec::with_capacity(parsed.attachments.len());
    let mut sealed_attachments = JsonMap::new();

    for (idx, att) in parsed.attachments.iter().enumerate() {
        let att_id = format!("attachment_{idx}");
        att_list.push(json!({
            "id": att_id,
            "filename": att.filename,
            "content_type": att.content_type,
            "size": att.size,
        }));

        let mut att_inner = JsonMap::new();
        att_inner.insert("filename".into(), JsonValue::String(att.filename.clone()));
        att_inner.insert(
            "content_type".into(),
            JsonValue::String(att.content_type.clone()),
        );
        att_inner.insert("size".into(), json!(att.size));
        att_inner.insert(
            "disposition".into(),
            JsonValue::String(if att.disposition.is_empty() {
                "attachment".into()
            } else {
                att.disposition.clone()
            }),
        );
        if let Some(ref cid) = att.content_id {
            att_inner.insert("content_id".into(), JsonValue::String(cid.clone()));
        }
        att_inner.insert("data".into(), JsonValue::String(att.data.clone()));
        att_inner.insert("encoding".into(), JsonValue::String("base64".into()));

        let (att_env, outer_size) = seal_json_map_for_edge(att_inner, "attachment", edge_seal)?;
        sealed_attachments.insert(
            att_id,
            json!({
                "filename": "Encrypted attachment",
                "content_type": "application/octet-stream",
                "size": outer_size,
                "private_encrypted": true,
                "private_encrypted_payload": att_env,
            }),
        );
    }

    let mut msg_map = JsonMap::new();
    msg_map.insert("from".into(), JsonValue::String(from_str.to_string()));
    msg_map.insert(
        "reply_to".into(),
        parsed
            .reply_to
            .as_ref()
            .map(|s| JsonValue::String(s.clone()))
            .unwrap_or(JsonValue::Null),
    );
    msg_map.insert("to".into(), JsonValue::String(to_str.to_string()));
    msg_map.insert(
        "cc".into(),
        parsed
            .cc
            .as_ref()
            .map(|s| JsonValue::String(s.clone()))
            .unwrap_or(JsonValue::Null),
    );
    msg_map.insert("bcc".into(), JsonValue::Null);
    msg_map.insert("subject".into(), JsonValue::String(subject_str.to_string()));
    msg_map.insert("received_at".into(), JsonValue::String(received_at.clone()));
    if let Some(d) = header_date {
        msg_map.insert("date".into(), JsonValue::String(d.to_string()));
    }
    msg_map.insert(
        "text_body".into(),
        parsed
            .text_body
            .as_ref()
            .map(|s| JsonValue::String((**s).clone()))
            .unwrap_or(JsonValue::Null),
    );
    msg_map.insert(
        "html_body".into(),
        parsed
            .html_body
            .as_ref()
            .map(|s| JsonValue::String((**s).clone()))
            .unwrap_or(JsonValue::Null),
    );
    msg_map.insert(
        "message_id".into(),
        parsed
            .message_id
            .as_ref()
            .map(|s| JsonValue::String(s.clone()))
            .unwrap_or(JsonValue::Null),
    );
    msg_map.insert(
        "in_reply_to".into(),
        parsed
            .in_reply_to
            .as_ref()
            .map(|s| JsonValue::String(s.clone()))
            .unwrap_or(JsonValue::Null),
    );
    msg_map.insert(
        "references".into(),
        parsed
            .references
            .as_ref()
            .map(|s| JsonValue::String(s.clone()))
            .unwrap_or(JsonValue::Null),
    );
    if raw_already_scrubbed {
        msg_map.insert(
            "raw_source_base64".into(),
            JsonValue::String(raw_source_b64.to_string()),
        );
    } else {
        let sanitized_raw_source_b64 = strip_ip_headers_from_raw_source_b64(raw_source_b64);
        msg_map.insert(
            "raw_source_base64".into(),
            JsonValue::String((*sanitized_raw_source_b64).clone()),
        );
    }
    msg_map.insert("attachments".into(), JsonValue::Array(att_list));
    if let Some(fs) = franking_stamp {
        msg_map.insert("franking_stamp".into(), fs.clone());
    }

    let (client_encrypted_payload, _) = seal_json_map_for_edge(msg_map, "message", edge_seal)?;

    let mut preview_map = JsonMap::new();
    preview_map.insert("from".into(), JsonValue::String(from_str.to_string()));
    preview_map.insert("to".into(), JsonValue::String(to_str.to_string()));
    preview_map.insert("subject".into(), JsonValue::String(subject_str.to_string()));
    preview_map.insert("snippet".into(), JsonValue::String(parsed.snippet.clone()));
    preview_map.insert("received_at".into(), JsonValue::String(received_at));
    if let Some(d) = header_date {
        preview_map.insert("date".into(), JsonValue::String(d.to_string()));
    }
    preview_map.insert(
        "message_id".into(),
        parsed
            .message_id
            .as_ref()
            .map(|s| JsonValue::String(s.clone()))
            .unwrap_or(JsonValue::Null),
    );
    preview_map.insert(
        "in_reply_to".into(),
        parsed
            .in_reply_to
            .as_ref()
            .map(|s| JsonValue::String(s.clone()))
            .unwrap_or(JsonValue::Null),
    );
    preview_map.insert(
        "references".into(),
        truncate_references_utf8(parsed.references.as_deref())
            .map(JsonValue::String)
            .unwrap_or(JsonValue::Null),
    );

    let (client_encrypted_preview, _) = seal_json_map_for_edge(preview_map, "preview", edge_seal)?;

    Ok(EdgeSealedWebhookParts {
        client_encrypted_payload,
        client_encrypted_preview,
        attachments: sealed_attachments,
    })
}

pub(crate) fn strip_ip_headers_from_raw_bytes(raw_bytes: &[u8]) -> Zeroizing<Vec<u8>> {
    if raw_bytes.starts_with(b"\r\n") || raw_bytes.starts_with(b"\n") {
        return Zeroizing::new(raw_bytes.to_vec());
    }

    let split_opt = raw_bytes
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|p| (p + 2, p + 2))
        .or_else(|| {
            raw_bytes
                .windows(2)
                .position(|w| w == b"\n\n")
                .map(|p| (p + 1, p + 1))
        });
    let (hdr_end, body_start) = match split_opt {
        Some(pair) => pair,
        None => (raw_bytes.len(), raw_bytes.len()),
    };

    let header_block = &raw_bytes[..hdr_end];
    let mut scrubbed = Zeroizing::new(Vec::with_capacity(raw_bytes.len()));
    let mut dropping_current = false;
    let mut idx = 0usize;

    while idx < header_block.len() {
        let line_end = match header_block[idx..].iter().position(|&b| b == b'\n') {
            Some(rel) => idx + rel + 1,
            None => header_block.len(),
        };
        let line_full = &header_block[idx..line_end];
        let line_trimmed_eol = line_full
            .strip_suffix(b"\r\n")
            .or_else(|| line_full.strip_suffix(b"\n"))
            .unwrap_or(line_full);

        let is_continuation = matches!(line_trimmed_eol.first(), Some(b' ' | b'\t'));
        if !is_continuation {
            dropping_current =
                if let Some(colon_pos) = line_trimmed_eol.iter().position(|&b| b == b':') {
                    let name = std::str::from_utf8(&line_trimmed_eol[..colon_pos])
                        .unwrap_or("")
                        .trim();
                    name.eq_ignore_ascii_case("x-originating-ip")
                        || name.eq_ignore_ascii_case("x-forwarded-for")
                        || name.eq_ignore_ascii_case("x-real-ip")
                        || name.eq_ignore_ascii_case("x-client-ip")
                } else {
                    false
                };
        }
        if !dropping_current {
            scrubbed.extend_from_slice(line_full);
        }
        idx = line_end;
    }
    scrubbed.extend_from_slice(&raw_bytes[body_start..]);
    scrubbed
}

pub(crate) fn strip_ip_headers_from_raw_source_b64(raw_source_b64: &str) -> Zeroizing<String> {
    let Ok(decoded) = BASE64.decode(raw_source_b64.trim().as_bytes()) else {
        return Zeroizing::new(raw_source_b64.to_string());
    };
    let mut raw_bytes = Zeroizing::new(decoded);
    let mut scrubbed = strip_ip_headers_from_raw_bytes(&raw_bytes);
    let encoded = Zeroizing::new(BASE64.encode(&scrubbed));
    zeroize_with_fence(&mut *scrubbed);
    zeroize_with_fence(&mut *raw_bytes);
    encoded
}

pub(crate) fn domains_align_relaxed(candidate_domain: &str, header_or_target_domain: &str) -> bool {
    let cand = candidate_domain
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    let target = header_or_target_domain
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if cand.is_empty() || target.is_empty() {
        return false;
    }
    if cand == target {
        return true;
    }
    cand.strip_suffix(&target)
        .is_some_and(|prefix| prefix.ends_with('.'))
}

fn collect_hosted_domains_from_candidate(
    candidate: &str,
    hosted_domains: &HashSet<String>,
    matched: &mut HashSet<String>,
) {
    if let Ok(strict) = extract_strict_raw_addr_spec(candidate)
        && let Some((_, dom)) = strict.rsplit_once('@')
    {
        let clean = dom.trim().trim_end_matches('.').to_ascii_lowercase();
        if hosted_domains.contains(&clean) {
            matched.insert(clean);
        }
    }
    for token in candidate
        .split(|c: char| c.is_whitespace() || matches!(c, '<' | '>' | ',' | ';' | '"' | '(' | ')'))
    {
        if let Some((_, dom)) = token.rsplit_once('@') {
            let clean = dom.trim().trim_end_matches('.').to_ascii_lowercase();
            if !clean.is_empty() && hosted_domains.contains(&clean) {
                matched.insert(clean);
            }
        }
    }
}

pub(crate) fn collect_matched_hosted_domains(
    all_from_headers: &[String],
    decoded_from: Option<&str>,
    hosted_domains: &HashSet<String>,
) -> HashSet<String> {
    let mut matched = HashSet::new();
    if hosted_domains.is_empty() {
        return matched;
    }
    for raw in all_from_headers {
        collect_hosted_domains_from_candidate(raw, hosted_domains, &mut matched);
        if raw.contains("=?") && raw.contains("?=") {
            let fully_decoded = crate::auth_headers::decode_rfc2047_header(raw);
            collect_hosted_domains_from_candidate(&fully_decoded, hosted_domains, &mut matched);
        }
    }
    if let Some(decoded) = decoded_from {
        collect_hosted_domains_from_candidate(decoded, hosted_domains, &mut matched);
    }
    matched
}

pub(crate) fn extract_clean_domain_from_addr(addr: &str) -> Option<String> {
    let trimmed = addr.trim().trim_start_matches('<').trim_end_matches('>');
    let (_, dom) = trimmed.rsplit_once('@')?;
    let clean = dom.trim().trim_end_matches('.').to_ascii_lowercase();
    if clean.is_empty() || clean.chars().any(|c| c.is_whitespace()) {
        None
    } else {
        Some(clean)
    }
}

pub(crate) fn compute_from_domain_local_unauthenticated(
    auth_user_empty: bool,
    parsed: &ParsedInboundMime,
    mail_from: &str,
    hosted_domains: &HashSet<String>,
    filter: &FilterVerdict,
) -> bool {
    if !auth_user_empty || hosted_domains.is_empty() {
        return false;
    }

    if parsed
        .all_from_headers
        .iter()
        .any(|raw| crate::auth_headers::has_rfc2047_outside_display_name(raw))
    {
        return true;
    }

    let spf_passed = filter
        .spf
        .as_deref()
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("pass"));
    let dkim_passed = filter
        .dkim
        .as_deref()
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("pass"));
    let dmarc_passed = filter
        .dmarc
        .as_deref()
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("pass"));

    let mf_dom_opt = extract_clean_domain_from_addr(mail_from);
    let header_hosted_matches = collect_matched_hosted_domains(
        &parsed.all_from_headers,
        parsed.from.as_deref(),
        hosted_domains,
    );
    let mail_from_hosted = mf_dom_opt
        .as_ref()
        .is_some_and(|d| hosted_domains.contains(d));

    if header_hosted_matches.is_empty() && !mail_from_hosted {
        return false;
    }

    let strict_single_header_dom =
        if !parsed.has_multiple_from_headers && parsed.all_from_headers.len() == 1 {
            let raw_dom = extract_strict_raw_addr_spec(&parsed.all_from_headers[0])
                .ok()
                .and_then(|addr| extract_clean_domain_from_addr(&addr));
            let decoded_dom = parsed
                .from
                .as_deref()
                .and_then(|d| extract_strict_raw_addr_spec(d).ok())
                .and_then(|addr| extract_clean_domain_from_addr(&addr));
            match (raw_dom, decoded_dom) {
                (Some(r), Some(d)) if r == d => Some(r),
                _ => None,
            }
        } else {
            None
        };

    if !header_hosted_matches.is_empty() {
        let Some(ref hdom) = strict_single_header_dom else {
            return true;
        };
        if header_hosted_matches.len() != 1 || !header_hosted_matches.contains(hdom) {
            return true;
        }
        let aligned_spf = spf_passed
            && mf_dom_opt
                .as_deref()
                .is_some_and(|mf_dom| domains_align_relaxed(mf_dom, hdom));
        let aligned_dkim = dkim_passed
            && filter
                .dkim_domains
                .iter()
                .any(|dd| domains_align_relaxed(dd, hdom));
        if !(dmarc_passed || aligned_spf || aligned_dkim) {
            return true;
        }
    }

    if mail_from_hosted && let Some(ref mf_dom) = mf_dom_opt {
        let aligned_dkim_for_mf = dkim_passed
            && filter
                .dkim_domains
                .iter()
                .any(|dd| domains_align_relaxed(dd, mf_dom));
        let aligned_dmarc_for_mf = dmarc_passed
            && strict_single_header_dom
                .as_deref()
                .is_some_and(|hdom| domains_align_relaxed(hdom, mf_dom));
        if !(spf_passed || aligned_dkim_for_mf || aligned_dmarc_for_mf) {
            return true;
        }
    }

    false
}
