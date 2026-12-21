use super::*;

pub(super) fn is_valid_domain_entry(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 253
        && s.contains('.')
        && !s.starts_with('.')
        && !s.ends_with('.')
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-')
}

pub(super) fn parse_env_blocked_domains(key: &str) -> BTreeSet<String> {
    std::env::var(key)
        .unwrap_or_default()
        .split(|c: char| c == ',' || c.is_whitespace())
        .map(|s| s.trim().trim_end_matches('.').to_ascii_lowercase())
        .filter(|s| is_valid_domain_entry(s))
        .take(256)
        .collect()
}

pub(super) fn verify_sha256_digest_header(digest_hdr: &str, body: &[u8]) -> bool {
    let expected = BASE64.encode(&Sha256::digest(body));
    let mut matched_sha256 = false;
    for part in digest_hdr.split(',') {
        let Some((algo, val)) = part.trim().split_once('=') else {
            continue;
        };
        if algo.trim().eq_ignore_ascii_case("sha-256") {
            if !bool::from(val.trim().as_bytes().ct_eq(expected.as_bytes())) {
                return false;
            }
            matched_sha256 = true;
        }
    }
    matched_sha256
}

pub(super) fn parse_http_signature_params(raw: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for part in raw.split(',') {
        if let Some((k, v)) = part.trim().split_once('=') {
            let val = v.trim().trim_matches('"').to_string();
            map.insert(k.trim().to_string(), val);
        }
    }
    map
}

pub(super) fn build_http_signing_string(
    headers_list: &[&str],
    req: &HttpRequest,
    host: &str,
    date: &str,
    digest: &str,
) -> String {
    let target = if req.query.is_empty() {
        req.path.clone()
    } else {
        format!("{}?{}", req.path, req.query)
    };
    headers_list
        .iter()
        .map(|h| match h.to_ascii_lowercase().as_str() {
            "(request-target)" => format!(
                "(request-target): {} {}",
                req.method.to_ascii_lowercase(),
                target
            ),
            "host" => format!("host: {host}"),
            "date" => format!("date: {date}"),
            "digest" => format!("digest: {digest}"),
            other => format!("{other}: {}", req.header(other).unwrap_or("")),
        })
        .collect::<Vec<_>>()
        .join("\n")
}

pub(super) fn parse_remote_actor_document_key(
    doc: &serde_json::Value,
    actor_url: &str,
    key_id: &str,
) -> Result<CachedActorKey, String> {
    let Some(doc_id) = doc["id"].as_str() else {
        return Err("remote actor document missing id".to_string());
    };
    if doc_id.trim_end_matches('/') != actor_url.trim_end_matches('/') {
        return Err("remote actor document id does not match keyId actor URI".to_string());
    }
    let Some(pk_id) = doc["publicKey"]["id"].as_str() else {
        return Err("remote actor document missing publicKey.id".to_string());
    };
    if pk_id != key_id {
        return Err("remote actor publicKey.id does not match Signature keyId".to_string());
    }
    let Some(pk_owner) = doc["publicKey"]["owner"].as_str() else {
        return Err("remote actor document missing publicKey.owner".to_string());
    };
    if pk_owner.trim_end_matches('/') != actor_url.trim_end_matches('/') {
        return Err("remote actor publicKey.owner does not match actor URI".to_string());
    }

    if let Some(pem) = doc["publicKey"]["publicKeyPem"].as_str() {
        Ok(CachedActorKey::RsaPem(pem.to_string()))
    } else if let Some(mb) = doc["publicKey"]["publicKeyMultibase"].as_str() {
        let raw = if let Some(rest) = mb.strip_prefix('z') {
            decode_base58btc(rest).map_err(|_| "invalid base58btc publicKeyMultibase".to_string())?
        } else if let Some(rest) = mb.strip_prefix('u') {
            BASE64URL_NOPAD
                .decode(rest.as_bytes())
                .map_err(|_| "invalid base64url publicKeyMultibase".to_string())?
        } else {
            return Err("unsupported publicKeyMultibase prefix".to_string());
        };
        let key_bytes: [u8; 32] = if raw.len() == 34 && raw[0] == 0xed && raw[1] == 0x01 {
            raw[2..34].try_into().unwrap()
        } else if raw.len() == 32 {
            raw.try_into().unwrap()
        } else {
            return Err("unsupported or invalid Ed25519 multibase key length".to_string());
        };
        VerifyingKey::from_bytes(&key_bytes)
            .map_err(|_| "invalid Ed25519 key in publicKeyMultibase".to_string())?;
        Ok(CachedActorKey::Ed25519B64Url(
            BASE64URL_NOPAD.encode(&key_bytes),
        ))
    } else {
        Err("remote actor has no supported publicKey".to_string())
    }
}

pub(super) fn extract_host_from_https(uri: &str) -> Option<String> {
    let rest = uri.strip_prefix("https://")?;
    let host_port = rest.split('/').next()?;
    let host = host_port
        .split(':')
        .next()?
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if host.is_empty() { None } else { Some(host) }
}

pub(super) fn sanitize_handle(raw: &str) -> String {
    let clean: String = raw
        .trim()
        .to_ascii_lowercase()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
        .take(32)
        .collect();
    if clean.is_empty() {
        "me".to_string()
    } else {
        clean
    }
}

pub(super) fn sanitize_atproto_label(raw: &str) -> Option<String> {
    let clean: String = raw
        .trim()
        .to_ascii_lowercase()
        .chars()
        .map(|c| if c == '_' { '-' } else { c })
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
        .take(63)
        .collect();
    let trimmed = clean.trim_matches('-');
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

pub(super) fn format_rfc7468_spki_pem(raw_pem: &str) -> String {
    let b64: String = raw_pem
        .lines()
        .filter(|l| !l.starts_with("-----"))
        .map(str::trim)
        .collect();
    let wrapped = b64
        .as_bytes()
        .chunks(64)
        .map(|c| std::str::from_utf8(c).unwrap_or(""))
        .collect::<Vec<_>>()
        .join("\n");
    format!("-----BEGIN PUBLIC KEY-----\n{wrapped}\n-----END PUBLIC KEY-----\n")
}

pub(super) fn decode_rsa_public_pem(pem: &str) -> Result<RsaPublicKey, String> {
    let b64: String = pem
        .lines()
        .filter(|l| !l.starts_with("-----"))
        .flat_map(|l| l.chars())
        .filter(|c| !c.is_whitespace())
        .collect();
    let der = BASE64
        .decode(b64.as_bytes())
        .map_err(|_| "invalid RSA PEM base64".to_string())?;
    RsaPublicKey::from_public_key_der(&der).map_err(|e| format!("invalid RSA SPKI DER: {e}"))
}

pub(super) fn sanitize_attachments(attachments: Vec<PostAttachment>) -> Vec<PostAttachment> {
    attachments
        .into_iter()
        .take(4)
        .filter_map(|a| {
            let url = a.url.trim().to_string();
            if url.starts_with("https://") && url.len() <= 1024 {
                let media_type = a.media_type.trim();
                let clean_mime = if media_type.starts_with("image/")
                    || media_type.starts_with("video/")
                    || media_type.starts_with("audio/")
                {
                    media_type.chars().take(64).collect()
                } else {
                    "image/jpeg".to_string()
                };
                Some(PostAttachment {
                    url,
                    media_type: clean_mime,
                    alt: a.alt.trim().chars().take(500).collect(),
                })
            } else {
                None
            }
        })
        .collect()
}
