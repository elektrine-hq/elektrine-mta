use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{Ordering, compiler_fence};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use data_encoding::BASE64;
use elektrine_core::{
    OUTBOUND_XWING_SEAL_KEY_ALG, OutboundEphemeralSealKey, OutboundSealedRecipientBytes,
    OutboundXWingSealedRecipientBytes, XWING_CIPHERTEXT_LEN, zeroize_with_fence,
};
use serde_json::Value as JsonValue;
use zeroize::Zeroizing;

use crate::tls_dane::DispatcherError;

use super::{
    DEFAULT_STEALTH_WINDOW_MS, DOMAIN_DELIVERY_DEADLINE, DeferredItemMeta, EncryptedDeferredMime,
    HttpRamDeferralRing, MAX_RECIPIENTS_PER_REQUEST, PhoenixOutboundServer, SendApiRequest,
    build_structured_mime_with_date_override, collect_unique_recipients,
    compute_stealth_release_plan, decode_fixed_b64, extract_email_domain, extract_header_value,
    format_post_hold_quantized_utc_date, format_quantized_utc_date_secs,
    format_sanitized_delivery_warning, generate_msg_id, normalize_crlf_in_ram,
    parse_strict_single_mailbox, replace_or_insert_date_header_in_ram,
    strip_dkim_signatures_for_domain_in_ram, strip_jpeg_exif_in_raw_mime_parts,
    strip_privacy_leaking_client_headers_in_ram,
};

pub const MAX_OUTBOUND_MIN_DELAY_MS: u64 = 300_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SendDispatchOutcome {
    Delivered {
        message_id: String,
        content_sha256: Option<String>,
    },
    DeferredInRam {
        message_id: String,
        content_sha256: Option<String>,
        stealth_window_ms: Option<u64>,
    },
}

#[derive(Debug)]
pub enum SendHttpError {
    KeyRotated410,
    Status(u16, String),
}

pub(crate) fn unseal_sealed_envelope_json_with_keys(
    seal_keys: &[Arc<OutboundEphemeralSealKey>],
    env_val: &JsonValue,
) -> Result<Zeroizing<Vec<u8>>, SendHttpError> {
    let mut saw_rotated = false;
    for key in seal_keys {
        match unseal_sealed_envelope_json_with_key(key, env_val) {
            Ok(plain) => return Ok(plain),
            Err(SendHttpError::KeyRotated410) => {
                saw_rotated = true;
            }
            Err(other) => return Err(other),
        }
    }
    if saw_rotated {
        Err(SendHttpError::KeyRotated410)
    } else {
        Err(SendHttpError::Status(
            500,
            "no outbound seal keys available".into(),
        ))
    }
}

pub(crate) fn unseal_sealed_envelope_json_with_key(
    seal_key: &OutboundEphemeralSealKey,
    env_val: &JsonValue,
) -> Result<Zeroizing<Vec<u8>>, SendHttpError> {
    let obj = env_val.as_object().ok_or_else(|| {
        SendHttpError::Status(400, "sealed_envelope must be a JSON object".into())
    })?;
    let version = obj.get("version").and_then(JsonValue::as_u64).unwrap_or(0);
    let algorithm = obj
        .get("algorithm")
        .and_then(JsonValue::as_str)
        .unwrap_or("");
    let is_xwing_v2 = version == 2 && algorithm == OUTBOUND_XWING_SEAL_KEY_ALG;
    let is_x25519_v1 = version == 1 && algorithm == "X25519-XChaCha20-Poly1305";
    if !is_xwing_v2 && !is_x25519_v1 {
        return Err(SendHttpError::Status(
            400,
            "unsupported sealed_envelope version or algorithm".into(),
        ));
    }

    let recipients = obj
        .get("recipients")
        .and_then(JsonValue::as_array)
        .ok_or_else(|| {
            SendHttpError::Status(400, "sealed_envelope missing recipients array".into())
        })?;

    let matching = recipients.iter().find(|r| {
        r.get("key_id")
            .and_then(JsonValue::as_str)
            .is_some_and(|kid| kid == seal_key.key_id())
    });
    let Some(rcpt_entry) = matching else {
        return Err(SendHttpError::KeyRotated410);
    };

    let wrap_nonce = decode_fixed_b64::<24>(rcpt_entry, "nonce")?;
    let wrap_ct = decode_fixed_b64::<32>(rcpt_entry, "ciphertext")?;
    let wrap_tag = decode_fixed_b64::<16>(rcpt_entry, "tag")?;

    let payload_nonce = decode_fixed_b64::<24>(env_val, "payload_nonce")?;
    let payload_ct_str = obj
        .get("ciphertext")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| SendHttpError::Status(400, "sealed_envelope missing ciphertext".into()))?;
    let payload_ct = BASE64
        .decode(payload_ct_str.trim().as_bytes())
        .map_err(|_| {
            SendHttpError::Status(400, "invalid base64 sealed_envelope ciphertext".into())
        })?;
    let payload_tag = decode_fixed_b64::<16>(env_val, "tag")?;

    if is_xwing_v2 {
        let ct_xwing = decode_fixed_b64::<XWING_CIPHERTEXT_LEN>(rcpt_entry, "ct_xwing")?;
        let rcpt_bytes = OutboundXWingSealedRecipientBytes {
            key_id: seal_key.key_id().to_string(),
            ct_xwing,
            nonce: wrap_nonce,
            ciphertext: wrap_ct,
            tag: wrap_tag,
        };
        seal_key
            .unseal_xwing_payload(&rcpt_bytes, &payload_nonce, &payload_ct, &payload_tag)
            .map_err(|e| {
                SendHttpError::Status(400, format!("sealed_envelope decryption failed: {e}"))
            })
    } else {
        let epk = decode_fixed_b64::<32>(rcpt_entry, "epk_x25519")?;
        let rcpt_bytes = OutboundSealedRecipientBytes {
            key_id: seal_key.key_id().to_string(),
            epk_x25519: epk,
            nonce: wrap_nonce,
            ciphertext: wrap_ct,
            tag: wrap_tag,
        };

        seal_key
            .unseal_payload(&rcpt_bytes, &payload_nonce, &payload_ct, &payload_tag)
            .map_err(|e| {
                SendHttpError::Status(400, format!("sealed_envelope decryption failed: {e}"))
            })
    }
}

impl PhoenixOutboundServer {
    pub async fn handle_send_or_sealed_request(
        &self,
        body_bytes: Zeroizing<Vec<u8>>,
    ) -> Result<SendDispatchOutcome, SendHttpError> {
        self.handle_send_or_sealed_request_with_permit(body_bytes, None)
            .await
    }

    pub(crate) async fn handle_send_or_sealed_request_with_permit(
        &self,
        mut body_bytes: Zeroizing<Vec<u8>>,
        body_budget_permit: Option<tokio::sync::OwnedSemaphorePermit>,
    ) -> Result<SendDispatchOutcome, SendHttpError> {
        let parsed_val: JsonValue = serde_json::from_slice(&body_bytes)
            .map_err(|e| SendHttpError::Status(400, format!("invalid send JSON payload: {e}")))?;

        let max_recipients_binding = match parse_outer_max_recipients(&parsed_val) {
            Ok(bound) => bound,
            Err(err) => {
                zeroize_with_fence(&mut *body_bytes);
                return Err(err);
            }
        };

        if let Some(env_val) = parsed_val.get("sealed_envelope").filter(|v| !v.is_null()) {
            let content_sha256 = crate::attestation::canonical_sealed_envelope_digest_hex(env_val);
            if let Some(ref digest_hex) = content_sha256 {
                let cache = self
                    .sealed_envelope_replay_cache
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                if cache.0.contains(digest_hex) {
                    zeroize_with_fence(&mut *body_bytes);
                    return Err(SendHttpError::Status(
                        409,
                        "replayed sealed_envelope rejected".into(),
                    ));
                }
            }
            zeroize_with_fence(&mut *body_bytes);
            drop(body_bytes);
            let expected_sender_binding = match parsed_val
                .get("expected_sender")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                Some(raw) => Some(parse_strict_single_mailbox(raw).map_err(|e| {
                    SendHttpError::Status(400, format!("invalid outer expected_sender: {e}"))
                })?),
                None => None,
            };
            let expected_sender_sha256_binding = parsed_val
                .get("expected_sender_sha256")
                .and_then(|v| v.as_str())
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()));
            let expected_sender_salt_binding = parsed_val
                .get("expected_sender_salt")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            let expected_domain_binding = parsed_val
                .get("expected_domain")
                .and_then(|v| v.as_str())
                .map(|s| s.trim().trim_end_matches('.').to_ascii_lowercase())
                .filter(|s| !s.is_empty())
                .or_else(|| {
                    expected_sender_binding
                        .as_deref()
                        .and_then(extract_email_domain)
                });
            let env_owned = env_val.clone();
            drop(parsed_val);
            let seal_keys = self.seal_key_candidates();
            let inner_plain = tokio::task::spawn_blocking(move || {
                unseal_sealed_envelope_json_with_keys(&seal_keys, &env_owned)
            })
            .await
            .map_err(|e| {
                SendHttpError::Status(500, format!("sealed_envelope join error: {e}"))
            })??;
            // Insert into the replay cache ONLY AFTER AEAD authentication succeeds so
            // malformed envelopes can never flush legitimate digests out of the cache.
            if let Some(ref digest_hex) = content_sha256 {
                let mut cache = self
                    .sealed_envelope_replay_cache
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                if !cache.0.insert(digest_hex.clone()) {
                    return Err(SendHttpError::Status(
                        409,
                        "replayed sealed_envelope rejected".into(),
                    ));
                }
                const MAX_SEALED_REPLAY_ENTRIES: usize = 65_536;
                if cache.1.len() >= MAX_SEALED_REPLAY_ENTRIES
                    && let Some(evicted) = cache.1.pop_front()
                {
                    cache.0.remove(&evicted);
                }
                cache.1.push_back(digest_hex.clone());
            }
            return self
                .handle_send_payload_outcome_inner_bound(
                    inner_plain,
                    body_budget_permit,
                    self.http_send_delivery_deadline,
                    content_sha256,
                    expected_sender_binding.as_deref(),
                    expected_sender_sha256_binding.as_deref(),
                    expected_sender_salt_binding.as_deref(),
                    expected_domain_binding.as_deref(),
                    max_recipients_binding,
                )
                .await
                .map_err(|(code, msg)| SendHttpError::Status(code, msg));
        }

        let content_sha256 = Some(crate::attestation::canonical_send_body_digest_hex(
            &body_bytes,
        ));
        drop(parsed_val);
        self.handle_send_payload_outcome_inner_bound(
            body_bytes,
            body_budget_permit,
            self.http_send_delivery_deadline,
            content_sha256,
            None,
            None,
            None,
            None,
            max_recipients_binding,
        )
        .await
        .map_err(|(code, msg)| SendHttpError::Status(code, msg))
    }

    pub async fn handle_send_payload_outcome(
        &self,
        body_bytes: Zeroizing<Vec<u8>>,
    ) -> Result<SendDispatchOutcome, (u16, String)> {
        let content_sha256 = Some(crate::attestation::canonical_send_body_digest_hex(
            &body_bytes,
        ));
        self.handle_send_payload_outcome_inner(
            body_bytes,
            None,
            self.http_send_delivery_deadline,
            content_sha256,
        )
        .await
    }

    pub(crate) async fn handle_send_payload_outcome_inner(
        &self,
        body_bytes: Zeroizing<Vec<u8>>,
        body_budget_permit: Option<tokio::sync::OwnedSemaphorePermit>,
        send_delivery_deadline: Duration,
        content_sha256: Option<String>,
    ) -> Result<SendDispatchOutcome, (u16, String)> {
        self.handle_send_payload_outcome_inner_bound(
            body_bytes,
            body_budget_permit,
            send_delivery_deadline,
            content_sha256,
            None,
            None,
            None,
            None,
            None,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn handle_send_payload_outcome_inner_bound(
        &self,
        mut body_bytes: Zeroizing<Vec<u8>>,
        body_budget_permit: Option<tokio::sync::OwnedSemaphorePermit>,
        send_delivery_deadline: Duration,
        content_sha256: Option<String>,
        expected_sender: Option<&str>,
        expected_sender_sha256: Option<&str>,
        expected_sender_salt: Option<&str>,
        expected_domain: Option<&str>,
        max_recipients: Option<usize>,
    ) -> Result<SendDispatchOutcome, (u16, String)> {
        let mut req: SendApiRequest = serde_json::from_slice(&body_bytes)
            .map_err(|e| (400, format!("invalid send JSON payload: {e}")))?;
        zeroize_with_fence(&mut *body_bytes);
        drop(body_bytes);
        // Release the global raw HTTP body budget semaphore as soon as the raw
        // HTTP body buffer has been parsed, zeroized, and freed, so multi-second
        // outbound SMTP deliveries do not hold raw HTTP body byte permits.
        drop(body_budget_permit);

        let min_delay_ms = req.min_delay_ms.unwrap_or(0).min(MAX_OUTBOUND_MIN_DELAY_MS);
        let stealth_active = req.stealth_send == Some(true) || req.stealth_window_ms.is_some();
        let stealth_plan = if stealth_active {
            let now_ms = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
                .unwrap_or(0);
            let requested_window = req.stealth_window_ms.unwrap_or(DEFAULT_STEALTH_WINDOW_MS);
            Some(
                compute_stealth_release_plan(now_ms, requested_window, req.min_delay_ms)
                    .map_err(|e| (503, e))?,
            )
        } else {
            None
        };
        let defer_hold_ms = stealth_plan.map(|p| p.hold_ms).unwrap_or(min_delay_ms);
        let defer_in_ram = stealth_plan.is_some() || defer_hold_ms > 0;

        let parsed_req_from = match req.from.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            Some(raw_from) => Some(
                parse_strict_single_mailbox(raw_from)
                    .map_err(|e| (400, format!("invalid From header: {e}")))?,
            ),
            None => None,
        };
        let parsed_req_sender = match req.sender.as_deref().map(str::trim).filter(|s| !s.is_empty())
        {
            Some(raw_sender) => Some(
                parse_strict_single_mailbox(raw_sender)
                    .map_err(|e| (400, format!("invalid sender address: {e}")))?,
            ),
            None => None,
        };
        let envelope_from = parsed_req_sender
            .clone()
            .or_else(|| parsed_req_from.clone())
            .unwrap_or_default();

        let all_recipients = collect_unique_recipients(&req);
        if all_recipients.is_empty() {
            return Err((400, "at least one recipient is required".into()));
        }
        // HIGH-5 / C-1: Cap recipients per send request (respecting optional
        // authenticated outer tier `max_recipients` bound) to prevent fan-out
        // amplification and RAM exhaustion.
        let effective_max_recipients = max_recipients
            .map(|cap| cap.min(MAX_RECIPIENTS_PER_REQUEST))
            .unwrap_or(MAX_RECIPIENTS_PER_REQUEST);
        if all_recipients.len() > effective_max_recipients {
            return Err((
                400,
                format!("too many recipients (max {effective_max_recipients})"),
            ));
        }

        let explicit_sign_domain = extract_email_domain(&envelope_from).or_else(|| {
            parsed_req_from
                .as_deref()
                .and_then(extract_email_domain)
        });

        if let Some(exp_sender) = expected_sender {
            if envelope_from.is_empty() || !envelope_from.eq_ignore_ascii_case(exp_sender) {
                return Err((
                    403,
                    "inner envelope sender does not match authenticated outer expected_sender"
                        .into(),
                ));
            }
            if let Some(ref hdr_from) = parsed_req_from
                && !hdr_from.eq_ignore_ascii_case(exp_sender)
            {
                return Err((
                    403,
                    "inner From header does not match authenticated outer expected_sender".into(),
                ));
            }
        }
        if let Some(exp_hash_hex) = expected_sender_sha256 {
            use subtle::ConstantTimeEq;

            let salt = expected_sender_salt.unwrap_or("");
            if envelope_from.is_empty() {
                return Err((
                    403,
                    "inner envelope sender missing for authenticated expected_sender_sha256".into(),
                ));
            }
            let actual_env_hash = compute_sender_binding_hash(&envelope_from, salt);
            if !bool::from(actual_env_hash.as_bytes().ct_eq(exp_hash_hex.as_bytes())) {
                return Err((
                    403,
                    "inner envelope sender hash does not match authenticated expected_sender_sha256"
                        .into(),
                ));
            }
            if let Some(ref hdr_from) = parsed_req_from {
                let actual_hdr_hash = compute_sender_binding_hash(hdr_from, salt);
                if !bool::from(actual_hdr_hash.as_bytes().ct_eq(exp_hash_hex.as_bytes())) {
                    return Err((
                        403,
                        "inner From header hash does not match authenticated expected_sender_sha256"
                            .into(),
                    ));
                }
            }
        }
        if let Some(exp_dom) = expected_domain {
            let actual_dom = explicit_sign_domain
                .as_deref()
                .map(|d| d.trim_end_matches('.'))
                .unwrap_or("");
            if !actual_dom.eq_ignore_ascii_case(exp_dom) {
                return Err((
                    400,
                    "inner sender domain does not match authenticated outer expected_domain".into(),
                ));
            }
        }

        let (mut mime_bytes, message_id, sign_domain) = if let Some(ref raw_b64) = req.raw_base64 {
            let sign_domain = explicit_sign_domain.ok_or_else(|| {
                (
                    400,
                    "raw_base64 send requires a valid sender/from domain (refusing primary_domain fallback)".into(),
                )
            })?;
            let trimmed: String = raw_b64
                .chars()
                .filter(|c| !c.is_ascii_whitespace())
                .collect();
            let decoded = Zeroizing::new(
                BASE64
                    .decode(trimmed.as_bytes())
                    .map_err(|_| (400, "invalid raw_base64 payload".into()))?,
            );
            let mut normalized = normalize_crlf_in_ram(&decoded);
            let raw_from_email =
                validate_raw_mime_single_from_alignment(&normalized, &sign_domain)?;
            if envelope_from.is_empty() || !raw_from_email.eq_ignore_ascii_case(&envelope_from) {
                zeroize_with_fence(&mut *normalized);
                return Err((
                    403,
                    "raw_base64 From address does not match envelope sender".into(),
                ));
            }
            if let Some(ref hdr_from) = parsed_req_from
                && !raw_from_email.eq_ignore_ascii_case(hdr_from)
            {
                zeroize_with_fence(&mut *normalized);
                return Err((
                    403,
                    "raw_base64 From address does not match inner req.from".into(),
                ));
            }
            if let Some(exp_sender) = expected_sender
                && !raw_from_email.eq_ignore_ascii_case(exp_sender)
            {
                zeroize_with_fence(&mut *normalized);
                return Err((
                    403,
                    "raw_base64 From address does not match authenticated outer expected_sender"
                        .into(),
                ));
            }
            if let Some(exp_hash_hex) = expected_sender_sha256 {
                use subtle::ConstantTimeEq;

                let salt = expected_sender_salt.unwrap_or("");
                let actual_raw_from_hash = compute_sender_binding_hash(&raw_from_email, salt);
                if !bool::from(
                    actual_raw_from_hash
                        .as_bytes()
                        .ct_eq(exp_hash_hex.as_bytes()),
                ) {
                    zeroize_with_fence(&mut *normalized);
                    return Err((
                        403,
                        "raw_base64 From address hash does not match authenticated expected_sender_sha256"
                            .into(),
                    ));
                }
            }
            let mut sanitized = strip_privacy_leaking_client_headers_in_ram(&normalized);
            zeroize_with_fence(&mut *normalized);
            // Strip any untrusted pre-existing DKIM-Signature headers for `sign_domain`
            // so a forged syntactic header can never bypass EXIF scrubbing, post-hold
            // Date quantization, or fresh server DKIM signing.
            let stripped_dkim = strip_dkim_signatures_for_domain_in_ram(&sanitized, &sign_domain);
            zeroize_with_fence(&mut *sanitized);
            sanitized = stripped_dkim;
            // LOW-6: Always scrub JPEG EXIF/GPS metadata from raw_base64 attachments.
            let scrubbed = strip_jpeg_exif_in_raw_mime_parts(&sanitized);
            zeroize_with_fence(&mut *sanitized);
            sanitized = scrubbed;
            if let Some(plan) = stealth_plan {
                let stealth_date = format_quantized_utc_date_secs(plan.date_epoch_secs);
                let rewritten = replace_or_insert_date_header_in_ram(&sanitized, &stealth_date);
                zeroize_with_fence(&mut *sanitized);
                sanitized = rewritten;
            } else if min_delay_ms > 0 {
                let post_hold_date = format_post_hold_quantized_utc_date(min_delay_ms);
                let rewritten = replace_or_insert_date_header_in_ram(&sanitized, &post_hold_date);
                zeroize_with_fence(&mut *sanitized);
                sanitized = rewritten;
            }
            let msg_id = match extract_header_value(&sanitized, "message-id") {
                Some(id) => id,
                None => generate_msg_id(&sign_domain).map_err(|e| (500, e))?,
            };
            (sanitized, msg_id, sign_domain)
        } else {
            let sign_domain = explicit_sign_domain.unwrap_or_else(|| self.primary_domain.clone());
            let date_override =
                stealth_plan.map(|plan| format_quantized_utc_date_secs(plan.date_epoch_secs));
            let (mut mime, msg_id) = build_structured_mime_with_date_override(
                &mut req,
                &sign_domain,
                date_override.as_deref(),
            )
            .map_err(|e| (400, e))?;
            // Verify the final emitted From: header parses as a single mailbox
            // matching envelope_from before DKIM signing.
            let emitted_from_email =
                match validate_raw_mime_single_from_alignment(&mime, &sign_domain) {
                    Ok(addr) => addr,
                    Err(err) => {
                        zeroize_with_fence(&mut *mime);
                        return Err(err);
                    }
                };
            if envelope_from.is_empty()
                || !emitted_from_email.eq_ignore_ascii_case(&envelope_from)
            {
                zeroize_with_fence(&mut *mime);
                return Err((
                    403,
                    "structured From header does not match envelope sender".into(),
                ));
            }
            (mime, msg_id, sign_domain)
        };

        let require_dkim = req.require_dkim;
        let delivery_trace_id = req
            .headers
            .as_ref()
            .and_then(|hdrs| {
                hdrs.iter().find_map(|(k, v)| {
                    if k.eq_ignore_ascii_case("x-elektrine-delivery-trace") {
                        v.as_str()
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(str::to_string)
                    } else {
                        None
                    }
                })
            })
            .or_else(|| extract_header_value(&mime_bytes, "x-elektrine-delivery-trace"));
        let deferred_meta = DeferredItemMeta {
            message_id: Some(message_id.clone()),
            trace_id: delivery_trace_id,
            require_dkim,
            is_cover: false,
        };

        // MED-1: When min_delay_ms > 0 or Stealth Send is enabled, defer DKIM signing
        // until release from the RAM hold ring so `DKIM-Signature: t=` reflects post-hold
        // batch release time rather than leaking the exact pre-hold click second.
        let mut scan_and_send_mime = if defer_in_ram {
            if require_dkim && !self.has_dkim_key_for_domain(&sign_domain).await {
                zeroize_with_fence(&mut *mime_bytes);
                return Err((
                    503,
                    format!("DKIM signing key not loaded for {sign_domain}"),
                ));
            }
            std::mem::replace(&mut mime_bytes, Zeroizing::new(Vec::new()))
        } else {
            let signed = self
                .maybe_sign_dkim_in_ram_strict(&sign_domain, &mime_bytes, require_dkim)
                .await
                .map_err(|e| {
                    let status = if e.contains("DKIM signing key not loaded") {
                        503
                    } else {
                        500
                    };
                    (status, e)
                })?;
            zeroize_with_fence(&mut *mime_bytes);
            signed
        };

        // Outbound content/malware scanning via pure-Rust local `mta-filter`
        // (zero external network/DNS queries).
        if self.builtin_filter_enabled
            && mta_filter::scan_outbound_local(
                &scan_and_send_mime,
                self.builtin_filter_reject_score,
            ) == mta_filter::OutboundVerdict::Reject
        {
            zeroize_with_fence(&mut *scan_and_send_mime);
            return Err((422, "outbound message rejected by spam filter".into()));
        }

        if defer_in_ram {
            let hold_delay = Duration::from_millis(defer_hold_ms);
            let mut queued = 0usize;
            let mut last_err: Option<String> = None;
            {
                let mut ring = self.deferral_ring.lock().await;
                // HIGH-5: Encrypt MIME payload ONCE and share Arc across all recipients.
                match ring.encrypt_shared_mime(&scan_and_send_mime) {
                    Ok(shared_mime) => {
                        for rcpt in &all_recipients {
                            if extract_email_domain(rcpt).is_none() {
                                last_err = Some(format!("invalid recipient address: {rcpt}"));
                                continue;
                            }
                            match ring.push_with_shared_mime_meta(
                                envelope_from.clone(),
                                rcpt.clone(),
                                sign_domain.clone(),
                                Arc::clone(&shared_mime),
                                0,
                                hold_delay,
                                true,
                                deferred_meta.clone(),
                            ) {
                                Ok(()) => queued += 1,
                                Err(e) => last_err = Some(e.to_string()),
                            }
                        }
                    }
                    Err(e) => {
                        last_err = Some(e.to_string());
                    }
                }
            }
            zeroize_with_fence(&mut *scan_and_send_mime);
            compiler_fence(Ordering::SeqCst);

            if queued == 0 {
                return Err((
                    503,
                    last_err.unwrap_or_else(|| "RAM deferral ring unavailable".into()),
                ));
            }
            if stealth_plan.is_some() {
                self.metrics
                    .stealth_deferred_total
                    .fetch_add(queued as u64, Ordering::Relaxed);
            }
            self.metrics
                .deferred_in_ram_total
                .fetch_add(queued as u64, Ordering::Relaxed);
            return Ok(SendDispatchOutcome::DeferredInRam {
                message_id,
                content_sha256,
                stealth_window_ms: stealth_plan.map(|p| p.window_ms),
            });
        }

        let mut last_hard_err: Option<String> = None;
        let mut delivered_now = 0usize;
        let mut deferred_now = 0usize;
        let mut deadline_exceeded = false;
        let mut shared_deferred_mime: Option<Arc<EncryptedDeferredMime>> = None;

        let mut domain_groups: Vec<(String, Vec<String>)> = Vec::new();
        let mut domain_group_idx: HashMap<String, usize> = HashMap::new();
        for rcpt in &all_recipients {
            let Some(rcpt_domain) = extract_email_domain(rcpt) else {
                last_hard_err = Some(format!("invalid recipient address: {rcpt}"));
                continue;
            };
            let norm_dom = rcpt_domain
                .trim()
                .trim_end_matches('.')
                .to_ascii_lowercase();
            if let Some(&idx) = domain_group_idx.get(&norm_dom) {
                domain_groups[idx].1.push(rcpt.clone());
            } else {
                domain_group_idx.insert(norm_dom.clone(), domain_groups.len());
                domain_groups.push((norm_dom, vec![rcpt.clone()]));
            }
        }

        let request_deadline = Instant::now() + send_delivery_deadline;

        for (rcpt_domain, rcpts) in domain_groups {
            let remaining = request_deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                deadline_exceeded = true;
                let mut ring = self.deferral_ring.lock().await;
                let shared_res = match shared_deferred_mime {
                    Some(ref existing) => Ok(Arc::clone(existing)),
                    None => match ring.encrypt_shared_mime(&scan_and_send_mime) {
                        Ok(created) => {
                            shared_deferred_mime = Some(Arc::clone(&created));
                            Ok(created)
                        }
                        Err(e) => Err(e),
                    },
                };
                match shared_res {
                    Ok(shared) => {
                        for rcpt in rcpts {
                            match ring.push_with_shared_mime_meta(
                                envelope_from.clone(),
                                rcpt,
                                sign_domain.clone(),
                                Arc::clone(&shared),
                                0,
                                Duration::from_secs(1),
                                false,
                                deferred_meta.clone(),
                            ) {
                                Ok(()) => {
                                    deferred_now += 1;
                                    self.metrics
                                        .deferred_in_ram_total
                                        .fetch_add(1, Ordering::Relaxed);
                                }
                                Err(_) => {
                                    last_hard_err = Some(
                                        "request delivery deadline exceeded and RAM ring unavailable"
                                            .into(),
                                    );
                                }
                            }
                        }
                    }
                    Err(_) => {
                        last_hard_err = Some(
                            "request delivery deadline exceeded and RAM ring unavailable".into(),
                        );
                    }
                }
                continue;
            }

            let domain_deadline = DOMAIN_DELIVERY_DEADLINE.min(remaining);
            let per_rcpt = self
                .deliver_domain_recipients_with_deadline(
                    &envelope_from,
                    &rcpts,
                    &rcpt_domain,
                    &scan_and_send_mime,
                    domain_deadline,
                )
                .await;
            if Instant::now() >= request_deadline {
                deadline_exceeded = true;
            }
            for (rcpt, res) in per_rcpt {
                match res {
                    Ok(()) => {
                        delivered_now += 1;
                    }
                    Err(DispatcherError::RemoteTempDeferral4xx(reason)) => {
                        let mut ring = self.deferral_ring.lock().await;
                        let shared_res = match shared_deferred_mime {
                            Some(ref existing) => Ok(Arc::clone(existing)),
                            None => match ring.encrypt_shared_mime(&scan_and_send_mime) {
                                Ok(created) => {
                                    shared_deferred_mime = Some(Arc::clone(&created));
                                    Ok(created)
                                }
                                Err(e) => Err(e),
                            },
                        };
                        let delay = HttpRamDeferralRing::delay_for_attempt(1);
                        let push_res = shared_res.and_then(|shared| {
                            ring.push_with_shared_mime_meta(
                                envelope_from.clone(),
                                rcpt,
                                sign_domain.clone(),
                                shared,
                                1,
                                delay,
                                false,
                                deferred_meta.clone(),
                            )
                        });
                        match push_res {
                            Ok(()) => {
                                deferred_now += 1;
                                self.metrics
                                    .deferred_in_ram_total
                                    .fetch_add(1, Ordering::Relaxed);
                                let _ = reason;
                                eprintln!(
                                    "mta-outbound warning: {}",
                                    format_sanitized_delivery_warning(
                                        "deferred delivery in RAM ring",
                                        &DispatcherError::RemoteTempDeferral4xx(String::new())
                                    )
                                );
                            }
                            Err(_) => {
                                eprintln!(
                                    "mta-outbound warning: {}",
                                    format_sanitized_delivery_warning(
                                        "delivery deferred and RAM ring unavailable",
                                        &DispatcherError::RemoteTempDeferral4xx(String::new())
                                    )
                                );
                                last_hard_err = Some(format!("temporary deferral ({reason})"));
                            }
                        }
                    }
                    Err(err) => {
                        eprintln!(
                            "mta-outbound warning: {}",
                            format_sanitized_delivery_warning("delivery failed", &err)
                        );
                        last_hard_err = Some(err.to_string());
                    }
                }
            }
        }

        zeroize_with_fence(&mut *scan_and_send_mime);
        compiler_fence(Ordering::SeqCst);

        if delivered_now == 0 && deferred_now == 0 {
            return Err((
                502,
                last_hard_err.unwrap_or_else(|| "SMTP delivery failed".into()),
            ));
        }

        if delivered_now == 0 || (deadline_exceeded && deferred_now > 0) {
            return Ok(SendDispatchOutcome::DeferredInRam {
                message_id,
                content_sha256,
                stealth_window_ms: None,
            });
        }

        Ok(SendDispatchOutcome::Delivered {
            message_id,
            content_sha256,
        })
    }
}

fn parse_outer_max_recipients(parsed_val: &JsonValue) -> Result<Option<usize>, SendHttpError> {
    match parsed_val.get("max_recipients") {
        None | Some(JsonValue::Null) => Ok(None),
        Some(v) => {
            let n = v.as_u64().ok_or_else(|| {
                SendHttpError::Status(400, "invalid outer max_recipients bound".into())
            })?;
            if n == 0 {
                return Err(SendHttpError::Status(
                    400,
                    "outer max_recipients bound must be >= 1".into(),
                ));
            }
            let clamped = usize::try_from(n)
                .unwrap_or(MAX_RECIPIENTS_PER_REQUEST)
                .min(MAX_RECIPIENTS_PER_REQUEST);
            Ok(Some(clamped))
        }
    }
}

fn compute_sender_binding_hash(addr: &str, salt: &str) -> String {
    use sha2::{Digest, Sha256};

    let canonical = addr.trim().to_ascii_lowercase();
    let mut h = Sha256::new();
    h.update(b"elektrine-outbound-sender-v1|");
    h.update(salt.as_bytes());
    h.update(b"|");
    h.update(canonical.as_bytes());
    data_encoding::HEXLOWER.encode(&h.finalize())
}

fn extract_raw_from_and_sender_headers(crlf_mime: &[u8]) -> (Vec<String>, Vec<String>) {
    if crlf_mime.starts_with(b"\r\n") {
        return (Vec::new(), Vec::new());
    }
    let header_block = match crlf_mime.windows(4).position(|w| w == b"\r\n\r\n") {
        Some(pos) => &crlf_mime[..pos + 2],
        None => crlf_mime,
    };

    let mut from_values = Vec::new();
    let mut sender_values = Vec::new();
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
        let hdr_str = String::from_utf8_lossy(raw_hdr);
        let unfolded = hdr_str
            .replace("\r\n\t", " ")
            .replace("\r\n ", " ")
            .trim_end_matches(['\r', '\n'])
            .to_string();
        if let Some((name, val)) = unfolded.split_once(':') {
            let trimmed_name = name.trim();
            if trimmed_name.eq_ignore_ascii_case("from") {
                from_values.push(val.trim().to_string());
            } else if trimmed_name.eq_ignore_ascii_case("sender") {
                sender_values.push(val.trim().to_string());
            }
        }
        idx = hdr_end;
    }
    (from_values, sender_values)
}

pub(crate) fn validate_raw_mime_single_from_alignment(
    crlf_mime: &[u8],
    expected_sign_domain: &str,
) -> Result<String, (u16, String)> {
    let expected_dom = expected_sign_domain
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if expected_dom.is_empty() {
        return Err((400, "missing expected signing domain".into()));
    }
    let (from_headers, sender_headers) = extract_raw_from_and_sender_headers(crlf_mime);
    if from_headers.is_empty() {
        return Err((
            400,
            "raw_base64 message missing top-level From header".into(),
        ));
    }
    if from_headers.len() > 1 {
        return Err((
            400,
            "raw_base64 message contains multiple top-level From headers".into(),
        ));
    }
    let from_email = parse_strict_single_mailbox(&from_headers[0]).map_err(|e| {
        (
            400,
            format!("raw_base64 From header must contain a single valid sender address: {e}"),
        )
    })?;
    let from_dom = extract_email_domain(&from_email)
        .map(|d| d.trim_end_matches('.').to_ascii_lowercase())
        .filter(|d| !d.is_empty())
        .ok_or_else(|| {
            (
                400,
                "raw_base64 From header has invalid sender domain".into(),
            )
        })?;
    if from_dom != expected_dom {
        return Err((
            400,
            format!(
                "raw_base64 From domain '{from_dom}' does not match envelope signing domain '{expected_dom}'"
            ),
        ));
    }
    let canonical_from = from_email.trim().to_ascii_lowercase();
    if canonical_from.is_empty() || canonical_from.starts_with('@') {
        return Err((
            400,
            "raw_base64 From header has invalid sender address".into(),
        ));
    }

    if sender_headers.len() > 1 {
        return Err((
            400,
            "raw_base64 message contains multiple top-level Sender headers".into(),
        ));
    }
    if let Some(sender_hdr) = sender_headers.first() {
        let sender_email = parse_strict_single_mailbox(sender_hdr).map_err(|e| {
            (
                400,
                format!(
                    "raw_base64 Sender header must contain a single valid sender address: {e}"
                ),
            )
        })?;
        if sender_email.is_empty() || !sender_email.eq_ignore_ascii_case(&canonical_from) {
            return Err((
                403,
                "raw_base64 Sender header does not match authenticated From sender".into(),
            ));
        }
    }

    Ok(canonical_from)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn c1_validate_raw_mime_extracts_canonical_from_and_checks_sender_header() {
        let ok_mime = b"From: Alice <Alice@Elektrine.com>\r\nTo: bob@example.net\r\nSubject: Hi\r\n\r\nHello";
        let canonical = validate_raw_mime_single_from_alignment(ok_mime, "elektrine.com")
            .expect("valid single From should pass");
        assert_eq!(canonical, "alice@elektrine.com");

        let ok_matching_sender = b"From: alice@elektrine.com\r\nSender: Alice <ALICE@elektrine.com>\r\nTo: bob@example.net\r\n\r\nHi";
        assert_eq!(
            validate_raw_mime_single_from_alignment(ok_matching_sender, "elektrine.com").unwrap(),
            "alice@elektrine.com"
        );

        let mismatched_sender = b"From: alice@elektrine.com\r\nSender: admin@elektrine.com\r\nTo: bob@example.net\r\n\r\nHi";
        let (code, msg) = validate_raw_mime_single_from_alignment(mismatched_sender, "elektrine.com")
            .expect_err("mismatched Sender header must be rejected");
        assert_eq!(code, 403);
        assert!(msg.contains("Sender header"));

        let multi_sender = b"From: alice@elektrine.com\r\nSender: alice@elektrine.com\r\nSender: alice@elektrine.com\r\n\r\nHi";
        let (code2, _) = validate_raw_mime_single_from_alignment(multi_sender, "elektrine.com")
            .expect_err("duplicate Sender headers must be rejected");
        assert_eq!(code2, 400);
    }

    #[test]
    fn c1_parse_outer_max_recipients_validates_and_clamps() {
        assert_eq!(parse_outer_max_recipients(&serde_json::json!({})).unwrap(), None);
        assert_eq!(
            parse_outer_max_recipients(&serde_json::json!({"max_recipients": 15})).unwrap(),
            Some(15)
        );
        assert_eq!(
            parse_outer_max_recipients(&serde_json::json!({"max_recipients": 999_999})).unwrap(),
            Some(MAX_RECIPIENTS_PER_REQUEST)
        );
        assert!(parse_outer_max_recipients(&serde_json::json!({"max_recipients": 0})).is_err());
        assert!(parse_outer_max_recipients(&serde_json::json!({"max_recipients": -5})).is_err());
    }

    #[test]
    fn h03_strict_single_mailbox_rejects_spoofing_and_accepts_valid_mailboxes() {
        // Valid single mailboxes must pass.
        assert_eq!(
            parse_strict_single_mailbox("Display Name <user@elektrine.com>").unwrap(),
            "user@elektrine.com"
        );
        assert_eq!(
            parse_strict_single_mailbox("\"Doe, Jane\" <user@elektrine.com>").unwrap(),
            "user@elektrine.com"
        );
        assert_eq!(
            parse_strict_single_mailbox("user@elektrine.com").unwrap(),
            "user@elektrine.com"
        );
        assert_eq!(
            parse_strict_single_mailbox("<user@elektrine.com>").unwrap(),
            "user@elektrine.com"
        );
        assert_eq!(
            parse_strict_single_mailbox("=?UTF-8?B?w4lsb2RpZQ==?= <user@elektrine.com>").unwrap(),
            "user@elektrine.com"
        );

        // Multi-address spoofing must be rejected.
        assert!(
            parse_strict_single_mailbox("Admin <admin@elektrine.com>, <attacker@elektrine.com>")
                .is_err()
        );
        assert!(
            parse_strict_single_mailbox("admin@elektrine.com, attacker@elektrine.com").is_err()
        );
        assert!(parse_strict_single_mailbox("Group: attacker@elektrine.com;").is_err());

        // Comment spoofing and trailing text after `>` must be rejected.
        assert!(parse_strict_single_mailbox("victim@elektrine.com (Admin)").is_err());
        assert!(
            parse_strict_single_mailbox("Admin <attacker@elektrine.com> (victim@elektrine.com)")
                .is_err()
        );
        assert!(parse_strict_single_mailbox("Admin <attacker@elektrine.com> trailing").is_err());

        // Unquoted `@` in display name and multiple angle brackets must be rejected.
        assert!(
            parse_strict_single_mailbox("admin@elektrine.com <attacker@elektrine.com>").is_err()
        );
        assert!(
            parse_strict_single_mailbox("<admin@elektrine.com> <attacker@elektrine.com>").is_err()
        );
        assert!(
            parse_strict_single_mailbox("\"<admin@elektrine.com>\" <attacker@elektrine.com>")
                .is_err()
        );

        // RFC 2047 display names decoding to `<`, `>`, or `@` must be rejected.
        assert!(
            parse_strict_single_mailbox(
                "=?UTF-8?B?PGFkbWluQGVsa3RyaW5lLmNvbT4=?= <attacker@elektrine.com>"
            )
            .is_err()
        );
        assert!(
            parse_strict_single_mailbox(
                "=?UTF-8?Q?admin=40elektrine.com?= <attacker@elektrine.com>"
            )
            .is_err()
        );

        // Malformed addresses must fail closed.
        assert!(parse_strict_single_mailbox("<invalid>").is_err());
        assert!(parse_strict_single_mailbox("<>").is_err());
        assert!(parse_strict_single_mailbox("").is_err());
    }

    #[tokio::test]
    async fn h03_structured_sender_binding_rejects_spoofed_and_malformed_req_from() {
        use crate::phoenix_api::{PhoenixOutboundConfig, StringOrVec, build_structured_mime};

        let cfg = PhoenixOutboundConfig {
            mx_hostname: "mx-test.elektrine.com".to_string(),
            primary_domain: "elektrine.com".to_string(),
            api_key: Zeroizing::new("test-h03-api-key-32-bytes-012345".to_string()),
            dkim_dir: None,
            legacy_dkim_dirs: Vec::new(),
            default_dkim_selector: "default".to_string(),
            dns_servers: Vec::new(),
            dnssec_validate: false,
            bind_ipv4: None,
            bind_ipv6: None,
            smtp_port_override: None,
        };
        let srv = PhoenixOutboundServer::new(cfg).unwrap();
        let salt = "h03-test-salt";
        let attacker = "attacker@elektrine.com";
        let attacker_hash = compute_sender_binding_hash(attacker, salt);

        let spoofed_cases = [
            "Admin <admin@elektrine.com>, <attacker@elektrine.com>",
            "victim@elektrine.com (Admin)",
            "<invalid>",
            "admin@elektrine.com <attacker@elektrine.com>",
            "Admin <attacker@elektrine.com> (spoof)",
            "=?UTF-8?B?PGFkbWluQGVsa3RyaW5lLmNvbT4=?= <attacker@elektrine.com>",
            "=?UTF-8?Q?admin=40elektrine.com?= <attacker@elektrine.com>",
        ];

        for bad_from in spoofed_cases {
            let payload = serde_json::to_vec(&serde_json::json!({
                "sender": attacker,
                "from": bad_from,
                "to": ["recipient@example.org"],
                "subject": "Spoof attempt",
                "text_body": "hello"
            }))
            .unwrap();

            let err1 = srv
                .handle_send_payload_outcome_inner_bound(
                    Zeroizing::new(payload.clone()),
                    None,
                    Duration::from_secs(5),
                    None,
                    Some(attacker),
                    None,
                    None,
                    Some("elektrine.com"),
                    None,
                )
                .await
                .expect_err(&format!(
                    "expected_sender must reject spoofed/malformed req.from: {bad_from}"
                ));
            assert!(
                err1.0 == 400 || err1.0 == 403,
                "unexpected status {} for {bad_from}: {}",
                err1.0,
                err1.1
            );

            let err2 = srv
                .handle_send_payload_outcome_inner_bound(
                    Zeroizing::new(payload),
                    None,
                    Duration::from_secs(5),
                    None,
                    None,
                    Some(&attacker_hash),
                    Some(salt),
                    Some("elektrine.com"),
                    None,
                )
                .await
                .expect_err(&format!(
                    "expected_sender_sha256 must reject spoofed/malformed req.from: {bad_from}"
                ));
            assert!(
                err2.0 == 400 || err2.0 == 403,
                "unexpected status {} for {bad_from}: {}",
                err2.0,
                err2.1
            );
        }

        // Valid single-mailbox structured MIME with non-ASCII display name passes builder
        // and emitted From verification.
        let mut ok_req = SendApiRequest {
            from: Some("Élodie <user@elektrine.com>".to_string()),
            to: Some(StringOrVec::One("bob@example.org".to_string())),
            subject: Some("Hi".to_string()),
            text_body: Some("Body".to_string()),
            ..SendApiRequest::default()
        };
        let (mime, _) = build_structured_mime(&mut ok_req, "elektrine.com")
            .expect("valid non-ASCII single mailbox must build");
        assert_eq!(
            validate_raw_mime_single_from_alignment(&mime, "elektrine.com").unwrap(),
            "user@elektrine.com"
        );
    }
}
