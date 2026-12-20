use std::io;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use data_encoding::HEXLOWER;
use monarch::http::hmac_sha256_bytes;
use rustls::ClientConfig as RustlsClientConfig;
use rustls_pki_types::ServerName;
use serde_json::{Map as JsonMap, Value as JsonValue, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use zeroize::Zeroizing;

use crate::tls_dane::DispatcherError;

use super::{PhoenixOutboundServer, PoppedDeferredItem};

#[derive(Clone)]
pub(crate) struct PhoenixWebhookConfig {
    pub(crate) endpoint_url: String,
    pub(crate) api_key: Zeroizing<String>,
}

pub(crate) fn resolve_phoenix_webhook_from_env() -> Option<PhoenixWebhookConfig> {
    let base_url = std::env::var("PHOENIX_BASE_URL")
        .ok()
        .map(|v| v.trim().trim_end_matches('/').to_string())
        .filter(|v| !v.is_empty())
        .or_else(|| {
            std::env::var("MTA_WEBHOOK_URL")
                .ok()
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
                .map(|u| {
                    if let Some((prefix, _)) = u.split_once("/api/mta/") {
                        prefix.trim_end_matches('/').to_string()
                    } else {
                        u.trim_end_matches('/').to_string()
                    }
                })
        })?;
    let api_key = ["PHOENIX_API_KEY", "MTA_INBOUND_API_KEY", "MTA_API_KEY"]
        .into_iter()
        .find_map(|k| {
            std::env::var(k)
                .ok()
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
        })?;
    let endpoint_url = if base_url.ends_with("/api/mta/provider-event") {
        base_url
    } else {
        format!("{base_url}/api/mta/provider-event")
    };
    Some(PhoenixWebhookConfig {
        endpoint_url,
        api_key: Zeroizing::new(api_key),
    })
}

pub(crate) fn format_sanitized_provider_bounce_reason(err: &DispatcherError) -> String {
    match err {
        DispatcherError::RemoteHardBounce5xx(_) => {
            "550 remote MTA rejected message permanently".into()
        }
        DispatcherError::RemoteTempDeferral4xx(_) => {
            "451 remote MTA temporary deferral retries exhausted".into()
        }
        DispatcherError::MissingDkimDomain(_) | DispatcherError::DkimSign(_) => {
            "550 DKIM signing failed".into()
        }
        DispatcherError::DnsResolution(_) => "451 recipient DNS resolution failed".into(),
        DispatcherError::DaneTls(_) => "451 remote MTA TLS/DANE handshake failed".into(),
        DispatcherError::Io(_) => "451 remote MTA connection failed".into(),
        DispatcherError::Crypto(_) => "550 outbound cryptographic error".into(),
    }
}

fn parse_webhook_endpoint_url(raw: &str) -> Option<(bool, String, u16, String)> {
    let trimmed = raw.trim();
    let (use_tls, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
        (true, r)
    } else {
        (false, trimmed.strip_prefix("http://")?)
    };
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/api/mta/provider-event"),
    };
    let (host, port) = if authority.starts_with('[') {
        let close = authority.find(']')?;
        let h = &authority[1..close];
        let p = authority[close + 1..]
            .strip_prefix(':')
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(if use_tls { 443 } else { 80 });
        (h.to_string(), p)
    } else if let Some((h, p_str)) = authority.rsplit_once(':') {
        let p = p_str.parse::<u16>().ok()?;
        (h.to_string(), p)
    } else {
        (authority.to_string(), if use_tls { 443 } else { 80 })
    };
    if host.is_empty() || host.contains('\r') || host.contains('\n') {
        return None;
    }
    Some((use_tls, host, port, path.to_string()))
}

fn build_signed_provider_event_http_request(
    host: &str,
    port: u16,
    use_tls: bool,
    path: &str,
    api_key: &str,
    body_bytes: &[u8],
) -> Result<Vec<u8>, io::Error> {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let mut nonce_raw = [0u8; 16];
    getrandom::fill(&mut nonce_raw)
        .map_err(|_| io::Error::other("CSPRNG failure generating webhook nonce"))?;
    let nonce_hex = HEXLOWER.encode(&nonce_raw);
    let prefix = format!("POST\n{path}\n{ts}\n{nonce_hex}\n");
    let mut signing_input = Vec::with_capacity(prefix.len() + body_bytes.len());
    signing_input.extend_from_slice(prefix.as_bytes());
    signing_input.extend_from_slice(body_bytes);
    let sig = hmac_sha256_bytes(api_key.trim().as_bytes(), &signing_input);
    let sig_hex = HEXLOWER.encode(&sig);

    let host_header = if (use_tls && port == 443) || (!use_tls && port == 80) {
        host.to_string()
    } else if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };

    let trimmed_key = api_key.trim();
    let head = format!(
        "POST {path} HTTP/1.1\r\n\
         Host: {host_header}\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {}\r\n\
         X-API-Key: {trimmed_key}\r\n\
         Authorization: Bearer {trimmed_key}\r\n\
         X-Elektrine-Timestamp: {ts}\r\n\
         X-Elektrine-Nonce: {nonce_hex}\r\n\
         X-Elektrine-Signature: {sig_hex}\r\n\
         Connection: close\r\n\r\n",
        body_bytes.len()
    );
    let mut wire = Vec::with_capacity(head.len() + body_bytes.len());
    wire.extend_from_slice(head.as_bytes());
    wire.extend_from_slice(body_bytes);
    Ok(wire)
}

async fn post_signed_phoenix_provider_event(
    cfg: &PhoenixWebhookConfig,
    payload: &JsonValue,
) -> Result<u16, String> {
    let (use_tls, host, port, path) = parse_webhook_endpoint_url(&cfg.endpoint_url)
        .ok_or_else(|| "invalid Phoenix webhook URL".to_string())?;
    let body_bytes = serde_json::to_vec(payload).map_err(|e| e.to_string())?;
    let wire = build_signed_provider_event_http_request(
        &host,
        port,
        use_tls,
        &path,
        &cfg.api_key,
        &body_bytes,
    )
    .map_err(|e| e.to_string())?;

    let timeout = Duration::from_secs(8);
    let tcp = tokio::time::timeout(timeout, TcpStream::connect((host.as_str(), port)))
        .await
        .map_err(|_| "Phoenix webhook connect timeout".to_string())?
        .map_err(|e| format!("Phoenix webhook connect failed: {e}"))?;

    let mut resp_buf = vec![0u8; 1024];
    let n = if use_tls {
        let mut root_store = rustls::RootCertStore::empty();
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let tls_cfg = RustlsClientConfig::builder()
            .with_root_certificates(root_store)
            .with_no_client_auth();
        let connector = TlsConnector::from(Arc::new(tls_cfg));
        let server_name = ServerName::try_from(host.clone())
            .map_err(|_| "invalid TLS server name for Phoenix webhook".to_string())?;
        let mut tls = tokio::time::timeout(timeout, connector.connect(server_name, tcp))
            .await
            .map_err(|_| "Phoenix webhook TLS timeout".to_string())?
            .map_err(|e| format!("Phoenix webhook TLS failed: {e}"))?;
        tokio::time::timeout(timeout, tls.write_all(&wire))
            .await
            .map_err(|_| "Phoenix webhook write timeout".to_string())?
            .map_err(|e| e.to_string())?;
        let _ = tls.flush().await;
        tokio::time::timeout(timeout, tls.read(&mut resp_buf))
            .await
            .map_err(|_| "Phoenix webhook read timeout".to_string())?
            .map_err(|e| e.to_string())?
    } else {
        let mut tcp = tcp;
        tokio::time::timeout(timeout, tcp.write_all(&wire))
            .await
            .map_err(|_| "Phoenix webhook write timeout".to_string())?
            .map_err(|e| e.to_string())?;
        let _ = tcp.flush().await;
        tokio::time::timeout(timeout, tcp.read(&mut resp_buf))
            .await
            .map_err(|_| "Phoenix webhook read timeout".to_string())?
            .map_err(|e| e.to_string())?
    };

    let head_line = String::from_utf8_lossy(&resp_buf[..n]);
    let status = head_line
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .unwrap_or(0);
    Ok(status)
}

impl PhoenixOutboundServer {
    #[cfg(test)]
    pub(crate) fn set_phoenix_webhook_for_test(&self, endpoint_url: String, api_key: String) {
        let mut guard = self
            .phoenix_webhook
            .write()
            .unwrap_or_else(|e| e.into_inner());
        *guard = Some(PhoenixWebhookConfig {
            endpoint_url,
            api_key: Zeroizing::new(api_key),
        });
    }

    pub(crate) async fn report_deferred_provider_event(
        &self,
        event: &str,
        item: &PoppedDeferredItem,
        reason: Option<&str>,
    ) {
        if item.meta.is_cover || item.rcpt_to.trim().is_empty() {
            return;
        }
        if item.meta.message_id.is_none() && item.meta.trace_id.is_none() {
            return;
        }
        let webhook_cfg = {
            let guard = self
                .phoenix_webhook
                .read()
                .unwrap_or_else(|e| e.into_inner());
            guard.clone()
        };
        let Some(cfg) = webhook_cfg else {
            return;
        };

        let mut payload = JsonMap::new();
        payload.insert("event".into(), json!(event));
        payload.insert("recipient".into(), json!(item.rcpt_to));
        if !item.sign_domain.trim().is_empty() {
            payload.insert("sender_domain".into(), json!(item.sign_domain));
        }
        if let Some(ref mid) = item.meta.message_id {
            payload.insert("message_id".into(), json!(mid));
        }
        if let Some(ref tid) = item.meta.trace_id {
            payload.insert("trace_id".into(), json!(tid));
        }
        if let Some(r) = reason {
            payload.insert("reason".into(), json!(r));
        }

        match post_signed_phoenix_provider_event(&cfg, &JsonValue::Object(payload)).await {
            Ok(status) if (200..300).contains(&status) => {}
            Ok(status) => {
                eprintln!(
                    "mta-outbound warning: provider-event webhook returned HTTP {status}"
                );
            }
            Err(err) => {
                eprintln!("mta-outbound warning: provider-event webhook failed: {err}");
            }
        }
    }
}
