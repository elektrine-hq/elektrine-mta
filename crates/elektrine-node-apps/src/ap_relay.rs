//! Stateless Cooperative Grid ActivityPub Outbound Fetch / Unfurl / Media Relay
//! (`ap_relay`).
//!
//! Zero disk writes, zero query logging, strict SSRF blocking, and bearer auth.
//! Never terminates or bypasses inbound ActivityPub signature verification.

use std::net::SocketAddr;
use std::sync::Arc;

use data_encoding::BASE64;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;

use crate::http::{HttpRequest, HttpResponse, serve};
use crate::ssrf::{DEFAULT_MAX_BYTES, safe_https_get};

#[derive(Debug, Deserialize)]
pub struct RelayFetchRequest {
    pub url: String,
    #[serde(default = "default_mode")]
    pub mode: String,
    #[serde(default)]
    pub max_bytes: Option<usize>,
}

fn default_mode() -> String {
    "activitypub".to_string()
}

#[derive(Debug, Serialize)]
pub struct LinkPreviewMetadata {
    pub title: Option<String>,
    pub description: Option<String>,
    pub final_url: String,
}

pub struct ApRelayRuntime {
    pub hostname: String,
    pub bearer_token: String,
    pub sev_snp_attested: bool,
}

impl ApRelayRuntime {
    pub fn from_env() -> Self {
        let hostname = std::env::var("NODE_HOSTNAME").unwrap_or_else(|_| "ap-relay.localhost".into());
        let bearer_token = std::env::var("AP_RELAY_TOKEN")
            .or_else(|_| std::env::var("NODE_API_KEY"))
            .unwrap_or_default();
        let sev_snp_attested = std::path::Path::new("/dev/sev-guest").exists()
            || matches!(
                std::env::var("NODE_SEV_SNP_ATTESTED")
                    .unwrap_or_default()
                    .to_ascii_lowercase()
                    .as_str(),
                "1" | "true"
            );
        Self {
            hostname,
            bearer_token,
            sev_snp_attested,
        }
    }

    fn authorized(&self, req: &HttpRequest) -> bool {
        if self.bearer_token.is_empty() {
            return false;
        }
        let Some(tok) = req.bearer_token() else {
            return false;
        };
        tok.len() == self.bearer_token.len()
            && bool::from(tok.as_bytes().ct_eq(self.bearer_token.as_bytes()))
    }

    pub async fn handle(&self, req: HttpRequest) -> HttpResponse {
        match (req.method.as_str(), req.path.as_str()) {
            ("GET", "/health") => HttpResponse::json(
                200,
                &serde_json::json!({
                    "ok": true,
                    "role": "ap_relay",
                    "hostname": self.hostname,
                    "stateless": true,
                    "sev_snp_attested": self.sev_snp_attested
                }),
            ),
            ("POST", "/v1/fetch") => {
                if !self.authorized(&req) {
                    return HttpResponse::json(401, &serde_json::json!({"ok": false, "error": "unauthorized"}));
                }
                let payload: RelayFetchRequest = match serde_json::from_slice(&req.body) {
                    Ok(v) => v,
                    Err(_) => {
                        return HttpResponse::json(
                            400,
                            &serde_json::json!({"ok": false, "error": "invalid_json"}),
                        );
                    }
                };
                let (accept, default_cap) = match payload.mode.as_str() {
                    "webfinger" => ("application/jrd+json, application/json", 64 * 1024),
                    "unfurl" => ("text/html, application/xhtml+xml", 256 * 1024),
                    "media" => ("image/*, video/*, audio/*;q=0.8", 2 * 1024 * 1024),
                    _ => (
                        "application/activity+json, application/ld+json; profile=\"https://www.w3.org/ns/activitystreams\"",
                        DEFAULT_MAX_BYTES,
                    ),
                };
                let cap = payload.max_bytes.unwrap_or(default_cap).min(2 * 1024 * 1024);
                match safe_https_get(&payload.url, accept, cap).await {
                    Ok(fetched) => {
                        if payload.mode == "unfurl" {
                            let html = String::from_utf8_lossy(&fetched.body);
                            let preview = extract_preview(&html, &fetched.final_url);
                            return HttpResponse::json(
                                200,
                                &serde_json::json!({
                                    "ok": true,
                                    "status": fetched.status,
                                    "content_type": fetched.content_type,
                                    "preview": preview
                                }),
                            );
                        }
                        HttpResponse::json(
                            200,
                            &serde_json::json!({
                                "ok": true,
                                "status": fetched.status,
                                "content_type": fetched.content_type,
                                "final_url": fetched.final_url,
                                "body_b64": BASE64.encode(&fetched.body)
                            }),
                        )
                    }
                    Err(reason) => HttpResponse::json(
                        422,
                        &serde_json::json!({"ok": false, "error": reason}),
                    ),
                }
            }
            _ => HttpResponse::json(404, &serde_json::json!({"ok": false, "error": "not_found"})),
        }
    }
}

pub fn extract_preview(html: &str, final_url: &str) -> LinkPreviewMetadata {
    let lower = html.to_ascii_lowercase();
    let title = extract_tag_text(html, &lower, "<title", "</title>")
        .map(|s| s.chars().take(200).collect());
    let description = extract_meta_content(html, &lower, "og:description")
        .or_else(|| extract_meta_content(html, &lower, "description"))
        .map(|s| s.chars().take(320).collect());
    LinkPreviewMetadata {
        title,
        description,
        final_url: final_url.to_string(),
    }
}

fn extract_tag_text(html: &str, lower: &str, open_prefix: &str, close_tag: &str) -> Option<String> {
    let start = lower.find(open_prefix)?;
    let after_open = html[start..].find('>')? + start + 1;
    let end = lower[after_open..].find(close_tag)? + after_open;
    let text = html[after_open..end].trim();
    if text.is_empty() {
        None
    } else {
        Some(text.to_string())
    }
}

fn extract_meta_content(html: &str, lower: &str, name: &str) -> Option<String> {
    let needle = format!("\"{name}\"");
    let pos = lower.find(&needle)?;
    if pos > html.len() || !html.is_char_boundary(pos) {
        return None;
    }
    let mut window_end = (pos + 400).min(html.len()).min(lower.len());
    while window_end > pos
        && (!html.is_char_boundary(window_end) || !lower.is_char_boundary(window_end))
    {
        window_end -= 1;
    }
    let slice = &html[pos..window_end];
    let slice_lower = &lower[pos..window_end];
    let content_pos = slice_lower.find("content=\"")? + "content=\"".len();
    let rest = &slice[content_pos..];
    let end = rest.find('"')?;
    let val = rest[..end].trim();
    if val.is_empty() {
        None
    } else {
        Some(val.to_string())
    }
}

pub async fn run_server(listen: SocketAddr) -> Result<(), String> {
    let runtime = Arc::new(ApRelayRuntime::from_env());
    serve(listen, move |req| {
        let rt = Arc::clone(&runtime);
        async move { rt.handle(req).await }
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_title_and_og_description_for_unfurl() {
        let html = r#"<html><head><title>Indie Blog</title><meta property="og:description" content="Zero-tracking post"/></head></html>"#;
        let meta = extract_preview(html, "https://indie.example/post");
        assert_eq!(meta.title.as_deref(), Some("Indie Blog"));
        assert_eq!(meta.description.as_deref(), Some("Zero-tracking post"));
    }

    #[test]
    fn extract_preview_handles_multibyte_utf8_at_window_boundary() {
        // Place a 4-byte emoji straddling byte offset pos + 400 so naive byte slicing would panic.
        let pad = "a".repeat(382);
        let html = format!(
            r#"<meta property="og:description" data-pad="{pad}🦀🦀🦀" content="safe"/>"#
        );
        let meta = extract_preview(&html, "https://indie.example/utf8");
        assert_eq!(meta.final_url, "https://indie.example/utf8");
    }

    #[tokio::test]
    async fn relay_requires_bearer_and_rejects_ssrf_targets() {
        let rt = ApRelayRuntime {
            hostname: "relay.nodes.elektrine.net".into(),
            bearer_token: "relay-secret-123".into(),
            sev_snp_attested: true,
        };
        let unauth = rt
            .handle(HttpRequest {
                method: "POST".into(),
                path: "/v1/fetch".into(),
                query: String::new(),
                headers: std::collections::HashMap::new(),
                body: br#"{"url":"https://127.0.0.1/secret"}"#.to_vec(),
            })
            .await;
        assert_eq!(unauth.status, 401);

        let mut headers = std::collections::HashMap::new();
        headers.insert("authorization".into(), "Bearer relay-secret-123".into());
        let ssrf = rt
            .handle(HttpRequest {
                method: "POST".into(),
                path: "/v1/fetch".into(),
                query: String::new(),
                headers,
                body: br#"{"url":"https://127.0.0.1/secret"}"#.to_vec(),
            })
            .await;
        assert_eq!(ssrf.status, 422);
    }
}
