//! Authenticated local/mesh HTTP control API for `mta-inbound`:
//!
//! - `POST /api/v1/bayes/train`: accepts anonymized `{label, buckets}` feature
//!   vectors extracted client-side (zero email plaintext) and updates the
//!   in-TEE Bayesian spam classifier + sealed weights.
//! - `GET /api/v1/bayes/stats`: returns aggregate document/bucket counters.
//! - `GET /api/v1/tlsa`: returns this MX's active `TLSA 3 1 1` SPKI SHA-256
//!   digest and whether the TLS private key was generated inside the TEE.
//! - `GET /health`: returns `{ok: true, ...}`.

use std::sync::Arc;
use std::time::Duration;

use crate::enclave_tls::DynamicEnclaveCertResolver;
use mta_filter::bayes::{BAYES_MAX_BUCKETS_PER_DOC, BayesianModel, TrainLabel};
use serde::Deserialize;
use serde_json::json;
use subtle::ConstantTimeEq;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio::time::{Instant, timeout, timeout_at};

const MAX_REQ_BYTES: usize = 64 * 1024;
const IO_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_CONTROL_API_CONNS: usize = 64;

#[derive(Clone)]
pub struct ControlApiState {
    pub api_key: String,
    pub hostname: String,
    pub tls_spki_sha256: String,
    pub tls_key_enclave_generated: bool,
    pub tls_csr_pem: Option<String>,
    pub cert_resolver: Option<Arc<DynamicEnclaveCertResolver>>,
    pub split_mx_config: Option<crate::split_mx::SplitMxConfig>,
    pub bayes: Option<Arc<BayesianModel>>,
}

#[derive(Debug, Deserialize)]
struct TrainRequest {
    label: String,
    buckets: Vec<u16>,
}

#[derive(Debug, Deserialize)]
struct InstallCertRequest {
    fullchain_pem: String,
}

pub async fn serve_control_api(listener: TcpListener, state: Arc<ControlApiState>) {
    serve_control_api_with_limits(listener, state, MAX_CONTROL_API_CONNS, IO_TIMEOUT).await;
}

async fn serve_control_api_with_limits(
    listener: TcpListener,
    state: Arc<ControlApiState>,
    max_conns: usize,
    request_timeout: Duration,
) {
    let sem = Arc::new(Semaphore::new(max_conns.max(1)));
    loop {
        let Ok((stream, _peer)) = listener.accept().await else {
            continue;
        };
        let Ok(permit) = sem.clone().try_acquire_owned() else {
            drop(stream);
            continue;
        };
        let st = Arc::clone(&state);
        tokio::spawn(async move {
            let _permit = permit;
            let _ = handle_conn(stream, st, request_timeout).await;
        });
    }
}

async fn handle_conn(
    mut stream: TcpStream,
    state: Arc<ControlApiState>,
    request_timeout: Duration,
) -> std::io::Result<()> {
    let mut buf = Vec::with_capacity(2048);
    let mut chunk = [0u8; 2048];
    let mut header_end: Option<usize> = None;
    let mut content_len: usize = 0;
    let deadline = Instant::now() + request_timeout;

    loop {
        let n = match timeout_at(deadline, stream.read(&mut chunk)).await {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => n,
            _ => return Ok(()),
        };
        if buf.len().saturating_add(n) > MAX_REQ_BYTES {
            return timeout(
                request_timeout,
                write_json(
                    &mut stream,
                    413,
                    &json!({"ok": false, "error": "payload_too_large"}),
                ),
            )
            .await
            .unwrap_or(Ok(()));
        }
        buf.extend_from_slice(&chunk[..n]);

        if header_end.is_none()
            && let Some(pos) = find_header_end(&buf)
        {
            header_end = Some(pos);
            content_len = parse_content_length(&buf[..pos]);
            if content_len > MAX_REQ_BYTES {
                return timeout(
                    request_timeout,
                    write_json(
                        &mut stream,
                        413,
                        &json!({"ok": false, "error": "payload_too_large"}),
                    ),
                )
                .await
                .unwrap_or(Ok(()));
            }
        }
        if let Some(pos) = header_end
            && buf.len() >= pos + content_len
        {
            break;
        }
    }

    let Some(pos) = header_end else {
        return timeout(
            request_timeout,
            write_json(
                &mut stream,
                400,
                &json!({"ok": false, "error": "bad_request"}),
            ),
        )
        .await
        .unwrap_or(Ok(()));
    };

    let mut headers_storage = [httparse::EMPTY_HEADER; 32];
    let mut req = httparse::Request::new(&mut headers_storage);
    if !matches!(req.parse(&buf[..pos]), Ok(httparse::Status::Complete(_))) {
        return timeout(
            request_timeout,
            write_json(
                &mut stream,
                400,
                &json!({"ok": false, "error": "bad_request"}),
            ),
        )
        .await
        .unwrap_or(Ok(()));
    }

    let method = req.method.unwrap_or("");
    let path = req.path.unwrap_or("").split('?').next().unwrap_or("");
    let body = &buf[pos..buf.len().min(pos + content_len)];

    let auth_header = req
        .headers
        .iter()
        .find(|h| h.name.eq_ignore_ascii_case("authorization"))
        .and_then(|h| std::str::from_utf8(h.value).ok())
        .unwrap_or("");

    let (status, resp) = if method == "GET" && path == "/api/v1/split-mx/csr" {
        handle_split_mx_csr(&state, auth_header).await
    } else {
        dispatch_request(&state, method, path, auth_header, body)
    };
    timeout(request_timeout, write_json(&mut stream, status, &resp))
        .await
        .unwrap_or(Ok(()))
}

async fn handle_split_mx_csr(
    state: &ControlApiState,
    auth_header: &str,
) -> (u16, serde_json::Value) {
    if !is_authorized(&state.api_key, auth_header) {
        return (401, json!({"ok": false, "error": "unauthorized"}));
    }
    let Some(ref split_cfg) = state.split_mx_config else {
        return (503, json!({"ok": false, "error": "split_mx_not_enabled"}));
    };
    if split_cfg.role != crate::split_mx::SplitMxRole::Primary {
        return (400, json!({"ok": false, "error": "split_mx_not_primary"}));
    }
    let Some(ref identity) = split_cfg.threshold_tls else {
        return (
            503,
            json!({"ok": false, "error": "split_mx_threshold_tls_not_configured"}),
        );
    };
    let spki = match identity.spki_sha256_hex() {
        Ok(s) => s,
        Err(e) => return (500, json!({"ok": false, "error": e})),
    };
    let mut client = match crate::split_mx::SplitMxPeerClient::connect(
        &split_cfg.peer_addr,
        &split_cfg.hmac_key,
    )
    .await
    {
        Ok(c) => c,
        Err(e) => {
            return (
                502,
                json!({"ok": false, "error": format!("peer connect failed: {e}")}),
            );
        }
    };
    let csr_res = client.sign_pkcs10_csr(identity, &state.hostname).await;
    client.close().await;
    match csr_res {
        Ok(csr_pem) => (
            200,
            json!({
                "ok": true,
                "hostname": state.hostname,
                "tls_spki_sha256": spki,
                "tlsa_record": format!("3 1 1 {spki}"),
                "threshold_tls": true,
                "csr_pem": csr_pem
            }),
        ),
        Err(e) => (
            502,
            json!({"ok": false, "error": format!("2PC CSR sign failed: {e}")}),
        ),
    }
}

pub fn dispatch_request(
    state: &ControlApiState,
    method: &str,
    path: &str,
    auth_header: &str,
    body: &[u8],
) -> (u16, serde_json::Value) {
    if !is_authorized(&state.api_key, auth_header) {
        return (401, json!({"ok": false, "error": "unauthorized"}));
    }

    match (method, path) {
        ("GET", "/health") => (
            200,
            json!({
                "ok": true,
                "hostname": state.hostname,
                "enclave_tls": state.tls_key_enclave_generated,
                "bayes": state.bayes.as_ref().map(|b| b.stats())
            }),
        ),
        ("GET", "/api/v1/tlsa") => {
            let split_spki = state
                .split_mx_config
                .as_ref()
                .and_then(|cfg| cfg.threshold_tls.as_ref())
                .and_then(|id| id.spki_sha256_hex().ok());
            let split_cert_installed = state
                .split_mx_config
                .as_ref()
                .and_then(|cfg| cfg.active_threshold_cert_bundle())
                .is_some();
            (
                200,
                json!({
                    "ok": true,
                    "hostname": state.hostname,
                    "tls_spki_sha256": state.tls_spki_sha256,
                    "tlsa_record": format!("3 1 1 {}", state.tls_spki_sha256),
                    "enclave_generated": state.tls_key_enclave_generated,
                    "csr_pem": state.tls_csr_pem,
                    "split_mx_enabled": state.split_mx_config.is_some(),
                    "split_mx_tls_spki_sha256": split_spki,
                    "split_mx_cert_installed": split_cert_installed
                }),
            )
        }
        ("POST", "/api/v1/split-mx/cert") => {
            let Some(store) = state
                .split_mx_config
                .as_ref()
                .and_then(|cfg| cfg.threshold_cert_store.as_ref())
            else {
                return (
                    503,
                    json!({"ok": false, "error": "split_mx_threshold_tls_not_enabled"}),
                );
            };
            let parsed: InstallCertRequest = match serde_json::from_slice(body) {
                Ok(v) => v,
                Err(_) => return (400, json!({"ok": false, "error": "invalid_json"})),
            };
            match store.install_ca_chain_pem(&parsed.fullchain_pem) {
                Ok(count) => (
                    200,
                    json!({
                        "ok": true,
                        "certs_installed": count,
                        "tls_spki_sha256": store.spki_sha256_hex(),
                        "threshold_tls": true
                    }),
                ),
                Err(e) => (422, json!({"ok": false, "error": e})),
            }
        }
        ("POST", "/api/v1/tls/cert") => {
            let parsed: InstallCertRequest = match serde_json::from_slice(body) {
                Ok(v) => v,
                Err(_) => return (400, json!({"ok": false, "error": "invalid_json"})),
            };
            if let Some(resolver) = &state.cert_resolver {
                match resolver.install_ca_chain_pem(&parsed.fullchain_pem) {
                    Ok(count) => {
                        return (
                            200,
                            json!({
                                "ok": true,
                                "certs_installed": count,
                                "tls_spki_sha256": resolver.spki_sha256_hex()
                            }),
                        );
                    }
                    Err(enclave_err) => {
                        if let Some(store) = state
                            .split_mx_config
                            .as_ref()
                            .and_then(|cfg| cfg.threshold_cert_store.as_ref())
                            && let Ok(count) = store.install_ca_chain_pem(&parsed.fullchain_pem)
                        {
                            return (
                                200,
                                json!({
                                    "ok": true,
                                    "certs_installed": count,
                                    "tls_spki_sha256": store.spki_sha256_hex(),
                                    "threshold_tls": true
                                }),
                            );
                        }
                        return (422, json!({"ok": false, "error": enclave_err}));
                    }
                }
            }
            if let Some(store) = state
                .split_mx_config
                .as_ref()
                .and_then(|cfg| cfg.threshold_cert_store.as_ref())
            {
                return match store.install_ca_chain_pem(&parsed.fullchain_pem) {
                    Ok(count) => (
                        200,
                        json!({
                            "ok": true,
                            "certs_installed": count,
                            "tls_spki_sha256": store.spki_sha256_hex(),
                            "threshold_tls": true
                        }),
                    ),
                    Err(e) => (422, json!({"ok": false, "error": e})),
                };
            }
            (
                503,
                json!({"ok": false, "error": "enclave_tls_not_enabled"}),
            )
        }
        ("GET", "/api/v1/bayes/stats") => match &state.bayes {
            Some(model) => (200, json!({"ok": true, "stats": model.stats()})),
            None => (503, json!({"ok": false, "error": "filter_disabled"})),
        },
        ("GET", "/api/v1/bayes/model") => match &state.bayes {
            Some(model) => (200, json!({"ok": true, "model": model.export_snapshot()})),
            None => (503, json!({"ok": false, "error": "filter_disabled"})),
        },
        ("POST", "/api/v1/bayes/train") => {
            let Some(model) = &state.bayes else {
                return (503, json!({"ok": false, "error": "filter_disabled"}));
            };
            let parsed: TrainRequest = match serde_json::from_slice(body) {
                Ok(v) => v,
                Err(_) => return (400, json!({"ok": false, "error": "invalid_json"})),
            };
            let Some(label) = TrainLabel::parse(&parsed.label) else {
                return (422, json!({"ok": false, "error": "invalid_label"}));
            };
            if parsed.buckets.is_empty() || parsed.buckets.len() > BAYES_MAX_BUCKETS_PER_DOC * 2 {
                return (422, json!({"ok": false, "error": "invalid_buckets"}));
            }
            match model.train_buckets(label, &parsed.buckets) {
                Ok(stats) => (200, json!({"ok": true, "stats": stats})),
                Err(e) => (422, json!({"ok": false, "error": e})),
            }
        }
        _ => (404, json!({"ok": false, "error": "not_found"})),
    }
}

fn is_authorized(expected_key: &str, auth_header: &str) -> bool {
    if expected_key.is_empty() {
        return false;
    }
    let Some(token) = auth_header.strip_prefix("Bearer ").map(str::trim) else {
        return false;
    };
    token.len() == expected_key.len() && bool::from(token.as_bytes().ct_eq(expected_key.as_bytes()))
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n").map(|i| i + 4)
}

fn parse_content_length(headers_raw: &[u8]) -> usize {
    let text = String::from_utf8_lossy(headers_raw);
    for line in text.lines() {
        if let Some((k, v)) = line.split_once(':')
            && k.trim().eq_ignore_ascii_case("content-length")
            && let Ok(n) = v.trim().parse::<usize>()
        {
            return n;
        }
    }
    0
}

async fn write_json(
    stream: &mut TcpStream,
    status: u16,
    value: &serde_json::Value,
) -> std::io::Result<()> {
    let body = serde_json::to_vec(value).unwrap_or_else(|_| b"{}".to_vec());
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        404 => "Not Found",
        413 => "Payload Too Large",
        422 => "Unprocessable Entity",
        503 => "Service Unavailable",
        _ => "Error",
    };
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes()).await?;
    stream.write_all(&body).await?;
    stream.flush().await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn control_api_enforces_auth_trains_bayes_and_reports_tlsa() {
        use crate::enclave_tls::{encode_cert_pem, load_or_generate_enclave_tls};

        let mat = load_or_generate_enclave_tls("mx.elektrine.com", None, None, None).unwrap();
        let leaf_pem = encode_cert_pem(mat.certs[0].as_ref());
        let spki = mat.spki_sha256_hex.clone();
        let csr = mat.csr_pem.clone();
        let resolver = Arc::new(
            DynamicEnclaveCertResolver::new(mat.certs, mat.priv_key, spki.clone(), None).unwrap(),
        );

        let model = Arc::new(BayesianModel::in_memory());
        let state = ControlApiState {
            api_key: "secret-control-key".to_string(),
            hostname: "mx.elektrine.com".to_string(),
            tls_spki_sha256: spki.clone(),
            tls_key_enclave_generated: true,
            tls_csr_pem: Some(csr.clone()),
            cert_resolver: Some(resolver),
            split_mx_config: None,
            bayes: Some(Arc::clone(&model)),
        };

        let (s, _) = dispatch_request(&state, "GET", "/api/v1/tlsa", "", b"");
        assert_eq!(s, 401);

        let auth = "Bearer secret-control-key";
        let (s, tlsa) = dispatch_request(&state, "GET", "/api/v1/tlsa", auth, b"");
        assert_eq!(s, 200);
        assert_eq!(tlsa["enclave_generated"], json!(true));
        assert_eq!(tlsa["tlsa_record"], json!(format!("3 1 1 {spki}")));
        assert_eq!(tlsa["csr_pem"], json!(csr));

        // Installing matching cert chain succeeds; mismatched key fails with 422.
        let install_body = serde_json::to_vec(&json!({"fullchain_pem": leaf_pem})).unwrap();
        let (s, installed) =
            dispatch_request(&state, "POST", "/api/v1/tls/cert", auth, &install_body);
        assert_eq!(s, 200);
        assert_eq!(installed["certs_installed"], json!(1));

        let other = load_or_generate_enclave_tls("mx.elektrine.com", None, None, None).unwrap();
        let wrong_body =
            serde_json::to_vec(&json!({"fullchain_pem": encode_cert_pem(other.certs[0].as_ref())}))
                .unwrap();
        let (s, _) = dispatch_request(&state, "POST", "/api/v1/tls/cert", auth, &wrong_body);
        assert_eq!(s, 422);

        let (s, train) = dispatch_request(
            &state,
            "POST",
            "/api/v1/bayes/train",
            auth,
            br#"{"label":"spam","buckets":[12,345,1024]}"#,
        );
        assert_eq!(s, 200);
        assert_eq!(train["stats"]["spam_docs"], json!(1));
        assert_eq!(train["stats"]["active_buckets"], json!(3));

        // Second training observation activates those buckets in export_snapshot (min_obs = 2)
        let (s, _) = dispatch_request(
            &state,
            "POST",
            "/api/v1/bayes/train",
            auth,
            br#"{"label":"spam","buckets":[12,345]}"#,
        );
        assert_eq!(s, 200);

        let (s, model_resp) = dispatch_request(&state, "GET", "/api/v1/bayes/model", auth, b"");
        assert_eq!(s, 200);
        assert_eq!(model_resp["ok"], json!(true));
        assert_eq!(model_resp["model"]["spam_docs"], json!(2));
        assert_eq!(
            model_resp["model"]["buckets"],
            json!([[12, 2, 0], [345, 2, 0]])
        );

        let (s, _) = dispatch_request(
            &state,
            "POST",
            "/api/v1/bayes/train",
            auth,
            br#"{"label":"bogus","buckets":[12]}"#,
        );
        assert_eq!(s, 422);
    }

    #[tokio::test]
    async fn control_api_enforces_concurrency_cap_and_slowloris_total_deadline() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let state = Arc::new(ControlApiState {
            api_key: "secret-control-key".to_string(),
            hostname: "mx.elektrine.com".to_string(),
            tls_spki_sha256: "0".repeat(64),
            tls_key_enclave_generated: true,
            tls_csr_pem: None,
            cert_resolver: None,
            split_mx_config: None,
            bayes: None,
        });

        tokio::spawn(serve_control_api_with_limits(
            listener,
            state,
            1,
            Duration::from_millis(120),
        ));

        // 1. Slowloris client occupies the single permit and trickles 1 byte every 35ms.
        let mut c1 = TcpStream::connect(addr).await.unwrap();
        c1.write_all(b"GET /health HTTP/1.1\r\n").await.unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;

        // 2. Concurrent second connection must be dropped immediately by the semaphore cap.
        let mut c2 = TcpStream::connect(addr).await.unwrap();
        let mut probe = [0u8; 1];
        let n2 = timeout(Duration::from_millis(150), c2.read(&mut probe))
            .await
            .expect("second connection must be closed when semaphore is full")
            .unwrap();
        assert_eq!(n2, 0);

        // 3. Trickling on c1 must still hit the total deadline and close.
        let started = Instant::now();
        let mut closed = false;
        for _ in 0..10 {
            tokio::time::sleep(Duration::from_millis(35)).await;
            if c1.write_all(b"X-Pad: a\r\n").await.is_err() {
                closed = true;
                break;
            }
            if let Ok(Ok(0)) = timeout(Duration::from_millis(10), c1.read(&mut probe)).await {
                closed = true;
                break;
            }
        }
        assert!(
            closed,
            "trickling slowloris client must be closed by total deadline"
        );
        assert!(started.elapsed() < Duration::from_millis(500));
    }
}
