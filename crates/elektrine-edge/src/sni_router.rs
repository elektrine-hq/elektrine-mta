use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::Semaphore;
use tokio::time::timeout;

use crate::config_sync::{EdgeMetrics, OriginEntry, SharedOriginTable};
use crate::proxy::{accept_next, copy_bidirectional_with_idle_timeout};
use crate::source_token::{ConnSourceGuard, ConnSourceMap, EdgeSourceHasher};
use crate::ssrf;

const MAX_CLIENT_HELLO_BUF: usize = 16 * 1024;
const CLIENT_HELLO_TIMEOUT: Duration = Duration::from_secs(5);
const UPSTREAM_DIAL_TIMEOUT: Duration = Duration::from_secs(5);
const DEFAULT_MAX_CONNECTIONS: usize = 2048;
const DEFAULT_STREAM_IDLE_TIMEOUT: Duration = Duration::from_secs(120);
const QUIC_MAX_DATAGRAM_BYTES: usize = 65_535;
const QUIC_MAX_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

#[derive(Clone)]
pub struct SniRouterState {
    pub origins: SharedOriginTable,
    pub metrics: Arc<EdgeMetrics>,
    pub l7_tls_backend: String,
    pub platform_origin_target: Option<(String, u16)>,
    pub allow_private_origins: bool,
    pub max_connections: usize,
    pub stream_idle_timeout: Duration,
    pub source_hasher: Option<Arc<EdgeSourceHasher>>,
    pub conn_sources: Option<Arc<ConnSourceMap>>,
}

impl SniRouterState {
    pub fn new(
        origins: SharedOriginTable,
        metrics: Arc<EdgeMetrics>,
        l7_tls_backend: String,
    ) -> Self {
        Self {
            origins,
            metrics,
            l7_tls_backend,
            platform_origin_target: None,
            allow_private_origins: false,
            max_connections: DEFAULT_MAX_CONNECTIONS,
            stream_idle_timeout: DEFAULT_STREAM_IDLE_TIMEOUT,
            source_hasher: None,
            conn_sources: None,
        }
    }

    pub fn with_platform_origin_url(mut self, origin_url: Option<&str>) -> Self {
        self.platform_origin_target = origin_url.and_then(parse_origin_host_port);
        self
    }

    pub fn with_source_tracking(
        mut self,
        source_hasher: Arc<EdgeSourceHasher>,
        conn_sources: Arc<ConnSourceMap>,
    ) -> Self {
        self.source_hasher = Some(source_hasher);
        self.conn_sources = Some(conn_sources);
        self
    }

    pub fn with_limits(mut self, max_connections: usize, stream_idle_timeout: Duration) -> Self {
        self.max_connections = max_connections.max(1);
        self.stream_idle_timeout = stream_idle_timeout.max(Duration::from_millis(50));
        self
    }

    pub fn with_allow_private_origins_for_test(mut self, allow: bool) -> Self {
        self.allow_private_origins = allow;
        self
    }
}

pub async fn serve_sni_router(listener: TcpListener, state: SniRouterState) -> std::io::Result<()> {
    let semaphore = Arc::new(Semaphore::new(state.max_connections.max(1)));
    loop {
        let (stream, peer_addr) = accept_next(&listener, "sni router").await?;
        let _ = stream.set_nodelay(true);
        let Ok(permit) = semaphore.clone().try_acquire_owned() else {
            drop(stream);
            continue;
        };
        let state_cloned = state.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let _ = handle_sni_connection(stream, peer_addr.ip(), state_cloned).await;
        });
    }
}

struct QuicUdpSession {
    upstream: Arc<UdpSocket>,
    last_active_ms: Arc<AtomicU64>,
    _source_guard: Option<ConnSourceGuard>,
}

/// Forwards HTTP/3 (QUIC) UDP datagrams on port 443 to the local L7 TLS/QUIC backend
/// (Caddy on `127.0.0.1:18443`) while preserving rotating `ConnSourceMap` tokens per
/// loopback ephemeral port and bounding concurrent UDP sessions.
pub async fn serve_quic_udp_router(
    socket: UdpSocket,
    state: SniRouterState,
) -> std::io::Result<()> {
    let front = Arc::new(socket);
    let backend_addr: SocketAddr = tokio::net::lookup_host(&state.l7_tls_backend)
        .await?
        .next()
        .ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "invalid EDGE_L7_TLS_BACKEND address",
            )
        })?;
    let idle_timeout = state.stream_idle_timeout.min(QUIC_MAX_IDLE_TIMEOUT);
    let max_sessions = state.max_connections.max(1);
    let sessions: Arc<Mutex<HashMap<SocketAddr, QuicUdpSession>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let start_time = Instant::now();
    let mut recv_buf = vec![0u8; QUIC_MAX_DATAGRAM_BYTES];

    loop {
        let (n, peer_addr) = match front.recv_from(&mut recv_buf).await {
            Ok(pair) => pair,
            Err(err) => {
                if matches!(
                    err.kind(),
                    std::io::ErrorKind::Interrupted
                        | std::io::ErrorKind::WouldBlock
                        | std::io::ErrorKind::ConnectionReset
                ) {
                    continue;
                }
                return Err(err);
            }
        };
        if n == 0 {
            continue;
        }
        let now_ms = start_time.elapsed().as_millis().min(u64::MAX as u128) as u64;
        let idle_ms = idle_timeout.as_millis().min(u64::MAX as u128) as u64;

        let existing_upstream = {
            let guard = sessions.lock().ok();
            guard.and_then(|map| {
                map.get(&peer_addr).map(|s| {
                    s.last_active_ms.store(now_ms, Ordering::Relaxed);
                    Arc::clone(&s.upstream)
                })
            })
        };

        let upstream = if let Some(sock) = existing_upstream {
            sock
        } else {
            let mut needs_create = true;
            if let Ok(mut map) = sessions.lock() {
                if map.len() >= max_sessions {
                    map.retain(|_, s| {
                        now_ms.saturating_sub(s.last_active_ms.load(Ordering::Relaxed)) <= idle_ms
                    });
                }
                if map.len() >= max_sessions {
                    needs_create = false;
                }
            }
            if !needs_create {
                continue;
            }

            let bind_addr = if backend_addr.is_ipv6() {
                "[::1]:0"
            } else {
                "127.0.0.1:0"
            };
            let Ok(up_sock) = UdpSocket::bind(bind_addr).await else {
                continue;
            };
            if up_sock.connect(backend_addr).await.is_err() {
                continue;
            }
            let source_guard = if let (Some(hasher), Some(conn_sources), Ok(local_addr)) = (
                state.source_hasher.as_ref(),
                state.conn_sources.as_ref(),
                up_sock.local_addr(),
            ) {
                let token = hasher.hash_ip(peer_addr.ip());
                Some(conn_sources.register(local_addr.port(), token))
            } else {
                None
            };

            let up_arc = Arc::new(up_sock);
            let last_active = Arc::new(AtomicU64::new(now_ms));
            let inserted = if let Ok(mut map) = sessions.lock() {
                if map.len() < max_sessions {
                    map.insert(
                        peer_addr,
                        QuicUdpSession {
                            upstream: Arc::clone(&up_arc),
                            last_active_ms: Arc::clone(&last_active),
                            _source_guard: source_guard,
                        },
                    );
                    true
                } else {
                    false
                }
            } else {
                false
            };
            if !inserted {
                continue;
            }

            let front_clone = Arc::clone(&front);
            let up_reader = Arc::clone(&up_arc);
            let sessions_clone = Arc::clone(&sessions);
            let last_active_reader = Arc::clone(&last_active);
            tokio::spawn(async move {
                let mut down_buf = vec![0u8; QUIC_MAX_DATAGRAM_BYTES];
                loop {
                    match timeout(idle_timeout, up_reader.recv(&mut down_buf)).await {
                        Ok(Ok(m)) if m > 0 => {
                            let cur_ms =
                                start_time.elapsed().as_millis().min(u64::MAX as u128) as u64;
                            last_active_reader.store(cur_ms, Ordering::Relaxed);
                            if front_clone.send_to(&down_buf[..m], peer_addr).await.is_err() {
                                break;
                            }
                        }
                        Ok(Ok(_)) => continue,
                        Ok(Err(_)) => break,
                        Err(_) => {
                            let cur_ms =
                                start_time.elapsed().as_millis().min(u64::MAX as u128) as u64;
                            let last = last_active_reader.load(Ordering::Relaxed);
                            if cur_ms.saturating_sub(last) >= idle_ms {
                                break;
                            }
                        }
                    }
                }
                if let Ok(mut map) = sessions_clone.lock() {
                    map.remove(&peer_addr);
                }
            });

            up_arc
        };

        let _ = upstream.send(&recv_buf[..n]).await;
    }
}

async fn connect_blind_l4_origin(
    origin: &OriginEntry,
    state: &SniRouterState,
) -> Result<TcpStream, ()> {
    let mut candidates: Vec<(String, u16)> = Vec::new();
    if origin.origin_type == "platform" {
        let Some((h, p)) = state.platform_origin_target.as_ref() else {
            return Err(());
        };
        candidates.push((h.clone(), *p));
    } else {
        candidates.push((
            origin
                .origin_host
                .as_deref()
                .unwrap_or(&origin.host)
                .to_string(),
            origin.origin_port.unwrap_or(443),
        ));
        for backup_url in &origin.backup_origin_urls {
            if let Some(hp) = parse_origin_host_port(backup_url) {
                candidates.push(hp);
            }
        }
    }

    let blocked = if state.allow_private_origins {
        Vec::new()
    } else {
        state
            .origins
            .read()
            .ok()
            .map(|g| g.blocked_edge_ips().to_vec())
            .unwrap_or_default()
    };

    for (host, port) in candidates {
        let connected = if state.allow_private_origins {
            timeout(UPSTREAM_DIAL_TIMEOUT, TcpStream::connect((host.as_str(), port)))
                .await
                .ok()
                .and_then(|r| r.ok())
        } else {
            match ssrf::resolve_safe_public_addrs(&host, port, &blocked).await {
                Ok(addrs) => {
                    let mut stream = None;
                    for addr in addrs {
                        if let Ok(Ok(s)) = timeout(UPSTREAM_DIAL_TIMEOUT, TcpStream::connect(addr)).await {
                            stream = Some(s);
                            break;
                        }
                    }
                    stream
                }
                Err(_) => None,
            }
        };
        if let Some(stream) = connected {
            return Ok(stream);
        }
    }

    Err(())
}

async fn handle_sni_connection(
    mut client: TcpStream,
    peer_ip: std::net::IpAddr,
    state: SniRouterState,
) -> Result<(), ()> {
    let initial = read_initial_tls_hello(&mut client).await?;
    let sni = parse_tls_client_hello_sni(&initial);

    let blind_origin = sni
        .as_deref()
        .and_then(|host| lookup_blind_l4_origin(&state.origins, host));

    let mut _source_guard = None;
    let mut upstream = match blind_origin {
        Some(origin) => connect_blind_l4_origin(&origin, &state).await?,
        None => {
            let stream = timeout(UPSTREAM_DIAL_TIMEOUT, TcpStream::connect(&state.l7_tls_backend))
                .await
                .map_err(|_| ())?
                .map_err(|_| ())?;
            if let (Some(hasher), Some(conn_sources), Ok(local_addr)) = (
                state.source_hasher.as_ref(),
                state.conn_sources.as_ref(),
                stream.local_addr(),
            ) {
                let token = hasher.hash_ip(peer_ip);
                _source_guard = Some(conn_sources.register(local_addr.port(), token));
            }
            stream
        }
    };

    let _ = upstream.set_nodelay(true);
    upstream.write_all(&initial).await.map_err(|_| ())?;
    let (up_bytes, down_bytes) =
        copy_bidirectional_with_idle_timeout(&mut client, &mut upstream, state.stream_idle_timeout)
            .await
            .map_err(|_| ())?;

    let total_bytes = initial.len() + usize::try_from(up_bytes + down_bytes).unwrap_or(usize::MAX);
    state.metrics.record_response(200, total_bytes);
    Ok(())
}

fn lookup_blind_l4_origin(origins: &SharedOriginTable, sni: &str) -> Option<OriginEntry> {
    let guard = origins.read().ok()?;
    let entry = guard.lookup(sni)?;
    if entry.mode == "blind_l4" && matches!(entry.origin_type.as_str(), "public" | "platform") {
        Some(entry.clone())
    } else {
        None
    }
}

fn parse_origin_host_port(url: &str) -> Option<(String, u16)> {
    let (scheme, rest) = url.trim().split_once("://")?;
    let authority = rest.split('/').next().unwrap_or(rest).trim();
    if authority.is_empty() {
        return None;
    }
    let default_port = if scheme.eq_ignore_ascii_case("http") {
        80
    } else {
        443
    };
    if let Some(after_bracket) = authority.strip_prefix('[') {
        let (ipv6, port_part) = after_bracket.split_once(']')?;
        let port = match port_part.strip_prefix(':') {
            Some(p) => p.parse::<u16>().ok()?,
            None => default_port,
        };
        return Some((ipv6.to_string(), port));
    }
    match authority.split_once(':') {
        Some((h, p)) if !h.is_empty() => Some((h.to_string(), p.parse::<u16>().ok()?)),
        _ => Some((authority.to_string(), default_port)),
    }
}

async fn read_initial_tls_hello(stream: &mut TcpStream) -> Result<Vec<u8>, ()> {
    let mut buf = Vec::with_capacity(2048);
    let mut chunk = [0u8; 2048];

    loop {
        let n = timeout(CLIENT_HELLO_TIMEOUT, stream.read(&mut chunk))
            .await
            .map_err(|_| ())?
            .map_err(|_| ())?;
        if n == 0 {
            return if buf.is_empty() { Err(()) } else { Ok(buf) };
        }
        if buf.len() + n > MAX_CLIENT_HELLO_BUF {
            return Err(());
        }
        buf.extend_from_slice(&chunk[..n]);

        // If non-TLS, bail immediately so backend handles it (or rejects).
        if buf[0] != 0x16 {
            return Ok(buf);
        }
        if buf.len() >= 5 {
            let rec_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
            if buf.len() >= 5 + rec_len {
                return Ok(buf);
            }
        }
    }
}

/// Parses a TLS ClientHello SNI hostname (extension `0x0000`, name_type `0x00`) without
/// terminating TLS or touching private keys.
pub fn parse_tls_client_hello_sni(buf: &[u8]) -> Option<String> {
    if buf.len() < 5 || buf[0] != 0x16 {
        return None;
    }
    let rec_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
    let rec_end = 5usize.checked_add(rec_len)?;
    if buf.len() < rec_end || rec_len < 4 {
        return None;
    }

    let hs = &buf[5..rec_end];
    if hs[0] != 0x01 {
        return None;
    }
    let hs_len = ((hs[1] as usize) << 16) | ((hs[2] as usize) << 8) | (hs[3] as usize);
    if hs.len() < 4 + hs_len {
        return None;
    }
    let body = &hs[4..4 + hs_len];

    if body.len() < 34 {
        return None;
    }
    let mut pos = 34usize;

    let sid_len = *body.get(pos)? as usize;
    pos = pos.checked_add(1)?.checked_add(sid_len)?;

    let cs_bytes = body.get(pos..pos + 2)?;
    let cs_len = u16::from_be_bytes([cs_bytes[0], cs_bytes[1]]) as usize;
    pos = pos.checked_add(2)?.checked_add(cs_len)?;

    let comp_len = *body.get(pos)? as usize;
    pos = pos.checked_add(1)?.checked_add(comp_len)?;

    let ext_total_bytes = body.get(pos..pos + 2)?;
    let ext_total_len = u16::from_be_bytes([ext_total_bytes[0], ext_total_bytes[1]]) as usize;
    pos = pos.checked_add(2)?;
    let ext_end = pos.checked_add(ext_total_len)?;
    if body.len() < ext_end {
        return None;
    }

    let mut ext_pos = pos;
    while ext_pos + 4 <= ext_end {
        let ext_type = u16::from_be_bytes([body[ext_pos], body[ext_pos + 1]]);
        let ext_len = u16::from_be_bytes([body[ext_pos + 2], body[ext_pos + 3]]) as usize;
        ext_pos += 4;
        let data_end = ext_pos.checked_add(ext_len)?;
        if data_end > ext_end {
            return None;
        }
        if ext_type == 0x0000 {
            return parse_sni_extension(&body[ext_pos..data_end]);
        }
        ext_pos = data_end;
    }
    None
}

fn parse_sni_extension(ext: &[u8]) -> Option<String> {
    if ext.len() < 2 {
        return None;
    }
    let list_len = u16::from_be_bytes([ext[0], ext[1]]) as usize;
    if ext.len() < 2 + list_len {
        return None;
    }
    let mut pos = 2usize;
    let end = 2 + list_len;
    while pos + 3 <= end {
        let name_type = ext[pos];
        let name_len = u16::from_be_bytes([ext[pos + 1], ext[pos + 2]]) as usize;
        pos += 3;
        let name_end = pos.checked_add(name_len)?;
        if name_end > end {
            return None;
        }
        if name_type == 0x00 {
            let raw = std::str::from_utf8(&ext[pos..name_end]).ok()?;
            if (1..=253).contains(&raw.len())
                && raw
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
            {
                return Some(raw.to_ascii_lowercase());
            }
            return None;
        }
        pos = name_end;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::RwLock;

    use crate::config_sync::OriginTable;

    fn build_synthetic_client_hello(sni: &str) -> Vec<u8> {
        let name_bytes = sni.as_bytes();
        let mut sni_ext = Vec::new();
        let list_len = (1 + 2 + name_bytes.len()) as u16;
        sni_ext.extend_from_slice(&list_len.to_be_bytes());
        sni_ext.push(0x00);
        sni_ext.extend_from_slice(&(name_bytes.len() as u16).to_be_bytes());
        sni_ext.extend_from_slice(name_bytes);

        let mut extensions = Vec::new();
        extensions.extend_from_slice(&0x0000u16.to_be_bytes());
        extensions.extend_from_slice(&(sni_ext.len() as u16).to_be_bytes());
        extensions.extend_from_slice(&sni_ext);

        let mut hello_body = Vec::new();
        hello_body.extend_from_slice(&[0x03, 0x03]);
        hello_body.extend_from_slice(&[0x11u8; 32]);
        hello_body.push(0x00);
        hello_body.extend_from_slice(&2u16.to_be_bytes());
        hello_body.extend_from_slice(&[0x13, 0x01]);
        hello_body.push(0x01);
        hello_body.push(0x00);
        hello_body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
        hello_body.extend_from_slice(&extensions);

        let hs_len = hello_body.len();
        let mut handshake = vec![
            0x01,
            ((hs_len >> 16) & 0xff) as u8,
            ((hs_len >> 8) & 0xff) as u8,
            (hs_len & 0xff) as u8,
        ];
        handshake.extend_from_slice(&hello_body);

        let mut record = vec![0x16, 0x03, 0x01];
        record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
        record.extend_from_slice(&handshake);
        record
    }

    #[test]
    fn extracts_sni_and_rejects_malformed_inputs() {
        let ch = build_synthetic_client_hello("ZeroKnowledge.Example.COM");
        assert_eq!(
            parse_tls_client_hello_sni(&ch).as_deref(),
            Some("zeroknowledge.example.com")
        );
        assert_eq!(parse_tls_client_hello_sni(b"GET / HTTP/1.1\r\n"), None);
        assert_eq!(parse_tls_client_hello_sni(&ch[..12]), None);
    }

    #[tokio::test]
    async fn routes_blind_l4_directly_and_l7_to_caddy_backend() {
        let blind_origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let blind_port = blind_origin.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut sock, _) = blind_origin.accept().await.unwrap();
            let mut buf = vec![0u8; 4096];
            let n = sock.read(&mut buf).await.unwrap();
            assert_eq!(
                parse_tls_client_hello_sni(&buf[..n]).as_deref(),
                Some("blind.example.com")
            );
            sock.write_all(b"BLIND_ORIGIN_OK").await.unwrap();
        });

        let l7_backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let l7_addr = l7_backend.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut sock, _) = l7_backend.accept().await.unwrap();
            let mut buf = vec![0u8; 4096];
            let _n = sock.read(&mut buf).await.unwrap();
            sock.write_all(b"L7_BACKEND_OK").await.unwrap();
        });

        let mut table = OriginTable::default();
        table.insert_for_test(OriginEntry {
            host: "blind.example.com".to_string(),
            origin_type: "public".to_string(),
            origin_scheme: Some("https".to_string()),
            origin_host: Some("127.0.0.1".to_string()),
            origin_port: Some(blind_port),
            origin_host_header: Some("blind.example.com".to_string()),
            atomine_gate: false,
            mode: "blind_l4".to_string(),
            strip_client_ip: true,
            origin_tls_verify: true,
            send_edge_source_token: false,
            ..OriginEntry::default()
        });
        table.insert_for_test(OriginEntry {
            host: "l7.example.com".to_string(),
            origin_type: "public".to_string(),
            origin_scheme: Some("https".to_string()),
            origin_host: Some("127.0.0.1".to_string()),
            origin_port: Some(8080),
            origin_host_header: Some("l7.example.com".to_string()),
            atomine_gate: false,
            mode: "confidential_l7".to_string(),
            strip_client_ip: true,
            origin_tls_verify: true,
            send_edge_source_token: false,
            ..OriginEntry::default()
        });

        let origins = Arc::new(RwLock::new(table));
        let metrics = Arc::new(EdgeMetrics::default());
        let state = SniRouterState::new(origins, metrics, l7_addr.to_string())
            .with_allow_private_origins_for_test(true);

        let router_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let router_addr = router_listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = serve_sni_router(router_listener, state).await;
        });

        let mut c1 = TcpStream::connect(router_addr).await.unwrap();
        c1.write_all(&build_synthetic_client_hello("blind.example.com"))
            .await
            .unwrap();
        let mut resp1 = Vec::new();
        c1.read_to_end(&mut resp1).await.unwrap();
        assert_eq!(resp1, b"BLIND_ORIGIN_OK");

        let mut c2 = TcpStream::connect(router_addr).await.unwrap();
        c2.write_all(&build_synthetic_client_hello("l7.example.com"))
            .await
            .unwrap();
        let mut resp2 = Vec::new();
        c2.read_to_end(&mut resp2).await.unwrap();
        assert_eq!(resp2, b"L7_BACKEND_OK");
    }

    #[tokio::test]
    async fn enforces_idle_timeout_on_stalled_blind_l4_origin() {
        let stalled_origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let stalled_port = stalled_origin.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (_sock, _) = stalled_origin.accept().await.unwrap();
            tokio::time::sleep(Duration::from_secs(5)).await;
        });

        let mut table = OriginTable::default();
        table.insert_for_test(OriginEntry {
            host: "stall.example.com".to_string(),
            origin_type: "public".to_string(),
            origin_scheme: Some("https".to_string()),
            origin_host: Some("127.0.0.1".to_string()),
            origin_port: Some(stalled_port),
            origin_host_header: Some("stall.example.com".to_string()),
            atomine_gate: false,
            mode: "blind_l4".to_string(),
            strip_client_ip: true,
            origin_tls_verify: true,
            send_edge_source_token: false,
            ..OriginEntry::default()
        });

        let state = SniRouterState::new(
            Arc::new(RwLock::new(table)),
            Arc::new(EdgeMetrics::default()),
            "127.0.0.1:1".to_string(),
        )
        .with_allow_private_origins_for_test(true)
        .with_limits(16, Duration::from_millis(80));

        let router_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let router_addr = router_listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = serve_sni_router(router_listener, state).await;
        });

        let mut client = TcpStream::connect(router_addr).await.unwrap();
        client
            .write_all(&build_synthetic_client_hello("stall.example.com"))
            .await
            .unwrap();
        let mut buf = Vec::new();
        let res = timeout(Duration::from_secs(1), client.read_to_end(&mut buf)).await;
        assert!(res.is_ok(), "stalled stream should close before 1s");
    }

    #[tokio::test]
    async fn blind_l4_fails_over_to_backup_origin_when_primary_unreachable() {
        // Bind and immediately drop a listener to get a guaranteed-closed port for primary.
        let closed = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead_port = closed.local_addr().unwrap().port();
        drop(closed);

        let backup_origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let backup_port = backup_origin.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut sock, _) = backup_origin.accept().await.unwrap();
            let mut buf = vec![0u8; 4096];
            let n = sock.read(&mut buf).await.unwrap();
            assert_eq!(
                parse_tls_client_hello_sni(&buf[..n]).as_deref(),
                Some("failover.example.com")
            );
            sock.write_all(b"BACKUP_ORIGIN_OK").await.unwrap();
        });

        let mut table = OriginTable::default();
        table.insert_for_test(OriginEntry {
            host: "failover.example.com".to_string(),
            origin_type: "public".to_string(),
            origin_scheme: Some("https".to_string()),
            origin_host: Some("127.0.0.1".to_string()),
            origin_port: Some(dead_port),
            origin_host_header: Some("failover.example.com".to_string()),
            mode: "blind_l4".to_string(),
            backup_origin_urls: vec![format!("https://127.0.0.1:{backup_port}")],
            ..OriginEntry::default()
        });

        let state = SniRouterState::new(
            Arc::new(RwLock::new(table)),
            Arc::new(EdgeMetrics::default()),
            "127.0.0.1:1".to_string(),
        )
        .with_allow_private_origins_for_test(true);

        let router_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let router_addr = router_listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = serve_sni_router(router_listener, state).await;
        });

        let mut client = TcpStream::connect(router_addr).await.unwrap();
        client
            .write_all(&build_synthetic_client_hello("failover.example.com"))
            .await
            .unwrap();
        let mut resp = Vec::new();
        client.read_to_end(&mut resp).await.unwrap();
        assert_eq!(resp, b"BACKUP_ORIGIN_OK");
    }

    #[tokio::test]
    async fn quic_udp_router_forwards_datagrams_and_registers_source_token() {
        let backend_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let backend_addr = backend_udp.local_addr().unwrap();

        let conn_sources = Arc::new(ConnSourceMap::default());
        let hasher = Arc::new(EdgeSourceHasher::from_seed_for_test([0x44u8; 32], None));
        let conn_sources_check = Arc::clone(&conn_sources);
        let hasher_check = Arc::clone(&hasher);

        tokio::spawn(async move {
            let mut buf = [0u8; 1024];
            let (n, src) = backend_udp.recv_from(&mut buf).await.unwrap();
            assert_eq!(&buf[..n], b"QUIC_INITIAL_PACKET");
            let expected_tok = hasher_check.hash_ip(std::net::IpAddr::V4(
                std::net::Ipv4Addr::new(127, 0, 0, 1),
            ));
            assert_eq!(
                conn_sources_check.lookup(src.port()).as_deref(),
                Some(expected_tok.as_str())
            );
            backend_udp.send_to(b"QUIC_SERVER_HELLO", src).await.unwrap();
        });

        let front_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let front_addr = front_udp.local_addr().unwrap();
        let state = SniRouterState::new(
            Arc::new(RwLock::new(OriginTable::default())),
            Arc::new(EdgeMetrics::default()),
            backend_addr.to_string(),
        )
        .with_source_tracking(hasher, conn_sources)
        .with_limits(16, Duration::from_secs(5));

        tokio::spawn(async move {
            let _ = serve_quic_udp_router(front_udp, state).await;
        });

        let client_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client_udp
            .send_to(b"QUIC_INITIAL_PACKET", front_addr)
            .await
            .unwrap();
        let mut resp = [0u8; 256];
        let (n, _) = timeout(Duration::from_secs(2), client_udp.recv_from(&mut resp))
            .await
            .expect("timed out waiting for QUIC reply")
            .unwrap();
        assert_eq!(&resp[..n], b"QUIC_SERVER_HELLO");
    }
}
