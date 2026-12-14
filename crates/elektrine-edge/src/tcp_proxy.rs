use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio::time::timeout;

use crate::config_sync::EdgeMetrics;
use crate::proxy::{accept_next, copy_bidirectional_with_idle_timeout};
use crate::source_token::EdgeSourceHasher;

const UPSTREAM_DIAL_TIMEOUT: Duration = Duration::from_secs(5);
const DEFAULT_MAX_CONNS_PER_SOURCE: usize = 16;
const DEFAULT_CONNECTS_PER_MIN: u64 = 30;
const DEFAULT_TCP_IDLE_TIMEOUT_SECS: u64 = 1800;
const DEFAULT_MAX_GLOBAL_CONNECTIONS: usize = 2048;

const PROXY_V2_SIG: [u8; 12] = [
    0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A,
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TcpPreambleMode {
    None,
    EdgeSource,
    ProxyV2,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TcpForwardRule {
    pub listen_port: u16,
    pub upstream_host: String,
    pub upstream_port: u16,
    pub preamble: TcpPreambleMode,
}

/// Parses comma-separated `EDGE_TCP_FORWARDS` entries:
/// `<listen_port>=<upstream_host>:<upstream_port>[+edge_source|+proxy]`
///
/// Supports bracketed IPv6 upstream hosts like `6697=[2001:db8::1]:6697`.
/// Refuses ports reserved for SSH (22) and HTTP/HTTPS (80, 443).
pub fn parse_tcp_forwards(raw: &str) -> Vec<TcpForwardRule> {
    let mut rules = Vec::new();
    for item in raw.split(',') {
        let trimmed = item.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some((port_str, rhs)) = trimmed.split_once('=') else {
            continue;
        };
        let Ok(listen_port) = port_str.trim().parse::<u16>() else {
            continue;
        };
        if listen_port == 0 || matches!(listen_port, 22 | 80 | 443) {
            continue;
        }
        let (target_str, preamble) = if let Some(base) = rhs.trim().strip_suffix("+edge_source") {
            (base.trim(), TcpPreambleMode::EdgeSource)
        } else if let Some(base) = rhs.trim().strip_suffix("+proxy") {
            (base.trim(), TcpPreambleMode::ProxyV2)
        } else {
            (rhs.trim(), TcpPreambleMode::None)
        };
        let Some((upstream_host, upstream_port)) = split_host_port(target_str) else {
            continue;
        };
        if upstream_host.is_empty() || upstream_port == 0 {
            continue;
        }
        if !is_allowed_tcp_forward_host(&upstream_host) {
            eprintln!(
                "elektrine-edge: rejecting disallowed EDGE_TCP_FORWARDS target {upstream_host}:{upstream_port} on listen_port={listen_port}"
            );
            continue;
        }
        if rules.iter().any(|r: &TcpForwardRule| r.listen_port == listen_port) {
            continue;
        }
        rules.push(TcpForwardRule {
            listen_port,
            upstream_host,
            upstream_port,
            preamble,
        });
    }
    rules
}

fn is_allowed_tcp_forward_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            !v4.is_loopback()
                && !v4.is_unspecified()
                && !v4.is_link_local()
                && !v4.is_multicast()
                && !v4.is_broadcast()
        }
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                !mapped.is_loopback()
                    && !mapped.is_unspecified()
                    && !mapped.is_link_local()
                    && !mapped.is_multicast()
                    && !mapped.is_broadcast()
            } else {
                !v6.is_loopback()
                    && !v6.is_unspecified()
                    && !v6.is_multicast()
                    && !((v6.segments()[0] & 0xffc0) == 0xfe80)
            }
        }
    }
}

fn is_allowed_tcp_forward_host(host: &str) -> bool {
    let trimmed = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if trimmed.is_empty()
        || trimmed == "localhost"
        || trimmed.ends_with(".localhost")
        || trimmed.ends_with(".local")
        || trimmed.ends_with(".internal")
        || trimmed.ends_with(".localdomain")
    {
        return false;
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return is_allowed_tcp_forward_ip(ip);
    }
    true
}

async fn resolve_safe_tcp_forward_addr(host: &str, port: u16) -> Result<SocketAddr, ()> {
    if !is_allowed_tcp_forward_host(host) {
        return Err(());
    }
    let trimmed = host.trim().trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        if !is_allowed_tcp_forward_ip(ip) {
            return Err(());
        }
        return Ok(SocketAddr::new(ip, port));
    }
    let addrs: Vec<SocketAddr> = tokio::net::lookup_host((trimmed, port))
        .await
        .map_err(|_| ())?
        .collect();
    if addrs.is_empty() {
        return Err(());
    }
    for addr in &addrs {
        if !is_allowed_tcp_forward_ip(addr.ip()) {
            return Err(());
        }
    }
    Ok(addrs[0])
}

fn split_host_port(input: &str) -> Option<(String, u16)> {
    if let Some(rest) = input.strip_prefix('[') {
        let (host, after) = rest.split_once(']')?;
        let port_str = after.strip_prefix(':')?;
        let port = port_str.parse::<u16>().ok()?;
        Some((host.to_string(), port))
    } else {
        let (host, port_str) = input.rsplit_once(':')?;
        let port = port_str.parse::<u16>().ok()?;
        Some((host.to_string(), port))
    }
}

/// Per-source concurrent socket + per-minute connect-rate guard keyed strictly
/// by boot-ephemeral SEV-SNP opaque `EdgeSourceHasher` tokens (zero raw IPs).
#[derive(Debug)]
pub struct TcpFloodGuard {
    max_conns_per_source: usize,
    max_connects_per_min: u64,
    active: Mutex<HashMap<String, usize>>,
    rate_buckets: Mutex<HashMap<(String, u64), u64>>,
}

impl TcpFloodGuard {
    pub fn new(max_conns_per_source: usize, max_connects_per_min: u64) -> Self {
        Self {
            max_conns_per_source: max_conns_per_source.max(1),
            max_connects_per_min: max_connects_per_min.max(1),
            active: Mutex::new(HashMap::new()),
            rate_buckets: Mutex::new(HashMap::new()),
        }
    }

    pub fn try_acquire(self: &Arc<Self>, source_token: &str) -> Option<TcpSourcePermit> {
        let now_min = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() / 60)
            .unwrap_or(0);

        let mut active = self.active.lock().ok()?;
        let cur_active = active.get(source_token).copied().unwrap_or(0);
        if cur_active >= self.max_conns_per_source {
            return None;
        }

        {
            let mut buckets = self.rate_buckets.lock().ok()?;
            if buckets.len() > 8192 {
                buckets.retain(|(_, min), _| *min + 2 >= now_min);
            }
            let count = buckets
                .entry((source_token.to_string(), now_min))
                .or_insert(0);
            if *count >= self.max_connects_per_min {
                return None;
            }
            *count = count.saturating_add(1);
        }

        active.insert(source_token.to_string(), cur_active + 1);
        drop(active);

        Some(TcpSourcePermit {
            guard: Arc::clone(self),
            source_token: source_token.to_string(),
        })
    }
}

impl Default for TcpFloodGuard {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_CONNS_PER_SOURCE, DEFAULT_CONNECTS_PER_MIN)
    }
}

pub struct TcpSourcePermit {
    guard: Arc<TcpFloodGuard>,
    source_token: String,
}

impl Drop for TcpSourcePermit {
    fn drop(&mut self) {
        if let Ok(mut active) = self.guard.active.lock()
            && let Some(count) = active.get_mut(&self.source_token)
        {
            if *count <= 1 {
                active.remove(&self.source_token);
            } else {
                *count -= 1;
            }
        }
    }
}

#[derive(Clone)]
pub struct TcpForwardState {
    pub rule: TcpForwardRule,
    pub source_hasher: Arc<EdgeSourceHasher>,
    pub flood_guard: Arc<TcpFloodGuard>,
    pub metrics: Arc<EdgeMetrics>,
    pub max_connections: usize,
    pub idle_timeout: Duration,
    #[cfg(test)]
    pub allow_loopback_for_test: bool,
}

impl TcpForwardState {
    pub fn new(
        rule: TcpForwardRule,
        source_hasher: Arc<EdgeSourceHasher>,
        flood_guard: Arc<TcpFloodGuard>,
        metrics: Arc<EdgeMetrics>,
    ) -> Self {
        Self {
            rule,
            source_hasher,
            flood_guard,
            metrics,
            max_connections: DEFAULT_MAX_GLOBAL_CONNECTIONS,
            idle_timeout: Duration::from_secs(DEFAULT_TCP_IDLE_TIMEOUT_SECS),
            #[cfg(test)]
            allow_loopback_for_test: false,
        }
    }

    #[cfg(test)]
    pub fn with_loopback_allowed_for_test(mut self) -> Self {
        self.allow_loopback_for_test = true;
        self
    }

    pub fn with_limits(mut self, max_connections: usize, idle_timeout: Duration) -> Self {
        self.max_connections = max_connections.max(1);
        self.idle_timeout = idle_timeout.max(Duration::from_millis(50));
        self
    }
}

pub async fn bind_tcp_forward_listener(port: u16) -> std::io::Result<TcpListener> {
    match TcpListener::bind(("::", port)).await {
        Ok(l) => Ok(l),
        Err(_) => TcpListener::bind(("0.0.0.0", port)).await,
    }
}

pub async fn serve_tcp_forward(
    listener: TcpListener,
    state: TcpForwardState,
) -> std::io::Result<()> {
    let semaphore = Arc::new(Semaphore::new(state.max_connections.max(1)));
    loop {
        let (stream, peer_addr) = accept_next(&listener, "tcp forward").await?;
        let _ = stream.set_nodelay(true);
        let Ok(global_permit) = semaphore.clone().try_acquire_owned() else {
            drop(stream);
            continue;
        };
        let source_token = state.source_hasher.hash_ip(peer_addr.ip());
        let Some(source_permit) = state.flood_guard.try_acquire(&source_token) else {
            drop(stream);
            drop(global_permit);
            continue;
        };
        let local_addr = stream.local_addr().ok();
        let state_cloned = state.clone();
        tokio::spawn(async move {
            let _global = global_permit;
            let _source = source_permit;
            let _ =
                handle_tcp_connection(stream, peer_addr, local_addr, source_token, state_cloned)
                    .await;
        });
    }
}

async fn handle_tcp_connection(
    mut client: TcpStream,
    peer_addr: SocketAddr,
    local_addr: Option<SocketAddr>,
    source_token: String,
    state: TcpForwardState,
) -> Result<(), ()> {
    let preamble_bytes = match state.rule.preamble {
        TcpPreambleMode::None => None,
        TcpPreambleMode::EdgeSource => {
            let auth = state.source_hasher.sign_source_token(&source_token).ok_or(())?;
            Some(format!("EES1 {source_token} {auth}\r\n").into_bytes())
        }
        TcpPreambleMode::ProxyV2 => {
            let dst = local_addr.unwrap_or_else(|| {
                SocketAddr::new(
                    match peer_addr.ip() {
                        IpAddr::V4(_) => IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
                        IpAddr::V6(_) => IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED),
                    },
                    state.rule.listen_port,
                )
            });
            Some(encode_proxy_v2(peer_addr, dst))
        }
    };

    #[cfg(test)]
    let allow_loopback = state.allow_loopback_for_test;
    #[cfg(not(test))]
    let allow_loopback = false;

    let mut upstream = if allow_loopback {
        timeout(
            UPSTREAM_DIAL_TIMEOUT,
            TcpStream::connect((
                state.rule.upstream_host.as_str(),
                state.rule.upstream_port,
            )),
        )
        .await
        .map_err(|_| ())?
        .map_err(|_| ())?
    } else {
        // Resolve DNS and enforce SSRF IP validation on every resolved address
        // before connecting, preventing DNS-based loopback SSRF & DNS rebinding.
        let target_addr = timeout(
            UPSTREAM_DIAL_TIMEOUT,
            resolve_safe_tcp_forward_addr(
                state.rule.upstream_host.as_str(),
                state.rule.upstream_port,
            ),
        )
        .await
        .map_err(|_| ())??;
        timeout(UPSTREAM_DIAL_TIMEOUT, TcpStream::connect(target_addr))
            .await
            .map_err(|_| ())?
            .map_err(|_| ())?
    };
    let _ = upstream.set_nodelay(true);

    if let Some(bytes) = preamble_bytes {
        upstream.write_all(&bytes).await.map_err(|_| ())?;
    }

    let (up_bytes, down_bytes) =
        copy_bidirectional_with_idle_timeout(&mut client, &mut upstream, state.idle_timeout)
            .await
            .map_err(|_| ())?;
    let total = usize::try_from(up_bytes + down_bytes).unwrap_or(usize::MAX);
    state.metrics.record_response(200, total);
    Ok(())
}

/// Encodes an HAProxy PROXY protocol v2 binary header (TCP4 or TCP6).
pub fn encode_proxy_v2(src: SocketAddr, dst: SocketAddr) -> Vec<u8> {
    let mut out = Vec::with_capacity(52);
    out.extend_from_slice(&PROXY_V2_SIG);
    out.push(0x21); // v2 + PROXY command

    let src_v4 = match src.ip() {
        IpAddr::V4(v4) => Some(v4),
        IpAddr::V6(v6) => v6.to_ipv4_mapped(),
    };
    let dst_v4 = match dst.ip() {
        IpAddr::V4(v4) => Some(v4),
        IpAddr::V6(v6) => v6.to_ipv4_mapped(),
    };

    match (src_v4, dst_v4) {
        (Some(s4), Some(d4)) => {
            out.push(0x11); // AF_INET + STREAM
            out.extend_from_slice(&12u16.to_be_bytes());
            out.extend_from_slice(&s4.octets());
            out.extend_from_slice(&d4.octets());
            out.extend_from_slice(&src.port().to_be_bytes());
            out.extend_from_slice(&dst.port().to_be_bytes());
        }
        _ => {
            let s6 = match src.ip() {
                IpAddr::V6(v6) => v6,
                IpAddr::V4(v4) => v4.to_ipv6_mapped(),
            };
            let d6 = match dst.ip() {
                IpAddr::V6(v6) => v6,
                IpAddr::V4(v4) => v4.to_ipv6_mapped(),
            };
            out.push(0x21); // AF_INET6 + STREAM
            out.extend_from_slice(&36u16.to_be_bytes());
            out.extend_from_slice(&s6.octets());
            out.extend_from_slice(&d6.octets());
            out.extend_from_slice(&src.port().to_be_bytes());
            out.extend_from_slice(&dst.port().to_be_bytes());
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;

    #[test]
    fn parses_tcp_forward_specs_and_skips_reserved_ports() {
        let rules = parse_tcp_forwards(
            "6697=95.173.206.45:6697, 5222=[2001:db8::1]:5222+proxy, 993=10.0.0.1:993+edge_source, 22=1.2.3.4:22, 443=1.2.3.4:443, 6697=dup:6697",
        );
        assert_eq!(rules.len(), 3);
        assert_eq!(rules[0].listen_port, 6697);
        assert_eq!(rules[0].upstream_host, "95.173.206.45");
        assert_eq!(rules[0].preamble, TcpPreambleMode::None);

        assert_eq!(rules[1].listen_port, 5222);
        assert_eq!(rules[1].upstream_host, "2001:db8::1");
        assert_eq!(rules[1].preamble, TcpPreambleMode::ProxyV2);

        assert_eq!(rules[2].listen_port, 993);
        assert_eq!(rules[2].upstream_host, "10.0.0.1");
        assert_eq!(rules[2].preamble, TcpPreambleMode::EdgeSource);

        // Loopback, link-local, unspecified, and localhost targets MUST be rejected.
        let blocked = parse_tcp_forwards(
            "6697=127.0.0.1:18081, 5222=[::1]:8090, 993=localhost:18082, 587=169.254.169.254:80, 995=0.0.0.0:18081, 5269=[::ffff:127.0.0.1]:18081",
        );
        assert!(blocked.is_empty(), "expected all loopback/link-local targets rejected, got {blocked:?}");
    }

    #[test]
    fn flood_guard_enforces_concurrency_and_connect_rate_caps() {
        let guard = Arc::new(TcpFloodGuard::new(2, 3));
        let p1 = guard.try_acquire("tokA").expect("first");
        let p2 = guard.try_acquire("tokA").expect("second");
        assert!(guard.try_acquire("tokA").is_none()); // concurrency cap hit
        drop(p1);
        let p3 = guard.try_acquire("tokA").expect("third after drop");
        drop(p2);
        drop(p3);
        // Fourth connect in same minute exceeds max_connects_per_min (3).
        assert!(guard.try_acquire("tokA").is_none());
        // Different visitor still allowed.
        assert!(guard.try_acquire("tokB").is_some());
    }

    #[tokio::test]
    async fn forwards_tcp_with_signed_edge_source_preamble() {
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_port = origin.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut sock, _) = origin.accept().await.unwrap();
            let mut buf = Vec::new();
            sock.read_to_end(&mut buf).await.unwrap();
            sock.write_all(&buf).await.unwrap();
            let _ = sock.shutdown().await;
        });

        let hasher = Arc::new(EdgeSourceHasher::from_seed_for_test(
            [0x55u8; 32],
            Some("edge-secret".to_string()),
        ));
        let expected_tok = hasher.hash_ip(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST));
        let expected_auth = hasher.sign_source_token(&expected_tok).unwrap();

        let edge_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let edge_addr = edge_listener.local_addr().unwrap();
        let state = TcpForwardState::new(
            TcpForwardRule {
                listen_port: edge_addr.port(),
                upstream_host: "127.0.0.1".to_string(),
                upstream_port: origin_port,
                preamble: TcpPreambleMode::EdgeSource,
            },
            hasher,
            Arc::new(TcpFloodGuard::default()),
            Arc::new(EdgeMetrics::default()),
        )
        .with_loopback_allowed_for_test();
        tokio::spawn(async move {
            let _ = serve_tcp_forward(edge_listener, state).await;
        });

        let mut client = TcpStream::connect(edge_addr).await.unwrap();
        client.write_all(b"HELLO_TLS").await.unwrap();
        client.shutdown().await.unwrap();
        let mut echoed = Vec::new();
        client.read_to_end(&mut echoed).await.unwrap();
        let got = String::from_utf8_lossy(&echoed);
        let expected_prefix = format!("EES1 {expected_tok} {expected_auth}\r\n");
        assert!(got.starts_with(&expected_prefix), "got={got}");
        assert!(got.ends_with("HELLO_TLS"), "got={got}");
    }

    #[tokio::test]
    async fn forwards_tcp_with_proxy_v2_preamble() {
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_port = origin.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut sock, _) = origin.accept().await.unwrap();
            let mut buf = Vec::new();
            sock.read_to_end(&mut buf).await.unwrap();
            sock.write_all(&buf).await.unwrap();
            let _ = sock.shutdown().await;
        });

        let edge_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let edge_addr = edge_listener.local_addr().unwrap();
        let state = TcpForwardState::new(
            TcpForwardRule {
                listen_port: edge_addr.port(),
                upstream_host: "127.0.0.1".to_string(),
                upstream_port: origin_port,
                preamble: TcpPreambleMode::ProxyV2,
            },
            Arc::new(EdgeSourceHasher::generate(None)),
            Arc::new(TcpFloodGuard::default()),
            Arc::new(EdgeMetrics::default()),
        )
        .with_loopback_allowed_for_test();
        tokio::spawn(async move {
            let _ = serve_tcp_forward(edge_listener, state).await;
        });

        let mut client = TcpStream::connect(edge_addr).await.unwrap();
        client.write_all(b"IRC_TLS").await.unwrap();
        client.shutdown().await.unwrap();
        let mut echoed = Vec::new();
        client.read_to_end(&mut echoed).await.unwrap();
        assert!(echoed.starts_with(&PROXY_V2_SIG));
        assert_eq!(echoed[12], 0x21);
        assert_eq!(echoed[13], 0x11);
        assert!(echoed.ends_with(b"IRC_TLS"));
    }
}
