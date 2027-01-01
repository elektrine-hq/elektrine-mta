use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::Semaphore;
use tokio::time::{timeout, timeout_at};
use tokio_rustls::TlsAcceptor;

use crate::atomine::AtomineEdgeGate;
use crate::config_sync::{
    EdgeMetrics, OriginEntry, SharedOriginTable, is_platform_blind_l4_host, is_platform_host,
};
use crate::edge_intel::EdgeIntelTable;
use crate::pow_l4::{
    BlindL4ConnGuard, PowBlindL4Gate, ThresholdHandshakeGuard, ip_matches_bypass_list,
};
use crate::proxy::{EdgeProxyState, accept_next, copy_bidirectional_with_idle_timeout};
use crate::source_token::{ConnProto, ConnSourceGuard, ConnSourceMap, EdgeSourceHasher};
use crate::ssrf;
use crate::threshold_tls::DynamicThresholdP256CertResolver;

const MAX_CLIENT_HELLO_BUF: usize = 16 * 1024;
const CLIENT_HELLO_TIMEOUT: Duration = Duration::from_secs(5);
const UPSTREAM_DIAL_TIMEOUT: Duration = Duration::from_secs(5);
const DEFAULT_MAX_CONNECTIONS: usize = 2048;
const DEFAULT_STREAM_IDLE_TIMEOUT: Duration = Duration::from_secs(120);
const QUIC_MAX_DATAGRAM_BYTES: usize = 65_535;
const QUIC_SESSION_BUF_BYTES: usize = 4096;
const QUIC_MIN_INITIAL_DATAGRAM_BYTES: usize = 1200;
const QUIC_MAX_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const QUIC_DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(4);
const QUIC_DEFAULT_MAX_SESSIONS_PER_IP: usize = 16;
const ACME_TLS_ALPN_MAX_LIFETIME: Duration = Duration::from_secs(5);
const ACME_TLS_ALPN_MAX_BYTES: u64 = 16 * 1024;
const ACME_TLS_ALPN_RATE_WINDOW_SECS: u64 = 60;
const ACME_TLS_ALPN_MAX_PER_IP_WINDOW: u32 = 10;
const ACME_TLS_ALPN_MAX_TRACKED_IPS: usize = 16_384;

#[derive(Clone)]
pub struct ThresholdTlsRouter {
    pub resolver: Arc<DynamicThresholdP256CertResolver>,
    pub acceptor: TlsAcceptor,
    pub proxy_state: EdgeProxyState,
}

#[derive(Clone)]
pub struct SniRouterState {
    pub origins: SharedOriginTable,
    pub metrics: Arc<EdgeMetrics>,
    pub l7_tls_backend: String,
    pub platform_origin_target: Option<(String, u16)>,
    pub allow_private_origins: bool,
    pub max_connections: usize,
    pub max_quic_sessions_per_ip: usize,
    pub quic_handshake_timeout: Duration,
    pub stream_idle_timeout: Duration,
    pub source_hasher: Option<Arc<EdgeSourceHasher>>,
    pub conn_sources: Option<Arc<ConnSourceMap>>,
    pub threshold_tls: Option<ThresholdTlsRouter>,
    pub pow_l4_gate: Arc<PowBlindL4Gate>,
    pub threshold_hs_guard: Arc<ThresholdHandshakeGuard>,
    pub blind_l4_conn_guard: Arc<BlindL4ConnGuard>,
    pub edge_intel: Arc<EdgeIntelTable>,
    acme_alpn_rate: Arc<Mutex<HashMap<IpAddr, (u64, u32)>>>,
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
            max_quic_sessions_per_ip: QUIC_DEFAULT_MAX_SESSIONS_PER_IP,
            quic_handshake_timeout: QUIC_DEFAULT_HANDSHAKE_TIMEOUT,
            stream_idle_timeout: DEFAULT_STREAM_IDLE_TIMEOUT,
            source_hasher: None,
            conn_sources: None,
            threshold_tls: None,
            pow_l4_gate: Arc::new(PowBlindL4Gate::default()),
            threshold_hs_guard: Arc::new(ThresholdHandshakeGuard::default()),
            blind_l4_conn_guard: Arc::new(BlindL4ConnGuard::default()),
            edge_intel: Arc::new(EdgeIntelTable::default()),
            acme_alpn_rate: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    fn allow_acme_alpn_attempt(&self, peer_ip: IpAddr, now_unix: u64) -> bool {
        let key_ip = match crate::edge_intel::canonical_ip(peer_ip) {
            IpAddr::V4(v4) => IpAddr::V4(v4),
            IpAddr::V6(v6) => {
                let o = v6.octets();
                IpAddr::V6(std::net::Ipv6Addr::from([
                    o[0], o[1], o[2], o[3], o[4], o[5], o[6], o[7], 0, 0, 0, 0, 0, 0, 0, 0,
                ]))
            }
        };
        let win = now_unix / ACME_TLS_ALPN_RATE_WINDOW_SECS;
        let Ok(mut map) = self.acme_alpn_rate.lock() else {
            return false;
        };
        if map.len() >= ACME_TLS_ALPN_MAX_TRACKED_IPS && !map.contains_key(&key_ip) {
            map.retain(|_, (w, _)| *w == win);
            if map.len() >= ACME_TLS_ALPN_MAX_TRACKED_IPS {
                return false;
            }
        }
        let entry = map.entry(key_ip).or_insert((win, 0));
        if entry.0 != win {
            entry.0 = win;
            entry.1 = 0;
        }
        entry.1 = entry.1.saturating_add(1);
        entry.1 <= ACME_TLS_ALPN_MAX_PER_IP_WINDOW
    }

    pub fn with_pow_l4_gate(mut self, gate: Arc<PowBlindL4Gate>) -> Self {
        self.pow_l4_gate = gate;
        self
    }

    pub fn with_threshold_handshake_guard(mut self, guard: Arc<ThresholdHandshakeGuard>) -> Self {
        self.threshold_hs_guard = guard;
        self
    }

    pub fn with_blind_l4_conn_guard(mut self, guard: Arc<BlindL4ConnGuard>) -> Self {
        self.blind_l4_conn_guard = guard;
        self
    }

    pub fn with_edge_intel(mut self, intel: Arc<EdgeIntelTable>) -> Self {
        self.edge_intel = intel;
        self
    }

    pub fn with_threshold_tls(mut self, router: ThresholdTlsRouter) -> Self {
        self.threshold_tls = Some(router);
        self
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

    pub fn with_quic_limits(
        mut self,
        max_sessions_per_ip: usize,
        handshake_timeout: Duration,
    ) -> Self {
        self.max_quic_sessions_per_ip = max_sessions_per_ip.max(1);
        self.quic_handshake_timeout = handshake_timeout.max(Duration::from_millis(50));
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
    established: Arc<AtomicBool>,
    _source_guard: Option<ConnSourceGuard>,
}

#[derive(Default)]
struct QuicSessionTable {
    sessions: HashMap<SocketAddr, QuicUdpSession>,
    per_ip_counts: HashMap<IpAddr, usize>,
}

impl QuicSessionTable {
    fn remove_peer(&mut self, peer: &SocketAddr) {
        if self.sessions.remove(peer).is_some()
            && let Some(cnt) = self.per_ip_counts.get_mut(&peer.ip())
        {
            if *cnt <= 1 {
                self.per_ip_counts.remove(&peer.ip());
            } else {
                *cnt -= 1;
            }
        }
    }

    fn prune_expired(&mut self, now_ms: u64, handshake_ms: u64, idle_ms: u64) {
        let mut expired = Vec::new();
        for (addr, session) in &self.sessions {
            let limit = if session.established.load(Ordering::Relaxed) {
                idle_ms
            } else {
                handshake_ms
            };
            if now_ms.saturating_sub(session.last_active_ms.load(Ordering::Relaxed)) > limit {
                expired.push(*addr);
            }
        }
        for addr in expired {
            self.remove_peer(&addr);
        }
    }
}

/// Validates that an unauthenticated first UDP datagram is a syntactically valid
/// RFC 9000 / RFC 9369 QUIC Initial packet (>= 1200 bytes, Long Header + Fixed Bit,
/// non-zero version, Initial packet type, valid CID lengths) before allocating any
/// loopback socket, Tokio task, or session slot.
pub fn is_valid_quic_initial_packet(pkt: &[u8]) -> bool {
    if pkt.len() < QUIC_MIN_INITIAL_DATAGRAM_BYTES {
        return false;
    }
    let first = pkt[0];
    // Long header bit (0x80) and Fixed bit (0x40) must both be set.
    if (first & 0xC0) != 0xC0 {
        return false;
    }
    let version = u32::from_be_bytes([pkt[1], pkt[2], pkt[3], pkt[4]]);
    if version == 0 {
        return false;
    }
    let pkt_type = (first & 0x30) >> 4;
    let valid_initial_type = match version {
        // QUIC v2 (RFC 9369): Initial packet type is 0b01.
        0x6B33_43CF => pkt_type == 0x01,
        // QUIC v1 (RFC 9000) and standard drafts: Initial packet type is 0b00.
        _ => pkt_type == 0x00,
    };
    if !valid_initial_type {
        return false;
    }
    let dcid_len = pkt[5] as usize;
    if dcid_len > 20 || 6 + dcid_len >= pkt.len() {
        return false;
    }
    let scid_len = pkt[6 + dcid_len] as usize;
    if scid_len > 20 || 7 + dcid_len + scid_len >= pkt.len() {
        return false;
    }
    true
}

const QUIC_V1_VERSION: u32 = 0x0000_0001;
const QUIC_V2_VERSION: u32 = 0x6B33_43CF;

/// RFC 9001 Section 5.2 QUIC v1 Initial Salt.
const QUIC_V1_INITIAL_SALT: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c,
    0xad, 0xcc, 0xbb, 0x7f, 0x0a,
];

/// RFC 9369 Section 5.2 QUIC v2 Initial Salt.
const QUIC_V2_INITIAL_SALT: [u8; 20] = [
    0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d,
    0xcb, 0xf9, 0xbd, 0x2e, 0xd9,
];

struct QuicHkdfLen(usize);

impl ring::hkdf::KeyType for QuicHkdfLen {
    fn len(&self) -> usize {
        self.0
    }
}

fn quic_hkdf_expand_label(prk: &ring::hkdf::Prk, label: &[u8], out: &mut [u8]) -> Option<()> {
    let full_label_len = 6usize.checked_add(label.len())?;
    if full_label_len > 255 || out.len() > u16::MAX as usize {
        return None;
    }
    let mut info = Vec::with_capacity(2 + 1 + full_label_len + 1);
    info.extend_from_slice(&(out.len() as u16).to_be_bytes());
    info.push(full_label_len as u8);
    info.extend_from_slice(b"tls13 ");
    info.extend_from_slice(label);
    info.push(0u8);
    prk.expand(&[info.as_slice()], QuicHkdfLen(out.len()))
        .ok()?
        .fill(out)
        .ok()
}

fn read_quic_varint(buf: &[u8], pos: &mut usize) -> Option<u64> {
    let first = *buf.get(*pos)?;
    let prefix = first >> 6;
    let len = 1usize << prefix;
    if buf.len().saturating_sub(*pos) < len {
        return None;
    }
    let mut val = (first & 0x3f) as u64;
    for i in 1..len {
        val = (val << 8) | (buf[*pos + i] as u64);
    }
    *pos += len;
    Some(val)
}

/// Decrypts an RFC 9001 (QUIC v1) or RFC 9369 (QUIC v2) Client Initial packet
/// using the well-known Initial salt + DCID, reassembles its CRYPTO frame(s),
/// and extracts the TLS 1.3 ClientHello SNI hostname (extension `0x0000`).
pub fn extract_quic_initial_sni(pkt: &[u8]) -> Option<String> {
    if !is_valid_quic_initial_packet(pkt) {
        return None;
    }
    let first = pkt[0];
    let version = u32::from_be_bytes([pkt[1], pkt[2], pkt[3], pkt[4]]);
    let (salt, key_label, iv_label, hp_label) = match version {
        QUIC_V1_VERSION => (
            &QUIC_V1_INITIAL_SALT,
            b"quic key".as_slice(),
            b"quic iv".as_slice(),
            b"quic hp".as_slice(),
        ),
        QUIC_V2_VERSION => (
            &QUIC_V2_INITIAL_SALT,
            b"quicv2 key".as_slice(),
            b"quicv2 iv".as_slice(),
            b"quicv2 hp".as_slice(),
        ),
        _ => return None,
    };

    let dcid_len = pkt[5] as usize;
    let dcid = pkt.get(6..6 + dcid_len)?;
    let mut pos = 6 + dcid_len;
    let scid_len = *pkt.get(pos)? as usize;
    pos = pos.checked_add(1)?.checked_add(scid_len)?;
    let token_len = usize::try_from(read_quic_varint(pkt, &mut pos)?).ok()?;
    pos = pos.checked_add(token_len)?;
    let payload_len = usize::try_from(read_quic_varint(pkt, &mut pos)?).ok()?;

    let pn_offset = pos;
    let pkt_end = pn_offset.checked_add(payload_len)?;
    if pkt_end > pkt.len() || payload_len < 4 + 16 {
        return None;
    }

    let sample_start = pn_offset.checked_add(4)?;
    let sample = pkt.get(sample_start..sample_start + 16)?;

    // Derive RFC 9001 / RFC 9369 client Initial keys from salt + DCID.
    let initial_prk = ring::hkdf::Salt::new(ring::hkdf::HKDF_SHA256, salt).extract(dcid);
    let mut client_initial_secret = [0u8; 32];
    quic_hkdf_expand_label(&initial_prk, b"client in", &mut client_initial_secret)?;
    let client_prk =
        ring::hkdf::Prk::new_less_safe(ring::hkdf::HKDF_SHA256, &client_initial_secret);

    let mut quic_key = [0u8; 16];
    let mut quic_iv = [0u8; 12];
    let mut quic_hp = [0u8; 16];
    quic_hkdf_expand_label(&client_prk, key_label, &mut quic_key)?;
    quic_hkdf_expand_label(&client_prk, iv_label, &mut quic_iv)?;
    quic_hkdf_expand_label(&client_prk, hp_label, &mut quic_hp)?;

    // Remove AES-128-ECB header protection.
    let hp_key =
        ring::aead::quic::HeaderProtectionKey::new(&ring::aead::quic::AES_128, &quic_hp).ok()?;
    let mask = hp_key.new_mask(sample).ok()?;
    let unmasked_first = first ^ (mask[0] & 0x0f);
    let pn_len = ((unmasked_first & 0x03) as usize) + 1;
    if payload_len < pn_len + 16 {
        return None;
    }

    let mut pn_bytes = [0u8; 4];
    let mut pn: u64 = 0;
    for i in 0..pn_len {
        let b = pkt[pn_offset + i] ^ mask[1 + i];
        pn_bytes[i] = b;
        pn = (pn << 8) | (b as u64);
    }

    // Reconstruct unprotected header AAD.
    let mut aad = pkt[..pn_offset + pn_len].to_vec();
    aad[0] = unmasked_first;
    aad[pn_offset..pn_offset + pn_len].copy_from_slice(&pn_bytes[..pn_len]);

    let mut nonce = quic_iv;
    let pn_be = pn.to_be_bytes();
    for i in 0..8 {
        nonce[4 + i] ^= pn_be[i];
    }

    let aead_key = ring::aead::LessSafeKey::new(
        ring::aead::UnboundKey::new(&ring::aead::AES_128_GCM, &quic_key).ok()?,
    );
    let mut payload = pkt[pn_offset + pn_len..pkt_end].to_vec();
    let plaintext = aead_key
        .open_in_place(
            ring::aead::Nonce::assume_unique_for_key(nonce),
            ring::aead::Aad::from(aad.as_slice()),
            &mut payload,
        )
        .ok()?;

    // Extract and reassemble CRYPTO frames (type 0x06) starting at offset 0.
    let mut crypto_segments: Vec<(usize, &[u8])> = Vec::new();
    let mut fpos = 0usize;
    let mut total_crypto_bytes = 0usize;
    while fpos < plaintext.len() {
        let ftype = read_quic_varint(plaintext, &mut fpos)?;
        match ftype {
            0x00 | 0x01 => {
                // PADDING / PING
            }
            0x02 | 0x03 => {
                // ACK / ACK_ECN
                let _largest = read_quic_varint(plaintext, &mut fpos)?;
                let _delay = read_quic_varint(plaintext, &mut fpos)?;
                let range_count = read_quic_varint(plaintext, &mut fpos)?;
                let _first_range = read_quic_varint(plaintext, &mut fpos)?;
                if range_count > 64 {
                    break;
                }
                for _ in 0..range_count {
                    let _gap = read_quic_varint(plaintext, &mut fpos)?;
                    let _ack_range = read_quic_varint(plaintext, &mut fpos)?;
                }
                if ftype == 0x03 {
                    let _ect0 = read_quic_varint(plaintext, &mut fpos)?;
                    let _ect1 = read_quic_varint(plaintext, &mut fpos)?;
                    let _ce = read_quic_varint(plaintext, &mut fpos)?;
                }
            }
            0x06 => {
                // CRYPTO frame
                let off = usize::try_from(read_quic_varint(plaintext, &mut fpos)?).ok()?;
                let len = usize::try_from(read_quic_varint(plaintext, &mut fpos)?).ok()?;
                let end = fpos.checked_add(len)?;
                if end > plaintext.len() {
                    return None;
                }
                total_crypto_bytes = total_crypto_bytes.saturating_add(len);
                if total_crypto_bytes > MAX_CLIENT_HELLO_BUF {
                    return None;
                }
                crypto_segments.push((off, &plaintext[fpos..end]));
                fpos = end;
            }
            _ => break,
        }
    }

    if crypto_segments.is_empty() {
        return None;
    }
    crypto_segments.sort_by_key(|(off, _)| *off);
    let mut crypto_buf = Vec::with_capacity(total_crypto_bytes);
    for (off, seg) in crypto_segments {
        if off > crypto_buf.len() {
            break;
        }
        let overlap = crypto_buf.len() - off;
        if overlap < seg.len() {
            crypto_buf.extend_from_slice(&seg[overlap..]);
        }
    }

    parse_tls_client_hello_handshake_info(&crypto_buf, true).sni
}

/// Returns `true` when an incoming QUIC Initial packet MUST be dropped before
/// reaching Caddy because its SNI matches Threshold-TLS or `blind_l4` (or
/// cannot be decrypted/parsed while Threshold-TLS or `blind_l4` is active).
fn should_drop_quic_initial_packet(pkt: &[u8], state: &SniRouterState) -> bool {
    let threshold_active = state.threshold_tls.is_some();
    let blind_l4_active = state
        .origins
        .read()
        .ok()
        .is_some_and(|table| table.has_blind_l4_origins());
    if let Some(sni) = extract_quic_initial_sni(pkt) {
        let matches_threshold = state
            .threshold_tls
            .as_ref()
            .is_some_and(|t| t.resolver.matches_sni(&sni));
        let matches_blind_l4 = state
            .origins
            .read()
            .ok()
            .is_some_and(|table| table.is_blind_l4_host(&sni));
        matches_threshold || matches_blind_l4
    } else {
        threshold_active || blind_l4_active
    }
}

/// Forwards HTTP/3 (QUIC) UDP datagrams on port 443 to the local L7 TLS/QUIC backend
/// (Caddy on `127.0.0.1:18443`) while preserving rotating `ConnSourceMap` tokens per
/// `(ConnProto::Udp, ephemeral_port)` and bounding concurrent and per-IP UDP sessions.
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
    let handshake_timeout = state.quic_handshake_timeout.min(idle_timeout);
    let max_sessions = state.max_connections.max(1);
    let max_per_ip = state.max_quic_sessions_per_ip.max(1);
    let table: Arc<Mutex<QuicSessionTable>> = Arc::new(Mutex::new(QuicSessionTable::default()));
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
        let handshake_ms = handshake_timeout.as_millis().min(u64::MAX as u128) as u64;

        let existing_upstream = {
            let guard = table.lock().ok();
            guard.and_then(|tbl| {
                tbl.sessions.get(&peer_addr).map(|s| {
                    s.last_active_ms.store(now_ms, Ordering::Relaxed);
                    Arc::clone(&s.upstream)
                })
            })
        };

        let upstream = if let Some(sock) = existing_upstream {
            // HIGH-10: Also inspect any QUIC Initial arriving on an existing
            // UDP 4-tuple so a peer cannot piggyback a Threshold-TLS or
            // blind_l4 Initial onto an already-admitted L7 UDP session.
            if is_valid_quic_initial_packet(&recv_buf[..n])
                && should_drop_quic_initial_packet(&recv_buf[..n], &state)
            {
                continue;
            }
            sock
        } else {
            // Drop any unsolicited non-Initial or undersized UDP packet before allocating
            // sockets, tasks, or session slots.
            if !is_valid_quic_initial_packet(&recv_buf[..n]) {
                continue;
            }
            // HIGH-10: Drop QUIC Initial packets targeting Threshold-TLS or
            // blind_l4 domains (and fail closed on undecryptable Initials when
            // either mode is active) before creating a Caddy UDP session.
            if should_drop_quic_initial_packet(&recv_buf[..n], &state) {
                continue;
            }
            let peer_ip = peer_addr.ip();
            let can_create = if let Ok(mut tbl) = table.lock() {
                if tbl.sessions.len() >= max_sessions
                    || tbl.per_ip_counts.get(&peer_ip).copied().unwrap_or(0) >= max_per_ip
                {
                    tbl.prune_expired(now_ms, handshake_ms, idle_ms);
                }
                tbl.sessions.len() < max_sessions
                    && tbl.per_ip_counts.get(&peer_ip).copied().unwrap_or(0) < max_per_ip
            } else {
                false
            };
            if !can_create {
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
                let token = hasher.hash_ip(peer_ip);
                let peer_intel = state.edge_intel.classify(Some(peer_ip));
                Some(conn_sources.register_proto_with_intel(
                    ConnProto::Udp,
                    local_addr.port(),
                    token,
                    peer_intel,
                ))
            } else {
                None
            };

            let up_arc = Arc::new(up_sock);
            let last_active = Arc::new(AtomicU64::new(now_ms));
            let established = Arc::new(AtomicBool::new(false));
            let inserted = if let Ok(mut tbl) = table.lock() {
                let ip_count = tbl.per_ip_counts.get(&peer_ip).copied().unwrap_or(0);
                if tbl.sessions.len() < max_sessions
                    && ip_count < max_per_ip
                    && !tbl.sessions.contains_key(&peer_addr)
                {
                    tbl.sessions.insert(
                        peer_addr,
                        QuicUdpSession {
                            upstream: Arc::clone(&up_arc),
                            last_active_ms: Arc::clone(&last_active),
                            established: Arc::clone(&established),
                            _source_guard: source_guard,
                        },
                    );
                    *tbl.per_ip_counts.entry(peer_ip).or_insert(0) += 1;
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
            let table_clone = Arc::clone(&table);
            let last_active_reader = Arc::clone(&last_active);
            let established_reader = Arc::clone(&established);
            tokio::spawn(async move {
                let mut down_buf = vec![0u8; QUIC_SESSION_BUF_BYTES];
                loop {
                    let cur_timeout = if established_reader.load(Ordering::Relaxed) {
                        idle_timeout
                    } else {
                        handshake_timeout
                    };
                    match timeout(cur_timeout, up_reader.recv(&mut down_buf)).await {
                        Ok(Ok(m)) if m > 0 => {
                            let cur_ms =
                                start_time.elapsed().as_millis().min(u64::MAX as u128) as u64;
                            last_active_reader.store(cur_ms, Ordering::Relaxed);
                            established_reader.store(true, Ordering::Relaxed);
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
                            let limit_ms = if established_reader.load(Ordering::Relaxed) {
                                idle_ms
                            } else {
                                handshake_ms
                            };
                            if cur_ms.saturating_sub(last) >= limit_ms {
                                break;
                            }
                        }
                    }
                }
                if let Ok(mut tbl) = table_clone.lock() {
                    tbl.remove_peer(&peer_addr);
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
    // H-32: Platform origins MUST NEVER use raw L4 passthrough to arbitrary
    // origin_host targets. Only pinned NetBird gRPC (`netbird.elektrine.com`)
    // may pass through strictly to the configured `platform_origin_target`.
    if origin.is_platform() {
        if !is_platform_blind_l4_host(&origin.host) || origin.mode != "blind_l4" {
            return Err(());
        }
        let Some((h, p)) = state.platform_origin_target.as_ref() else {
            return Err(());
        };
        return timeout(UPSTREAM_DIAL_TIMEOUT, TcpStream::connect((h.as_str(), *p)))
            .await
            .ok()
            .and_then(|r| r.ok())
            .ok_or(());
    }
    let mut candidates: Vec<(String, u16)> = Vec::new();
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

async fn copy_with_byte_budget<R, W>(
    reader: &mut R,
    writer: &mut W,
    remaining_budget: Arc<AtomicU64>,
) -> io::Result<u64>
where
    R: AsyncRead + Unpin + ?Sized,
    W: AsyncWrite + Unpin + ?Sized,
{
    let mut buf = [0u8; 4096];
    let mut total = 0u64;
    loop {
        let avail = remaining_budget.load(Ordering::Acquire);
        if avail == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "acme-tls/1 tunnel byte cap exceeded",
            ));
        }
        let want = buf.len().min(usize::try_from(avail).unwrap_or(buf.len()));
        let n = reader.read(&mut buf[..want]).await?;
        if n == 0 {
            return Ok(total);
        }
        let n_u64 = n as u64;
        let mut cur = remaining_budget.load(Ordering::Acquire);
        let deducted = loop {
            let Some(next) = cur.checked_sub(n_u64) else {
                break false;
            };
            match remaining_budget.compare_exchange_weak(
                cur,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break true,
                Err(observed) => cur = observed,
            }
        };
        if !deducted {
            remaining_budget.store(0, Ordering::Release);
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "acme-tls/1 tunnel byte cap exceeded",
            ));
        }
        writer.write_all(&buf[..n]).await?;
        writer.flush().await?;
        total = total.saturating_add(n_u64);
    }
}

async fn copy_bidirectional_bounded<A, B>(
    a: &mut A,
    b: &mut B,
    max_lifetime: Duration,
    max_bytes: u64,
) -> io::Result<(u64, u64)>
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    let budget = Arc::new(AtomicU64::new(max_bytes));
    let (mut ar, mut aw) = tokio::io::split(a);
    let (mut br, mut bw) = tokio::io::split(b);
    let c2u_budget = Arc::clone(&budget);
    let u2c_budget = Arc::clone(&budget);

    let client_to_upstream = async {
        let n = copy_with_byte_budget(&mut ar, &mut bw, c2u_budget).await?;
        let _ = bw.shutdown().await;
        Ok::<u64, io::Error>(n)
    };
    let upstream_to_client = async {
        let n = copy_with_byte_budget(&mut br, &mut aw, u2c_budget).await?;
        let _ = aw.shutdown().await;
        Ok::<u64, io::Error>(n)
    };

    timeout(max_lifetime, async {
        tokio::try_join!(client_to_upstream, upstream_to_client)
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "acme-tls/1 tunnel lifetime exceeded"))?
}

struct PrefixedTcpStream {
    prefix: Vec<u8>,
    pos: usize,
    inner: TcpStream,
}

impl PrefixedTcpStream {
    fn new(prefix: Vec<u8>, inner: TcpStream) -> Self {
        Self {
            prefix,
            pos: 0,
            inner,
        }
    }
}

impl AsyncRead for PrefixedTcpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.pos < self.prefix.len() {
            let rem = &self.prefix[self.pos..];
            let n = rem.len().min(buf.remaining());
            buf.put_slice(&rem[..n]);
            self.pos += n;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for PrefixedTcpStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

async fn handle_sni_connection(
    mut client: TcpStream,
    peer_ip: std::net::IpAddr,
    state: SniRouterState,
) -> Result<(), ()> {
    let initial = read_initial_tls_hello(&mut client).await?;
    let hello_info = parse_tls_client_hello_info(&initial);
    let sni = hello_info.sni;
    let now_unix = AtomineEdgeGate::unix_now();

    let decision = match sni.as_deref() {
        Some(host) => resolve_sni_l4_decision(
            host,
            hello_info.is_acme_tls_alpn,
            peer_ip,
            &state,
            now_unix,
        ),
        None => SniL4Decision::default(),
    };

    if decision.paused_reject {
        return Err(());
    }

    if decision.blind_origin.is_none()
        && let Some(ref threshold_tls) = state.threshold_tls
        && let Some(host) = sni.as_deref()
        && threshold_tls.resolver.matches_sni(host)
    {
        if !threshold_tls.resolver.is_ready_for_sni(host) {
            return Err(());
        }
        let is_platform = is_platform_host(host);
        let _hs_permit = state
            .threshold_hs_guard
            .acquire(peer_ip, host, is_platform, Duration::from_secs(5))
            .await?;
        let prefixed = PrefixedTcpStream::new(initial, client);
        let tls_stream = timeout(
            Duration::from_secs(10),
            threshold_tls.acceptor.accept(prefixed),
        )
        .await
        .map_err(|_| ())?
        .map_err(|_| ())?;
        drop(_hs_permit);
        // Never advertise HTTP/3 (Alt-Svc: h3) over Threshold TLS connections so
        // browsers stay on Monarch-gated TCP :443 instead of upgrading onto Caddy UDP :443.
        let mut pstate = threshold_tls.proxy_state.clone().with_h3_enabled(false);
        if decision.pow_gate_only {
            pstate = pstate.with_pow_gate_only(true);
        }
        // MED-14: Bind HTTP/1.1 Host headers strictly to the negotiated TLS SNI
        // so cross-tenant domain fronting returns HTTP 421 Misdirected Request.
        let negotiated_sni = tls_stream
            .get_ref()
            .1
            .server_name()
            .map(str::to_string)
            .or_else(|| Some(host.to_string()));
        return crate::proxy::handle_stream_keepalive_with_sni(
            tls_stream,
            peer_ip,
            pstate,
            negotiated_sni,
        )
        .await;
    }

    let mut _source_guard = None;
    let mut _blind_l4_permit = None;
    let blind_forwarded_host = decision.blind_origin.as_ref().and_then(|o| {
        if o.is_platform() {
            None
        } else {
            Some(o.host.clone())
        }
    });
    let mut upstream = match decision.blind_origin {
        Some(origin) => {
            _blind_l4_permit = Some(
                state
                    .blind_l4_conn_guard
                    .try_acquire(peer_ip, origin.is_platform())
                    .ok_or(())?,
            );
            connect_blind_l4_origin(&origin, &state).await?
        }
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
                let peer_intel = state.edge_intel.classify(Some(peer_ip));
                _source_guard = Some(conn_sources.register_proto_with_intel(
                    ConnProto::Tcp,
                    local_addr.port(),
                    token,
                    peer_intel,
                ));
            }
            stream
        }
    };

    let _ = upstream.set_nodelay(true);
    if decision.is_acme_alpn_tunnel && (initial.len() as u64) > ACME_TLS_ALPN_MAX_BYTES {
        return Err(());
    }
    upstream.write_all(&initial).await.map_err(|_| ())?;
    let (up_bytes, down_bytes) = if decision.is_acme_alpn_tunnel {
        let rem_budget = ACME_TLS_ALPN_MAX_BYTES.saturating_sub(initial.len() as u64);
        copy_bidirectional_bounded(
            &mut client,
            &mut upstream,
            ACME_TLS_ALPN_MAX_LIFETIME,
            rem_budget,
        )
        .await
        .map_err(|_| ())?
    } else {
        copy_bidirectional_with_idle_timeout(&mut client, &mut upstream, state.stream_idle_timeout)
            .await
            .map_err(|_| ())?
    };

    let total_bytes = initial.len() + usize::try_from(up_bytes + down_bytes).unwrap_or(usize::MAX);
    state.metrics.record_response(200, total_bytes);
    if let Some(ref host) = blind_forwarded_host {
        state
            .metrics
            .record_host_forwarded_bytes(host, total_bytes as u64);
    }
    Ok(())
}

#[derive(Default)]
struct SniL4Decision {
    blind_origin: Option<OriginEntry>,
    pow_gate_only: bool,
    paused_reject: bool,
    is_acme_alpn_tunnel: bool,
}

fn resolve_sni_l4_decision(
    sni: &str,
    is_acme_tls_alpn: bool,
    peer_ip: IpAddr,
    state: &SniRouterState,
    now_unix: u64,
) -> SniL4Decision {
    let Some(entry) = lookup_l4_capable_origin(&state.origins, sni) else {
        return SniL4Decision::default();
    };
    if entry.billing_paused && !entry.is_platform() {
        // Never dial origin when billing is paused; pure blind_l4 drops TCP
        // cleanly while pow_blind_l4 routes through the edge HTTP handler to
        // return a clean 503 Bandwidth Limit Reached page without leaking origin IP.
        if entry.mode == "blind_l4" {
            return SniL4Decision {
                paused_reject: true,
                ..SniL4Decision::default()
            };
        }
        return SniL4Decision::default();
    }
    if entry.mode == "blind_l4" {
        return SniL4Decision {
            blind_origin: Some(entry),
            ..SniL4Decision::default()
        };
    }
    if entry.mode == "pow_blind_l4" {
        // H-23: RFC 8737 TLS-ALPN-01 cert renewals MUST be explicitly opted in
        // via `allow_acme_tls_alpn` (default false) and are strictly rate-limited
        // and bounded to 5s / 16 KiB so HTTP traffic cannot ride over them.
        if is_acme_tls_alpn && entry.allow_acme_tls_alpn {
            if state.allow_acme_alpn_attempt(peer_ip, now_unix) {
                return SniL4Decision {
                    blind_origin: Some(entry),
                    is_acme_alpn_tunnel: true,
                    ..SniL4Decision::default()
                };
            }
            return SniL4Decision {
                paused_reject: true,
                ..SniL4Decision::default()
            };
        }
        let resolved_asn = state.edge_intel.classify(Some(peer_ip)).asn;
        let bypassed = ip_matches_bypass_list(
            peer_ip,
            &entry.pow_l4_bypass_cidrs,
            &entry.pow_l4_bypass_asns,
            resolved_asn,
        );
        if bypassed
            || state
                .pow_l4_gate
                .check_and_refresh(peer_ip, sni, entry.pow_l4_ttl_seconds, now_unix)
        {
            return SniL4Decision {
                blind_origin: Some(entry),
                ..SniL4Decision::default()
            };
        }
        return SniL4Decision {
            pow_gate_only: true,
            ..SniL4Decision::default()
        };
    }
    SniL4Decision::default()
}

fn lookup_l4_capable_origin(origins: &SharedOriginTable, sni: &str) -> Option<OriginEntry> {
    let is_netbird_l4 = is_platform_blind_l4_host(sni);
    if crate::config_sync::is_platform_host(sni) && !is_netbird_l4 {
        return None;
    }
    let guard = origins.read().ok()?;
    let mut entry = guard.lookup(sni)?.clone();
    if is_netbird_l4 {
        if entry.mode == "blind_l4" {
            entry.origin_type = "platform".to_string();
            entry.enforce_platform_invariants();
            return Some(entry);
        }
        return None;
    }
    // H-32: Platform origins (including custom domains targeting platform) MUST
    // NEVER bypass confidential_l7 into raw L4 passthrough.
    if entry.is_platform() {
        return None;
    }
    if matches!(entry.mode.as_str(), "blind_l4" | "pow_blind_l4") && entry.origin_type == "public" {
        Some(entry)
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

const MAX_CLIENT_HELLO_RECORDS: usize = 32;

#[derive(Debug, PartialEq, Eq)]
enum ClientHelloScan {
    NotTls,
    NeedMore,
    Complete(Vec<u8>),
    Malformed,
}

/// Walks one or more consecutive TLS Handshake (0x16) records and reassembles
/// a fragmented ClientHello message up to `MAX_CLIENT_HELLO_BUF` bytes and
/// `MAX_CLIENT_HELLO_RECORDS` records.
fn reassemble_client_hello_handshake(buf: &[u8]) -> ClientHelloScan {
    if buf.is_empty() {
        return ClientHelloScan::NeedMore;
    }
    if buf[0] != 0x16 {
        return ClientHelloScan::NotTls;
    }

    let mut off = 0usize;
    let mut record_count = 0usize;
    let mut hs_bytes: Vec<u8> = Vec::new();
    let mut expected_hs_total: Option<usize> = None;

    while off < buf.len() {
        if buf.len() - off < 5 {
            return ClientHelloScan::NeedMore;
        }
        let content_type = buf[off];
        if content_type != 0x16 {
            return ClientHelloScan::Malformed;
        }
        let rec_len = u16::from_be_bytes([buf[off + 3], buf[off + 4]]) as usize;
        if rec_len == 0 || rec_len > MAX_CLIENT_HELLO_BUF {
            return ClientHelloScan::Malformed;
        }
        record_count += 1;
        if record_count > MAX_CLIENT_HELLO_RECORDS {
            return ClientHelloScan::Malformed;
        }
        let Some(rec_end) = off.checked_add(5).and_then(|v| v.checked_add(rec_len)) else {
            return ClientHelloScan::Malformed;
        };
        if buf.len() < rec_end {
            return ClientHelloScan::NeedMore;
        }
        if hs_bytes.len().saturating_add(rec_len) > MAX_CLIENT_HELLO_BUF {
            return ClientHelloScan::Malformed;
        }
        hs_bytes.extend_from_slice(&buf[off + 5..rec_end]);
        off = rec_end;

        if expected_hs_total.is_none() && hs_bytes.len() >= 4 {
            if hs_bytes[0] != 0x01 {
                return ClientHelloScan::Malformed;
            }
            let hs_len =
                ((hs_bytes[1] as usize) << 16) | ((hs_bytes[2] as usize) << 8) | (hs_bytes[3] as usize);
            let Some(total) = hs_len.checked_add(4) else {
                return ClientHelloScan::Malformed;
            };
            if total > MAX_CLIENT_HELLO_BUF {
                return ClientHelloScan::Malformed;
            }
            expected_hs_total = Some(total);
        }

        if let Some(total) = expected_hs_total
            && hs_bytes.len() >= total
        {
            hs_bytes.truncate(total);
            return ClientHelloScan::Complete(hs_bytes);
        }
    }

    ClientHelloScan::NeedMore
}

async fn read_initial_tls_hello(stream: &mut TcpStream) -> Result<Vec<u8>, ()> {
    read_initial_tls_hello_with_timeout(stream, CLIENT_HELLO_TIMEOUT).await
}

async fn read_initial_tls_hello_with_timeout(
    stream: &mut TcpStream,
    total_timeout: Duration,
) -> Result<Vec<u8>, ()> {
    let mut buf = Vec::with_capacity(2048);
    let mut chunk = [0u8; 2048];
    let deadline = tokio::time::Instant::now() + total_timeout;

    loop {
        let n = timeout_at(deadline, stream.read(&mut chunk))
            .await
            .map_err(|_| ())?
            .map_err(|_| ())?;
        if n == 0 {
            if buf.is_empty() {
                return Err(());
            }
            return match reassemble_client_hello_handshake(&buf) {
                ClientHelloScan::NotTls | ClientHelloScan::Complete(_) => Ok(buf),
                ClientHelloScan::NeedMore | ClientHelloScan::Malformed => Err(()),
            };
        }
        if buf.len() + n > MAX_CLIENT_HELLO_BUF {
            return Err(());
        }
        buf.extend_from_slice(&chunk[..n]);

        match reassemble_client_hello_handshake(&buf) {
            ClientHelloScan::NotTls | ClientHelloScan::Complete(_) => return Ok(buf),
            ClientHelloScan::NeedMore => continue,
            ClientHelloScan::Malformed => return Err(()),
        }
    }
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct ClientHelloInfo {
    pub sni: Option<String>,
    /// True only when extension `0x0010` (ALPN) strictly contains the single
    /// RFC 8737 protocol `"acme-tls/1"`.
    pub is_acme_tls_alpn: bool,
}

/// Parses a TLS ClientHello SNI hostname (extension `0x0000`, name_type `0x00`) without
/// terminating TLS or touching private keys, reassembling ClientHello messages split
/// across multiple TLS handshake records.
pub fn parse_tls_client_hello_sni(buf: &[u8]) -> Option<String> {
    parse_tls_client_hello_info(buf).sni
}

/// Parses SNI (extension `0x0000`) and strict RFC 8737 `acme-tls/1` ALPN
/// (extension `0x0010`) from a TLS ClientHello without terminating TLS.
pub fn parse_tls_client_hello_info(buf: &[u8]) -> ClientHelloInfo {
    let hs = match reassemble_client_hello_handshake(buf) {
        ClientHelloScan::Complete(hs) => hs,
        _ => return ClientHelloInfo::default(),
    };
    parse_tls_client_hello_handshake_info(&hs, false)
}

/// Parses SNI and ALPN from a raw TLS 1.3 ClientHello handshake message
/// (`0x01 || u24_len || ClientHelloBody`), used both for reassembled TCP
/// handshake records (`allow_prefix = false`) and QUIC Initial CRYPTO frames
/// (`allow_prefix = true`, allowing SNI extraction even when a large PQ
/// `key_share` extension spans multiple QUIC Initial packets).
fn parse_tls_client_hello_handshake_info(hs: &[u8], allow_prefix: bool) -> ClientHelloInfo {
    let mut info = ClientHelloInfo::default();
    if hs.len() < 4 || hs[0] != 0x01 {
        return info;
    }
    let body = &hs[4..];

    if body.len() < 34 {
        return info;
    }
    let mut pos = 34usize;

    let Some(&sid_len_u8) = body.get(pos) else {
        return info;
    };
    let Some(next_pos) = pos.checked_add(1).and_then(|v| v.checked_add(sid_len_u8 as usize)) else {
        return info;
    };
    pos = next_pos;

    let Some(cs_bytes) = body.get(pos..pos + 2) else {
        return info;
    };
    let cs_len = u16::from_be_bytes([cs_bytes[0], cs_bytes[1]]) as usize;
    let Some(next_pos) = pos.checked_add(2).and_then(|v| v.checked_add(cs_len)) else {
        return info;
    };
    pos = next_pos;

    let Some(&comp_len_u8) = body.get(pos) else {
        return info;
    };
    let Some(next_pos) = pos.checked_add(1).and_then(|v| v.checked_add(comp_len_u8 as usize)) else {
        return info;
    };
    pos = next_pos;

    let Some(ext_total_bytes) = body.get(pos..pos + 2) else {
        return info;
    };
    let ext_total_len = u16::from_be_bytes([ext_total_bytes[0], ext_total_bytes[1]]) as usize;
    let Some(ext_start) = pos.checked_add(2) else {
        return info;
    };
    let Some(ext_end) = ext_start.checked_add(ext_total_len) else {
        return info;
    };
    let scan_end = if allow_prefix {
        ext_end.min(body.len())
    } else {
        if body.len() < ext_end {
            return info;
        }
        ext_end
    };

    let mut ext_pos = ext_start;
    while ext_pos + 4 <= scan_end {
        let ext_type = u16::from_be_bytes([body[ext_pos], body[ext_pos + 1]]);
        let ext_len = u16::from_be_bytes([body[ext_pos + 2], body[ext_pos + 3]]) as usize;
        ext_pos += 4;
        let Some(data_end) = ext_pos.checked_add(ext_len) else {
            return if allow_prefix { info } else { ClientHelloInfo::default() };
        };
        if data_end > scan_end {
            return if allow_prefix { info } else { ClientHelloInfo::default() };
        }
        match ext_type {
            0x0000 => {
                info.sni = parse_sni_extension(&body[ext_pos..data_end]);
            }
            0x0010 => {
                info.is_acme_tls_alpn = is_strict_acme_tls_alpn_extension(&body[ext_pos..data_end]);
            }
            _ => {}
        }
        ext_pos = data_end;
    }
    info
}

fn is_strict_acme_tls_alpn_extension(ext: &[u8]) -> bool {
    if ext.len() < 2 {
        return false;
    }
    let list_len = u16::from_be_bytes([ext[0], ext[1]]) as usize;
    if list_len == 0 || ext.len() != 2 + list_len {
        return false;
    }
    let list = &ext[2..];
    let proto_len = list[0] as usize;
    // RFC 8737: ALPN extension MUST contain ONLY the single protocol "acme-tls/1".
    list.len() == 1 + proto_len && &list[1..] == b"acme-tls/1"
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

    fn build_synthetic_quic_initial_v1(len: usize) -> Vec<u8> {
        let mut pkt = vec![0u8; len.max(12)];
        // Long header (0x80) | Fixed bit (0x40) | Initial type (0x00)
        pkt[0] = 0xC0;
        // QUIC v1 (RFC 9000)
        pkt[1..5].copy_from_slice(&0x0000_0001u32.to_be_bytes());
        // DCID len = 8, SCID len = 0
        pkt[5] = 8;
        let dcid_end = 14.min(pkt.len());
        pkt[6..dcid_end].fill(0xAA);
        if pkt.len() > 14 {
            pkt[14] = 0;
        }
        pkt
    }

    #[tokio::test]
    async fn quic_udp_router_forwards_datagrams_and_registers_source_token() {
        let backend_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let backend_addr = backend_udp.local_addr().unwrap();

        let conn_sources = Arc::new(ConnSourceMap::default());
        let hasher = Arc::new(EdgeSourceHasher::from_seed_for_test([0x44u8; 32], None));
        let conn_sources_check = Arc::clone(&conn_sources);
        let hasher_check = Arc::clone(&hasher);
        let initial_pkt = build_synthetic_quic_initial_v1(1200);
        let expected_pkt = initial_pkt.clone();

        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            let (n, src) = backend_udp.recv_from(&mut buf).await.unwrap();
            assert_eq!(&buf[..n], expected_pkt.as_slice());
            let expected_tok = hasher_check.hash_ip(std::net::IpAddr::V4(
                std::net::Ipv4Addr::new(127, 0, 0, 1),
            ));
            assert_eq!(
                conn_sources_check
                    .lookup_proto(ConnProto::Udp, src.port())
                    .as_deref(),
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
            .send_to(&initial_pkt, front_addr)
            .await
            .unwrap();
        let mut resp = [0u8; 256];
        let (n, _) = timeout(Duration::from_secs(2), client_udp.recv_from(&mut resp))
            .await
            .expect("timed out waiting for QUIC reply")
            .unwrap();
        assert_eq!(&resp[..n], b"QUIC_SERVER_HELLO");
    }

    #[test]
    fn quic_initial_validator_rejects_short_and_non_initial_packets() {
        assert!(!is_valid_quic_initial_packet(b"QUIC_INITIAL_PACKET"));
        assert!(!is_valid_quic_initial_packet(&build_synthetic_quic_initial_v1(1199)));
        assert!(is_valid_quic_initial_packet(&build_synthetic_quic_initial_v1(1200)));

        // Short header rejected
        let mut short_hdr = build_synthetic_quic_initial_v1(1200);
        short_hdr[0] = 0x40;
        assert!(!is_valid_quic_initial_packet(&short_hdr));

        // Version 0 (Version Negotiation) rejected
        let mut ver0 = build_synthetic_quic_initial_v1(1200);
        ver0[1..5].copy_from_slice(&0u32.to_be_bytes());
        assert!(!is_valid_quic_initial_packet(&ver0));

        // Handshake packet type (0b10) rejected for QUIC v1
        let mut hs = build_synthetic_quic_initial_v1(1200);
        hs[0] = 0xE0;
        assert!(!is_valid_quic_initial_packet(&hs));

        // QUIC v2 (RFC 9369) Initial uses packet type 0b01
        let mut v2 = build_synthetic_quic_initial_v1(1200);
        v2[0] = 0xD0;
        v2[1..5].copy_from_slice(&0x6B33_43CFu32.to_be_bytes());
        assert!(is_valid_quic_initial_packet(&v2));
    }

    #[tokio::test]
    async fn quic_udp_router_enforces_per_ip_cap_and_drops_non_initial() {
        let backend_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let backend_addr = backend_udp.local_addr().unwrap();

        let front_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let front_addr = front_udp.local_addr().unwrap();
        let state = SniRouterState::new(
            Arc::new(RwLock::new(OriginTable::default())),
            Arc::new(EdgeMetrics::default()),
            backend_addr.to_string(),
        )
        .with_limits(16, Duration::from_secs(5))
        .with_quic_limits(1, Duration::from_millis(120));

        tokio::spawn(async move {
            let _ = serve_quic_udp_router(front_udp, state).await;
        });

        // 1. Short non-Initial datagram must be dropped without reaching backend.
        let bad_client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        bad_client.send_to(b"short-garbage", front_addr).await.unwrap();
        let mut buf = [0u8; 2048];
        assert!(
            timeout(Duration::from_millis(80), backend_udp.recv_from(&mut buf))
                .await
                .is_err(),
            "non-Initial UDP datagram must not create a session"
        );

        // 2. First valid QUIC Initial reaches backend and occupies the 1-per-IP slot.
        let initial = build_synthetic_quic_initial_v1(1200);
        let c1 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        c1.send_to(&initial, front_addr).await.unwrap();
        let (n1, _) = timeout(Duration::from_secs(1), backend_udp.recv_from(&mut buf))
            .await
            .expect("first valid Initial should be forwarded")
            .unwrap();
        assert_eq!(n1, 1200);

        // 3. Second concurrent socket from same IP is blocked by per-IP cap = 1.
        let c2 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        c2.send_to(&initial, front_addr).await.unwrap();
        assert!(
            timeout(Duration::from_millis(60), backend_udp.recv_from(&mut buf))
                .await
                .is_err(),
            "second session from same IP must be blocked by per-IP cap"
        );

        // 4. After short handshake timeout expires (backend never replied), slot frees up.
        tokio::time::sleep(Duration::from_millis(180)).await;
        c2.send_to(&initial, front_addr).await.unwrap();
        let (n2, _) = timeout(Duration::from_secs(1), backend_udp.recv_from(&mut buf))
            .await
            .expect("expired unestablished session must free per-IP slot")
            .unwrap();
        assert_eq!(n2, 1200);
    }

    #[tokio::test]
    async fn read_initial_tls_hello_enforces_total_deadline_against_slowloris() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let slow_client = tokio::spawn(async move {
            let mut stream = TcpStream::connect(addr).await.unwrap();
            // Send a TLS handshake record header claiming 500 bytes, then trickle 1 byte every 40ms.
            let _ = stream.write_all(&[0x16, 0x03, 0x01, 0x01, 0xF4]).await;
            for _ in 0..20 {
                tokio::time::sleep(Duration::from_millis(40)).await;
                if stream.write_all(&[0x00]).await.is_err() {
                    break;
                }
            }
        });

        let (mut server_stream, _) = listener.accept().await.unwrap();
        let started = Instant::now();
        let res = read_initial_tls_hello_with_timeout(&mut server_stream, Duration::from_millis(120)).await;
        assert!(res.is_err(), "trickling TLS ClientHello must fail total deadline");
        assert!(
            started.elapsed() < Duration::from_millis(400),
            "slowloris ClientHello exceeded total deadline"
        );
        let _ = slow_client.await;
    }

    #[tokio::test]
    async fn h32_platform_origins_refuse_blind_l4_and_public_blocks_private_ssrf() {
        let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = origin_listener.local_addr().unwrap();

        let state = SniRouterState::new(
            Arc::new(RwLock::new(OriginTable::default())),
            Arc::new(EdgeMetrics::default()),
            "127.0.0.1:18443".to_string(),
        )
        .with_platform_origin_url(Some(&format!("https://127.0.0.1:{}", origin_addr.port())));

        assert!(!state.allow_private_origins);

        let platform_origin = OriginEntry {
            host: "elektrine.com".to_string(),
            origin_type: "platform".to_string(),
            mode: "blind_l4".to_string(),
            ..OriginEntry::default()
        };
        assert!(
            connect_blind_l4_origin(&platform_origin, &state)
                .await
                .is_err(),
            "H-32: platform origins must refuse blind_l4 passthrough"
        );

        let mut netbird_origin = OriginEntry {
            host: "netbird.elektrine.com".to_string(),
            origin_type: "platform".to_string(),
            origin_host: Some("203.0.113.99".to_string()),
            mode: "blind_l4".to_string(),
            ..OriginEntry::default()
        };
        netbird_origin.enforce_platform_invariants();
        assert_eq!(
            netbird_origin.mode, "blind_l4",
            "enforce_platform_invariants must preserve blind_l4 for pinned netbird.elektrine.com"
        );
        assert!(
            netbird_origin.origin_host.is_none(),
            "enforce_platform_invariants must still strip dynamic origin_host overrides on netbird.elektrine.com"
        );
        assert!(
            connect_blind_l4_origin(&netbird_origin, &state)
                .await
                .is_ok(),
            "pinned netbird.elektrine.com blind_l4 must connect strictly to platform_origin_target"
        );

        let table = OriginTable::from_bundle(&crate::config_sync::ConfigBundle {
            origins: vec![netbird_origin.clone(), platform_origin.clone()],
            ..Default::default()
        });
        let shared_origins = Arc::new(RwLock::new(table));
        let routing_state = SniRouterState::new(
            shared_origins,
            Arc::new(EdgeMetrics::default()),
            "127.0.0.1:18443".to_string(),
        )
        .with_platform_origin_url(Some(&format!("https://127.0.0.1:{}", origin_addr.port())));
        let netbird_decision = resolve_sni_l4_decision(
            "netbird.elektrine.com",
            false,
            "198.51.100.10".parse().unwrap(),
            &routing_state,
            1000,
        );
        assert_eq!(
            netbird_decision.blind_origin.as_ref().map(|o| o.host.as_str()),
            Some("netbird.elektrine.com"),
            "netbird.elektrine.com must resolve to blind_l4 after bundle sanitization"
        );
        let root_decision = resolve_sni_l4_decision(
            "elektrine.com",
            false,
            "198.51.100.10".parse().unwrap(),
            &routing_state,
            1000,
        );
        assert!(
            root_decision.blind_origin.is_none(),
            "non-netbird platform hosts must still stay on confidential_l7"
        );

        let public_origin = OriginEntry {
            host: "evil.example".to_string(),
            origin_type: "public".to_string(),
            origin_host: Some("127.0.0.1".to_string()),
            origin_port: Some(origin_addr.port()),
            mode: "blind_l4".to_string(),
            ..OriginEntry::default()
        };
        assert!(
            connect_blind_l4_origin(&public_origin, &state)
                .await
                .is_err(),
            "public blind_l4 must still block loopback/private SSRF targets"
        );
    }

    #[tokio::test]
    async fn h32_platform_blind_l4_routes_to_l7_backend_and_ignores_malicious_overrides() {
        let l7_backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let l7_port = l7_backend.local_addr().unwrap().port();
        let evil_origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let evil_port = evil_origin.local_addr().unwrap().port();

        let (l7_tx, l7_rx) = tokio::sync::oneshot::channel::<bool>();
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = l7_backend.accept().await {
                let mut buf = vec![0u8; 4096];
                let _ = sock.read(&mut buf).await;
                let _ = sock.write_all(b"L7_BACKEND_ONLY").await;
                let _ = l7_tx.send(true);
            }
        });
        let evil_hit = Arc::new(AtomicBool::new(false));
        let evil_hit_bg = Arc::clone(&evil_hit);
        tokio::spawn(async move {
            if evil_origin.accept().await.is_ok() {
                evil_hit_bg.store(true, Ordering::SeqCst);
            }
        });

        let mut table = OriginTable::default();
        // Deliberately insert an unclamped entry directly to verify runtime defense-in-depth.
        table.insert_for_test(OriginEntry {
            host: "mail.elektrine.com".to_string(),
            origin_type: "public".to_string(),
            origin_host: Some("127.0.0.1".to_string()),
            origin_port: Some(evil_port),
            backup_origin_urls: vec![format!("https://127.0.0.1:{evil_port}")],
            mode: "blind_l4".to_string(),
            ..OriginEntry::default()
        });

        let state = SniRouterState::new(
            Arc::new(RwLock::new(table)),
            Arc::new(EdgeMetrics::default()),
            format!("127.0.0.1:{l7_port}"),
        )
        .with_allow_private_origins_for_test(true);

        let router_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let router_addr = router_listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = serve_sni_router(router_listener, state).await;
        });

        let mut client = TcpStream::connect(router_addr).await.unwrap();
        client
            .write_all(&build_synthetic_client_hello("mail.elektrine.com"))
            .await
            .unwrap();
        let mut resp = Vec::new();
        client.read_to_end(&mut resp).await.unwrap();
        assert_eq!(resp, b"L7_BACKEND_ONLY");
        assert!(l7_rx.await.unwrap());
        assert!(!evil_hit.load(Ordering::SeqCst));
    }

    fn fragment_client_hello_into_tls_records(single_record: &[u8], chunk_sizes: &[usize]) -> Vec<u8> {
        assert_eq!(single_record[0], 0x16);
        let hs_payload = &single_record[5..];
        let mut out = Vec::new();
        let mut pos = 0usize;
        let mut idx = 0usize;
        while pos < hs_payload.len() {
            let take = chunk_sizes
                .get(idx)
                .copied()
                .unwrap_or(hs_payload.len() - pos)
                .min(hs_payload.len() - pos);
            out.push(0x16);
            out.push(0x03);
            out.push(0x01);
            out.extend_from_slice(&(take as u16).to_be_bytes());
            out.extend_from_slice(&hs_payload[pos..pos + take]);
            pos += take;
            idx += 1;
        }
        out
    }

    #[tokio::test]
    async fn sni_router_reassembles_fragmented_multi_record_client_hello_and_blocks_malformed() {
        let single = build_synthetic_client_hello("vault.blind.example");
        // Split across 4 TLS records, including a tiny 2-byte first record (before hs_len)
        // and a split right across the SNI extension bytes.
        let fragmented = fragment_client_hello_into_tls_records(&single, &[2, 10, 30]);
        assert_eq!(
            parse_tls_client_hello_sni(&fragmented).as_deref(),
            Some("vault.blind.example")
        );

        // Stream the fragmented records in separate delayed TCP writes and confirm
        // `read_initial_tls_hello_with_timeout` accumulates all records before returning.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let wire = fragmented.clone();
        let client_task = tokio::spawn(async move {
            let mut s = TcpStream::connect(addr).await.unwrap();
            let mid = wire.len() / 2;
            s.write_all(&wire[..7]).await.unwrap();
            s.flush().await.unwrap();
            tokio::time::sleep(Duration::from_millis(15)).await;
            s.write_all(&wire[7..mid]).await.unwrap();
            s.flush().await.unwrap();
            tokio::time::sleep(Duration::from_millis(15)).await;
            s.write_all(&wire[mid..]).await.unwrap();
            s.flush().await.unwrap();
        });
        let (mut server_stream, _) = listener.accept().await.unwrap();
        let collected = read_initial_tls_hello_with_timeout(&mut server_stream, Duration::from_secs(2))
            .await
            .expect("multi-record fragmented ClientHello must accumulate completely");
        assert_eq!(collected, fragmented);
        assert_eq!(
            parse_tls_client_hello_sni(&collected).as_deref(),
            Some("vault.blind.example")
        );
        let _ = client_task.await;

        // Interleaving a non-handshake TLS record before ClientHello finishes must fail closed.
        let mut malformed = fragmented[..7].to_vec();
        malformed.extend_from_slice(&[0x17, 0x03, 0x03, 0x00, 0x04, 1, 2, 3, 4]);
        assert_eq!(reassemble_client_hello_handshake(&malformed), ClientHelloScan::Malformed);
        assert_eq!(parse_tls_client_hello_sni(&malformed), None);

        // Excessive tiny-record fragmentation (> MAX_CLIENT_HELLO_RECORDS) fails closed.
        let tiny_chunks = vec![1usize; MAX_CLIENT_HELLO_RECORDS + 2];
        let excessive = fragment_client_hello_into_tls_records(&single, &tiny_chunks);
        assert_eq!(reassemble_client_hello_handshake(&excessive), ClientHelloScan::Malformed);
        assert_eq!(parse_tls_client_hello_sni(&excessive), None);
    }

    #[tokio::test]
    async fn pow_blind_l4_switches_from_l7_gate_to_blind_l4_after_admit_and_respects_bypass() {
        let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = origin_listener.local_addr().unwrap();
        let origin_hits = Arc::new(AtomicU64::new(0));
        let origin_hits_bg = Arc::clone(&origin_hits);
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = origin_listener.accept().await else {
                    break;
                };
                origin_hits_bg.fetch_add(1, Ordering::SeqCst);
                let mut buf = [0u8; 512];
                let _ = s.read(&mut buf).await;
                let _ = s.write_all(b"ORIGIN_BLIND_L4").await;
                let _ = s.shutdown().await;
            }
        });

        let gate_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let gate_addr = gate_listener.local_addr().unwrap();
        let gate_hits = Arc::new(AtomicU64::new(0));
        let gate_hits_bg = Arc::clone(&gate_hits);
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = gate_listener.accept().await else {
                    break;
                };
                gate_hits_bg.fetch_add(1, Ordering::SeqCst);
                let mut buf = [0u8; 512];
                let _ = s.read(&mut buf).await;
                let _ = s.write_all(b"POW_GATE_L7").await;
                let _ = s.shutdown().await;
            }
        });

        let mut table = crate::config_sync::OriginTable::default();
        table.insert_for_test(OriginEntry {
            host: "shop.example".to_string(),
            origin_type: "public".to_string(),
            origin_host: Some("127.0.0.1".to_string()),
            origin_port: Some(origin_addr.port()),
            mode: "pow_blind_l4".to_string(),
            pow_l4_ttl_seconds: 3_600,
            ..Default::default()
        });
        table.insert_for_test(OriginEntry {
            host: "hook.example".to_string(),
            origin_type: "public".to_string(),
            origin_host: Some("127.0.0.1".to_string()),
            origin_port: Some(origin_addr.port()),
            mode: "pow_blind_l4".to_string(),
            pow_l4_ttl_seconds: 3_600,
            pow_l4_bypass_cidrs: vec!["127.0.0.0/8".to_string()],
            ..Default::default()
        });

        let pow_gate = Arc::new(PowBlindL4Gate::new(Some([0x55u8; 32]), 64));
        let state = SniRouterState::new(
            Arc::new(std::sync::RwLock::new(table)),
            Arc::new(EdgeMetrics::default()),
            gate_addr.to_string(),
        )
        .with_pow_l4_gate(Arc::clone(&pow_gate))
        .with_allow_private_origins_for_test(true);

        let router_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let router_addr = router_listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = serve_sni_router(router_listener, state).await;
        });

        // 1. Unverified IP hits shop.example -> MUST route to PoW Gate, never origin.
        let mut c1 = TcpStream::connect(router_addr).await.unwrap();
        c1.write_all(&build_synthetic_client_hello("shop.example"))
            .await
            .unwrap();
        let mut r1 = Vec::new();
        c1.read_to_end(&mut r1).await.unwrap();
        assert_eq!(r1, b"POW_GATE_L7");
        assert_eq!(gate_hits.load(Ordering::SeqCst), 1);
        assert_eq!(origin_hits.load(Ordering::SeqCst), 0);

        // 2. Admit visitor IP after Atomine PoW -> next connection flips straight to blind_l4 origin.
        let now = AtomineEdgeGate::unix_now();
        pow_gate.admit("127.0.0.1".parse().unwrap(), "shop.example", 3_600, now);
        let mut c2 = TcpStream::connect(router_addr).await.unwrap();
        c2.write_all(&build_synthetic_client_hello("shop.example"))
            .await
            .unwrap();
        let mut r2 = Vec::new();
        c2.read_to_end(&mut r2).await.unwrap();
        assert_eq!(r2, b"ORIGIN_BLIND_L4");
        assert_eq!(origin_hits.load(Ordering::SeqCst), 1);

        // 3. Bypass CIDR (webhooks) goes straight to blind_l4 without PoW.
        let mut c3 = TcpStream::connect(router_addr).await.unwrap();
        c3.write_all(&build_synthetic_client_hello("hook.example"))
            .await
            .unwrap();
        let mut r3 = Vec::new();
        c3.read_to_end(&mut r3).await.unwrap();
        assert_eq!(r3, b"ORIGIN_BLIND_L4");
        assert_eq!(origin_hits.load(Ordering::SeqCst), 2);
    }

    fn build_synthetic_client_hello_with_alpn(sni: &str, alpns: &[&[u8]]) -> Vec<u8> {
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

        if !alpns.is_empty() {
            let mut alpn_list = Vec::new();
            for p in alpns {
                alpn_list.push(p.len() as u8);
                alpn_list.extend_from_slice(p);
            }
            let mut alpn_ext = Vec::new();
            alpn_ext.extend_from_slice(&(alpn_list.len() as u16).to_be_bytes());
            alpn_ext.extend_from_slice(&alpn_list);
            extensions.extend_from_slice(&0x0010u16.to_be_bytes());
            extensions.extend_from_slice(&(alpn_ext.len() as u16).to_be_bytes());
            extensions.extend_from_slice(&alpn_ext);
        }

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

    #[tokio::test]
    async fn pow_blind_l4_passes_strict_acme_tls_alpn_and_rejects_mixed_alpn_spoof() {
        let ch_acme = build_synthetic_client_hello_with_alpn("renew.example", &[b"acme-tls/1"]);
        let info_acme = parse_tls_client_hello_info(&ch_acme);
        assert_eq!(info_acme.sni.as_deref(), Some("renew.example"));
        assert!(info_acme.is_acme_tls_alpn);

        // Mixed ALPN ["acme-tls/1", "h2"] MUST NOT bypass PoW.
        let ch_spoof =
            build_synthetic_client_hello_with_alpn("renew.example", &[b"acme-tls/1", b"h2"]);
        let info_spoof = parse_tls_client_hello_info(&ch_spoof);
        assert_eq!(info_spoof.sni.as_deref(), Some("renew.example"));
        assert!(!info_spoof.is_acme_tls_alpn);

        let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = origin_listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = origin_listener.accept().await else {
                    break;
                };
                let mut buf = [0u8; 512];
                let _ = s.read(&mut buf).await;
                let _ = s.write_all(b"ORIGIN_ACME_OK").await;
                let _ = s.shutdown().await;
            }
        });

        let gate_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let gate_addr = gate_listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = gate_listener.accept().await else {
                    break;
                };
                let mut buf = [0u8; 512];
                let _ = s.read(&mut buf).await;
                let _ = s.write_all(b"POW_GATE").await;
                let _ = s.shutdown().await;
            }
        });

        let mut table = crate::config_sync::OriginTable::default();
        table.insert_for_test(OriginEntry {
            host: "renew-default.example".to_string(),
            origin_type: "public".to_string(),
            origin_host: Some("127.0.0.1".to_string()),
            origin_port: Some(origin_addr.port()),
            mode: "pow_blind_l4".to_string(),
            pow_l4_ttl_seconds: 3_600,
            allow_acme_tls_alpn: false,
            ..Default::default()
        });
        table.insert_for_test(OriginEntry {
            host: "renew.example".to_string(),
            origin_type: "public".to_string(),
            origin_host: Some("127.0.0.1".to_string()),
            origin_port: Some(origin_addr.port()),
            mode: "pow_blind_l4".to_string(),
            pow_l4_ttl_seconds: 3_600,
            allow_acme_tls_alpn: true,
            ..Default::default()
        });

        let state = SniRouterState::new(
            Arc::new(std::sync::RwLock::new(table)),
            Arc::new(EdgeMetrics::default()),
            gate_addr.to_string(),
        )
        .with_allow_private_origins_for_test(true);

        let router_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let router_addr = router_listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = serve_sni_router(router_listener, state).await;
        });

        // Default allow_acme_tls_alpn=false MUST route acme-tls/1 to POW_GATE (H-23).
        let ch_default_acme =
            build_synthetic_client_hello_with_alpn("renew-default.example", &[b"acme-tls/1"]);
        let mut c0 = TcpStream::connect(router_addr).await.unwrap();
        c0.write_all(&ch_default_acme).await.unwrap();
        let mut r0 = Vec::new();
        c0.read_to_end(&mut r0).await.unwrap();
        assert_eq!(r0, b"POW_GATE");

        // Explicit opt-in allow_acme_tls_alpn=true lets strict acme-tls/1 reach origin directly.
        let mut c1 = TcpStream::connect(router_addr).await.unwrap();
        c1.write_all(&ch_acme).await.unwrap();
        let mut r1 = Vec::new();
        c1.read_to_end(&mut r1).await.unwrap();
        assert_eq!(r1, b"ORIGIN_ACME_OK");

        // Spoofed mixed ALPN goes to PoW gate, NOT origin.
        let mut c2 = TcpStream::connect(router_addr).await.unwrap();
        c2.write_all(&ch_spoof).await.unwrap();
        let mut r2 = Vec::new();
        c2.read_to_end(&mut r2).await.unwrap();
        assert_eq!(r2, b"POW_GATE");
    }

    #[tokio::test]
    async fn blind_l4_enforces_per_ip_concurrent_connection_cap() {
        let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = origin_listener.local_addr().unwrap();
        tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((mut s, _)) = origin_listener.accept().await {
                let mut buf = [0u8; 512];
                let _ = s.read(&mut buf).await;
                let _ = s.write_all(b"HELD").await;
                held.push(s);
            }
        });

        let mut table = crate::config_sync::OriginTable::default();
        table.insert_for_test(OriginEntry {
            host: "capped.example".to_string(),
            origin_type: "public".to_string(),
            origin_host: Some("127.0.0.1".to_string()),
            origin_port: Some(origin_addr.port()),
            mode: "blind_l4".to_string(),
            ..Default::default()
        });

        let conn_guard = Arc::new(BlindL4ConnGuard::new(1, 10));
        let state = SniRouterState::new(
            Arc::new(std::sync::RwLock::new(table)),
            Arc::new(EdgeMetrics::default()),
            "127.0.0.1:1".to_string(),
        )
        .with_blind_l4_conn_guard(Arc::clone(&conn_guard))
        .with_allow_private_origins_for_test(true);

        let router_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let router_addr = router_listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = serve_sni_router(router_listener, state).await;
        });

        let mut c1 = TcpStream::connect(router_addr).await.unwrap();
        c1.write_all(&build_synthetic_client_hello("capped.example"))
            .await
            .unwrap();
        let mut b1 = [0u8; 4];
        c1.read_exact(&mut b1).await.unwrap();
        assert_eq!(&b1, b"HELD");

        // 2nd concurrent connection from same IP must be closed immediately by per-IP guard.
        let mut c2 = TcpStream::connect(router_addr).await.unwrap();
        c2.write_all(&build_synthetic_client_hello("capped.example"))
            .await
            .unwrap();
        let mut r2 = Vec::new();
        c2.read_to_end(&mut r2).await.unwrap();
        assert!(r2.is_empty());
        assert!(conn_guard.rejected_total() >= 1);
        drop(c1);
    }

    #[tokio::test]
    async fn billing_paused_blocks_origin_and_only_post_pow_forwarding_meters_bytes() {
        use std::sync::atomic::AtomicUsize;

        let origin_hits = Arc::new(AtomicUsize::new(0));
        let origin_hits_bg = Arc::clone(&origin_hits);
        let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = origin_listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = origin_listener.accept().await else {
                    break;
                };
                origin_hits_bg.fetch_add(1, Ordering::SeqCst);
                let mut buf = [0u8; 512];
                let _ = s.read(&mut buf).await;
                let _ = s.write_all(b"ORIGIN_METERED_OK").await;
                let _ = s.shutdown().await;
            }
        });

        let gate_hits = Arc::new(AtomicUsize::new(0));
        let gate_hits_bg = Arc::clone(&gate_hits);
        let gate_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let gate_addr = gate_listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = gate_listener.accept().await else {
                    break;
                };
                gate_hits_bg.fetch_add(1, Ordering::SeqCst);
                let mut buf = [0u8; 512];
                let _ = s.read(&mut buf).await;
                let _ = s.write_all(b"L7_BACKEND_OR_503").await;
                let _ = s.shutdown().await;
            }
        });

        let mut table = crate::config_sync::OriginTable::default();
        table.insert_for_test(OriginEntry {
            host: "paused-l4.example".to_string(),
            origin_type: "public".to_string(),
            origin_host: Some("127.0.0.1".to_string()),
            origin_port: Some(origin_addr.port()),
            mode: "blind_l4".to_string(),
            billing_paused: true,
            ..Default::default()
        });
        table.insert_for_test(OriginEntry {
            host: "paused-pow.example".to_string(),
            origin_type: "public".to_string(),
            origin_host: Some("127.0.0.1".to_string()),
            origin_port: Some(origin_addr.port()),
            mode: "pow_blind_l4".to_string(),
            pow_l4_ttl_seconds: 3_600,
            billing_paused: true,
            ..Default::default()
        });
        table.insert_for_test(OriginEntry {
            host: "active-pow.example".to_string(),
            origin_type: "public".to_string(),
            origin_host: Some("127.0.0.1".to_string()),
            origin_port: Some(origin_addr.port()),
            mode: "pow_blind_l4".to_string(),
            pow_l4_ttl_seconds: 3_600,
            billing_paused: false,
            ..Default::default()
        });

        let metrics = Arc::new(EdgeMetrics::default());
        let pow_gate = Arc::new(PowBlindL4Gate::new(Some([0x33u8; 32]), 64));
        let now = AtomineEdgeGate::unix_now();
        // Pre-admit IP for paused-pow.example to prove billing_paused still overrides admit.
        pow_gate.admit("127.0.0.1".parse().unwrap(), "paused-pow.example", 3_600, now);

        let state = SniRouterState::new(
            Arc::new(std::sync::RwLock::new(table)),
            Arc::clone(&metrics),
            gate_addr.to_string(),
        )
        .with_pow_l4_gate(Arc::clone(&pow_gate))
        .with_allow_private_origins_for_test(true);

        let router_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let router_addr = router_listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = serve_sni_router(router_listener, state).await;
        });

        // 1. Paused pure blind_l4 drops TCP cleanly without touching origin or L7.
        let mut c1 = TcpStream::connect(router_addr).await.unwrap();
        c1.write_all(&build_synthetic_client_hello("paused-l4.example"))
            .await
            .unwrap();
        let mut r1 = Vec::new();
        c1.read_to_end(&mut r1).await.unwrap();
        assert!(r1.is_empty());
        assert_eq!(origin_hits.load(Ordering::SeqCst), 0);
        assert_eq!(gate_hits.load(Ordering::SeqCst), 0);

        // 2. Paused pow_blind_l4 routes to L7 backend (for 503 page), never origin.
        let mut c2 = TcpStream::connect(router_addr).await.unwrap();
        c2.write_all(&build_synthetic_client_hello("paused-pow.example"))
            .await
            .unwrap();
        let mut r2 = Vec::new();
        c2.read_to_end(&mut r2).await.unwrap();
        assert_eq!(r2, b"L7_BACKEND_OR_503");
        assert_eq!(origin_hits.load(Ordering::SeqCst), 0);
        assert_eq!(gate_hits.load(Ordering::SeqCst), 1);

        // 3. Unverified active-pow.example hits PoW gate -> 0 forwarded_bytes billed.
        let mut c3 = TcpStream::connect(router_addr).await.unwrap();
        c3.write_all(&build_synthetic_client_hello("active-pow.example"))
            .await
            .unwrap();
        let mut r3 = Vec::new();
        c3.read_to_end(&mut r3).await.unwrap();
        assert_eq!(r3, b"L7_BACKEND_OR_503");
        let snap_before = metrics.snapshot();
        assert!(snap_before["per_host"].get("active-pow.example").is_none());

        // 4. After PoW admit, active-pow.example forwards to origin and meters forwarded_bytes.
        pow_gate.admit("127.0.0.1".parse().unwrap(), "active-pow.example", 3_600, now);
        let mut c4 = TcpStream::connect(router_addr).await.unwrap();
        c4.write_all(&build_synthetic_client_hello("active-pow.example"))
            .await
            .unwrap();
        c4.shutdown().await.unwrap();
        let mut r4 = Vec::new();
        c4.read_to_end(&mut r4).await.unwrap();
        assert_eq!(r4, b"ORIGIN_METERED_OK");
        assert_eq!(origin_hits.load(Ordering::SeqCst), 1);
        drop(c4);

        // Give the spawned router task a moment to finalize post-copy metrics.
        let mut fwd = 0;
        for _ in 0..20 {
            let snap_after = metrics.snapshot();
            fwd = snap_after["per_host"]["active-pow.example"]["forwarded_bytes"]
                .as_u64()
                .unwrap_or(0);
            if fwd >= b"ORIGIN_METERED_OK".len() as u64 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let snap_after = metrics.snapshot();
        assert!(fwd >= b"ORIGIN_METERED_OK".len() as u64);
        assert!(snap_after["forwarded_bytes_total"].as_u64().unwrap_or(0) >= fwd);
        assert!(snap_after["per_host"].get("paused-l4.example").is_none());
        assert!(snap_after["per_host"].get("paused-pow.example").is_none());
    }

    fn encode_quic_varint(val: u64, out: &mut Vec<u8>) {
        if val < (1 << 6) {
            out.push(val as u8);
        } else if val < (1 << 14) {
            let v = (val as u16) | 0x4000;
            out.extend_from_slice(&v.to_be_bytes());
        } else if val < (1 << 30) {
            let v = (val as u32) | 0x8000_0000;
            out.extend_from_slice(&v.to_be_bytes());
        } else {
            let v = val | 0xC000_0000_0000_0000;
            out.extend_from_slice(&v.to_be_bytes());
        }
    }

    fn build_real_encrypted_quic_initial(version: u32, sni: &str, dcid: &[u8]) -> Vec<u8> {
        // Build TLS ClientHello handshake message (without the 5-byte TLS record header).
        let ch_record = build_synthetic_client_hello(sni);
        let ch_hs = &ch_record[5..];

        // Wrap ClientHello in a QUIC CRYPTO frame (type 0x06, offset 0, len) + PADDING to >= 1200 bytes.
        let mut plaintext = Vec::new();
        plaintext.push(0x06); // CRYPTO
        encode_quic_varint(0, &mut plaintext);
        encode_quic_varint(ch_hs.len() as u64, &mut plaintext);
        plaintext.extend_from_slice(ch_hs);
        while plaintext.len() < 1200 {
            plaintext.push(0x00); // PADDING so UDP datagram >= 1200 bytes (RFC 9000 section 14.1)
        }

        let (first_unmasked, salt, key_label, iv_label, hp_label) = match version {
            QUIC_V1_VERSION => (
                0xC1u8, // Long header + Fixed bit + Initial (00) + 2-byte PN (01)
                &QUIC_V1_INITIAL_SALT,
                b"quic key".as_slice(),
                b"quic iv".as_slice(),
                b"quic hp".as_slice(),
            ),
            QUIC_V2_VERSION => (
                0xD1u8, // Long header + Fixed bit + Initial v2 (01) + 2-byte PN (01)
                &QUIC_V2_INITIAL_SALT,
                b"quicv2 key".as_slice(),
                b"quicv2 iv".as_slice(),
                b"quicv2 hp".as_slice(),
            ),
            _ => panic!("unsupported test QUIC version"),
        };

        let pn: u64 = 1;
        let pn_bytes = (pn as u16).to_be_bytes();
        let payload_len = (pn_bytes.len() + plaintext.len() + 16) as u64;

        let mut header = Vec::new();
        header.push(first_unmasked);
        header.extend_from_slice(&version.to_be_bytes());
        header.push(dcid.len() as u8);
        header.extend_from_slice(dcid);
        header.push(0); // scid_len = 0
        encode_quic_varint(0, &mut header); // token_len = 0
        encode_quic_varint(payload_len, &mut header);
        let pn_offset = header.len();
        header.extend_from_slice(&pn_bytes);

        let initial_prk = ring::hkdf::Salt::new(ring::hkdf::HKDF_SHA256, salt).extract(dcid);
        let mut client_initial_secret = [0u8; 32];
        quic_hkdf_expand_label(&initial_prk, b"client in", &mut client_initial_secret).unwrap();
        let client_prk =
            ring::hkdf::Prk::new_less_safe(ring::hkdf::HKDF_SHA256, &client_initial_secret);
        let mut quic_key = [0u8; 16];
        let mut quic_iv = [0u8; 12];
        let mut quic_hp = [0u8; 16];
        quic_hkdf_expand_label(&client_prk, key_label, &mut quic_key).unwrap();
        quic_hkdf_expand_label(&client_prk, iv_label, &mut quic_iv).unwrap();
        quic_hkdf_expand_label(&client_prk, hp_label, &mut quic_hp).unwrap();

        let mut nonce = quic_iv;
        let pn_be = pn.to_be_bytes();
        for i in 0..8 {
            nonce[4 + i] ^= pn_be[i];
        }
        let aead_key = ring::aead::LessSafeKey::new(
            ring::aead::UnboundKey::new(&ring::aead::AES_128_GCM, &quic_key).unwrap(),
        );
        aead_key
            .seal_in_place_append_tag(
                ring::aead::Nonce::assume_unique_for_key(nonce),
                ring::aead::Aad::from(header.as_slice()),
                &mut plaintext,
            )
            .unwrap();

        let mut pkt = header;
        pkt.extend_from_slice(&plaintext);

        // Apply RFC 9001 header protection.
        let sample = pkt[pn_offset + 4..pn_offset + 20].to_vec();
        let hp_key =
            ring::aead::quic::HeaderProtectionKey::new(&ring::aead::quic::AES_128, &quic_hp)
                .unwrap();
        let mask = hp_key.new_mask(&sample).unwrap();
        pkt[0] ^= mask[0] & 0x0f;
        pkt[pn_offset] ^= mask[1];
        pkt[pn_offset + 1] ^= mask[2];
        pkt
    }

    #[tokio::test]
    async fn high10_quic_initial_extracts_v1_and_v2_sni_and_drops_threshold_tls_and_blind_l4() {
        let dcid = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];
        let v1_threshold = build_real_encrypted_quic_initial(QUIC_V1_VERSION, "elektrine.com", &dcid);
        let v2_blind =
            build_real_encrypted_quic_initial(QUIC_V2_VERSION, "blind.example.com", &dcid);
        let v1_allowed = build_real_encrypted_quic_initial(QUIC_V1_VERSION, "l7.example.com", &dcid);

        assert_eq!(
            extract_quic_initial_sni(&v1_threshold).as_deref(),
            Some("elektrine.com")
        );
        assert_eq!(
            extract_quic_initial_sni(&v2_blind).as_deref(),
            Some("blind.example.com")
        );
        assert_eq!(
            extract_quic_initial_sni(&v1_allowed).as_deref(),
            Some("l7.example.com")
        );

        // Tampering with ciphertext tag causes extraction to fail closed (None).
        let mut tampered = v1_allowed.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        assert_eq!(extract_quic_initial_sni(&tampered), None);

        // Spin up QUIC router with Threshold-TLS for elektrine.com + blind_l4 for blind.example.com.
        let mut table = OriginTable::default();
        table.insert_for_test(OriginEntry {
            host: "blind.example.com".to_string(),
            origin_type: "public".to_string(),
            mode: "blind_l4".to_string(),
            ..OriginEntry::default()
        });
        table.insert_for_test(OriginEntry {
            host: "l7.example.com".to_string(),
            origin_type: "public".to_string(),
            mode: "confidential_l7".to_string(),
            ..OriginEntry::default()
        });
        let origins = Arc::new(RwLock::new(table));
        let metrics = Arc::new(EdgeMetrics::default());

        let shares = elektrine_core::p256_shamir_keygen_dealer(2, 3).unwrap();
        let group_pk = *shares[0].group_pubkey();
        let tmp_dir = std::env::temp_dir().join(format!(
            "elektrine-high10-quic-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&tmp_dir);
        let tcfg = crate::threshold_tls::MonarchThresholdP256TlsConfig {
            node_id: "edge-test".to_string(),
            key_id: "tls_p256".to_string(),
            platform_domain: "elektrine.com".to_string(),
            monarch_urls: vec!["http://127.0.0.1:1".to_string(), "http://127.0.0.1:2".to_string()],
            api_key: zeroize::Zeroizing::new("test-key".to_string()),
            group_public_key: group_pk,
            allow_edge_csr_signing: false,
        };
        let resolver = Arc::new(
            DynamicThresholdP256CertResolver::new(tcfg, &tmp_dir, 1_750_000_000).unwrap(),
        );
        let tls_cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_cert_resolver(Arc::clone(&resolver) as Arc<dyn rustls::server::ResolvesServerCert>);
        let proxy_state = EdgeProxyState::new(
            Arc::new(crate::attest::EdgeRuntimeIdentity::generate("edge-quic", 1, None)),
            Arc::clone(&origins),
            Arc::clone(&metrics),
            None,
        );
        let threshold_router = ThresholdTlsRouter {
            resolver: Arc::clone(&resolver),
            acceptor: TlsAcceptor::from(Arc::new(tls_cfg)),
            proxy_state,
        };

        let backend_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let backend_addr = backend_udp.local_addr().unwrap();
        let front_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let front_addr = front_udp.local_addr().unwrap();

        let state = SniRouterState::new(origins, metrics, backend_addr.to_string())
            .with_threshold_tls(threshold_router);
        tokio::spawn(async move {
            let _ = serve_quic_udp_router(front_udp, state).await;
        });

        let mut buf = [0u8; 2048];
        let c_blocked = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        // 1. Threshold-TLS QUIC Initial must be dropped before reaching Caddy.
        c_blocked.send_to(&v1_threshold, front_addr).await.unwrap();
        // 2. blind_l4 QUIC v2 Initial must be dropped before reaching Caddy.
        c_blocked.send_to(&v2_blind, front_addr).await.unwrap();
        // 3. Undecryptable Initial must fail closed while Threshold-TLS/blind_l4 is active.
        c_blocked.send_to(&tampered, front_addr).await.unwrap();
        assert!(
            timeout(Duration::from_millis(80), backend_udp.recv_from(&mut buf))
                .await
                .is_err(),
            "Threshold-TLS, blind_l4, and undecryptable QUIC Initials must never reach Caddy"
        );

        // 4. Allowed L7 QUIC Initial is forwarded to Caddy.
        let c_ok = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        c_ok.send_to(&v1_allowed, front_addr).await.unwrap();
        let (n, _) = timeout(Duration::from_secs(1), backend_udp.recv_from(&mut buf))
            .await
            .expect("allowed L7 QUIC Initial must reach Caddy")
            .unwrap();
        assert_eq!(&buf[..n], v1_allowed.as_slice());

        // 5. Piggybacking a Threshold-TLS Initial on the already-established L7 UDP 4-tuple must ALSO be dropped!
        c_ok.send_to(&v1_threshold, front_addr).await.unwrap();
        assert!(
            timeout(Duration::from_millis(80), backend_udp.recv_from(&mut buf))
                .await
                .is_err(),
            "piggybacked Threshold-TLS QUIC Initial on existing UDP session must be dropped"
        );

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }
}
