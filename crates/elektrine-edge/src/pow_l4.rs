//! Dynamic PoW-to-`blind_l4` handoff gate and Monarch Threshold-TLS handshake flood guard.
//!
//! For `pow_blind_l4` hostnames:
//! - Unverified visitors hit the L7 Atomine PoW gate (terminated via Monarch 2-of-3 Threshold TLS
//!   with `http/1.1` ALPN, `send_tls13_tickets = 0`, `Connection: close`, and zero origin proxying).
//! - Once the visitor passes Atomine PoW (or presents a valid Attested RLN token), the edge records
//!   a 16-byte keyed HMAC of `(client_ip, host)` in a bounded in-RAM LRU table with sliding TTL
//!   and optionally broadcasts the 44-byte authenticated hash packet to peer edges over WireGuard.
//! - On the immediate reload (Connection 2+), `sni_router` sees the pass in RAM and switches the
//!   visitor straight to raw `blind_l4` passthrough to the customer's origin TLS cert.
//!
//! `ThresholdHandshakeGuard` bounds per-IP and per-customer-host TLS handshakes before
//! `CertificateVerify` invokes Monarch, reserving dedicated concurrency for platform hosts so
//! customer `ClientHello` floods cannot starve `elektrine.com`.

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use data_encoding::HEXLOWER_PERMISSIVE;
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use tokio::net::UdpSocket;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use zeroize::Zeroizing;

use crate::proxy::IpCidr;

pub const DEFAULT_POW_L4_TTL_SECS: u64 = 86_400;
pub const MIN_POW_L4_TTL_SECS: u64 = 60;
pub const MAX_POW_L4_TTL_SECS: u64 = 604_800;
pub const DEFAULT_POW_L4_HARD_TTL_MULTIPLIER: u64 = 3;
pub const DEFAULT_POW_L4_MAX_ENTRIES: usize = 250_000;

const POW_L4_SYNC_MAGIC: &[u8; 4] = b"PL41";
pub const POW_L4_SYNC_PACKET_LEN: usize = 4 + 16 + 8 + 16;

pub const DEFAULT_THRESHOLD_HS_MAX_PER_IP_10S: u32 = 4;
pub const DEFAULT_THRESHOLD_HS_MAX_PER_SUBNET_10S: u32 = 24;
pub const DEFAULT_THRESHOLD_HS_MAX_PER_HOST_10S: u32 = 300;
pub const DEFAULT_THRESHOLD_HS_PLATFORM_PERMITS: usize = 64;
pub const DEFAULT_THRESHOLD_HS_CUSTOMER_PERMITS: usize = 48;
const THRESHOLD_HS_WINDOW_SECS: u64 = 10;
const THRESHOLD_HS_MAX_TRACKED_IPS: usize = 65_536;
const THRESHOLD_HS_MAX_TRACKED_SUBNETS: usize = 32_768;
const THRESHOLD_HS_MAX_TRACKED_HOSTS: usize = 4_096;

pub const DEFAULT_BLIND_L4_MAX_CONNS_PER_IP: usize = 32;
pub const DEFAULT_BLIND_L4_MAX_NEW_PER_IP_10S: u32 = 60;
const BLIND_L4_RATE_WINDOW_SECS: u64 = 10;
const BLIND_L4_MAX_TRACKED_IPS: usize = 65_536;

type HmacSha256 = Hmac<Sha256>;

fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(IpAddr::V6(v6)),
        v4 => v4,
    }
}

fn ip_bytes_into(ip: IpAddr, out: &mut Vec<u8>) {
    match canonical_ip(ip) {
        IpAddr::V4(v4) => {
            out.push(4);
            out.extend_from_slice(&v4.octets());
        }
        IpAddr::V6(v6) => {
            // Normalize IPv6 to its /64 prefix so RFC 4941 privacy address
            // rotation on the same residential/mobile /64 does not force
            // double PoW challenges and a single VPS /64 cannot evade caps.
            out.push(6);
            out.extend_from_slice(&v6.octets()[..8]);
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum SubnetKey {
    V4([u8; 3]),
    V6([u8; 8]),
}

fn subnet_key(ip: IpAddr) -> SubnetKey {
    match canonical_ip(ip) {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            SubnetKey::V4([o[0], o[1], o[2]])
        }
        IpAddr::V6(v6) => {
            let o = v6.octets();
            SubnetKey::V6([o[0], o[1], o[2], o[3], o[4], o[5], o[6], o[7]])
        }
    }
}

fn rate_ip_key(ip: IpAddr) -> IpAddr {
    match canonical_ip(ip) {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => {
            let o = v6.octets();
            IpAddr::V6(std::net::Ipv6Addr::from([
                o[0], o[1], o[2], o[3], o[4], o[5], o[6], o[7], 0, 0, 0, 0, 0, 0, 0, 0,
            ]))
        }
    }
}

fn random_32_bytes() -> Zeroizing<[u8; 32]> {
    let mut key = Zeroizing::new([0u8; 32]);
    let _ = getrandom::fill(&mut *key);
    key
}

fn normalize_host(raw: &str) -> String {
    let trimmed = raw.trim().to_ascii_lowercase();
    let no_port = if let Some(rest) = trimmed.strip_prefix('[') {
        rest.split(']').next().unwrap_or(&trimmed)
    } else {
        trimmed.split(':').next().unwrap_or(&trimmed)
    };
    no_port.trim_end_matches('.').to_string()
}

fn derive_bundle_pow_l4_key(atomine_secret: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    let mut mac = HmacSha256::new_from_slice(atomine_secret).expect("HMAC accepts 32-byte key");
    mac.update(b"elektrine-pow-l4-key-v1");
    let digest = mac.finalize().into_bytes();
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&digest);
    out
}

pub fn clamp_pow_l4_ttl(ttl_secs: u64) -> u64 {
    ttl_secs.clamp(MIN_POW_L4_TTL_SECS, MAX_POW_L4_TTL_SECS)
}

pub fn compute_pow_l4_pass_hash(key: &[u8; 32], ip: IpAddr, host: &str) -> [u8; 16] {
    let norm_host = normalize_host(host);
    let mut msg = Vec::with_capacity(64 + norm_host.len());
    msg.extend_from_slice(b"elektrine-pow-l4-pass-v1\0");
    ip_bytes_into(ip, &mut msg);
    msg.push(0);
    msg.extend_from_slice(norm_host.as_bytes());
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts 32-byte key");
    mac.update(&msg);
    let digest = mac.finalize().into_bytes();
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest[..16]);
    out
}

pub fn encode_pow_l4_sync_packet(
    sync_key: &[u8; 32],
    pass_hash: &[u8; 16],
    expires_at: u64,
) -> [u8; POW_L4_SYNC_PACKET_LEN] {
    let mut pkt = [0u8; POW_L4_SYNC_PACKET_LEN];
    pkt[0..4].copy_from_slice(POW_L4_SYNC_MAGIC);
    pkt[4..20].copy_from_slice(pass_hash);
    pkt[20..28].copy_from_slice(&expires_at.to_be_bytes());
    let mut mac = HmacSha256::new_from_slice(sync_key).expect("HMAC accepts 32-byte key");
    mac.update(&pkt[0..28]);
    let digest = mac.finalize().into_bytes();
    pkt[28..44].copy_from_slice(&digest[..16]);
    pkt
}

pub fn decode_pow_l4_sync_packet(
    sync_key: &[u8; 32],
    pkt: &[u8],
) -> Option<([u8; 16], u64)> {
    if pkt.len() != POW_L4_SYNC_PACKET_LEN || &pkt[0..4] != POW_L4_SYNC_MAGIC {
        return None;
    }
    let mut mac = HmacSha256::new_from_slice(sync_key).expect("HMAC accepts 32-byte key");
    mac.update(&pkt[0..28]);
    let digest = mac.finalize().into_bytes();
    if !bool::from(digest[..16].ct_eq(&pkt[28..44])) {
        return None;
    }
    let mut pass_hash = [0u8; 16];
    pass_hash.copy_from_slice(&pkt[4..20]);
    let mut exp_bytes = [0u8; 8];
    exp_bytes.copy_from_slice(&pkt[20..28]);
    Some((pass_hash, u64::from_be_bytes(exp_bytes)))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PowL4PassEntry {
    expires_at: u64,
    hard_expires_at: u64,
}

#[derive(Default)]
struct PowL4TableInner {
    entries: HashMap<[u8; 16], PowL4PassEntry>,
    order: VecDeque<([u8; 16], u64)>,
}

impl PowL4TableInner {
    fn prune_expired_and_cap(&mut self, now_unix: u64, max_entries: usize) {
        while let Some((front_hash, front_exp)) = self.order.front().copied() {
            let stale_or_expired = match self.entries.get(&front_hash).copied() {
                None => true,
                Some(cur) => {
                    cur.expires_at != front_exp
                        || cur.expires_at <= now_unix
                        || cur.hard_expires_at <= now_unix
                }
            };
            if stale_or_expired {
                self.order.pop_front();
                if let Some(cur) = self.entries.get(&front_hash).copied()
                    && cur.expires_at == front_exp
                    && (cur.expires_at <= now_unix || cur.hard_expires_at <= now_unix)
                {
                    self.entries.remove(&front_hash);
                }
            } else {
                break;
            }
        }
        while self.entries.len() >= max_entries {
            let Some((evict_hash, evict_exp)) = self.order.pop_front() else {
                self.entries.clear();
                break;
            };
            if self
                .entries
                .get(&evict_hash)
                .map(|c| c.expires_at == evict_exp)
                .unwrap_or(false)
            {
                self.entries.remove(&evict_hash);
            }
        }
    }

    fn insert(
        &mut self,
        hash: [u8; 16],
        expires_at: u64,
        hard_expires_at: u64,
        now_unix: u64,
        max_entries: usize,
    ) {
        let effective_exp = expires_at.min(hard_expires_at);
        if effective_exp <= now_unix {
            return;
        }
        if let Some(existing) = self.entries.get_mut(&hash) {
            if hard_expires_at > existing.hard_expires_at {
                existing.hard_expires_at = hard_expires_at;
            }
            let capped_new = effective_exp.min(existing.hard_expires_at);
            if capped_new > existing.expires_at {
                existing.expires_at = capped_new;
                self.order.push_back((hash, capped_new));
            }
            return;
        }
        self.prune_expired_and_cap(now_unix, max_entries);
        self.entries.insert(
            hash,
            PowL4PassEntry {
                expires_at: effective_exp,
                hard_expires_at,
            },
        );
        self.order.push_back((hash, effective_exp));
    }
}

struct PowL4SyncSender {
    socket: std::net::UdpSocket,
    peers: Vec<SocketAddr>,
}

pub struct PowBlindL4Gate {
    key: RwLock<Zeroizing<[u8; 32]>>,
    explicit_key: bool,
    max_entries: usize,
    table: Mutex<PowL4TableInner>,
    sync_sender: RwLock<Option<PowL4SyncSender>>,
    admitted_total: AtomicU64,
    passed_total: AtomicU64,
    synced_in_total: AtomicU64,
}

impl Default for PowBlindL4Gate {
    fn default() -> Self {
        Self::new(None, DEFAULT_POW_L4_MAX_ENTRIES)
    }
}

impl PowBlindL4Gate {
    pub fn new(explicit_key: Option<[u8; 32]>, max_entries: usize) -> Self {
        let (key, has_explicit) = match explicit_key {
            Some(k) => (Zeroizing::new(k), true),
            None => (random_32_bytes(), false),
        };
        Self {
            key: RwLock::new(key),
            explicit_key: has_explicit,
            max_entries: max_entries.max(16),
            table: Mutex::new(PowL4TableInner::default()),
            sync_sender: RwLock::new(None),
            admitted_total: AtomicU64::new(0),
            passed_total: AtomicU64::new(0),
            synced_in_total: AtomicU64::new(0),
        }
    }

    pub fn from_env() -> Self {
        let explicit_key = std::env::var("EDGE_POW_L4_SYNC_KEY_HEX")
            .ok()
            .and_then(|s| parse_hex_32(s.trim()));
        let max_entries = std::env::var("EDGE_POW_L4_MAX_ENTRIES")
            .ok()
            .and_then(|s| s.trim().parse::<usize>().ok())
            .filter(|&n| n >= 64)
            .unwrap_or(DEFAULT_POW_L4_MAX_ENTRIES);
        let gate = Self::new(explicit_key, max_entries);

        let peers: Vec<SocketAddr> = std::env::var("EDGE_POW_L4_SYNC_PEERS")
            .ok()
            .map(|raw| {
                raw.split(',')
                    .filter_map(|part| part.trim().parse::<SocketAddr>().ok())
                    .collect()
            })
            .unwrap_or_default();
        if !peers.is_empty() {
            gate.configure_sync_peers(peers);
        }
        gate
    }

    pub fn configure_sync_peers(&self, peers: Vec<SocketAddr>) {
        if peers.is_empty() {
            if let Ok(mut guard) = self.sync_sender.write() {
                *guard = None;
            }
            return;
        }
        let bind_addr = if peers.iter().any(|p| p.is_ipv6()) {
            "[::]:0"
        } else {
            "0.0.0.0:0"
        };
        if let Ok(sock) = std::net::UdpSocket::bind(bind_addr) {
            let _ = sock.set_nonblocking(true);
            if let Ok(mut guard) = self.sync_sender.write() {
                *guard = Some(PowL4SyncSender {
                    socket: sock,
                    peers,
                });
            }
        }
    }

    /// Updates the pass hashing key from the signed `ConfigBundle`'s `atomine_secret`
    /// unless an explicit `EDGE_POW_L4_SYNC_KEY_HEX` was configured, so peer edges
    /// sharing the same bundle automatically share identical HMAC pass keys.
    pub fn sync_key_from_atomine_secret(&self, atomine_secret: &[u8; 32]) {
        if self.explicit_key {
            return;
        }
        let derived = derive_bundle_pow_l4_key(atomine_secret);
        if let Ok(mut guard) = self.key.write() {
            *guard = derived;
        }
    }

    fn current_key(&self) -> Zeroizing<[u8; 32]> {
        self.key
            .read()
            .map(|g| Zeroizing::new(**g))
            .unwrap_or_else(|_| Zeroizing::new([0u8; 32]))
    }

    pub fn admit(&self, ip: IpAddr, host: &str, ttl_secs: u64, now_unix: u64) -> [u8; 16] {
        let clamped_ttl = clamp_pow_l4_ttl(ttl_secs);
        let key = self.current_key();
        let pass_hash = compute_pow_l4_pass_hash(&key, ip, host);
        let expires_at = now_unix.saturating_add(clamped_ttl);
        let hard_ttl = clamped_ttl
            .saturating_mul(DEFAULT_POW_L4_HARD_TTL_MULTIPLIER)
            .min(MAX_POW_L4_TTL_SECS);
        let hard_expires_at = now_unix.saturating_add(hard_ttl);
        if let Ok(mut tbl) = self.table.lock() {
            tbl.insert(
                pass_hash,
                expires_at,
                hard_expires_at,
                now_unix,
                self.max_entries,
            );
        }
        self.admitted_total.fetch_add(1, Ordering::Relaxed);
        self.broadcast_sync(&key, &pass_hash, expires_at);
        pass_hash
    }

    fn broadcast_sync(&self, key: &[u8; 32], pass_hash: &[u8; 16], expires_at: u64) {
        let Ok(guard) = self.sync_sender.read() else {
            return;
        };
        let Some(sender) = guard.as_ref() else {
            return;
        };
        let pkt = encode_pow_l4_sync_packet(key, pass_hash, expires_at);
        for peer in &sender.peers {
            let _ = sender.socket.send_to(&pkt, peer);
        }
    }

    pub fn ingest_sync_packet(&self, pkt: &[u8], now_unix: u64) -> bool {
        let key = self.current_key();
        let Some((pass_hash, raw_expires_at)) = decode_pow_l4_sync_packet(&key, pkt) else {
            return false;
        };
        if raw_expires_at <= now_unix {
            return false;
        }
        let capped_expires = raw_expires_at.min(now_unix.saturating_add(MAX_POW_L4_TTL_SECS));
        let hard_expires = now_unix
            .saturating_add(
                capped_expires
                    .saturating_sub(now_unix)
                    .saturating_mul(DEFAULT_POW_L4_HARD_TTL_MULTIPLIER)
                    .min(MAX_POW_L4_TTL_SECS),
            );
        if let Ok(mut tbl) = self.table.lock() {
            tbl.insert(
                pass_hash,
                capped_expires,
                hard_expires,
                now_unix,
                self.max_entries,
            );
        }
        self.synced_in_total.fetch_add(1, Ordering::Relaxed);
        true
    }

    /// Checks whether `(ip, host)` currently has an unexpired PoW-to-`blind_l4` pass.
    /// When active, extends the sliding TTL once more than half of the TTL has elapsed,
    /// bounded strictly by `hard_expires_at` so a single PoW solve cannot stay alive
    /// indefinitely.
    pub fn check_and_refresh(
        &self,
        ip: IpAddr,
        host: &str,
        ttl_secs: u64,
        now_unix: u64,
    ) -> bool {
        let clamped_ttl = clamp_pow_l4_ttl(ttl_secs);
        let key = self.current_key();
        let pass_hash = compute_pow_l4_pass_hash(&key, ip, host);
        let Ok(mut tbl) = self.table.lock() else {
            return false;
        };
        let Some(&cur) = tbl.entries.get(&pass_hash) else {
            return false;
        };
        if cur.expires_at <= now_unix || cur.hard_expires_at <= now_unix {
            tbl.entries.remove(&pass_hash);
            return false;
        }
        let remaining = cur.expires_at.saturating_sub(now_unix);
        if remaining <= clamped_ttl / 2 && cur.expires_at < cur.hard_expires_at {
            let new_exp = now_unix.saturating_add(clamped_ttl).min(cur.hard_expires_at);
            if new_exp > cur.expires_at {
                tbl.insert(
                    pass_hash,
                    new_exp,
                    cur.hard_expires_at,
                    now_unix,
                    self.max_entries,
                );
            }
        }
        self.passed_total.fetch_add(1, Ordering::Relaxed);
        true
    }

    pub fn entry_count(&self) -> usize {
        self.table.lock().map(|t| t.entries.len()).unwrap_or(0)
    }

    pub fn stats(&self) -> (u64, u64, u64) {
        (
            self.admitted_total.load(Ordering::Relaxed),
            self.passed_total.load(Ordering::Relaxed),
            self.synced_in_total.load(Ordering::Relaxed),
        )
    }
}

pub fn ip_matches_bypass_list(
    ip: IpAddr,
    bypass_cidrs: &[String],
    bypass_asns: &[u32],
    resolved_asn: Option<u32>,
) -> bool {
    let canon = canonical_ip(ip);
    if let Some(asn) = resolved_asn
        && bypass_asns.contains(&asn)
    {
        return true;
    }
    for raw in bypass_cidrs {
        if let Some(cidr) = IpCidr::parse(raw)
            && cidr.contains(canon)
        {
            return true;
        }
    }
    false
}

pub async fn serve_pow_l4_sync_listener(
    socket: UdpSocket,
    gate: Arc<PowBlindL4Gate>,
) -> std::io::Result<()> {
    let mut buf = [0u8; 256];
    loop {
        let (n, _peer) = match socket.recv_from(&mut buf).await {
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
        if n == POW_L4_SYNC_PACKET_LEN {
            let now = crate::atomine::AtomineEdgeGate::unix_now();
            let _ = gate.ingest_sync_packet(&buf[..n], now);
        }
    }
}

struct RateCounter {
    window_start_secs: u64,
    count: u32,
}

#[derive(Default)]
struct HandshakeRateState {
    per_ip: HashMap<IpAddr, RateCounter>,
    per_subnet: HashMap<SubnetKey, RateCounter>,
    per_host: HashMap<String, RateCounter>,
}

impl HandshakeRateState {
    fn check_and_bump_ip(&mut self, ip: IpAddr, now_secs: u64, limit: u32) -> bool {
        if self.per_ip.len() >= THRESHOLD_HS_MAX_TRACKED_IPS && !self.per_ip.contains_key(&ip) {
            self.per_ip
                .retain(|_, c| now_secs.saturating_sub(c.window_start_secs) < THRESHOLD_HS_WINDOW_SECS);
            if self.per_ip.len() >= THRESHOLD_HS_MAX_TRACKED_IPS {
                return false;
            }
        }
        let entry = self.per_ip.entry(ip).or_insert(RateCounter {
            window_start_secs: now_secs,
            count: 0,
        });
        if now_secs.saturating_sub(entry.window_start_secs) >= THRESHOLD_HS_WINDOW_SECS {
            entry.window_start_secs = now_secs;
            entry.count = 0;
        }
        if entry.count >= limit {
            return false;
        }
        entry.count += 1;
        true
    }

    fn check_and_bump_subnet(&mut self, subnet: SubnetKey, now_secs: u64, limit: u32) -> bool {
        if self.per_subnet.len() >= THRESHOLD_HS_MAX_TRACKED_SUBNETS
            && !self.per_subnet.contains_key(&subnet)
        {
            self.per_subnet.retain(|_, c| {
                now_secs.saturating_sub(c.window_start_secs) < THRESHOLD_HS_WINDOW_SECS
            });
            if self.per_subnet.len() >= THRESHOLD_HS_MAX_TRACKED_SUBNETS {
                return false;
            }
        }
        let entry = self.per_subnet.entry(subnet).or_insert(RateCounter {
            window_start_secs: now_secs,
            count: 0,
        });
        if now_secs.saturating_sub(entry.window_start_secs) >= THRESHOLD_HS_WINDOW_SECS {
            entry.window_start_secs = now_secs;
            entry.count = 0;
        }
        if entry.count >= limit {
            return false;
        }
        entry.count += 1;
        true
    }

    fn check_and_bump_host(&mut self, host: &str, now_secs: u64, limit: u32) -> bool {
        let norm = normalize_host(host);
        if self.per_host.len() >= THRESHOLD_HS_MAX_TRACKED_HOSTS && !self.per_host.contains_key(&norm) {
            self.per_host
                .retain(|_, c| now_secs.saturating_sub(c.window_start_secs) < THRESHOLD_HS_WINDOW_SECS);
            if self.per_host.len() >= THRESHOLD_HS_MAX_TRACKED_HOSTS {
                return false;
            }
        }
        let entry = self.per_host.entry(norm).or_insert(RateCounter {
            window_start_secs: now_secs,
            count: 0,
        });
        if now_secs.saturating_sub(entry.window_start_secs) >= THRESHOLD_HS_WINDOW_SECS {
            entry.window_start_secs = now_secs;
            entry.count = 0;
        }
        if entry.count >= limit {
            return false;
        }
        entry.count += 1;
        true
    }
}

/// Guards Monarch 2-of-3 Threshold TLS handshakes against `ClientHello` floods:
/// - Tight per-IP sliding window cap (higher ceiling for platform hosts)
/// - Per-`/24` (IPv4) / `/64` (IPv6) subnet cap on customer hosts, checked BEFORE
///   incrementing the per-host counter so a single datacenter block cannot burn
///   a customer domain's handshake budget for legitimate visitors elsewhere
/// - Per-customer-host sliding window cap
/// - Separate concurrency semaphores for platform vs. customer hosts so a flood
///   against a customer domain cannot starve `elektrine.com`'s presignature pool.
pub struct ThresholdHandshakeGuard {
    started_at: Instant,
    max_per_ip_10s: u32,
    max_per_subnet_10s: u32,
    max_per_customer_host_10s: u32,
    platform_sem: Arc<Semaphore>,
    customer_sem: Arc<Semaphore>,
    rates: Mutex<HandshakeRateState>,
    rejected_total: AtomicU64,
}

impl Default for ThresholdHandshakeGuard {
    fn default() -> Self {
        Self::new_with_subnet(
            DEFAULT_THRESHOLD_HS_MAX_PER_IP_10S,
            DEFAULT_THRESHOLD_HS_MAX_PER_SUBNET_10S,
            DEFAULT_THRESHOLD_HS_MAX_PER_HOST_10S,
            DEFAULT_THRESHOLD_HS_PLATFORM_PERMITS,
            DEFAULT_THRESHOLD_HS_CUSTOMER_PERMITS,
        )
    }
}

impl ThresholdHandshakeGuard {
    pub fn new(
        max_per_ip_10s: u32,
        max_per_customer_host_10s: u32,
        platform_permits: usize,
        customer_permits: usize,
    ) -> Self {
        let ip_cap = max_per_ip_10s.max(1);
        let subnet_cap = ip_cap.saturating_mul(6);
        Self::new_with_subnet(
            ip_cap,
            subnet_cap,
            max_per_customer_host_10s,
            platform_permits,
            customer_permits,
        )
    }

    pub fn new_with_subnet(
        max_per_ip_10s: u32,
        max_per_subnet_10s: u32,
        max_per_customer_host_10s: u32,
        platform_permits: usize,
        customer_permits: usize,
    ) -> Self {
        Self {
            started_at: Instant::now(),
            max_per_ip_10s: max_per_ip_10s.max(1),
            max_per_subnet_10s: max_per_subnet_10s.max(1),
            max_per_customer_host_10s: max_per_customer_host_10s.max(1),
            platform_sem: Arc::new(Semaphore::new(platform_permits.max(1))),
            customer_sem: Arc::new(Semaphore::new(customer_permits.max(1))),
            rates: Mutex::new(HandshakeRateState::default()),
            rejected_total: AtomicU64::new(0),
        }
    }

    pub fn from_env() -> Self {
        let max_per_ip = std::env::var("EDGE_THRESHOLD_HS_MAX_PER_IP_10S")
            .ok()
            .and_then(|s| s.trim().parse::<u32>().ok())
            .unwrap_or(DEFAULT_THRESHOLD_HS_MAX_PER_IP_10S);
        let max_per_subnet = std::env::var("EDGE_THRESHOLD_HS_MAX_PER_SUBNET_10S")
            .ok()
            .and_then(|s| s.trim().parse::<u32>().ok())
            .unwrap_or(DEFAULT_THRESHOLD_HS_MAX_PER_SUBNET_10S);
        let max_per_host = std::env::var("EDGE_THRESHOLD_HS_MAX_PER_HOST_10S")
            .ok()
            .and_then(|s| s.trim().parse::<u32>().ok())
            .unwrap_or(DEFAULT_THRESHOLD_HS_MAX_PER_HOST_10S);
        let platform_permits = std::env::var("EDGE_THRESHOLD_HS_PLATFORM_PERMITS")
            .ok()
            .and_then(|s| s.trim().parse::<usize>().ok())
            .unwrap_or(DEFAULT_THRESHOLD_HS_PLATFORM_PERMITS);
        let customer_permits = std::env::var("EDGE_THRESHOLD_HS_CUSTOMER_PERMITS")
            .ok()
            .and_then(|s| s.trim().parse::<usize>().ok())
            .unwrap_or(DEFAULT_THRESHOLD_HS_CUSTOMER_PERMITS);
        Self::new_with_subnet(
            max_per_ip,
            max_per_subnet,
            max_per_host,
            platform_permits,
            customer_permits,
        )
    }

    pub fn check_rate(&self, peer_ip: IpAddr, host: &str, is_platform: bool) -> bool {
        let now_secs = self.started_at.elapsed().as_secs();
        let ip = rate_ip_key(peer_ip);
        let ip_limit = if is_platform {
            self.max_per_ip_10s.saturating_mul(6)
        } else {
            self.max_per_ip_10s
        };
        let Ok(mut state) = self.rates.lock() else {
            return false;
        };
        if !state.check_and_bump_ip(ip, now_secs, ip_limit) {
            self.rejected_total.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        if !is_platform {
            let subnet = subnet_key(peer_ip);
            if !state.check_and_bump_subnet(subnet, now_secs, self.max_per_subnet_10s) {
                self.rejected_total.fetch_add(1, Ordering::Relaxed);
                return false;
            }
            if !state.check_and_bump_host(host, now_secs, self.max_per_customer_host_10s) {
                self.rejected_total.fetch_add(1, Ordering::Relaxed);
                return false;
            }
        }
        true
    }

    #[allow(clippy::result_unit_err)]
    pub async fn acquire(
        &self,
        peer_ip: IpAddr,
        host: &str,
        is_platform: bool,
        wait_timeout: Duration,
    ) -> Result<OwnedSemaphorePermit, ()> {
        if !self.check_rate(peer_ip, host, is_platform) {
            return Err(());
        }
        let sem = if is_platform {
            Arc::clone(&self.platform_sem)
        } else {
            Arc::clone(&self.customer_sem)
        };
        tokio::time::timeout(wait_timeout, sem.acquire_owned())
            .await
            .map_err(|_| {
                self.rejected_total.fetch_add(1, Ordering::Relaxed);
            })?
            .map_err(|_| ())
    }

    pub fn rejected_total(&self) -> u64 {
        self.rejected_total.load(Ordering::Relaxed)
    }
}

#[derive(Default)]
struct BlindL4ConnState {
    active_per_ip: HashMap<IpAddr, usize>,
    rate_per_ip: HashMap<IpAddr, RateCounter>,
}

/// Bounds concurrent `blind_l4` passthrough sockets and new-connection burst rate
/// per visitor IP (normalized to `/64` for IPv6) so a single solved residential
/// proxy or `acme-tls/1` sender cannot exhaust edge sockets or flood an origin.
pub struct BlindL4ConnGuard {
    started_at: Instant,
    max_conns_per_ip: usize,
    max_new_per_ip_10s: u32,
    state: Mutex<BlindL4ConnState>,
    rejected_total: AtomicU64,
}

pub struct BlindL4ConnPermit {
    guard: Arc<BlindL4ConnGuard>,
    ip: IpAddr,
}

impl Drop for BlindL4ConnPermit {
    fn drop(&mut self) {
        if let Ok(mut st) = self.guard.state.lock()
            && let Some(cnt) = st.active_per_ip.get_mut(&self.ip)
        {
            if *cnt <= 1 {
                st.active_per_ip.remove(&self.ip);
            } else {
                *cnt -= 1;
            }
        }
    }
}

impl Default for BlindL4ConnGuard {
    fn default() -> Self {
        Self::new(
            DEFAULT_BLIND_L4_MAX_CONNS_PER_IP,
            DEFAULT_BLIND_L4_MAX_NEW_PER_IP_10S,
        )
    }
}

impl BlindL4ConnGuard {
    pub fn new(max_conns_per_ip: usize, max_new_per_ip_10s: u32) -> Self {
        Self {
            started_at: Instant::now(),
            max_conns_per_ip: max_conns_per_ip.max(1),
            max_new_per_ip_10s: max_new_per_ip_10s.max(1),
            state: Mutex::new(BlindL4ConnState::default()),
            rejected_total: AtomicU64::new(0),
        }
    }

    pub fn from_env() -> Self {
        let max_conns = std::env::var("EDGE_BLIND_L4_MAX_CONNS_PER_IP")
            .ok()
            .and_then(|s| s.trim().parse::<usize>().ok())
            .unwrap_or(DEFAULT_BLIND_L4_MAX_CONNS_PER_IP);
        let max_new = std::env::var("EDGE_BLIND_L4_MAX_NEW_PER_IP_10S")
            .ok()
            .and_then(|s| s.trim().parse::<u32>().ok())
            .unwrap_or(DEFAULT_BLIND_L4_MAX_NEW_PER_IP_10S);
        Self::new(max_conns, max_new)
    }

    pub fn try_acquire(
        self: &Arc<Self>,
        peer_ip: IpAddr,
        is_platform: bool,
    ) -> Option<BlindL4ConnPermit> {
        let ip = rate_ip_key(peer_ip);
        let now_secs = self.started_at.elapsed().as_secs();
        let conn_limit = if is_platform {
            self.max_conns_per_ip.saturating_mul(2)
        } else {
            self.max_conns_per_ip
        };
        let rate_limit = if is_platform {
            self.max_new_per_ip_10s.saturating_mul(3)
        } else {
            self.max_new_per_ip_10s
        };
        let Ok(mut st) = self.state.lock() else {
            return None;
        };
        let active = st.active_per_ip.get(&ip).copied().unwrap_or(0);
        if active >= conn_limit {
            self.rejected_total.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        if st.active_per_ip.len() >= BLIND_L4_MAX_TRACKED_IPS && active == 0 {
            self.rejected_total.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        if st.rate_per_ip.len() >= BLIND_L4_MAX_TRACKED_IPS && !st.rate_per_ip.contains_key(&ip) {
            st.rate_per_ip
                .retain(|_, c| now_secs.saturating_sub(c.window_start_secs) < BLIND_L4_RATE_WINDOW_SECS);
            if st.rate_per_ip.len() >= BLIND_L4_MAX_TRACKED_IPS {
                self.rejected_total.fetch_add(1, Ordering::Relaxed);
                return None;
            }
        }
        let rc = st.rate_per_ip.entry(ip).or_insert(RateCounter {
            window_start_secs: now_secs,
            count: 0,
        });
        if now_secs.saturating_sub(rc.window_start_secs) >= BLIND_L4_RATE_WINDOW_SECS {
            rc.window_start_secs = now_secs;
            rc.count = 0;
        }
        if rc.count >= rate_limit {
            self.rejected_total.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        rc.count += 1;
        *st.active_per_ip.entry(ip).or_insert(0) += 1;
        Some(BlindL4ConnPermit {
            guard: Arc::clone(self),
            ip,
        })
    }

    pub fn active_for_ip(&self, peer_ip: IpAddr) -> usize {
        let ip = rate_ip_key(peer_ip);
        self.state
            .lock()
            .ok()
            .and_then(|st| st.active_per_ip.get(&ip).copied())
            .unwrap_or(0)
    }

    pub fn rejected_total(&self) -> u64 {
        self.rejected_total.load(Ordering::Relaxed)
    }
}

fn parse_hex_32(hex_str: &str) -> Option<[u8; 32]> {
    let bytes = HEXLOWER_PERMISSIVE.decode(hex_str.as_bytes()).ok()?;
    if bytes.len() != 32 {
        return None;
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn pow_l4_admit_check_refresh_and_expiry() {
        let gate = PowBlindL4Gate::new(Some([0x42u8; 32]), 64);
        let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7));

        assert!(!gate.check_and_refresh(ip, "shop.example", 600, 1_000));
        gate.admit(ip, "Shop.Example:443", 600, 1_000);
        assert!(gate.check_and_refresh(ip, "shop.example", 600, 1_100));
        assert!(!gate.check_and_refresh(ip, "other.example", 600, 1_100));

        // Past half TTL -> sliding refresh extends expiry past original 1_600.
        assert!(gate.check_and_refresh(ip, "shop.example", 600, 1_450));
        assert!(gate.check_and_refresh(ip, "shop.example", 600, 1_900));
        // Past refreshed expiry (1_450 + 600 = 2_050, refreshed at 1_900 -> 2_500).
        assert!(!gate.check_and_refresh(ip, "shop.example", 600, 2_501));
    }

    #[test]
    fn pow_l4_sync_packet_roundtrip_and_tamper_reject() {
        let key = [0x11u8; 32];
        let gate_a = PowBlindL4Gate::new(Some(key), 64);
        let gate_b = PowBlindL4Gate::new(Some(key), 64);
        let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 44));

        let hash = gate_a.admit(ip, "app.example", 3_600, 5_000);
        let mut pkt = encode_pow_l4_sync_packet(&key, &hash, 8_600);
        assert!(gate_b.ingest_sync_packet(&pkt, 5_001));
        assert!(gate_b.check_and_refresh(ip, "app.example", 3_600, 5_002));

        // Tampering with expiry or MAC must fail closed.
        pkt[27] ^= 0x01;
        assert!(!gate_b.ingest_sync_packet(&pkt, 5_003));
    }

    #[test]
    fn pow_l4_lru_bounds_memory() {
        let gate = PowBlindL4Gate::new(Some([0x33u8; 32]), 16);
        for i in 0..32u8 {
            gate.admit(IpAddr::V4(Ipv4Addr::new(198, 51, 100, i)), "cap.example", 300, 1_000);
        }
        assert!(gate.entry_count() <= 16);
    }

    #[test]
    fn pow_l4_bypass_matches_cidrs_and_asns() {
        let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 99));
        let cidrs = vec!["203.0.113.0/24".to_string()];
        assert!(ip_matches_bypass_list(ip, &cidrs, &[], None));
        assert!(!ip_matches_bypass_list(
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)),
            &cidrs,
            &[13335],
            Some(15169)
        ));
        assert!(ip_matches_bypass_list(
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)),
            &cidrs,
            &[13335],
            Some(13335)
        ));
    }

    #[tokio::test]
    async fn threshold_handshake_guard_isolates_customer_flood_from_platform() {
        let guard = ThresholdHandshakeGuard::new(2, 3, 2, 1);
        let attacker1 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10));
        let attacker2 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 11));
        let legit = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5));

        // Exhaust per-IP cap on customer domain.
        let p1 = guard
            .acquire(attacker1, "victim.example", false, Duration::from_millis(20))
            .await
            .unwrap();
        drop(p1);
        let p2 = guard
            .acquire(attacker1, "victim.example", false, Duration::from_millis(20))
            .await
            .unwrap();
        drop(p2);
        assert!(
            guard
                .acquire(attacker1, "victim.example", false, Duration::from_millis(20))
                .await
                .is_err()
        );

        // One more from another IP hits the customer host cap (3).
        let p3 = guard
            .acquire(attacker2, "victim.example", false, Duration::from_millis(20))
            .await
            .unwrap();
        assert!(
            guard
                .acquire(legit, "victim.example", false, Duration::from_millis(20))
                .await
                .is_err()
        );

        // Platform host still gets its dedicated semaphore even while customer semaphore is held.
        let plat = guard
            .acquire(legit, "elektrine.com", true, Duration::from_millis(20))
            .await;
        assert!(plat.is_ok());
        drop(p3);
    }

    #[test]
    fn pow_l4_hard_max_ttl_stops_infinite_sliding_refresh_and_normalizes_ipv6_slash64() {
        let gate = PowBlindL4Gate::new(Some([0x77u8; 32]), 64);
        let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 99));

        // ttl=600 -> hard_expires_at = 1_000 + 600 * 3 = 2_800.
        gate.admit(ip, "hardcap.example", 600, 1_000);
        // Active sliding refreshes work up to hard_expires_at:
        assert!(gate.check_and_refresh(ip, "hardcap.example", 600, 1_450));
        assert!(gate.check_and_refresh(ip, "hardcap.example", 600, 1_900));
        assert!(gate.check_and_refresh(ip, "hardcap.example", 600, 2_350));
        assert!(gate.check_and_refresh(ip, "hardcap.example", 600, 2_799));
        // Even with continuous activity, pass MUST expire past hard_expires_at (2_800).
        assert!(!gate.check_and_refresh(ip, "hardcap.example", 600, 2_801));

        // RFC 4941 IPv6 privacy address rotation within the same /64 keeps the pass valid,
        // while a different /64 is NOT admitted.
        let v6_a: IpAddr = "2001:db8:abcd:0001::1111".parse().unwrap();
        let v6_b: IpAddr = "2001:db8:abcd:0001:dead:beef::2222".parse().unwrap();
        let v6_other: IpAddr = "2001:db8:abcd:0002::1111".parse().unwrap();
        gate.admit(v6_a, "v6.example", 600, 5_000);
        assert!(gate.check_and_refresh(v6_b, "v6.example", 600, 5_010));
        assert!(!gate.check_and_refresh(v6_other, "v6.example", 600, 5_010));
    }

    #[tokio::test]
    async fn threshold_handshake_guard_subnet_cap_protects_other_visitors() {
        // per-IP=2, per-subnet=3, per-host=10
        let guard = ThresholdHandshakeGuard::new_with_subnet(2, 3, 10, 4, 4);
        let bot1 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1));
        let bot2 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2));
        let bot3 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 3));
        let human = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 42));

        // Bots in 198.51.100.0/24 exhaust their subnet cap of 3.
        assert!(guard.check_rate(bot1, "victim.example", false));
        assert!(guard.check_rate(bot1, "victim.example", false));
        assert!(guard.check_rate(bot2, "victim.example", false));
        // 4th attempt from the same /24 (even from a new IP bot3) is rejected by subnet cap
        // without consuming victim.example's per-host budget.
        assert!(!guard.check_rate(bot3, "victim.example", false));
        // Human on a different ISP still gets through cleanly.
        assert!(guard.check_rate(human, "victim.example", false));
    }

    #[test]
    fn blind_l4_conn_guard_enforces_concurrent_and_burst_limits_and_releases_on_drop() {
        let guard = Arc::new(BlindL4ConnGuard::new(2, 3));
        let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 50));

        let p1 = guard.try_acquire(ip, false).expect("conn 1 allowed");
        let p2 = guard.try_acquire(ip, false).expect("conn 2 allowed");
        assert_eq!(guard.active_for_ip(ip), 2);
        // 3rd concurrent socket rejected while 2 are open.
        assert!(guard.try_acquire(ip, false).is_none());

        drop(p1);
        assert_eq!(guard.active_for_ip(ip), 1);
        // 3rd total new connection in window succeeds after slot frees up.
        let p3 = guard.try_acquire(ip, false).expect("conn 3 allowed");
        drop(p2);
        drop(p3);
        assert_eq!(guard.active_for_ip(ip), 0);
        // 4th new connection in same 10s window rejected by burst cap (3).
        assert!(guard.try_acquire(ip, false).is_none());
        assert!(guard.rejected_total() >= 2);
    }
}
