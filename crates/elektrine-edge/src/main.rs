use std::env;
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use data_encoding::{BASE64, HEXLOWER_PERMISSIVE};
use elektrine_edge::atomine::{AdaptiveAtomineGate, AdaptiveGateConfig, AtomineEdgeGate};
use elektrine_edge::attest::{load_tls_spki_sha256, EdgeRuntimeIdentity};
use elektrine_edge::blind_origin::BlindOriginUnsealer;
use elektrine_edge::cache::DEFAULT_CACHE_MAX_BYTES;
use elektrine_edge::config_sync::{
    is_bundle_expired, verify_config_bundle_response_with_keys,
    write_platform_acme_caddy_snippet, BundleAntiRollbackState, ConfigBundle, EdgeMetrics,
    OriginTable,
};
use elektrine_edge::ech::load_active_ech_b64;
use elektrine_edge::enclave_tls::EdgeEnclaveTls;
use elektrine_edge::masque::{serve_masque_udp_listener, MasqueConfig};
use elektrine_edge::pow_l4::{
    BlindL4ConnGuard, PowBlindL4Gate, ThresholdHandshakeGuard, serve_pow_l4_sync_listener,
};
use elektrine_edge::proxy::{build_tls_connector, forward_http, serve, EdgeProxyState, IpCidr};
use elektrine_edge::sni_router::{
    SniRouterState, ThresholdTlsRouter, serve_quic_udp_router, serve_sni_router,
};
use elektrine_edge::source_token::{
    ConnSourceMap, EdgeSourceHasher, DEFAULT_SOURCE_TOKEN_EPOCH_SECS,
};
use elektrine_edge::tcp_proxy::{
    bind_tcp_forward_listener, parse_tcp_forwards, serve_tcp_forward, TcpFloodGuard,
    TcpForwardState,
};
use elektrine_edge::threshold_tls::{
    DynamicThresholdP256CertResolver, MonarchThresholdP256TlsConfig,
    build_threshold_p256_tls_acceptor,
};
use tokio::net::{TcpListener, UdpSocket};
use zeroize::Zeroizing;

#[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))]
fn block_sev_snp_derived_key_ioctl() -> Result<(), String> {
    #[repr(C)]
    struct SockFprog {
        len: u16,
        filter: *const elektrine_core::runtime_invariants::SockFilter,
    }

    const SECCOMP_SET_MODE_FILTER: libc::c_long = 1;
    const SECCOMP_FILTER_FLAG_TSYNC: libc::c_long = 1;

    #[cfg(target_arch = "x86_64")]
    const ARCH_AND_SYSCALLS: (u32, u32, libc::c_long) = (0xC000_003E, 16, 317);
    #[cfg(target_arch = "aarch64")]
    const ARCH_AND_SYSCALLS: (u32, u32, libc::c_long) = (0xC000_00B7, 29, 277);

    let (audit_arch, sys_ioctl, sys_seccomp) = ARCH_AND_SYSCALLS;
    let filter = elektrine_core::runtime_invariants::build_sev_snp_derived_key_seccomp_filter(
        audit_arch, sys_ioctl,
    );
    let prog = SockFprog {
        len: filter.len() as u16,
        filter: filter.as_ptr(),
    };

    // SAFETY: PR_SET_NO_NEW_PRIVS takes scalar arguments only.
    if unsafe {
        libc::prctl(
            libc::PR_SET_NO_NEW_PRIVS,
            1 as libc::c_ulong,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
        )
    } != 0
    {
        return Err(format!(
            "prctl(PR_SET_NO_NEW_PRIVS) failed: {}",
            std::io::Error::last_os_error()
        ));
    }

    // SAFETY: `prog` references the valid stack-allocated 11-instruction cBPF filter for the syscall duration.
    let rc = unsafe {
        libc::syscall(
            sys_seccomp,
            SECCOMP_SET_MODE_FILTER,
            SECCOMP_FILTER_FLAG_TSYNC,
            std::ptr::addr_of!(prog) as libc::c_long,
        )
    };
    if rc == 0 {
        return Ok(());
    }
    let tsync_err = std::io::Error::last_os_error();

    if elektrine_core::runtime_invariants::is_single_threaded_linux() {
        // SAFETY: `prog` remains valid for the prctl fallback while single-threaded.
        if unsafe {
            libc::prctl(
                libc::PR_SET_SECCOMP,
                libc::SECCOMP_MODE_FILTER as libc::c_ulong,
                std::ptr::addr_of!(prog) as libc::c_ulong,
            )
        } == 0
        {
            return Ok(());
        }
    }

    Err(format!(
        "failed to install seccomp SNP_GET_DERIVED_KEY filter (tsync rc={rc}, err={tsync_err})"
    ))
}

#[cfg(all(
    target_os = "linux",
    not(any(target_arch = "x86_64", target_arch = "aarch64"))
))]
fn block_sev_snp_derived_key_ioctl() -> Result<(), String> {
    Err("unsupported Linux architecture for SEV-SNP seccomp filter".to_string())
}

#[cfg(not(target_os = "linux"))]
fn block_sev_snp_derived_key_ioctl() -> Result<(), String> {
    Ok(())
}

#[cfg(target_os = "linux")]
fn drop_xdp_capabilities() -> Result<(), String> {
    #[repr(C)]
    struct CapUserHeader {
        version: u32,
        pid: i32,
    }
    #[repr(C)]
    #[derive(Default, Clone, Copy)]
    struct CapUserData {
        effective: u32,
        permitted: u32,
        inheritable: u32,
    }

    const LINUX_CAPABILITY_VERSION_3: u32 = 0x2008_0522;
    const CAP_NET_ADMIN: u32 = 12;
    const CAP_BPF: u32 = 39;
    const PR_CAPBSET_DROP: libc::c_int = 24;
    const PR_CAP_AMBIENT: libc::c_int = 47;
    const PR_CAP_AMBIENT_LOWER: libc::c_ulong = 3;

    // Lower ambient capabilities first (ignores EINVAL/EPERM if already absent).
    for cap in [CAP_NET_ADMIN, CAP_BPF] {
        // SAFETY: prctl takes scalar arguments only.
        unsafe {
            let _ = libc::prctl(
                PR_CAP_AMBIENT,
                PR_CAP_AMBIENT_LOWER,
                cap as libc::c_ulong,
                0 as libc::c_ulong,
                0 as libc::c_ulong,
            );
            // Best-effort bounding-set drop (may return EPERM without CAP_SETPCAP).
            let _ = libc::prctl(
                PR_CAPBSET_DROP,
                cap as libc::c_ulong,
                0 as libc::c_ulong,
                0 as libc::c_ulong,
                0 as libc::c_ulong,
            );
        }
    }

    let mut hdr = CapUserHeader {
        version: LINUX_CAPABILITY_VERSION_3,
        pid: 0,
    };
    let mut data = [CapUserData::default(); 2];

    // SAFETY: hdr and 2-element data array match LINUX_CAPABILITY_VERSION_3 ABI.
    if unsafe {
        libc::syscall(
            libc::SYS_capget,
            std::ptr::addr_of_mut!(hdr),
            data.as_mut_ptr(),
        )
    } != 0
    {
        return Err(format!("capget failed: {}", std::io::Error::last_os_error()));
    }

    let mask_lo = !(1u32 << CAP_NET_ADMIN);
    let mask_hi = !(1u32 << (CAP_BPF - 32));
    data[0].effective &= mask_lo;
    data[0].permitted &= mask_lo;
    data[0].inheritable &= mask_lo;
    data[1].effective &= mask_hi;
    data[1].permitted &= mask_hi;
    data[1].inheritable &= mask_hi;

    // SAFETY: hdr and 2-element data array match LINUX_CAPABILITY_VERSION_3 ABI.
    if unsafe {
        libc::syscall(
            libc::SYS_capset,
            std::ptr::addr_of_mut!(hdr),
            data.as_ptr(),
        )
    } != 0
    {
        return Err(format!("capset failed: {}", std::io::Error::last_os_error()));
    }

    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn drop_xdp_capabilities() -> Result<(), String> {
    Ok(())
}

fn attach_startup_xdp_and_drop_caps() {
    let tcp_forwards_raw = env::var("EDGE_TCP_FORWARDS").unwrap_or_default();
    let tcp_forward_rules = parse_tcp_forwards(&tcp_forwards_raw);
    let masque_cfg = MasqueConfig::from_env();

    let xdp_enabled = env::var("EDGE_XDP_ENABLED")
        .ok()
        .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on"));
    if xdp_enabled {
        let xdp_iface = env::var("EDGE_XDP_INTERFACE").unwrap_or_else(|_| "eth0".to_string());
        let pow_l4_sync_port: Option<u16> = env::var("EDGE_POW_L4_SYNC_LISTEN")
            .ok()
            .and_then(|raw| raw.trim().parse::<std::net::SocketAddr>().ok())
            .map(|addr| addr.port());
        let xdp_policy = elektrine_edge::xdp::XdpPolicy::default()
            .with_extra_tcp_ports(tcp_forward_rules.iter().map(|r| r.listen_port))
            .with_extra_udp_ports(masque_cfg.listen_port())
            .with_extra_udp_ports(pow_l4_sync_port);
        match elektrine_edge::xdp::try_attach_xdp_with_mode(&xdp_iface, &xdp_policy) {
            Ok((fd, mode)) => {
                eprintln!("[elektrine-edge] attached eBPF/XDP DDoS guard to {xdp_iface} (fd={fd}, mode={mode})")
            }
            Err(err) => eprintln!("[elektrine-edge] eBPF/XDP attach skipped on {xdp_iface} (falling back to nftables): {err}"),
        }
    }

    // Drop CAP_BPF and CAP_NET_ADMIN while still single-threaded, before building the
    // Tokio runtime, so no worker thread retains privileged kernel capabilities at runtime.
    if let Err(err) = drop_xdp_capabilities() {
        eprintln!("FATAL: [elektrine-edge] failed to drop CAP_BPF/CAP_NET_ADMIN: {err}");
        std::process::exit(1);
    }
}

fn main() {
    if let Err(err) = block_sev_snp_derived_key_ioctl() {
        if std::path::Path::new("/dev/sev-guest").exists() {
            eprintln!("FATAL: [elektrine-edge] refusing startup on SEV-SNP host: {err}");
            std::process::exit(1);
        }
        eprintln!("WARN: {err}");
    }
    attach_startup_xdp_and_drop_caps();
    // Ensure multi-threaded worker pool even on 1-vCPU confidential VMs so
    // synchronous rustls Threshold-TLS callbacks using block_in_place never
    // stall concurrent HTTPS/WebSocket/TCP-forward tasks.
    let worker_threads = std::thread::available_parallelism()
        .map(|n| n.get().max(8))
        .unwrap_or(8);
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(worker_threads)
        .enable_all()
        .build()
        .expect("failed to build Tokio runtime");
    runtime.block_on(async_main());
}

async fn async_main() {
    elektrine_edge::threshold_tls::spawn_edge_monarch_ra_warmup();
    let site_name = env::var("EDGE_SITE_NAME").unwrap_or_else(|_| "edge-1".to_string());
    let listen_addr =
        env::var("EDGE_LISTEN_ADDR").unwrap_or_else(|_| "127.0.0.1:18082".to_string());
    let sni_listen_addr = env::var("EDGE_SNI_LISTEN_ADDR")
        .ok()
        .filter(|s| !s.trim().is_empty());
    let l7_tls_backend =
        env::var("EDGE_L7_TLS_BACKEND").unwrap_or_else(|_| "127.0.0.1:18443".to_string());
    let ohttp_key_id: u8 = env::var("EDGE_OHTTP_KEY_ID")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(1);
    let ech_config_file = env::var("EDGE_ECH_CONFIG_FILE")
        .ok()
        .filter(|s| !s.trim().is_empty());
    let ech_env_fallback = env::var("EDGE_ECH_CONFIG_LIST_B64")
        .ok()
        .filter(|s| !s.trim().is_empty());
    let verified_crawler_cidrs = env::var("EDGE_VERIFIED_CRAWLER_CIDRS")
        .ok()
        .map(|s| IpCidr::parse_list(&s))
        .unwrap_or_default();
    let default_ohttp_upstream = env::var("EDGE_ORIGIN_URL")
        .ok()
        .filter(|s| !s.trim().is_empty());
    let ohttp_gateway_url = env::var("EDGE_OHTTP_GATEWAY_URL")
        .ok()
        .filter(|s| !s.trim().is_empty());
    let control_plane_url = env::var("EDGE_CONTROL_PLANE_URL")
        .ok()
        .filter(|s| !s.trim().is_empty());
    let site_token = env::var("EDGE_SITE_TOKEN")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(Zeroizing::new);
    let expected_site_id: Option<u64> = match env::var("EDGE_SITE_ID") {
        Ok(raw) if !raw.trim().is_empty() => match raw.trim().parse::<u64>() {
            Ok(id) if id > 0 => Some(id),
            _ => {
                eprintln!(
                    "ERROR: [elektrine-edge] invalid EDGE_SITE_ID (must be a positive integer)"
                );
                std::process::exit(1);
            }
        },
        _ => None,
    };
    let site_hmac_secret = env::var("EDGE_SITE_HMAC_SECRET")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(Zeroizing::new);
    let control_plane_ed25519_pubkeys: Vec<[u8; 32]> =
        match env::var("EDGE_CONTROL_PLANE_ED25519_PUBKEY_HEX") {
            Ok(raw) if !raw.trim().is_empty() => {
                let mut parsed = Vec::new();
                for part in raw.split(',') {
                    let trimmed = part.trim();
                    if trimmed.is_empty() {
                        eprintln!(
                            "ERROR: [elektrine-edge] invalid EDGE_CONTROL_PLANE_ED25519_PUBKEY_HEX (empty entry)"
                        );
                        std::process::exit(1);
                    }
                    match HEXLOWER_PERMISSIVE
                        .decode(trimmed.as_bytes())
                        .ok()
                        .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
                    {
                        Some(pk) => parsed.push(pk),
                        None => {
                            eprintln!(
                                "ERROR: [elektrine-edge] invalid EDGE_CONTROL_PLANE_ED25519_PUBKEY_HEX (each entry must be 64 hex chars)"
                            );
                            std::process::exit(1);
                        }
                    }
                }
                if parsed.len() > 4 {
                    eprintln!(
                        "ERROR: [elektrine-edge] too many EDGE_CONTROL_PLANE_ED25519_PUBKEY_HEX entries (max 4)"
                    );
                    std::process::exit(1);
                }
                parsed
            }
            _ => Vec::new(),
        };
    let edge_production = env::var("EDGE_PRODUCTION").ok().is_some_and(|v| {
        matches!(
            v.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes" | "on"
        )
    });
    let has_any_config_verify_key =
        site_hmac_secret.is_some() || !control_plane_ed25519_pubkeys.is_empty();
    let require_signed_config = env::var("EDGE_REQUIRE_SIGNED_CONFIG")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(|v| {
            !matches!(
                v.trim().to_ascii_lowercase().as_str(),
                "0" | "false" | "no" | "off"
            )
        })
        .unwrap_or(has_any_config_verify_key || edge_production);

    let atomine_gate_enabled = env::var("EDGE_ATOMINE_GATE_ENABLED")
        .ok()
        .map(|v| !matches!(v.trim().to_ascii_lowercase().as_str(), "0" | "false" | "no" | "off"))
        .unwrap_or(true);
    let atomine_algorithm = env::var("EDGE_ATOMINE_POW_ALGORITHM")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(|v| elektrine_edge::atomine::PowAlgorithm::from_str_lossy(&v))
        .unwrap_or(if edge_production {
            elektrine_edge::atomine::PowAlgorithm::Argon2id
        } else {
            elektrine_edge::atomine::PowAlgorithm::Sha256
        });
    let atomine_sha256_difficulty: u8 = env::var("EDGE_ATOMINE_DIFFICULTY")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(18);
    let atomine_argon2_difficulty: u8 = env::var("EDGE_ATOMINE_ARGON2_DIFFICULTY")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(elektrine_edge::atomine::ATOMINE_DEFAULT_ARGON2_DIFFICULTY);
    let atomine_difficulty = match atomine_algorithm {
        elektrine_edge::atomine::PowAlgorithm::Argon2id => atomine_argon2_difficulty.clamp(1, 16),
        elektrine_edge::atomine::PowAlgorithm::Sha256 => atomine_sha256_difficulty.clamp(1, 26),
    };
    let adaptive_gate_enabled = env::var("EDGE_ADAPTIVE_GATE_ENABLED")
        .ok()
        .map(|v| !matches!(v.trim().to_ascii_lowercase().as_str(), "0" | "false" | "no" | "off"))
        .unwrap_or(true);
    let adaptive_gate_rps: u64 = env::var("EDGE_ADAPTIVE_GATE_RPS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(60);
    let adaptive_gate_per_source_rps: u64 = env::var("EDGE_ADAPTIVE_GATE_PER_SOURCE_RPS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(20);
    let adaptive_gate_hold_secs: u64 = env::var("EDGE_ADAPTIVE_GATE_HOLD_SECS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(120);
    let default_adaptive_max = match atomine_algorithm {
        elektrine_edge::atomine::PowAlgorithm::Argon2id => 12,
        elektrine_edge::atomine::PowAlgorithm::Sha256 => 22,
    };
    let adaptive_gate_max_difficulty: u8 = env::var("EDGE_ADAPTIVE_GATE_MAX_DIFFICULTY")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(default_adaptive_max)
        .clamp(1, atomine_algorithm.max_difficulty());
    let adaptive_gate = if adaptive_gate_enabled
        && (adaptive_gate_rps > 0 || adaptive_gate_per_source_rps > 0)
    {
        Some(Arc::new(AdaptiveAtomineGate::new(AdaptiveGateConfig {
            host_rps_threshold: adaptive_gate_rps,
            per_source_rps_threshold: adaptive_gate_per_source_rps,
            window_secs: 5,
            hold_secs: adaptive_gate_hold_secs,
            max_difficulty: adaptive_gate_max_difficulty,
        })))
    } else {
        None
    };
    let exempt_rate_limit_per_min: u64 = env::var("EDGE_EXEMPT_RATE_LIMIT_PER_MIN")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(300);
    let extra_tls_domains: Vec<String> = env::var("EDGE_EXTRA_TLS_DOMAINS")
        .ok()
        .map(|s| {
            s.split(',')
                .map(|part| part.trim().to_string())
                .filter(|part| !part.is_empty())
                .collect()
        })
        .unwrap_or_default();

    let max_connections: usize = env::var("EDGE_MAX_CONNECTIONS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(2048);
    let stream_idle_timeout = Duration::from_secs(
        env::var("EDGE_STREAM_IDLE_TIMEOUT_SECS")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(120),
    );
    let cache_enabled = env::var("EDGE_CACHE_ENABLED")
        .ok()
        .map(|v| !matches!(v.trim().to_ascii_lowercase().as_str(), "0" | "false" | "no" | "off"))
        .unwrap_or(true);
    let cache_max_bytes: usize = env::var("EDGE_CACHE_MAX_BYTES")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(DEFAULT_CACHE_MAX_BYTES);

    let tcp_forwards_raw = env::var("EDGE_TCP_FORWARDS").unwrap_or_default();
    let tcp_forward_rules = parse_tcp_forwards(&tcp_forwards_raw);
    let masque_cfg = Arc::new(MasqueConfig::from_env());

    let tcp_max_conns_per_ip: usize = env::var("EDGE_TCP_MAX_CONNS_PER_IP")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(16);
    let tcp_connects_per_min: u64 = env::var("EDGE_TCP_CONNECTS_PER_MIN")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(30);
    let tcp_idle_timeout = Duration::from_secs(
        env::var("EDGE_TCP_IDLE_TIMEOUT_SECS")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(1800),
    );
    let platform_cert_dir = env::var("EDGE_PLATFORM_CERT_DIR")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from);
    let platform_cert_domain = env::var("EDGE_PLATFORM_DOMAIN")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "elektrine.com".to_string());
    let platform_cert_mode = env::var("EDGE_PLATFORM_CERT_MODE")
        .ok()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| matches!(s.as_str(), "enclave_csr" | "acme_ram"))
        .unwrap_or_else(|| {
            if control_plane_url.is_some() && site_token.is_some() {
                "enclave_csr".to_string()
            } else {
                "acme_ram".to_string()
            }
        });
    let threshold_tls_resolver: Option<Arc<DynamicThresholdP256CertResolver>> =
        if let Some(tcfg) =
            MonarchThresholdP256TlsConfig::from_env(&site_name, &platform_cert_domain)
        {
            let cert_dir = platform_cert_dir
                .clone()
                .unwrap_or_else(|| PathBuf::from("/run/elektrine-edge/certs"));
            match DynamicThresholdP256CertResolver::new(
                tcfg,
                &cert_dir,
                AtomineEdgeGate::unix_now(),
            ) {
                Ok(res) => {
                    // Purge any legacy single-host enclave private key so zero TLS private
                    // key material exists on this edge node.
                    let _ = std::fs::remove_file(cert_dir.join("platform-enclave.key.pem"));
                    let _ = std::fs::remove_file(cert_dir.join("key.pem"));
                    eprintln!(
                        "elektrine-edge platform TLS mode=threshold_p256 (domain={}, spki={}, zero local TLS private key)",
                        res.platform_domain(),
                        &res.spki_sha256_hex()[..16]
                    );
                    Some(Arc::new(res))
                }
                Err(err) => {
                    eprintln!(
                        "ERROR: [elektrine-edge] failed initializing Monarch Threshold-TLS P-256: {err}"
                    );
                    None
                }
            }
        } else {
            None
        };
    let mut enclave_tls_state: Option<EdgeEnclaveTls> = None;
    if threshold_tls_resolver.is_none()
        && let Some(ref cert_dir) = platform_cert_dir
    {
        if platform_cert_mode == "enclave_csr" {
            match EdgeEnclaveTls::load_or_generate(cert_dir, &platform_cert_domain) {
                Ok(enclave_tls) => {
                    let now_unix = AtomineEdgeGate::unix_now();
                    if enclave_tls.check_existing_cert(now_unix).is_some()
                        && let Ok(existing_pem) = std::fs::read_to_string(&enclave_tls.fullchain_path)
                    {
                        let _ = enclave_tls.write_caddy_snippet(cert_dir, &existing_pem);
                    }
                    eprintln!(
                        "elektrine-edge platform TLS mode=enclave_csr (domain={}, spki={})",
                        enclave_tls.domain,
                        &enclave_tls.spki_sha256[..16]
                    );
                    enclave_tls_state = Some(enclave_tls);
                }
                Err(err) => {
                    eprintln!(
                        "ERROR: [elektrine-edge] failed initializing enclave CSR TLS (falling back to acme_ram): {err}"
                    );
                    if let Err(fallback_err) =
                        write_platform_acme_caddy_snippet(cert_dir, &platform_cert_domain)
                    {
                        eprintln!(
                            "ERROR: [elektrine-edge] failed writing ACME-in-RAM fallback snippet: {fallback_err}"
                        );
                    }
                }
            }
        } else if let Err(err) = write_platform_acme_caddy_snippet(cert_dir, &platform_cert_domain)
        {
            eprintln!("ERROR: [elektrine-edge] failed writing ACME-in-RAM platform snippet: {err}");
        } else {
            eprintln!(
                "elektrine-edge platform TLS mode=acme_ram (domain={platform_cert_domain})"
            );
        }
    }
    let tls_cert_file = env::var("EDGE_TLS_CERT_FILE")
        .ok()
        .filter(|s| !s.trim().is_empty());
    let source_token_epoch_secs: u64 = env::var("EDGE_SOURCE_TOKEN_EPOCH_SECS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(DEFAULT_SOURCE_TOKEN_EPOCH_SECS);
    let threshold_tls_active = threshold_tls_resolver.is_some();
    let initial_ech_b64 = load_active_ech_b64(
        ech_config_file.as_deref(),
        ech_env_fallback.as_deref(),
        threshold_tls_active,
    );
    let initial_tls_spki = threshold_tls_resolver
        .as_ref()
        .map(|r| r.spki_sha256_hex().to_string())
        .or_else(|| load_tls_spki_sha256(tls_cert_file.as_deref(), platform_cert_dir.as_deref()));

    let shared_identity = Arc::new(RwLock::new(Arc::new(
        EdgeRuntimeIdentity::generate_with_tls_spki(
            &site_name,
            ohttp_key_id,
            initial_ech_b64,
            initial_tls_spki,
        ),
    )));
    {
        let ohttp_out_path = env::var("EDGE_OHTTP_KEY_CONFIG_FILE")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("/run/elektrine-edge/ohttp-key-config.b64"));
        if ohttp_out_path.parent().is_some_and(|p| p.is_dir()) {
            let ohttp_b64 = {
                let guard = shared_identity.read().expect("identity lock poisoned");
                BASE64.encode(&guard.ohttp_key_config_list)
            };
            let tmp = ohttp_out_path.with_extension("b64.tmp");
            if let Err(err) = std::fs::write(&tmp, format!("{ohttp_b64}\n"))
                .and_then(|()| std::fs::rename(&tmp, &ohttp_out_path))
            {
                let _ = std::fs::remove_file(&tmp);
                eprintln!(
                    "[elektrine-edge] WARN failed writing OHTTP key config to {}: {err}",
                    ohttp_out_path.display()
                );
            }
        }
    }
    let origins = Arc::new(RwLock::new(OriginTable::default()));
    let metrics = Arc::new(EdgeMetrics::default());
    let pow_l4_gate = Arc::new(PowBlindL4Gate::from_env());
    let threshold_hs_guard = Arc::new(ThresholdHandshakeGuard::from_env());
    let blind_l4_conn_guard = Arc::new(BlindL4ConnGuard::from_env());
    let blind_origin_unsealer =
        BlindOriginUnsealer::from_env(&site_name, &platform_cert_domain).map(Arc::new);
    if let Ok(sync_listen) = env::var("EDGE_POW_L4_SYNC_LISTEN")
        && !sync_listen.trim().is_empty()
    {
        match bind_udp_socket_with_v4_fallback(sync_listen.trim()).await {
            Ok(sock) => {
                let gate_clone = Arc::clone(&pow_l4_gate);
                eprintln!(
                    "[elektrine-edge] PoW-to-blind_l4 WireGuard sync listener bound on {}",
                    sync_listen.trim()
                );
                tokio::spawn(async move {
                    if let Err(err) = serve_pow_l4_sync_listener(sock, gate_clone).await {
                        eprintln!("WARNING: [elektrine-edge] PoW-L4 sync listener exited: {err}");
                    }
                });
            }
            Err(err) => {
                eprintln!(
                    "WARNING: [elektrine-edge] failed binding EDGE_POW_L4_SYNC_LISTEN ({}): {err}",
                    sync_listen.trim()
                );
            }
        }
    }
    let atomine_gate = Arc::new(AtomineEdgeGate::generate_with_algorithm(
        atomine_difficulty,
        atomine_algorithm,
    ));
    let source_hasher = Arc::new(EdgeSourceHasher::generate_with_epoch(
        site_hmac_secret.clone(),
        source_token_epoch_secs,
    ));
    let conn_sources = Arc::new(ConnSourceMap::default());

    if let (Some(cp_url), Some(token)) = (control_plane_url.clone(), site_token.clone()) {
        let cp_url_for_csr = cp_url.clone();
        let token_for_csr = token.clone();
        let id_store = shared_identity.clone();
        let origins_cloned = origins.clone();
        let pow_l4_gate_for_sync = Arc::clone(&pow_l4_gate);
        let blind_unsealer_for_sync = blind_origin_unsealer.clone();
        let metrics_cloned = metrics.clone();
        let ech_file_cloned = ech_config_file.clone();
        let ech_env_cloned = ech_env_fallback.clone();
        let platform_cert_dir_cloned = platform_cert_dir.clone();
        let tls_cert_file_cloned = tls_cert_file.clone();
        let threshold_tls_spki_pinned = threshold_tls_resolver
            .as_ref()
            .map(|r| r.spki_sha256_hex().to_string());
        let threshold_tls_for_sync = threshold_tls_resolver.clone();
        tokio::spawn(async move {
            let tls = build_tls_connector();
            let host_header = cp_url
                .split_once("://")
                .map(|(_, r)| r.split('/').next().unwrap_or("elektrine.com"))
                .unwrap_or("elektrine.com")
                .to_string();
            let mut interval = tokio::time::interval(Duration::from_secs(15));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            let mut bundle_anti_rollback = BundleAntiRollbackState::default();
            let mut warned_cp_loop = false;
            let mut warned_unsigned_dev = false;
            let mut warned_unsigned_reject = false;
            let mut consecutive_hb_failures: u32 = 0;
            const CONTROL_PLANE_REQ_TIMEOUT: Duration = Duration::from_secs(12);

            loop {
                interval.tick().await;
                let latest_ech = load_active_ech_b64(
                    ech_file_cloned.as_deref(),
                    ech_env_cloned.as_deref(),
                    threshold_tls_active,
                );
                let latest_tls_spki = threshold_tls_spki_pinned.clone().or_else(|| {
                    load_tls_spki_sha256(
                        tls_cert_file_cloned.as_deref(),
                        platform_cert_dir_cloned.as_deref(),
                    )
                });
                let current_id = {
                    let mut guard = id_store.write().expect("identity lock poisoned");
                    if guard.ech_config_list_b64 != latest_ech
                        || guard.tls_spki_sha256 != latest_tls_spki
                    {
                        *guard = Arc::new(guard.with_updated_bindings(latest_ech, latest_tls_spki));
                    }
                    guard.clone()
                };
                let ohttp_b64 = BASE64.encode(&current_id.ohttp_key_config_list);
                let mut hb = serde_json::json!({
                    "ohttp_key_config_b64": ohttp_b64,
                    "metrics": metrics_cloned.snapshot(),
                    "attestation": current_id.signed_live_attestation_json(),
                });
                if let Some(ref ech) = current_id.ech_config_list_b64 {
                    hb["ech_config_list_b64"] = serde_json::Value::String(ech.clone());
                }
                let hb_body = serde_json::to_vec(&hb).unwrap_or_default();
                let auth_headers = vec![
                    ("authorization".to_string(), format!("Bearer {}", *token)),
                    ("content-type".to_string(), "application/json".to_string()),
                ];
                match tokio::time::timeout(
                    CONTROL_PLANE_REQ_TIMEOUT,
                    forward_http(
                        &tls,
                        cp_url.trim_end_matches('/'),
                        "POST",
                        "/_edge/site/v1/heartbeat",
                        &host_header,
                        &auth_headers,
                        &hb_body,
                    ),
                )
                .await
                {
                    Ok(Ok(resp)) if resp.status == 200 => {
                        if consecutive_hb_failures > 0 {
                            eprintln!(
                                "[elektrine-edge] origin heartbeat recovered after {consecutive_hb_failures} failure(s)"
                            );
                            consecutive_hb_failures = 0;
                        }
                    }
                    Ok(Ok(resp)) => {
                        consecutive_hb_failures = consecutive_hb_failures.saturating_add(1);
                        if consecutive_hb_failures <= 3 || consecutive_hb_failures.is_multiple_of(20)
                        {
                            eprintln!(
                                "WARNING: [elektrine-edge] origin heartbeat returned HTTP {} (failures={})",
                                resp.status, consecutive_hb_failures
                            );
                        }
                    }
                    Ok(Err(_)) => {
                        consecutive_hb_failures = consecutive_hb_failures.saturating_add(1);
                        if consecutive_hb_failures <= 3 || consecutive_hb_failures.is_multiple_of(20)
                        {
                            eprintln!(
                                "WARNING: [elektrine-edge] origin heartbeat transport error (failures={consecutive_hb_failures})"
                            );
                        }
                    }
                    Err(_) => {
                        consecutive_hb_failures = consecutive_hb_failures.saturating_add(1);
                        if consecutive_hb_failures <= 3 || consecutive_hb_failures.is_multiple_of(20)
                        {
                            eprintln!(
                                "WARNING: [elektrine-edge] origin heartbeat timed out after {}s (failures={})",
                                CONTROL_PLANE_REQ_TIMEOUT.as_secs(),
                                consecutive_hb_failures
                            );
                        }
                    }
                }

                if let Ok(Ok(resp)) = tokio::time::timeout(
                    CONTROL_PLANE_REQ_TIMEOUT,
                    forward_http(
                        &tls,
                        cp_url.trim_end_matches('/'),
                        "GET",
                        "/_edge/config/v1/bundle",
                        &host_header,
                        &[("authorization".to_string(), format!("Bearer {}", *token))],
                        &[],
                    ),
                )
                .await
                    && resp.status == 200
                    && let Ok(bundle) = serde_json::from_slice::<ConfigBundle>(&resp.body)
                {
                    let now_unix = AtomineEdgeGate::unix_now();
                    let bundle_sig_ok = if has_any_config_verify_key {
                        match verify_config_bundle_response_with_keys(
                            &bundle,
                            &resp.body,
                            &resp.headers,
                            site_hmac_secret.as_ref(),
                            &control_plane_ed25519_pubkeys,
                            expected_site_id,
                            now_unix,
                        ) {
                            Ok(()) => true,
                            Err(err) => {
                                eprintln!(
                                    "ERROR: [elektrine-edge] rejected config bundle: {err}"
                                );
                                false
                            }
                        }
                    } else if require_signed_config {
                        if !warned_unsigned_reject {
                            warned_unsigned_reject = true;
                            eprintln!(
                                "ERROR: [elektrine-edge] refusing unsigned origin config/cert: EDGE_REQUIRE_SIGNED_CONFIG is enabled but neither EDGE_SITE_HMAC_SECRET nor EDGE_CONTROL_PLANE_ED25519_PUBKEY_HEX is configured"
                            );
                        }
                        false
                    } else if expected_site_id.is_some_and(|id| bundle.site_id != id) {
                        eprintln!(
                            "ERROR: [elektrine-edge] rejected config bundle: site_id mismatch (got {})",
                            bundle.site_id
                        );
                        false
                    } else if is_bundle_expired(&bundle.exp, now_unix) {
                        eprintln!(
                            "ERROR: [elektrine-edge] rejected expired config bundle (exp={})",
                            bundle.exp
                        );
                        false
                    } else {
                        if !warned_unsigned_dev {
                            warned_unsigned_dev = true;
                            eprintln!(
                                "WARNING: [elektrine-edge] accepting unsigned origin config/cert in dev mode (set EDGE_SITE_HMAC_SECRET / EDGE_CONTROL_PLANE_ED25519_PUBKEY_HEX or EDGE_PRODUCTION=1 to enforce signed config)"
                            );
                        }
                        true
                    };
                    if bundle_sig_ok {
                        match bundle_anti_rollback.check(&bundle) {
                            Err(err) => {
                                eprintln!(
                                    "ERROR: [elektrine-edge] rejected rolled-back config bundle: {err}"
                                );
                            }
                            Ok(watermark) => {
                                if let Some(resolver) = threshold_tls_for_sync.as_ref() {
                                    if let Some(fullchain_pem) =
                                        bundle.threshold_tls_fullchain_pem.as_deref()
                                    {
                                        match resolver
                                            .install_signed_fullchain_if_newer(fullchain_pem, now_unix)
                                        {
                                            Ok(Some(not_after)) => {
                                                eprintln!(
                                                    "[elektrine-edge] installed Monarch 2-of-3 Threshold-TLS P-256 cert from signed config sync (domain={}, spki={}, not_after={not_after})",
                                                    resolver.platform_domain(),
                                                    &resolver.spki_sha256_hex()[..16]
                                                );
                                            }
                                            Ok(None) => {}
                                            Err(err) => {
                                                eprintln!(
                                                    "ERROR: [elektrine-edge] rejected Threshold-TLS P-256 cert from config sync: {err}"
                                                );
                                            }
                                        }
                                    }
                                    let (installed, rejected) = resolver.sync_customer_certs(
                                        &bundle.customer_threshold_tls_certs,
                                        now_unix,
                                    );
                                    if installed > 0 || rejected > 0 {
                                        eprintln!(
                                            "[elektrine-edge] synced customer Threshold-TLS P-256 certs from signed config sync (installed={installed}, rejected={rejected})"
                                        );
                                    }
                                }
                                let unsealer_ref = blind_unsealer_for_sync.clone();
                                let bundle_for_unseal = bundle.clone();
                                let new_table = tokio::task::spawn_blocking(move || {
                                    OriginTable::from_bundle_with_unsealer(
                                        &bundle_for_unseal,
                                        unsealer_ref.as_ref(),
                                    )
                                })
                                .await
                                .unwrap_or_else(|_| OriginTable::from_bundle(&bundle));
                                if let Ok(mut guard) = origins_cloned.write() {
                                    if let Some(secret) = new_table.atomine_secret() {
                                        pow_l4_gate_for_sync.sync_key_from_atomine_secret(secret);
                                    }
                                    if !warned_cp_loop && new_table.lookup(&host_header).is_some() {
                                        warned_cp_loop = true;
                                        eprintln!(
                                            "WARNING: EDGE_CONTROL_PLANE_URL host ({host_header}) is in proxied origins; use an unproxied origin hostname or WireGuard IP to avoid self-routing loops after DNS cutover"
                                        );
                                    }
                                    *guard = new_table;
                                    bundle_anti_rollback.commit(watermark);
                                }
                            }
                        }
                    }
                }
            }
        });

        if let Some(resolver) = threshold_tls_resolver.clone() {
            if !resolver.allow_edge_csr_signing() {
                eprintln!(
                    "[elektrine-edge] Threshold-TLS P-256 edge CSR signing disabled (expected on internet-facing edges); syncing shared fullchain via signed config bundle"
                );
            } else {
                let cp_url = cp_url_for_csr.clone();
                let token = token_for_csr.clone();
                tokio::spawn(async move {
                let tls = build_tls_connector();
                let host_header = cp_url
                    .split_once("://")
                    .map(|(_, r)| r.split('/').next().unwrap_or("elektrine.com"))
                    .unwrap_or("elektrine.com")
                    .to_string();
                let headers = [
                    ("authorization".to_string(), format!("Bearer {}", *token)),
                    ("content-type".to_string(), "application/json".to_string()),
                ];
                let mut cached_csr_body: Option<Vec<u8>> = None;
                let mut retry_delay_secs: u64 = 5;
                loop {
                    let now_unix = AtomineEdgeGate::unix_now();
                    if resolver.is_ready() && !resolver.needs_renewal(now_unix) {
                        retry_delay_secs = 5;
                        tokio::time::sleep(Duration::from_secs(6 * 3600)).await;
                        continue;
                    }
                    let req_body = match cached_csr_body.clone() {
                        Some(b) => b,
                        None => {
                            let res_clone = Arc::clone(&resolver);
                            match tokio::task::spawn_blocking(move || res_clone.build_csr_pem())
                                .await
                            {
                                Ok(Ok(csr_pem)) => {
                                    let body = serde_json::json!({ "csr_pem": csr_pem })
                                        .to_string()
                                        .into_bytes();
                                    cached_csr_body = Some(body.clone());
                                    body
                                }
                                Ok(Err(err)) => {
                                    eprintln!(
                                        "WARNING: [elektrine-edge] Monarch 2-of-3 P-256 CSR sign failed: {err} (retrying in {retry_delay_secs}s)"
                                    );
                                    tokio::time::sleep(Duration::from_secs(retry_delay_secs)).await;
                                    retry_delay_secs = (retry_delay_secs.saturating_mul(2)).min(60);
                                    continue;
                                }
                                Err(_) => {
                                    tokio::time::sleep(Duration::from_secs(retry_delay_secs)).await;
                                    continue;
                                }
                            }
                        }
                    };
                    match tokio::time::timeout(
                        Duration::from_secs(15),
                        forward_http(
                            &tls,
                            cp_url.trim_end_matches('/'),
                            "POST",
                            "/_edge/site/v1/acme/signcsr",
                            &host_header,
                            &headers,
                            &req_body,
                        ),
                    )
                    .await
                    {
                        Ok(Ok(resp)) if resp.status == 200 => {
                            let parsed = serde_json::from_slice::<serde_json::Value>(&resp.body);
                            let fullchain = parsed
                                .as_ref()
                                .ok()
                                .and_then(|v| v.get("fullchain_pem"))
                                .and_then(|v| v.as_str());
                            if let Some(pem) = fullchain {
                                match resolver
                                    .install_signed_fullchain(pem, AtomineEdgeGate::unix_now())
                                {
                                    Ok(not_after) => {
                                        eprintln!(
                                            "[elektrine-edge] installed Monarch 2-of-3 Threshold-TLS P-256 cert (domain={}, spki={}, not_after={not_after})",
                                            resolver.platform_domain(),
                                            &resolver.spki_sha256_hex()[..16]
                                        );
                                        retry_delay_secs = 5;
                                        tokio::time::sleep(Duration::from_secs(6 * 3600)).await;
                                        continue;
                                    }
                                    Err(err) => {
                                        eprintln!(
                                            "ERROR: [elektrine-edge] rejected Threshold-TLS P-256 cert: {err}"
                                        );
                                    }
                                }
                            }
                        }
                        Ok(Ok(resp)) if resp.status == 202 => {
                            let wait_secs = serde_json::from_slice::<serde_json::Value>(&resp.body)
                                .ok()
                                .and_then(|v| v.get("retry_after_seconds").and_then(|n| n.as_u64()))
                                .unwrap_or(10)
                                .clamp(3, 30);
                            tokio::time::sleep(Duration::from_secs(wait_secs)).await;
                            continue;
                        }
                        Ok(Ok(resp)) => {
                            eprintln!(
                                "WARNING: [elektrine-edge] Threshold-TLS signcsr returned HTTP {} (retrying in {retry_delay_secs}s)",
                                resp.status
                            );
                        }
                        Ok(Err(err)) => {
                            eprintln!(
                                "WARNING: [elektrine-edge] Threshold-TLS signcsr failed: {err:?} (retrying in {retry_delay_secs}s)"
                            );
                        }
                        Err(_) => {
                            eprintln!(
                                "WARNING: [elektrine-edge] Threshold-TLS signcsr timed out (retrying in {retry_delay_secs}s)"
                            );
                        }
                    }
                    tokio::time::sleep(Duration::from_secs(retry_delay_secs)).await;
                    retry_delay_secs = (retry_delay_secs.saturating_mul(2)).min(60);
                }
            });
            }
        } else if let (Some(enclave_tls), Some(cert_dir)) =
            (enclave_tls_state.clone(), platform_cert_dir.clone())
        {
            let cp_url = cp_url_for_csr;
            let token = token_for_csr;
            tokio::spawn(async move {
                let tls = build_tls_connector();
                let host_header = cp_url
                    .split_once("://")
                    .map(|(_, r)| r.split('/').next().unwrap_or("elektrine.com"))
                    .unwrap_or("elektrine.com")
                    .to_string();
                let req_body = serde_json::json!({ "csr_pem": enclave_tls.csr_pem })
                    .to_string()
                    .into_bytes();
                let headers = [
                    ("authorization".to_string(), format!("Bearer {}", *token)),
                    ("content-type".to_string(), "application/json".to_string()),
                ];
                let mut retry_delay_secs: u64 = 15;
                loop {
                    let now_unix = AtomineEdgeGate::unix_now();
                    if !enclave_tls.needs_renewal(now_unix) {
                        retry_delay_secs = 15;
                        tokio::time::sleep(Duration::from_secs(6 * 3600)).await;
                        continue;
                    }
                    match tokio::time::timeout(
                        Duration::from_secs(15),
                        forward_http(
                            &tls,
                            cp_url.trim_end_matches('/'),
                            "POST",
                            "/_edge/site/v1/acme/signcsr",
                            &host_header,
                            &headers,
                            &req_body,
                        ),
                    )
                    .await
                    {
                        Ok(Ok(resp)) if resp.status == 200 => {
                            let parsed = serde_json::from_slice::<serde_json::Value>(&resp.body);
                            let fullchain = parsed
                                .as_ref()
                                .ok()
                                .and_then(|v| v.get("fullchain_pem"))
                                .and_then(|v| v.as_str());
                            if let Some(pem) = fullchain {
                                match enclave_tls.install_signed_fullchain(
                                    &cert_dir,
                                    pem,
                                    AtomineEdgeGate::unix_now(),
                                ) {
                                    Ok(not_after) => {
                                        eprintln!(
                                            "[elektrine-edge] installed enclave CSR platform cert (domain={}, spki={}, not_after={not_after})",
                                            enclave_tls.domain,
                                            &enclave_tls.spki_sha256[..16]
                                        );
                                        retry_delay_secs = 15;
                                        tokio::time::sleep(Duration::from_secs(6 * 3600)).await;
                                        continue;
                                    }
                                    Err(err) => {
                                        eprintln!(
                                            "ERROR: [elektrine-edge] rejected signed platform cert: {err}"
                                        );
                                    }
                                }
                            } else {
                                eprintln!(
                                    "ERROR: [elektrine-edge] signcsr 200 response missing fullchain_pem"
                                );
                            }
                        }
                        Ok(Ok(resp)) if resp.status == 202 => {
                            let wait_secs = serde_json::from_slice::<serde_json::Value>(&resp.body)
                                .ok()
                                .and_then(|v| v.get("retry_after_seconds").and_then(|n| n.as_u64()))
                                .unwrap_or(15)
                                .clamp(5, 60);
                            tokio::time::sleep(Duration::from_secs(wait_secs)).await;
                            continue;
                        }
                        Ok(Ok(resp)) => {
                            eprintln!(
                                "WARNING: [elektrine-edge] signcsr returned HTTP {} (retrying in {}s)",
                                resp.status, retry_delay_secs
                            );
                        }
                        Ok(Err(err)) => {
                            eprintln!(
                                "WARNING: [elektrine-edge] signcsr request failed: {err:?} (retrying in {}s)",
                                retry_delay_secs
                            );
                        }
                        Err(_) => {
                            eprintln!(
                                "WARNING: [elektrine-edge] signcsr request timed out (retrying in {}s)",
                                retry_delay_secs
                            );
                        }
                    }
                    tokio::time::sleep(Duration::from_secs(retry_delay_secs)).await;
                    retry_delay_secs = (retry_delay_secs.saturating_mul(2)).min(120);
                }
            });
        }
    }

    let proxy_state = EdgeProxyState::with_shared_identity(
        shared_identity,
        origins.clone(),
        metrics.clone(),
        default_ohttp_upstream.clone(),
    )
    .with_ohttp_gateway_url(ohttp_gateway_url)
    .with_control_plane_url(control_plane_url)
    .with_site_token(site_token)
    .with_atomine_gate(atomine_gate_enabled, atomine_gate)
    .with_adaptive_gate(adaptive_gate)
    .with_exempt_rate_limit_per_min(exempt_rate_limit_per_min)
    .with_source_tracking(source_hasher.clone(), conn_sources.clone())
    .with_extra_tls_domains(extra_tls_domains)
    .with_limits(max_connections, stream_idle_timeout)
    .with_cache(cache_enabled, cache_max_bytes);

    let h3_enabled = env::var("EDGE_H3_ENABLED")
        .ok()
        .map(|v| !matches!(v.trim().to_ascii_lowercase().as_str(), "0" | "false" | "no" | "off"))
        .unwrap_or_else(|| threshold_tls_resolver.is_none());
    let proxy_state = proxy_state
        .with_h3_enabled(h3_enabled)
        .with_threshold_tls_active(threshold_tls_active)
        .with_threshold_tls_resolver(threshold_tls_resolver.clone())
        .with_pow_l4_gate(Arc::clone(&pow_l4_gate))
        .with_verified_crawler_cidrs(verified_crawler_cidrs);
    if let Some(sni_addr) = sni_listen_addr {
        let sni_listener = bind_tcp_listener_with_v4_fallback(&sni_addr)
            .await
            .expect("failed to bind EDGE_SNI_LISTEN_ADDR");
        let mut sni_state = SniRouterState::new(origins.clone(), metrics.clone(), l7_tls_backend)
            .with_platform_origin_url(default_ohttp_upstream.as_deref())
            .with_source_tracking(source_hasher.clone(), conn_sources.clone())
            .with_pow_l4_gate(Arc::clone(&pow_l4_gate))
            .with_threshold_handshake_guard(Arc::clone(&threshold_hs_guard))
            .with_blind_l4_conn_guard(Arc::clone(&blind_l4_conn_guard))
            .with_edge_intel(Arc::clone(&proxy_state.edge_intel))
            .with_limits(max_connections, stream_idle_timeout);
        if let Some(resolver) = threshold_tls_resolver {
            match build_threshold_p256_tls_acceptor(Arc::clone(&resolver)) {
                Ok(acceptor) => {
                    sni_state = sni_state.with_threshold_tls(ThresholdTlsRouter {
                        resolver,
                        acceptor,
                        proxy_state: proxy_state.clone().with_h3_enabled(false),
                    });
                    eprintln!(
                        "[elektrine-edge] SNI router armed with Monarch 2-of-3 Threshold-TLS P-256 termination"
                    );
                }
                Err(err) => {
                    eprintln!(
                        "ERROR: [elektrine-edge] failed building Threshold-TLS P-256 acceptor: {err}"
                    );
                }
            }
        }
        if h3_enabled {
            match bind_udp_socket_with_v4_fallback(&sni_addr).await {
                Ok(quic_socket) => {
                    let quic_state = sni_state.clone();
                    eprintln!("[elektrine-edge] HTTP/3 QUIC UDP router bound on {sni_addr}");
                    tokio::spawn(async move {
                        if let Err(err) = serve_quic_udp_router(quic_socket, quic_state).await {
                            eprintln!(
                                "WARNING: [elektrine-edge] HTTP/3 QUIC UDP router exited: {err}"
                            );
                        }
                    });
                }
                Err(err) => {
                    eprintln!(
                        "WARNING: [elektrine-edge] failed to bind HTTP/3 QUIC UDP on {sni_addr} ({err}); continuing with TCP/H2 only"
                    );
                }
            }
        }
        tokio::spawn(async move {
            if let Err(err) = serve_sni_router(sni_listener, sni_state).await {
                eprintln!("elektrine-edge SNI router exited with error: {err}");
                std::process::exit(1);
            }
        });
    }

    if masque_cfg.is_enabled()
        && let Some(ref masque_addr) = masque_cfg.listen_addr
    {
        let masque_socket = bind_udp_socket_with_v4_fallback(masque_addr)
            .await
            .unwrap_or_else(|err| {
                eprintln!("failed to bind EDGE_MASQUE_LISTEN_ADDR ({masque_addr}): {err}");
                std::process::exit(1);
            });
        eprintln!("[elektrine-edge] direct UDP MASQUE listener bound on {masque_addr}");
        let masque_cfg_cloned = Arc::clone(&masque_cfg);
        tokio::spawn(async move {
            if let Err(err) =
                serve_masque_udp_listener(masque_socket, masque_cfg_cloned, stream_idle_timeout)
                    .await
            {
                eprintln!("elektrine-edge UDP MASQUE listener exited with error: {err}");
                std::process::exit(1);
            }
        });
    }

    for rule in tcp_forward_rules {
        let tcp_listener = bind_tcp_forward_listener(rule.listen_port)
            .await
            .unwrap_or_else(|err| {
                eprintln!(
                    "failed to bind EDGE_TCP_FORWARDS port {}: {err}",
                    rule.listen_port
                );
                std::process::exit(1);
            });
        let tcp_state = TcpForwardState::new(
            rule,
            source_hasher.clone(),
            Arc::new(TcpFloodGuard::new(
                tcp_max_conns_per_ip,
                tcp_connects_per_min,
            )),
            metrics.clone(),
        )
        .with_limits(max_connections, tcp_idle_timeout);
        tokio::spawn(async move {
            if let Err(err) = serve_tcp_forward(tcp_listener, tcp_state).await {
                eprintln!("elektrine-edge TCP forwarder exited with error: {err}");
                std::process::exit(1);
            }
        });
    }

    let listener = TcpListener::bind(&listen_addr)
        .await
        .expect("failed to bind EDGE_LISTEN_ADDR");
    if let Err(err) = serve(listener, proxy_state).await {
        eprintln!("elektrine-edge exited with error: {err}");
        std::process::exit(1);
    }
}

async fn bind_tcp_listener_with_v4_fallback(addr: &str) -> std::io::Result<TcpListener> {
    match TcpListener::bind(addr).await {
        Ok(listener) => Ok(listener),
        Err(err) => {
            if let Some(port) = addr.strip_prefix("[::]:") {
                eprintln!(
                    "WARNING: [elektrine-edge] dual-stack TCP bind on {addr} failed ({err}); falling back to 0.0.0.0:{port}"
                );
                TcpListener::bind(format!("0.0.0.0:{port}")).await
            } else {
                Err(err)
            }
        }
    }
}

async fn bind_udp_socket_with_v4_fallback(addr: &str) -> std::io::Result<UdpSocket> {
    match UdpSocket::bind(addr).await {
        Ok(socket) => Ok(socket),
        Err(err) => {
            if let Some(port) = addr.strip_prefix("[::]:") {
                eprintln!(
                    "WARNING: [elektrine-edge] dual-stack UDP bind on {addr} failed ({err}); falling back to 0.0.0.0:{port}"
                );
                UdpSocket::bind(format!("0.0.0.0:{port}")).await
            } else {
                Err(err)
            }
        }
    }
}
