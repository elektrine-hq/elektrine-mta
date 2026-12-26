use std::collections::HashSet;
use std::env;
use std::fs;
use std::io::BufReader;
#[cfg(unix)]
use std::os::fd::AsRawFd;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use mta_inbound::attestation::{AttestationIdentity, spawn_attestation_heartbeat};
use mta_inbound::control_api::{ControlApiState, serve_control_api};
use mta_inbound::enclave_tls::{
    DynamicEnclaveCertResolver, extract_der_spki_sha256_hex, load_or_generate_enclave_tls,
};
use mta_inbound::phoenix_bridge::{
    ListenerMode, PhoenixBridgeConfig, build_mx_tls_acceptor, build_mx_tls_acceptor_with_resolver,
    post_bearer_json, serve_phoenix_smtp_listener,
};
use mta_inbound::secret_ram::harden_process_ram;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use tokio::net::TcpListener;
use zeroize::Zeroizing;

fn drop_privileges_if_root(uid: libc::uid_t, gid: libc::gid_t) -> Result<(), String> {
    #[cfg(target_os = "linux")]
    // SAFETY: Drops supplementary groups, GID/UID when root, and disables ptrace/dumps via POSIX/Linux syscalls.
    unsafe {
        if libc::geteuid() == 0 {
            if libc::setgroups(0, std::ptr::null()) != 0 {
                return Err("setgroups failed while dropping privileges".into());
            }
            if libc::setresgid(gid, gid, gid) != 0 {
                return Err("setresgid(10001) failed".into());
            }
            if libc::setresuid(uid, uid, uid) != 0 {
                return Err("setresuid(10001) failed".into());
            }
        }
        if libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) != 0 {
            return Err("prctl(PR_SET_DUMPABLE, 0) failed".into());
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = (uid, gid);
    Ok(())
}

fn spawn_enclave_mx_tls_signcsr_loop(
    https_connector: tokio_rustls::TlsConnector,
    signcsr_url: String,
    bearer_token: Zeroizing<String>,
    mx_hostname: String,
    csr_pem: String,
    resolver: Arc<DynamicEnclaveCertResolver>,
) {
    tokio::spawn(async move {
        let req_body = serde_json::json!({ "csr_pem": csr_pem })
            .to_string()
            .into_bytes();
        let mut retry_delay_secs: u64 = 15;
        loop {
            let now_unix = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            if !resolver.needs_ca_cert_renewal(now_unix) {
                retry_delay_secs = 15;
                tokio::time::sleep(Duration::from_secs(6 * 3600)).await;
                continue;
            }
            match post_bearer_json(
                &https_connector,
                &signcsr_url,
                &bearer_token,
                &req_body,
                Duration::from_secs(20),
            )
            .await
            {
                Ok((200, body)) => {
                    let parsed = serde_json::from_slice::<serde_json::Value>(&body);
                    let fullchain = parsed
                        .as_ref()
                        .ok()
                        .and_then(|v| v.get("fullchain_pem"))
                        .and_then(|v| v.as_str());
                    if let Some(pem) = fullchain {
                        match resolver.install_ca_chain_pem(pem) {
                            Ok(count) => {
                                eprintln!(
                                    "mta-inbound: installed CA-signed enclave MX TLS chain (hostname={mx_hostname}, certs={count}, spki={})",
                                    &resolver.spki_sha256_hex()[..16]
                                );
                                retry_delay_secs = 15;
                                tokio::time::sleep(Duration::from_secs(6 * 3600)).await;
                                continue;
                            }
                            Err(err) => {
                                eprintln!(
                                    "WARN: mta-inbound rejected signed enclave MX TLS chain for {mx_hostname}: {err}"
                                );
                            }
                        }
                    } else {
                        eprintln!(
                            "WARN: mta-inbound signcsr 200 response missing fullchain_pem for {mx_hostname}"
                        );
                    }
                }
                Ok((202, body)) => {
                    let wait_secs = serde_json::from_slice::<serde_json::Value>(&body)
                        .ok()
                        .and_then(|v| v.get("retry_after_seconds").and_then(|n| n.as_u64()))
                        .unwrap_or(15)
                        .clamp(5, 30);
                    tokio::time::sleep(Duration::from_secs(wait_secs)).await;
                    continue;
                }
                Ok((status, _)) => {
                    eprintln!(
                        "WARN: mta-inbound signcsr returned HTTP {status} for {mx_hostname} (retrying in {retry_delay_secs}s)"
                    );
                }
                Err(err) => {
                    eprintln!(
                        "WARN: mta-inbound signcsr request failed for {mx_hostname}: {err} (retrying in {retry_delay_secs}s)"
                    );
                }
            }
            tokio::time::sleep(Duration::from_secs(retry_delay_secs)).await;
            retry_delay_secs = (retry_delay_secs.saturating_mul(2)).min(300);
        }
    });
}

fn first_non_empty_env(keys: &[&str]) -> Option<String> {
    for &k in keys {
        if let Ok(val) = env::var(k) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

async fn bind_v6_listener(addr_str: &str) -> std::io::Result<TcpListener> {
    if let Ok(std::net::SocketAddr::V6(v6_addr)) = addr_str.parse::<std::net::SocketAddr>() {
        let socket = tokio::net::TcpSocket::new_v6()?;
        socket.set_reuseaddr(true)?;
        #[cfg(unix)]
        // SAFETY: `socket` owns a valid IPv6 TCP file descriptor for the duration of this call,
        // and `&raw const only` points to an initialized `c_int` of size `sizeof::<c_int>()`.
        unsafe {
            let only: libc::c_int = 1;
            let rc = libc::setsockopt(
                socket.as_raw_fd(),
                libc::IPPROTO_IPV6,
                libc::IPV6_V6ONLY,
                (&raw const only).cast::<libc::c_void>(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
            if rc < 0 {
                return Err(std::io::Error::last_os_error());
            }
        }
        socket.bind(std::net::SocketAddr::V6(v6_addr))?;
        return socket.listen(1024);
    }
    TcpListener::bind(addr_str).await
}

const DEFAULT_MAX_TOKIO_WORKERS: usize = 4;
const MAX_TOKIO_WORKERS: usize = 32;
const MAX_TOKIO_BLOCKING_THREADS: usize = 16;
const TOKIO_THREAD_STACK_BYTES: usize = 2 * 1024 * 1024;

fn resolve_tokio_worker_threads(env_val: Option<&str>, available_cpus: usize) -> usize {
    if let Some(raw) = env_val
        && let Ok(parsed) = raw.trim().parse::<usize>()
        && parsed > 0
    {
        return parsed.min(MAX_TOKIO_WORKERS);
    }
    available_cpus.clamp(2, DEFAULT_MAX_TOKIO_WORKERS)
}

fn build_tokio_runtime() -> std::io::Result<tokio::runtime::Runtime> {
    let available = std::thread::available_parallelism()
        .map(usize::from)
        .unwrap_or(DEFAULT_MAX_TOKIO_WORKERS);
    let workers = resolve_tokio_worker_threads(
        env::var("ELEKTRINE_TOKIO_WORKERS").ok().as_deref(),
        available,
    );
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(workers)
        .max_blocking_threads(MAX_TOKIO_BLOCKING_THREADS)
        .thread_stack_size(TOKIO_THREAD_STACK_BYTES)
        .enable_all()
        .build()
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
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

fn main() -> Result<(), Box<dyn std::error::Error>> {
    if let Err(err) = block_sev_snp_derived_key_ioctl() {
        if std::path::Path::new("/dev/sev-guest").exists() {
            return Err(format!("refusing startup on SEV-SNP host: {err}").into());
        }
        eprintln!("WARN: {err}");
    }
    // Cap Tokio worker threads and stack size before entering the async runtime so
    // `mlockall(MCL_CURRENT | MCL_FUTURE)` does not pin dozens of host-CPU threads
    // and glibc arenas inside a bounded container memlock/memory budget.
    let runtime = build_tokio_runtime()?;
    runtime.block_on(async_main())
}

async fn async_main() -> Result<(), Box<dyn std::error::Error>> {
    harden_process_ram()?;

    let primary_domains: HashSet<String> =
        first_non_empty_env(&["ELEKTRINE_PRIMARY_DOMAINS", "LOCAL_DOMAINS"])
            .unwrap_or_else(|| "elektrine.com,elektrine.org".into())
            .split(',')
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect();

    let mx_hostname = first_non_empty_env(&["ELEKTRINE_MX_HOSTNAME", "MTA_DOMAIN"])
        .unwrap_or_else(|| "mx.elektrine.com".into());

    let enclave_tls_mode = env::var("ELEKTRINE_MX_ENCLAVE_TLS")
        .map(|v| matches!(v.trim(), "1" | "true" | "TRUE" | "yes"))
        .unwrap_or(false);

    // Read static TLS private key (non-enclave mode only) and bind privileged
    // ports BEFORE dropping root privileges, then drop to UID/GID 10001:10001
    // BEFORE initializing `/run/elektrine/mta-state` (mx-tls.enc, bayes.enc,
    // split-mx-fullchain.pem). Without CAP_DAC_OVERRIDE, writing to the
    // 0750 10001:10001 state directory as UID 0 fails with EACCES and causes
    // ephemeral enclave key regeneration on every restart.
    let static_tls_raw = if enclave_tls_mode {
        None
    } else {
        let cert_path = env::var("ELEKTRINE_TLS_CERT")
            .unwrap_or_else(|_| "/etc/elektrine/tls/fullchain.pem".into());
        let key_path = env::var("ELEKTRINE_TLS_KEY")
            .unwrap_or_else(|_| "/etc/elektrine/tls/privkey.pem".into());
        Some((fs::read(&cert_path)?, Zeroizing::new(fs::read(&key_path)?)))
    };

    let control_listener = match first_non_empty_env(&["ELEKTRINE_INBOUND_CONTROL_LISTEN"]) {
        Some(addr) => Some(TcpListener::bind(&addr).await?),
        None => None,
    };
    let l587 = match first_non_empty_env(&["ELEKTRINE_SUBMISSION_LISTEN_587"]) {
        Some(sub_587) => Some(TcpListener::bind(&sub_587).await?),
        None => None,
    };
    let l465 = match first_non_empty_env(&["ELEKTRINE_SMTPS_LISTEN_465"]) {
        Some(sub_465) => Some(TcpListener::bind(&sub_465).await?),
        None => None,
    };
    let listen_25 = env::var("ELEKTRINE_SMTP_LISTEN_V4").unwrap_or_else(|_| "0.0.0.0:25".into());
    let listener_25 = TcpListener::bind(&listen_25).await?;
    let extra_v6 = match first_non_empty_env(&["ELEKTRINE_SMTP_LISTEN_V6"]) {
        Some(v6) => match bind_v6_listener(&v6).await {
            Ok(l) => Some(l),
            Err(err) => {
                eprintln!(
                    "WARN: could not bind IPv6 SMTP listener {v6}: {err}; continuing on IPv4 only"
                );
                None
            }
        },
        None => None,
    };

    drop_privileges_if_root(10001, 10001)?;

    let (
        tls_acceptor,
        tls_spki_sha256,
        tls_key_enclave_generated,
        tls_csr_pem,
        cert_resolver,
        split_mx_cert_source,
    ) = if enclave_tls_mode {
        let seal_path =
            first_non_empty_env(&["ELEKTRINE_MX_TLS_SEAL_PATH"]).map(std::path::PathBuf::from);
        let cert_out_path = first_non_empty_env(&["ELEKTRINE_MX_TLS_CERT_OUT_PATH"])
            .map(std::path::PathBuf::from)
            .or_else(|| {
                seal_path
                    .as_ref()
                    .and_then(|p| p.parent())
                    .map(|dir| dir.join("mx-enclave-fullchain.pem"))
            });
        let seal_key: Option<[u8; 32]> = first_non_empty_env(&[
            "ELEKTRINE_MX_TLS_SEAL_KEY_HEX",
            "ELEKTRINE_STATE_SEAL_KEY_HEX",
        ])
        .map(|hex_str| -> Result<[u8; 32], Box<dyn std::error::Error>> {
            let raw = data_encoding::HEXLOWER_PERMISSIVE
                .decode(hex_str.as_bytes())
                .map_err(|_| "invalid hex in ELEKTRINE_MX_TLS_SEAL_KEY_HEX")?;
            raw.try_into()
                .map_err(|_| "ELEKTRINE_MX_TLS_SEAL_KEY_HEX must be 32 bytes".into())
        })
        .transpose()?;

        let optional_ca_chain = cert_out_path
            .as_ref()
            .and_then(|p| fs::read(p).ok())
            .or_else(|| first_non_empty_env(&["ELEKTRINE_TLS_CERT"]).and_then(|p| fs::read(p).ok()))
            .and_then(|bytes| {
                CertificateDer::pem_reader_iter(&mut BufReader::new(&bytes[..]))
                    .collect::<Result<Vec<_>, _>>()
                    .ok()
            })
            .filter(|v| !v.is_empty());

        let mat = load_or_generate_enclave_tls(
            &mx_hostname,
            seal_path.as_deref(),
            seal_key.as_ref(),
            optional_ca_chain,
        )?;
        let resolver = Arc::new(
            DynamicEnclaveCertResolver::new(
                mat.certs,
                mat.priv_key,
                mat.spki_sha256_hex.clone(),
                cert_out_path,
            )
            .map_err(|e| format!("failed to build enclave cert resolver: {e}"))?,
        );
        let acceptor = build_mx_tls_acceptor_with_resolver(resolver.clone())?;
        let resolver_for_split = Arc::clone(&resolver);
        let split_cert_src: mta_inbound::phoenix_bridge::SplitMxCertSource =
            Arc::new(move || resolver_for_split.active_certified_key());
        (
            acceptor,
            mat.spki_sha256_hex,
            mat.enclave_generated,
            Some(mat.csr_pem),
            Some(resolver),
            split_cert_src,
        )
    } else {
        let (cert_bytes, key_bytes) =
            static_tls_raw.ok_or("static TLS cert/key missing in non-enclave mode")?;
        let certs: Vec<CertificateDer<'static>> =
            CertificateDer::pem_reader_iter(&mut BufReader::new(&cert_bytes[..]))
                .collect::<Result<Vec<_>, _>>()?;
        let priv_key = PrivateKeyDer::from_pem_slice(&key_bytes)?;
        let priv_key_for_split = PrivateKeyDer::from_pem_slice(&key_bytes)?;
        let signing_key = rustls::crypto::ring::sign::any_supported_type(&priv_key_for_split)?;
        let static_certified =
            Arc::new(rustls::sign::CertifiedKey::new(certs.clone(), signing_key));
        let split_cert_src: mta_inbound::phoenix_bridge::SplitMxCertSource =
            Arc::new(move || Arc::clone(&static_certified));
        let spki = certs
            .first()
            .and_then(|leaf| extract_der_spki_sha256_hex(leaf.as_ref()).ok())
            .unwrap_or_default();
        let acceptor = build_mx_tls_acceptor(certs, priv_key)?;
        (acceptor, spki, false, None, None, split_cert_src)
    };

    let resolved_phoenix_url = first_non_empty_env(&["PHOENIX_BASE_URL"]).or_else(|| {
        first_non_empty_env(&["MTA_WEBHOOK_URL"]).map(|u| {
            let stripped = u
                .strip_suffix("/api/mta/inbound")
                .unwrap_or_else(|| u.split("/api/mta/").next().unwrap_or(&u));
            stripped.trim_end_matches('/').to_string()
        })
    });

    let phoenix_url = resolved_phoenix_url
        .ok_or("PHOENIX_BASE_URL or MTA_WEBHOOK_URL is required for inbound MX")?;

    let phoenix_api_key =
        first_non_empty_env(&["PHOENIX_API_KEY", "MTA_INBOUND_API_KEY", "MTA_API_KEY"])
            .ok_or("PHOENIX_API_KEY / MTA_API_KEY must be set when PHOENIX_BASE_URL is enabled")?;

    let split_mx_env = mta_inbound::split_mx::SplitMxConfig::from_env();
    let attested_tls_spki = split_mx_env
        .as_ref()
        .filter(|cfg| cfg.role == mta_inbound::split_mx::SplitMxRole::Primary)
        .and_then(|cfg| {
            cfg.threshold_tls
                .as_ref()
                .and_then(|id| id.spki_sha256_hex().ok())
        })
        .unwrap_or_else(|| tls_spki_sha256.clone());
    let attested_tls_enclave_generated = tls_key_enclave_generated
        || split_mx_env.as_ref().is_some_and(|cfg| {
            cfg.role == mta_inbound::split_mx::SplitMxRole::Primary && cfg.threshold_tls.is_some()
        });

    let mx_role = first_non_empty_env(&["ELEKTRINE_MX_ROLE"]).unwrap_or_default();
    let mx_country = first_non_empty_env(&["ELEKTRINE_MX_COUNTRY"]);
    let attestation_identity = Arc::new(
        AttestationIdentity::capture(
            mx_hostname.clone(),
            mx_role,
            mx_country,
            mta_inbound::attestation::probe_mlockall_active(),
        )?
        .with_tls_identity(attested_tls_spki, attested_tls_enclave_generated),
    );
    let outbound_http_url = first_non_empty_env(&["ELEKTRINE_OUTBOUND_HTTP_URL"]);
    let outbound_api_key = first_non_empty_env(&[
        "ELEKTRINE_OUTBOUND_API_KEY",
        "MTA_HTTP_API_KEY",
        "MTA_OUTBOUND_API_KEY",
        "MTA_API_KEY",
        "PHOENIX_API_KEY",
    ]);
    let require_starttls_port25 = env::var("ELEKTRINE_REQUIRE_STARTTLS_PORT25")
        .map(|v| matches!(v.trim(), "1" | "true" | "TRUE" | "yes"))
        .unwrap_or(false);

    let filter_cfg = mta_filter::FilterConfig::from_env(mx_hostname.clone());
    let builtin_filter = if filter_cfg.mode == mta_filter::FilterMode::Off {
        None
    } else {
        Some(Arc::new(mta_filter::MailFilter::new(filter_cfg).map_err(
            |e| format!("failed to initialize builtin mta-filter: {e}"),
        )?))
    };

    let control_api_key = first_non_empty_env(&[
        "ELEKTRINE_INBOUND_CONTROL_API_KEY",
        "PHOENIX_API_KEY",
        "MTA_INBOUND_API_KEY",
        "MTA_API_KEY",
    ])
    .unwrap_or_else(|| phoenix_api_key.clone());

    let bayes_model_for_api = builtin_filter.as_ref().map(|f| f.bayes());

    if let Some(bayes_for_flush) = bayes_model_for_api.clone() {
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(std::time::Duration::from_secs(30));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                interval.tick().await;
                let model = Arc::clone(&bayes_for_flush);
                let res = tokio::task::spawn_blocking(move || model.flush_if_dirty()).await;
                if let Ok(Err(err)) = res {
                    eprintln!("WARN: periodic sealed bayes flush failed: {err}");
                }
            }
        });
    }

    let mut cfg = PhoenixBridgeConfig::new(
        mx_hostname.clone(),
        phoenix_url,
        phoenix_api_key,
        outbound_http_url,
        outbound_api_key,
        require_starttls_port25,
        primary_domains,
    )?
    .with_attestation_identity(Arc::clone(&attestation_identity));
    if let Some(filter) = builtin_filter {
        cfg = cfg.with_builtin_filter(filter);
    }
    if let Some(ref split_cfg) = split_mx_env
        && split_cfg.role == mta_inbound::split_mx::SplitMxRole::Primary
    {
        let cert_mode = if split_cfg.active_threshold_cert_bundle().is_some() {
            "2-of-2 threshold CertVerify (cert loaded)"
        } else if split_cfg.threshold_tls.is_some() {
            "2-of-2 threshold CertVerify (awaiting ACME cert)"
        } else {
            "local enclave cert"
        };
        eprintln!(
            "mta-inbound: Split-MX 2PC-TLS primary enabled (peer {}, {cert_mode})",
            split_cfg.peer_addr
        );
        cfg = cfg.with_split_mx(split_cfg.clone(), split_mx_cert_source);
    }
    let bridge_cfg = Arc::new(cfg);

    spawn_attestation_heartbeat(Arc::clone(&bridge_cfg), attestation_identity);

    if let (Some(signcsr_url), Some(resolver), Some(csr_pem)) = (
        first_non_empty_env(&["ELEKTRINE_MX_TLS_SIGNCSR_URL"]),
        cert_resolver.clone(),
        tls_csr_pem.clone(),
    ) {
        let signcsr_token = first_non_empty_env(&[
            "MTA_INBOUND_API_KEY",
            "ELEKTRINE_INBOUND_CONTROL_API_KEY",
            "PHOENIX_API_KEY",
        ])
        .unwrap_or_default();
        if !signcsr_token.is_empty() {
            spawn_enclave_mx_tls_signcsr_loop(
                bridge_cfg.https_connector.clone(),
                signcsr_url,
                Zeroizing::new(signcsr_token),
                mx_hostname.clone(),
                csr_pem,
                resolver,
            );
        }
    }

    if let Some(ctrl_listener) = control_listener {
        let ctrl_state = Arc::new(ControlApiState {
            api_key: control_api_key,
            hostname: mx_hostname,
            tls_spki_sha256,
            tls_key_enclave_generated,
            tls_csr_pem,
            cert_resolver,
            split_mx_config: split_mx_env.clone(),
            bayes: bayes_model_for_api,
        });
        tokio::spawn(async move {
            serve_control_api(ctrl_listener, ctrl_state).await;
        });
    }

    if let Some(l_v6) = extra_v6 {
        let tls_v6 = tls_acceptor.clone();
        let cfg_v6 = Arc::clone(&bridge_cfg);
        tokio::spawn(async move {
            let _ =
                serve_phoenix_smtp_listener(l_v6, tls_v6, ListenerMode::InboundMx25, cfg_v6).await;
        });
    }

    if let Some(l587) = l587 {
        let tls_587 = tls_acceptor.clone();
        let cfg_587 = Arc::clone(&bridge_cfg);
        tokio::spawn(async move {
            let _ = serve_phoenix_smtp_listener(
                l587,
                tls_587,
                ListenerMode::SubmissionStartTls587,
                cfg_587,
            )
            .await;
        });
    }

    if let Some(l465) = l465 {
        let tls_465 = tls_acceptor.clone();
        let cfg_465 = Arc::clone(&bridge_cfg);
        tokio::spawn(async move {
            let _ =
                serve_phoenix_smtp_listener(l465, tls_465, ListenerMode::ImplicitTls465, cfg_465)
                    .await;
        });
    }

    if let Some(split_cfg) = split_mx_env {
        if split_cfg.role == mta_inbound::split_mx::SplitMxRole::Secondary
            && let Some(ref listen_addr) = split_cfg.listen_addr
        {
            let split_listener = TcpListener::bind(listen_addr)
                .await
                .map_err(|e| format!("failed to bind SPLIT_MX_LISTEN_ADDR {listen_addr}: {e}"))?;
            let peer_srv = Arc::new(
                mta_inbound::split_mx::SplitMxPeerServer::new_with_threshold_tls(
                    split_cfg.hmac_key.to_vec(),
                    split_cfg.threshold_tls.clone(),
                )
                .with_phoenix_bridge(Arc::clone(&bridge_cfg)),
            );
            let cert_mode = if split_cfg.threshold_tls.is_some() {
                "2-of-2 threshold CertVerify"
            } else {
                "data-plane only"
            };
            eprintln!(
                "mta-inbound: Split-MX 2PC secondary peer listening on {listen_addr} ({cert_mode})"
            );
            tokio::spawn(async move {
                let _ = peer_srv.serve(split_listener).await;
            });
        }
    }

    serve_phoenix_smtp_listener(
        listener_25,
        tls_acceptor,
        ListenerMode::InboundMx25,
        bridge_cfg,
    )
    .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_bounded_tokio_worker_threads() {
        assert_eq!(resolve_tokio_worker_threads(None, 32), 4);
        assert_eq!(resolve_tokio_worker_threads(None, 1), 2);
        assert_eq!(resolve_tokio_worker_threads(Some("8"), 32), 8);
        assert_eq!(resolve_tokio_worker_threads(Some("128"), 32), 32);
        assert_eq!(resolve_tokio_worker_threads(Some("0"), 32), 4);
        assert_eq!(resolve_tokio_worker_threads(Some("invalid"), 32), 4);
    }

    #[tokio::test]
    async fn bind_v6_listener_coexists_with_ipv4_same_port() {
        let v4 = TcpListener::bind("0.0.0.0:0").await.expect("bind ipv4");
        let port = v4.local_addr().expect("v4 local addr").port();
        match bind_v6_listener(&format!("[::]:{port}")).await {
            Ok(_v6) => {}
            Err(err)
                if matches!(
                    err.kind(),
                    std::io::ErrorKind::AddrNotAvailable | std::io::ErrorKind::Unsupported
                ) => {}
            Err(err) => panic!("expected coexistence or missing IPv6, got {err}"),
        }
    }
}
