use std::env;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;

use mta_outbound::phoenix_api::{
    MonarchBlindOracleConfig, PhoenixOutboundConfig, PhoenixOutboundServer,
};
use mta_outbound::{drop_privileges_if_root, first_non_empty_env};
use tokio::net::TcpListener;
use zeroize::Zeroizing;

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

fn main() -> Result<(), Box<dyn std::error::Error>> {
    mta_outbound::harden_cli_core_and_dumpable("mta-outbound");

    let cli_args: Vec<String> = env::args().collect();
    if let Some(res) = mta_outbound::oracle_cli::maybe_dispatch_cli(&cli_args) {
        return res;
    }

    let runtime = build_tokio_runtime()?;
    runtime.block_on(async_main())
}

async fn async_main() -> Result<(), Box<dyn std::error::Error>> {
    mta_outbound::harden_process_ram("mta-outbound")?;

    let bind_ipv4 = env::var("ELEKTRINE_BIND_IPV4")
        .ok()
        .and_then(|s| s.trim().parse::<IpAddr>().ok());
    let bind_ipv6 = env::var("ELEKTRINE_BIND_IPV6")
        .ok()
        .and_then(|s| s.trim().parse::<IpAddr>().ok());

    let http_listen = first_non_empty_env(&["ELEKTRINE_HTTP_API_LISTEN"])
        .unwrap_or_else(|| "127.0.0.1:18080".into());
    let api_key = first_non_empty_env(&[
        "MTA_HTTP_API_KEY",
        "MTA_OUTBOUND_API_KEY",
        "MTA_API_KEY",
        "MONARCH_ORACLE_API_KEY",
    ])
    .ok_or("MTA_HTTP_API_KEY / MTA_API_KEY must be set")?;

    let monarch_cfg = MonarchBlindOracleConfig::from_env()?;
    let oracle_only = monarch_cfg.oracle_only;

    let mx_hostname = first_non_empty_env(&["ELEKTRINE_MX_HOSTNAME", "MTA_DOMAIN"])
        .unwrap_or_else(|| "mx.elektrine.com".into());
    let primary_domain =
        env::var("ELEKTRINE_PRIMARY_DOMAIN").unwrap_or_else(|_| "elektrine.com".into());
    let default_dkim_selector =
        env::var("ELEKTRINE_DKIM_SELECTOR").unwrap_or_else(|_| "default".into());

    let (dkim_dir, legacy_dkim_dirs, rspamd_socket_path) = if oracle_only {
        (None, Vec::new(), None)
    } else {
        let dkim = first_non_empty_env(&["ELEKTRINE_DKIM_DIR"]).map(PathBuf::from);
        let legacy: Vec<PathBuf> = env::var("ELEKTRINE_LEGACY_DKIM_DIRS")
            .unwrap_or_default()
            .split(':')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .collect();
        let rspamd = first_non_empty_env(&["ELEKTRINE_RSPAMD_SOCKET"]).map(PathBuf::from);
        (dkim, legacy, rspamd)
    };

    let dns_servers: Vec<SocketAddr> = env::var("ELEKTRINE_DNS_SERVERS")
        .unwrap_or_else(|_| "1.1.1.1:53,9.9.9.9:53".into())
        .split(',')
        .filter_map(|s| s.trim().parse::<SocketAddr>().ok())
        .collect();

    let dnssec_validate = mta_outbound::phoenix_api::parse_dnssec_validate_env(
        env::var("ELEKTRINE_DNSSEC_VALIDATE").ok().as_deref(),
    );
    let allow_primary_ephemeral_dkim_rotation =
        mta_outbound::phoenix_api::parse_allow_primary_ephemeral_dkim_env(
            env::var("ELEKTRINE_ALLOW_PRIMARY_EPHEMERAL_DKIM_ROTATION")
                .ok()
                .as_deref(),
        );

    let smtp_port_override = if oracle_only {
        None
    } else {
        #[cfg(debug_assertions)]
        {
            env::var("ELEKTRINE_DEBUG_SMTP_PORT")
                .ok()
                .and_then(|v| v.trim().parse::<u16>().ok())
                .filter(|&p| p != 25 && p > 0)
        }
        #[cfg(not(debug_assertions))]
        {
            None
        }
    };

    let srv = PhoenixOutboundServer::new_with_monarch(
        PhoenixOutboundConfig {
            mx_hostname,
            primary_domain,
            api_key: Zeroizing::new(api_key),
            dkim_dir,
            legacy_dkim_dirs,
            default_dkim_selector,
            rspamd_socket_path,
            dns_servers,
            dnssec_validate,
            bind_ipv4,
            bind_ipv6,
            smtp_port_override,
            allow_primary_ephemeral_dkim_rotation,
        },
        monarch_cfg,
    )?;

    let addrs: Vec<String> = http_listen
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .collect();
    if addrs.is_empty() {
        return Err("ELEKTRINE_HTTP_API_LISTEN contained no valid addresses".into());
    }

    let mut listeners = Vec::with_capacity(addrs.len());
    for addr in &addrs {
        listeners.push(TcpListener::bind(addr).await?);
    }
    drop_privileges_if_root(10001, 10001)?;

    let last_listener = listeners.pop().expect("non-empty listeners");
    for extra_listener in listeners {
        let srv_clone = Arc::clone(&srv);
        tokio::spawn(async move {
            let _ = srv_clone.serve_http(extra_listener).await;
        });
    }
    srv.serve_http(last_listener).await?;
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
}
