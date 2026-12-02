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

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    mta_outbound::harden_cli_core_and_dumpable("mta-outbound");

    let cli_args: Vec<String> = env::args().collect();
    if let Some(res) = mta_outbound::oracle_cli::maybe_dispatch_cli(&cli_args) {
        return res;
    }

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
