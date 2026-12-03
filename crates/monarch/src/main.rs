use std::env;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;

use monarch::{
    MonarchBlindOracleConfig, MonarchServer, drop_privileges_if_root, first_non_empty_env,
    harden_cli_core_and_dumpable, harden_process_ram,
};
use tokio::net::{TcpListener, UnixListener};
use zeroize::Zeroizing;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    harden_cli_core_and_dumpable("monarch");

    let mut cli_args: Vec<String> = env::args().collect();
    if cli_args.get(1).map(String::as_str) == Some("daemon") {
        cli_args.remove(1);
    } else if let Some(res) = monarch::cli::maybe_dispatch_cli(&cli_args) {
        return res;
    }

    harden_process_ram("monarch")?;

    let http_listen = first_non_empty_env(&["MONARCH_LISTEN", "ELEKTRINE_HTTP_API_LISTEN"])
        .unwrap_or_else(|| "127.0.0.1:18081".into());

    let api_key =
        first_non_empty_env(&["MONARCH_ORACLE_API_KEY", "MTA_HTTP_API_KEY", "MTA_API_KEY"])
            .ok_or("MONARCH_ORACLE_API_KEY must be set (run `sudo ./monarch init` first)")?;

    let monarch_cfg = MonarchBlindOracleConfig::from_env()?;
    let srv = MonarchServer::new(Zeroizing::new(api_key), monarch_cfg);

    let addrs: Vec<String> = http_listen
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .collect();
    if addrs.is_empty() {
        return Err(
            "MONARCH_LISTEN / ELEKTRINE_HTTP_API_LISTEN contained no valid addresses".into(),
        );
    }

    let mut listeners = Vec::with_capacity(addrs.len());
    for addr in &addrs {
        listeners.push(TcpListener::bind(addr).await?);
    }
    drop_privileges_if_root(65534, 65534)?;

    if let Some(sock_path) = first_non_empty_env(&["MONARCH_CONTROL_SOCKET"]) {
        let p = Path::new(&sock_path);
        if p.exists() {
            let _ = fs::remove_file(p);
        }
        let unix_listener = UnixListener::bind(p)?;
        let _ = fs::set_permissions(p, fs::Permissions::from_mode(0o600));
        let srv_unix = Arc::clone(&srv);
        tokio::spawn(async move {
            let _ = srv_unix.serve_unix_control(unix_listener).await;
        });
    }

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
