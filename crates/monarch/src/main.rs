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
        "seccomp(SECCOMP_SET_MODE_FILTER, TSYNC) failed: {tsync_err}"
    ))
}

#[cfg(not(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
)))]
fn block_sev_snp_derived_key_ioctl() -> Result<(), String> {
    Ok(())
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    harden_cli_core_and_dumpable("monarch");

    let mut cli_args: Vec<String> = env::args().collect();
    if cli_args.get(1).map(String::as_str) == Some("daemon") {
        cli_args.remove(1);
    } else if let Some(res) = monarch::cli::maybe_dispatch_cli(&cli_args) {
        return res;
    }

    if let Err(err) = block_sev_snp_derived_key_ioctl() {
        if Path::new("/dev/sev-guest").exists() {
            return Err(format!("monarch refusing startup on SEV-SNP host: {err}").into());
        }
        eprintln!("WARN: {err}");
    }

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    runtime.block_on(async_main())
}

async fn async_main() -> Result<(), Box<dyn std::error::Error>> {
    harden_process_ram("monarch")?;

    let http_listen = first_non_empty_env(&["MONARCH_LISTEN", "ELEKTRINE_HTTP_API_LISTEN"])
        .unwrap_or_else(|| "127.0.0.1:18081".into());

    let api_key =
        first_non_empty_env(&["MONARCH_ORACLE_API_KEY", "MTA_HTTP_API_KEY", "MTA_API_KEY"])
            .ok_or("MONARCH_ORACLE_API_KEY must be set (run `sudo ./monarch init` first)")?;

    let monarch_cfg = MonarchBlindOracleConfig::from_env()?;
    let srv = MonarchServer::new(Zeroizing::new(api_key), monarch_cfg);

    {
        let srv_wd = Arc::clone(&srv);
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(std::time::Duration::from_secs(30));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                interval.tick().await;
                let _ = srv_wd.enforce_deadman_switch();
            }
        });
    }

    if !srv.ra_identity_ready_or_off() {
        let srv_ra = Arc::clone(&srv);
        tokio::spawn(async move {
            let delays = [2u64, 4, 8, 15, 30, 60];
            for step in 0.. {
                let secs = delays[step.min(delays.len() - 1)];
                tokio::time::sleep(std::time::Duration::from_secs(secs)).await;
                if srv_ra.ra_identity_ready_or_off() || srv_ra.ensure_ra_identity().is_some() {
                    break;
                }
            }
        });
    }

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
