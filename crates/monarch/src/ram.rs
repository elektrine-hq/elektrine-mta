pub use elektrine_core::runtime_invariants::{RuntimeInvariants, collect_live_runtime_invariants};

pub fn collect_runtime_invariants() -> RuntimeInvariants {
    collect_live_runtime_invariants()
}

pub fn first_non_empty_env(keys: &[&str]) -> Option<String> {
    for &k in keys {
        if let Ok(val) = std::env::var(k) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

pub fn drop_privileges_if_root(uid: libc::uid_t, gid: libc::gid_t) -> Result<(), String> {
    #[cfg(target_os = "linux")]
    // SAFETY: Drops supplementary groups, GID/UID when root, and disables ptrace/dumps via POSIX/Linux syscalls.
    unsafe {
        if libc::geteuid() == 0 {
            if libc::setgroups(0, std::ptr::null()) != 0 {
                return Err("setgroups failed while dropping privileges".into());
            }
            if libc::setresgid(gid, gid, gid) != 0 {
                return Err("setresgid failed".into());
            }
            if libc::setresuid(uid, uid, uid) != 0 {
                return Err("setresuid failed".into());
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

fn allow_unhardened_ram_env(val: Option<&str>) -> bool {
    val.is_some_and(|v| {
        matches!(
            v.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes" | "on"
        )
    })
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn check_swap_read_result(res: std::io::Result<String>) -> Result<(), String> {
    let swaps = res.map_err(|e| format!("failed to read /proc/swaps (fail-closed): {e}"))?;
    let mut lines = swaps.lines().map(str::trim).filter(|l| !l.is_empty());
    let Some(header) = lines.next() else {
        return Err("empty /proc/swaps output (fail-closed)".into());
    };
    if !header.starts_with("Filename") {
        return Err("unexpected /proc/swaps header format (fail-closed)".into());
    }
    if lines.next().is_some() {
        return Err("swap is active on host: refusing to boot zero-swap daemon".into());
    }
    Ok(())
}

/// Validates the outcome of `swapoff -a` followed by a live `/proc/swaps` check.
/// Never silently swallows `swapoff` errors or reports success while swap remains active.
pub fn verify_swapoff_outcome(
    swapoff_res: std::io::Result<std::process::ExitStatus>,
    proc_swaps_res: std::io::Result<String>,
) -> Result<(), String> {
    let status = swapoff_res.map_err(|e| format!("failed to execute swapoff -a: {e}"))?;
    if !status.success() {
        return Err(format!("swapoff -a exited with non-zero status: {status}"));
    }
    check_swap_read_result(proc_swaps_res)
        .map_err(|e| format!("swapoff -a completed but swap verification failed: {e}"))
}

/// Executes `swapoff -a` and verifies via `/proc/swaps` that zero swap devices remain active.
pub fn disable_swap_and_verify() -> Result<(), String> {
    let swapoff_res = std::process::Command::new("swapoff").arg("-a").status();
    let proc_swaps_res = std::fs::read_to_string("/proc/swaps");
    verify_swapoff_outcome(swapoff_res, proc_swaps_res)
}

pub fn harden_cli_core_and_dumpable(binary_name: &str) {
    let zero_core = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: Standard POSIX setrlimit call disabling core dumps.
    unsafe {
        if libc::setrlimit(libc::RLIMIT_CORE, &zero_core) != 0 {
            eprintln!(
                "{binary_name} warning: setrlimit(RLIMIT_CORE=0) failed: {}",
                std::io::Error::last_os_error()
            );
        }
        #[cfg(target_os = "linux")]
        if libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) != 0 {
            eprintln!(
                "{binary_name} warning: prctl(PR_SET_DUMPABLE, 0) failed: {}",
                std::io::Error::last_os_error()
            );
        }
    }
}

pub fn harden_process_ram(binary_name: &str) -> Result<(), String> {
    let allow_unhardened = allow_unhardened_ram_env(
        std::env::var("ELEKTRINE_ALLOW_UNHARDENED_RAM")
            .ok()
            .as_deref(),
    );

    let zero_core = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: Setting RLIMIT_CORE to 0 prevents kernel core dumps on fatal signals.
    let mut verify_core = libc::rlimit {
        rlim_cur: 1,
        rlim_max: 1,
    };
    let core_ok = unsafe { libc::setrlimit(libc::RLIMIT_CORE, &zero_core) == 0 }
        && unsafe { libc::getrlimit(libc::RLIMIT_CORE, &mut verify_core) == 0 }
        && verify_core.rlim_cur == 0
        && verify_core.rlim_max == 0;
    if !core_ok {
        let msg = format!(
            "{binary_name}: setrlimit(RLIMIT_CORE=0) failed or could not be verified: {}",
            std::io::Error::last_os_error()
        );
        if allow_unhardened {
            eprintln!("WARN: {msg} (continuing due to ELEKTRINE_ALLOW_UNHARDENED_RAM=1)");
        } else {
            return Err(msg);
        }
    }

    #[cfg(target_os = "linux")]
    {
        if let Err(err) = check_swap_read_result(std::fs::read_to_string("/proc/swaps")) {
            let msg = format!("{binary_name}: {err}");
            if allow_unhardened {
                eprintln!("WARN: {msg} (continuing due to ELEKTRINE_ALLOW_UNHARDENED_RAM=1)");
            } else {
                return Err(msg);
            }
        }

        // SAFETY: Pinning all current and future virtual pages into physical RAM.
        if unsafe { libc::mlockall(libc::MCL_CURRENT | libc::MCL_FUTURE) } != 0 {
            let msg = format!(
                "{binary_name}: mlockall(MCL_CURRENT | MCL_FUTURE) failed: {}",
                std::io::Error::last_os_error()
            );
            if allow_unhardened {
                eprintln!("WARN: {msg} (continuing due to ELEKTRINE_ALLOW_UNHARDENED_RAM=1)");
            } else {
                return Err(msg);
            }
        }

        // SAFETY: Disabling ptrace/dumpable state for this process.
        if unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) } != 0 {
            let msg = format!(
                "{binary_name}: prctl(PR_SET_DUMPABLE, 0) failed: {}",
                std::io::Error::last_os_error()
            );
            if allow_unhardened {
                eprintln!("WARN: {msg} (continuing due to ELEKTRINE_ALLOW_UNHARDENED_RAM=1)");
            } else {
                return Err(msg);
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ram_hardening_helpers_fail_closed() {
        assert!(!allow_unhardened_ram_env(None));
        assert!(!allow_unhardened_ram_env(Some("")));
        assert!(!allow_unhardened_ram_env(Some("0")));
        assert!(allow_unhardened_ram_env(Some("1")));
        assert!(allow_unhardened_ram_env(Some("true")));

        assert!(
            check_swap_read_result(Ok("Filename\tType\tSize\tUsed\tPriority\n".into())).is_ok()
        );
        assert!(check_swap_read_result(Ok(String::new())).is_err());
        assert!(check_swap_read_result(Ok("garbage\n".into())).is_err());
        assert!(
            check_swap_read_result(Ok(
                "Filename\tType\tSize\tUsed\tPriority\n/swapfile\tfile\t1024\t0\t-2\n".into()
            ))
            .is_err()
        );
        assert!(
            check_swap_read_result(Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "denied"
            )))
            .is_err()
        );

        let inv = collect_runtime_invariants();
        assert_eq!(inv.version, "zero-log-invariants-v1");
        assert!(inv.verify_digest());
    }

    #[test]
    fn swapoff_verification_fails_closed_on_command_error_or_remaining_swap() {
        use std::os::unix::process::ExitStatusExt;

        let ok_status = std::process::ExitStatus::from_raw(0);
        let fail_status = std::process::ExitStatus::from_raw(1 << 8);
        let clean_swaps = || Ok("Filename\tType\tSize\tUsed\tPriority\n".to_string());
        let active_swaps = || {
            Ok(
                "Filename\tType\tSize\tUsed\tPriority\n/dev/vda2\tpartition\t1024\t0\t-2\n"
                    .to_string(),
            )
        };

        // Succeeds ONLY when swapoff exits 0 AND /proc/swaps proves zero active swap.
        assert!(verify_swapoff_outcome(Ok(ok_status), clean_swaps()).is_ok());

        // Fails if swapoff binary cannot be spawned.
        assert!(
            verify_swapoff_outcome(
                Err(std::io::Error::new(std::io::ErrorKind::NotFound, "missing")),
                clean_swaps()
            )
            .is_err()
        );

        // Fails if swapoff exits non-zero (even if /proc/swaps looks clean).
        assert!(verify_swapoff_outcome(Ok(fail_status), clean_swaps()).is_err());

        // Fails if swapoff exits 0 but swap remains active in /proc/swaps.
        assert!(verify_swapoff_outcome(Ok(ok_status), active_swaps()).is_err());

        // Fails if /proc/swaps cannot be read after swapoff.
        assert!(
            verify_swapoff_outcome(
                Ok(ok_status),
                Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "denied"
                ))
            )
            .is_err()
        );
    }
}
