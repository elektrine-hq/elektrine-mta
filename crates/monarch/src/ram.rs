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
    if swaps.lines().count() > 1 {
        return Err("swap is active on host: refusing to boot zero-swap daemon".into());
    }
    Ok(())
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
    if unsafe { libc::setrlimit(libc::RLIMIT_CORE, &zero_core) } != 0 {
        let msg = format!(
            "{binary_name}: setrlimit(RLIMIT_CORE=0) failed: {}",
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
}
