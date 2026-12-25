use std::io;
#[cfg(target_os = "linux")]
use std::sync::atomic::Ordering;

use elektrine_core::zeroize_with_fence;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::AirlockError;

#[cfg(target_os = "linux")]
static ACTIVE_SECRETMEM_BYTES: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

#[cfg(target_os = "linux")]
static SECRETMEM_FALLBACK_WARNED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

#[cfg(test)]
pub(crate) fn parse_require_secretmem_env(val: Option<&str>) -> bool {
    resolve_require_secretmem_policy(val, None, false)
}

pub(crate) fn resolve_require_secretmem_policy(
    require_env: Option<&str>,
    allow_fallback_env: Option<&str>,
    is_linux_prod: bool,
) -> bool {
    if let Some(v) = require_env {
        let norm = v.trim().to_ascii_lowercase();
        if matches!(norm.as_str(), "1" | "true" | "yes" | "on") {
            return true;
        }
        if matches!(norm.as_str(), "0" | "false" | "no" | "off") {
            return false;
        }
    }
    if let Some(v) = allow_fallback_env
        && matches!(
            v.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes" | "on"
        )
    {
        return false;
    }
    is_linux_prod
}

fn require_secretmem_from_env() -> bool {
    resolve_require_secretmem_policy(
        std::env::var("ELEKTRINE_REQUIRE_SECRETMEM").ok().as_deref(),
        std::env::var("ELEKTRINE_ALLOW_SECRETMEM_FALLBACK")
            .ok()
            .as_deref(),
        cfg!(all(target_os = "linux", not(test))),
    )
}

#[cfg(target_os = "linux")]
fn warn_secretmem_fallback_once(reason: &str) {
    if !SECRETMEM_FALLBACK_WARNED.swap(true, Ordering::AcqRel) {
        eprintln!(
            "WARN: memfd_secret unavailable ({reason}); falling back to anonymous mmap + MADV_DONTDUMP (set ELEKTRINE_REQUIRE_SECRETMEM=1 to fail closed)"
        );
    }
}

fn os_page_size() -> usize {
    // SAFETY: `sysconf(_SC_PAGESIZE)` is async-signal-safe and has no preconditions.
    let size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    if size > 0 {
        usize::try_from(size).unwrap_or(4096)
    } else {
        4096
    }
}

#[cfg(target_os = "linux")]
fn memlock_limit_bytes() -> Option<usize> {
    let mut rlim = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `getrlimit` writes to `rlim` on success.
    if unsafe { libc::getrlimit(libc::RLIMIT_MEMLOCK, &mut rlim) } != 0 {
        return Some(0);
    }
    if rlim.rlim_cur == libc::RLIM_INFINITY {
        None
    } else {
        Some(usize::try_from(rlim.rlim_cur).unwrap_or(usize::MAX))
    }
}

#[cfg(target_os = "linux")]
fn try_reserve_secretmem(cap: usize) -> bool {
    let budget: usize = match memlock_limit_bytes() {
        None => usize::MAX,
        Some(limit) => limit / 4,
    };

    let mut current = ACTIVE_SECRETMEM_BYTES.load(Ordering::Acquire);
    loop {
        let Some(next) = current.checked_add(cap) else {
            return false;
        };
        if next > budget {
            return false;
        }
        match ACTIVE_SECRETMEM_BYTES.compare_exchange_weak(
            current,
            next,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => return true,
            Err(observed) => current = observed,
        }
    }
}

#[cfg(target_os = "linux")]
fn release_secretmem(cap: usize) {
    ACTIVE_SECRETMEM_BYTES.fetch_sub(cap, Ordering::AcqRel);
}

pub struct SecretRamBuffer {
    ptr: *mut u8,
    cap: usize,
    len: usize,
    #[cfg(target_os = "linux")]
    backing_fd: Option<libc::c_int>,
}

// SAFETY: `SecretRamBuffer` uniquely owns its `mmap` region and synchronizes access via `&`/`&mut`.
unsafe impl Send for SecretRamBuffer {}
unsafe impl Sync for SecretRamBuffer {}

impl SecretRamBuffer {
    pub fn allocate(capacity: usize) -> Result<Self, AirlockError> {
        Self::allocate_with_policy(capacity, require_secretmem_from_env())
    }

    pub fn allocate_with_policy(
        capacity: usize,
        require_secretmem: bool,
    ) -> Result<Self, AirlockError> {
        let page_size = os_page_size().max(4096);
        let cap = capacity
            .max(page_size)
            .checked_next_multiple_of(page_size)
            .ok_or(AirlockError::MessageTooLarge552)?;

        #[cfg(target_os = "linux")]
        let fallback_reason: String = if try_reserve_secretmem(cap) {
            const SYS_MEMFD_SECRET: libc::c_long = 447;
            // SAFETY: Direct Linux syscall creating an unlinked secretmem fd with O_CLOEXEC.
            let fd = unsafe { libc::syscall(SYS_MEMFD_SECRET, libc::O_CLOEXEC) };
            let reason = if fd >= 0 {
                let raw_fd = fd as libc::c_int;
                // SAFETY: Sizing the freshly created memfd_secret file descriptor.
                let trunc_rc = unsafe { libc::ftruncate(raw_fd, cap as libc::off_t) };
                if trunc_rc == 0 {
                    // SAFETY: Mapping kernel secretmem pages RW/SHARED into this process only.
                    let mapped = unsafe {
                        libc::mmap(
                            std::ptr::null_mut(),
                            cap,
                            libc::PROT_READ | libc::PROT_WRITE,
                            libc::MAP_SHARED,
                            raw_fd,
                            0,
                        )
                    };
                    if mapped != libc::MAP_FAILED {
                        return Ok(Self {
                            ptr: mapped.cast::<u8>(),
                            cap,
                            len: 0,
                            backing_fd: Some(raw_fd),
                        });
                    }
                    let err = io::Error::last_os_error();
                    // SAFETY: Closing raw_fd on fallback path.
                    unsafe {
                        libc::close(raw_fd);
                    }
                    format!("mmap(memfd_secret) failed: {err}")
                } else {
                    let err = io::Error::last_os_error();
                    // SAFETY: Closing raw_fd on fallback path.
                    unsafe {
                        libc::close(raw_fd);
                    }
                    format!("ftruncate(memfd_secret) failed: {err}")
                }
            } else {
                format!(
                    "memfd_secret syscall failed: {}",
                    io::Error::last_os_error()
                )
            };
            release_secretmem(cap);
            reason
        } else {
            "RLIMIT_MEMLOCK secretmem budget exhausted".to_string()
        };

        #[cfg(target_os = "linux")]
        {
            if require_secretmem {
                return Err(AirlockError::KernelHardening(io::Error::other(format!(
                    "ELEKTRINE_REQUIRE_SECRETMEM=1 set but memfd_secret failed: {fallback_reason}"
                ))));
            }
            warn_secretmem_fallback_once(&fallback_reason);
        }

        #[cfg(not(target_os = "linux"))]
        if require_secretmem {
            return Err(AirlockError::KernelHardening(io::Error::other(
                "ELEKTRINE_REQUIRE_SECRETMEM=1 set but memfd_secret is only supported on Linux",
            )));
        }

        // SAFETY: Anonymous private mmap + mlock.
        let mapped = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                cap,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if mapped == libc::MAP_FAILED {
            return Err(AirlockError::KernelHardening(io::Error::last_os_error()));
        }
        // SAFETY: Best-effort page lock when RLIMIT_MEMLOCK is unlimited (production
        // containers with `ulimits.memlock: -1`); avoid starving concurrent `memfd_secret`
        // mappings under finite limits, while still marking MADV_DONTDUMP and zeroizing on drop.
        unsafe {
            #[cfg(target_os = "linux")]
            if memlock_limit_bytes().is_none() {
                let _ = libc::mlock(mapped, cap);
            }
            #[cfg(not(target_os = "linux"))]
            let _ = libc::mlock(mapped, cap);
            #[cfg(target_os = "linux")]
            let _ = libc::madvise(mapped, cap, libc::MADV_DONTDUMP);
        }

        Ok(Self {
            ptr: mapped.cast::<u8>(),
            cap,
            len: 0,
            #[cfg(target_os = "linux")]
            backing_fd: None,
        })
    }

    #[inline]
    pub fn as_slice(&self) -> &[u8] {
        // SAFETY: `self.ptr` is valid for `self.cap` initialized bytes and `self.len <= self.cap`.
        unsafe { std::slice::from_raw_parts(self.ptr, self.len) }
    }

    pub fn uses_memfd_secret(&self) -> bool {
        #[cfg(target_os = "linux")]
        {
            self.backing_fd.is_some()
        }
        #[cfg(not(target_os = "linux"))]
        {
            false
        }
    }

    #[inline]
    pub fn as_mut_capacity_slice(&mut self) -> &mut [u8] {
        // SAFETY: `self.ptr` is uniquely owned and valid for `self.cap` bytes.
        unsafe { std::slice::from_raw_parts_mut(self.ptr, self.cap) }
    }

    pub fn clear_and_zeroize(&mut self) {
        let full = self.as_mut_capacity_slice();
        zeroize_with_fence(full);
        self.len = 0;
    }

    pub fn push_slice(&mut self, bytes: &[u8]) -> Result<(), AirlockError> {
        let new_len = self
            .len
            .checked_add(bytes.len())
            .ok_or(AirlockError::MessageTooLarge552)?;
        if new_len > self.cap {
            return Err(AirlockError::MessageTooLarge552);
        }
        let start = self.len;
        self.as_mut_capacity_slice()[start..new_len].copy_from_slice(bytes);
        self.len = new_len;
        Ok(())
    }
}

impl Zeroize for SecretRamBuffer {
    fn zeroize(&mut self) {
        self.clear_and_zeroize();
    }
}

impl Drop for SecretRamBuffer {
    fn drop(&mut self) {
        self.clear_and_zeroize();
        // SAFETY: Unmapping the exact region allocated in `allocate`.
        unsafe {
            let _ = libc::munlock(self.ptr.cast::<libc::c_void>(), self.cap);
            let _ = libc::munmap(self.ptr.cast::<libc::c_void>(), self.cap);
            #[cfg(target_os = "linux")]
            if let Some(fd) = self.backing_fd.take() {
                let _ = libc::close(fd);
                release_secretmem(self.cap);
            }
        }
    }
}

impl ZeroizeOnDrop for SecretRamBuffer {}

pub fn harden_process_ram() -> Result<(), AirlockError> {
    #[cfg(target_os = "linux")]
    {
        let swaps =
            std::fs::read_to_string("/proc/swaps").map_err(AirlockError::KernelHardening)?;
        if swaps.lines().count() > 1 {
            return Err(AirlockError::SwapActiveOnHost);
        }
    }

    let zero_core = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: Setting RLIMIT_CORE to 0 prevents kernel core dumps on fatal signals.
    let rlim_rc = unsafe { libc::setrlimit(libc::RLIMIT_CORE, &zero_core) };
    if rlim_rc != 0 {
        return Err(AirlockError::KernelHardening(io::Error::last_os_error()));
    }

    #[cfg(target_os = "linux")]
    {
        // SAFETY: Pinning all current and future virtual pages into physical RAM.
        let mlock_rc = unsafe { libc::mlockall(libc::MCL_CURRENT | libc::MCL_FUTURE) };
        if mlock_rc != 0 {
            return Err(AirlockError::KernelHardening(io::Error::last_os_error()));
        }
        // SAFETY: Disabling ptrace/dumpable state for this process.
        if unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) } != 0 {
            return Err(AirlockError::KernelHardening(io::Error::last_os_error()));
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{Ordering, compiler_fence};

    use super::*;

    #[test]
    fn secret_ram_buffer_zeroizes_with_compiler_fence() {
        let mut buf = SecretRamBuffer::allocate(8192).unwrap();
        let sensitive_data = [0x5au8; 4096];
        buf.push_slice(&sensitive_data).unwrap();
        assert_eq!(buf.as_slice().len(), 4096);
        assert_eq!(buf.as_slice()[0], 0x5a);

        buf.clear_and_zeroize();
        compiler_fence(Ordering::SeqCst);

        assert_eq!(buf.as_slice().len(), 0);
        let cap_slice = buf.as_mut_capacity_slice();
        assert!(cap_slice.iter().all(|&b| b == 0));
    }

    #[test]
    fn secretmem_policy_parses_env_and_fails_closed_off_linux() {
        assert!(!parse_require_secretmem_env(None));
        assert!(!parse_require_secretmem_env(Some("")));
        assert!(!parse_require_secretmem_env(Some("0")));
        assert!(!parse_require_secretmem_env(Some("false")));
        assert!(parse_require_secretmem_env(Some("1")));
        assert!(parse_require_secretmem_env(Some("true")));
        assert!(parse_require_secretmem_env(Some("YES")));

        // On Linux production / UKI, secretmem MUST default to fail-closed (true)
        // unless explicitly opted out via ELEKTRINE_ALLOW_SECRETMEM_FALLBACK=1 or
        // ELEKTRINE_REQUIRE_SECRETMEM=0.
        assert!(resolve_require_secretmem_policy(None, None, true));
        assert!(resolve_require_secretmem_policy(Some(""), None, true));
        assert!(!resolve_require_secretmem_policy(None, Some("1"), true));
        assert!(!resolve_require_secretmem_policy(Some("0"), None, true));
        assert!(resolve_require_secretmem_policy(Some("1"), Some("1"), true));
        assert!(!resolve_require_secretmem_policy(None, None, false));

        #[cfg(not(target_os = "linux"))]
        {
            assert!(
                SecretRamBuffer::allocate_with_policy(4096, true).is_err(),
                "require_secretmem=true must fail closed when memfd_secret is unavailable"
            );
            assert!(SecretRamBuffer::allocate_with_policy(4096, false).is_ok());
        }
    }
}
