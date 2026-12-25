use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use data_encoding::HEXLOWER;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

pub const RUNTIME_INVARIANTS_VERSION: &str = "zero-log-invariants-v1";

pub const FORBIDDEN_SHELL_PATHS: &[&str] = &[
    "/usr/sbin/sshd",
    "/sbin/sshd",
    "/usr/bin/ssh",
    "/usr/sbin/dropbear",
    "/usr/bin/dropbear",
    "/usr/sbin/telnetd",
    "/usr/sbin/in.telnetd",
    "/usr/sbin/rshd",
    "/usr/sbin/in.rshd",
    "/usr/bin/sudo",
    "/usr/bin/doas",
    "/bin/su",
    "/usr/bin/su",
    "/bin/login",
    "/usr/bin/login",
    "/sbin/agetty",
    "/usr/sbin/agetty",
    "/usr/bin/gdb",
    "/usr/bin/strace",
    "/usr/bin/ltrace",
    "/usr/bin/tcpdump",
    "/usr/sbin/tcpdump",
    "/bin/nc",
    "/usr/bin/nc",
    "/usr/bin/ncat",
    "/usr/bin/socat",
    "/usr/bin/scp",
    "/usr/bin/sftp",
    "/usr/sbin/rsyslogd",
    "/usr/sbin/syslog-ng",
    "/usr/sbin/auditd",
];

/// Explicit alias for `FORBIDDEN_SHELL_PATHS`: audits remote-login and
/// privilege-escalation binaries (system `/bin/sh` and `/bin/bash` are
/// required by Debian minbase/systemd and are not part of this list).
pub const FORBIDDEN_REMOTE_LOGIN_OR_PRIV_ESC_PATHS: &[&str] = FORBIDDEN_SHELL_PATHS;

// Synthetic `/proc/net` row pointing at syslog port 514 (0x0202) in ESTABLISHED
// state, used to fail closed when `/proc/net/*` tables cannot be read while
// preserving `verify_digest()` consistency (`zero_unauthorized_outbound_sockets
// == unauthorized_outbound_ports.is_empty()`).
#[cfg(all(feature = "std", any(target_os = "linux", test)))]
const UNREADABLE_PROC_NET_SENTINEL: &str =
    "   0: 00000000:0000 00000000:0202 01 0:0 0:0 0 0 0 0 1\n";

pub const FORBIDDEN_TELEMETRY_PORTS: &[u16] = &[
    22,    // SSH remote access / exfiltration
    23,    // Telnet
    161,   // SNMP
    162,   // SNMP trap
    514,   // syslog (UDP/TCP)
    1514,  // rsyslog alt
    2003,  // Graphite plaintext
    2004,  // Graphite pickle
    2020,  // Fluent Bit
    3100,  // Grafana Loki
    4317,  // OpenTelemetry OTLP gRPC
    4318,  // OpenTelemetry OTLP HTTP
    5044,  // Logstash Beats
    6514,  // syslog over TLS
    8125,  // StatsD
    8126,  // Datadog APM
    9090,  // Prometheus
    9091,  // Prometheus Pushgateway
    9093,  // Alertmanager
    9200,  // Elasticsearch HTTP
    9300,  // Elasticsearch transport
    9411,  // Zipkin
    9997,  // Splunk forwarder
    12201, // Graylog GELF
    14250, // Jaeger gRPC
    14268, // Jaeger HTTP
    24220, // Fluentd monitor
    24224, // Fluentd
    55680, // OpenTelemetry legacy gRPC
    55681, // OpenTelemetry legacy HTTP
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeInvariants {
    pub version: String,
    pub zero_writable_block_mounts: bool,
    pub writable_non_tmpfs_mounts: Vec<String>,
    pub swap_total_kb: u64,
    pub zero_swap: bool,
    /// Wire-format compatibility field for `zero-log-invariants-v1`.
    /// Audits absence of remote-login and privilege-escalation binaries
    /// (`FORBIDDEN_REMOTE_LOGIN_OR_PRIV_ESC_PATHS`), not `/bin/sh`.
    pub zero_shell_or_ssh_binaries: bool,
    /// Accurate schema field mirroring `zero_shell_or_ssh_binaries`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zero_remote_login_or_priv_esc_binaries: Option<bool>,
    pub found_shell_paths: Vec<String>,
    /// Wire-format compatibility field for `zero-log-invariants-v1`.
    /// Audits absence of outbound sockets targeting known telemetry/logging
    /// ports (`FORBIDDEN_TELEMETRY_PORTS`), not all outbound sockets.
    pub zero_unauthorized_outbound_sockets: bool,
    /// Accurate schema field mirroring `zero_unauthorized_outbound_sockets`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zero_known_telemetry_port_sockets: Option<bool>,
    pub unauthorized_outbound_ports: Vec<u16>,
    pub all_passed: bool,
    pub invariants_digest_hex: String,
}

impl RuntimeInvariants {
    pub fn from_inputs(
        proc_mounts: &str,
        proc_meminfo: &str,
        present_shell_paths: &[&str],
        proc_net_contents: &[&str],
    ) -> Self {
        let (zero_writable_block_mounts, writable_non_tmpfs_mounts) =
            audit_proc_mounts(proc_mounts);
        let swap_total_kb = parse_proc_meminfo_swap_kb(proc_meminfo);
        let zero_swap = swap_total_kb == 0;
        let (zero_shell_or_ssh_binaries, found_shell_paths) =
            audit_shell_paths(present_shell_paths);
        let (zero_unauthorized_outbound_sockets, unauthorized_outbound_ports) =
            audit_proc_net_outbound_sockets(proc_net_contents);
        let all_passed = zero_writable_block_mounts
            && zero_swap
            && zero_shell_or_ssh_binaries
            && zero_unauthorized_outbound_sockets;

        let mut inv = Self {
            version: String::from(RUNTIME_INVARIANTS_VERSION),
            zero_writable_block_mounts,
            writable_non_tmpfs_mounts,
            swap_total_kb,
            zero_swap,
            zero_shell_or_ssh_binaries,
            zero_remote_login_or_priv_esc_binaries: Some(zero_shell_or_ssh_binaries),
            found_shell_paths,
            zero_unauthorized_outbound_sockets,
            zero_known_telemetry_port_sockets: Some(zero_unauthorized_outbound_sockets),
            unauthorized_outbound_ports,
            all_passed,
            invariants_digest_hex: String::new(),
        };
        inv.invariants_digest_hex = inv.compute_digest_hex();
        inv
    }

    pub fn canonical_digest_input(&self) -> String {
        let mut mounts = self.writable_non_tmpfs_mounts.clone();
        mounts.sort();
        mounts.dedup();

        let mut shells = self.found_shell_paths.clone();
        shells.sort();
        shells.dedup();

        let mut ports = self.unauthorized_outbound_ports.clone();
        ports.sort_unstable();
        ports.dedup();
        let ports_str: Vec<String> = ports.iter().map(u16::to_string).collect();

        format!(
            "{version}\n\
             all_passed={all_passed}\n\
             found_shell_paths={found_shell_paths}\n\
             swap_total_kb={swap_total_kb}\n\
             unauthorized_outbound_ports={unauthorized_outbound_ports}\n\
             writable_non_tmpfs_mounts={writable_non_tmpfs_mounts}\n\
             zero_shell_or_ssh_binaries={zero_shell_or_ssh_binaries}\n\
             zero_swap={zero_swap}\n\
             zero_unauthorized_outbound_sockets={zero_unauthorized_outbound_sockets}\n\
             zero_writable_block_mounts={zero_writable_block_mounts}\n",
            version = self.version,
            all_passed = self.all_passed,
            found_shell_paths = shells.join(","),
            swap_total_kb = self.swap_total_kb,
            unauthorized_outbound_ports = ports_str.join(","),
            writable_non_tmpfs_mounts = mounts.join(","),
            zero_shell_or_ssh_binaries = self.zero_shell_or_ssh_binaries,
            zero_swap = self.zero_swap,
            zero_unauthorized_outbound_sockets = self.zero_unauthorized_outbound_sockets,
            zero_writable_block_mounts = self.zero_writable_block_mounts,
        )
    }

    pub fn compute_digest_hex(&self) -> String {
        let canonical = self.canonical_digest_input();
        let digest = Sha256::digest(canonical.as_bytes());
        HEXLOWER.encode(&digest)
    }

    pub fn verify_digest(&self) -> bool {
        if self.version != RUNTIME_INVARIANTS_VERSION {
            return false;
        }
        let expected_all = self.zero_writable_block_mounts
            && self.zero_swap
            && self.zero_shell_or_ssh_binaries
            && self.zero_unauthorized_outbound_sockets;
        if self.all_passed != expected_all {
            return false;
        }
        if self.zero_writable_block_mounts != self.writable_non_tmpfs_mounts.is_empty() {
            return false;
        }
        if self.zero_swap != (self.swap_total_kb == 0) {
            return false;
        }
        if self.zero_shell_or_ssh_binaries != self.found_shell_paths.is_empty() {
            return false;
        }
        if let Some(v) = self.zero_remote_login_or_priv_esc_binaries
            && v != self.zero_shell_or_ssh_binaries
        {
            return false;
        }
        if self.zero_unauthorized_outbound_sockets != self.unauthorized_outbound_ports.is_empty() {
            return false;
        }
        if let Some(v) = self.zero_known_telemetry_port_sockets
            && v != self.zero_unauthorized_outbound_sockets
        {
            return false;
        }
        let expected = self.compute_digest_hex();
        let actual = self.invariants_digest_hex.as_bytes();
        let expected_bytes = expected.as_bytes();
        actual.len() == expected_bytes.len() && bool::from(actual.ct_eq(expected_bytes))
    }
}

struct MountEntry<'a> {
    device: &'a str,
    mount_point: &'a str,
    fstype: &'a str,
    options: &'a str,
}

pub fn audit_proc_mounts(content: &str) -> (bool, Vec<String>) {
    let mut mounts = Vec::new();
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let Some(device) = parts.next() else { continue };
        let Some(mount_point) = parts.next() else {
            continue;
        };
        let Some(fstype) = parts.next() else { continue };
        let Some(options) = parts.next() else {
            continue;
        };
        mounts.push(MountEntry {
            device,
            mount_point,
            fstype,
            options,
        });
    }

    let mut writable = Vec::new();
    for entry in &mounts {
        let is_ro = entry.options.split(',').any(|o| o == "ro");
        let is_rw = entry.options.split(',').any(|o| o == "rw") || !is_ro;
        if !is_rw {
            continue;
        }

        if is_persistent_block_device(entry.device) {
            writable.push(entry.mount_point.to_string());
        } else if entry.fstype == "overlay" {
            if !overlay_upper_is_volatile(entry.options, &mounts) {
                writable.push(entry.mount_point.to_string());
            }
        } else if !is_allowed_volatile_or_pseudo_fs(entry.fstype) {
            writable.push(entry.mount_point.to_string());
        }
    }

    writable.sort();
    writable.dedup();
    (writable.is_empty(), writable)
}

fn is_persistent_block_device(device: &str) -> bool {
    device.starts_with("/dev/sd")
        || device.starts_with("/dev/vd")
        || device.starts_with("/dev/nvme")
        || device.starts_with("/dev/mmcblk")
        || device.starts_with("/dev/xvd")
        || device.starts_with("/dev/mapper/")
        || device.starts_with("/dev/dm-")
        || device.starts_with("/dev/md")
        || device.starts_with("/dev/nbd")
        || device.starts_with("/dev/rbd")
        || device.starts_with("/dev/drbd")
        || device.starts_with("/dev/zvol/")
}

fn is_allowed_volatile_or_pseudo_fs(fstype: &str) -> bool {
    // Note: `efivarfs` is intentionally excluded because writable UEFI NVRAM
    // persists across reboots; read-only `efivarfs` mounts still pass because
    // `audit_proc_mounts` skips `ro` entries before checking this allowlist.
    fstype.starts_with("cgroup")
        || matches!(
            fstype,
            "tmpfs"
                | "ramfs"
                | "rootfs"
                | "proc"
                | "sysfs"
                | "devtmpfs"
                | "devpts"
                | "securityfs"
                | "squashfs"
                | "erofs"
                | "bpf"
                | "configfs"
                | "fusectl"
                | "mqueue"
                | "hugetlbfs"
                | "autofs"
                | "nsfs"
                | "binfmt_misc"
                | "selinuxfs"
        )
}

fn overlay_upper_is_volatile(options: &str, mounts: &[MountEntry<'_>]) -> bool {
    let Some(upper_path) = options
        .split(',')
        .find_map(|opt| opt.strip_prefix("upperdir="))
        .filter(|p| !p.is_empty())
    else {
        return false;
    };

    if path_backed_by_volatile_fs(upper_path, mounts) {
        return true;
    }

    // After initramfs `switch_root /newroot /sbin/init`, `/proc/mounts` retains
    // the pre-switch_root `upperdir=/newroot/...` path string even though the
    // backing tmpfs mount now appears at `/...`.
    if let Some(stripped) = upper_path.strip_prefix("/newroot")
        && stripped.starts_with('/')
    {
        return path_backed_by_volatile_fs(stripped, mounts);
    }

    false
}

fn path_backed_by_volatile_fs(path: &str, mounts: &[MountEntry<'_>]) -> bool {
    let mut best_len = 0usize;
    let mut best_fs: Option<&str> = None;
    for entry in mounts {
        if entry.fstype == "overlay" {
            continue;
        }
        let mp = entry.mount_point;
        let matches = mp == "/"
            || path == mp
            || path
                .strip_prefix(mp)
                .is_some_and(|rest| rest.starts_with('/'));
        if matches && mp.len() >= best_len {
            best_len = mp.len();
            best_fs = Some(entry.fstype);
        }
    }

    matches!(best_fs, Some("tmpfs" | "ramfs"))
}

pub fn parse_proc_meminfo_swap_kb(content: &str) -> u64 {
    for line in content.lines() {
        if let Some(rest) = line.trim_start().strip_prefix("SwapTotal:") {
            return rest
                .split_whitespace()
                .next()
                .and_then(|num| num.parse::<u64>().ok())
                .unwrap_or(u64::MAX);
        }
    }
    0
}

pub fn audit_shell_paths(present_paths: &[&str]) -> (bool, Vec<String>) {
    let mut found = Vec::new();
    for raw in present_paths {
        let trimmed = raw.trim();
        if FORBIDDEN_SHELL_PATHS.contains(&trimmed) {
            found.push(trimmed.to_string());
        }
    }
    found.sort();
    found.dedup();
    (found.is_empty(), found)
}

pub fn audit_proc_net_outbound_sockets(proc_net_contents: &[&str]) -> (bool, Vec<u16>) {
    // Fail closed when no `/proc/net/*` tables were supplied or readable.
    if proc_net_contents.is_empty() {
        return (false, alloc::vec![514]);
    }

    // Collect TCP listening ports (`0x0A`) across the supplied `/proc/net/*`
    // tables so inbound client connections accepted on server ports (e.g. :443)
    // whose ephemeral client source port happens to equal a forbidden port
    // (such as 5044, 9090, or 24224) do not trigger false positives.
    let mut listen_ports = Vec::new();
    for content in proc_net_contents {
        for line in content.lines() {
            let mut cols = line.split_whitespace();
            let Some(sl) = cols.next() else { continue };
            if !sl.ends_with(':') {
                continue;
            }
            let Some(local_addr) = cols.next() else {
                continue;
            };
            let Some(_rem_addr) = cols.next() else {
                continue;
            };
            let Some(st_hex) = cols.next() else {
                continue;
            };
            let Ok(state) = u8::from_str_radix(st_hex, 16) else {
                continue;
            };
            if state == 0x0A
                && let Some((_local_ip, local_port_hex)) = local_addr.rsplit_once(':')
                && let Ok(local_port) = u16::from_str_radix(local_port_hex, 16)
                && local_port != 0
            {
                listen_ports.push(local_port);
            }
        }
    }
    listen_ports.sort_unstable();
    listen_ports.dedup();

    let mut ports = Vec::new();
    for content in proc_net_contents {
        for line in content.lines() {
            let mut cols = line.split_whitespace();
            let Some(sl) = cols.next() else { continue };
            if !sl.ends_with(':') {
                continue;
            }
            let Some(local_addr) = cols.next() else {
                continue;
            };
            let Some(rem_addr) = cols.next() else {
                continue;
            };
            let Some(st_hex) = cols.next() else {
                continue;
            };
            let Some((_local_ip, local_port_hex)) = local_addr.rsplit_once(':') else {
                continue;
            };
            let Ok(local_port) = u16::from_str_radix(local_port_hex, 16) else {
                continue;
            };
            let Some((_rem_ip, rem_port_hex)) = rem_addr.rsplit_once(':') else {
                continue;
            };
            let Ok(rem_port) = u16::from_str_radix(rem_port_hex, 16) else {
                continue;
            };
            let Ok(state) = u8::from_str_radix(st_hex, 16) else {
                continue;
            };
            // An ESTABLISHED socket bound locally to a listening server port is an
            // accepted inbound client connection; its remote port is the peer's
            // ephemeral source port, not an outbound telemetry destination.
            if state == 0x01 && listen_ports.binary_search(&local_port).is_ok() {
                continue;
            }
            // 0x01 = ESTABLISHED (TCP or connected UDP), 0x02 = SYN_SENT, 0x07 = UDP with remote port
            if rem_port != 0
                && matches!(state, 0x01 | 0x02 | 0x07)
                && FORBIDDEN_TELEMETRY_PORTS.contains(&rem_port)
            {
                ports.push(rem_port);
            }
        }
    }
    ports.sort_unstable();
    ports.dedup();
    (ports.is_empty(), ports)
}

#[cfg(all(feature = "std", any(target_os = "linux", test)))]
fn read_proc_net_tables(paths: &[(&str, bool)]) -> Vec<String> {
    let mut proc_net_owned = Vec::new();
    let mut read_failed = false;

    for &(path, required) in paths {
        match std::fs::read_to_string(path) {
            Ok(content) => proc_net_owned.push(content),
            Err(err) if !required && err.kind() == std::io::ErrorKind::NotFound => {
                // IPv6 kernel module disabled; IPv4 tables are still required.
            }
            Err(_) => {
                read_failed = true;
            }
        }
    }

    if read_failed || proc_net_owned.is_empty() {
        proc_net_owned.push(String::from(UNREADABLE_PROC_NET_SENTINEL));
    }

    proc_net_owned
}

#[cfg(all(feature = "std", target_os = "linux"))]
pub fn collect_live_runtime_invariants() -> RuntimeInvariants {
    let proc_mounts = std::fs::read_to_string("/proc/mounts")
        .unwrap_or_else(|_| String::from("/dev/unknown / unknown rw 0 0\n"));

    let proc_meminfo = match std::fs::read_to_string("/proc/meminfo") {
        Ok(content) if content.contains("SwapTotal:") => content,
        _ => format!("SwapTotal: {} kB\n", u64::MAX),
    };

    let present_shells: Vec<&str> = FORBIDDEN_SHELL_PATHS
        .iter()
        .copied()
        .filter(|path| std::fs::symlink_metadata(path).is_ok())
        .collect();

    let proc_net_owned = read_proc_net_tables(&[
        ("/proc/net/tcp", true),
        ("/proc/net/tcp6", false),
        ("/proc/net/udp", true),
        ("/proc/net/udp6", false),
    ]);
    let proc_net_refs: Vec<&str> = proc_net_owned.iter().map(String::as_str).collect();

    RuntimeInvariants::from_inputs(&proc_mounts, &proc_meminfo, &present_shells, &proc_net_refs)
}

#[cfg(all(feature = "std", not(target_os = "linux")))]
pub fn collect_live_runtime_invariants() -> RuntimeInvariants {
    // Non-Linux hosts cannot inspect `/proc/mounts` or `/proc/meminfo`; fail
    // closed instead of fabricating `all_passed = true`.
    RuntimeInvariants::from_inputs(
        "/dev/unknown / unknown rw 0 0\n",
        &format!("SwapTotal: {} kB\n", u64::MAX),
        &[],
        &[],
    )
}

/// Linux `/dev/sev-guest` `SNP_GET_DERIVED_KEY` ioctl command (`_IOWR('S', 0x01, struct snp_guest_request_ioctl)`).
pub const SNP_GET_DERIVED_KEY_IOCTL: u32 = 0xC020_5301;

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SockFilter {
    pub code: u16,
    pub jt: u8,
    pub jf: u8,
    pub k: u32,
}

/// Builds an irreversible 11-instruction cBPF seccomp filter that:
/// 1. Rejects non-native syscall ABIs (preventing 32-bit compat syscall bypasses).
/// 2. Rejects x32 ABI syscalls (`nr >= 0x4000_0000`) which share `AUDIT_ARCH_X86_64`.
/// 3. Rejects `ioctl(_, SNP_GET_DERIVED_KEY, _)` (`0xC0205301`) with `EPERM`,
///    preventing any non-root daemon that holds `/dev/sev-guest` access for
///    `SNP_GET_REPORT` (`0xC0205300`) from deriving the VCEK vault sealing key.
/// 4. Allows all other syscalls and ioctls (including `SNP_GET_REPORT`).
pub const fn build_sev_snp_derived_key_seccomp_filter(
    audit_arch: u32,
    sys_ioctl: u32,
) -> [SockFilter; 11] {
    const BPF_LD_W_ABS: u16 = 0x20;
    const BPF_JMP_JEQ_K: u16 = 0x15;
    const BPF_JMP_JGE_K: u16 = 0x35;
    const BPF_RET_K: u16 = 0x06;
    const SECCOMP_RET_ALLOW: u32 = 0x7FFF_0000;
    const SECCOMP_RET_ERRNO_EPERM: u32 = 0x0005_0001; // SECCOMP_RET_ERRNO | EPERM (1)
    const X32_SYSCALL_BIT: u32 = 0x4000_0000;
    const OFF_NR: u32 = 0;
    const OFF_ARCH: u32 = 4;
    const OFF_ARG1_LO: u32 = 24; // offsetof(seccomp_data, args[1]) on little-endian

    [
        // 0: load seccomp_data.arch
        SockFilter {
            code: BPF_LD_W_ABS,
            jt: 0,
            jf: 0,
            k: OFF_ARCH,
        },
        // 1: if arch == native -> pc+1+1 = 3, else pc+1+0 = 2 (EPERM)
        SockFilter {
            code: BPF_JMP_JEQ_K,
            jt: 1,
            jf: 0,
            k: audit_arch,
        },
        // 2: reject non-native ABI
        SockFilter {
            code: BPF_RET_K,
            jt: 0,
            jf: 0,
            k: SECCOMP_RET_ERRNO_EPERM,
        },
        // 3: load seccomp_data.nr
        SockFilter {
            code: BPF_LD_W_ABS,
            jt: 0,
            jf: 0,
            k: OFF_NR,
        },
        // 4: if nr >= X32_SYSCALL_BIT (0x40000000) -> pc+1+0 = 5 (EPERM), else pc+1+1 = 6
        SockFilter {
            code: BPF_JMP_JGE_K,
            jt: 0,
            jf: 1,
            k: X32_SYSCALL_BIT,
        },
        // 5: reject x32 ABI syscalls
        SockFilter {
            code: BPF_RET_K,
            jt: 0,
            jf: 0,
            k: SECCOMP_RET_ERRNO_EPERM,
        },
        // 6: if nr == SYS_ioctl -> pc+1+0 = 7, else pc+1+3 = 10 (ALLOW)
        SockFilter {
            code: BPF_JMP_JEQ_K,
            jt: 0,
            jf: 3,
            k: sys_ioctl,
        },
        // 7: load low 32 bits of ioctl cmd (args[1])
        SockFilter {
            code: BPF_LD_W_ABS,
            jt: 0,
            jf: 0,
            k: OFF_ARG1_LO,
        },
        // 8: if cmd == SNP_GET_DERIVED_KEY -> pc+1+0 = 9 (EPERM), else pc+1+1 = 10 (ALLOW)
        SockFilter {
            code: BPF_JMP_JEQ_K,
            jt: 0,
            jf: 1,
            k: SNP_GET_DERIVED_KEY_IOCTL,
        },
        // 9: block SNP_GET_DERIVED_KEY with EPERM
        SockFilter {
            code: BPF_RET_K,
            jt: 0,
            jf: 0,
            k: SECCOMP_RET_ERRNO_EPERM,
        },
        // 10: allow everything else (including SNP_GET_REPORT 0xC0205300)
        SockFilter {
            code: BPF_RET_K,
            jt: 0,
            jf: 0,
            k: SECCOMP_RET_ALLOW,
        },
    ]
}

/// Returns `true` only when `/proc/self/status` confirms the current Linux
/// process is single-threaded (`Threads:\t1`), so callers know whether a
/// thread-local `prctl(PR_SET_SECCOMP)` fallback can safely cover the process.
#[cfg(all(feature = "std", target_os = "linux"))]
pub fn is_single_threaded_linux() -> bool {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find_map(|line| line.strip_prefix("Threads:"))
                .and_then(|v| v.trim().parse::<u32>().ok())
        })
        == Some(1)
}

/// Parses strictly allowlisted non-secret fields from `/run/elektrine-uki-mount.status`
/// so operators and automated rollout checks can verify whether a live UKI host booted
/// from `ELKRAW01` (`storage_mode=raw-block-no-ext4`) or migrated from legacy `ext4`
/// without exposing device paths, IPs, or secrets.
pub fn parse_uki_mount_status(raw: &str) -> alloc::collections::BTreeMap<String, String> {
    const ALLOWED_KEYS: &[&str] = &[
        "forbid_ext4_data",
        "storage_mode",
        "raw_migration",
        "secrets_vault",
        "require_smt_disabled",
        "platform_cert_mode",
        "secrets_seq",
        "kt_witness_seq",
        "caddy_cache_seq",
        "node_apps_state_seq",
    ];
    const SEQ_KEYS: &[&str] = &[
        "secrets_seq",
        "kt_witness_seq",
        "caddy_cache_seq",
        "node_apps_state_seq",
    ];
    let mut out = alloc::collections::BTreeMap::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        let Some((k, v)) = trimmed.split_once('=') else {
            continue;
        };
        let key = k.trim();
        let val = v.trim();
        if ALLOWED_KEYS.contains(&key) && !val.is_empty() {
            if SEQ_KEYS.contains(&key) {
                if let Ok(n) = val.parse::<u64>()
                    && n > 0
                {
                    out.insert(key.to_string(), n.to_string());
                }
                continue;
            }
            let safe_val: String = val
                .chars()
                .filter(|c| c.is_ascii_graphic() || *c == ' ')
                .take(128)
                .collect();
            if !safe_val.is_empty() {
                out.insert(key.to_string(), safe_val);
            }
        }
    }
    out
}

/// Formats verified positive `ELKRAW01` vault sequence counters into a canonical,
/// sorted `domain=seq,...` string suitable for signing inside attestation payloads.
pub fn format_canonical_vault_seqs(
    status: &alloc::collections::BTreeMap<String, String>,
) -> Option<String> {
    const MAPPING: &[(&str, &str)] = &[
        ("caddy_cache_seq", "caddy_cache"),
        ("kt_witness_seq", "kt_witness"),
        ("node_apps_state_seq", "node_apps"),
        ("secrets_seq", "secrets"),
    ];
    let mut parts = Vec::new();
    for (status_key, domain) in MAPPING {
        if let Some(raw) = status.get(*status_key)
            && let Ok(seq) = raw.parse::<u64>()
            && seq > 0
        {
            parts.push(alloc::format!("{domain}={seq}"));
        }
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join(","))
    }
}

/// Reads strictly allowlisted non-secret UKI mount summary fields from
/// `/run/elektrine-uki-mount.status` merged with live `/run/elektrine/*.seq`
/// monotonic raw-vault sequence counters (returns empty map on non-UKI hosts).
#[cfg(feature = "std")]
pub fn read_uki_mount_status() -> alloc::collections::BTreeMap<String, String> {
    let mut map = std::fs::read_to_string("/run/elektrine-uki-mount.status")
        .map(|raw| parse_uki_mount_status(&raw))
        .unwrap_or_default();
    const LIVE_SEQ_FILES: &[(&str, &str)] = &[
        ("secrets_seq", "/run/elektrine/secrets.seq"),
        ("kt_witness_seq", "/run/elektrine/kt-witness-state.seq"),
        ("caddy_cache_seq", "/run/elektrine/caddy-cache.seq"),
        ("node_apps_state_seq", "/run/elektrine/node-apps-state.seq"),
    ];
    for (key, path) in LIVE_SEQ_FILES {
        if let Ok(raw) = std::fs::read_to_string(path)
            && let Ok(live_seq) = raw.trim().parse::<u64>()
            && live_seq > 0
        {
            let prev = map
                .get(*key)
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(0);
            if live_seq > prev {
                map.insert((*key).to_string(), live_seq.to_string());
            }
        }
    }
    map
}

/// Reads live `ELKRAW01` vault sequence counters in canonical sorted `domain=seq,...`
/// form for binding into signed node/edge attestations.
#[cfg(feature = "std")]
pub fn read_canonical_vault_seqs() -> Option<String> {
    let status = read_uki_mount_status();
    format_canonical_vault_seqs(&status)
}

#[cfg(test)]
mod tests {
    use super::*;

    const CLEAN_MOUNTS: &str = "\
rootfs / rootfs rw 0 0
proc /proc proc rw,nosuid,nodev,noexec,relatime 0 0
sysfs /sys sysfs rw,nosuid,nodev,noexec,relatime 0 0
devtmpfs /dev devtmpfs rw,nosuid,size=4096k,mode=755 0 0
devpts /dev/pts devpts rw,nosuid,noexec,relatime,gid=5,mode=620 0 0
tmpfs /run tmpfs rw,nosuid,nodev,mode=755 0 0
ramfs /run/secrets ramfs rw,relatime 0 0
cgroup2 /sys/fs/cgroup cgroup2 rw,nosuid,nodev,noexec,relatime 0 0
securityfs /sys/kernel/security securityfs rw,nosuid,nodev,noexec,relatime 0 0
efivarfs /sys/firmware/efi/efivars efivarfs ro,nosuid,nodev,noexec,relatime 0 0
/dev/loop0 /ro squashfs ro,relatime 0 0
/dev/vda1 /boot vfat ro,relatime 0 0
overlay / overlay rw,relatime,lowerdir=/ro,upperdir=/run/upper,workdir=/run/work 0 0
";

    const CLEAN_MEMINFO: &str = "\
MemTotal:       16384000 kB
MemFree:        12000000 kB
SwapCached:            0 kB
SwapTotal:             0 kB
SwapFree:              0 kB
";

    const CLEAN_PROC_NET: &str = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:01BB 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1001 1
   1: 0A000002:C350 01010101:01BB 01 00000000:00000000 00:00000000 00000000     0        0 1002 1
";

    #[test]
    fn clean_uki_inputs_pass_all_invariants_and_verify_digest() {
        // Clean UKI with /bin/sh & /bin/bash (required by Debian minbase/systemd) still passes.
        let inv = RuntimeInvariants::from_inputs(
            CLEAN_MOUNTS,
            CLEAN_MEMINFO,
            &["/bin/sh", "/bin/bash"],
            &[CLEAN_PROC_NET],
        );
        assert_eq!(inv.version, RUNTIME_INVARIANTS_VERSION);
        assert!(inv.zero_writable_block_mounts);
        assert!(inv.writable_non_tmpfs_mounts.is_empty());
        assert_eq!(inv.swap_total_kb, 0);
        assert!(inv.zero_swap);
        assert!(inv.zero_shell_or_ssh_binaries);
        assert!(inv.found_shell_paths.is_empty());
        assert!(inv.zero_unauthorized_outbound_sockets);
        assert!(inv.unauthorized_outbound_ports.is_empty());
        assert!(inv.all_passed);
        assert_eq!(inv.invariants_digest_hex.len(), 64);
        assert!(inv.verify_digest());

        // Cross-language golden vector (verified identically in maid-node & Elixir).
        assert_eq!(
            inv.invariants_digest_hex,
            "a7a33cd6da76a6cd3ba3622ba8d895149c61c8473fd2511b018952ffabf81875"
        );

        let dirty = RuntimeInvariants::from_inputs(
            "/dev/vda1 / ext4 rw 0 0\n/dev/nvme0n1p1 /var/log xfs rw 0 0\n",
            "SwapTotal: 2048 kB\n",
            &["/usr/sbin/sshd", "/usr/bin/sudo", "/bin/sh"],
            &["   0: 0A000002:9000 C0A8010A:1972 01 0:0 0:0 0 0 0 1 1\n\
                1: 0A000002:9001 C0A8010A:0202 07 0:0 0:0 0 0 0 2 1\n"],
        );
        assert!(!dirty.all_passed);
        assert!(!dirty.zero_shell_or_ssh_binaries);
        assert_eq!(
            dirty.found_shell_paths,
            alloc::vec!["/usr/bin/sudo", "/usr/sbin/sshd"]
        );
        assert!(dirty.verify_digest());

        // Cross-language dirty digest golden vector remains canonical on identical struct fields.
        let mut cross_lang_dirty = dirty.clone();
        cross_lang_dirty.found_shell_paths =
            alloc::vec!["/bin/sh".to_string(), "/usr/sbin/sshd".to_string()];
        cross_lang_dirty.invariants_digest_hex = cross_lang_dirty.compute_digest_hex();
        assert_eq!(
            cross_lang_dirty.invariants_digest_hex,
            "6642c871e4dd77e1ef54221b12b3b7ce0c10fa7c386f40f2d43841e4cec2b9bc"
        );
    }

    #[test]
    fn audit_proc_mounts_catches_writable_block_devices_and_non_tmpfs_overlays() {
        let dirty = "\
/dev/sda1 / ext4 rw,relatime 0 0
/dev/vdb /var/log xfs rw,noatime 0 0
/dev/nvme0n1p2 /data btrfs rw 0 0
/dev/mmcblk0p2 /mnt/sd ext4 rw 0 0
/dev/xvda1 /srv ext4 rw 0 0
/dev/mapper/vg-root /opt ext4 rw 0 0
/dev/vdc1 /ro-disk ext4 ro,relatime 0 0
tmpfs /run tmpfs rw 0 0
overlay /merged-bad overlay rw,lowerdir=/ro-disk,upperdir=/var/log/upper 0 0
overlay /merged-ro overlay ro,lowerdir=/ro-disk,upperdir=/var/log/upper 0 0
overlay /merged-ok overlay rw,lowerdir=/ro-disk,upperdir=/run/upper 0 0
";
        let (ok, bad) = audit_proc_mounts(dirty);
        assert!(!ok);
        assert_eq!(
            bad,
            alloc::vec![
                "/",
                "/data",
                "/merged-bad",
                "/mnt/sd",
                "/opt",
                "/srv",
                "/var/log"
            ]
        );

        // Pre-switch_root UKI overlay (`upperdir=/newroot/.uki/upper` backed by `tmpfs /.uki`)
        let switch_root_uki = "\
rootfs / rootfs rw 0 0
tmpfs /.uki tmpfs rw,nosuid,nodev 0 0
overlay / overlay rw,relatime,lowerdir=/newroot/.uki/ro,upperdir=/newroot/.uki/upper,workdir=/newroot/.uki/work 0 0
";
        let (uki_ok, uki_bad) = audit_proc_mounts(switch_root_uki);
        assert!(uki_ok);
        assert!(uki_bad.is_empty());

        // Writable pstore, debugfs, tracefs, and efivarfs must be rejected
        // (persistent crash logs, kernel tracing, and persistent UEFI NVRAM).
        let debug_mounts = "\
pstore /sys/fs/pstore pstore rw,nosuid,nodev,noexec 0 0
debugfs /sys/kernel/debug debugfs rw,nosuid,nodev,noexec 0 0
tracefs /sys/kernel/tracing tracefs rw,nosuid,nodev,noexec 0 0
efivarfs /sys/firmware/efi/efivars efivarfs rw,nosuid,nodev,noexec 0 0
efivarfs /sys/firmware/efi/efivars-ro efivarfs ro,nosuid,nodev,noexec 0 0
pstore /sys/fs/pstore-ro pstore ro,nosuid,nodev,noexec 0 0
";
        let (dbg_ok, dbg_bad) = audit_proc_mounts(debug_mounts);
        assert!(!dbg_ok);
        assert_eq!(
            dbg_bad,
            alloc::vec![
                "/sys/firmware/efi/efivars",
                "/sys/fs/pstore",
                "/sys/kernel/debug",
                "/sys/kernel/tracing"
            ]
        );
    }

    #[test]
    fn parse_proc_meminfo_detects_swap_and_malformed_values() {
        assert_eq!(parse_proc_meminfo_swap_kb(CLEAN_MEMINFO), 0);
        assert_eq!(
            parse_proc_meminfo_swap_kb("MemTotal: 4096 kB\nSwapTotal: 2097148 kB\n"),
            2_097_148
        );
        assert_eq!(
            parse_proc_meminfo_swap_kb("SwapTotal: not-a-number kB\n"),
            u64::MAX
        );
    }

    #[test]
    fn audit_shell_paths_detects_forbidden_binaries_and_ignores_benign_ones() {
        let (ok, found) = audit_shell_paths(&[
            "/usr/local/bin/elektrine-edge",
            "/bin/sh",
            "/bin/bash",
            "/usr/sbin/sshd",
            "/usr/sbin/sshd",
            "/usr/bin/dropbear",
            "/usr/sbin/telnetd",
            "/usr/sbin/rshd",
            "/usr/bin/sudo",
            "/bin/su",
            "/bin/login",
            "/sbin/agetty",
        ]);
        assert!(!ok);
        assert_eq!(
            found,
            alloc::vec![
                "/bin/login",
                "/bin/su",
                "/sbin/agetty",
                "/usr/bin/dropbear",
                "/usr/bin/sudo",
                "/usr/sbin/rshd",
                "/usr/sbin/sshd",
                "/usr/sbin/telnetd",
            ]
        );

        let (ok_clean, found_clean) =
            audit_shell_paths(&["/usr/local/bin/mta-inbound", "/bin/sh", "/bin/bash"]);
        assert!(ok_clean);
        assert!(found_clean.is_empty());
    }

    #[test]
    fn audit_proc_net_catches_syslog_otlp_prometheus_elastic_and_ignores_listen_and_https() {
        // 0x0202 = 514, 0x1972 = 6514, 0x10DD = 4317, 0x2382 = 9090, 0x5EA0 = 24224, 0x13B4 = 5044
        let tcp = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:2382 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 100 1
   1: 0A000002:9000 C0A8010A:1972 01 00000000:00000000 00:00000000 00000000     0        0 101 1
   2: 0A000002:9001 C0A8010A:10DD 02 00000000:00000000 00:00000000 00000000     0        0 102 1
   3: 0A000002:9002 C0A8010A:01BB 01 00000000:00000000 00:00000000 00000000     0        0 103 1
";
        let udp = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0A000002:9003 C0A8010A:0202 07 00000000:00000000 00:00000000 00000000     0        0 201 1
   1: 00000000:00000000000000000000000000000000:9004 00000000000000000000000001000000:5EA0 01 00000000:00000000 00:00000000 00000000 0 0 202 1
";
        let (ok, ports) = audit_proc_net_outbound_sockets(&[tcp, udp]);
        assert!(!ok);
        assert_eq!(ports, alloc::vec![514, 4317, 6514, 24224]);

        // Unreadable / empty `/proc/net/*` must fail closed, never pass.
        let (empty_ok, empty_ports) = audit_proc_net_outbound_sockets(&[]);
        assert!(!empty_ok);
        assert!(!empty_ports.is_empty());
    }

    #[test]
    fn audit_proc_net_ignores_inbound_clients_using_ephemeral_ports_matching_telemetry_ports() {
        // Listening on :443 (0x01BB), accepting inbound HTTPS clients whose source ports
        // happen to be 9090 (0x2382), 5044 (0x13B4), and 24224 (0x5EA0).
        let tcp = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:01BB 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 100 1
   1: 44A40593:01BB C0A8010A:2382 01 00000000:00000000 00:00000000 00000000     0        0 101 1
   2: 44A40593:01BB C0A8010B:13B4 01 00000000:00000000 00:00000000 00000000     0        0 102 1
   3: 44A40593:01BB C0A8010C:5EA0 01 00000000:00000000 00:00000000 00:00000000 0        0 103 1
";
        let (ok, ports) = audit_proc_net_outbound_sockets(&[tcp]);
        assert!(
            ok,
            "expected inbound client sockets on :443 to pass, got {ports:?}"
        );
        assert!(ports.is_empty());

        // An outbound connection from an ephemeral local port to remote :9090 is still caught.
        let tcp_with_outbound = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:01BB 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 100 1
   1: 44A40593:B001 C0A8010A:2382 01 00000000:00000000 00:00000000 00000000     0        0 104 1
";
        let (ok2, ports2) = audit_proc_net_outbound_sockets(&[tcp_with_outbound]);
        assert!(!ok2);
        assert_eq!(ports2, alloc::vec![9090]);
    }

    #[cfg(feature = "std")]
    #[test]
    fn unreadable_proc_net_tables_fail_closed() {
        let tables = read_proc_net_tables(&[
            ("/nonexistent/elektrine/proc/net/tcp", true),
            ("/nonexistent/elektrine/proc/net/udp", true),
        ]);
        let refs: Vec<&str> = tables.iter().map(String::as_str).collect();
        let inv = RuntimeInvariants::from_inputs(CLEAN_MOUNTS, CLEAN_MEMINFO, &[], &refs);
        assert!(!inv.zero_unauthorized_outbound_sockets);
        assert!(!inv.all_passed);
        assert!(inv.verify_digest());
    }

    #[test]
    fn verify_digest_rejects_tampered_fields_or_inconsistent_flags() {
        let inv =
            RuntimeInvariants::from_inputs(CLEAN_MOUNTS, CLEAN_MEMINFO, &[], &[CLEAN_PROC_NET]);
        assert!(inv.verify_digest());

        let mut tampered_swap = inv.clone();
        tampered_swap.swap_total_kb = 4096;
        assert!(!tampered_swap.verify_digest());

        let mut tampered_digest = inv.clone();
        tampered_digest.invariants_digest_hex = "0".repeat(64);
        assert!(!tampered_digest.verify_digest());

        let mut forged_flag = RuntimeInvariants::from_inputs(
            "/dev/vda1 / ext4 rw 0 0\n",
            CLEAN_MEMINFO,
            &["/usr/sbin/sshd"],
            &[],
        );
        assert!(!forged_flag.all_passed);
        assert!(forged_flag.verify_digest());

        // Attempting to claim all_passed = true even with recomputed digest must fail consistency check.
        forged_flag.all_passed = true;
        forged_flag.invariants_digest_hex = forged_flag.compute_digest_hex();
        assert!(!forged_flag.verify_digest());
    }

    #[cfg(feature = "std")]
    #[test]
    fn collect_live_runtime_invariants_never_panics_and_verifies_own_digest() {
        let inv = collect_live_runtime_invariants();
        assert_eq!(inv.version, RUNTIME_INVARIANTS_VERSION);
        assert!(inv.verify_digest());
    }

    #[test]
    fn seccomp_sev_snp_derived_key_filter_has_valid_bounds_and_opcodes() {
        let filter = build_sev_snp_derived_key_seccomp_filter(0xC000_003E, 16);
        assert_eq!(filter.len(), 11);
        // Verify x32 ABI bit (0x4000_0000) is rejected with EPERM.
        assert_eq!(filter[4].k, 0x4000_0000);
        assert_eq!(filter[5].k, 0x0005_0001);
        // Verify SNP_GET_DERIVED_KEY constant (0xC020_5301) is matched and rejected with EPERM.
        assert_eq!(filter[8].k, SNP_GET_DERIVED_KEY_IOCTL);
        assert_eq!(filter[9].k, 0x0005_0001); // SECCOMP_RET_ERRNO | EPERM
        assert_eq!(filter[10].k, 0x7FFF_0000); // SECCOMP_RET_ALLOW
    }

    #[test]
    fn parse_uki_mount_status_allowlists_non_secret_fields_only() {
        let sample = "\
forbid_ext4_data=true
raw_vault_dev=/dev/vda1
storage_mode=raw-block-no-ext4
secrets_vault=sealed-raw (sev-snp-vcek-policy-measurement)
raw_migration=migrated-and-verified
network=10-elektrine-disk-01-eth0.network (Address=94.156.77.162/32)
";
        let parsed = parse_uki_mount_status(sample);
        assert_eq!(parsed.len(), 4);
        assert_eq!(
            parsed.get("forbid_ext4_data").map(String::as_str),
            Some("true")
        );
        assert_eq!(
            parsed.get("storage_mode").map(String::as_str),
            Some("raw-block-no-ext4")
        );
        assert_eq!(
            parsed.get("raw_migration").map(String::as_str),
            Some("migrated-and-verified")
        );
        assert!(!parsed.contains_key("raw_vault_dev"));
        assert!(!parsed.contains_key("network"));
    }

    #[test]
    fn parse_uki_mount_status_and_format_canonical_vault_seqs() {
        let sample = "\
storage_mode=raw-block-no-ext4
secrets_seq=4
kt_witness_seq=12
caddy_cache_seq=0
node_apps_state_seq=notanumber
require_smt_disabled=true
";
        let parsed = parse_uki_mount_status(sample);
        assert_eq!(parsed.get("secrets_seq").map(String::as_str), Some("4"));
        assert_eq!(parsed.get("kt_witness_seq").map(String::as_str), Some("12"));
        assert!(!parsed.contains_key("caddy_cache_seq"));
        assert!(!parsed.contains_key("node_apps_state_seq"));
        assert_eq!(
            parsed.get("require_smt_disabled").map(String::as_str),
            Some("true")
        );
        assert_eq!(
            format_canonical_vault_seqs(&parsed).as_deref(),
            Some("kt_witness=12,secrets=4")
        );
    }
}
