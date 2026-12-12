//! Pure-Rust eBPF / XDP DDoS guard for Elektrine Confidential Edge UKIs.
//!
//! Emits a kernel-verifier-compliant `BPF_PROG_TYPE_XDP` bytecode program with
//! strict `data + offset <= data_end` bounds checks on every packet load:
//! - Drops malformed IPv4 headers (`ihl < 20`) and truncated TCP/UDP frames.
//! - Drops TCP NULL, XMAS (`FIN|PSH|URG`), `SYN|FIN`, and `SYN|RST` floods at
//!   NIC driver speed before kernel `sk_buff` allocation.
//! - Enforces public-interface TCP/UDP destination port allowlists (plus
//!   ephemeral return ports `>= 32768` for outbound origin/DNS replies),
//!   dropping unsolicited probes on closed ports (e.g. TCP/22, TCP/18081).
//!
//! Compiles on stable Rust with zero C/clang/libbpf dependencies and attaches
//! via Linux `bpf(2)` + `rtnetlink` when `EDGE_XDP_ENABLED=true`.

pub const XDP_ABORTED: u32 = 0;
pub const XDP_DROP: u32 = 1;
pub const XDP_PASS: u32 = 2;

const BPF_LDX: u8 = 0x01;
const BPF_ALU64: u8 = 0x07;
const BPF_JMP: u8 = 0x05;

const BPF_B: u8 = 0x10;
const BPF_H: u8 = 0x08;
const BPF_W: u8 = 0x00;
const BPF_MEM: u8 = 0x60;

const BPF_K: u8 = 0x00;
const BPF_X: u8 = 0x08;

const BPF_ADD: u8 = 0x00;
const BPF_AND: u8 = 0x50;
const BPF_LSH: u8 = 0x60;
const BPF_MOV: u8 = 0xb0;

const BPF_JA: u8 = 0x00;
const BPF_JEQ: u8 = 0x10;
const BPF_JGT: u8 = 0x20;
const BPF_JGE: u8 = 0x30;
const BPF_JNE: u8 = 0x50;
const BPF_JLT: u8 = 0xa0;
const BPF_EXIT: u8 = 0x90;

const ETH_HLEN: i32 = 14;
const IPV4_MIN_HLEN: i32 = 20;
const IPV6_HLEN: i32 = 40;
const IPV6_EXT_MIN_HLEN: i32 = 8;
const IPV6_MAX_EXT_HEADERS: usize = 4;
const TCP_MIN_HLEN: i32 = 20;
const UDP_HLEN: i32 = 8;

const ETH_P_IP_NET_LE: i32 = 0x0008; // 0x0800 in network byte order loaded as u16 LE
const ETH_P_IPV6_NET_LE: i32 = 0xdd86; // 0x86dd in network byte order loaded as u16 LE

const IPPROTO_HOPOPTS: i32 = 0;
const IPPROTO_TCP: i32 = 6;
const IPPROTO_UDP: i32 = 17;
const IPPROTO_ROUTING: i32 = 43;
const IPPROTO_FRAGMENT: i32 = 44;
const IPPROTO_DSTOPTS: i32 = 60;

const EPHEMERAL_PORT_MIN: u16 = 32768;

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BpfInsn {
    pub code: u8,
    pub regs: u8,
    pub off: i16,
    pub imm: i32,
}

impl BpfInsn {
    pub const fn new(code: u8, dst: u8, src: u8, off: i16, imm: i32) -> Self {
        Self {
            code,
            regs: (dst & 0x0f) | ((src & 0x0f) << 4),
            off,
            imm,
        }
    }

    pub const fn dst(self) -> usize {
        (self.regs & 0x0f) as usize
    }

    pub const fn src(self) -> usize {
        ((self.regs >> 4) & 0x0f) as usize
    }
}

#[derive(Debug, Clone)]
pub struct XdpPolicy {
    pub allow_tcp_ports: Vec<u16>,
    pub allow_udp_ports: Vec<u16>,
    pub allow_ephemeral_replies: bool,
}

impl Default for XdpPolicy {
    fn default() -> Self {
        Self {
            allow_tcp_ports: vec![80, 443],
            allow_udp_ports: vec![443, 51820, 51822, 8444],
            allow_ephemeral_replies: true,
        }
    }
}

impl XdpPolicy {
    /// Appends additional TCP destination ports (e.g. configured `EDGE_TCP_FORWARDS`)
    /// while unconditionally refusing SSH (port 22) and port 0.
    pub fn with_extra_tcp_ports(mut self, ports: impl IntoIterator<Item = u16>) -> Self {
        for port in ports {
            if port != 0 && port != 22 && !self.allow_tcp_ports.contains(&port) {
                self.allow_tcp_ports.push(port);
            }
        }
        self
    }

    /// Appends additional UDP destination ports (e.g. custom MASQUE UDP port)
    /// while refusing port 0.
    pub fn with_extra_udp_ports(mut self, ports: impl IntoIterator<Item = u16>) -> Self {
        for port in ports {
            if port != 0 && !self.allow_udp_ports.contains(&port) {
                self.allow_udp_ports.push(port);
            }
        }
        self
    }
}

struct BpfAssembler {
    insns: Vec<BpfInsn>,
    patches: Vec<(usize, String)>,
    labels: Vec<(String, usize)>,
}

impl BpfAssembler {
    fn new() -> Self {
        Self {
            insns: Vec::with_capacity(256),
            patches: Vec::new(),
            labels: Vec::new(),
        }
    }

    fn emit(&mut self, insn: BpfInsn) {
        self.insns.push(insn);
    }

    fn label(&mut self, name: impl Into<String>) {
        self.labels.push((name.into(), self.insns.len()));
    }

    fn jmp_imm(&mut self, op: u8, dst: u8, imm: i32, target: impl Into<String>) {
        let idx = self.insns.len();
        self.insns.push(BpfInsn::new(BPF_JMP | op | BPF_K, dst, 0, 0, imm));
        self.patches.push((idx, target.into()));
    }

    fn jmp_reg(&mut self, op: u8, dst: u8, src: u8, target: impl Into<String>) {
        let idx = self.insns.len();
        self.insns.push(BpfInsn::new(BPF_JMP | op | BPF_X, dst, src, 0, 0));
        self.patches.push((idx, target.into()));
    }

    fn ja(&mut self, target: impl Into<String>) {
        let idx = self.insns.len();
        self.insns.push(BpfInsn::new(BPF_JMP | BPF_JA, 0, 0, 0, 0));
        self.patches.push((idx, target.into()));
    }

    fn ldx(&mut self, size: u8, dst: u8, src: u8, off: i16) {
        self.emit(BpfInsn::new(BPF_LDX | size | BPF_MEM, dst, src, off, 0));
    }

    fn mov_imm(&mut self, dst: u8, imm: i32) {
        self.emit(BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_K, dst, 0, 0, imm));
    }

    fn mov_reg(&mut self, dst: u8, src: u8) {
        self.emit(BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_X, dst, src, 0, 0));
    }

    fn add_imm(&mut self, dst: u8, imm: i32) {
        self.emit(BpfInsn::new(BPF_ALU64 | BPF_ADD | BPF_K, dst, 0, 0, imm));
    }

    fn add_reg(&mut self, dst: u8, src: u8) {
        self.emit(BpfInsn::new(BPF_ALU64 | BPF_ADD | BPF_X, dst, src, 0, 0));
    }

    fn and_imm(&mut self, dst: u8, imm: i32) {
        self.emit(BpfInsn::new(BPF_ALU64 | BPF_AND | BPF_K, dst, 0, 0, imm));
    }

    fn lsh_imm(&mut self, dst: u8, imm: i32) {
        self.emit(BpfInsn::new(BPF_ALU64 | BPF_LSH | BPF_K, dst, 0, 0, imm));
    }

    fn exit(&mut self) {
        self.emit(BpfInsn::new(BPF_JMP | BPF_EXIT, 0, 0, 0, 0));
    }

    fn finish(mut self) -> Vec<BpfInsn> {
        for (idx, label) in self.patches {
            let target = self
                .labels
                .iter()
                .find(|(n, _)| *n == label)
                .map(|(_, pos)| *pos)
                .expect("missing BPF label");
            let delta = (target as isize) - (idx as isize) - 1;
            self.insns[idx].off = i16::try_from(delta).expect("BPF jump offset overflow");
        }
        self.insns
    }
}

/// Emits a verifier-compliant XDP eBPF bytecode program enforcing `policy`.
pub fn build_xdp_program(policy: &XdpPolicy) -> Vec<BpfInsn> {
    let mut a = BpfAssembler::new();

    // r2 = ctx->data, r3 = ctx->data_end
    a.ldx(BPF_W, 2, 1, 0);
    a.ldx(BPF_W, 3, 1, 4);

    // Bounds check Ethernet header (14 bytes)
    a.mov_reg(4, 2);
    a.add_imm(4, ETH_HLEN);
    a.jmp_reg(BPF_JGT, 4, 3, "pass");

    // r5 = ethertype (raw network-order u16)
    a.ldx(BPF_H, 5, 2, 12);
    a.jmp_imm(BPF_JEQ, 5, ETH_P_IP_NET_LE, "ipv4");
    a.jmp_imm(BPF_JEQ, 5, ETH_P_IPV6_NET_LE, "ipv6");
    a.ja("pass");

    // ---- IPv4 ----
    a.label("ipv4");
    a.mov_reg(4, 2);
    a.add_imm(4, ETH_HLEN + IPV4_MIN_HLEN);
    a.jmp_reg(BPF_JGT, 4, 3, "drop");

    // r7 = ihl bytes = (*(u8 *)(data + 14) & 0x0f) << 2
    a.ldx(BPF_B, 7, 2, ETH_HLEN as i16);
    a.and_imm(7, 0x0f);
    a.lsh_imm(7, 2);
    a.jmp_imm(BPF_JLT, 7, IPV4_MIN_HLEN, "drop");

    // Non-initial IPv4 fragments do not carry L4 headers; pass to kernel stack/nftables
    // rather than inspecting fragment payload bytes as TCP/UDP ports or flags.
    // frag_off is big-endian at offset 20 (ETH_HLEN + 6); fragment offset bits are 0x1fff -> 0xff1f in LE.
    a.ldx(BPF_H, 5, 2, (ETH_HLEN + 6) as i16);
    a.and_imm(5, 0xff1f);
    a.jmp_imm(BPF_JNE, 5, 0, "pass");

    // r6 = proto = *(u8 *)(data + 23)
    a.ldx(BPF_B, 6, 2, (ETH_HLEN + 9) as i16);

    // r8 = l4_ptr = data + 14 + ihl
    a.mov_reg(8, 2);
    a.add_imm(8, ETH_HLEN);
    a.add_reg(8, 7);

    a.jmp_imm(BPF_JEQ, 6, IPPROTO_TCP, "l4_tcp");
    a.jmp_imm(BPF_JEQ, 6, IPPROTO_UDP, "l4_udp");
    a.ja("pass");

    // ---- IPv6 ----
    a.label("ipv6");
    a.mov_reg(4, 2);
    a.add_imm(4, ETH_HLEN + IPV6_HLEN);
    a.jmp_reg(BPF_JGT, 4, 3, "drop");

    // r6 = next_header = *(u8 *)(data + 14 + 6)
    a.ldx(BPF_B, 6, 2, (ETH_HLEN + 6) as i16);

    // r8 = l4_ptr = data + 14 + 40
    a.mov_reg(8, 2);
    a.add_imm(8, ETH_HLEN + IPV6_HLEN);

    // Walk up to 4 IPv6 extension headers (Hop-by-Hop 0, Routing 43, Fragment 44,
    // Destination Options 60) before reading L4 protocol/port so extension headers
    // cannot bypass L4 filtering. Unrolled into a bounded acyclic DAG for kernel
    // eBPF verifier compatibility.
    for step in 0..IPV6_MAX_EXT_HEADERS {
        let step_lbl = format!("ipv6_step_{step}");
        let next_lbl = format!("ipv6_step_{}", step + 1);
        let frag_lbl = format!("ipv6_frag_{step}");
        let ext_lbl = format!("ipv6_ext_{step}");

        a.label(step_lbl);
        a.jmp_imm(BPF_JEQ, 6, IPPROTO_TCP, "l4_tcp");
        a.jmp_imm(BPF_JEQ, 6, IPPROTO_UDP, "l4_udp");
        a.jmp_imm(BPF_JEQ, 6, IPPROTO_FRAGMENT, frag_lbl.clone());
        a.jmp_imm(BPF_JEQ, 6, IPPROTO_HOPOPTS, ext_lbl.clone());
        a.jmp_imm(BPF_JEQ, 6, IPPROTO_ROUTING, ext_lbl.clone());
        a.jmp_imm(BPF_JEQ, 6, IPPROTO_DSTOPTS, ext_lbl.clone());
        a.ja("pass");

        // Fragment header (44): fixed 8-byte header. Drop non-initial fragments
        // (fragment offset != 0) so attackers cannot bypass port filtering.
        a.label(frag_lbl);
        a.mov_reg(4, 8);
        a.add_imm(4, IPV6_EXT_MIN_HLEN);
        a.jmp_reg(BPF_JGT, 4, 3, "drop");
        a.ldx(BPF_B, 5, 8, 2);
        a.jmp_imm(BPF_JNE, 5, 0, "drop");
        a.ldx(BPF_B, 5, 8, 3);
        a.and_imm(5, 0xf8);
        a.jmp_imm(BPF_JNE, 5, 0, "drop");
        a.ldx(BPF_B, 6, 8, 0);
        a.add_imm(8, IPV6_EXT_MIN_HLEN);
        a.ja(next_lbl);

        // Hop-by-Hop (0), Routing (43), Destination Options (60):
        // length in bytes = (hdr_ext_len << 3) + 8 (range 8..=2048).
        a.label(ext_lbl);
        a.mov_reg(4, 8);
        a.add_imm(4, IPV6_EXT_MIN_HLEN);
        a.jmp_reg(BPF_JGT, 4, 3, "drop");
        a.ldx(BPF_B, 6, 8, 0);
        a.ldx(BPF_B, 7, 8, 1);
        a.lsh_imm(7, 3);
        a.add_imm(7, IPV6_EXT_MIN_HLEN);
        a.add_reg(8, 7);
        a.jmp_reg(BPF_JGT, 8, 3, "drop");
    }

    a.label(format!("ipv6_step_{IPV6_MAX_EXT_HEADERS}"));
    a.jmp_imm(BPF_JEQ, 6, IPPROTO_TCP, "l4_tcp");
    a.jmp_imm(BPF_JEQ, 6, IPPROTO_UDP, "l4_udp");
    // Refuse excessive (>4) IPv6 extension header chains used to evade L4 filtering.
    a.jmp_imm(BPF_JEQ, 6, IPPROTO_HOPOPTS, "drop");
    a.jmp_imm(BPF_JEQ, 6, IPPROTO_ROUTING, "drop");
    a.jmp_imm(BPF_JEQ, 6, IPPROTO_FRAGMENT, "drop");
    a.jmp_imm(BPF_JEQ, 6, IPPROTO_DSTOPTS, "drop");
    a.ja("pass");

    // ---- TCP (r8 = l4_ptr) ----
    a.label("l4_tcp");
    a.mov_reg(4, 8);
    a.add_imm(4, TCP_MIN_HLEN);
    a.jmp_reg(BPF_JGT, 4, 3, "drop");

    // Malformed TCP flag drops: r9 = flags = *(u8 *)(l4 + 13)
    a.ldx(BPF_B, 9, 8, 13);
    // NULL scan (flags == 0)
    a.jmp_imm(BPF_JEQ, 9, 0, "drop");
    // SYN+FIN (0x03)
    a.mov_reg(5, 9);
    a.and_imm(5, 0x03);
    a.jmp_imm(BPF_JEQ, 5, 0x03, "drop");
    // SYN+RST (0x06)
    a.mov_reg(5, 9);
    a.and_imm(5, 0x06);
    a.jmp_imm(BPF_JEQ, 5, 0x06, "drop");
    // XMAS (FIN|PSH|URG = 0x29)
    a.mov_reg(5, 9);
    a.and_imm(5, 0x29);
    a.jmp_imm(BPF_JEQ, 5, 0x29, "drop");

    // Dest port check: r5 = *(u16 *)(l4 + 2) in network order -> convert to host u16
    // r7 = high byte *(u8 *)(l4 + 2) << 8 | *(u8 *)(l4 + 3)
    a.ldx(BPF_B, 7, 8, 2);
    a.lsh_imm(7, 8);
    a.ldx(BPF_B, 5, 8, 3);
    a.add_reg(7, 5);

    for &port in &policy.allow_tcp_ports {
        a.jmp_imm(BPF_JEQ, 7, i32::from(port), "pass");
    }
    if policy.allow_ephemeral_replies {
        a.jmp_imm(BPF_JGE, 7, i32::from(EPHEMERAL_PORT_MIN), "pass");
    }
    a.ja("drop");

    // ---- UDP (r8 = l4_ptr) ----
    a.label("l4_udp");
    a.mov_reg(4, 8);
    a.add_imm(4, UDP_HLEN);
    a.jmp_reg(BPF_JGT, 4, 3, "drop");

    a.ldx(BPF_B, 7, 8, 2);
    a.lsh_imm(7, 8);
    a.ldx(BPF_B, 5, 8, 3);
    a.add_reg(7, 5);

    for &port in &policy.allow_udp_ports {
        a.jmp_imm(BPF_JEQ, 7, i32::from(port), "pass");
    }
    if policy.allow_ephemeral_replies {
        a.jmp_imm(BPF_JGE, 7, i32::from(EPHEMERAL_PORT_MIN), "pass");
    }
    a.ja("drop");

    // ---- Verdicts ----
    a.label("drop");
    a.mov_imm(0, XDP_DROP as i32);
    a.exit();

    a.label("pass");
    a.mov_imm(0, XDP_PASS as i32);
    a.exit();

    a.finish()
}

/// Bounds-checked userspace eBPF VM evaluator for deterministic verification
/// and unit testing of the exact generated `BpfInsn` bytecode.
pub fn evaluate_packet(insns: &[BpfInsn], packet: &[u8]) -> Result<u32, String> {
    const CTX_BASE: u64 = 0x1000_0000;
    const PKT_BASE: u64 = 0x2000_0000;
    let pkt_end = PKT_BASE + (packet.len() as u64);

    let mut regs = [0u64; 11];
    regs[1] = CTX_BASE;

    let mut pc: usize = 0;
    let mut steps: usize = 0;

    while pc < insns.len() {
        steps += 1;
        if steps > 4096 {
            return Err("BPF verifier cycle limit exceeded".to_string());
        }
        let insn = insns[pc];
        let dst = insn.dst();
        let src = insn.src();
        pc += 1;

        match insn.code {
            // LDX MEM (W, H, B)
            c if (c & 0x07) == BPF_LDX && (c & 0xe0) == BPF_MEM => {
                let addr = regs[src].wrapping_add(insn.off as i64 as u64);
                let size = c & 0x18;
                if (CTX_BASE..CTX_BASE + 16).contains(&addr) {
                    let off = (addr - CTX_BASE) as usize;
                    regs[dst] = match (size, off) {
                        (BPF_W, 0) => PKT_BASE,
                        (BPF_W, 4) => pkt_end,
                        _ => return Err(format!("invalid xdp_md read off={off}")),
                    };
                } else if addr >= PKT_BASE {
                    let off = (addr - PKT_BASE) as usize;
                    let width = match size {
                        BPF_B => 1,
                        BPF_H => 2,
                        BPF_W => 4,
                        _ => return Err(format!("unsupported LDX size {size:#x}")),
                    };
                    if off.checked_add(width).is_none_or(|end| end > packet.len()) {
                        return Err(format!(
                            "out-of-bounds packet read at off={off} width={width} len={}",
                            packet.len()
                        ));
                    }
                    regs[dst] = match width {
                        1 => u64::from(packet[off]),
                        2 => u64::from(u16::from_le_bytes([packet[off], packet[off + 1]])),
                        4 => u64::from(u32::from_le_bytes([
                            packet[off],
                            packet[off + 1],
                            packet[off + 2],
                            packet[off + 3],
                        ])),
                        _ => unreachable!(),
                    };
                } else {
                    return Err(format!("invalid pointer dereference {addr:#x}"));
                }
            }
            // ALU64
            c if (c & 0x07) == BPF_ALU64 => {
                let rhs = if (c & 0x08) == BPF_X {
                    regs[src]
                } else {
                    insn.imm as i64 as u64
                };
                match c & 0xf0 {
                    BPF_MOV => regs[dst] = rhs,
                    BPF_ADD => regs[dst] = regs[dst].wrapping_add(rhs),
                    BPF_AND => regs[dst] &= rhs,
                    BPF_LSH => regs[dst] = regs[dst].wrapping_shl((rhs & 63) as u32),
                    op => return Err(format!("unsupported ALU64 op {op:#x}")),
                }
            }
            // JMP
            c if (c & 0x07) == BPF_JMP => {
                let op = c & 0xf0;
                if op == BPF_EXIT {
                    return Ok(regs[0] as u32);
                }
                if op == BPF_JA {
                    pc = ((pc as isize) + (insn.off as isize)) as usize;
                    continue;
                }
                let rhs = if (c & 0x08) == BPF_X {
                    regs[src]
                } else {
                    insn.imm as i64 as u64
                };
                let lhs = regs[dst];
                let taken = match op {
                    BPF_JEQ => lhs == rhs,
                    BPF_JNE => lhs != rhs,
                    BPF_JGT => lhs > rhs,
                    BPF_JGE => lhs >= rhs,
                    BPF_JLT => lhs < rhs,
                    _ => return Err(format!("unsupported JMP op {op:#x}")),
                };
                if taken {
                    pc = ((pc as isize) + (insn.off as isize)) as usize;
                }
            }
            other => return Err(format!("unsupported BPF opcode {other:#x}")),
        }
    }

    Err("BPF program terminated without EXIT".to_string())
}

/// Attempts to load and attach the XDP DDoS guard onto `interface` on Linux.
/// Returns `Ok(prog_fd)` on success or a descriptive `Err` (caller falls back
/// cleanly to `nftables` on unprivileged or non-Linux hosts).
pub fn try_attach_xdp(interface: &str, policy: &XdpPolicy) -> Result<i32, String> {
    try_attach_xdp_with_mode(interface, policy).map(|(fd, _)| fd)
}

/// Attempts to load and attach the XDP DDoS guard onto `interface` on Linux,
/// trying native driver mode (`XDP_FLAGS_DRV_MODE`) first and falling back to
/// generic SKB mode (`XDP_FLAGS_SKB_MODE`) if the NIC driver lacks native XDP.
/// Returns `Ok((prog_fd, mode))` where `mode` is `"drv"` or `"skb"`.
#[cfg(target_os = "linux")]
pub fn try_attach_xdp_with_mode(
    interface: &str,
    policy: &XdpPolicy,
) -> Result<(i32, &'static str), String> {
    use std::ffi::CString;

    let insns = build_xdp_program(policy);
    let license = CString::new("Apache-2.0").expect("valid cstr");

    #[repr(C)]
    struct BpfAttrProgLoad {
        prog_type: u32,
        insn_cnt: u32,
        insns: u64,
        license: u64,
        log_level: u32,
        log_size: u32,
        log_buf: u64,
        kern_version: u32,
        prog_flags: u32,
        prog_name: [u8; 16],
        prog_ifindex: u32,
        expected_attach_type: u32,
        _pad: [u64; 8],
    }

    let mut log_buf = vec![0u8; 8192];
    let mut name = [0u8; 16];
    let src_name = b"elektrine_xdp";
    name[..src_name.len()].copy_from_slice(src_name);

    let attr = BpfAttrProgLoad {
        prog_type: 6, // BPF_PROG_TYPE_XDP
        insn_cnt: insns.len() as u32,
        insns: insns.as_ptr() as u64,
        license: license.as_ptr() as u64,
        log_level: 1,
        log_size: log_buf.len() as u32,
        log_buf: log_buf.as_mut_ptr() as u64,
        kern_version: 0,
        prog_flags: 0,
        prog_name: name,
        prog_ifindex: 0,
        expected_attach_type: 0,
        _pad: [0u64; 8],
    };

    const BPF_PROG_LOAD: libc::c_long = 5;
    // SAFETY: `attr` is a valid repr(C) struct matching Linux `union bpf_attr` for BPF_PROG_LOAD,
    // and `insns`, `license`, and `log_buf` stay alive across the syscall.
    let prog_fd = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            BPF_PROG_LOAD,
            &attr as *const BpfAttrProgLoad,
            std::mem::size_of::<BpfAttrProgLoad>(),
        )
    } as i32;

    if prog_fd < 0 {
        let err = std::io::Error::last_os_error();
        let vlog = String::from_utf8_lossy(&log_buf)
            .trim_end_matches('\0')
            .to_string();
        return Err(format!("bpf(BPF_PROG_LOAD) failed: {err} ({vlog})"));
    }

    let if_cstr = CString::new(interface).map_err(|_| "invalid interface name".to_string())?;
    // SAFETY: `if_cstr` is a valid NUL-terminated string.
    let ifindex = unsafe { libc::if_nametoindex(if_cstr.as_ptr()) };
    if ifindex == 0 {
        // SAFETY: closing our owned BPF fd on error.
        unsafe { libc::close(prog_fd) };
        return Err(format!("interface {interface} not found"));
    }

    // Attach via rtnetlink RTM_SETLINK (IFLA_XDP_FD), trying DRV then SKB mode.
    match attach_xdp_netlink(ifindex as i32, prog_fd) {
        Ok(mode) => Ok((prog_fd, mode)),
        Err(e) => {
            // SAFETY: closing our owned BPF fd on error.
            unsafe { libc::close(prog_fd) };
            Err(e)
        }
    }
}

#[cfg(target_os = "linux")]
fn attach_xdp_netlink(ifindex: i32, prog_fd: i32) -> Result<&'static str, String> {
    const XDP_FLAGS_SKB_MODE: u32 = 1 << 1;
    const XDP_FLAGS_DRV_MODE: u32 = 1 << 2;

    match attach_xdp_netlink_with_flags(ifindex, prog_fd, XDP_FLAGS_DRV_MODE) {
        Ok(()) => Ok("drv"),
        Err(drv_err) => match attach_xdp_netlink_with_flags(ifindex, prog_fd, XDP_FLAGS_SKB_MODE) {
            Ok(()) => Ok("skb"),
            Err(skb_err) => Err(format!(
                "DRV attach failed ({drv_err}); SKB fallback failed ({skb_err})"
            )),
        },
    }
}

#[cfg(target_os = "linux")]
fn attach_xdp_netlink_with_flags(ifindex: i32, prog_fd: i32, xdp_flags: u32) -> Result<(), String> {
    const RTM_SETLINK: u16 = 19;
    const NLM_F_REQUEST: u16 = 1;
    const NLM_F_ACK: u16 = 4;
    const IFLA_XDP: u16 = 43;
    const IFLA_XDP_FD: u16 = 1;
    const IFLA_XDP_FLAGS: u16 = 3;
    const NLA_F_NESTED: u16 = 1 << 15;

    // SAFETY: opening a standard NETLINK_ROUTE socket.
    let sock = unsafe { libc::socket(libc::AF_NETLINK, libc::SOCK_RAW | libc::SOCK_CLOEXEC, libc::NETLINK_ROUTE) };
    if sock < 0 {
        return Err(format!("netlink socket failed: {}", std::io::Error::last_os_error()));
    }

    let mut msg = vec![0u8; 64];
    // nlmsghdr (16) + ifinfomsg (16) + IFLA_XDP nested (4 + 8 + 8 = 20) = 52 bytes
    let total_len: u32 = 52;
    msg[0..4].copy_from_slice(&total_len.to_ne_bytes());
    msg[4..6].copy_from_slice(&RTM_SETLINK.to_ne_bytes());
    msg[6..8].copy_from_slice(&(NLM_F_REQUEST | NLM_F_ACK).to_ne_bytes());
    msg[8..12].copy_from_slice(&1u32.to_ne_bytes()); // seq
    // ifinfomsg: ifi_index at offset 16 + 4 = 20
    msg[20..24].copy_from_slice(&ifindex.to_ne_bytes());
    // Nested IFLA_XDP at offset 32 (len = 20)
    msg[32..34].copy_from_slice(&20u16.to_ne_bytes());
    msg[34..36].copy_from_slice(&(IFLA_XDP | NLA_F_NESTED).to_ne_bytes());
    // IFLA_XDP_FD at offset 36 (len = 8)
    msg[36..38].copy_from_slice(&8u16.to_ne_bytes());
    msg[38..40].copy_from_slice(&IFLA_XDP_FD.to_ne_bytes());
    msg[40..44].copy_from_slice(&prog_fd.to_ne_bytes());
    // IFLA_XDP_FLAGS at offset 44 (len = 8)
    msg[44..46].copy_from_slice(&8u16.to_ne_bytes());
    msg[46..48].copy_from_slice(&IFLA_XDP_FLAGS.to_ne_bytes());
    msg[48..52].copy_from_slice(&xdp_flags.to_ne_bytes());

    let mut sa: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    sa.nl_family = libc::AF_NETLINK as u16;

    // SAFETY: sending well-formed netlink message to kernel (nl_pid = 0).
    let sent = unsafe {
        libc::sendto(
            sock,
            msg.as_ptr().cast(),
            total_len as usize,
            0,
            (&sa as *const libc::sockaddr_nl).cast(),
            std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
        )
    };
    let mut ack = [0u8; 256];
    let recvd = if sent == total_len as isize {
        // SAFETY: reading netlink NLMSG_ERROR ack into stack buffer.
        unsafe { libc::recv(sock, ack.as_mut_ptr().cast(), ack.len(), 0) }
    } else {
        -1
    };
    // SAFETY: closing owned netlink socket.
    unsafe { libc::close(sock) };

    if sent != total_len as isize || recvd < 20 {
        return Err("netlink RTM_SETLINK IFLA_XDP failed".to_string());
    }
    let nl_err = i32::from_ne_bytes([ack[16], ack[17], ack[18], ack[19]]);
    if nl_err != 0 {
        return Err(format!("netlink IFLA_XDP rejected with errno {}", -nl_err));
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub fn try_attach_xdp_with_mode(
    _interface: &str,
    policy: &XdpPolicy,
) -> Result<(i32, &'static str), String> {
    let _ = build_xdp_program(policy);
    Err("XDP kernel attach is only available on Linux".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_ipv4_tcp_frame(dst_port: u16, tcp_flags: u8) -> Vec<u8> {
        let mut frame = vec![0u8; 14 + 20 + 20];
        // Ethertype 0x0800
        frame[12] = 0x08;
        frame[13] = 0x00;
        // IPv4 ver=4, ihl=5 (20 bytes)
        frame[14] = 0x45;
        frame[23] = 6; // TCP
        // TCP dst port
        frame[34 + 2] = (dst_port >> 8) as u8;
        frame[34 + 3] = (dst_port & 0xff) as u8;
        // TCP flags
        frame[34 + 13] = tcp_flags;
        frame
    }

    fn build_ipv4_udp_frame(dst_port: u16) -> Vec<u8> {
        let mut frame = vec![0u8; 14 + 20 + 8];
        frame[12] = 0x08;
        frame[13] = 0x00;
        frame[14] = 0x45;
        frame[23] = 17; // UDP
        frame[34 + 2] = (dst_port >> 8) as u8;
        frame[34 + 3] = (dst_port & 0xff) as u8;
        frame
    }

    fn build_ipv6_tcp_frame(dst_port: u16, tcp_flags: u8) -> Vec<u8> {
        let mut frame = vec![0u8; 14 + 40 + 20];
        frame[12] = 0x86;
        frame[13] = 0xdd;
        frame[14] = 0x60; // IPv6
        frame[14 + 6] = 6; // Next Header = TCP
        frame[54 + 2] = (dst_port >> 8) as u8;
        frame[54 + 3] = (dst_port & 0xff) as u8;
        frame[54 + 13] = tcp_flags;
        frame
    }

    fn build_ipv6_with_ext_headers(
        ext_headers: &[(u8, Vec<u8>)],
        l4_proto: u8,
        l4_payload: &[u8],
    ) -> Vec<u8> {
        let mut frame = vec![0u8; 14 + 40];
        frame[12] = 0x86;
        frame[13] = 0xdd;
        frame[14] = 0x60; // IPv6
        frame[14 + 6] = ext_headers.first().map(|(p, _)| *p).unwrap_or(l4_proto);

        for (idx, (_proto, body)) in ext_headers.iter().enumerate() {
            let next_hdr = ext_headers
                .get(idx + 1)
                .map(|(p, _)| *p)
                .unwrap_or(l4_proto);
            let mut ext = body.clone();
            if !ext.is_empty() {
                ext[0] = next_hdr;
            }
            frame.extend_from_slice(&ext);
        }
        frame.extend_from_slice(l4_payload);
        frame
    }

    fn tcp_header(dst_port: u16, tcp_flags: u8) -> Vec<u8> {
        let mut hdr = vec![0u8; 20];
        hdr[2] = (dst_port >> 8) as u8;
        hdr[3] = (dst_port & 0xff) as u8;
        hdr[13] = tcp_flags;
        hdr
    }

    fn udp_header(dst_port: u16) -> Vec<u8> {
        let mut hdr = vec![0u8; 8];
        hdr[2] = (dst_port >> 8) as u8;
        hdr[3] = (dst_port & 0xff) as u8;
        hdr
    }

    #[test]
    fn xdp_ebpf_program_passes_legitimate_traffic_and_drops_floods_and_closed_ports() {
        let prog = build_xdp_program(&XdpPolicy::default());
        assert!(prog.len() < 256, "compact BPF program: {} insns", prog.len());

        // Allowed TCP 443 / 80 + ephemeral return traffic (SYN=0x02, ACK=0x10)
        assert_eq!(evaluate_packet(&prog, &build_ipv4_tcp_frame(443, 0x02)).unwrap(), XDP_PASS);
        assert_eq!(evaluate_packet(&prog, &build_ipv4_tcp_frame(80, 0x02)).unwrap(), XDP_PASS);
        assert_eq!(evaluate_packet(&prog, &build_ipv4_tcp_frame(49152, 0x10)).unwrap(), XDP_PASS);
        assert_eq!(evaluate_packet(&prog, &build_ipv6_tcp_frame(443, 0x02)).unwrap(), XDP_PASS);

        // Allowed UDP 443 (HTTP/3 QUIC), 51820/51822 (WireGuard/PQ-PSK), 8444 (MASQUE), ephemeral replies
        assert_eq!(evaluate_packet(&prog, &build_ipv4_udp_frame(443)).unwrap(), XDP_PASS);
        assert_eq!(evaluate_packet(&prog, &build_ipv4_udp_frame(51820)).unwrap(), XDP_PASS);
        assert_eq!(evaluate_packet(&prog, &build_ipv4_udp_frame(51822)).unwrap(), XDP_PASS);
        assert_eq!(evaluate_packet(&prog, &build_ipv4_udp_frame(8444)).unwrap(), XDP_PASS);
        assert_eq!(evaluate_packet(&prog, &build_ipv4_udp_frame(53000)).unwrap(), XDP_PASS);

        // Blocked ports on public NIC (SSH 22, Monarch 18081, Redis 6379, DNS UDP 53)
        assert_eq!(evaluate_packet(&prog, &build_ipv4_tcp_frame(22, 0x02)).unwrap(), XDP_DROP);
        assert_eq!(evaluate_packet(&prog, &build_ipv4_tcp_frame(18081, 0x02)).unwrap(), XDP_DROP);
        assert_eq!(evaluate_packet(&prog, &build_ipv6_tcp_frame(22, 0x02)).unwrap(), XDP_DROP);
        assert_eq!(evaluate_packet(&prog, &build_ipv4_udp_frame(53)).unwrap(), XDP_DROP);

        // Malformed TCP flag attacks (NULL, SYN+FIN, SYN+RST, XMAS) even on port 443!
        assert_eq!(evaluate_packet(&prog, &build_ipv4_tcp_frame(443, 0x00)).unwrap(), XDP_DROP);
        assert_eq!(evaluate_packet(&prog, &build_ipv4_tcp_frame(443, 0x03)).unwrap(), XDP_DROP);
        assert_eq!(evaluate_packet(&prog, &build_ipv4_tcp_frame(443, 0x06)).unwrap(), XDP_DROP);
        assert_eq!(evaluate_packet(&prog, &build_ipv4_tcp_frame(443, 0x29)).unwrap(), XDP_DROP);
        assert_eq!(evaluate_packet(&prog, &build_ipv6_tcp_frame(443, 0x29)).unwrap(), XDP_DROP);

        // Truncated IPv4/TCP frames never trigger out-of-bounds reads
        assert_eq!(evaluate_packet(&prog, &[0u8; 10]).unwrap(), XDP_PASS);
        assert_eq!(evaluate_packet(&prog, &build_ipv4_tcp_frame(443, 0x02)[..30]).unwrap(), XDP_DROP);
        assert_eq!(evaluate_packet(&prog, &build_ipv4_tcp_frame(443, 0x02)[..40]).unwrap(), XDP_DROP);

        // ARP (non-IPv4/IPv6) passes cleanly
        let mut arp = vec![0u8; 42];
        arp[12] = 0x08;
        arp[13] = 0x06;
        assert_eq!(evaluate_packet(&prog, &arp).unwrap(), XDP_PASS);
    }

    #[test]
    fn xdp_policy_accepts_configured_tcp_forwards_while_never_allowing_ssh() {
        let policy = XdpPolicy::default()
            .with_extra_tcp_ports([587, 993, 6697, 22, 0])
            .with_extra_udp_ports([9444, 0]);
        let prog = build_xdp_program(&policy);

        assert_eq!(evaluate_packet(&prog, &build_ipv4_tcp_frame(587, 0x02)).unwrap(), XDP_PASS);
        assert_eq!(evaluate_packet(&prog, &build_ipv4_tcp_frame(993, 0x02)).unwrap(), XDP_PASS);
        assert_eq!(evaluate_packet(&prog, &build_ipv6_tcp_frame(6697, 0x02)).unwrap(), XDP_PASS);
        assert_eq!(evaluate_packet(&prog, &build_ipv4_udp_frame(9444)).unwrap(), XDP_PASS);
        // Port 22 must remain blocked even if passed to with_extra_tcp_ports
        assert_eq!(evaluate_packet(&prog, &build_ipv4_tcp_frame(22, 0x02)).unwrap(), XDP_DROP);
        assert_eq!(evaluate_packet(&prog, &build_ipv4_tcp_frame(6379, 0x02)).unwrap(), XDP_DROP);
    }

    #[test]
    fn xdp_walks_ipv6_extension_headers_and_prevents_l4_filter_bypass() {
        let prog = build_xdp_program(&XdpPolicy::default());

        // Hop-by-Hop (0, len=1 -> 16 bytes) + Routing (43, len=0 -> 8 bytes)
        // + Destination Options (60, len=2 -> 24 bytes) + Fragment (44, 8 bytes, offset 0)
        let mut hbh = vec![0u8; 16];
        hbh[1] = 1; // (1 + 1) * 8 = 16 bytes
        let routing = vec![0u8; 8]; // hdr_ext_len = 0 -> 8 bytes
        let mut dst_opts = vec![0u8; 24];
        dst_opts[1] = 2; // (2 + 1) * 8 = 24 bytes
        let frag_initial = vec![0u8; 8]; // offset = 0

        let chain4 = vec![
            (0u8, hbh.clone()),
            (43u8, routing.clone()),
            (60u8, dst_opts.clone()),
            (44u8, frag_initial.clone()),
        ];

        // Blocked TCP/22 behind 4 chained IPv6 extension headers MUST be dropped!
        let ssh_evasion = build_ipv6_with_ext_headers(&chain4, 6, &tcp_header(22, 0x02));
        assert_eq!(evaluate_packet(&prog, &ssh_evasion).unwrap(), XDP_DROP);

        // XMAS attack on TCP/443 behind Hop-by-Hop MUST be dropped!
        let xmas_evasion = build_ipv6_with_ext_headers(&[(0u8, hbh.clone())], 6, &tcp_header(443, 0x29));
        assert_eq!(evaluate_packet(&prog, &xmas_evasion).unwrap(), XDP_DROP);

        // Legitimate TCP/443 behind 4 chained extension headers passes!
        let ok_tcp = build_ipv6_with_ext_headers(&chain4, 6, &tcp_header(443, 0x02));
        assert_eq!(evaluate_packet(&prog, &ok_tcp).unwrap(), XDP_PASS);

        // Blocked UDP/53 behind Destination Options dropped; allowed UDP/8444 passes!
        let bad_udp = build_ipv6_with_ext_headers(&[(60u8, dst_opts.clone())], 17, &udp_header(53));
        assert_eq!(evaluate_packet(&prog, &bad_udp).unwrap(), XDP_DROP);
        let ok_udp = build_ipv6_with_ext_headers(&[(60u8, dst_opts.clone())], 17, &udp_header(8444));
        assert_eq!(evaluate_packet(&prog, &ok_udp).unwrap(), XDP_PASS);

        // >4 chained extension headers dropped to prevent L4 evasion!
        let chain5 = vec![
            (0u8, vec![0u8; 8]),
            (43u8, vec![0u8; 8]),
            (60u8, vec![0u8; 8]),
            (60u8, vec![0u8; 8]),
            (44u8, vec![0u8; 8]),
        ];
        let over_chain = build_ipv6_with_ext_headers(&chain5, 6, &tcp_header(443, 0x02));
        assert_eq!(evaluate_packet(&prog, &over_chain).unwrap(), XDP_DROP);

        // Non-initial IPv6 fragment (offset != 0) dropped!
        let mut frag_non_zero = vec![0u8; 8];
        frag_non_zero[3] = 0x08; // fragment offset = 1 (8 bytes)
        let non_initial = build_ipv6_with_ext_headers(&[(44u8, frag_non_zero)], 6, &tcp_header(443, 0x02));
        assert_eq!(evaluate_packet(&prog, &non_initial).unwrap(), XDP_DROP);

        // Truncated extension header claiming more bytes than packet length drops cleanly without OOB!
        let mut truncated_ext = vec![0u8; 8];
        truncated_ext[1] = 10; // claims 88 bytes, only 8 + 20 present
        let trunc_pkt = build_ipv6_with_ext_headers(&[(0u8, truncated_ext)], 6, &tcp_header(443, 0x02));
        assert_eq!(evaluate_packet(&prog, &trunc_pkt).unwrap(), XDP_DROP);

        // Hop-by-Hop -> ICMPv6 (58) passes cleanly (e.g. MLD router alert)
        let icmpv6 = build_ipv6_with_ext_headers(&[(0u8, vec![0u8; 8])], 58, &[0u8; 8]);
        assert_eq!(evaluate_packet(&prog, &icmpv6).unwrap(), XDP_PASS);
    }
}
