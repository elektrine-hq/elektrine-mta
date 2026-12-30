use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use data_encoding::{HEXLOWER, HEXLOWER_PERMISSIVE};
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

pub const ATOMINE_COOKIE_NAME: &str = "_elektrine_edge_pow";
pub const ATOMINE_VERIFY_PATH: &str = "/__atomine_edge/verify";
pub const ATOMINE_CHALLENGE_TTL_SECS: u64 = 300;
pub const ATOMINE_CLEARANCE_TTL_SECS: u64 = 86_400;
pub const ATOMINE_ARGON2_M_KIB: u32 = 256;
pub const ATOMINE_ARGON2_T_COST: u32 = 1;
pub const ATOMINE_ARGON2_P_COST: u32 = 1;
pub const ATOMINE_DEFAULT_ARGON2_DIFFICULTY: u8 = 8;
const MAX_SPENT_CHALLENGES: usize = 65_536;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SolvedGateMode {
    Pow,
    Captcha,
    Both,
}

impl SolvedGateMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pow => "pow",
            Self::Captcha => "captcha",
            Self::Both => "both",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "pow" => Some(Self::Pow),
            "captcha" => Some(Self::Captcha),
            "both" => Some(Self::Both),
            _ => None,
        }
    }

    pub fn satisfies(self, required: Option<crate::rules::AtomineGateMode>) -> bool {
        match required {
            None | Some(crate::rules::AtomineGateMode::Pow) => {
                matches!(self, Self::Pow | Self::Both)
            }
            Some(crate::rules::AtomineGateMode::Captcha) => {
                matches!(self, Self::Captcha | Self::Both)
            }
            Some(crate::rules::AtomineGateMode::Both) => matches!(self, Self::Both),
        }
    }
}

#[derive(Debug, Clone)]
pub struct VerifiedPowPreflight {
    pub algo: PowAlgorithm,
    pub difficulty: u8,
    pub exp: u64,
    pub token_id: String,
    pub challenge: String,
}

#[derive(Debug, Clone)]
pub struct VerifiedCaptcha {
    pub require_pow: bool,
    pub exp: u64,
    pub token_id: String,
}

#[derive(Debug, Default)]
struct SpentChallengeInner {
    entries: HashMap<[u8; 16], u64>,
    order: VecDeque<([u8; 16], u64)>,
}

impl SpentChallengeInner {
    fn digest_id(token_id: &str) -> [u8; 16] {
        let full: [u8; 32] = Sha256::digest(token_id.as_bytes()).into();
        let mut out = [0u8; 16];
        out.copy_from_slice(&full[..16]);
        out
    }

    fn prune(&mut self, now_secs: u64) {
        while let Some(&(front_key, front_exp)) = self.order.front() {
            if front_exp < now_secs {
                self.order.pop_front();
                if self.entries.get(&front_key).copied() == Some(front_exp) {
                    self.entries.remove(&front_key);
                }
            } else {
                break;
            }
        }
        while self.entries.len() >= MAX_SPENT_CHALLENGES {
            let Some((evict_key, evict_exp)) = self.order.pop_front() else {
                self.entries.clear();
                break;
            };
            if self.entries.get(&evict_key).copied() == Some(evict_exp) {
                self.entries.remove(&evict_key);
            }
        }
    }

    fn is_spent(&mut self, token_id: &str, now_secs: u64) -> bool {
        let key = Self::digest_id(token_id);
        match self.entries.get(&key).copied() {
            Some(exp) if exp >= now_secs => true,
            Some(_) => {
                self.entries.remove(&key);
                false
            }
            None => false,
        }
    }

    fn mark_spent(&mut self, token_id: &str, exp_secs: u64, now_secs: u64) -> bool {
        let key = Self::digest_id(token_id);
        if let Some(existing_exp) = self.entries.get(&key).copied() {
            if existing_exp >= now_secs {
                return false;
            }
            self.entries.remove(&key);
        }
        self.prune(now_secs);
        let bounded_exp = exp_secs.min(now_secs.saturating_add(ATOMINE_CHALLENGE_TTL_SECS + 60));
        self.entries.insert(key, bounded_exp);
        self.order.push_back((key, bounded_exp));
        true
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PowAlgorithm {
    #[default]
    Sha256,
    Argon2id,
}

impl PowAlgorithm {
    pub fn from_str_lossy(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "argon2id" => Self::Argon2id,
            _ => Self::Sha256,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Sha256 => "sha256",
            Self::Argon2id => "argon2id",
        }
    }

    pub const fn max_difficulty(self) -> u8 {
        match self {
            Self::Sha256 => 26,
            Self::Argon2id => 16,
        }
    }
}

/// Static inline theme boot script rendered by the edge Atomine Gate page.
/// Keep in sync with `ElektrineWeb.AtomineGate.inline_scripts/0` so the signed
/// frontend manifest allowlists its SHA-256 hash for the Nerve extension.
pub const EDGE_THEME_SCRIPT: &str = r#"(() => {
  try {
    const root = document.documentElement;
    const system = window.matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark";
    const saved = window.localStorage.getItem("elektrine:theme");
    root.dataset.theme = ["light", "dark"].includes(saved) ? saved : system;
  } catch (_e) {
    document.documentElement.dataset.theme = "dark";
  }
})();"#;

/// Static inline SHA-256 and RFC 9106 Argon2id proof-of-work solver script
/// rendered by the edge Atomine Gate page. Keep in sync with
/// `ElektrineWeb.AtomineGate.inline_scripts/0` so the signed frontend manifest
/// allowlists its SHA-256 hash for Nerve.
pub const EDGE_CHECK_SCRIPT: &str = r#"(async () => {
  const form = document.getElementById('f');
  const chal = form.dataset.challenge;
  const diff = Number.parseInt(form.dataset.difficulty, 10);
  const algo = form.dataset.algorithm || 'sha256';
  const submitBtnId = form.dataset.submitBtn || '';
  const solEl = document.getElementById('sol');
  const statusEl = document.getElementById('status');
  const retryEl = document.getElementById('retry');
  const submitBtn = submitBtnId ? document.getElementById(submitBtnId) : null;
  const enc = new TextEncoder();
  const K = new Int32Array([
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
  ]);
  const W = new Int32Array(64);
  const words = new Int32Array(8);
  const compress = (buf, total) => {
    let h0 = 0x6a09e667 | 0, h1 = 0xbb67ae85 | 0, h2 = 0x3c6ef372 | 0, h3 = 0xa54ff53a | 0;
    let h4 = 0x510e527f | 0, h5 = 0x9b05688c | 0, h6 = 0x1f83d9ab | 0, h7 = 0x5be0cd19 | 0;
    for (let off = 0; off < total; off += 64) {
      for (let i = 0; i < 16; i++) {
        const j = off + (i << 2);
        W[i] = (buf[j] << 24) | (buf[j + 1] << 16) | (buf[j + 2] << 8) | buf[j + 3];
      }
      for (let i = 16; i < 64; i++) {
        const w15 = W[i - 15], w2 = W[i - 2];
        const s0 = ((w15 >>> 7) | (w15 << 25)) ^ ((w15 >>> 18) | (w15 << 14)) ^ (w15 >>> 3);
        const s1 = ((w2 >>> 17) | (w2 << 15)) ^ ((w2 >>> 19) | (w2 << 13)) ^ (w2 >>> 10);
        W[i] = (W[i - 16] + s0 + W[i - 7] + s1) | 0;
      }
      let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
      for (let i = 0; i < 64; i++) {
        const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
        const ch = (e & f) ^ (~e & g);
        const t1 = (h + S1 + ch + K[i] + W[i]) | 0;
        const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
        const maj = (a & b) ^ (a & c) ^ (b & c);
        const t2 = (S0 + maj) | 0;
        h = g; g = f; f = e; e = (d + t1) | 0;
        d = c; c = b; b = a; a = (t1 + t2) | 0;
      }
      h0 = (h0 + a) | 0; h1 = (h1 + b) | 0; h2 = (h2 + c) | 0; h3 = (h3 + d) | 0;
      h4 = (h4 + e) | 0; h5 = (h5 + f) | 0; h6 = (h6 + g) | 0; h7 = (h7 + h) | 0;
    }
    words[0] = h0; words[1] = h1; words[2] = h2; words[3] = h3;
    words[4] = h4; words[5] = h5; words[6] = h6; words[7] = h7;
  };
  const sha256Bytes = (bytes) => {
    const len = bytes.length;
    const total = ((len + 9 + 63) >> 6) << 6;
    const buf = new Uint8Array(total);
    buf.set(bytes, 0);
    buf[len] = 0x80;
    const hi = Math.floor(len / 0x20000000), lo = (len << 3) >>> 0;
    buf[total - 8] = (hi >>> 24) & 0xff; buf[total - 7] = (hi >>> 16) & 0xff;
    buf[total - 6] = (hi >>> 8) & 0xff; buf[total - 5] = hi & 0xff;
    buf[total - 4] = (lo >>> 24) & 0xff; buf[total - 3] = (lo >>> 16) & 0xff;
    buf[total - 2] = (lo >>> 8) & 0xff; buf[total - 1] = lo & 0xff;
    compress(buf, total);
    const out = new Uint8Array(32);
    for (let i = 0; i < 8; i++) {
      const v = words[i];
      out[i * 4] = (v >>> 24) & 0xff; out[i * 4 + 1] = (v >>> 16) & 0xff;
      out[i * 4 + 2] = (v >>> 8) & 0xff; out[i * 4 + 3] = v & 0xff;
    }
    return out;
  };
  const hasZeros = (bits) => {
    let rem = bits;
    for (let i = 0; i < 8; i++) {
      const z = Math.clz32(words[i]);
      if (z >= rem) return true;
      if (z < 32) return false;
      rem -= 32;
    }
    return rem <= 0;
  };
  const hasZerosBytes = (bytes, bits) => {
    let rem = bits;
    for (let i = 0; i < bytes.length; i++) {
      const b = bytes[i];
      if (b === 0) { rem -= 8; if (rem <= 0) return true; continue; }
      const z = Math.clz32(b) - 24;
      return z >= rem;
    }
    return rem <= 0;
  };
  const makeArgon2id = () => {
    const B2_IV = new Uint32Array([
      0xf3bcc908,0x6a09e667,0x84caa73b,0xbb67ae85,0xfe94f82b,0x3c6ef372,0x5f1d36f1,0xa54ff53a,
      0xade682d1,0x510e527f,0x2b3e6c1f,0x9b05688c,0xfb41bd6b,0x1f83d9ab,0x137e2179,0x5be0cd19
    ]);
    const B2_SIGMA = new Uint8Array([
      0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,14,10,4,8,9,15,13,6,1,12,0,2,11,7,5,3,
      11,8,12,0,5,2,15,13,10,14,3,6,7,1,9,4,7,9,3,1,13,12,11,14,2,6,5,10,4,0,15,8,
      9,0,5,7,2,4,10,15,14,1,11,12,6,8,3,13,2,12,6,10,0,11,8,3,4,13,7,5,15,14,1,9,
      12,5,1,15,14,13,4,10,0,7,6,3,9,2,8,11,13,11,7,14,12,1,3,9,5,0,15,4,8,6,2,10,
      6,15,14,9,11,3,0,8,12,2,13,7,1,4,10,5,10,2,8,4,7,6,1,5,15,11,9,14,3,12,13,0,
      0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,14,10,4,8,9,15,13,6,1,12,0,2,11,7,5,3
    ]);
    const b2v = new Uint32Array(32), b2m = new Uint32Array(32), b2h = new Uint32Array(16), b2blk = new Uint8Array(128);
    const b2G = (a, b, c, d, xL, xH, yL, yH) => {
      let aL = b2v[a], aH = b2v[a + 1], bL = b2v[b], bH = b2v[b + 1];
      let cL = b2v[c], cH = b2v[c + 1], dL = b2v[d], dH = b2v[d + 1];
      let tL, tH;
      tL = (aL + bL) >>> 0; tH = (aH + bH + (tL < aL ? 1 : 0)) >>> 0;
      aL = (tL + xL) >>> 0; aH = (tH + xH + (aL < tL ? 1 : 0)) >>> 0;
      dL = (dL ^ aL) >>> 0; dH = (dH ^ aH) >>> 0; tL = dL; dL = dH; dH = tL;
      cL = (cL + dL) >>> 0; cH = (cH + dH + (cL < dL ? 1 : 0)) >>> 0;
      bL = (bL ^ cL) >>> 0; bH = (bH ^ cH) >>> 0; tL = ((bL >>> 24) | (bH << 8)) >>> 0; bH = ((bH >>> 24) | (bL << 8)) >>> 0; bL = tL;
      tL = (aL + bL) >>> 0; tH = (aH + bH + (tL < aL ? 1 : 0)) >>> 0;
      aL = (tL + yL) >>> 0; aH = (tH + yH + (aL < tL ? 1 : 0)) >>> 0;
      dL = (dL ^ aL) >>> 0; dH = (dH ^ aH) >>> 0; tL = ((dL >>> 16) | (dH << 16)) >>> 0; dH = ((dH >>> 16) | (dL << 16)) >>> 0; dL = tL;
      cL = (cL + dL) >>> 0; cH = (cH + dH + (cL < dL ? 1 : 0)) >>> 0;
      bL = (bL ^ cL) >>> 0; bH = (bH ^ cH) >>> 0; tL = ((bH >>> 31) | (bL << 1)) >>> 0; bH = ((bL >>> 31) | (bH << 1)) >>> 0; bL = tL;
      b2v[a] = aL; b2v[a + 1] = aH; b2v[b] = bL; b2v[b + 1] = bH;
      b2v[c] = cL; b2v[c + 1] = cH; b2v[d] = dL; b2v[d + 1] = dH;
    };
    const blake2b = (input, outLen) => {
      b2h.set(B2_IV);
      b2h[0] ^= 0x01010000 ^ outLen;
      let pos = 0, tL = 0, tH = 0;
      const total = input.length;
      const b2c = (last) => {
        for (let i = 0; i < 16; i++) {
          const o = i << 3;
          b2m[i * 2] = (b2blk[o] | (b2blk[o + 1] << 8) | (b2blk[o + 2] << 16) | (b2blk[o + 3] << 24)) >>> 0;
          b2m[i * 2 + 1] = (b2blk[o + 4] | (b2blk[o + 5] << 8) | (b2blk[o + 6] << 16) | (b2blk[o + 7] << 24)) >>> 0;
        }
        for (let i = 0; i < 16; i++) { b2v[i] = b2h[i]; b2v[i + 16] = B2_IV[i]; }
        b2v[24] ^= tL; b2v[25] ^= tH;
        if (last) { b2v[28] = ~b2v[28] >>> 0; b2v[29] = ~b2v[29] >>> 0; }
        for (let r = 0; r < 12; r++) {
          const s = r << 4;
          b2G(0,8,16,24,b2m[B2_SIGMA[s]*2],b2m[B2_SIGMA[s]*2+1],b2m[B2_SIGMA[s+1]*2],b2m[B2_SIGMA[s+1]*2+1]);
          b2G(2,10,18,26,b2m[B2_SIGMA[s+2]*2],b2m[B2_SIGMA[s+2]*2+1],b2m[B2_SIGMA[s+3]*2],b2m[B2_SIGMA[s+3]*2+1]);
          b2G(4,12,20,28,b2m[B2_SIGMA[s+4]*2],b2m[B2_SIGMA[s+4]*2+1],b2m[B2_SIGMA[s+5]*2],b2m[B2_SIGMA[s+5]*2+1]);
          b2G(6,14,22,30,b2m[B2_SIGMA[s+6]*2],b2m[B2_SIGMA[s+6]*2+1],b2m[B2_SIGMA[s+7]*2],b2m[B2_SIGMA[s+7]*2+1]);
          b2G(0,10,20,30,b2m[B2_SIGMA[s+8]*2],b2m[B2_SIGMA[s+8]*2+1],b2m[B2_SIGMA[s+9]*2],b2m[B2_SIGMA[s+9]*2+1]);
          b2G(2,12,22,24,b2m[B2_SIGMA[s+10]*2],b2m[B2_SIGMA[s+10]*2+1],b2m[B2_SIGMA[s+11]*2],b2m[B2_SIGMA[s+11]*2+1]);
          b2G(4,14,16,26,b2m[B2_SIGMA[s+12]*2],b2m[B2_SIGMA[s+12]*2+1],b2m[B2_SIGMA[s+13]*2],b2m[B2_SIGMA[s+13]*2+1]);
          b2G(6,8,18,28,b2m[B2_SIGMA[s+14]*2],b2m[B2_SIGMA[s+14]*2+1],b2m[B2_SIGMA[s+15]*2],b2m[B2_SIGMA[s+15]*2+1]);
        }
        for (let i = 0; i < 16; i++) b2h[i] ^= b2v[i] ^ b2v[i + 16];
      };
      while (total - pos > 128) {
        b2blk.set(input.subarray(pos, pos + 128), 0);
        pos += 128;
        const nL = (tL + 128) >>> 0; if (nL < tL) tH = (tH + 1) >>> 0; tL = nL;
        b2c(false);
      }
      const rem = total - pos;
      b2blk.fill(0);
      b2blk.set(input.subarray(pos, total), 0);
      const nL = (tL + rem) >>> 0; if (nL < tL) tH = (tH + 1) >>> 0; tL = nL;
      b2c(true);
      const out = new Uint8Array(outLen);
      for (let i = 0; i < outLen; i++) out[i] = (b2h[i >> 2] >>> ((i & 3) << 3)) & 0xff;
      return out;
    };
    const blake2bLong = (input, outLen) => {
      const buf = new Uint8Array(4 + input.length);
      buf[0] = outLen & 0xff; buf[1] = (outLen >>> 8) & 0xff; buf[2] = (outLen >>> 16) & 0xff; buf[3] = (outLen >>> 24) & 0xff;
      buf.set(input, 4);
      if (outLen <= 64) return blake2b(buf, outLen);
      const out = new Uint8Array(outLen);
      let v = blake2b(buf, 64);
      out.set(v.subarray(0, 32), 0);
      let pos = 32;
      while (outLen - pos > 64) { v = blake2b(v, 64); out.set(v.subarray(0, 32), pos); pos += 32; }
      out.set(blake2b(v, outLen - pos), pos);
      return out;
    };
    const aMem = new Uint32Array(256 * 256), aTmp = new Uint32Array(256), aAddr = new Uint32Array(256), aZero = new Uint32Array(256), aIn = new Uint32Array(256);
    const mulLow2 = (a, b) => {
      const a0 = a & 0xffff, a1 = a >>> 16, b0 = b & 0xffff, b1 = b >>> 16;
      const p00 = a0 * b0, p01 = a0 * b1, p10 = a1 * b0, p11 = a1 * b1;
      const mid = (p00 >>> 16) + (p01 & 0xffff) + (p10 & 0xffff);
      const lo = ((p00 & 0xffff) | ((mid & 0xffff) << 16)) >>> 0;
      const hi = (p11 + (p01 >>> 16) + (p10 >>> 16) + (mid >>> 16)) >>> 0;
      return [(lo << 1) >>> 0, ((hi << 1) | (lo >>> 31)) >>> 0];
    };
    const aGB = (v, a, b, c, d) => {
      let aL = v[a], aH = v[a + 1], bL = v[b], bH = v[b + 1];
      let cL = v[c], cH = v[c + 1], dL = v[d], dH = v[d + 1];
      let mL, mH, tL, tH;
      [mL, mH] = mulLow2(aL, bL);
      tL = (aL + bL) >>> 0; tH = (aH + bH + (tL < aL ? 1 : 0)) >>> 0;
      aL = (tL + mL) >>> 0; aH = (tH + mH + (aL < tL ? 1 : 0)) >>> 0;
      dL = (dL ^ aL) >>> 0; dH = (dH ^ aH) >>> 0; tL = dL; dL = dH; dH = tL;
      [mL, mH] = mulLow2(cL, dL);
      tL = (cL + dL) >>> 0; tH = (cH + dH + (tL < cL ? 1 : 0)) >>> 0;
      cL = (tL + mL) >>> 0; cH = (tH + mH + (cL < tL ? 1 : 0)) >>> 0;
      bL = (bL ^ cL) >>> 0; bH = (bH ^ cH) >>> 0; tL = ((bL >>> 24) | (bH << 8)) >>> 0; bH = ((bH >>> 24) | (bL << 8)) >>> 0; bL = tL;
      [mL, mH] = mulLow2(aL, bL);
      tL = (aL + bL) >>> 0; tH = (aH + bH + (tL < aL ? 1 : 0)) >>> 0;
      aL = (tL + mL) >>> 0; aH = (tH + mH + (aL < tL ? 1 : 0)) >>> 0;
      dL = (dL ^ aL) >>> 0; dH = (dH ^ aH) >>> 0; tL = ((dL >>> 16) | (dH << 16)) >>> 0; dH = ((dH >>> 16) | (dL << 16)) >>> 0; dL = tL;
      [mL, mH] = mulLow2(cL, dL);
      tL = (cL + dL) >>> 0; tH = (cH + dH + (tL < cL ? 1 : 0)) >>> 0;
      cL = (tL + mL) >>> 0; cH = (tH + mH + (cL < tL ? 1 : 0)) >>> 0;
      bL = (bL ^ cL) >>> 0; bH = (bH ^ cH) >>> 0; tL = ((bH >>> 31) | (bL << 1)) >>> 0; bH = ((bL >>> 31) | (bH << 1)) >>> 0; bL = tL;
      v[a] = aL; v[a + 1] = aH; v[b] = bL; v[b + 1] = bH;
      v[c] = cL; v[c + 1] = cH; v[d] = dL; v[d + 1] = dH;
    };
    const aP = (v, s0, s1, s2, s3, s4, s5, s6, s7, s8, s9, s10, s11, s12, s13, s14, s15) => {
      aGB(v,s0,s4,s8,s12); aGB(v,s1,s5,s9,s13); aGB(v,s2,s6,s10,s14); aGB(v,s3,s7,s11,s15);
      aGB(v,s0,s5,s10,s15); aGB(v,s1,s6,s11,s12); aGB(v,s2,s7,s8,s13); aGB(v,s3,s4,s9,s14);
    };
    const aCompress = (x, xOff, y, yOff, out, outOff) => {
      for (let i = 0; i < 256; i++) aTmp[i] = x[xOff + i] ^ y[yOff + i];
      for (let i = 0; i < 256; i++) out[outOff + i] = aTmp[i];
      for (let i = 0; i < 8; i++) {
        const b = i << 5;
        aP(aTmp,b,b+2,b+4,b+6,b+8,b+10,b+12,b+14,b+16,b+18,b+20,b+22,b+24,b+26,b+28,b+30);
      }
      for (let i = 0; i < 8; i++) {
        const b = i << 2;
        aP(aTmp,b,b+2,b+32,b+34,b+64,b+66,b+96,b+98,b+128,b+130,b+160,b+162,b+192,b+194,b+224,b+226);
      }
      for (let i = 0; i < 256; i++) out[outOff + i] ^= aTmp[i];
    };
    const bIn = new Uint8Array(72), lastBlk = new Uint8Array(1024);
    return (pwdBytes, salt16) => {
      const h0in = new Uint8Array(40 + pwdBytes.length + salt16.length);
      const dv = new DataView(h0in.buffer);
      dv.setUint32(0, 1, true); dv.setUint32(4, 32, true); dv.setUint32(8, 256, true);
      dv.setUint32(12, 1, true); dv.setUint32(16, 0x13, true); dv.setUint32(20, 2, true);
      dv.setUint32(24, pwdBytes.length, true); h0in.set(pwdBytes, 28);
      const so = 28 + pwdBytes.length;
      dv.setUint32(so, salt16.length, true); h0in.set(salt16, so + 4);
      bIn.set(blake2b(h0in, 64), 0);
      for (let idx = 0; idx < 2; idx++) {
        bIn[64] = idx; bIn[65] = 0; bIn[66] = 0; bIn[67] = 0;
        const blk = blake2bLong(bIn, 1024);
        const base = idx << 8;
        for (let i = 0; i < 256; i++) {
          const k = i << 2;
          aMem[base + i] = (blk[k] | (blk[k + 1] << 8) | (blk[k + 2] << 16) | (blk[k + 3] << 24)) >>> 0;
        }
      }
      for (let slice = 0; slice < 4; slice++) {
        const dataIndep = slice < 2;
        if (dataIndep) {
          aIn.fill(0); aIn[4] = slice; aIn[6] = 256; aIn[8] = 1; aIn[10] = 2; aIn[12] = 1;
          aCompress(aZero, 0, aIn, 0, aAddr, 0);
          aCompress(aZero, 0, aAddr, 0, aAddr, 0);
        }
        const start = slice === 0 ? 2 : 0;
        for (let idx = start; idx < 64; idx++) {
          const cur = (slice << 6) + idx;
          const prev = cur - 1;
          const j1 = dataIndep ? aAddr[idx << 1] : aMem[prev << 8];
          const refArea = slice === 0 ? idx - 1 : (slice << 6) + idx - 1;
          const j1Big = BigInt(j1);
          const y = Number((j1Big * j1Big) >> 32n);
          const z = Number((BigInt(refArea) * BigInt(y)) >> 32n);
          aCompress(aMem, prev << 8, aMem, (refArea - 1 - z) << 8, aMem, cur << 8);
        }
      }
      const lastOff = 255 << 8;
      for (let i = 0; i < 256; i++) {
        const w = aMem[lastOff + i], k = i << 2;
        lastBlk[k] = w & 0xff; lastBlk[k + 1] = (w >>> 8) & 0xff; lastBlk[k + 2] = (w >>> 16) & 0xff; lastBlk[k + 3] = (w >>> 24) & 0xff;
      }
      return blake2bLong(lastBlk, 32);
    };
  };
  const yieldFrame = (timeoutMs = 50) => {
    if (typeof requestAnimationFrame !== 'function' || document.visibilityState === 'hidden') {
      return new Promise((r) => setTimeout(r, 0));
    }
    return new Promise((r) => {
      let done = false;
      const finish = () => { if (!done) { done = true; r(); } };
      const timer = setTimeout(finish, timeoutMs);
      requestAnimationFrame(() => { clearTimeout(timer); finish(); });
    });
  };
  if (retryEl) retryEl.addEventListener('click', () => window.location.reload());
  const startedAt = performance.now();
  const minDisplayMs = 400;
  if (statusEl) statusEl.textContent = 'Checking browser...';
  await yieldFrame(100);
  await yieldFrame(100);
  const finishSolution = async (sol) => {
    solEl.value = sol;
    if (submitBtn) {
      submitBtn.disabled = false;
      if (statusEl) statusEl.textContent = 'Browser check complete.';
      return;
    }
    form.dataset.state = 'done';
    document.documentElement.dataset.gateState = 'done';
    if (statusEl) statusEl.textContent = 'Verified. Continuing...';
    const remaining = minDisplayMs - (performance.now() - startedAt);
    if (remaining > 0) await new Promise((r) => setTimeout(r, remaining));
    await yieldFrame(50);
    form.submit();
  };
  let sliceStart = performance.now();
  if (algo === 'argon2id') {
    const salt16 = sha256Bytes(enc.encode(chal)).slice(0, 16);
    const argon2id256 = makeArgon2id();
    for (let n = 0; ; n++) {
      const sol = String(n);
      const digest = argon2id256(enc.encode(sol), salt16);
      if (hasZerosBytes(digest, diff)) { await finishSolution(sol); return; }
      if ((n & 1) === 1 && performance.now() - sliceStart >= 12) {
        if (statusEl && performance.now() - startedAt > 300) {
          statusEl.textContent = 'Checking browser (' + (n + 1).toLocaleString() + ')...';
        }
        await yieldFrame();
        sliceStart = performance.now();
      }
    }
  }
  const prefix = enc.encode(chal + ':');
  const prefixLen = prefix.length;
  const maxTotal = ((prefixLen + 20 + 9 + 63) >> 6) << 6;
  const buf = new Uint8Array(maxTotal);
  buf.set(prefix, 0);
  for (let n = 0; ; n++) {
    const sol = String(n);
    const solLen = sol.length;
    const msgLen = prefixLen + solLen;
    for (let i = 0; i < solLen; i++) buf[prefixLen + i] = sol.charCodeAt(i);
    const total = ((msgLen + 9 + 63) >> 6) << 6;
    buf[msgLen] = 0x80;
    for (let i = msgLen + 1; i < total - 8; i++) buf[i] = 0;
    const bitLenHi = Math.floor(msgLen / 0x20000000);
    const bitLenLo = (msgLen << 3) >>> 0;
    buf[total - 8] = (bitLenHi >>> 24) & 0xff;
    buf[total - 7] = (bitLenHi >>> 16) & 0xff;
    buf[total - 6] = (bitLenHi >>> 8) & 0xff;
    buf[total - 5] = bitLenHi & 0xff;
    buf[total - 4] = (bitLenLo >>> 24) & 0xff;
    buf[total - 3] = (bitLenLo >>> 16) & 0xff;
    buf[total - 2] = (bitLenLo >>> 8) & 0xff;
    buf[total - 1] = bitLenLo & 0xff;
    compress(buf, total);
    if (hasZeros(diff)) { await finishSolution(sol); return; }
    if ((n & 1023) === 1023 && performance.now() - sliceStart >= 12) {
      if (statusEl && performance.now() - startedAt > 300) {
        statusEl.textContent = 'Checking browser (' + (n + 1).toLocaleString() + ')...';
      }
      await yieldFrame();
      sliceStart = performance.now();
    }
  }
})();"#;

const ASSET_GEIST_WOFF2: &[u8] = include_bytes!("../assets/Geist-latin.woff2");
const ASSET_GEIST_MONO_WOFF2: &[u8] = include_bytes!("../assets/GeistMono-latin.woff2");
const ASSET_GEIST_PIXEL_WOFF2: &[u8] = include_bytes!("../assets/GeistPixel-latin.woff2");
const ASSET_GUARD_WEBP: &[u8] = include_bytes!("../assets/guard.webp");

fn guard_webp_data_uri() -> &'static str {
    static URI: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    URI.get_or_init(|| {
        format!(
            "data:image/webp;base64,{}",
            data_encoding::BASE64.encode(ASSET_GUARD_WEBP)
        )
    })
}

pub fn embedded_asset(path_with_query: &str) -> Option<(&'static str, &'static [u8])> {
    let path = path_with_query.split('?').next().unwrap_or(path_with_query);
    match path {
        "/__atomine_gate/fonts/Geist-latin.woff2" => Some(("font/woff2", ASSET_GEIST_WOFF2)),
        "/__atomine_gate/fonts/GeistMono-latin.woff2" => {
            Some(("font/woff2", ASSET_GEIST_MONO_WOFF2))
        }
        "/__atomine_gate/fonts/GeistPixel-latin.woff2" => {
            Some(("font/woff2", ASSET_GEIST_PIXEL_WOFF2))
        }
        "/__atomine_gate/art/guard.webp" => Some(("image/webp", ASSET_GUARD_WEBP)),
        _ => None,
    }
}

pub fn cookie_scope(host: &str) -> (String, Option<&'static str>) {
    let norm = normalize_host_for_bind(host);
    if norm == "elektrine.com" || norm.ends_with(".elektrine.com") {
        ("elektrine.com".to_string(), Some("elektrine.com"))
    } else {
        (norm, None)
    }
}

#[derive(Debug)]
pub struct AtomineEdgeGate {
    secret: Zeroizing<[u8; 32]>,
    pub difficulty: u8,
    pub algorithm: PowAlgorithm,
    spent_challenges: Mutex<SpentChallengeInner>,
}

impl AtomineEdgeGate {
    pub fn generate(difficulty: u8) -> Self {
        Self::generate_with_algorithm(difficulty, PowAlgorithm::Sha256)
    }

    pub fn generate_with_algorithm(difficulty: u8, algorithm: PowAlgorithm) -> Self {
        let mut secret = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut *secret).expect("OS CSPRNG unavailable for Atomine edge secret");
        Self {
            secret,
            difficulty: difficulty.clamp(1, algorithm.max_difficulty()),
            algorithm,
            spent_challenges: Mutex::new(SpentChallengeInner::default()),
        }
    }

    #[cfg(test)]
    pub fn from_seed_for_test(secret: [u8; 32], difficulty: u8) -> Self {
        Self::from_seed_with_algorithm_for_test(secret, difficulty, PowAlgorithm::Sha256)
    }

    #[cfg(test)]
    pub fn from_seed_with_algorithm_for_test(
        secret: [u8; 32],
        difficulty: u8,
        algorithm: PowAlgorithm,
    ) -> Self {
        Self {
            secret: Zeroizing::new(secret),
            difficulty: difficulty.clamp(1, algorithm.max_difficulty()),
            algorithm,
            spent_challenges: Mutex::new(SpentChallengeInner::default()),
        }
    }

    pub fn is_challenge_spent(&self, token_id: &str, now_secs: u64) -> bool {
        self.spent_challenges
            .lock()
            .map(|mut guard| guard.is_spent(token_id, now_secs))
            .unwrap_or(false)
    }

    /// Marks a challenge or captcha token single-use spent until `exp_secs`.
    /// Returns `true` if freshly recorded, or `false` if already spent (replay).
    pub fn mark_challenge_spent(&self, token_id: &str, exp_secs: u64, now_secs: u64) -> bool {
        self.spent_challenges
            .lock()
            .map(|mut guard| guard.mark_spent(token_id, exp_secs, now_secs))
            .unwrap_or(false)
    }

    pub fn unix_now() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    }

    pub fn issue_challenge(&self, host: &str, user_agent: &str, now_secs: u64) -> String {
        self.issue_challenge_with_key(host, user_agent, now_secs, None)
    }

    pub fn issue_challenge_with_key(
        &self,
        host: &str,
        user_agent: &str,
        now_secs: u64,
        shared_secret: Option<&[u8; 32]>,
    ) -> String {
        self.issue_challenge_with_difficulty(host, user_agent, now_secs, shared_secret, None)
    }

    pub fn issue_challenge_with_difficulty(
        &self,
        host: &str,
        user_agent: &str,
        now_secs: u64,
        shared_secret: Option<&[u8; 32]>,
        difficulty_override: Option<u8>,
    ) -> String {
        self.issue_challenge_bound(host, user_agent, "", now_secs, shared_secret, difficulty_override)
    }

    pub fn issue_challenge_bound(
        &self,
        host: &str,
        user_agent: &str,
        client_bind: &str,
        now_secs: u64,
        shared_secret: Option<&[u8; 32]>,
        difficulty_override: Option<u8>,
    ) -> String {
        let max_diff = self.algorithm.max_difficulty();
        let diff = difficulty_override
            .map(|d| d.max(self.difficulty).clamp(1, max_diff))
            .unwrap_or(self.difficulty);
        let exp = now_secs.saturating_add(ATOMINE_CHALLENGE_TTL_SECS);
        let mut nonce = [0u8; 16];
        getrandom::fill(&mut nonce).expect("OS CSPRNG unavailable for Atomine challenge nonce");
        let nonce_hex = HEXLOWER.encode(&nonce);
        let (scope_host, _) = cookie_scope(host);
        let ua_hash = ua_sha256_hex(user_agent);
        let key = shared_secret.unwrap_or(&*self.secret);
        let bind_suffix = client_bind_suffix(key, client_bind);
        match self.algorithm {
            PowAlgorithm::Sha256 => {
                let msg = format!("v1|chal|{scope_host}|{ua_hash}|{exp}|{diff}|{nonce_hex}{bind_suffix}");
                let mac_hex = sign_hex_with_key(key, msg.as_bytes());
                format!("v1.{exp}.{diff}.{nonce_hex}.{mac_hex}")
            }
            PowAlgorithm::Argon2id => {
                let msg = format!(
                    "v2|chal|argon2id|{scope_host}|{ua_hash}|{exp}|{diff}|{nonce_hex}{bind_suffix}"
                );
                let mac_hex = sign_hex_with_key(key, msg.as_bytes());
                format!("v2.{exp}.{diff}.{nonce_hex}.{mac_hex}")
            }
        }
    }

    pub fn verify_solution(
        &self,
        host: &str,
        user_agent: &str,
        challenge: &str,
        solution: &str,
        now_secs: u64,
    ) -> bool {
        self.verify_solution_with_key(host, user_agent, challenge, solution, now_secs, None)
    }

    pub fn verify_solution_with_key(
        &self,
        host: &str,
        user_agent: &str,
        challenge: &str,
        solution: &str,
        now_secs: u64,
        shared_secret: Option<&[u8; 32]>,
    ) -> bool {
        let Some(preflight) = self.verify_solution_preflight_bound(
            host,
            user_agent,
            "",
            challenge,
            solution,
            now_secs,
            shared_secret,
        ) else {
            return false;
        };
        Self::verify_pow_work(
            &preflight.challenge,
            solution.trim(),
            preflight.algo,
            preflight.difficulty,
        )
    }

    /// Lightweight O(1) preflight check (HMAC, expiry, difficulty, client binding)
    /// that runs BEFORE acquiring a blocking worker permit or running Argon2id.
    #[allow(clippy::too_many_arguments)]
    pub fn verify_solution_preflight_bound(
        &self,
        host: &str,
        user_agent: &str,
        client_bind: &str,
        challenge: &str,
        solution: &str,
        now_secs: u64,
        shared_secret: Option<&[u8; 32]>,
    ) -> Option<VerifiedPowPreflight> {
        let trimmed_chal = challenge.trim();
        let mut parts = trimmed_chal.split('.');
        let chal_algo = match parts.next() {
            Some("v1") if self.algorithm == PowAlgorithm::Sha256 => PowAlgorithm::Sha256,
            Some("v2") if self.algorithm == PowAlgorithm::Argon2id => PowAlgorithm::Argon2id,
            _ => return None,
        };
        let exp_str = parts.next()?;
        let diff_str = parts.next()?;
        let nonce_hex = parts.next()?;
        let mac_hex = parts.next()?;
        if parts.next().is_some() {
            return None;
        }

        let exp = exp_str.parse::<u64>().ok()?;
        if now_secs > exp {
            return None;
        }
        let diff = diff_str.parse::<u8>().ok()?;
        let max_valid = match chal_algo {
            PowAlgorithm::Sha256 => 32,
            PowAlgorithm::Argon2id => 16,
        };
        if diff < self.difficulty || !(1..=max_valid).contains(&diff) {
            return None;
        }

        let trimmed_sol = solution.trim();
        if trimmed_sol.is_empty() || trimmed_sol.len() > 128 {
            return None;
        }

        let (scope_host, _) = cookie_scope(host);
        let ua_hash = ua_sha256_hex(user_agent);
        let key = shared_secret.unwrap_or(&*self.secret);
        let bind_suffix = client_bind_suffix(key, client_bind);
        let msg = match chal_algo {
            PowAlgorithm::Sha256 => {
                format!("v1|chal|{scope_host}|{ua_hash}|{exp}|{diff}|{nonce_hex}{bind_suffix}")
            }
            PowAlgorithm::Argon2id => {
                format!(
                    "v2|chal|argon2id|{scope_host}|{ua_hash}|{exp}|{diff}|{nonce_hex}{bind_suffix}"
                )
            }
        };
        if !verify_hex_with_key(key, msg.as_bytes(), mac_hex) {
            return None;
        }

        Some(VerifiedPowPreflight {
            algo: chal_algo,
            difficulty: diff,
            exp,
            token_id: format!("pow:{nonce_hex}:{mac_hex}"),
            challenge: trimmed_chal.to_string(),
        })
    }

    pub fn verify_pow_work(
        challenge: &str,
        solution: &str,
        algo: PowAlgorithm,
        difficulty: u8,
    ) -> bool {
        let trimmed_chal = challenge.trim();
        let trimmed_sol = solution.trim();
        if trimmed_sol.is_empty() || trimmed_sol.len() > 128 {
            return false;
        }
        match algo {
            PowAlgorithm::Sha256 => {
                let pow_input = format!("{trimmed_chal}:{trimmed_sol}");
                let digest: [u8; 32] = Sha256::digest(pow_input.as_bytes()).into();
                has_leading_zero_bits(&digest, difficulty)
            }
            PowAlgorithm::Argon2id => {
                let salt_full: [u8; 32] = Sha256::digest(trimmed_chal.as_bytes()).into();
                match elektrine_core::vault::derive_argon2id_raw(
                    trimmed_sol.as_bytes(),
                    &salt_full[..16],
                    ATOMINE_ARGON2_M_KIB,
                    ATOMINE_ARGON2_T_COST,
                    ATOMINE_ARGON2_P_COST,
                ) {
                    Ok(digest) => has_leading_zero_bits(&*digest, difficulty),
                    Err(_) => false,
                }
            }
        }
    }

    pub fn issue_clearance_cookie(&self, host: &str, user_agent: &str, now_secs: u64) -> String {
        self.issue_clearance_cookie_with_key(host, user_agent, now_secs, None)
    }

    pub fn issue_clearance_cookie_with_key(
        &self,
        host: &str,
        user_agent: &str,
        now_secs: u64,
        shared_secret: Option<&[u8; 32]>,
    ) -> String {
        let exp = now_secs.saturating_add(ATOMINE_CLEARANCE_TTL_SECS);
        let (scope_host, _) = cookie_scope(host);
        let ua_hash = ua_sha256_hex(user_agent);
        let msg = format!("v1|clear|{scope_host}|{ua_hash}|{exp}");
        let key = shared_secret.unwrap_or(&*self.secret);
        let mac_hex = sign_hex_with_key(key, msg.as_bytes());
        format!("v1.{exp}.{mac_hex}")
    }

    #[allow(clippy::too_many_arguments)]
    pub fn issue_clearance_cookie_bound(
        &self,
        host: &str,
        user_agent: &str,
        client_bind: &str,
        solved_mode: SolvedGateMode,
        solved_difficulty: u8,
        now_secs: u64,
        shared_secret: Option<&[u8; 32]>,
    ) -> String {
        let exp = now_secs.saturating_add(ATOMINE_CLEARANCE_TTL_SECS);
        let (scope_host, _) = cookie_scope(host);
        let ua_hash = ua_sha256_hex(user_agent);
        let key = shared_secret.unwrap_or(&*self.secret);
        let bind_tag = client_bind_tag(key, client_bind);
        let mode_str = solved_mode.as_str();
        let msg = format!(
            "v2|clear|{scope_host}|{ua_hash}|{bind_tag}|{exp}|{mode_str}|{solved_difficulty}"
        );
        let mac_hex = sign_hex_with_key(key, msg.as_bytes());
        format!("v2.{exp}.{mode_str}.{solved_difficulty}.{mac_hex}")
    }

    pub fn verify_clearance_cookie(
        &self,
        host: &str,
        user_agent: &str,
        cookie_header: &str,
        now_secs: u64,
    ) -> bool {
        self.verify_clearance_cookie_with_key(host, user_agent, cookie_header, now_secs, None)
    }

    pub fn verify_clearance_cookie_with_key(
        &self,
        host: &str,
        user_agent: &str,
        cookie_header: &str,
        now_secs: u64,
        shared_secret: Option<&[u8; 32]>,
    ) -> bool {
        let (scope_host, _) = cookie_scope(host);
        let ua_hash = ua_sha256_hex(user_agent);
        let key = shared_secret.unwrap_or(&*self.secret);
        // Check every matching cookie value so a stale host-only cookie cannot
        // shadow a valid Domain=elektrine.com clearance cookie (RFC 6265).
        for part in cookie_header.split(';') {
            let trimmed = part.trim();
            let Some((k, v)) = trimmed.split_once('=') else {
                continue;
            };
            if k.trim() != ATOMINE_COOKIE_NAME {
                continue;
            }
            if verify_clearance_value(key, &scope_host, &ua_hash, v.trim(), now_secs) {
                return true;
            }
        }
        false
    }

    #[allow(clippy::too_many_arguments)]
    pub fn verify_clearance_cookie_bound(
        &self,
        host: &str,
        user_agent: &str,
        client_bind: &str,
        cookie_header: &str,
        now_secs: u64,
        shared_secret: Option<&[u8; 32]>,
        required_mode: Option<crate::rules::AtomineGateMode>,
        required_difficulty: u8,
    ) -> bool {
        let (scope_host, _) = cookie_scope(host);
        let ua_hash = ua_sha256_hex(user_agent);
        let key = shared_secret.unwrap_or(&*self.secret);
        let bind_tag = client_bind_tag(key, client_bind);
        for part in cookie_header.split(';') {
            let trimmed = part.trim();
            let Some((k, v)) = trimmed.split_once('=') else {
                continue;
            };
            if k.trim() != ATOMINE_COOKIE_NAME {
                continue;
            }
            if verify_clearance_value_v2(
                key,
                &scope_host,
                &ua_hash,
                &bind_tag,
                v.trim(),
                now_secs,
                required_mode,
                required_difficulty,
            ) {
                return true;
            }
        }
        false
    }

    pub fn issue_captcha_with_key(
        &self,
        host: &str,
        user_agent: &str,
        now_secs: u64,
        shared_secret: Option<&[u8; 32]>,
        require_pow: bool,
    ) -> (String, String) {
        self.issue_captcha_bound(host, user_agent, "", now_secs, shared_secret, require_pow)
    }

    pub fn issue_captcha_bound(
        &self,
        host: &str,
        user_agent: &str,
        client_bind: &str,
        now_secs: u64,
        shared_secret: Option<&[u8; 32]>,
        require_pow: bool,
    ) -> (String, String) {
        const ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
        let mut raw = [0u8; 14];
        getrandom::fill(&mut raw).expect("OS CSPRNG unavailable for captcha");
        let mut code = String::with_capacity(6);
        for &b in &raw[..6] {
            code.push(ALPHABET[(b as usize) % ALPHABET.len()] as char);
        }
        let nonce_hex = HEXLOWER.encode(&raw[6..14]);
        let exp = now_secs.saturating_add(ATOMINE_CHALLENGE_TTL_SECS);
        let version = if require_pow { "c2" } else { "c1" };
        let (scope_host, _) = cookie_scope(host);
        let ua_hash = ua_sha256_hex(user_agent);
        let key = shared_secret.unwrap_or(&*self.secret);
        let bind_suffix = client_bind_suffix(key, client_bind);
        let msg = format!(
            "{version}|captcha|{scope_host}|{ua_hash}|{exp}|{nonce_hex}|{code}{bind_suffix}"
        );
        let mac_hex = sign_hex_with_key(key, msg.as_bytes());
        let token = format!("{version}.{exp}.{nonce_hex}.{mac_hex}");
        let svg = render_captcha_svg(&code, &raw[6..14]);
        (token, svg)
    }

    pub fn verify_captcha_with_key(
        &self,
        host: &str,
        user_agent: &str,
        token: &str,
        answer: &str,
        now_secs: u64,
        shared_secret: Option<&[u8; 32]>,
    ) -> Option<bool> {
        self.verify_captcha_bound(host, user_agent, "", token, answer, now_secs, shared_secret)
            .map(|v| v.require_pow)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn verify_captcha_bound(
        &self,
        host: &str,
        user_agent: &str,
        client_bind: &str,
        token: &str,
        answer: &str,
        now_secs: u64,
        shared_secret: Option<&[u8; 32]>,
    ) -> Option<VerifiedCaptcha> {
        let mut parts = token.trim().split('.');
        let version = parts.next()?;
        let require_pow = match version {
            "c1" => false,
            "c2" => true,
            _ => return None,
        };
        let exp: u64 = parts.next()?.parse().ok()?;
        let nonce_hex = parts.next()?;
        let mac_hex = parts.next()?;
        if parts.next().is_some() || now_secs > exp {
            return None;
        }
        let clean: String = answer
            .trim()
            .chars()
            .filter(|c| !c.is_ascii_whitespace())
            .map(|c| c.to_ascii_uppercase())
            .collect();
        if clean.len() != 6 {
            return None;
        }
        let (scope_host, _) = cookie_scope(host);
        let ua_hash = ua_sha256_hex(user_agent);
        let key = shared_secret.unwrap_or(&*self.secret);
        let bind_suffix = client_bind_suffix(key, client_bind);
        let msg = format!(
            "{version}|captcha|{scope_host}|{ua_hash}|{exp}|{nonce_hex}|{clean}{bind_suffix}"
        );
        verify_hex_with_key(key, msg.as_bytes(), mac_hex).then(|| VerifiedCaptcha {
            require_pow,
            exp,
            token_id: format!("cap:{nonce_hex}:{mac_hex}"),
        })
    }

    pub fn render_captcha_html_with_meta(
        &self,
        host: &str,
        return_to: &str,
        captcha_token: &str,
        captcha_svg: &str,
        pow_challenge: Option<&str>,
        wasm_integrity_json: Option<&str>,
    ) -> Vec<u8> {
        let norm_host = normalize_host_for_bind(host);
        let safe_host = escape_html(&norm_host);
        let safe_ret = escape_html(&safe_return_to(return_to));
        let safe_tok = escape_html(captcha_token);
        let verify_path = ATOMINE_VERIFY_PATH;
        let theme_script = EDGE_THEME_SCRIPT;
        let wasm_meta_tag = match wasm_integrity_json.map(str::trim).filter(|s| !s.is_empty()) {
            Some(json) => format!(
                "<meta name=\"elektrine-wasm-integrity\" content=\"{}\">\n",
                escape_html(json)
            ),
            None => String::new(),
        };
        let (form_attrs, pow_inputs, pow_script, lead_text, btn_disabled) = match pow_challenge {
            Some(chal) => {
                let safe_chal = escape_html(chal);
                let (algo, diff) = parse_challenge_meta(chal, self.difficulty, self.algorithm);
                let algo_str = algo.as_str();
                let attrs = format!(
                    r#" id="f" data-challenge="{safe_chal}" data-difficulty="{diff}" data-algorithm="{algo_str}" data-submit-btn="submit-btn""#
                );
                let inputs = format!(
                    r#"<input type="hidden" name="challenge" value="{safe_chal}">
        <input type="hidden" name="solution" id="sol" value="">
        <p class="status" id="status">Running browser check...</p>"#
                );
                let script = format!("<script>\n{EDGE_CHECK_SCRIPT}\n</script>");
                (
                    attrs,
                    inputs,
                    script,
                    "Type the characters below to continue.",
                    " disabled",
                )
            }
            None => (
                String::new(),
                String::new(),
                String::new(),
                "Type the characters below to continue.",
                "",
            ),
        };

        format!(
            r#"<!doctype html>
<html lang="en" data-theme="dark">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
{wasm_meta_tag}<title>Security Check</title>
<script>
{theme_script}
</script>
<style>
  html[data-theme="dark"] {{
    color-scheme: dark;
    --color-primary: #5ec8ff;
    --color-primary-content: #03131f;
    --color-base-100: #0c0f14;
    --color-base-200: #131820;
    --color-base-300: #222a35;
    --color-base-content: #dce6f0;
    --color-gray: #64748b;
  }}
  html[data-theme="light"] {{
    color-scheme: light;
    --color-primary: #0b6ef6;
    --color-primary-content: #ffffff;
    --color-base-100: #ffffff;
    --color-base-200: #f6f8fa;
    --color-base-300: #d8dee4;
    --color-base-content: #111827;
    --color-gray: #6b7280;
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0;
    min-height: 100vh;
    display: grid;
    place-items: center;
    padding: 1.5rem;
    background: var(--color-base-100);
    color: var(--color-base-content);
    font: 14px/1.5 system-ui, -apple-system, sans-serif;
  }}
  .wrap {{ width: 100%; max-width: 24rem; }}
  main {{
    border: 1px solid var(--color-base-300);
    background: var(--color-base-200);
    padding: 1.5rem;
  }}
  h1 {{ margin: 0 0 .5rem; font-size: 1.125rem; }}
  p {{ margin: 0 0 1rem; color: var(--color-gray); font-size: .875rem; }}
  .captcha-box {{
    display: flex;
    justify-content: center;
    margin: 0 0 1rem;
    padding: .75rem;
    border: 1px solid var(--color-base-300);
    background: var(--color-base-100);
    color: var(--color-base-content);
  }}
  input[type="text"] {{
    width: 100%;
    height: 2.5rem;
    padding: 0 .75rem;
    border: 1px solid var(--color-base-300);
    background: var(--color-base-100);
    color: var(--color-base-content);
    font: 600 1rem/1 ui-monospace, monospace;
    letter-spacing: .2em;
    text-transform: uppercase;
  }}
  button {{
    width: 100%;
    height: 2.5rem;
    margin-top: .75rem;
    border: 0;
    background: var(--color-primary);
    color: var(--color-primary-content);
    font: 600 .875rem/1 inherit;
    cursor: pointer;
  }}
  button:disabled {{ opacity: .5; cursor: not-allowed; }}
  .status {{ margin: .75rem 0 0; font-size: .75rem; }}
  .host {{ margin: .75rem 0 0; text-align: center; font: .75rem ui-monospace, monospace; color: var(--color-gray); }}
</style>
</head>
<body>
<div class="wrap">
  <main>
    <h1>Security check</h1>
    <p>{lead_text}</p>
    <div class="captcha-box">{captcha_svg}</div>
    <form{form_attrs} method="post" action="{verify_path}">
      <input type="hidden" name="captcha_token" value="{safe_tok}">
      <input type="hidden" name="return_to" value="{safe_ret}">
      {pow_inputs}
      <input type="text" name="captcha_answer" autocomplete="off" spellcheck="false" maxlength="6" placeholder="Enter 6 characters" required autofocus>
      <button type="submit" id="submit-btn"{btn_disabled}>Continue</button>
    </form>
  </main>
  <p class="host">{safe_host}</p>
</div>
{pow_script}
</body>
</html>
"#
        )
        .into_bytes()
    }

    pub fn render_challenge_html(&self, host: &str, return_to: &str, challenge: &str) -> Vec<u8> {
        self.render_challenge_html_with_meta(host, return_to, challenge, None)
    }

    pub fn render_challenge_html_with_meta(
        &self,
        host: &str,
        return_to: &str,
        challenge: &str,
        wasm_integrity_json: Option<&str>,
    ) -> Vec<u8> {
        let norm_host = normalize_host_for_bind(host);
        let safe_host = escape_html(&norm_host);
        let safe_ret = escape_html(&safe_return_to(return_to));
        let safe_chal = escape_html(challenge);
        let (algo, diff) = parse_challenge_meta(challenge, self.difficulty, self.algorithm);
        let algo_str = algo.as_str();
        let verify_path = ATOMINE_VERIFY_PATH;
        let asset_base = "";
        let noscript_body = match algo {
            PowAlgorithm::Sha256 => {
                let shell_script = escape_html(&render_shell_solver_script(challenge, diff));
                format!(
                    r#"<form method="post" action="{verify_path}">
          <input type="hidden" name="challenge" value="{safe_chal}">
          <input type="hidden" name="return_to" value="{safe_ret}">
          <p>Save the script below, run it with sh, and paste the number it prints.</p>
          <pre>{shell_script}</pre>
          <label for="sol-ns">Result</label>
          <input id="sol-ns" type="text" name="solution" autocomplete="off">
          <button type="submit">Continue</button>
        </form>"#
                )
            }
            PowAlgorithm::Argon2id => {
                "<p>JavaScript is required to complete this security check, or authenticate with Attested RLN.</p>".to_string()
            }
        };
        let wasm_meta_tag = match wasm_integrity_json.map(str::trim).filter(|s| !s.is_empty()) {
            Some(json) => format!(
                "<meta name=\"elektrine-wasm-integrity\" content=\"{}\">\n",
                escape_html(json)
            ),
            None => String::new(),
        };
        let theme_script = EDGE_THEME_SCRIPT;
        let check_script = EDGE_CHECK_SCRIPT;
        let guard_art_uri = guard_webp_data_uri();

        format!(
            r#"<!doctype html>
<html lang="en" data-theme="dark" data-gate-state="working">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
{wasm_meta_tag}<title>Security Check</title>
<link rel="preload" as="font" type="font/woff2" crossorigin href="{asset_base}/__atomine_gate/fonts/Geist-latin.woff2">
<link rel="preload" as="font" type="font/woff2" crossorigin href="{asset_base}/__atomine_gate/fonts/GeistMono-latin.woff2">
<link rel="preload" as="font" type="font/woff2" crossorigin href="{asset_base}/__atomine_gate/fonts/GeistPixel-latin.woff2">
<script>
{theme_script}
</script>
<style>
  :root {{ --guard-art: url('{guard_art_uri}'); }}
  @font-face {{
    font-family: 'Geist';
    font-weight: 100 900;
    font-style: normal;
    font-display: block;
    src: url('{asset_base}/__atomine_gate/fonts/Geist-latin.woff2') format('woff2');
  }}
  @font-face {{
    font-family: 'Geist Mono';
    font-weight: 100 900;
    font-style: normal;
    font-display: block;
    src: url('{asset_base}/__atomine_gate/fonts/GeistMono-latin.woff2') format('woff2');
  }}
  @font-face {{
    font-family: 'Geist Pixel';
    font-weight: 400;
    font-style: normal;
    font-display: block;
    src: url('{asset_base}/__atomine_gate/fonts/GeistPixel-latin.woff2') format('woff2');
  }}
  html[data-theme="dark"] {{
    color-scheme: dark;
    --color-primary: #5ec8ff;
    --color-primary-content: #03131f;
    --color-accent: #ff6a24;
    --color-warning: #ffb900;
    --color-error: #ff4757;
    --color-gray: #64748b;
    --color-base-100: #0c0f14;
    --color-base-200: #131820;
    --color-base-300: #222a35;
    --color-base-content: #dce6f0;
    --art-filter: brightness(.93) contrast(1.04) saturate(.94);
  }}
  html[data-theme="light"] {{
    color-scheme: light;
    --color-primary: #1f5f99;
    --color-primary-content: #ffffff;
    --color-accent: #b83d0a;
    --color-warning: #8a5a00;
    --color-error: #c81e1e;
    --color-gray: #64748b;
    --color-base-100: #f5f7fa;
    --color-base-200: #ebeff4;
    --color-base-300: #d8dfe8;
    --color-base-content: #121821;
    --art-filter: none;
  }}
  * {{ box-sizing: border-box; }}
  html {{ overflow-x: hidden; }}
  body {{
    min-height: 100vh;
    min-height: 100svh;
    margin: 0;
    background: var(--color-base-100);
    color: var(--color-base-content);
    font-family: 'Geist', ui-sans-serif, system-ui, -apple-system, sans-serif;
    display: grid;
    grid-template-columns: minmax(0, 1fr);
    place-items: center;
    padding: 1.5rem 1.25rem;
  }}
  .wrap {{ width: 100%; max-width: 27rem; }}
  main {{
    position: relative;
    overflow: hidden;
    border: 1px solid var(--color-base-300);
    border-radius: 0;
    background: var(--color-base-200);
  }}
  .stripe {{
    display: grid;
    grid-template-columns: 1fr 1fr 1fr 1fr 1fr;
    height: 3px;
  }}
  .stripe .c-red {{ background: var(--color-error); }}
  .stripe .c-orange {{ background: var(--color-accent); }}
  .stripe .c-yellow {{ background: var(--color-warning); }}
  .stripe .c-gray {{ background: var(--color-gray); }}
  .stripe .c-blue {{ background: var(--color-primary); }}
  .stage {{
    position: relative;
    display: flex;
    align-items: flex-start;
    justify-content: center;
    height: 236px;
    padding-top: 14px;
    overflow: hidden;
    isolation: isolate;
    border-bottom: 1px solid var(--color-base-300);
    background: var(--color-base-100);
  }}
  .guard-art {{
    position: relative;
    z-index: 1;
    width: 214px;
    aspect-ratio: 560 / 800;
    transform: translateX(-2%);
    pointer-events: none;
    user-select: none;
  }}
  .guard-tones {{
    position: absolute;
    inset: 0;
    isolation: isolate;
  }}
  .guard-tones::before {{
    content: "";
    position: absolute;
    inset: 0;
    background-image: var(--guard-art);
    background-position: center top;
    background-repeat: no-repeat;
    background-size: contain;
    filter: var(--art-filter);
  }}
  .guard-tones::after {{
    content: "";
    position: absolute;
    inset: 0;
    pointer-events: none;
    background:
      repeating-linear-gradient(
        to bottom,
        transparent 0 2px,
        rgb(2 8 16 / 0.18) 2px 3px
      ),
      linear-gradient(
        115deg,
        color-mix(in srgb, var(--color-accent) 14%, transparent) 0%,
        color-mix(in srgb, var(--color-error) 8%, transparent) 36%,
        transparent 62%,
        color-mix(in srgb, var(--color-primary) 12%, transparent) 100%
      );
    -webkit-mask-image: var(--guard-art);
    -webkit-mask-position: center top;
    -webkit-mask-repeat: no-repeat;
    -webkit-mask-size: contain;
    mask-image: var(--guard-art);
    mask-position: center top;
    mask-repeat: no-repeat;
    mask-size: contain;
  }}
  html[data-theme="light"] .guard-tones::after {{ opacity: .45; }}
  .inner {{ padding: 1.4rem 1.5rem 1.5rem; }}
  .head {{
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: .75rem;
    height: 1.75rem;
    margin-bottom: .5rem;
  }}
  .brand {{
    display: inline-flex;
    align-items: center;
    gap: .45rem;
    flex: 0 0 auto;
    white-space: nowrap;
    color: color-mix(in srgb, var(--color-base-content) 65%, transparent);
  }}
  .brand svg {{ width: 1.05rem; height: auto; display: block; }}
  .brand span {{ font-size: .75rem; font-weight: 600; letter-spacing: .04em; }}
  h1 {{
    margin: 0;
    font-family: 'Geist Pixel', 'Geist Mono', ui-monospace, monospace;
    font-size: clamp(1.25rem, 6.2vw, 1.5rem);
    font-weight: 400;
    line-height: 1.15;
    white-space: nowrap;
  }}
  .lead, noscript p, label {{
    margin: .45rem 0 0;
    color: color-mix(in srgb, var(--color-base-content) 68%, transparent);
    font-size: .875rem;
    line-height: 1.55;
  }}
  .lead {{ min-height: 2.75rem; }}
  label {{ display: block; }}
  form {{ margin-top: 1.1rem; }}
  .status-line {{
    display: flex;
    align-items: center;
    gap: .75rem;
    height: 2.75rem;
    padding: 0 .875rem;
    border: 1px solid var(--color-base-300);
    background: var(--color-base-100);
    overflow: hidden;
  }}
  .blocks {{ display: inline-flex; gap: 3px; flex-shrink: 0; }}
  .blocks i {{
    display: block;
    width: 7px;
    height: 14px;
    opacity: .22;
    animation: gate-step .8s steps(1, end) infinite;
  }}
  .blocks .b1 {{ background: var(--color-error); animation-delay: -.8s; }}
  .blocks .b2 {{ background: var(--color-accent); animation-delay: -.64s; }}
  .blocks .b3 {{ background: var(--color-warning); animation-delay: -.48s; }}
  .blocks .b4 {{ background: var(--color-gray); animation-delay: -.32s; }}
  .blocks .b5 {{ background: var(--color-primary); animation-delay: -.16s; }}
  form[data-state="done"] .blocks i {{ animation: none; opacity: 1; }}
  form[data-state="error"] .blocks i {{ animation: none; opacity: .2; }}
  form[data-state="error"] .blocks .b1 {{ opacity: 1; }}
  @keyframes gate-step {{
    0%, 39% {{ opacity: 1; }}
    40%, 100% {{ opacity: .22; }}
  }}
  @media (prefers-reduced-motion: reduce) {{
    .blocks i {{ animation: none; opacity: .85; }}
  }}
  .status {{
    margin: 0;
    min-width: 0;
    flex: 1 1 auto;
    font-family: 'Geist Mono', ui-monospace, monospace;
    font-size: .8125rem;
    font-variant-numeric: tabular-nums;
    line-height: 1.35;
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
    color: color-mix(in srgb, var(--color-base-content) 82%, transparent);
  }}
  form[data-state="error"] .status {{ color: var(--color-error); }}
  button {{
    width: 100%;
    height: 2.625rem;
    margin-top: .875rem;
    border: 1px solid var(--color-primary);
    border-radius: 0;
    background: var(--color-primary);
    color: var(--color-primary-content);
    font: inherit;
    font-size: .875rem;
    font-weight: 600;
    cursor: pointer;
  }}
  button:hover:not(:disabled) {{ filter: brightness(1.06); }}
  button[hidden] {{ display: none; }}
  input[type="text"] {{
    width: 100%;
    height: 2.625rem;
    margin-top: .5rem;
    border: 1px solid var(--color-base-300);
    border-radius: 0;
    background: var(--color-base-100);
    color: var(--color-base-content);
    padding: 0 .75rem;
    font-family: 'Geist Mono', ui-monospace, monospace;
    font-size: .875rem;
  }}
  pre {{
    margin: .75rem 0 0;
    padding: .75rem;
    overflow: auto;
    text-align: left;
    white-space: pre;
    border: 1px solid var(--color-base-300);
    border-radius: 0;
    background: var(--color-base-100);
    font: .75rem/1.5 'Geist Mono', ui-monospace, monospace;
  }}
  .host {{
    margin: .75rem 0 0;
    text-align: center;
    font-family: 'Geist Mono', ui-monospace, monospace;
    font-size: .75rem;
    color: var(--color-gray);
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }}
</style>
</head>
<body>
<div class="wrap">
  <main>
    <div class="stripe" aria-hidden="true">
      <span class="c-red"></span>
      <span class="c-orange"></span>
      <span class="c-yellow"></span>
      <span class="c-gray"></span>
      <span class="c-blue"></span>
    </div>
    <div class="stage" aria-hidden="true">
      <div class="guard-art">
        <span class="guard-tones"></span>
      </div>
    </div>
    <div class="inner">
      <div class="head">
        <h1>Security check</h1>
        <div class="brand">
          <svg viewBox="0 0 72 66" fill="none" xmlns="http://www.w3.org/2000/svg" aria-hidden="true">
            <path d="M15.872 0V38.784L55.168 21.248V0H71.168V31.616L31.744 49.152H71.168V65.152H0V0H15.872Z" fill="currentColor"/>
          </svg>
          <span>Elektrine</span>
        </div>
      </div>
      <p class="lead">This browser will run a short check on this device, then continue.</p>
      <form id="f" method="post" action="{verify_path}" data-challenge="{safe_chal}" data-difficulty="{diff}" data-algorithm="{algo_str}" data-state="working">
        <input type="hidden" name="challenge" value="{safe_chal}">
        <input type="hidden" name="solution" id="sol" value="">
        <input type="hidden" name="return_to" value="{safe_ret}">
        <div class="status-line js-only" role="status" aria-live="polite">
          <span class="blocks" aria-hidden="true">
            <i class="b1"></i><i class="b2"></i><i class="b3"></i><i class="b4"></i><i class="b5"></i>
          </span>
          <p class="status" id="status">Preparing check...</p>
        </div>
        <button type="button" id="retry" hidden>Try again</button>
      </form>
      <noscript>
        <style>.js-only {{ display: none; }}</style>
        {noscript_body}
      </noscript>
    </div>
  </main>
  <p class="host">{safe_host}</p>
</div>
<script>
{check_script}
</script>
</body>
</html>
"#
        )
        .into_bytes()
    }
}

fn parse_challenge_meta(
    challenge: &str,
    default_difficulty: u8,
    default_algorithm: PowAlgorithm,
) -> (PowAlgorithm, u8) {
    let mut parts = challenge.trim().split('.');
    let algo = match parts.next() {
        Some("v2") => PowAlgorithm::Argon2id,
        Some("v1") => PowAlgorithm::Sha256,
        _ => default_algorithm,
    };
    let diff = parts
        .nth(1)
        .and_then(|s| s.parse::<u8>().ok())
        .map(|d| d.clamp(1, algo.max_difficulty()))
        .unwrap_or_else(|| default_difficulty.clamp(1, algo.max_difficulty()));
    (algo, diff)
}

fn client_bind_tag(key: &[u8; 32], client_bind: &str) -> String {
    if client_bind.is_empty() {
        return String::new();
    }
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(key)
        .expect("HMAC accepts 32-byte key");
    mac.update(b"elektrine-atomine-client-v1|");
    mac.update(client_bind.as_bytes());
    let digest = mac.finalize().into_bytes();
    HEXLOWER.encode(&digest[..8])
}

fn client_bind_suffix(key: &[u8; 32], client_bind: &str) -> String {
    let tag = client_bind_tag(key, client_bind);
    if tag.is_empty() {
        String::new()
    } else {
        format!("|{tag}")
    }
}

fn verify_clearance_value(
    key: &[u8; 32],
    scope_host: &str,
    ua_hash: &str,
    val: &str,
    now_secs: u64,
) -> bool {
    let mut parts = val.split('.');
    let Some("v1") = parts.next() else {
        return false;
    };
    let Some(exp_str) = parts.next() else {
        return false;
    };
    let Some(mac_hex) = parts.next() else {
        return false;
    };
    if parts.next().is_some() {
        return false;
    }
    let Ok(exp) = exp_str.parse::<u64>() else {
        return false;
    };
    if now_secs > exp {
        return false;
    }
    let msg = format!("v1|clear|{scope_host}|{ua_hash}|{exp}");
    verify_hex_with_key(key, msg.as_bytes(), mac_hex)
}

#[allow(clippy::too_many_arguments)]
fn verify_clearance_value_v2(
    key: &[u8; 32],
    scope_host: &str,
    ua_hash: &str,
    bind_tag: &str,
    val: &str,
    now_secs: u64,
    required_mode: Option<crate::rules::AtomineGateMode>,
    required_difficulty: u8,
) -> bool {
    let mut parts = val.split('.');
    let Some("v2") = parts.next() else {
        return false;
    };
    let Some(exp_str) = parts.next() else {
        return false;
    };
    let Some(mode_str) = parts.next() else {
        return false;
    };
    let Some(diff_str) = parts.next() else {
        return false;
    };
    let Some(mac_hex) = parts.next() else {
        return false;
    };
    if parts.next().is_some() {
        return false;
    }
    let Ok(exp) = exp_str.parse::<u64>() else {
        return false;
    };
    if now_secs > exp {
        return false;
    }
    let Some(solved_mode) = SolvedGateMode::parse(mode_str) else {
        return false;
    };
    if !solved_mode.satisfies(required_mode) {
        return false;
    }
    let Ok(solved_diff) = diff_str.parse::<u8>() else {
        return false;
    };
    let needs_pow = !matches!(required_mode, Some(crate::rules::AtomineGateMode::Captcha));
    if needs_pow && solved_diff < required_difficulty {
        return false;
    }
    let msg = format!(
        "v2|clear|{scope_host}|{ua_hash}|{bind_tag}|{exp}|{}|{solved_diff}",
        solved_mode.as_str()
    );
    verify_hex_with_key(key, msg.as_bytes(), mac_hex)
}

fn sign_hex_with_key(key: &[u8; 32], msg: &[u8]) -> String {
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(key)
        .expect("HMAC accepts 32-byte key");
    mac.update(msg);
    HEXLOWER.encode(&mac.finalize().into_bytes())
}

fn verify_hex_with_key(key: &[u8; 32], msg: &[u8], provided_hex: &str) -> bool {
    let Ok(provided) = HEXLOWER_PERMISSIVE.decode(provided_hex.trim().as_bytes()) else {
        return false;
    };
    let Ok(mut mac) = <Hmac<Sha256> as KeyInit>::new_from_slice(key) else {
        return false;
    };
    mac.update(msg);
    mac.verify_slice(&provided).is_ok()
}

fn render_captcha_svg(code: &str, seed: &[u8]) -> String {
    let mut parts = String::with_capacity(1024);
    parts.push_str(
        r#"<svg xmlns="http://www.w3.org/2000/svg" width="220" height="68" viewBox="0 0 220 68" role="img" aria-label="Security code">"#,
    );
    for i in 0..4usize {
        let s0 = seed[i % seed.len()] as i32;
        let s1 = seed[(i + 3) % seed.len()] as i32;
        let y1 = 10 + (s0 % 48);
        let y2 = 10 + (s1 % 48);
        parts.push_str(&format!(
            r#"<line x1="6" y1="{y1}" x2="214" y2="{y2}" stroke="currentColor" stroke-opacity="0.22" stroke-width="1.2"/>"#
        ));
    }
    for (idx, ch) in code.chars().enumerate() {
        let b = seed[idx % seed.len()] as i32;
        let x = 22 + (idx as i32) * 32 + (b % 5) - 2;
        let y = 44 + ((b >> 2) % 9) - 4;
        let rot = ((b >> 3) % 27) - 13;
        parts.push_str(&format!(
            r#"<text x="{x}" y="{y}" fill="currentColor" font-family="ui-monospace, monospace" font-size="28" font-weight="700" transform="rotate({rot} {x} {y})">{ch}</text>"#
        ));
    }
    parts.push_str("</svg>");
    parts
}

pub fn has_leading_zero_bits(digest: &[u8; 32], difficulty: u8) -> bool {
    let mut rem = difficulty;
    for &b in digest {
        if rem == 0 {
            return true;
        }
        if rem >= 8 {
            if b != 0 {
                return false;
            }
            rem -= 8;
        } else {
            let mask = 0xffu8 << (8 - rem);
            return (b & mask) == 0;
        }
    }
    true
}

pub fn safe_return_to(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 2048
        || !trimmed.starts_with('/')
        || trimmed.starts_with("//")
        || trimmed.starts_with("/\\")
        || trimmed.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return "/".to_string();
    }
    trimmed.to_string()
}

pub fn parse_form_urlencoded(body: &[u8]) -> HashMap<String, String> {
    let mut out = HashMap::new();
    let Ok(s) = std::str::from_utf8(body) else {
        return out;
    };
    for pair in s.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        out.insert(percent_decode_plus(k), percent_decode_plus(v));
    }
    out
}

fn percent_decode_plus(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                if let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2])) {
                    out.push((hi << 4) | lo);
                    i += 3;
                } else {
                    out.push(b'%');
                    i += 1;
                }
            }
            other => {
                out.push(other);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn normalize_host_for_bind(host: &str) -> String {
    host.split(':')
        .next()
        .unwrap_or("")
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

fn ua_sha256_hex(user_agent: &str) -> String {
    let digest: [u8; 32] = Sha256::digest(user_agent.as_bytes()).into();
    HEXLOWER.encode(&digest)
}

fn render_shell_solver_script(challenge: &str, bits: u8) -> String {
    let quoted = if challenge.contains('\'') {
        "''".to_string()
    } else {
        format!("'{challenge}'")
    };
    format!(
        "#!/bin/sh\n\
challenge={quoted}\n\
bits={bits}\n\
n=0\n\
while :; do\n\
  hex=$(printf '%s' \"$challenge:$n\" | openssl dgst -sha256 | awk '{{print $NF}}')\n\
  z=0\n\
  rest=$hex\n\
  while [ -n \"$rest\" ]; do\n\
    c=$(printf '%s' \"$rest\" | cut -c1)\n\
    rest=$(printf '%s' \"$rest\" | cut -c2-)\n\
    case $c in\n\
      0) z=$((z + 4));;\n\
      1) z=$((z + 3)); break;;\n\
      2|3) z=$((z + 2)); break;;\n\
      4|5|6|7) z=$((z + 1)); break;;\n\
      *) break;;\n\
    esac\n\
  done\n\
  if [ \"$z\" -ge \"$bits\" ]; then\n\
    printf '%s\\n' \"$n\"\n\
    exit 0\n\
  fi\n\
  n=$((n + 1))\n\
done"
    )
}

fn escape_html(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn solve_pow(challenge: &str, diff: u8) -> String {
        for n in 0u64.. {
            let candidate = n.to_string();
            let input = format!("{challenge}:{candidate}");
            let digest: [u8; 32] = Sha256::digest(input.as_bytes()).into();
            if has_leading_zero_bits(&digest, diff) {
                return candidate;
            }
        }
        unreachable!()
    }

    #[test]
    fn pow_challenge_and_clearance_cookie_roundtrip() {
        let gate = AtomineEdgeGate::from_seed_for_test([0x33u8; 32], 6);
        let now = 1_700_000_000;
        let ua = "Mozilla/5.0 Test";
        let chal = gate.issue_challenge("example.com", ua, now);
        let sol = solve_pow(&chal, 6);

        assert!(gate.verify_solution("example.com:443", ua, &chal, &sol, now + 10));
        // Wrong host, wrong UA, or expired must fail closed.
        assert!(!gate.verify_solution("other.com", ua, &chal, &sol, now + 10));
        assert!(!gate.verify_solution("example.com", "OtherUA", &chal, &sol, now + 10));
        assert!(!gate.verify_solution("example.com", ua, &chal, &sol, now + ATOMINE_CHALLENGE_TTL_SECS + 1));

        let cookie = gate.issue_clearance_cookie("example.com", ua, now);
        let hdr = format!("foo=bar; {ATOMINE_COOKIE_NAME}={cookie}");
        assert!(gate.verify_clearance_cookie("example.com", ua, &hdr, now + 60));
        assert!(!gate.verify_clearance_cookie("other.com", ua, &hdr, now + 60));
        assert!(!gate.verify_clearance_cookie("example.com", ua, &hdr, now + ATOMINE_CLEARANCE_TTL_SECS + 1));
    }

    #[test]
    fn safe_return_to_blocks_open_redirects_and_crlf() {
        assert_eq!(safe_return_to("/hello?a=1"), "/hello?a=1");
        assert_eq!(safe_return_to("//evil.example"), "/");
        assert_eq!(safe_return_to("/\\evil.example"), "/");
        assert_eq!(safe_return_to("https://evil.example"), "/");
        assert_eq!(safe_return_to("/bad\r\nHeader: 1"), "/");
    }

    #[test]
    fn parse_form_urlencoded_decodes_plus_and_percent() {
        let parsed = parse_form_urlencoded(b"challenge=v1.2&solution=42&return_to=%2Fapp%3Fa%3Db+c");
        assert_eq!(parsed.get("challenge").map(String::as_str), Some("v1.2"));
        assert_eq!(parsed.get("solution").map(String::as_str), Some("42"));
        assert_eq!(parsed.get("return_to").map(String::as_str), Some("/app?a=b c"));
    }

    #[test]
    fn challenge_html_renders_branded_guard_art_and_square_corners() {
        let gate = AtomineEdgeGate::from_seed_for_test([0x11u8; 32], 18);
        let html = String::from_utf8(gate.render_challenge_html("elektrine.com", "/", "v1.1.18.aa.bb")).unwrap();
        assert!(html.contains("data:image/webp;base64,"));
        assert!(html.contains("background-image: var(--guard-art);"));
        assert!(html.contains("/__atomine_gate/fonts/GeistPixel-latin.woff2"));
        assert!(html.contains("border-radius: 0;"));
        assert!(!html.contains("border-radius: 12px"));
        assert!(!html.contains("border-radius: 8px"));

        let sub = String::from_utf8(gate.render_challenge_html("git.elektrine.com", "/", "v1.1.18.aa.bb")).unwrap();
        assert!(sub.contains("data:image/webp;base64,"));
        assert!(sub.contains("rel=\"preload\" as=\"font\" type=\"font/woff2\" crossorigin href=\"/__atomine_gate/fonts/Geist-latin.woff2\""));
        assert!(!sub.contains("elektrine-wasm-integrity"));
        assert!(html.contains("animation: gate-step .8s steps(1, end) infinite;"));
        assert!(html.contains("await yieldFrame();"));
    }

    #[test]
    fn challenge_html_emits_escaped_wasm_integrity_meta_before_scripts() {
        let gate = AtomineEdgeGate::from_seed_for_test([0x11u8; 32], 18);
        let wasm_json = r#"{"/wasm/elektrine_wasm_bg.wasm":"sha384-TEST"}"#;
        let html = String::from_utf8(gate.render_challenge_html_with_meta(
            "elektrine.com",
            "/login",
            "v1.1.18.aa.bb",
            Some(wasm_json),
        ))
        .unwrap();

        let expected_meta = "<meta name=\"elektrine-wasm-integrity\" content=\"{&quot;/wasm/elektrine_wasm_bg.wasm&quot;:&quot;sha384-TEST&quot;}\">";
        let meta_pos = html
            .find(expected_meta)
            .expect("expected escaped elektrine-wasm-integrity meta tag");
        let script_pos = html.find("<script>").expect("expected inline script");
        assert!(
            meta_pos < script_pos,
            "elektrine-wasm-integrity meta must precede first <script>"
        );
    }

    #[test]
    fn shared_secret_and_elektrine_subdomain_cookie_scope_work_across_edges() {
        let edge_ca = AtomineEdgeGate::generate(6);
        let edge_nl = AtomineEdgeGate::generate(6);
        let shared = [0x99u8; 32];
        let now = 1_700_000_000;
        let ua = "Mozilla/5.0 MultiEdge";

        let chal = edge_ca.issue_challenge_with_key("elektrine.com", ua, now, Some(&shared));
        let sol = solve_pow(&chal, 6);
        assert!(edge_nl.verify_solution_with_key(
            "elektrine.com",
            ua,
            &chal,
            &sol,
            now + 5,
            Some(&shared)
        ));

        let cookie =
            edge_nl.issue_clearance_cookie_with_key("elektrine.com", ua, now, Some(&shared));
        let hdr = format!("{ATOMINE_COOKIE_NAME}={cookie}");
        assert!(edge_ca.verify_clearance_cookie_with_key(
            "social.elektrine.com",
            ua,
            &hdr,
            now + 120,
            Some(&shared)
        ));
        assert!(edge_ca.verify_clearance_cookie_with_key(
            "mail.elektrine.com",
            ua,
            &hdr,
            now + 120,
            Some(&shared)
        ));
        assert!(!edge_ca.verify_clearance_cookie_with_key(
            "example.com",
            ua,
            &hdr,
            now + 120,
            Some(&shared)
        ));

        assert_eq!(cookie_scope("elektrine.com"), ("elektrine.com".into(), Some("elektrine.com")));
        assert_eq!(cookie_scope("git.elektrine.com"), ("elektrine.com".into(), Some("elektrine.com")));
        assert_eq!(cookie_scope("example.com"), ("example.com".into(), None));

        // Stale host-only cookie listed first must not shadow a valid Domain cookie.
        let shadowed = format!(
            "{ATOMINE_COOKIE_NAME}=v1.9999999999.deadbeef; other=1; {ATOMINE_COOKIE_NAME}={cookie}"
        );
        assert!(edge_ca.verify_clearance_cookie_with_key(
            "elektrine.com",
            ua,
            &shadowed,
            now + 120,
            Some(&shared)
        ));
    }

    #[test]
    fn embedded_atomine_assets_are_present() {
        for (path, mime) in [
            ("/__atomine_gate/fonts/Geist-latin.woff2", "font/woff2"),
            ("/__atomine_gate/fonts/GeistMono-latin.woff2", "font/woff2"),
            ("/__atomine_gate/fonts/GeistPixel-latin.woff2", "font/woff2"),
            ("/__atomine_gate/art/guard.webp", "image/webp"),
        ] {
            let (ct, bytes) = embedded_asset(path).expect("asset embedded");
            assert_eq!(ct, mime);
            assert!(bytes.len() > 1024);
        }
        assert!(embedded_asset("/__atomine_gate/fonts/nope.woff2").is_none());
    }

    #[test]
    fn adaptive_gate_stays_off_normally_escalates_on_flood_and_cools_down() {
        let adaptive = AdaptiveAtomineGate::new(AdaptiveGateConfig {
            host_rps_threshold: 4,
            per_source_rps_threshold: 3,
            window_secs: 5,
            hold_secs: 60,
            max_difficulty: 22,
        });
        let now = 1_750_000_000u64;

        // Normal low traffic across two clean visitors -> PoW stays OFF (None)
        assert_eq!(adaptive.observe("sigkill.is", "src-a", now, 16), None);
        assert_eq!(adaptive.observe("sigkill.is", "src-b", now, 16), None);

        // Single noisy source exceeds per_source_rps_threshold (3 rps * 5s = 15 reqs)
        // without hitting host threshold (4 rps * 5s = 20 reqs): ONLY noisy source gets gated.
        let mut last = None;
        for _ in 0..16 {
            last = adaptive.observe("sigkill.is", "bot-1", now + 10, 16);
        }
        assert_eq!(last, Some(16));
        assert_eq!(adaptive.observe("sigkill.is", "clean-reader", now + 10, 16), None);

        // Distributed flood pushes host past 2x host threshold (40+ reqs in 5s) ->
        // host latches into under-attack mode and escalates difficulty 16 -> 18.
        let mut escalated = None;
        for i in 0..42 {
            let src = format!("bot-{i}");
            escalated = adaptive.observe("sigkill.is", &src, now + 20, 16);
        }
        assert_eq!(escalated, Some(18));
        // Even a brand new visitor sees the active under-attack difficulty during hold window
        assert_eq!(adaptive.observe("sigkill.is", "new-visitor", now + 35, 16), Some(18));
        // Unrelated host is unaffected
        assert_eq!(adaptive.observe("other.example", "new-visitor", now + 35, 16), None);

        // Massive 5x spike pushes difficulty to base + 4 (16 -> 20, clamped to max_difficulty 22)
        let mut heavy = None;
        for i in 0..105 {
            let src = format!("heavy-{i}");
            heavy = adaptive.observe("sigkill.is", &src, now + 40, 16);
        }
        assert_eq!(heavy, Some(20));

        // After hold_secs elapses with quiet traffic, under-attack disengages cleanly
        assert_eq!(adaptive.observe("sigkill.is", "clean-reader", now + 120, 16), None);
    }

    fn solve_argon2id_pow(challenge: &str, diff: u8) -> String {
        let salt_full: [u8; 32] = Sha256::digest(challenge.as_bytes()).into();
        for n in 0u64.. {
            let candidate = n.to_string();
            let digest = elektrine_core::vault::derive_argon2id_raw(
                candidate.as_bytes(),
                &salt_full[..16],
                ATOMINE_ARGON2_M_KIB,
                ATOMINE_ARGON2_T_COST,
                ATOMINE_ARGON2_P_COST,
            )
            .expect("argon2id derive");
            if has_leading_zero_bits(&*digest, diff) {
                return candidate;
            }
        }
        unreachable!()
    }

    #[test]
    fn argon2id_pow_challenge_verify_and_downgrade_rejection() {
        // Cross-check RFC 9106 Argon2id (t=1, m=256 KiB, p=1, dkLen=32) vector
        // against the inline JS solver and Elixir Atomine.Pow.
        let vec_digest = elektrine_core::vault::derive_argon2id_raw(
            b"0",
            b"0123456789abcdef",
            ATOMINE_ARGON2_M_KIB,
            ATOMINE_ARGON2_T_COST,
            ATOMINE_ARGON2_P_COST,
        )
        .expect("argon2id vector");
        assert_eq!(
            HEXLOWER.encode(&*vec_digest),
            "85c3152d380e4aa74a30554877abd32bc35d426cbb6cf9c9640ce566011bfb52"
        );

        let shared = [0x44u8; 32];
        let a2_gate =
            AtomineEdgeGate::from_seed_with_algorithm_for_test(shared, 4, PowAlgorithm::Argon2id);
        let sha_gate =
            AtomineEdgeGate::from_seed_with_algorithm_for_test(shared, 4, PowAlgorithm::Sha256);
        let now = 1_750_000_000;
        let ua = "Mozilla/5.0 Argon2Test";

        let a2_chal = a2_gate.issue_challenge_with_key("elektrine.com", ua, now, Some(&shared));
        assert!(a2_chal.starts_with("v2."));
        let a2_sol = solve_argon2id_pow(&a2_chal, 4);

        assert!(a2_gate.verify_solution_with_key(
            "elektrine.com:443",
            ua,
            &a2_chal,
            &a2_sol,
            now + 5,
            Some(&shared),
        ));
        assert!(!a2_gate.verify_solution_with_key(
            "other.example",
            ua,
            &a2_chal,
            &a2_sol,
            now + 5,
            Some(&shared),
        ));
        assert!(!a2_gate.verify_solution_with_key(
            "elektrine.com",
            "OtherUA",
            &a2_chal,
            &a2_sol,
            now + 5,
            Some(&shared),
        ));

        // Cross-algorithm downgrade / confusion must fail closed in both directions.
        let sha_chal = sha_gate.issue_challenge_with_key("elektrine.com", ua, now, Some(&shared));
        assert!(sha_chal.starts_with("v1."));
        let sha_sol = solve_pow(&sha_chal, 4);
        assert!(sha_gate.verify_solution_with_key(
            "elektrine.com",
            ua,
            &sha_chal,
            &sha_sol,
            now + 5,
            Some(&shared),
        ));
        assert!(!a2_gate.verify_solution_with_key(
            "elektrine.com",
            ua,
            &sha_chal,
            &sha_sol,
            now + 5,
            Some(&shared),
        ));
        assert!(!sha_gate.verify_solution_with_key(
            "elektrine.com",
            ua,
            &a2_chal,
            &a2_sol,
            now + 5,
            Some(&shared),
        ));
    }

    #[test]
    fn render_challenge_and_captcha_html_respect_adaptive_difficulty_and_algorithm() {
        let gate = AtomineEdgeGate::from_seed_with_algorithm_for_test(
            [0x22u8; 32],
            8,
            PowAlgorithm::Argon2id,
        );
        let chal = gate.issue_challenge_with_difficulty(
            "elektrine.com",
            "Mozilla/5.0",
            1_750_000_000,
            None,
            Some(10),
        );
        let html = String::from_utf8(gate.render_challenge_html("elektrine.com", "/", &chal))
            .expect("utf8 challenge html");
        assert!(html.contains(r#"data-algorithm="argon2id""#));
        assert!(html.contains(r#"data-difficulty="10""#));
        assert!(!html.contains("openssl dgst -sha256"));
        assert!(html.contains("JavaScript is required"));

        let (tok, svg) = gate.issue_captcha_with_key(
            "elektrine.com",
            "Mozilla/5.0",
            1_750_000_000,
            None,
            true,
        );
        let captcha_html = String::from_utf8(gate.render_captcha_html_with_meta(
            "elektrine.com",
            "/",
            &tok,
            &svg,
            Some(&chal),
            None,
        ))
        .expect("utf8 captcha html");
        assert!(captcha_html.contains(r#"data-algorithm="argon2id""#));
        assert!(captcha_html.contains(r#"data-difficulty="10""#));
        assert!(captcha_html.contains(r#"data-submit-btn="submit-btn""#));
        assert!(captcha_html.contains(EDGE_CHECK_SCRIPT));
    }

    #[test]
    fn h6_bound_cookies_reject_client_swap_mode_downgrade_difficulty_downgrade_and_replay() {
        let gate = AtomineEdgeGate::from_seed_for_test([0x55u8; 32], 4);
        let now = 1_750_000_000u64;
        let ua = "Mozilla/5.0 H6Test";

        // Challenge bound to client A cannot be verified by client B
        let chal = gate.issue_challenge_bound("example.com", ua, "v4:198.51.100.0/24", now, None, Some(6));
        let sol = solve_pow(&chal, 6);
        let pre = gate
            .verify_solution_preflight_bound("example.com", ua, "v4:198.51.100.0/24", &chal, &sol, now + 1, None)
            .expect("client A preflight passes");
        assert_eq!(pre.difficulty, 6);
        assert!(AtomineEdgeGate::verify_pow_work(&pre.challenge, &sol, pre.algo, pre.difficulty));
        assert!(
            gate.verify_solution_preflight_bound("example.com", ua, "v4:203.0.113.0/24", &chal, &sol, now + 1, None)
                .is_none(),
            "different client binding must fail preflight"
        );

        // Single-use spent cache rejects replay
        assert!(!gate.is_challenge_spent(&pre.token_id, now + 1));
        assert!(gate.mark_challenge_spent(&pre.token_id, pre.exp, now + 1));
        assert!(gate.is_challenge_spent(&pre.token_id, now + 2));
        assert!(!gate.mark_challenge_spent(&pre.token_id, pre.exp, now + 2));

        // Bound clearance cookie enforces client, solved_mode, and solved_difficulty
        let pow_cookie = gate.issue_clearance_cookie_bound(
            "example.com",
            ua,
            "v4:198.51.100.0/24",
            SolvedGateMode::Pow,
            6,
            now,
            None,
        );
        let pow_hdr = format!("{ATOMINE_COOKIE_NAME}={pow_cookie}");
        assert!(gate.verify_clearance_cookie_bound(
            "example.com",
            ua,
            "v4:198.51.100.0/24",
            &pow_hdr,
            now + 5,
            None,
            Some(crate::rules::AtomineGateMode::Pow),
            6,
        ));
        // Higher difficulty requirement must reject lower solved_difficulty
        assert!(!gate.verify_clearance_cookie_bound(
            "example.com",
            ua,
            "v4:198.51.100.0/24",
            &pow_hdr,
            now + 5,
            None,
            Some(crate::rules::AtomineGateMode::Pow),
            8,
        ));
        // Pow-only cookie cannot satisfy Captcha or Both rule
        assert!(!gate.verify_clearance_cookie_bound(
            "example.com",
            ua,
            "v4:198.51.100.0/24",
            &pow_hdr,
            now + 5,
            None,
            Some(crate::rules::AtomineGateMode::Captcha),
            0,
        ));
        assert!(!gate.verify_clearance_cookie_bound(
            "example.com",
            ua,
            "v4:198.51.100.0/24",
            &pow_hdr,
            now + 5,
            None,
            Some(crate::rules::AtomineGateMode::Both),
            6,
        ));
        // Different client cannot reuse cookie
        assert!(!gate.verify_clearance_cookie_bound(
            "example.com",
            ua,
            "v4:203.0.113.0/24",
            &pow_hdr,
            now + 5,
            None,
            Some(crate::rules::AtomineGateMode::Pow),
            4,
        ));
        // Both-mode cookie satisfies Pow, Captcha, and Both
        let both_cookie = gate.issue_clearance_cookie_bound(
            "example.com",
            ua,
            "v4:198.51.100.0/24",
            SolvedGateMode::Both,
            8,
            now,
            None,
        );
        let both_hdr = format!("{ATOMINE_COOKIE_NAME}={both_cookie}");
        assert!(gate.verify_clearance_cookie_bound(
            "example.com",
            ua,
            "v4:198.51.100.0/24",
            &both_hdr,
            now + 5,
            None,
            Some(crate::rules::AtomineGateMode::Both),
            8,
        ));
        assert!(gate.verify_clearance_cookie_bound(
            "example.com",
            ua,
            "v4:198.51.100.0/24",
            &both_hdr,
            now + 5,
            None,
            Some(crate::rules::AtomineGateMode::Captcha),
            0,
        ));
    }
}

/// Configuration for automatic "under-attack" adaptive Atomine PoW gating.
#[derive(Debug, Clone, Copy)]
pub struct AdaptiveGateConfig {
    /// Per-host sustained RPS threshold (over `window_secs`) that engages host-wide PoW.
    /// `0` disables host-wide auto-triggering.
    pub host_rps_threshold: u64,
    /// Per-source-token RPS threshold (over `window_secs`) that challenges only that source.
    /// `0` disables per-source auto-triggering.
    pub per_source_rps_threshold: u64,
    /// Sliding bucket window in seconds (default 5s).
    pub window_secs: u64,
    /// Minimum duration (seconds) a host remains in under-attack mode after a spike.
    pub hold_secs: u64,
    /// Upper bound for escalated PoW difficulty bits (clamped to <= 26).
    pub max_difficulty: u8,
}

impl Default for AdaptiveGateConfig {
    fn default() -> Self {
        Self {
            host_rps_threshold: 60,
            per_source_rps_threshold: 20,
            window_secs: 5,
            hold_secs: 120,
            max_difficulty: 22,
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct HostAdaptiveState {
    window_id: u64,
    count: u64,
    under_attack_until: u64,
    latched_difficulty: u8,
}

#[derive(Debug, Clone, Copy)]
struct SourceAdaptiveBucket {
    window_id: u64,
    count: u64,
}

struct AdaptiveTables {
    hosts: std::collections::HashMap<String, HostAdaptiveState>,
    sources: std::collections::HashMap<(String, String), SourceAdaptiveBucket>,
}

const MAX_ADAPTIVE_HOSTS: usize = 4_096;
const MAX_ADAPTIVE_SOURCES: usize = 16_384;

/// Lock-light, memory-bounded adaptive PoW controller. Keeps static origins
/// (`atomine_gate: false`) PoW-free during normal traffic and automatically
/// engages and scales Atomine PoW when a host or source token spikes.
pub struct AdaptiveAtomineGate {
    cfg: AdaptiveGateConfig,
    tables: std::sync::Mutex<AdaptiveTables>,
}

impl AdaptiveAtomineGate {
    pub fn new(mut cfg: AdaptiveGateConfig) -> Self {
        cfg.window_secs = cfg.window_secs.max(1);
        cfg.hold_secs = cfg.hold_secs.max(5);
        cfg.max_difficulty = cfg.max_difficulty.clamp(1, 26);
        Self {
            cfg,
            tables: std::sync::Mutex::new(AdaptiveTables {
                hosts: std::collections::HashMap::new(),
                sources: std::collections::HashMap::new(),
            }),
        }
    }

    /// Records a request for `(host, source_token)` at `now_secs` and returns
    /// `Some(difficulty_bits)` if adaptive under-attack PoW should be enforced.
    pub fn observe(
        &self,
        host: &str,
        source_token: &str,
        now_secs: u64,
        base_difficulty: u8,
    ) -> Option<u8> {
        if self.cfg.host_rps_threshold == 0 && self.cfg.per_source_rps_threshold == 0 {
            return None;
        }
        let norm_host = host.trim().to_ascii_lowercase();
        if norm_host.is_empty() {
            return None;
        }
        let window_id = now_secs / self.cfg.window_secs;
        let base_diff = base_difficulty.clamp(1, self.cfg.max_difficulty);

        let mut guard = self.tables.lock().unwrap_or_else(|e| e.into_inner());

        // Prune expired buckets if tables approach their hard RAM cap.
        if guard.hosts.len() >= MAX_ADAPTIVE_HOSTS && !guard.hosts.contains_key(&norm_host) {
            guard
                .hosts
                .retain(|_, st| st.window_id == window_id || now_secs < st.under_attack_until);
            if guard.hosts.len() >= MAX_ADAPTIVE_HOSTS {
                guard.hosts.clear();
            }
        }
        let source_key = (norm_host.clone(), source_token.to_string());
        if guard.sources.len() >= MAX_ADAPTIVE_SOURCES && !guard.sources.contains_key(&source_key) {
            guard.sources.retain(|_, b| b.window_id == window_id);
            if guard.sources.len() >= MAX_ADAPTIVE_SOURCES {
                guard.sources.clear();
            }
        }

        // 1. Update host-wide window and under-attack latch
        let host_state = guard
            .hosts
            .entry(norm_host)
            .or_insert(HostAdaptiveState {
                window_id,
                count: 0,
                under_attack_until: 0,
                latched_difficulty: base_diff,
            });
        if host_state.window_id != window_id {
            host_state.window_id = window_id;
            host_state.count = 0;
        }
        host_state.count = host_state.count.saturating_add(1);

        if self.cfg.host_rps_threshold > 0 {
            let threshold_reqs = self
                .cfg
                .host_rps_threshold
                .saturating_mul(self.cfg.window_secs);
            if host_state.count >= threshold_reqs {
                let escalated = if host_state.count >= threshold_reqs.saturating_mul(5) {
                    base_diff.saturating_add(4).min(self.cfg.max_difficulty)
                } else if host_state.count >= threshold_reqs.saturating_mul(2) {
                    base_diff.saturating_add(2).min(self.cfg.max_difficulty)
                } else {
                    base_diff
                };
                if now_secs < host_state.under_attack_until {
                    host_state.latched_difficulty = host_state.latched_difficulty.max(escalated);
                } else {
                    host_state.latched_difficulty = escalated;
                }
                host_state.under_attack_until = now_secs.saturating_add(self.cfg.hold_secs);
            }
        }

        if now_secs < host_state.under_attack_until {
            return Some(host_state.latched_difficulty);
        }

        // 2. Per-source burst protection (challenges only the abusive source token)
        if self.cfg.per_source_rps_threshold > 0 && !source_token.is_empty() {
            let src_bucket = guard
                .sources
                .entry(source_key)
                .or_insert(SourceAdaptiveBucket {
                    window_id,
                    count: 0,
                });
            if src_bucket.window_id != window_id {
                src_bucket.window_id = window_id;
                src_bucket.count = 0;
            }
            src_bucket.count = src_bucket.count.saturating_add(1);
            let src_threshold_reqs = self
                .cfg
                .per_source_rps_threshold
                .saturating_mul(self.cfg.window_secs);
            if src_bucket.count >= src_threshold_reqs {
                return Some(base_diff);
            }
        }

        None
    }
}
