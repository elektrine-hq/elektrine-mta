use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};

use data_encoding::{HEXLOWER, HEXLOWER_PERMISSIVE};
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

pub const ATOMINE_COOKIE_NAME: &str = "_elektrine_edge_pow";
pub const ATOMINE_VERIFY_PATH: &str = "/__atomine_edge/verify";
pub const ATOMINE_CHALLENGE_TTL_SECS: u64 = 300;
pub const ATOMINE_CLEARANCE_TTL_SECS: u64 = 86_400;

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

/// Static inline SHA-256 proof-of-work solver script rendered by the edge
/// Atomine Gate page. Keep in sync with `ElektrineWeb.AtomineGate.inline_scripts/0`
/// so the signed frontend manifest allowlists its SHA-256 hash for Nerve.
pub const EDGE_CHECK_SCRIPT: &str = r#"(async () => {
  const form = document.getElementById('f');
  const chal = form.dataset.challenge;
  const diff = Number.parseInt(form.dataset.difficulty, 10);
  const solEl = document.getElementById('sol');
  const statusEl = document.getElementById('status');
  const retryEl = document.getElementById('retry');
  const enc = new TextEncoder();
  const K = new Uint32Array([
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
  ]);
  const W = new Uint32Array(64);
  const sha256 = (bytes) => {
    const len = bytes.length;
    const total = ((len + 9 + 63) & ~63);
    const buf = new Uint8Array(total);
    buf.set(bytes);
    buf[len] = 0x80;
    const dv = new DataView(buf.buffer);
    const bitLen = len * 8;
    dv.setUint32(total - 8, Math.floor(bitLen / 0x100000000), false);
    dv.setUint32(total - 4, bitLen >>> 0, false);
    let h0 = 0x6a09e667, h1 = 0xbb67ae85, h2 = 0x3c6ef372, h3 = 0xa54ff53a;
    let h4 = 0x510e527f, h5 = 0x9b05688c, h6 = 0x1f83d9ab, h7 = 0x5be0cd19;
    for (let off = 0; off < total; off += 64) {
      for (let i = 0; i < 16; i++) W[i] = dv.getUint32(off + i * 4, false);
      for (let i = 16; i < 64; i++) {
        const s0 = ((W[i-15] >>> 7) | (W[i-15] << 25)) ^ ((W[i-15] >>> 18) | (W[i-15] << 14)) ^ (W[i-15] >>> 3);
        const s1 = ((W[i-2] >>> 17) | (W[i-2] << 15)) ^ ((W[i-2] >>> 19) | (W[i-2] << 13)) ^ (W[i-2] >>> 10);
        W[i] = (W[i-16] + s0 + W[i-7] + s1) >>> 0;
      }
      let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
      for (let i = 0; i < 64; i++) {
        const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
        const ch = (e & f) ^ (~e & g);
        const t1 = (h + S1 + ch + K[i] + W[i]) >>> 0;
        const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
        const maj = (a & b) ^ (a & c) ^ (b & c);
        const t2 = (S0 + maj) >>> 0;
        h = g; g = f; f = e; e = (d + t1) >>> 0;
        d = c; c = b; b = a; a = (t1 + t2) >>> 0;
      }
      h0 = (h0 + a) >>> 0; h1 = (h1 + b) >>> 0; h2 = (h2 + c) >>> 0; h3 = (h3 + d) >>> 0;
      h4 = (h4 + e) >>> 0; h5 = (h5 + f) >>> 0; h6 = (h6 + g) >>> 0; h7 = (h7 + h) >>> 0;
    }
    const out = new Uint8Array(32);
    const odv = new DataView(out.buffer);
    odv.setUint32(0, h0, false); odv.setUint32(4, h1, false);
    odv.setUint32(8, h2, false); odv.setUint32(12, h3, false);
    odv.setUint32(16, h4, false); odv.setUint32(20, h5, false);
    odv.setUint32(24, h6, false); odv.setUint32(28, h7, false);
    return out;
  };
  const hasZeros = (bytes, bits) => {
    let rem = bits;
    for (let i = 0; i < bytes.length && rem > 0; i++) {
      const b = bytes[i];
      if (rem >= 8) {
        if (b !== 0) return false;
        rem -= 8;
      } else {
        const mask = 0xff << (8 - rem);
        return (b & mask) === 0;
      }
    }
    return true;
  };
  retryEl.addEventListener('click', () => window.location.reload());
  statusEl.textContent = 'Checking browser...';
  await new Promise((r) => requestAnimationFrame(() => setTimeout(r, 0)));
  const t0 = performance.now();
  const prefix = chal + ':';
  for (let n = 0; ; n++) {
    if (hasZeros(sha256(enc.encode(prefix + n)), diff)) {
      solEl.value = String(n);
      form.dataset.state = 'done';
      statusEl.textContent = 'Verified. Continuing...';
      form.submit();
      return;
    }
    if ((n & 4095) === 4095) {
      if (performance.now() - t0 > 300) {
        statusEl.textContent = 'Checking browser (' + (n + 1) + ')...';
      }
      await new Promise((r) => setTimeout(r, 0));
    }
  }
})();"#;

const ASSET_GEIST_WOFF2: &[u8] = include_bytes!("../assets/Geist-latin.woff2");
const ASSET_GEIST_MONO_WOFF2: &[u8] = include_bytes!("../assets/GeistMono-latin.woff2");
const ASSET_GEIST_PIXEL_WOFF2: &[u8] = include_bytes!("../assets/GeistPixel-latin.woff2");
const ASSET_GUARD_WEBP: &[u8] = include_bytes!("../assets/guard.webp");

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
}

impl AtomineEdgeGate {
    pub fn generate(difficulty: u8) -> Self {
        let mut secret = Zeroizing::new([0u8; 32]);
        let _ = getrandom::fill(&mut *secret);
        Self {
            secret,
            difficulty: difficulty.clamp(1, 26),
        }
    }

    #[cfg(test)]
    pub fn from_seed_for_test(secret: [u8; 32], difficulty: u8) -> Self {
        Self {
            secret: Zeroizing::new(secret),
            difficulty: difficulty.clamp(1, 26),
        }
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
        let exp = now_secs.saturating_add(ATOMINE_CHALLENGE_TTL_SECS);
        let mut nonce = [0u8; 16];
        let _ = getrandom::fill(&mut nonce);
        let nonce_hex = HEXLOWER.encode(&nonce);
        let (scope_host, _) = cookie_scope(host);
        let ua_hash = ua_sha256_hex(user_agent);
        let msg = format!(
            "v1|chal|{scope_host}|{ua_hash}|{exp}|{}|{nonce_hex}",
            self.difficulty
        );
        let key = shared_secret.unwrap_or(&*self.secret);
        let mac_hex = sign_hex_with_key(key, msg.as_bytes());
        format!("v1.{exp}.{}.{nonce_hex}.{mac_hex}", self.difficulty)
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
        let mut parts = challenge.trim().split('.');
        let Some("v1") = parts.next() else {
            return false;
        };
        let Some(exp_str) = parts.next() else {
            return false;
        };
        let Some(diff_str) = parts.next() else {
            return false;
        };
        let Some(nonce_hex) = parts.next() else {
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
        let Ok(diff) = diff_str.parse::<u8>() else {
            return false;
        };
        if diff < self.difficulty || !(1..=32).contains(&diff) {
            return false;
        }

        let trimmed_sol = solution.trim();
        if trimmed_sol.is_empty() || trimmed_sol.len() > 128 {
            return false;
        }

        let (scope_host, _) = cookie_scope(host);
        let ua_hash = ua_sha256_hex(user_agent);
        let msg = format!("v1|chal|{scope_host}|{ua_hash}|{exp}|{diff}|{nonce_hex}");
        let key = shared_secret.unwrap_or(&*self.secret);
        if !verify_hex_with_key(key, msg.as_bytes(), mac_hex) {
            return false;
        }

        let pow_input = format!("{}:{trimmed_sol}", challenge.trim());
        let digest: [u8; 32] = Sha256::digest(pow_input.as_bytes()).into();
        has_leading_zero_bits(&digest, diff)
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
        let diff = self.difficulty;
        let verify_path = ATOMINE_VERIFY_PATH;
        let asset_base = "";
        let shell_script = escape_html(&render_shell_solver_script(challenge, diff));
        let wasm_meta_tag = match wasm_integrity_json.map(str::trim).filter(|s| !s.is_empty()) {
            Some(json) => format!(
                "<meta name=\"elektrine-wasm-integrity\" content=\"{}\">\n",
                escape_html(json)
            ),
            None => String::new(),
        };
        let theme_script = EDGE_THEME_SCRIPT;
        let check_script = EDGE_CHECK_SCRIPT;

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
<link rel="preload" as="image" href="{asset_base}/__atomine_gate/art/guard.webp">
<script>
{theme_script}
</script>
<style>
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
  body {{
    min-height: 100dvh;
    margin: 0;
    background: var(--color-base-100);
    color: var(--color-base-content);
    font-family: 'Geist', ui-sans-serif, system-ui, -apple-system, sans-serif;
    display: grid;
    place-items: center;
    padding: 1.5rem 1.25rem;
  }}
  .wrap {{ width: min(27rem, 100%); }}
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
    background-image: url('{asset_base}/__atomine_gate/art/guard.webp');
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
    -webkit-mask-image: url('{asset_base}/__atomine_gate/art/guard.webp');
    -webkit-mask-position: center top;
    -webkit-mask-repeat: no-repeat;
    -webkit-mask-size: contain;
    mask-image: url('{asset_base}/__atomine_gate/art/guard.webp');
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
    margin-bottom: .5rem;
  }}
  .brand {{
    display: inline-flex;
    align-items: center;
    gap: .45rem;
    color: color-mix(in srgb, var(--color-base-content) 65%, transparent);
  }}
  .brand svg {{ width: 1.05rem; height: auto; display: block; }}
  .brand span {{ font-size: .75rem; font-weight: 600; letter-spacing: .04em; }}
  h1 {{
    margin: 0;
    font-family: 'Geist Pixel', 'Geist Mono', ui-monospace, monospace;
    font-size: 1.5rem;
    font-weight: 400;
    line-height: 1.15;
  }}
  .lead, noscript p, label {{
    margin: .45rem 0 0;
    color: color-mix(in srgb, var(--color-base-content) 68%, transparent);
    font-size: .875rem;
    line-height: 1.55;
  }}
  label {{ display: block; }}
  form {{ margin-top: 1.1rem; }}
  .status-line {{
    display: flex;
    align-items: center;
    gap: .75rem;
    padding: .7rem .875rem;
    border: 1px solid var(--color-base-300);
    background: var(--color-base-100);
  }}
  .blocks {{ display: inline-flex; gap: 3px; flex-shrink: 0; }}
  .blocks i {{
    display: block;
    width: 7px;
    height: 14px;
    opacity: .22;
    animation: gate-step 1.1s steps(1, end) infinite;
  }}
  .blocks .b1 {{ background: var(--color-error); animation-delay: 0s; }}
  .blocks .b2 {{ background: var(--color-accent); animation-delay: .18s; }}
  .blocks .b3 {{ background: var(--color-warning); animation-delay: .36s; }}
  .blocks .b4 {{ background: var(--color-gray); animation-delay: .54s; }}
  .blocks .b5 {{ background: var(--color-primary); animation-delay: .72s; }}
  form[data-state="done"] .blocks i {{ animation: none; opacity: 1; }}
  form[data-state="error"] .blocks i {{ animation: none; opacity: .2; }}
  form[data-state="error"] .blocks .b1 {{ opacity: 1; }}
  @keyframes gate-step {{
    0%, 35% {{ opacity: 1; }}
    36%, 100% {{ opacity: .22; }}
  }}
  @media (prefers-reduced-motion: reduce) {{
    .blocks i {{ animation: none; opacity: .85; }}
  }}
  .status {{
    margin: 0;
    font-family: 'Geist Mono', ui-monospace, monospace;
    font-size: .8125rem;
    font-variant-numeric: tabular-nums;
    line-height: 1.35;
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
      <form id="f" method="post" action="{verify_path}" data-challenge="{safe_chal}" data-difficulty="{diff}" data-state="working">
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
        <form method="post" action="{verify_path}">
          <input type="hidden" name="challenge" value="{safe_chal}">
          <input type="hidden" name="return_to" value="{safe_ret}">
          <p>Save the script below, run it with sh, and paste the number it prints.</p>
          <pre>{shell_script}</pre>
          <label for="sol-ns">Result</label>
          <input id="sol-ns" type="text" name="solution" autocomplete="off">
          <button type="submit">Continue</button>
        </form>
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
    host.split(':').next().unwrap_or("").trim().to_ascii_lowercase()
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
        assert!(html.contains("/__atomine_gate/art/guard.webp"));
        assert!(html.contains("/__atomine_gate/fonts/GeistPixel-latin.woff2"));
        assert!(html.contains("border-radius: 0;"));
        assert!(!html.contains("border-radius: 12px"));
        assert!(!html.contains("border-radius: 8px"));

        let sub = String::from_utf8(gate.render_challenge_html("git.elektrine.com", "/", "v1.1.18.aa.bb")).unwrap();
        assert!(sub.contains("/__atomine_gate/art/guard.webp"));
        assert!(sub.contains("rel=\"preload\" as=\"font\" type=\"font/woff2\" crossorigin href=\"/__atomine_gate/fonts/Geist-latin.woff2\""));
        assert!(!sub.contains("elektrine-wasm-integrity"));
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
}
