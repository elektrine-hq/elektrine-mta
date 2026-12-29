//! Boyle-Gilboa-Ishai (CCS 2016) 2-Server Distributed Point Function PIR
//! (`elektrine-dpf-pir-v1`) using fixed-key AES-128 Davies-Meyer PRG.
//!
//! Designed for sub-millisecond 2-server private retrieval across Elektrine's
//! two independent AMD SEV-SNP edge nodes (`ca-edge-01` and `nl-edge-01`) for:
//! - Key Transparency recipient public key lookups (hides who you're emailing/DMing)
//! - Nerve password breach checks (true 1-of-N private check, zero prefix leak)
//!
//! Matches `Elektrine.Security.DpfPir` (Elixir) and `dpf_pir_client.js` (JS)
//! byte-for-byte.

use alloc::vec;
use alloc::vec::Vec;

use aes_gcm::aes::Aes128;
use aes_gcm::aes::cipher::{BlockCipherEncrypt, KeyInit};

use crate::{CoreError, fill_random};

/// Fixed 16-byte public AES-128 key for the Davies-Meyer MMO PRG `AES_K(x) ^ x`.
pub const DPF_AES_FIXED_KEY: [u8; 16] = *b"elektrine-dpf-v1";
pub const DPF_MAX_DOMAIN_BITS: u8 = 20;
pub const DPF_VERSION: u8 = 1;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DpfCorrectionWord {
    pub s_cw: [u8; 16],
    pub t_cw_l: u8,
    pub t_cw_r: u8,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DpfKey {
    pub party: u8,
    pub domain_bits: u8,
    pub root_seed: [u8; 16],
    pub cws: Vec<DpfCorrectionWord>,
}

#[inline]
fn aes_mmo_block(cipher: &Aes128, input: [u8; 16]) -> [u8; 16] {
    let mut block = aes_gcm::aes::Block::from(input);
    cipher.encrypt_block(&mut block);
    let mut out = [0u8; 16];
    for i in 0..16 {
        out[i] = block[i] ^ input[i];
    }
    out
}

/// Fixed-key AES-128 Davies-Meyer length-doubling PRG:
/// `seed (16B, LSB=0) -> (s_L, t_L, s_R, t_R)`.
#[inline]
fn prg_expand(cipher: &Aes128, seed: &[u8; 16]) -> ([u8; 16], u8, [u8; 16], u8) {
    let mut in_l = *seed;
    in_l[15] &= 0xFE;
    let mut in_r = in_l;
    in_r[15] |= 0x01;

    let mut raw_l = aes_mmo_block(cipher, in_l);
    let mut raw_r = aes_mmo_block(cipher, in_r);

    let t_l = raw_l[15] & 1;
    let t_r = raw_r[15] & 1;
    raw_l[15] &= 0xFE;
    raw_r[15] &= 0xFE;

    (raw_l, t_l, raw_r, t_r)
}

#[inline]
fn xor16(a: &[u8; 16], b: &[u8; 16]) -> [u8; 16] {
    let mut out = [0u8; 16];
    for i in 0..16 {
        out[i] = a[i] ^ b[i];
    }
    out
}

impl DpfKey {
    /// Serializes to compact binary (`2 + 16 + 17 * domain_bits` bytes; 290B for 2^16).
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(2 + 16 + self.cws.len() * 17);
        out.push(DPF_VERSION);
        out.push(((self.party & 1) << 7) | (self.domain_bits & 0x7F));
        out.extend_from_slice(&self.root_seed);
        for cw in &self.cws {
            out.extend_from_slice(&cw.s_cw);
            out.push(((cw.t_cw_l & 1) << 1) | (cw.t_cw_r & 1));
        }
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CoreError> {
        if bytes.len() < 18 || bytes[0] != DPF_VERSION {
            return Err(CoreError::MalformedEnvelope);
        }
        let party = (bytes[1] >> 7) & 1;
        let domain_bits = bytes[1] & 0x7F;
        if domain_bits == 0 || domain_bits > DPF_MAX_DOMAIN_BITS {
            return Err(CoreError::MalformedEnvelope);
        }
        let expected_len = 18 + (domain_bits as usize) * 17;
        if bytes.len() != expected_len {
            return Err(CoreError::MalformedEnvelope);
        }
        let mut root_seed = [0u8; 16];
        root_seed.copy_from_slice(&bytes[2..18]);
        root_seed[15] &= 0xFE;

        let mut cws = Vec::with_capacity(domain_bits as usize);
        let mut off = 18;
        for _ in 0..domain_bits {
            let mut s_cw = [0u8; 16];
            s_cw.copy_from_slice(&bytes[off..off + 16]);
            s_cw[15] &= 0xFE;
            let flags = bytes[off + 16];
            cws.push(DpfCorrectionWord {
                s_cw,
                t_cw_l: (flags >> 1) & 1,
                t_cw_r: flags & 1,
            });
            off += 17;
        }
        Ok(Self {
            party,
            domain_bits,
            root_seed,
            cws,
        })
    }
}

/// Generates a pair of 2-server BGI-16 DPF keys `(key_0, key_1)` whose leaf
/// control bits XOR to `1` strictly at `alpha` and `0` everywhere else.
pub fn dpf_gen(alpha: u32, domain_bits: u8) -> Result<(DpfKey, DpfKey), CoreError> {
    if domain_bits == 0 || domain_bits > DPF_MAX_DOMAIN_BITS {
        return Err(CoreError::MalformedEnvelope);
    }
    let domain_size = 1u32 << domain_bits;
    if alpha >= domain_size {
        return Err(CoreError::MalformedEnvelope);
    }

    let cipher = Aes128::new((&DPF_AES_FIXED_KEY).into());
    let mut s0 = [0u8; 16];
    let mut s1 = [0u8; 16];
    fill_random(&mut s0)?;
    fill_random(&mut s1)?;
    s0[15] &= 0xFE;
    s1[15] &= 0xFE;
    let root0 = s0;
    let root1 = s1;

    let mut t0: u8 = 0;
    let mut t1: u8 = 1;
    let mut cws = Vec::with_capacity(domain_bits as usize);

    for level in 0..domain_bits {
        let bit_pos = domain_bits - 1 - level;
        let a_i = ((alpha >> bit_pos) & 1) as u8;

        let (s0_l, t0_l, s0_r, t0_r) = prg_expand(&cipher, &s0);
        let (s1_l, t1_l, s1_r, t1_r) = prg_expand(&cipher, &s1);

        let s_cw = if a_i == 0 {
            xor16(&s0_r, &s1_r)
        } else {
            xor16(&s0_l, &s1_l)
        };
        let t_cw_l = t0_l ^ t1_l ^ a_i ^ 1;
        let t_cw_r = t0_r ^ t1_r ^ a_i;

        cws.push(DpfCorrectionWord {
            s_cw,
            t_cw_l,
            t_cw_r,
        });

        let (s0_keep, t0_keep, s1_keep, t1_keep, t_cw_keep) = if a_i == 0 {
            (s0_l, t0_l, s1_l, t1_l, t_cw_l)
        } else {
            (s0_r, t0_r, s1_r, t1_r, t_cw_r)
        };

        s0 = if t0 == 1 { xor16(&s0_keep, &s_cw) } else { s0_keep };
        t0 = t0_keep ^ (t0 & t_cw_keep);
        s1 = if t1 == 1 { xor16(&s1_keep, &s_cw) } else { s1_keep };
        t1 = t1_keep ^ (t1 & t_cw_keep);
    }

    Ok((
        DpfKey {
            party: 0,
            domain_bits,
            root_seed: root0,
            cws: cws.clone(),
        },
        DpfKey {
            party: 1,
            domain_bits,
            root_seed: root1,
            cws,
        },
    ))
}

/// Evaluates the full DPF tree over `0..num_items`, returning `bits[x] in {0, 1}`.
pub fn dpf_eval_full_bits(key: &DpfKey, num_items: usize) -> Result<Vec<u8>, CoreError> {
    if key.domain_bits == 0
        || key.domain_bits > DPF_MAX_DOMAIN_BITS
        || key.cws.len() != key.domain_bits as usize
    {
        return Err(CoreError::MalformedEnvelope);
    }
    let full_size = 1usize << key.domain_bits;
    let target = num_items.min(full_size);
    if target == 0 {
        return Ok(Vec::new());
    }

    let cipher = Aes128::new((&DPF_AES_FIXED_KEY).into());
    let mut cur_seeds = vec![key.root_seed];
    let mut cur_bits = vec![key.party & 1];

    for (level, cw) in key.cws.iter().enumerate() {
        let remaining = (key.domain_bits as usize) - 1 - level;
        let max_nodes_needed = target.div_ceil(1usize << remaining);
        let next_cap = (cur_seeds.len() * 2).min(max_nodes_needed);
        let mut next_seeds = Vec::with_capacity(next_cap);
        let mut next_bits = Vec::with_capacity(next_cap);

        for idx in 0..cur_seeds.len() {
            let (s_l, t_l, s_r, t_r) = prg_expand(&cipher, &cur_seeds[idx]);
            let t = cur_bits[idx];

            if next_seeds.len() < next_cap {
                next_seeds.push(if t == 1 { xor16(&s_l, &cw.s_cw) } else { s_l });
                next_bits.push(t_l ^ (t & cw.t_cw_l));
            }
            if next_seeds.len() < next_cap {
                next_seeds.push(if t == 1 { xor16(&s_r, &cw.s_cw) } else { s_r });
                next_bits.push(t_r ^ (t & cw.t_cw_r));
            }
        }
        cur_seeds = next_seeds;
        cur_bits = next_bits;
    }

    cur_bits.truncate(target);
    Ok(cur_bits)
}

/// Evaluates a 2-server PIR query against a flat table of `record_len`-byte rows.
pub fn dpf_pir_eval_flat_table(
    key: &DpfKey,
    flat_table: &[u8],
    record_len: usize,
) -> Result<Vec<u8>, CoreError> {
    if record_len == 0 || !flat_table.len().is_multiple_of(record_len) {
        return Err(CoreError::MalformedEnvelope);
    }
    let num_items = flat_table.len() / record_len;
    let bits = dpf_eval_full_bits(key, num_items)?;
    let mut acc = vec![0u8; record_len];

    for (i, &bit) in bits.iter().enumerate() {
        let mask = 0u8.wrapping_sub(bit & 1);
        let row = &flat_table[i * record_len..(i + 1) * record_len];
        for j in 0..record_len {
            acc[j] ^= row[j] & mask;
        }
    }
    Ok(acc)
}

/// Combines the XOR shares returned by Server 0 and Server 1 to recover `D[alpha]`.
pub fn dpf_pir_combine(share0: &[u8], share1: &[u8]) -> Result<Vec<u8>, CoreError> {
    if share0.len() != share1.len() {
        return Err(CoreError::MalformedEnvelope);
    }
    Ok(share0.iter().zip(share1.iter()).map(|(a, b)| a ^ b).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dpf_pir_recovers_exact_record_and_each_share_hides_index() {
        let domain_bits = 10u8; // 1024 records
        let record_len = 64usize;
        let num_items = 1usize << domain_bits;
        let mut flat = vec![0u8; num_items * record_len];
        for i in 0..num_items {
            for j in 0..record_len {
                flat[i * record_len + j] = ((i * 31 + j * 17 + 7) & 0xFF) as u8;
            }
        }

        for &alpha in &[0u32, 1, 42, 511, 512, 1023] {
            let (k0, k1) = dpf_gen(alpha, domain_bits).unwrap();
            let k0_rt = DpfKey::from_bytes(&k0.to_bytes()).unwrap();
            let k1_rt = DpfKey::from_bytes(&k1.to_bytes()).unwrap();
            assert_eq!(k0, k0_rt);
            assert_eq!(k1, k1_rt);

            let b0 = dpf_eval_full_bits(&k0_rt, num_items).unwrap();
            let b1 = dpf_eval_full_bits(&k1_rt, num_items).unwrap();
            for i in 0..num_items {
                assert_eq!(b0[i] ^ b1[i], if i as u32 == alpha { 1 } else { 0 });
            }

            let s0 = dpf_pir_eval_flat_table(&k0_rt, &flat, record_len).unwrap();
            let s1 = dpf_pir_eval_flat_table(&k1_rt, &flat, record_len).unwrap();
            let recovered = dpf_pir_combine(&s0, &s1).unwrap();
            let expected = &flat[alpha as usize * record_len..(alpha as usize + 1) * record_len];
            assert_eq!(recovered.as_slice(), expected);
            assert_ne!(s0.as_slice(), expected);
            assert_ne!(s1.as_slice(), expected);
        }
    }
}
