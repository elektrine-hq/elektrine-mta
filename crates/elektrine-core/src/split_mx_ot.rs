//! Dealerless Oblivious Transfer (Chou-Orlandi base OT on Ristretto255 + IKNP OT extension)
//! and OT-based correlated randomness generators for 2-party Split-MX TLS 1.3:
//! - Boolean byte-wide Beaver AND triples (`(u_a ^ u_b) & (v_a ^ v_b) == w_a ^ w_b`)
//! - `GF(2^128)` Beaver multiplication triples for 2PC AES-GCM GHASH
//! - `F_p` (`p = 2^255 - 19`) Multiplicative-to-Additive (MtA) for 2PC X25519

use alloc::vec;
use alloc::vec::Vec;

use blake3::Hasher as Blake3Hasher;
use crypto_bigint::{NonZero, U256};
use curve25519_dalek::constants::RISTRETTO_BASEPOINT_POINT;
use curve25519_dalek::ristretto::{CompressedRistretto, RistrettoPoint};
use curve25519_dalek::scalar::Scalar;
use sha2::{Digest, Sha256};
use subtle::{Choice as SubtleChoice, ConditionallySelectable, ConstantTimeEq};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{BeaverTripleShareU8, CoreError, fill_random, split_mx_gmw::gf128_mul};

pub const IKNP_KAPPA: usize = 128;
/// KOS15 active-security consistency check padding (256 random check OTs = 32 bytes,
/// giving >= 128-bit statistical security against selective-failure `delta` extraction).
pub const KOS15_CHECK_BITS: usize = 256;
const KOS15_CHECK_BYTES: usize = KOS15_CHECK_BITS / 8;
const KOS15_PROOF_BYTES: usize = 32; // x_check (16B) || t_check (16B)

// ----------------------------------------------------------------------------
// Chou-Orlandi Simplest 1-out-of-2 Random OT on Ristretto255 (128 instances)
// ----------------------------------------------------------------------------

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct BaseOtSender {
    y: Scalar,
    #[zeroize(skip)]
    s_point: RistrettoPoint,
    #[zeroize(skip)]
    t_point: RistrettoPoint,
}

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct BaseOtSenderKeys {
    pub k0: [[u8; 32]; IKNP_KAPPA],
    pub k1: [[u8; 32]; IKNP_KAPPA],
}

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct BaseOtReceiverKeys {
    pub choices: [u8; 16],
    pub chosen_keys: [[u8; 32]; IKNP_KAPPA],
}

impl BaseOtSender {
    pub fn start() -> Result<(Self, [u8; 32]), CoreError> {
        let mut wide = Zeroizing::new([0u8; 64]);
        for _ in 0..16 {
            fill_random(&mut *wide)?;
            let y = Scalar::from_bytes_mod_order_wide(&wide);
            if y == Scalar::ZERO {
                continue;
            }
            let s_point = y * RISTRETTO_BASEPOINT_POINT;
            let s_bytes = s_point.compress().to_bytes();
            if bool::from(s_bytes.ct_eq(&[0u8; 32])) || s_point == RistrettoPoint::default() {
                continue;
            }
            let t_point = y * s_point;
            return Ok((
                Self {
                    y,
                    s_point,
                    t_point,
                },
                s_bytes,
            ));
        }
        Err(CoreError::EntropyUnavailable)
    }

    pub fn finish(
        &self,
        receiver_points: &[[u8; 32]; IKNP_KAPPA],
    ) -> Result<BaseOtSenderKeys, CoreError> {
        let s_bytes = self.s_point.compress().to_bytes();
        let mut k0 = [[0u8; 32]; IKNP_KAPPA];
        let mut k1 = [[0u8; 32]; IKNP_KAPPA];

        for i in 0..IKNP_KAPPA {
            let r_bytes = receiver_points[i];
            if bool::from(r_bytes.ct_eq(&[0u8; 32])) {
                return Err(CoreError::FrostError(
                    "identity base-OT receiver Ristretto point",
                ));
            }
            let r_point = CompressedRistretto(r_bytes)
                .decompress()
                .ok_or(CoreError::FrostError("invalid base-OT Ristretto point"))?;
            if r_point == RistrettoPoint::default() || r_point == self.s_point {
                return Err(CoreError::FrostError(
                    "degenerate base-OT receiver Ristretto point",
                ));
            }
            let yr = self.y * r_point;
            let p0 = yr.compress().to_bytes();
            let p1 = (yr - self.t_point).compress().to_bytes();
            k0[i] = hash_base_ot(i as u16, &s_bytes, &r_bytes, &p0);
            k1[i] = hash_base_ot(i as u16, &s_bytes, &r_bytes, &p1);
        }

        Ok(BaseOtSenderKeys { k0, k1 })
    }
}

pub fn base_ot_receiver_respond(
    s_bytes: &[u8; 32],
    choices: [u8; 16],
) -> Result<(BaseOtReceiverKeys, [[u8; 32]; IKNP_KAPPA]), CoreError> {
    if bool::from(s_bytes.ct_eq(&[0u8; 32])) {
        return Err(CoreError::FrostError(
            "identity base-OT sender Ristretto point",
        ));
    }
    let s_point = CompressedRistretto(*s_bytes)
        .decompress()
        .ok_or(CoreError::FrostError(
            "invalid base-OT sender Ristretto point",
        ))?;
    if s_point == RistrettoPoint::default() {
        return Err(CoreError::FrostError(
            "identity base-OT sender Ristretto point",
        ));
    }
    let mut r_out = [[0u8; 32]; IKNP_KAPPA];
    let mut chosen_keys = [[0u8; 32]; IKNP_KAPPA];
    let mut wide = Zeroizing::new([0u8; 64]);

    for i in 0..IKNP_KAPPA {
        let choice_bit = (choices[i / 8] >> (i % 8)) & 1;
        let (x, r_point, r_bytes) = loop {
            fill_random(&mut *wide)?;
            let x = Scalar::from_bytes_mod_order_wide(&wide);
            if x == Scalar::ZERO {
                continue;
            }
            let base_x = x * RISTRETTO_BASEPOINT_POINT;
            let with_s = base_x + s_point;
            let r_point = RistrettoPoint::conditional_select(
                &base_x,
                &with_s,
                SubtleChoice::from(choice_bit),
            );
            let r_bytes = r_point.compress().to_bytes();
            if bool::from(r_bytes.ct_eq(&[0u8; 32]))
                || r_point == RistrettoPoint::default()
                || r_point == s_point
            {
                continue;
            }
            break (x, r_point, r_bytes);
        };
        let _ = r_point;
        let shared = (x * s_point).compress().to_bytes();
        r_out[i] = r_bytes;
        chosen_keys[i] = hash_base_ot(i as u16, s_bytes, &r_bytes, &shared);
    }

    Ok((
        BaseOtReceiverKeys {
            choices,
            chosen_keys,
        },
        r_out,
    ))
}

fn hash_base_ot(idx: u16, s: &[u8; 32], r: &[u8; 32], p: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"elektrine-co-ot-v1\0");
    h.update(idx.to_le_bytes());
    h.update(s);
    h.update(r);
    h.update(p);
    h.finalize().into()
}

// ----------------------------------------------------------------------------
// IKNP OT Extension (extends 128 base OTs to arbitrary M random OTs in 1 RTT)
// ----------------------------------------------------------------------------

/// Holds the IKNP extension sender state (played Base OT Receiver with secret `delta`).
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct IknpSender {
    delta: [u8; 16],
    seeds: [[u8; 32]; IKNP_KAPPA],
    next_batch_id: u64,
}

/// Holds the IKNP extension receiver state (played Base OT Sender).
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct IknpReceiver {
    seeds0: [[u8; 32]; IKNP_KAPPA],
    seeds1: [[u8; 32]; IKNP_KAPPA],
    next_batch_id: u64,
}

/// Wire message from IKNP Receiver to IKNP Sender for a batch of `num_ots` correlated OTs.
#[derive(Clone, Debug)]
pub struct IknpExtMatrix {
    pub batch_id: u64,
    pub num_ots: usize,
    /// `128` columns, each `num_ots.div_ceil(8)` bytes wide, concatenated.
    pub u_columns: Vec<u8>,
}

/// Sender's output for one IKNP batch: `num_ots` pairs of 128-bit random OT pads `(pad0, pad1)`.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct IknpSenderBatch {
    pub batch_id: u64,
    pub rows_q: Vec<[u8; 16]>,
    pub delta: [u8; 16],
}

/// Receiver's output for one IKNP batch: `num_ots` chosen 128-bit OT pads (`pad_r`).
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct IknpReceiverBatch {
    pub batch_id: u64,
    pub rows_t: Vec<[u8; 16]>,
}

impl IknpSender {
    pub fn from_base_receiver(keys: BaseOtReceiverKeys) -> Self {
        Self {
            delta: keys.choices,
            seeds: keys.chosen_keys,
            next_batch_id: 1,
        }
    }

    pub fn process_matrix(&mut self, msg: &IknpExtMatrix) -> Result<IknpSenderBatch, CoreError> {
        let base_col_bytes = msg.num_ots.div_ceil(8);
        let ext_col_bytes = base_col_bytes
            .checked_add(KOS15_CHECK_BYTES)
            .ok_or(CoreError::FrostError("IKNP matrix size overflow"))?;
        let ext_ots = ext_col_bytes
            .checked_mul(8)
            .ok_or(CoreError::FrostError("IKNP OT count overflow"))?;
        let matrix_bytes = IKNP_KAPPA
            .checked_mul(ext_col_bytes)
            .ok_or(CoreError::FrostError("IKNP matrix byte size overflow"))?;
        let expected_len = matrix_bytes
            .checked_add(KOS15_PROOF_BYTES)
            .ok_or(CoreError::FrostError("IKNP KOS15 wire length overflow"))?;
        if msg.u_columns.len() != expected_len {
            return Err(CoreError::FrostError("IKNP KOS15 matrix size mismatch"));
        }
        if msg.batch_id < self.next_batch_id {
            return Err(CoreError::FrostError("IKNP batch_id replay"));
        }
        self.next_batch_id = msg.batch_id.saturating_add(1);

        let u_matrix = &msg.u_columns[..matrix_bytes];
        let mut x_check = [0u8; 16];
        let mut t_check = [0u8; 16];
        x_check.copy_from_slice(&msg.u_columns[matrix_bytes..matrix_bytes + 16]);
        t_check.copy_from_slice(&msg.u_columns[matrix_bytes + 16..expected_len]);

        let mut q_cols = vec![0u8; matrix_bytes];
        for col in 0..IKNP_KAPPA {
            let offset = col * ext_col_bytes;
            expand_prg(
                &self.seeds[col],
                msg.batch_id,
                &mut q_cols[offset..offset + ext_col_bytes],
            );
            let d_mask = 0u8.wrapping_sub((self.delta[col / 8] >> (col % 8)) & 1);
            let u_slice = &u_matrix[offset..offset + ext_col_bytes];
            let q_slice = &mut q_cols[offset..offset + ext_col_bytes];
            for i in 0..ext_col_bytes {
                q_slice[i] ^= u_slice[i] & d_mask;
            }
        }

        let mut rows_q_ext = transpose_128_by_m(&q_cols, ext_col_bytes, ext_ots);
        q_cols.zeroize();

        // KOS15 active-security consistency check in GF(2^128):
        // Verify sum_j (q_j * chi_j) == t_check ^ (x_check * delta).
        let mut chi_reader = kos15_challenge_xof(msg.batch_id, msg.num_ots, u_matrix);
        let mut q_check = [0u8; 16];
        let mut chi_j = [0u8; 16];
        for row in &rows_q_ext {
            chi_reader.fill(&mut chi_j);
            let term = gf128_mul(row, &chi_j);
            for k in 0..16 {
                q_check[k] ^= term[k];
            }
        }
        let delta_x = gf128_mul(&self.delta, &x_check);
        let mut expected = [0u8; 16];
        for k in 0..16 {
            expected[k] = t_check[k] ^ delta_x[k];
        }
        if !bool::from(q_check.ct_eq(&expected)) {
            rows_q_ext.zeroize();
            return Err(CoreError::FrostError("KOS15 OT consistency check failed"));
        }

        for extra in &mut rows_q_ext[msg.num_ots..] {
            extra.zeroize();
        }
        rows_q_ext.truncate(msg.num_ots);
        Ok(IknpSenderBatch {
            batch_id: msg.batch_id,
            rows_q: rows_q_ext,
            delta: self.delta,
        })
    }
}

impl IknpReceiver {
    pub fn from_base_sender(keys: BaseOtSenderKeys) -> Self {
        Self {
            seeds0: keys.k0,
            seeds1: keys.k1,
            next_batch_id: 1,
        }
    }

    /// Generates an actively-secure KOS15-checked IKNP extension request for `num_ots`
    /// choice bits packed LSB-first in `choice_bits`.
    pub fn extend(
        &mut self,
        choice_bits: &[u8],
        num_ots: usize,
    ) -> Result<(IknpExtMatrix, IknpReceiverBatch), CoreError> {
        let base_col_bytes = num_ots.div_ceil(8);
        if choice_bits.len() < base_col_bytes {
            return Err(CoreError::FrostError("IKNP choice_bits buffer too short"));
        }
        let ext_col_bytes = base_col_bytes
            .checked_add(KOS15_CHECK_BYTES)
            .ok_or(CoreError::FrostError("IKNP matrix size overflow"))?;
        let ext_ots = ext_col_bytes
            .checked_mul(8)
            .ok_or(CoreError::FrostError("IKNP OT count overflow"))?;
        let matrix_bytes = IKNP_KAPPA
            .checked_mul(ext_col_bytes)
            .ok_or(CoreError::FrostError("IKNP matrix byte size overflow"))?;
        let batch_id = self.next_batch_id;
        self.next_batch_id = self.next_batch_id.saturating_add(1);

        let mut ext_choices = Zeroizing::new(vec![0u8; ext_col_bytes]);
        ext_choices[..base_col_bytes].copy_from_slice(&choice_bits[..base_col_bytes]);
        if !num_ots.is_multiple_of(8) && base_col_bytes > 0 {
            let tail_mask = (1u8 << (num_ots % 8)) - 1;
            ext_choices[base_col_bytes - 1] &= tail_mask;
        }
        fill_random(&mut ext_choices[base_col_bytes..])?;

        let mut t_cols = vec![0u8; matrix_bytes];
        let mut g_col = vec![0u8; ext_col_bytes];
        let mut u_columns = vec![0u8; matrix_bytes + KOS15_PROOF_BYTES];

        for col in 0..IKNP_KAPPA {
            let offset = col * ext_col_bytes;
            let t_slice = &mut t_cols[offset..offset + ext_col_bytes];
            expand_prg(&self.seeds0[col], batch_id, t_slice);
            expand_prg(&self.seeds1[col], batch_id, &mut g_col);
            let u_slice = &mut u_columns[offset..offset + ext_col_bytes];
            for i in 0..ext_col_bytes {
                u_slice[i] = t_slice[i] ^ g_col[i] ^ ext_choices[i];
            }
        }

        let mut rows_t_ext = transpose_128_by_m(&t_cols, ext_col_bytes, ext_ots);
        t_cols.zeroize();
        g_col.zeroize();

        // Compute KOS15 GF(2^128) consistency check (x_check, t_check) over all ext_ots rows.
        let mut chi_reader = kos15_challenge_xof(batch_id, num_ots, &u_columns[..matrix_bytes]);
        let mut x_check = [0u8; 16];
        let mut t_check = [0u8; 16];
        let mut chi_j = [0u8; 16];
        for (j, row) in rows_t_ext.iter().enumerate() {
            chi_reader.fill(&mut chi_j);
            let c_mask = 0u8.wrapping_sub((ext_choices[j / 8] >> (j % 8)) & 1);
            let t_term = gf128_mul(row, &chi_j);
            for k in 0..16 {
                x_check[k] ^= chi_j[k] & c_mask;
                t_check[k] ^= t_term[k];
            }
        }
        u_columns[matrix_bytes..matrix_bytes + 16].copy_from_slice(&x_check);
        u_columns[matrix_bytes + 16..matrix_bytes + 32].copy_from_slice(&t_check);

        for extra in &mut rows_t_ext[num_ots..] {
            extra.zeroize();
        }
        rows_t_ext.truncate(num_ots);

        Ok((
            IknpExtMatrix {
                batch_id,
                num_ots,
                u_columns,
            },
            IknpReceiverBatch {
                batch_id,
                rows_t: rows_t_ext,
            },
        ))
    }
}

impl IknpSenderBatch {
    #[inline]
    pub fn hash_pair_32(&self, idx: usize) -> ([u8; 32], [u8; 32]) {
        let q = self.rows_q[idx];
        let mut q_xor = [0u8; 16];
        for i in 0..16 {
            q_xor[i] = q[i] ^ self.delta[i];
        }
        (
            hash_iknp_row(self.batch_id, idx as u64, &q),
            hash_iknp_row(self.batch_id, idx as u64, &q_xor),
        )
    }

    #[inline]
    pub fn hash_pair_16(&self, idx: usize) -> ([u8; 16], [u8; 16]) {
        let (h0, h1) = self.hash_pair_32(idx);
        let mut a = [0u8; 16];
        let mut b = [0u8; 16];
        a.copy_from_slice(&h0[..16]);
        b.copy_from_slice(&h1[..16]);
        (a, b)
    }

    #[inline]
    pub fn hash_pair_bit(&self, idx: usize) -> (u8, u8) {
        let (h0, h1) = self.hash_pair_32(idx);
        (h0[0] & 1, h1[0] & 1)
    }
}

impl IknpReceiverBatch {
    #[inline]
    pub fn hash_chosen_32(&self, idx: usize) -> [u8; 32] {
        hash_iknp_row(self.batch_id, idx as u64, &self.rows_t[idx])
    }

    #[inline]
    pub fn hash_chosen_16(&self, idx: usize) -> [u8; 16] {
        let h = self.hash_chosen_32(idx);
        let mut a = [0u8; 16];
        a.copy_from_slice(&h[..16]);
        a
    }

    #[inline]
    pub fn hash_chosen_bit(&self, idx: usize) -> u8 {
        self.hash_chosen_32(idx)[0] & 1
    }
}

fn expand_prg(seed: &[u8; 32], batch_id: u64, out: &mut [u8]) {
    let mut h = Blake3Hasher::new_keyed(seed);
    h.update(b"elektrine-iknp-prg-v1\0");
    h.update(&batch_id.to_le_bytes());
    let mut reader = h.finalize_xof();
    reader.fill(out);
}

fn kos15_challenge_xof(batch_id: u64, num_ots: usize, u_matrix: &[u8]) -> blake3::OutputReader {
    let mut h = Blake3Hasher::new();
    h.update(b"elektrine-kos15-chi-v1\0");
    h.update(&batch_id.to_le_bytes());
    h.update(&(num_ots as u64).to_le_bytes());
    h.update(u_matrix);
    h.finalize_xof()
}

fn hash_iknp_row(batch_id: u64, idx: u64, row: &[u8; 16]) -> [u8; 32] {
    let mut h = Blake3Hasher::new();
    h.update(b"elektrine-iknp-crh-v1\0");
    h.update(&batch_id.to_le_bytes());
    h.update(&idx.to_le_bytes());
    h.update(row);
    *h.finalize().as_bytes()
}

fn transpose_128_by_m(cols: &[u8], col_bytes: usize, num_ots: usize) -> Vec<[u8; 16]> {
    let mut rows = vec![[0u8; 16]; num_ots];
    for col in 0..IKNP_KAPPA {
        let dst_byte = col / 8;
        let dst_shift = col % 8;
        let col_slice = &cols[col * col_bytes..(col + 1) * col_bytes];
        for (byte_i, &b) in col_slice.iter().enumerate() {
            let base = byte_i * 8;
            let bits_in_byte = (num_ots - base).min(8);
            for bit in 0..bits_in_byte {
                rows[base + bit][dst_byte] |= ((b >> bit) & 1) << dst_shift;
            }
        }
    }
    rows
}

// ----------------------------------------------------------------------------
// Dealerless Boolean Byte-Wide Beaver Triples from Bi-Directional IKNP OT
// ----------------------------------------------------------------------------

/// Given `u_sender` (`count` bytes) on the OT sender side and an IKNP sender batch of
/// `count * 8` OTs where the receiver's choice bits were `v_receiver`, returns
/// `(sender_share_bytes, correction_bytes)` such that `sender_share ^ receiver_share == u_sender & v_receiver`.
pub fn ot_bool_cross_sender(
    u_sender: &[u8],
    batch: &IknpSenderBatch,
) -> Result<(Vec<u8>, Vec<u8>), CoreError> {
    let n = u_sender.len();
    if batch.rows_q.len() != n * 8 {
        return Err(CoreError::FrostError(
            "OT bool cross-term batch length mismatch",
        ));
    }
    let mut share_out = vec![0u8; n];
    let mut corr_out = vec![0u8; n];
    for byte_i in 0..n {
        let u_b = u_sender[byte_i];
        let mut s_byte = 0u8;
        let mut c_byte = 0u8;
        for bit in 0..8 {
            let idx = byte_i * 8 + bit;
            let (p0, p1) = batch.hash_pair_bit(idx);
            let u_bit = (u_b >> bit) & 1;
            s_byte |= p0 << bit;
            c_byte |= (p0 ^ p1 ^ u_bit) << bit;
        }
        share_out[byte_i] = s_byte;
        corr_out[byte_i] = c_byte;
    }
    Ok((share_out, corr_out))
}

/// Completes the receiver's side of `u_sender & v_receiver` using the sender's correction bytes.
pub fn ot_bool_cross_receiver(
    v_receiver: &[u8],
    corr_bytes: &[u8],
    batch: &IknpReceiverBatch,
) -> Result<Vec<u8>, CoreError> {
    let n = v_receiver.len();
    if corr_bytes.len() != n || batch.rows_t.len() != n * 8 {
        return Err(CoreError::FrostError(
            "OT bool cross-term receiver length mismatch",
        ));
    }
    let mut share_out = vec![0u8; n];
    for byte_i in 0..n {
        let v_b = v_receiver[byte_i];
        let c_b = corr_bytes[byte_i];
        let mut s_byte = 0u8;
        for bit in 0..8 {
            let idx = byte_i * 8 + bit;
            let pr = batch.hash_chosen_bit(idx);
            let v_bit = (v_b >> bit) & 1;
            let c_bit = (c_b >> bit) & 1;
            s_byte |= (pr ^ (v_bit & c_bit)) << bit;
        }
        share_out[byte_i] = s_byte;
    }
    Ok(share_out)
}

/// Combines local `(u, v)` and both OT cross-term shares (`u_self & v_peer`, `u_peer & v_self`)
/// into genuine dealerless byte-wide Beaver triples.
pub fn assemble_bool_beaver_triples(
    u: &[u8],
    v: &[u8],
    cross_out: &[u8],
    cross_in: &[u8],
) -> Result<Vec<BeaverTripleShareU8>, CoreError> {
    let n = u.len();
    if v.len() != n || cross_out.len() != n || cross_in.len() != n {
        return Err(CoreError::FrostError(
            "Beaver triple vector length mismatch",
        ));
    }
    let mut out = Vec::with_capacity(n);
    for i in 0..n {
        let w = (u[i] & v[i]) ^ cross_out[i] ^ cross_in[i];
        out.push(BeaverTripleShareU8 {
            u: u[i],
            v: v[i],
            w,
        });
    }
    Ok(out)
}

// ----------------------------------------------------------------------------
// Dealerless GF(2^128) Beaver Triples (for interactive 2PC AES-GCM GHASH)
// ----------------------------------------------------------------------------

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct Gf128BeaverTripleShare {
    pub u: [u8; 16],
    pub v: [u8; 16],
    pub w: [u8; 16],
}

/// Computes the `k`-th bit-weight `U * x^k` in NIST SP 800-38D `GF(2^128)` (where bit `k`
/// of a 128-bit big-endian element `V` is `(V[k / 8] >> (7 - (k % 8))) & 1`, corresponding
/// to `x^k` in NIST's reflected representation).
fn gf128_basis_element(k: usize) -> [u8; 16] {
    let mut b = [0u8; 16];
    b[k / 8] = 1u8 << (7 - (k % 8));
    b
}

/// Extracts bit `k` (in NIST SP 800-38D big-endian bit order) packed LSB-first for IKNP choices.
pub fn gf128_pack_choice_bits(elements: &[[u8; 16]]) -> Vec<u8> {
    let mut out = vec![0u8; elements.len() * 16];
    for (elem_idx, v) in elements.iter().enumerate() {
        for k in 0..128 {
            let bit = (v[k / 8] >> (7 - (k % 8))) & 1;
            let flat = elem_idx * 128 + k;
            out[flat / 8] |= bit << (flat % 8);
        }
    }
    out
}

pub type Gf128CrossSenderOutput = (Vec<[u8; 16]>, Vec<[u8; 16]>);

/// Sender side of `U_sender * V_receiver` in `GF(2^128)` for `count` parallel elements
/// (`count * 128` correlated OTs).
pub fn ot_gf128_cross_sender(
    u_sender: &[[u8; 16]],
    batch: &IknpSenderBatch,
) -> Result<Gf128CrossSenderOutput, CoreError> {
    let count = u_sender.len();
    if batch.rows_q.len() != count * 128 {
        return Err(CoreError::FrostError(
            "OT GF128 sender batch length mismatch",
        ));
    }
    let mut shares = Vec::with_capacity(count);
    let mut corrections = Vec::with_capacity(count * 128);

    for (elem_idx, u) in u_sender.iter().enumerate() {
        let mut acc = [0u8; 16];
        for k in 0..128 {
            let idx = elem_idx * 128 + k;
            let (p0, p1) = batch.hash_pair_16(idx);
            let term = gf128_mul(u, &gf128_basis_element(k));
            let mut corr = [0u8; 16];
            for j in 0..16 {
                acc[j] ^= p0[j];
                corr[j] = p0[j] ^ p1[j] ^ term[j];
            }
            corrections.push(corr);
        }
        shares.push(acc);
    }

    Ok((shares, corrections))
}

/// Receiver side of `U_sender * V_receiver` in `GF(2^128)` for `count` parallel elements.
pub fn ot_gf128_cross_receiver(
    v_receiver: &[[u8; 16]],
    corrections: &[[u8; 16]],
    batch: &IknpReceiverBatch,
) -> Result<Vec<[u8; 16]>, CoreError> {
    let count = v_receiver.len();
    if corrections.len() != count * 128 || batch.rows_t.len() != count * 128 {
        return Err(CoreError::FrostError("OT GF128 receiver length mismatch"));
    }
    let mut shares = Vec::with_capacity(count);
    for (elem_idx, v) in v_receiver.iter().enumerate() {
        let mut acc = [0u8; 16];
        for k in 0..128 {
            let idx = elem_idx * 128 + k;
            let pr = batch.hash_chosen_16(idx);
            let mask = 0u8.wrapping_sub((v[k / 8] >> (7 - (k % 8))) & 1);
            let c = &corrections[idx];
            for j in 0..16 {
                acc[j] ^= pr[j] ^ (c[j] & mask);
            }
        }
        shares.push(acc);
    }
    Ok(shares)
}

pub fn assemble_gf128_beaver_triples(
    u: &[[u8; 16]],
    v: &[[u8; 16]],
    cross_out: &[[u8; 16]],
    cross_in: &[[u8; 16]],
) -> Result<Vec<Gf128BeaverTripleShare>, CoreError> {
    let n = u.len();
    if v.len() != n || cross_out.len() != n || cross_in.len() != n {
        return Err(CoreError::FrostError("GF128 Beaver triple length mismatch"));
    }
    let mut out = Vec::with_capacity(n);
    for i in 0..n {
        let uv = gf128_mul(&u[i], &v[i]);
        let mut w = [0u8; 16];
        for j in 0..16 {
            w[j] = uv[j] ^ cross_out[i][j] ^ cross_in[i][j];
        }
        out.push(Gf128BeaverTripleShare {
            u: u[i],
            v: v[i],
            w,
        });
    }
    Ok(out)
}

// ----------------------------------------------------------------------------
// Prime Field F_p (p = 2^255 - 19) + Dealerless OT MtA for 2PC X25519
// ----------------------------------------------------------------------------

/// Prime `p = 2^255 - 19` in big-endian hex.
const FIELD_P_25519: U256 =
    U256::from_be_hex("7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffed");

/// Edwards curve constant `d = -121665 / 121666 mod (2^255 - 19)`.
pub const EDWARDS_D_25519: U256 =
    U256::from_be_hex("52036cee2b6ffe738cc740797779e89800700a4d4141d8ab75eb4dca135978a3");

/// Element of `F_p` where `p = 2^255 - 19` (always canonical `0 <= val < p`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fe25519(pub U256);

impl Fe25519 {
    pub const ZERO: Self = Self(U256::ZERO);
    pub const ONE: Self = Self(U256::ONE);
    pub const D: Self = Self(EDWARDS_D_25519);

    pub fn from_le_bytes_mod_p(bytes: &[u8; 32]) -> Self {
        let raw = U256::from_le_slice(bytes);
        Self::reduce_u256(raw)
    }

    pub fn to_le_bytes(self) -> [u8; 32] {
        let mut out = [0u8; 32];
        let words = self.0.to_le_bytes();
        out.copy_from_slice(words.as_ref());
        out
    }

    pub fn random() -> Result<Self, CoreError> {
        let mut raw = Zeroizing::new([0u8; 64]);
        fill_random(&mut *raw)?;
        let lo = U256::from_le_slice(&raw[..32]);
        let hi = U256::from_le_slice(&raw[32..]);
        Ok(Self(U256::rem_wide(
            (lo, hi),
            &NonZero::new(FIELD_P_25519).unwrap(),
        )))
    }

    fn reduce_u256(x: U256) -> Self {
        Self(U256::rem_wide(
            (x, U256::ZERO),
            &NonZero::new(FIELD_P_25519).unwrap(),
        ))
    }

    #[allow(clippy::should_implement_trait)]
    pub fn add(self, rhs: Self) -> Self {
        Self(
            self.0
                .add_mod(&rhs.0, &NonZero::new(FIELD_P_25519).unwrap()),
        )
    }

    #[allow(clippy::should_implement_trait)]
    pub fn sub(self, rhs: Self) -> Self {
        Self(
            self.0
                .sub_mod(&rhs.0, &NonZero::new(FIELD_P_25519).unwrap()),
        )
    }

    #[allow(clippy::should_implement_trait)]
    pub fn neg(self) -> Self {
        Self::ZERO.sub(self)
    }

    #[allow(clippy::should_implement_trait)]
    pub fn mul(self, rhs: Self) -> Self {
        let (lo, hi) = self.0.widening_mul(&rhs.0);
        Self(U256::rem_wide(
            (lo, hi),
            &NonZero::new(FIELD_P_25519).unwrap(),
        ))
    }

    #[inline]
    fn sq(self) -> Self {
        self.mul(self)
    }

    fn pow2k(mut self, k: usize) -> Self {
        for _ in 0..k {
            self = self.sq();
        }
        self
    }

    /// Computes `self^(p - 2) mod p` (`p - 2 = 2^255 - 21`) using a fixed
    /// constant-time Fermat addition chain with zero secret-dependent branches
    /// (maps 0 to 0 automatically).
    pub fn invert(self) -> Self {
        let t0 = self.sq(); // x^2
        let t1 = t0.sq().sq(); // x^8
        let t2 = t1.mul(self); // x^9
        let t3 = t2.mul(t0); // x^11
        let t4 = t3.sq().mul(t2); // x^31 = x^(2^5 - 1)
        let t5 = t4.pow2k(5).mul(t4); // x^(2^10 - 1)
        let t6 = t5.pow2k(10).mul(t5); // x^(2^20 - 1)
        let t7 = t6.pow2k(20).mul(t6); // x^(2^40 - 1)
        let t8 = t7.pow2k(10).mul(t5); // x^(2^50 - 1)
        let t9 = t8.pow2k(50).mul(t8); // x^(2^100 - 1)
        let t10 = t9.pow2k(100).mul(t9); // x^(2^200 - 1)
        let t11 = t10.pow2k(50).mul(t8); // x^(2^250 - 1)
        t11.pow2k(5).mul(t3) // x^(2^255 - 21)
    }

    pub fn bit(&self, k: usize) -> u8 {
        let bytes = self.to_le_bytes();
        (bytes[k / 8] >> (k % 8)) & 1
    }
}

/// Packs the 255 LSBs of each `Fe25519` into IKNP choice bits (`elements.len() * 255` OTs).
pub fn mta_pack_choice_bits(elements: &[Fe25519]) -> Vec<u8> {
    let total_bits = elements.len() * 255;
    let mut out = vec![0u8; total_bits.div_ceil(8)];
    for (e_idx, y) in elements.iter().enumerate() {
        for k in 0..255 {
            let flat = e_idx * 255 + k;
            out[flat / 8] |= (y.bit(k) & 1) << (flat % 8);
        }
    }
    out
}

/// Sender side of `count` parallel `mod p` Multiplicative-to-Additive conversions:
/// Sender holds `x_i`, Receiver holds `y_i`. Returns `(a_shares, masked_ciphertexts)`
/// where `a_i + b_i == x_i * y_i (mod p)`.
pub fn ot_mta_mod_p_sender(
    x_inputs: &[Fe25519],
    batch: &IknpSenderBatch,
) -> Result<(Vec<Fe25519>, Vec<[u8; 32]>), CoreError> {
    let count = x_inputs.len();
    if batch.rows_q.len() != count * 255 {
        return Err(CoreError::FrostError("OT MtA sender batch length mismatch"));
    }
    let mut a_shares = Vec::with_capacity(count);
    let mut cts = Vec::with_capacity(count * 255);

    for (e_idx, &x) in x_inputs.iter().enumerate() {
        let mut sum_s = Fe25519::ZERO;
        let mut pow_x = x;
        for k in 0..255 {
            let idx = e_idx * 255 + k;
            let (m0, m1) = batch.hash_pair_32(idx);
            let s_k = Fe25519::from_le_bytes_mod_p(&m0);
            let t1 = s_k.add(pow_x).to_le_bytes();
            let mut ct = [0u8; 32];
            for j in 0..32 {
                ct[j] = m1[j] ^ t1[j];
            }
            cts.push(ct);
            sum_s = sum_s.add(s_k);
            pow_x = pow_x.add(pow_x);
        }
        a_shares.push(sum_s.neg());
    }

    Ok((a_shares, cts))
}

/// Receiver side of `count` parallel `mod p` MtAs.
pub fn ot_mta_mod_p_receiver(
    y_inputs: &[Fe25519],
    cts: &[[u8; 32]],
    batch: &IknpReceiverBatch,
) -> Result<Vec<Fe25519>, CoreError> {
    let count = y_inputs.len();
    if cts.len() != count * 255 || batch.rows_t.len() != count * 255 {
        return Err(CoreError::FrostError("OT MtA receiver length mismatch"));
    }
    let mut b_shares = Vec::with_capacity(count);

    for (e_idx, &y) in y_inputs.iter().enumerate() {
        let mut sum_t = Fe25519::ZERO;
        for k in 0..255 {
            let idx = e_idx * 255 + k;
            let mr = batch.hash_chosen_32(idx);
            let mask = 0u8.wrapping_sub(y.bit(k) & 1);
            let mut chosen = [0u8; 32];
            for j in 0..32 {
                chosen[j] = mr[j] ^ (cts[idx][j] & mask);
            }
            let t_k = Fe25519::from_le_bytes_mod_p(&chosen);
            sum_t = sum_t.add(t_k);
        }
        b_shares.push(sum_t);
    }

    Ok(b_shares)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn setup_iknp_pair() -> (IknpSender, IknpReceiver) {
        let (base_sender, s_bytes) = BaseOtSender::start().unwrap();
        let mut delta = [0u8; 16];
        fill_random(&mut delta).unwrap();
        let (base_recv_keys, r_pts) = base_ot_receiver_respond(&s_bytes, delta).unwrap();
        let base_send_keys = base_sender.finish(&r_pts).unwrap();
        (
            IknpSender::from_base_receiver(base_recv_keys),
            IknpReceiver::from_base_sender(base_send_keys),
        )
    }

    #[test]
    fn chou_orlandi_and_iknp_produce_matching_random_ots() {
        let (mut sender, mut receiver) = setup_iknp_pair();
        let num_ots = 1024;
        let mut choices = vec![0u8; num_ots / 8];
        fill_random(&mut choices).unwrap();

        let (msg, recv_batch) = receiver.extend(&choices, num_ots).unwrap();
        let send_batch = sender.process_matrix(&msg).unwrap();

        for i in 0..num_ots {
            let (p0, p1) = send_batch.hash_pair_32(i);
            let pr = recv_batch.hash_chosen_32(i);
            let bit = (choices[i / 8] >> (i % 8)) & 1;
            if bit == 0 {
                assert_eq!(pr, p0);
                assert_ne!(pr, p1);
            } else {
                assert_eq!(pr, p1);
                assert_ne!(pr, p0);
            }
        }
    }

    #[test]
    fn dealerless_bool_beaver_triples_satisfy_exact_and_invariant() {
        let (mut a_sender, mut b_receiver) = setup_iknp_pair();
        let (mut b_sender, mut a_receiver) = setup_iknp_pair();

        let count = 512;
        let mut u_a = vec![0u8; count];
        let mut v_a = vec![0u8; count];
        let mut u_b = vec![0u8; count];
        let mut v_b = vec![0u8; count];
        fill_random(&mut u_a).unwrap();
        fill_random(&mut v_a).unwrap();
        fill_random(&mut u_b).unwrap();
        fill_random(&mut v_b).unwrap();

        // Cross 1: u_a & v_b
        let (m1, rb1) = b_receiver.extend(&v_b, count * 8).unwrap();
        let sb1 = a_sender.process_matrix(&m1).unwrap();
        let (s1_a, c1) = ot_bool_cross_sender(&u_a, &sb1).unwrap();
        let s1_b = ot_bool_cross_receiver(&v_b, &c1, &rb1).unwrap();

        // Cross 2: u_b & v_a
        let (m2, rb2) = a_receiver.extend(&v_a, count * 8).unwrap();
        let sb2 = b_sender.process_matrix(&m2).unwrap();
        let (s2_b, c2) = ot_bool_cross_sender(&u_b, &sb2).unwrap();
        let s2_a = ot_bool_cross_receiver(&v_a, &c2, &rb2).unwrap();

        let ta = assemble_bool_beaver_triples(&u_a, &v_a, &s1_a, &s2_a).unwrap();
        let tb = assemble_bool_beaver_triples(&u_b, &v_b, &s2_b, &s1_b).unwrap();

        for i in 0..count {
            let lhs = (ta[i].u ^ tb[i].u) & (ta[i].v ^ tb[i].v);
            let rhs = ta[i].w ^ tb[i].w;
            assert_eq!(lhs, rhs, "mismatch at triple {i}");
        }
    }

    #[test]
    fn dealerless_gf128_beaver_triples_satisfy_nist_ghash_mul() {
        let (mut a_sender, mut b_receiver) = setup_iknp_pair();
        let (mut b_sender, mut a_receiver) = setup_iknp_pair();

        let count = 16;
        let mut u_a = vec![[0u8; 16]; count];
        let mut v_a = vec![[0u8; 16]; count];
        let mut u_b = vec![[0u8; 16]; count];
        let mut v_b = vec![[0u8; 16]; count];
        for i in 0..count {
            fill_random(&mut u_a[i]).unwrap();
            fill_random(&mut v_a[i]).unwrap();
            fill_random(&mut u_b[i]).unwrap();
            fill_random(&mut v_b[i]).unwrap();
        }

        let ch_vb = gf128_pack_choice_bits(&v_b);
        let (m1, rb1) = b_receiver.extend(&ch_vb, count * 128).unwrap();
        let sb1 = a_sender.process_matrix(&m1).unwrap();
        let (s1_a, c1) = ot_gf128_cross_sender(&u_a, &sb1).unwrap();
        let s1_b = ot_gf128_cross_receiver(&v_b, &c1, &rb1).unwrap();

        let ch_va = gf128_pack_choice_bits(&v_a);
        let (m2, rb2) = a_receiver.extend(&ch_va, count * 128).unwrap();
        let sb2 = b_sender.process_matrix(&m2).unwrap();
        let (s2_b, c2) = ot_gf128_cross_sender(&u_b, &sb2).unwrap();
        let s2_a = ot_gf128_cross_receiver(&v_a, &c2, &rb2).unwrap();

        let ta = assemble_gf128_beaver_triples(&u_a, &v_a, &s1_a, &s2_a).unwrap();
        let tb = assemble_gf128_beaver_triples(&u_b, &v_b, &s2_b, &s1_b).unwrap();

        for i in 0..count {
            let mut u = [0u8; 16];
            let mut v = [0u8; 16];
            let mut w = [0u8; 16];
            for j in 0..16 {
                u[j] = ta[i].u[j] ^ tb[i].u[j];
                v[j] = ta[i].v[j] ^ tb[i].v[j];
                w[j] = ta[i].w[j] ^ tb[i].w[j];
            }
            assert_eq!(gf128_mul(&u, &v), w);
        }
    }

    #[test]
    fn dealerless_mta_mod_p_25519_matches_exact_field_product() {
        let (mut a_sender, mut b_receiver) = setup_iknp_pair();
        let xs: Vec<Fe25519> = (0..5).map(|_| Fe25519::random().unwrap()).collect();
        let ys: Vec<Fe25519> = (0..5).map(|_| Fe25519::random().unwrap()).collect();

        let choices = mta_pack_choice_bits(&ys);
        let (m, rb) = b_receiver.extend(&choices, ys.len() * 255).unwrap();
        let sb = a_sender.process_matrix(&m).unwrap();
        let (a_shares, cts) = ot_mta_mod_p_sender(&xs, &sb).unwrap();
        let b_shares = ot_mta_mod_p_receiver(&ys, &cts, &rb).unwrap();

        for i in 0..xs.len() {
            assert_eq!(a_shares[i].add(b_shares[i]), xs[i].mul(ys[i]));
        }
    }

    #[test]
    fn chou_orlandi_rejects_identity_and_degenerate_points() {
        let mut delta = [0u8; 16];
        fill_random(&mut delta).unwrap();
        // Reject identity sender point S = [0u8; 32]
        assert!(base_ot_receiver_respond(&[0u8; 32], delta).is_err());

        // Reject identity receiver point R_i = [0u8; 32] or R_i == S
        let (base_sender, s_bytes) = BaseOtSender::start().unwrap();
        let (_, mut r_pts) = base_ot_receiver_respond(&s_bytes, delta).unwrap();
        r_pts[0] = [0u8; 32];
        assert!(base_sender.finish(&r_pts).is_err());

        r_pts[0] = s_bytes;
        assert!(base_sender.finish(&r_pts).is_err());
    }

    #[test]
    fn kos15_rejects_inconsistent_columns_and_forged_check_proof() {
        let (mut sender, mut receiver) = setup_iknp_pair();
        let num_ots = 256;
        let mut choices = vec![0u8; num_ots / 8];
        fill_random(&mut choices).unwrap();

        let (msg, _rb) = receiver.extend(&choices, num_ots).unwrap();

        // Malicious receiver flips 1 bit in a single column of u_columns
        // (selective-failure attack trying to extract 1 bit of delta).
        let mut bad_col = msg.clone();
        bad_col.u_columns[0] ^= 0x01;
        assert!(sender.process_matrix(&bad_col).is_err());

        // Malicious receiver tampers with the KOS15 check tag (x_check / t_check).
        let (mut sender2, mut receiver2) = setup_iknp_pair();
        let (msg2, _) = receiver2.extend(&choices, num_ots).unwrap();
        let mut bad_tag = msg2.clone();
        let last = bad_tag.u_columns.len() - 1;
        bad_tag.u_columns[last] ^= 0x80;
        assert!(sender2.process_matrix(&bad_tag).is_err());

        // Legacy unverified matrix (missing KOS15 check columns/proof) is rejected.
        let (mut sender3, _) = setup_iknp_pair();
        let legacy = IknpExtMatrix {
            batch_id: 1,
            num_ots,
            u_columns: vec![0u8; IKNP_KAPPA * (num_ots / 8)],
        };
        assert!(sender3.process_matrix(&legacy).is_err());
    }
}
