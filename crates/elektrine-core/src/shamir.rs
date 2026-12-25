use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use blake3::Hasher as Blake3Hasher;
use data_encoding::BASE32_NOPAD;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{CoreError, fill_random, zeroize_with_fence};

pub const SHAMIR_VERSION_V1: u8 = 0x01;
pub const SHAMIR_VERSION_V2: u8 = 0x02;
pub const SHAMIR_FLAG_SRS_WRAPPED: u8 = 0x01;
pub const SHAMIR_FLAG_RAW_MDK: u8 = 0x02;
pub const SHAMIR_MAX_SHARDS: u8 = 15;
pub const SHAMIR_MIN_THRESHOLD: u8 = 2;
pub const SHAMIR_SHARD_LEN: usize = 51;
pub const SHAMIR_SHARD_V2_LEN: usize = 109;
pub const SHAMIR_CHK_LEN: usize = 4;
pub const SHAMIR_WIRE_PREFIX: &str = "ELKSH1-";
pub const SHAMIR_WIRE_PREFIX_V2: &str = "ELKSH2-";

const SHAMIR_COMMIT_DOMAIN: &[u8] = b"elektrine-shamir-commit-v1:";
const SHAMIR_COMMIT_DOMAIN_V2: &[u8] = b"elektrine-shamir-commit-v2:";
const SHAMIR_CHK_DOMAIN: &[u8] = b"elektrine-shamir-chk-v1:";
const SHAMIR_CHK_DOMAIN_V2: &[u8] = b"elektrine-shamir-chk-v2:";

#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct ShamirShard {
    pub version: u8,
    pub flags: u8,
    pub set_id: [u8; 8],
    pub threshold: u8,
    pub total_shards: u8,
    pub x: u8,
    pub y: [u8; 32],
    /// Legacy v1 48-bit commitment (retained only for decoding historical ELKSH1- backups).
    pub commit: [u8; 6],
    /// v2 Shamir share of the 256-bit random blinding salt (`salt`), ensuring < k
    /// shards reveal zero information for offline guessing against `commit_v2`.
    pub salt_y: [u8; 32],
    /// v2 256-bit keyed BLAKE3 commitment: `BLAKE3_keyed(salt, domain || set_id || k || n || secret)`.
    pub commit_v2: [u8; 32],
}

impl ShamirShard {
    pub fn to_bytes(&self) -> Zeroizing<[u8; SHAMIR_SHARD_LEN]> {
        let mut out = Zeroizing::new([0u8; SHAMIR_SHARD_LEN]);
        out[0] = self.version;
        out[1] = self.flags;
        out[2..10].copy_from_slice(&self.set_id);
        out[10] = self.threshold;
        out[11] = self.total_shards;
        out[12] = self.x;
        out[13..45].copy_from_slice(&self.y);
        out[45..51].copy_from_slice(&self.commit);
        out
    }

    pub fn to_v2_bytes(&self) -> Zeroizing<[u8; SHAMIR_SHARD_V2_LEN]> {
        let mut out = Zeroizing::new([0u8; SHAMIR_SHARD_V2_LEN]);
        out[0] = self.version;
        out[1] = self.flags;
        out[2..10].copy_from_slice(&self.set_id);
        out[10] = self.threshold;
        out[11] = self.total_shards;
        out[12] = self.x;
        out[13..45].copy_from_slice(&self.y);
        out[45..77].copy_from_slice(&self.salt_y);
        out[77..109].copy_from_slice(&self.commit_v2);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CoreError> {
        if bytes.len() == SHAMIR_SHARD_V2_LEN && bytes[0] == SHAMIR_VERSION_V2 {
            let version = bytes[0];
            let flags = bytes[1];
            let mut set_id = [0u8; 8];
            set_id.copy_from_slice(&bytes[2..10]);
            let threshold = bytes[10];
            let total_shards = bytes[11];
            let x = bytes[12];
            let mut y = [0u8; 32];
            y.copy_from_slice(&bytes[13..45]);
            let mut salt_y = [0u8; 32];
            salt_y.copy_from_slice(&bytes[45..77]);
            let mut commit_v2 = [0u8; 32];
            commit_v2.copy_from_slice(&bytes[77..109]);

            validate_header(version, threshold, total_shards, x)?;

            return Ok(Self {
                version,
                flags,
                set_id,
                threshold,
                total_shards,
                x,
                y,
                commit: [0u8; 6],
                salt_y,
                commit_v2,
            });
        }
        if bytes.len() != SHAMIR_SHARD_LEN {
            return Err(CoreError::InvalidShamirShard);
        }
        let version = bytes[0];
        let flags = bytes[1];
        let mut set_id = [0u8; 8];
        set_id.copy_from_slice(&bytes[2..10]);
        let threshold = bytes[10];
        let total_shards = bytes[11];
        let x = bytes[12];
        let mut y = [0u8; 32];
        y.copy_from_slice(&bytes[13..45]);
        let mut commit = [0u8; 6];
        commit.copy_from_slice(&bytes[45..51]);

        validate_header(version, threshold, total_shards, x)?;

        Ok(Self {
            version,
            flags,
            set_id,
            threshold,
            total_shards,
            x,
            y,
            commit,
            salt_y: [0u8; 32],
            commit_v2: [0u8; 32],
        })
    }

    pub fn to_code(&self) -> Zeroizing<String> {
        if self.version == SHAMIR_VERSION_V2 {
            let shard_bytes = self.to_v2_bytes();
            let chk = shard_checksum_v2(&shard_bytes);
            let mut packed = Zeroizing::new([0u8; SHAMIR_SHARD_V2_LEN + SHAMIR_CHK_LEN]);
            packed[..SHAMIR_SHARD_V2_LEN].copy_from_slice(&*shard_bytes);
            packed[SHAMIR_SHARD_V2_LEN..].copy_from_slice(&chk);
            let encoded = Zeroizing::new(BASE32_NOPAD.encode(&*packed));
            let mut out = Zeroizing::new(String::with_capacity(
                SHAMIR_WIRE_PREFIX_V2.len() + encoded.len(),
            ));
            out.push_str(SHAMIR_WIRE_PREFIX_V2);
            out.push_str(&encoded);
            return out;
        }
        let shard_bytes = self.to_bytes();
        let chk = shard_checksum(&shard_bytes);
        let mut packed = Zeroizing::new([0u8; SHAMIR_SHARD_LEN + SHAMIR_CHK_LEN]);
        packed[..SHAMIR_SHARD_LEN].copy_from_slice(&*shard_bytes);
        packed[SHAMIR_SHARD_LEN..].copy_from_slice(&chk);
        let encoded = Zeroizing::new(BASE32_NOPAD.encode(&*packed));
        let mut out = Zeroizing::new(String::with_capacity(
            SHAMIR_WIRE_PREFIX.len() + encoded.len(),
        ));
        out.push_str(SHAMIR_WIRE_PREFIX);
        out.push_str(&encoded);
        out
    }

    pub fn from_code(code: &str) -> Result<Self, CoreError> {
        let trimmed = code.trim();
        let (is_v2, after_prefix) = if trimmed
            .as_bytes()
            .get(..SHAMIR_WIRE_PREFIX_V2.len())
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case(SHAMIR_WIRE_PREFIX_V2.as_bytes()))
        {
            (true, &trimmed[SHAMIR_WIRE_PREFIX_V2.len()..])
        } else if trimmed
            .as_bytes()
            .get(..SHAMIR_WIRE_PREFIX.len())
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case(SHAMIR_WIRE_PREFIX.as_bytes()))
        {
            (false, &trimmed[SHAMIR_WIRE_PREFIX.len()..])
        } else {
            return Err(CoreError::InvalidShamirShard);
        };

        let mut cleaned = Zeroizing::new(String::with_capacity(after_prefix.len()));
        for ch in after_prefix.chars() {
            if ch.is_ascii_whitespace() || ch == '-' {
                continue;
            }
            if !ch.is_ascii_alphanumeric() {
                return Err(CoreError::InvalidShamirShard);
            }
            cleaned.push(ch.to_ascii_uppercase());
        }

        let decoded = Zeroizing::new(
            BASE32_NOPAD
                .decode(cleaned.as_bytes())
                .map_err(|_| CoreError::InvalidShamirShard)?,
        );

        if is_v2 {
            if decoded.len() != SHAMIR_SHARD_V2_LEN + SHAMIR_CHK_LEN {
                return Err(CoreError::InvalidShamirShard);
            }
            let body: &[u8; SHAMIR_SHARD_V2_LEN] = decoded[..SHAMIR_SHARD_V2_LEN]
                .try_into()
                .map_err(|_| CoreError::InvalidShamirShard)?;
            let chk = &decoded[SHAMIR_SHARD_V2_LEN..];
            let expected = shard_checksum_v2(body);
            if !bool::from(expected.ct_eq(chk)) {
                return Err(CoreError::InvalidShamirShard);
            }
            if body[0] != SHAMIR_VERSION_V2 {
                return Err(CoreError::InvalidShamirShard);
            }
            return Self::from_bytes(body);
        }

        if decoded.len() != SHAMIR_SHARD_LEN + SHAMIR_CHK_LEN {
            return Err(CoreError::InvalidShamirShard);
        }

        let body: &[u8; SHAMIR_SHARD_LEN] = decoded[..SHAMIR_SHARD_LEN]
            .try_into()
            .map_err(|_| CoreError::InvalidShamirShard)?;
        let chk = &decoded[SHAMIR_SHARD_LEN..];
        let expected = shard_checksum(body);
        if !bool::from(expected.ct_eq(chk)) {
            return Err(CoreError::InvalidShamirShard);
        }
        if body[0] != SHAMIR_VERSION_V1 {
            return Err(CoreError::InvalidShamirShard);
        }

        Self::from_bytes(body)
    }

    pub fn fingerprint_bytes(&self) -> [u8; 32] {
        let code = self.to_code();
        Sha256::digest(code.as_bytes()).into()
    }
}

fn validate_header(version: u8, threshold: u8, total_shards: u8, x: u8) -> Result<(), CoreError> {
    if (version != SHAMIR_VERSION_V1 && version != SHAMIR_VERSION_V2)
        || threshold < SHAMIR_MIN_THRESHOLD
        || total_shards > SHAMIR_MAX_SHARDS
        || threshold > total_shards
        || x == 0
        || x > total_shards
    {
        return Err(CoreError::InvalidShamirShard);
    }
    Ok(())
}

fn shard_checksum(shard_bytes: &[u8; SHAMIR_SHARD_LEN]) -> [u8; SHAMIR_CHK_LEN] {
    let mut h = Sha256::new();
    h.update(SHAMIR_CHK_DOMAIN);
    h.update(shard_bytes);
    let digest = h.finalize();
    let mut chk = [0u8; SHAMIR_CHK_LEN];
    chk.copy_from_slice(&digest[..SHAMIR_CHK_LEN]);
    chk
}

fn shard_checksum_v2(shard_bytes: &[u8; SHAMIR_SHARD_V2_LEN]) -> [u8; SHAMIR_CHK_LEN] {
    let mut h = Blake3Hasher::new();
    h.update(SHAMIR_CHK_DOMAIN_V2);
    h.update(shard_bytes);
    let digest = h.finalize();
    let mut chk = [0u8; SHAMIR_CHK_LEN];
    chk.copy_from_slice(&digest.as_bytes()[..SHAMIR_CHK_LEN]);
    chk
}

pub fn compute_shamir_commit(
    set_id: &[u8; 8],
    threshold: u8,
    total_shards: u8,
    secret: &[u8; 32],
) -> [u8; 6] {
    let mut h = Sha256::new();
    h.update(SHAMIR_COMMIT_DOMAIN);
    h.update(set_id);
    h.update([threshold, total_shards]);
    h.update(secret);
    let digest = h.finalize();
    let mut commit = [0u8; 6];
    commit.copy_from_slice(&digest[..6]);
    commit
}

/// Computes the v2 256-bit keyed BLAKE3 commitment over the secret and shard
/// parameters using a secret-shared 256-bit blinding salt `commit_salt`.
pub fn compute_shamir_commit_v2(
    commit_salt: &[u8; 32],
    set_id: &[u8; 8],
    threshold: u8,
    total_shards: u8,
    secret: &[u8; 32],
) -> [u8; 32] {
    let mut h = Blake3Hasher::new_keyed(commit_salt);
    h.update(SHAMIR_COMMIT_DOMAIN_V2);
    h.update(set_id);
    h.update(&[threshold, total_shards]);
    h.update(secret);
    *h.finalize().as_bytes()
}

/// Branchless constant-time multiplication in GF(256) with AES polynomial 0x11b.
#[inline]
pub const fn gf256_mul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0u8;
    let mut i = 0;
    while i < 8 {
        let mask = 0u8.wrapping_sub(b & 1);
        p ^= a & mask;
        let hi = 0u8.wrapping_sub((a >> 7) & 1);
        a = (a << 1) ^ (0x1bu8 & hi);
        b >>= 1;
        i += 1;
    }
    p
}

/// Branchless constant-time multiplicative inverse in GF(256) via x^254 addition chain.
#[inline]
pub const fn gf256_inv(x: u8) -> u8 {
    let x2 = gf256_mul(x, x);
    let x4 = gf256_mul(x2, x2);
    let x8 = gf256_mul(x4, x4);
    let x16 = gf256_mul(x8, x8);
    let x32 = gf256_mul(x16, x16);
    let x64 = gf256_mul(x32, x32);
    let x128 = gf256_mul(x64, x64);
    let t = gf256_mul(x128, x64);
    let t = gf256_mul(t, x32);
    let t = gf256_mul(t, x16);
    let t = gf256_mul(t, x8);
    let t = gf256_mul(t, x4);
    gf256_mul(t, x2)
}

/// Splits a 32-byte secret into v2 (`ELKSH2-`) Shamir shards with a 256-bit
/// keyed BLAKE3 commitment bound to a secret-shared 256-bit random salt.
pub fn split_secret(
    secret: &[u8; 32],
    threshold: u8,
    total_shards: u8,
    flags: u8,
) -> Result<Vec<ShamirShard>, CoreError> {
    if threshold < SHAMIR_MIN_THRESHOLD
        || total_shards > SHAMIR_MAX_SHARDS
        || threshold > total_shards
    {
        return Err(CoreError::ShamirSplitError);
    }

    let mut set_id = [0u8; 8];
    fill_random(&mut set_id)?;
    let coeff_len = 32usize * usize::from(threshold - 1);
    let mut coeffs = Zeroizing::new(vec![0u8; coeff_len]);
    fill_random(&mut coeffs)?;
    let mut commit_salt = Zeroizing::new([0u8; 32]);
    fill_random(&mut *commit_salt)?;
    let mut salt_coeffs = Zeroizing::new(vec![0u8; coeff_len]);
    fill_random(&mut salt_coeffs)?;

    split_secret_v2_with_material(
        secret,
        threshold,
        total_shards,
        flags,
        set_id,
        &coeffs,
        &commit_salt,
        &salt_coeffs,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn split_secret_v2_with_material(
    secret: &[u8; 32],
    threshold: u8,
    total_shards: u8,
    flags: u8,
    set_id: [u8; 8],
    coeffs: &[u8],
    commit_salt: &[u8; 32],
    salt_coeffs: &[u8],
) -> Result<Vec<ShamirShard>, CoreError> {
    if threshold < SHAMIR_MIN_THRESHOLD
        || total_shards > SHAMIR_MAX_SHARDS
        || threshold > total_shards
    {
        return Err(CoreError::ShamirSplitError);
    }
    let degree = usize::from(threshold - 1);
    if coeffs.len() != 32 * degree || salt_coeffs.len() != 32 * degree {
        return Err(CoreError::ShamirSplitError);
    }

    let commit_v2 = compute_shamir_commit_v2(commit_salt, &set_id, threshold, total_shards, secret);
    let mut shards = Vec::with_capacity(usize::from(total_shards));

    for idx in 1..=total_shards {
        let mut y = [0u8; 32];
        let mut salt_y = [0u8; 32];
        for byte_idx in 0..32 {
            let mut acc = 0u8;
            let mut salt_acc = 0u8;
            for deg in (0..degree).rev() {
                acc = gf256_mul(acc, idx) ^ coeffs[deg * 32 + byte_idx];
                salt_acc = gf256_mul(salt_acc, idx) ^ salt_coeffs[deg * 32 + byte_idx];
            }
            y[byte_idx] = gf256_mul(acc, idx) ^ secret[byte_idx];
            salt_y[byte_idx] = gf256_mul(salt_acc, idx) ^ commit_salt[byte_idx];
        }
        shards.push(ShamirShard {
            version: SHAMIR_VERSION_V2,
            flags,
            set_id,
            threshold,
            total_shards,
            x: idx,
            y,
            commit: [0u8; 6],
            salt_y,
            commit_v2,
        });
    }

    Ok(shards)
}

pub fn split_secret_with_material(
    secret: &[u8; 32],
    threshold: u8,
    total_shards: u8,
    flags: u8,
    set_id: [u8; 8],
    coeffs: &[u8],
) -> Result<Vec<ShamirShard>, CoreError> {
    if threshold < SHAMIR_MIN_THRESHOLD
        || total_shards > SHAMIR_MAX_SHARDS
        || threshold > total_shards
    {
        return Err(CoreError::ShamirSplitError);
    }
    let degree = usize::from(threshold - 1);
    if coeffs.len() != 32 * degree {
        return Err(CoreError::ShamirSplitError);
    }

    let commit = compute_shamir_commit(&set_id, threshold, total_shards, secret);
    let mut shards = Vec::with_capacity(usize::from(total_shards));

    for idx in 1..=total_shards {
        let mut y = [0u8; 32];
        for (byte_idx, y_slot) in y.iter_mut().enumerate() {
            // Horner's method from highest degree down to constant term `secret[byte_idx]`.
            let mut acc = 0u8;
            for deg in (0..degree).rev() {
                acc = gf256_mul(acc, idx) ^ coeffs[deg * 32 + byte_idx];
            }
            acc = gf256_mul(acc, idx) ^ secret[byte_idx];
            *y_slot = acc;
        }
        shards.push(ShamirShard {
            version: SHAMIR_VERSION_V1,
            flags,
            set_id,
            threshold,
            total_shards,
            x: idx,
            y,
            commit,
            salt_y: [0u8; 32],
            commit_v2: [0u8; 32],
        });
    }

    Ok(shards)
}

pub fn reconstruct_secret(shards: &[ShamirShard]) -> Result<Zeroizing<[u8; 32]>, CoreError> {
    let Some(first) = shards.first() else {
        return Err(CoreError::InvalidShamirShard);
    };
    validate_header(first.version, first.threshold, first.total_shards, first.x)?;

    let k = usize::from(first.threshold);
    if shards.len() < k {
        return Err(CoreError::InvalidShamirShard);
    }

    let is_v2 = first.version == SHAMIR_VERSION_V2;
    let mut seen_x = 0u32;
    for shard in shards {
        validate_header(shard.version, shard.threshold, shard.total_shards, shard.x)?;
        let commit_matches = if is_v2 {
            bool::from(shard.commit_v2.ct_eq(&first.commit_v2))
        } else {
            bool::from(shard.commit.ct_eq(&first.commit))
        };
        if shard.version != first.version
            || shard.flags != first.flags
            || shard.set_id != first.set_id
            || shard.threshold != first.threshold
            || shard.total_shards != first.total_shards
            || !commit_matches
        {
            return Err(CoreError::InvalidShamirShard);
        }
        let bit = 1u32 << shard.x;
        if (seen_x & bit) != 0 {
            return Err(CoreError::InvalidShamirShard);
        }
        seen_x |= bit;
    }

    let used = &shards[..k];
    let mut lambdas = Zeroizing::new(vec![0u8; k]);
    for i in 0..k {
        let mut num = 1u8;
        let mut den = 1u8;
        let xi = used[i].x;
        for (j, sj) in used.iter().enumerate() {
            if i == j {
                continue;
            }
            let xj = sj.x;
            num = gf256_mul(num, xj);
            den = gf256_mul(den, xi ^ xj);
        }
        if den == 0 {
            return Err(CoreError::InvalidShamirShard);
        }
        lambdas[i] = gf256_mul(num, gf256_inv(den));
    }

    let mut secret = Zeroizing::new([0u8; 32]);
    let mut commit_salt = Zeroizing::new([0u8; 32]);
    for byte_idx in 0..32 {
        let mut acc = 0u8;
        let mut salt_acc = 0u8;
        for (i, shard) in used.iter().enumerate() {
            acc ^= gf256_mul(shard.y[byte_idx], lambdas[i]);
            if is_v2 {
                salt_acc ^= gf256_mul(shard.salt_y[byte_idx], lambdas[i]);
            }
        }
        secret[byte_idx] = acc;
        commit_salt[byte_idx] = salt_acc;
    }

    if is_v2 {
        let expected_commit = compute_shamir_commit_v2(
            &commit_salt,
            &first.set_id,
            first.threshold,
            first.total_shards,
            &secret,
        );
        if !bool::from(expected_commit.ct_eq(&first.commit_v2)) {
            zeroize_with_fence(&mut *secret);
            zeroize_with_fence(&mut *commit_salt);
            return Err(CoreError::InvalidShamirShard);
        }
    } else {
        let expected_commit =
            compute_shamir_commit(&first.set_id, first.threshold, first.total_shards, &secret);
        if !bool::from(expected_commit.ct_eq(&first.commit)) {
            zeroize_with_fence(&mut *secret);
            return Err(CoreError::InvalidShamirShard);
        }
    }

    // Also verify any extra (> k) supplied shards lie on the same degree-(k-1) polynomial(s).
    for extra in &shards[k..] {
        let mut extra_lambdas = Zeroizing::new(vec![0u8; k]);
        for i in 0..k {
            let mut num = 1u8;
            let mut den = 1u8;
            let xi = used[i].x;
            for (j, sj) in used.iter().enumerate() {
                if i == j {
                    continue;
                }
                let xj = sj.x;
                num = gf256_mul(num, extra.x ^ xj);
                den = gf256_mul(den, xi ^ xj);
            }
            if den == 0 {
                zeroize_with_fence(&mut *secret);
                return Err(CoreError::InvalidShamirShard);
            }
            extra_lambdas[i] = gf256_mul(num, gf256_inv(den));
        }

        let mut expected_y = Zeroizing::new([0u8; 32]);
        let mut expected_salt_y = Zeroizing::new([0u8; 32]);
        for byte_idx in 0..32 {
            let mut acc = 0u8;
            let mut salt_acc = 0u8;
            for (i, shard) in used.iter().enumerate() {
                acc ^= gf256_mul(shard.y[byte_idx], extra_lambdas[i]);
                if is_v2 {
                    salt_acc ^= gf256_mul(shard.salt_y[byte_idx], extra_lambdas[i]);
                }
            }
            expected_y[byte_idx] = acc;
            expected_salt_y[byte_idx] = salt_acc;
        }
        let extra_salt_ok = !is_v2 || bool::from(expected_salt_y.ct_eq(&extra.salt_y));
        if !bool::from(expected_y.ct_eq(&extra.y)) || !extra_salt_ok {
            zeroize_with_fence(&mut *secret);
            return Err(CoreError::InvalidShamirShard);
        }
    }

    Ok(secret)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::format;
    use alloc::string::ToString;

    #[test]
    fn gf256_field_laws_and_inverse_hold() {
        assert_eq!(gf256_inv(0), 0);
        for x in 1..=255u8 {
            let inv = gf256_inv(x);
            assert_eq!(gf256_mul(x, inv), 1, "failed inverse for x={x}");
            assert_eq!(gf256_mul(x, 0), 0);
            assert_eq!(gf256_mul(x, 1), x);
        }
    }

    #[test]
    fn shamir_split_reconstruct_golden_vector_and_tamper_rejection() {
        let mut secret = [0u8; 32];
        for (i, b) in secret.iter_mut().enumerate() {
            *b = (0x11u8).wrapping_add(i as u8);
        }
        let set_id = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08];
        let mut coeffs = [0u8; 32];
        for (i, b) in coeffs.iter_mut().enumerate() {
            *b = (0xa0u8).wrapping_add(i as u8);
        }

        let shards =
            split_secret_with_material(&secret, 2, 3, SHAMIR_FLAG_SRS_WRAPPED, set_id, &coeffs)
                .expect("split");
        assert_eq!(shards.len(), 3);

        let codes: Vec<String> = shards.iter().map(|s| s.to_code().to_string()).collect();
        // Deterministic golden vector pinned by vault_shamir.test.js:
        assert_eq!(
            codes[0],
            "ELKSH1-AEAQCAQDAQCQMBYIAIBQDMNTWG33DM5RX6Y3HMNXWGZ3DD4RSOIZPEMTSGPZDE4RS6IZHEMPZBJOYS7HDKVULSUR"
        );

        // Any 2 of 3 shards reconstruct the exact secret (including formatted groups)
        let formatted_c2 = format!("  {}  ", codes[1].to_lowercase());
        let suffix_c3 = codes[2].strip_prefix(SHAMIR_WIRE_PREFIX).unwrap();
        let formatted_c3 = format!("elksh1-{}-{}", &suffix_c3[..10], &suffix_c3[10..]);
        let parsed = vec![
            ShamirShard::from_code(&formatted_c2).unwrap(),
            ShamirShard::from_code(&formatted_c3).unwrap(),
        ];
        let recovered = reconstruct_secret(&parsed).expect("reconstruct 2-of-3");
        assert_eq!(*recovered, secret);

        // All pairs work
        for (a, b) in [(0, 1), (0, 2), (1, 2)] {
            let p = vec![
                ShamirShard::from_code(&codes[a]).unwrap(),
                ShamirShard::from_code(&codes[b]).unwrap(),
            ];
            assert_eq!(*reconstruct_secret(&p).unwrap(), secret);
        }

        // k-1 fails
        assert!(reconstruct_secret(&[shards[0].clone()]).is_err());

        // Duplicate x fails
        assert!(reconstruct_secret(&[shards[0].clone(), shards[0].clone()]).is_err());

        // Corrupted checksum rejected on decode
        let mut bad_code = codes[0].clone();
        let last = bad_code.pop().unwrap();
        bad_code.push(if last == 'A' { 'B' } else { 'A' });
        assert!(ShamirShard::from_code(&bad_code).is_err());

        // Tampered y with valid re-packed checksum rejected by commit verification
        let mut forged = shards[1].clone();
        forged.y[0] ^= 0xff;
        let forged_code = forged.to_code();
        let forged_decoded = ShamirShard::from_code(&forged_code).unwrap();
        assert!(reconstruct_secret(&[shards[0].clone(), forged_decoded]).is_err());

        // Extra (k+1)-th shard with matching commit/checksum but inconsistent y is rejected
        let mut inconsistent_extra = shards[2].clone();
        inconsistent_extra.y[3] ^= 0x01;
        let inconsistent_code = inconsistent_extra.to_code();
        let inconsistent_decoded = ShamirShard::from_code(&inconsistent_code).unwrap();
        assert!(
            reconstruct_secret(&[shards[0].clone(), shards[1].clone(), inconsistent_decoded])
                .is_err()
        );
    }

    #[test]
    fn shamir_random_3_of_5_round_trip() {
        let mut secret = [0u8; 32];
        fill_random(&mut secret).unwrap();
        let shards = split_secret(&secret, 3, 5, SHAMIR_FLAG_RAW_MDK).unwrap();
        assert_eq!(shards.len(), 5);
        assert_eq!(shards[0].version, SHAMIR_VERSION_V2);
        let codes: Vec<String> = shards.iter().map(|s| s.to_code().to_string()).collect();
        assert!(codes[0].starts_with(SHAMIR_WIRE_PREFIX_V2));

        let parsed: Vec<ShamirShard> = [0, 2, 4]
            .iter()
            .map(|&i| ShamirShard::from_code(&codes[i]).unwrap())
            .collect();
        let recovered = reconstruct_secret(&parsed).unwrap();
        assert_eq!(*recovered, secret);

        // Tampering with secret share y OR blinding salt share salt_y must fail 256-bit keyed BLAKE3 commit
        let mut bad_y = parsed[0].clone();
        bad_y.y[0] ^= 0x01;
        assert!(reconstruct_secret(&[bad_y, parsed[1].clone(), parsed[2].clone()]).is_err());

        let mut bad_salt = parsed[0].clone();
        bad_salt.salt_y[0] ^= 0x01;
        assert!(reconstruct_secret(&[bad_salt, parsed[1].clone(), parsed[2].clone()]).is_err());

        // Splitting the same secret twice produces distinct salted 256-bit commitments (no offline guessing oracle)
        let shards_b = split_secret(&secret, 3, 5, SHAMIR_FLAG_RAW_MDK).unwrap();
        assert_ne!(shards[0].commit_v2, shards_b[0].commit_v2);
    }

    #[test]
    fn shamir_from_code_rejects_multibyte_utf8_prefix_without_panicking() {
        assert!(matches!(
            ShamirShard::from_code("🚀🚀🚀"),
            Err(CoreError::InvalidShamirShard)
        ));
        assert!(matches!(
            ShamirShard::from_code("ELKSH€-1234"),
            Err(CoreError::InvalidShamirShard)
        ));
    }
}
