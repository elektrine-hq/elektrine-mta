//! Pure-Rust, `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]` Wesolowski
//! Verifiable Delay Function (VDF) over the unknown-order RSA-2048 Factoring
//! Challenge group.
//!
//! # Security properties
//! - **Unknown-order modulus (no trapdoor):** Uses the public 2048-bit
//!   RSA-2048 Factoring Challenge semiprime published by RSA Laboratories in
//!   1991, whose factorization is unknown. Nobody (including Elektrine) knows
//!   `phi(N)` or can shortcut the `t` sequential squarings.
//! - **Sequential work (`O(t)` non-parallelizable squarings):** Evaluating
//!   `y = x^(2^t) mod N` requires `t` strictly sequential modular squarings.
//! - **Short proof & sub-millisecond verification:** Wesolowski's proof
//!   `pi = x^(floor(2^t / l)) mod N` for a deterministic 128-bit Fiat-Shamir
//!   prime `l = H_prime(x, y, t)` is verified in `O(log l)` group operations
//!   (`pi^l * x^(2^t mod l) == y mod N`), independent of `t`.
//! - **Cross-language bit-for-bit determinism:** `derive_challenge_base`,
//!   `derive_fiat_shamir_prime`, `solve_vdf`, and `verify_vdf` match the Elixir
//!   (`Elektrine.Security.VDF`) and browser JS (`vdf_solver.js`)
//!   implementations bit-for-bit.

use crypto_bigint::modular::{FixedMontyForm, FixedMontyParams};
use crypto_bigint::{NonZero, Odd, U128, U256, U2048, const_monty_params};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

/// Byte width of the canonical RSA-2048 unknown-order modulus (`2048 / 8 = 256`).
pub const VDF_MODULUS_BYTES: usize = 256;

/// Domain separation tag for hashing a challenge seed into a base element `x`.
pub const VDF_BASE_DOMAIN: &[u8] = b"elektrine-vdf-base-v1";

/// Domain separation tag for deriving the 128-bit Fiat-Shamir challenge prime `l`.
pub const VDF_PRIME_DOMAIN: &[u8] = b"elektrine-vdf-prime-v1";

/// Official 2048-bit RSA-2048 Factoring Challenge semiprime (617 decimal digits,
/// published by RSA Laboratories in 1991, unfactored -> unknown group order).
///
/// Decimal:
/// `2519590847565789349402718324004839857142928212620403202777713783604366202070`
/// `7595556264018525880784406918290641249515082189298559149176184502808489120072`
/// `8449926873928072877767359714183472702618963750149718246911650776133798590957`
/// `0009733045974880842840179742910064245869181719511874612151517265463228221686`
/// `9987549182422433637259085141865462043576798423387184774447920739934236584823`
/// `8242811981638150106748104516603773060562016196762561338441436038339044149526`
/// `3443219011465754445417842402092461651572335077870774981712577246796292638635`
/// `6373289912154831438167899885040445364023527381951378636564391212010397122822`
/// `120720357`
pub const VDF_RSA_2048_MODULUS_HEX: &str = "\
c7970ceedcc3b0754490201a7aa613cd73911081c790f5f1a8726f463550bb5b\
7ff0db8e1ea1189ec72f93d1650011bd721aeeacc2acde32a04107f0648c2813\
a31f5b0b7765ff8b44b4b6ffc93384b646eb09c7cf5e8592d40ea33c80039f35\
b4f14a04b51f7bfd781be4d1673164ba8eb991c2c4d730bbbe35f592bdef524a\
f7e8daefd26c66fc02c479af89d64d373f442709439de66ceb955f3ea37d5159\
f6135809f85334b5cb1813addc80cd05609f10ac6a95ad65872c909525bdad32\
bc729592642920f24c61dc5b3c3b7923e56b16a4d9d373d8721f24a3fc0f1b31\
31f55615172866bccc30f95054c824e733a5eb6817f7bc16399d48c6361cc7e5";

const_monty_params!(
    VdfRsa2048Params,
    U2048,
    "c7970ceedcc3b0754490201a7aa613cd73911081c790f5f1a8726f463550bb5b\
     7ff0db8e1ea1189ec72f93d1650011bd721aeeacc2acde32a04107f0648c2813\
     a31f5b0b7765ff8b44b4b6ffc93384b646eb09c7cf5e8592d40ea33c80039f35\
     b4f14a04b51f7bfd781be4d1673164ba8eb991c2c4d730bbbe35f592bdef524a\
     f7e8daefd26c66fc02c479af89d64d373f442709439de66ceb955f3ea37d5159\
     f6135809f85334b5cb1813addc80cd05609f10ac6a95ad65872c909525bdad32\
     bc729592642920f24c61dc5b3c3b7923e56b16a4d9d373d8721f24a3fc0f1b31\
     31f55615172866bccc30f95054c824e733a5eb6817f7bc16399d48c6361cc7e5"
);

/// Canonical RSA-2048 unknown-order modulus as a `crypto_bigint::U2048`.
pub const VDF_RSA_2048_MODULUS: U2048 =
    *crypto_bigint::modular::ConstMontyForm::<VdfRsa2048Params, { U2048::LIMBS }>::MODULUS.as_ref();

/// Alias for the 2048-bit unsigned big integer used throughout VDF operations.
pub type VdfUint = U2048;

const SMALL_ODD_PRIMES: [u128; 24] = [
    3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71, 73, 79, 83, 89, 97,
];

/// Fixed deterministic witness set (first 25 primes) shared identically across
/// Rust, Elixir, and JavaScript so `derive_fiat_shamir_prime` always selects
/// the exact same 128-bit prime.
const MILLER_RABIN_BASES: [u128; 25] = [
    2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71, 73, 79, 83, 89, 97,
];

/// Encodes a `U2048` in canonical fixed-width 256-byte big-endian form.
#[inline]
pub fn vdf_uint_to_be_bytes(val: &U2048) -> [u8; VDF_MODULUS_BYTES] {
    let encoded = val.to_be_bytes();
    let mut out = [0u8; VDF_MODULUS_BYTES];
    out.copy_from_slice(encoded.as_slice());
    out
}

/// Decodes a big-endian byte slice (up to 256 bytes) into a `U2048`,
/// left-padding shorter slices with zeroes. Returns `None` if `bytes.len() > 256`.
pub fn vdf_uint_from_be_bytes(bytes: &[u8]) -> Option<U2048> {
    if bytes.len() > VDF_MODULUS_BYTES {
        return None;
    }
    let mut padded = [0u8; VDF_MODULUS_BYTES];
    padded[VDF_MODULUS_BYTES - bytes.len()..].copy_from_slice(bytes);
    Some(U2048::from_be_slice(&padded))
}

/// Derives a valid group element `x in [2, N - 2]` from `seed` using the
/// canonical RSA-2048 unknown-order modulus.
///
/// Algorithm (bit-for-bit identical in Rust, Elixir, and JavaScript):
/// 1. `seed_digest = SHA-256("elektrine-vdf-base-v1" || seed)` (32 bytes)
/// 2. For `ctr` in `0u8..8u8`: `chunk[ctr] = SHA-256(seed_digest || [ctr])`
/// 3. `raw = U2048::from_be_bytes(chunk[0] || ... || chunk[7])`
/// 4. `x = (raw mod (N - 3)) + 2`
pub fn derive_challenge_base(seed: &[u8]) -> U2048 {
    derive_challenge_base_mod(seed, &VDF_RSA_2048_MODULUS)
}

/// Derives a valid group element `x in [2, modulus - 2]` from `seed` for any
/// odd modulus `modulus >= 5`.
pub fn derive_challenge_base_mod(seed: &[u8], modulus: &U2048) -> U2048 {
    let min_modulus = U2048::from_u8(5);
    assert!(
        *modulus >= min_modulus,
        "VDF modulus must be at least 5 to have a non-trivial base"
    );

    let mut init_hasher = Sha256::new();
    init_hasher.update(VDF_BASE_DOMAIN);
    init_hasher.update(seed);
    let seed_digest = init_hasher.finalize();

    let mut expanded = [0u8; VDF_MODULUS_BYTES];
    for ctr in 0u8..8u8 {
        let mut block_hasher = Sha256::new();
        block_hasher.update(seed_digest);
        block_hasher.update([ctr]);
        let block = block_hasher.finalize();
        let offset = usize::from(ctr) * 32;
        expanded[offset..offset + 32].copy_from_slice(&block);
    }

    let raw = U2048::from_be_slice(&expanded);
    let range = modulus.wrapping_sub(&U2048::from_u8(3));
    let range_nz = NonZero::new(range).expect("modulus - 3 is non-zero for modulus >= 5");
    raw.rem(&range_nz).wrapping_add(&U2048::from_u8(2))
}

#[inline]
fn mul_mod_u128(a: u128, b: u128, m: u128) -> u128 {
    let prod = U256::from_u128(a).wrapping_mul(&U256::from_u128(b));
    let m_nz = NonZero::new(U256::from_u128(m)).expect("modulus must be non-zero");
    let rem = prod.rem(&m_nz);
    let be = rem.to_be_bytes();
    let mut low = [0u8; 16];
    low.copy_from_slice(&be[16..32]);
    u128::from_be_bytes(low)
}

/// Computes `(base^exp) mod modulus` for `u128` values without overflow.
pub fn pow_mod_u128(base: u128, mut exp: u128, modulus: u128) -> u128 {
    if modulus <= 1 {
        return 0;
    }
    let mut result: u128 = 1;
    let mut cur: u128 = base % modulus;
    while exp > 0 {
        if (exp & 1) == 1 {
            result = mul_mod_u128(result, cur, modulus);
        }
        exp >>= 1;
        if exp > 0 {
            cur = mul_mod_u128(cur, cur, modulus);
        }
    }
    result
}

/// Deterministic-base Miller-Rabin primality test for 128-bit integers using
/// small-prime trial division + the fixed first 25 prime witnesses (`2..=97`).
pub fn is_probable_prime_128(n: u128) -> bool {
    if n < 2 {
        return false;
    }
    if n == 2 {
        return true;
    }
    if (n & 1) == 0 {
        return false;
    }
    for &p in &SMALL_ODD_PRIMES {
        if n == p {
            return true;
        }
        if n.is_multiple_of(p) {
            return false;
        }
    }

    let n_minus_1 = n - 1;
    let s = n_minus_1.trailing_zeros();
    let d = n_minus_1 >> s;

    'witness: for &a in &MILLER_RABIN_BASES {
        if a >= n {
            continue;
        }
        let mut x = pow_mod_u128(a, d, n);
        if x == 1 || x == n_minus_1 {
            continue;
        }
        for _ in 1..s {
            x = mul_mod_u128(x, x, n);
            if x == n_minus_1 {
                continue 'witness;
            }
        }
        return false;
    }

    true
}

/// Deterministically derives a 128-bit Fiat-Shamir challenge prime `l` in
/// `[2^127 + 1, 2^128 - 1]` from `(x_bytes, y_bytes, t)`.
///
/// For `counter = 0u32, 1, 2, ...`:
/// - `digest = SHA-256("elektrine-vdf-prime-v1" || x_bytes || y_bytes || t_be_8 || counter_be_4)`
/// - `candidate = u128::from_be_bytes(digest[0..16]) | (1u128 << 127) | 1u128`
/// - returns the first `candidate` passing `is_probable_prime_128`.
pub fn derive_fiat_shamir_prime(x_bytes: &[u8], y_bytes: &[u8], t: u64) -> u128 {
    let t_be = t.to_be_bytes();
    let mut base_hasher = Sha256::new();
    base_hasher.update(VDF_PRIME_DOMAIN);
    base_hasher.update(x_bytes);
    base_hasher.update(y_bytes);
    base_hasher.update(t_be);

    for counter in 0u32..=u32::MAX {
        let mut hasher = base_hasher.clone();
        hasher.update(counter.to_be_bytes());
        let digest = hasher.finalize();
        let mut first_16 = [0u8; 16];
        first_16.copy_from_slice(&digest[0..16]);
        let candidate = u128::from_be_bytes(first_16) | (1u128 << 127) | 1u128;
        if is_probable_prime_128(candidate) {
            return candidate;
        }
    }

    unreachable!("SHA-256 counter space always yields a 128-bit prime within ~10^3 iterations")
}

#[inline]
fn validate_modulus_odd(modulus: &U2048) -> Option<Odd<U2048>> {
    if *modulus < U2048::from_u8(5) {
        return None;
    }
    Option::from(Odd::new(*modulus))
}

#[inline]
fn valid_base_element(x: &U2048, modulus: &U2048) -> bool {
    let n_minus_1 = modulus.wrapping_sub(&U2048::ONE);
    *x > U2048::ONE && *x < n_minus_1
}

/// Evaluates the Wesolowski VDF: computes `y = x^(2^t) mod modulus` via `t`
/// strictly sequential squarings, derives the deterministic 128-bit challenge
/// prime `l`, and computes the proof `pi = x^(floor(2^t / l)) mod modulus`
/// via `O(t)` binary long division.
///
/// # Panics
/// Panics if `t == 0`, if `modulus` is even or `< 5`, or if `x` is outside
/// `[2, modulus - 2]`.
pub fn solve_vdf(x: &U2048, t: u64, modulus: &U2048) -> (U2048, U2048) {
    assert!(t >= 1, "VDF difficulty t must be at least 1");
    let odd_mod = validate_modulus_odd(modulus).expect("VDF modulus must be an odd integer >= 5");
    assert!(
        valid_base_element(x, modulus),
        "VDF base x must lie strictly within [2, modulus - 2]"
    );

    let params = FixedMontyParams::new_vartime(odd_mod);
    let x_mont = FixedMontyForm::new(x, &params);

    // 1. Perform `t` strictly sequential squarings: y = x^(2^t) mod N.
    let mut y_mont = x_mont;
    for _ in 0..t {
        y_mont = y_mont.square();
    }
    let y = y_mont.retrieve();

    // 2. Derive deterministic 128-bit Fiat-Shamir prime l = H_prime(x, y, t).
    let x_bytes = vdf_uint_to_be_bytes(x);
    let y_bytes = vdf_uint_to_be_bytes(&y);
    let l = derive_fiat_shamir_prime(&x_bytes, &y_bytes, t);

    // 3. Compute Wesolowski proof pi = x^(floor(2^t / l)) mod N via binary
    //    long division of 2^t by l in O(t) group multiplications.
    //    Maintain invariant: 2^i = Q_i * l + r with 0 <= r < l and pi = x^(Q_i).
    let mut pi_mont = FixedMontyForm::one(&params);
    let mut r: u128 = 1;
    for _ in 0..t {
        let (r2, overflow) = r.overflowing_add(r);
        let q_bit = overflow || r2 >= l;
        r = if q_bit { r2.wrapping_sub(l) } else { r2 };
        pi_mont = pi_mont.square();
        if q_bit {
            pi_mont *= x_mont;
        }
    }

    (y, pi_mont.retrieve())
}

/// Verifies a Wesolowski VDF proof `(y, pi)` for base `x`, difficulty `t`, and
/// odd modulus `modulus` in `O(log l)` group operations (`< 1 ms` for RSA-2048):
///
/// 1. Validates `t >= 1`, odd `modulus >= 5`, `2 <= x <= modulus - 2`,
///    `1 <= y < modulus`, and `1 <= pi < modulus`.
/// 2. Recomputes `l = derive_fiat_shamir_prime(x_bytes, y_bytes, t)`.
/// 3. Computes `r = 2^t mod l`.
/// 4. Checks `(pi^l * x^r) mod modulus == y`.
pub fn verify_vdf(x: &U2048, y: &U2048, pi: &U2048, t: u64, modulus: &U2048) -> bool {
    if t == 0 {
        return false;
    }
    let Some(odd_mod) = validate_modulus_odd(modulus) else {
        return false;
    };
    if !valid_base_element(x, modulus) {
        return false;
    }
    let n_minus_1 = modulus.wrapping_sub(&U2048::ONE);
    if *y <= U2048::ONE || *y >= n_minus_1 {
        return false;
    }
    if *pi == U2048::ZERO || *pi >= n_minus_1 {
        return false;
    }

    let x_bytes = vdf_uint_to_be_bytes(x);
    let y_bytes = vdf_uint_to_be_bytes(y);
    let l = derive_fiat_shamir_prime(&x_bytes, &y_bytes, t);
    let r = pow_mod_u128(2, u128::from(t), l);

    let params = FixedMontyParams::new_vartime(odd_mod);
    let x_mont = FixedMontyForm::new(x, &params);
    let pi_mont = FixedMontyForm::new(pi, &params);

    // Exponents `l` and `r` are public Fiat-Shamir values (128-bit).
    let pi_l = pi_mont.pow(&U128::from_u128(l));
    let x_r = x_mont.pow(&U128::from_u128(r));
    let lhs = (pi_l * x_r).retrieve();

    bool::from(
        lhs.to_be_bytes()
            .as_slice()
            .ct_eq(y.to_be_bytes().as_slice()),
    )
}

/// Convenience helper: derives `x` from `seed` under the canonical RSA-2048
/// modulus and returns `(y_be_256, pi_be_256)`.
pub fn solve_vdf_rsa2048(
    seed: &[u8],
    t: u64,
) -> ([u8; VDF_MODULUS_BYTES], [u8; VDF_MODULUS_BYTES]) {
    let x = derive_challenge_base(seed);
    let (y, pi) = solve_vdf(&x, t, &VDF_RSA_2048_MODULUS);
    (vdf_uint_to_be_bytes(&y), vdf_uint_to_be_bytes(&pi))
}

/// Convenience helper: derives `x` from `seed` under the canonical RSA-2048
/// modulus and verifies `(y_bytes, pi_bytes)`.
pub fn verify_vdf_rsa2048(
    seed: &[u8],
    y_bytes: &[u8; VDF_MODULUS_BYTES],
    pi_bytes: &[u8; VDF_MODULUS_BYTES],
    t: u64,
) -> bool {
    let x = derive_challenge_base(seed);
    let y = U2048::from_be_slice(y_bytes);
    let pi = U2048::from_be_slice(pi_bytes);
    verify_vdf(&x, &y, &pi, t, &VDF_RSA_2048_MODULUS)
}

#[cfg(test)]
mod tests {
    use super::*;
    use data_encoding::HEXLOWER;

    #[test]
    fn vdf_rsa2048_modulus_matches_canonical_hex_and_properties() {
        let be = vdf_uint_to_be_bytes(&VDF_RSA_2048_MODULUS);
        assert_eq!(HEXLOWER.encode(&be), VDF_RSA_2048_MODULUS_HEX);
        assert_eq!(be.len(), VDF_MODULUS_BYTES);
        // 2048-bit (MSB set) and odd (LSB set).
        assert_ne!(be[0] & 0x80, 0);
        assert_eq!(be[255] & 1, 1);
    }

    #[test]
    fn vdf_primality_checker_handles_known_primes_and_composites() {
        assert!(!is_probable_prime_128(0));
        assert!(!is_probable_prime_128(1));
        assert!(is_probable_prime_128(2));
        assert!(is_probable_prime_128(3));
        assert!(!is_probable_prime_128(4));
        assert!(is_probable_prime_128(97));
        assert!(!is_probable_prime_128(561)); // Carmichael number
        assert!(!is_probable_prime_128(1105)); // Carmichael number
        assert!(!is_probable_prime_128(341_550_071_728_321)); // strong pseudoprime to bases <= 17
        assert!(is_probable_prime_128((1u128 << 127) - 1)); // Mersenne prime M127
        assert!(!is_probable_prime_128((1u128 << 127) + 1)); // composite (divisible by 3)
        // Largest 128-bit prime: 2^128 - 159
        assert!(is_probable_prime_128(u128::MAX - 158));
    }

    #[test]
    fn vdf_solve_and_verify_valid_proofs_small_and_nontrivial_t() {
        let seed = b"elektrine-vdf-unit-test-seed-01";
        let x = derive_challenge_base(seed);

        // t = 1 (single squaring)
        let (y1, pi1) = solve_vdf(&x, 1, &VDF_RSA_2048_MODULUS);
        assert!(verify_vdf(&x, &y1, &pi1, 1, &VDF_RSA_2048_MODULUS));

        // t = 64 (default :test difficulty; 2^64 < l so pi == 1)
        let (y64, pi64) = solve_vdf(&x, 64, &VDF_RSA_2048_MODULUS);
        assert_eq!(pi64, U2048::ONE);
        assert!(verify_vdf(&x, &y64, &pi64, 64, &VDF_RSA_2048_MODULUS));

        // t = 256 (2^256 > l so Wesolowski proof pi is a non-trivial 2048-bit element)
        let (y256, pi256) = solve_vdf(&x, 256, &VDF_RSA_2048_MODULUS);
        assert_ne!(pi256, U2048::ONE);
        assert_ne!(pi256, U2048::ZERO);
        assert!(verify_vdf(&x, &y256, &pi256, 256, &VDF_RSA_2048_MODULUS));

        // t = 512 (multi-hundred-bit quotient floor(2^512 / l))
        let (y512, pi512) = solve_vdf(&x, 512, &VDF_RSA_2048_MODULUS);
        assert_ne!(pi512, U2048::ONE);
        assert!(verify_vdf(&x, &y512, &pi512, 512, &VDF_RSA_2048_MODULUS));
    }

    #[test]
    fn vdf_rejects_tampered_y_pi_x_wrong_t_and_degenerate_inputs() {
        let seed = b"elektrine-vdf-tamper-seed-01";
        let x = derive_challenge_base(seed);
        let t = 256u64;
        let (y, pi) = solve_vdf(&x, t, &VDF_RSA_2048_MODULUS);
        assert!(verify_vdf(&x, &y, &pi, t, &VDF_RSA_2048_MODULUS));

        // Tampered y (+1)
        let y_bad = y.wrapping_add(&U2048::ONE);
        assert!(!verify_vdf(&x, &y_bad, &pi, t, &VDF_RSA_2048_MODULUS));

        // Tampered pi (+1)
        let pi_bad = pi.wrapping_add(&U2048::ONE);
        assert!(!verify_vdf(&x, &y, &pi_bad, t, &VDF_RSA_2048_MODULUS));

        // Wrong t (off by 1 in either direction)
        assert!(!verify_vdf(&x, &y, &pi, t - 1, &VDF_RSA_2048_MODULUS));
        assert!(!verify_vdf(&x, &y, &pi, t + 1, &VDF_RSA_2048_MODULUS));
        assert!(!verify_vdf(&x, &y, &pi, 0, &VDF_RSA_2048_MODULUS));

        // Wrong x
        let x_other = derive_challenge_base(b"elektrine-vdf-tamper-seed-02");
        assert!(!verify_vdf(&x_other, &y, &pi, t, &VDF_RSA_2048_MODULUS));

        // Degenerate / out-of-range x, y, pi, modulus
        let n_minus_1 = VDF_RSA_2048_MODULUS.wrapping_sub(&U2048::ONE);
        assert!(!verify_vdf(&U2048::ZERO, &y, &pi, t, &VDF_RSA_2048_MODULUS));
        assert!(!verify_vdf(
            &U2048::ONE,
            &U2048::ONE,
            &U2048::ONE,
            t,
            &VDF_RSA_2048_MODULUS
        ));
        assert!(!verify_vdf(
            &n_minus_1,
            &U2048::ONE,
            &U2048::ONE,
            t,
            &VDF_RSA_2048_MODULUS
        ));
        assert!(!verify_vdf(&x, &U2048::ZERO, &pi, t, &VDF_RSA_2048_MODULUS));
        assert!(!verify_vdf(
            &x,
            &VDF_RSA_2048_MODULUS,
            &pi,
            t,
            &VDF_RSA_2048_MODULUS
        ));
        assert!(!verify_vdf(&x, &y, &U2048::ZERO, t, &VDF_RSA_2048_MODULUS));
        assert!(!verify_vdf(
            &x,
            &y,
            &VDF_RSA_2048_MODULUS,
            t,
            &VDF_RSA_2048_MODULUS
        ));

        // Even modulus rejected
        let even_mod = VDF_RSA_2048_MODULUS.wrapping_sub(&U2048::ONE);
        assert!(!verify_vdf(&x, &y, &pi, t, &even_mod));
    }

    #[test]
    fn vdf_cross_language_golden_vector_t256() {
        // Shared golden vector asserted bit-for-bit identically in:
        // - Rust:   elektrine-mta/crates/elektrine-core/src/vdf.rs
        // - Elixir: apps/elektrine/test/elektrine/security/vdf_test.exs
        // - JS:     apps/elektrine/assets/js/vdf_solver.test.js
        const EXPECTED_X_HEX: &str = "\
14b22d0417f78e89c4c26057ee9af3aca38708686326750dd426279e45972caa\
96159c54ea4d1ea7372fe77b7625f496f16c23d03eae46deabe0f2ea3efb8be9\
762487660acdbe55a9e5ee231aed7cb87310d898547d5811ff5e7f72447e0a6d\
32c2ee8c3408b8026882ca2bd7ac0130f10e068612ad2bf55046180c3df02d50\
bfbecbe4b7a7201b4b74036db5a70646063c85e087c76e4550606d3ba869b885\
9bbd20eb27386ed4d947021fe3c68e821e68080fcd124ef1e9edf0fecd947f87\
3901314073fa61050e412e594e5bb220bfb36180e3e40964d0ad8459ce69b441\
63c26ec4e437f30b267e9b6d0f4a0f0f4ad32c36e8e70ff711e5a9d302419247";
        const EXPECTED_Y_HEX: &str = "\
1c0e0de82a81336946ba0ccb5bc6cc81d91bb73cdca566bff1e34d113d6cf178\
586c991afb8569c069b65acbcf32a00c7ca64d227ec098c538708b044c0a600b\
06e5f783804e435a1af6b4b0be3f1d4164ba4ef3284d4faed0964941ab034a38\
cc6722a77899317cdd9c52aded4433f7b62005b23818397e7f01e8a437458c3f\
83366fb7ef46bcce1e89a321d0f92d9c90633b1a2b3d4fae8ea2508d9caab686\
868b5b7854495562a29883280a3617209a7f453160b52aae0fc036130c623ca9\
caa2704d7507f5ff15ab6634a0d8ddf5a94cfe5dabb989bfff1262e3832a9d75\
176cd8e5b5a49829a0cf8bb512bef94aebda687441ed04646996372252b8a623";
        const EXPECTED_PI_HEX: &str = "\
52b53d40f23e907e887183474c1855ae6f5623506c4009f499961d0e844a5a71\
4ccbd5eceefe8ea49c9f099b6e4a4f3379fa9b09ae6da6658ef8b70df19098df\
f910e7a62e5821fbfd485934862ffc3ecb7355756b5a1951de78ca1dd69c8b10\
673e7866202ef92150e5cd814fd82404e4ddfb7b2e0aa74b7e6ed696f4e51b21\
30daddef2914c27c8fc5fecf7652508eb156371121707bd09d5966689ee75840\
c9cea2e8969e2860c3bff8f7231510dd06e6cadb754dc0b03743e619694385f5\
f56d0f0093a09cfcd04eca4aab15e0d2304173cb1f11f276745a34b116a0293e\
66c6638620bb83ff1a51c936b36e17eb3fd9fbb255779d4f5bc874ec1a22e716";
        const EXPECTED_PRIME_L: u128 = 0x9034_ab3f_1e1b_f869_386b_3594_78f3_9d5d;

        let seed = b"elektrine-vdf-golden-vector-v1";
        let t = 256u64;
        let x = derive_challenge_base(seed);
        let (y, pi) = solve_vdf(&x, t, &VDF_RSA_2048_MODULUS);
        let x_bytes = vdf_uint_to_be_bytes(&x);
        let y_bytes = vdf_uint_to_be_bytes(&y);
        let pi_bytes = vdf_uint_to_be_bytes(&pi);
        let l = derive_fiat_shamir_prime(&x_bytes, &y_bytes, t);

        assert_eq!(HEXLOWER.encode(&x_bytes), EXPECTED_X_HEX);
        assert_eq!(HEXLOWER.encode(&y_bytes), EXPECTED_Y_HEX);
        assert_eq!(HEXLOWER.encode(&pi_bytes), EXPECTED_PI_HEX);
        assert_eq!(l, EXPECTED_PRIME_L);
        assert!(is_probable_prime_128(l));
        assert!(verify_vdf_rsa2048(seed, &y_bytes, &pi_bytes, t));

        // Verify deterministic stability across repeated calls.
        let (y2_bytes, pi2_bytes) = solve_vdf_rsa2048(seed, t);
        assert_eq!(y_bytes, y2_bytes);
        assert_eq!(pi_bytes, pi2_bytes);
    }
}
