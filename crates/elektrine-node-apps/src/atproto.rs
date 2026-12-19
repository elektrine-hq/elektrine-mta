//! Standards-compliant ATProto DAG-CBOR, CIDv1 (`bafyrei...`), P-256 Multikey
//! (`zDna...`), low-S ECDSA commit signing, and CARv1 repository export
//! (`application/vnd.ipld.car`) for `social_pds`.

use std::collections::HashSet;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use data_encoding::BASE32_NOPAD;
use ring::rand::SystemRandom;
use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
use sha2::{Digest, Sha256};

const BASE58_ALPHABET: &[u8; 58] =
    b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const TID_ALPHABET: &[u8; 32] = b"234567abcdefghijklmnopqrstuvwxyz";
static LAST_TID_VAL: AtomicU64 = AtomicU64::new(0);

/// Generates a strictly monotonic, spec-compliant 13-character ATProto TID
/// (`[234567abcdefghij][234567abcdefghijklmnopqrstuvwxyz]{12}`):
/// bit 63 = 0, bits 62..10 = Unix microseconds (53 bits), bits 9..0 = 10-bit clock ID.
pub fn generate_tid() -> String {
    let now_us = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_micros() as u64)
        .unwrap_or(0)
        & ((1u64 << 53) - 1);
    let mut rnd = [0u8; 2];
    let _ = getrandom::fill(&mut rnd);
    let clock_id = (u16::from_be_bytes(rnd) as u64) & 0x3ff;
    let candidate = (now_us << 10) | clock_id;
    let val = loop {
        let prev = LAST_TID_VAL.load(Ordering::Relaxed);
        let next = if candidate > prev {
            candidate
        } else {
            prev.saturating_add(1) & ((1u64 << 63) - 1)
        };
        if LAST_TID_VAL
            .compare_exchange_weak(prev, next, Ordering::SeqCst, Ordering::Relaxed)
            .is_ok()
        {
            break next;
        }
    };
    encode_tid_u64(val)
}

fn encode_tid_u64(val: u64) -> String {
    let masked = val & ((1u64 << 63) - 1);
    let mut out = String::with_capacity(13);
    for i in (0..13).rev() {
        let idx = ((masked >> (i * 5)) & 0x1f) as usize;
        out.push(TID_ALPHABET[idx] as char);
    }
    out
}

pub fn is_valid_tid(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.len() != 13 {
        return false;
    }
    // Top bit of 64-bit TID must be 0, so first base32-sortable char is in 2..=j (first 16 chars).
    if !TID_ALPHABET[..16].contains(&bytes[0]) {
        return false;
    }
    bytes.iter().all(|b| TID_ALPHABET.contains(b))
}

/// Computes the ATProto Merkle Search Tree (MST) key layer/height:
/// the count of leading zero 2-bit pairs in `SHA-256(key)` (fanout = 4).
pub fn mst_key_height(key: &[u8]) -> usize {
    let hash = Sha256::digest(key);
    let mut zeros = 0usize;
    for byte in hash {
        for shift in [6, 4, 2, 0] {
            if ((byte >> shift) & 0x03) == 0 {
                zeros += 1;
            } else {
                return zeros;
            }
        }
    }
    zeros
}

/// NIST P-256 curve order `n` (big-endian).
const P256_ORDER: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51,
];

/// Floor of `P256_ORDER / 2` (big-endian) for ATProto low-S ECDSA normalization.
const P256_HALF_ORDER: [u8; 32] = [
    0x7f, 0xff, 0xff, 0xff, 0x80, 0x00, 0x00, 0x00, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xde, 0x73, 0x7d, 0x56, 0xd3, 0x8b, 0xcf, 0x42, 0x79, 0xdc, 0xe5, 0x61, 0x7e, 0x31, 0x92, 0xa8,
];

/// Generates a fresh NIST P-256 (`secp256r1`) keypair for ATProto `did:web`
/// (`#atproto` Multikey) and returns `(pkcs8_der, public_key_multibase)`.
///
/// `public_key_multibase` is base58btc (`z`) encoding of the varint multicodec
/// prefix `p256-pub` (`0x80, 0x24`) followed by the 33-byte SEC1 compressed
/// public key (`zDna...`).
pub fn generate_p256_keypair() -> Result<(Vec<u8>, String), String> {
    let rng = SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
        .map_err(|_| "P-256 PKCS#8 generation failed".to_string())?;
    let multibase = p256_public_multibase_from_pkcs8(pkcs8.as_ref())?;
    Ok((pkcs8.as_ref().to_vec(), multibase))
}

/// Derives the ATProto `zDna...` P-256 Multikey (`publicKeyMultibase`) from a
/// PKCS#8 DER-encoded P-256 private key.
pub fn p256_public_multibase_from_pkcs8(pkcs8_der: &[u8]) -> Result<String, String> {
    let rng = SystemRandom::new();
    let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8_der, &rng)
        .map_err(|_| "invalid P-256 PKCS#8 key".to_string())?;
    let uncompressed = kp.public_key().as_ref();
    if uncompressed.len() != 65 || uncompressed[0] != 0x04 {
        return Err("unexpected P-256 public key encoding".to_string());
    }
    let mut multicodec = Vec::with_capacity(35);
    multicodec.push(0x80); // varint 0x1200 (p256-pub) byte 0
    multicodec.push(0x24); // varint 0x1200 (p256-pub) byte 1
    multicodec.push(if uncompressed[64] & 1 == 1 { 0x03 } else { 0x02 });
    multicodec.extend_from_slice(&uncompressed[1..33]);
    Ok(format!("z{}", encode_base58btc(&multicodec)))
}

/// Signs `message` with ES256 (`ECDSA_P256_SHA256_FIXED`) and enforces ATProto
/// low-S normalization (`s <= n / 2`), returning the 64-byte compact `(r || s)`
/// signature.
pub fn sign_p256_low_s(pkcs8_der: &[u8], message: &[u8]) -> Result<Vec<u8>, String> {
    let rng = SystemRandom::new();
    let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8_der, &rng)
        .map_err(|_| "invalid P-256 PKCS#8 key".to_string())?;
    let sig = kp
        .sign(&rng, message)
        .map_err(|_| "P-256 signing failed".to_string())?;
    let mut raw = sig.as_ref().to_vec();
    if raw.len() != 64 {
        return Err("unexpected P-256 signature length".to_string());
    }
    normalize_p256_low_s(&mut raw[32..64]);
    Ok(raw)
}

fn normalize_p256_low_s(s: &mut [u8]) {
    if &*s > P256_HALF_ORDER.as_slice() {
        let mut borrow: u16 = 0;
        for i in (0..32).rev() {
            let lhs = P256_ORDER[i] as u16;
            let rhs = s[i] as u16 + borrow;
            if lhs >= rhs {
                s[i] = (lhs - rhs) as u8;
                borrow = 0;
            } else {
                s[i] = ((lhs + 256) - rhs) as u8;
                borrow = 1;
            }
        }
    }
}

pub fn encode_base58btc(input: &[u8]) -> String {
    let leading_zeros = input.iter().take_while(|&&b| b == 0).count();
    let mut digits: Vec<u8> = Vec::with_capacity(input.len() * 138 / 100 + 1);
    for &byte in input {
        let mut carry = byte as u32;
        for d in &mut digits {
            carry += (*d as u32) << 8;
            *d = (carry % 58) as u8;
            carry /= 58;
        }
        while carry > 0 {
            digits.push((carry % 58) as u8);
            carry /= 58;
        }
    }
    let mut out = String::with_capacity(leading_zeros + digits.len());
    for _ in 0..leading_zeros {
        out.push('1');
    }
    for &d in digits.iter().rev() {
        out.push(BASE58_ALPHABET[d as usize] as char);
    }
    out
}

pub fn decode_base58btc(input: &str) -> Result<Vec<u8>, String> {
    if input.is_empty() {
        return Err("empty base58btc input".to_string());
    }
    let leading_ones = input.bytes().take_while(|&b| b == b'1').count();
    let mut bytes: Vec<u8> = Vec::new();
    for ch in input.bytes() {
        let val = BASE58_ALPHABET
            .iter()
            .position(|&c| c == ch)
            .ok_or_else(|| "invalid base58btc character".to_string())? as u32;
        let mut carry = val;
        for b in &mut bytes {
            carry += (*b as u32) * 58;
            *b = (carry & 0xff) as u8;
            carry >>= 8;
        }
        while carry > 0 {
            bytes.push((carry & 0xff) as u8);
            carry >>= 8;
        }
    }
    let mut out = vec![0u8; leading_ones];
    out.extend(bytes.into_iter().rev());
    Ok(out)
}

/// DAG-CBOR value supporting the exact subset required for ATProto records,
/// MST nodes, signed commits, and CARv1 headers.
#[derive(Debug, Clone)]
pub enum Cbor {
    Null,
    Bool(bool),
    Uint(u64),
    Bytes(Vec<u8>),
    Text(String),
    Array(Vec<Cbor>),
    Map(Vec<(String, Cbor)>),
    /// IPLD Link (CBOR Tag 42 wrapping `0x00 || raw_cid_bytes`).
    Link(Vec<u8>),
}

impl Cbor {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.encode_into(&mut out);
        out
    }

    fn encode_into(&self, out: &mut Vec<u8>) {
        match self {
            Cbor::Null => out.push(0xf6),
            Cbor::Bool(false) => out.push(0xf4),
            Cbor::Bool(true) => out.push(0xf5),
            Cbor::Uint(n) => encode_head(out, 0, *n),
            Cbor::Bytes(b) => {
                encode_head(out, 2, b.len() as u64);
                out.extend_from_slice(b);
            }
            Cbor::Text(s) => {
                encode_head(out, 3, s.len() as u64);
                out.extend_from_slice(s.as_bytes());
            }
            Cbor::Array(items) => {
                encode_head(out, 4, items.len() as u64);
                for item in items {
                    item.encode_into(out);
                }
            }
            Cbor::Map(entries) => {
                // DAG-CBOR canonical key order: byte length ascending, then lexicographic.
                let mut sorted = entries.clone();
                sorted.sort_by(|(a, _), (b, _)| a.len().cmp(&b.len()).then_with(|| a.as_bytes().cmp(b.as_bytes())));
                encode_head(out, 5, sorted.len() as u64);
                for (k, v) in sorted {
                    encode_head(out, 3, k.len() as u64);
                    out.extend_from_slice(k.as_bytes());
                    v.encode_into(out);
                }
            }
            Cbor::Link(cid_bytes) => {
                // CBOR tag 42 (IPLD link) + byte string prefixed with 0x00 multibase identity byte.
                encode_head(out, 6, 42);
                encode_head(out, 2, (cid_bytes.len() + 1) as u64);
                out.push(0x00);
                out.extend_from_slice(cid_bytes);
            }
        }
    }
}

fn encode_head(out: &mut Vec<u8>, major: u8, val: u64) {
    let mt = major << 5;
    if val < 24 {
        out.push(mt | (val as u8));
    } else if val <= u8::MAX as u64 {
        out.push(mt | 24);
        out.push(val as u8);
    } else if val <= u16::MAX as u64 {
        out.push(mt | 25);
        out.extend_from_slice(&(val as u16).to_be_bytes());
    } else if val <= u32::MAX as u64 {
        out.push(mt | 26);
        out.extend_from_slice(&(val as u32).to_be_bytes());
    } else {
        out.push(mt | 27);
        out.extend_from_slice(&val.to_be_bytes());
    }
}

/// Computes a binary CIDv1 (`version=1, codec=dag-cbor (0x71), multihash=sha2-256 (0x12, 0x20)`).
pub fn cid_v1_dag_cbor(cbor_bytes: &[u8]) -> Vec<u8> {
    let hash = Sha256::digest(cbor_bytes);
    let mut cid = Vec::with_capacity(36);
    cid.push(0x01); // CIDv1
    cid.push(0x71); // dag-cbor
    cid.push(0x12); // sha2-256
    cid.push(0x20); // 32 bytes
    cid.extend_from_slice(&hash);
    cid
}

/// Computes a binary CIDv1 (`version=1, codec=raw (0x55), multihash=sha2-256 (0x12, 0x20)`).
pub fn cid_v1_raw(raw_bytes: &[u8]) -> Vec<u8> {
    let hash = Sha256::digest(raw_bytes);
    let mut cid = Vec::with_capacity(36);
    cid.push(0x01); // CIDv1
    cid.push(0x55); // raw
    cid.push(0x12); // sha2-256
    cid.push(0x20); // 32 bytes
    cid.extend_from_slice(&hash);
    cid
}

/// Formats binary CIDv1 into multibase base32lower string (`bafyrei...`).
pub fn cid_to_string(cid_bytes: &[u8]) -> String {
    format!("b{}", BASE32_NOPAD.encode(cid_bytes).to_ascii_lowercase())
}

/// Encodes an ATProto `app.bsky.feed.post` record into DAG-CBOR + its CIDv1.
pub fn encode_bsky_post_record(text: &str, created_at: &str) -> (Vec<u8>, Vec<u8>) {
    let bytes = Cbor::Map(vec![
        ("$type".into(), Cbor::Text("app.bsky.feed.post".into())),
        ("text".into(), Cbor::Text(text.into())),
        ("createdAt".into(), Cbor::Text(created_at.into())),
    ])
    .encode();
    let cid = cid_v1_dag_cbor(&bytes);
    (cid, bytes)
}

/// A content-addressed CAR block: `(cid_bytes, block_bytes)`.
pub type CarBlock = (Vec<u8>, Vec<u8>);

/// Builds a spec-compliant ATProto Merkle Search Tree (fanout=4, SHA-256 2-bit
/// leading-zero heights, uniform leaf depth, and per-node prefix compression)
/// and returns `(mst_root_cid, mst_blocks, record_blocks)`.
pub fn build_mst_tree(
    records: &[(String, String, String)], // (rkey, text, created_at_rfc3339)
) -> (Vec<u8>, Vec<CarBlock>, Vec<CarBlock>) {
    let mut sorted_records: Vec<(String, Vec<u8>, Vec<u8>)> = records
        .iter()
        .map(|(rkey, text, created_at)| {
            let (cid, bytes) = encode_bsky_post_record(text, created_at);
            (format!("app.bsky.feed.post/{rkey}"), cid, bytes)
        })
        .collect();
    sorted_records.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    sorted_records.dedup_by(|a, b| a.0 == b.0);

    let mut mst_blocks: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
    let mut seen_cids: HashSet<Vec<u8>> = HashSet::new();

    let mst_root_cid = if sorted_records.is_empty() {
        let empty_mst = Cbor::Map(vec![
            ("l".into(), Cbor::Null),
            ("e".into(), Cbor::Array(Vec::new())),
        ])
        .encode();
        let cid = cid_v1_dag_cbor(&empty_mst);
        mst_blocks.push((cid.clone(), empty_mst));
        cid
    } else {
        let entries: Vec<(String, Vec<u8>, usize)> = sorted_records
            .iter()
            .map(|(k, cid, _)| (k.clone(), cid.clone(), mst_key_height(k.as_bytes())))
            .collect();
        let max_layer = entries.iter().map(|(_, _, h)| *h).max().unwrap_or(0);
        build_mst_layer(&entries, max_layer, &mut mst_blocks, &mut seen_cids)
            .expect("non-empty MST layer always yields a root CID")
    };

    let mut record_blocks = Vec::with_capacity(sorted_records.len());
    for (_, cid, bytes) in sorted_records {
        if seen_cids.insert(cid.clone()) {
            record_blocks.push((cid, bytes));
        }
    }
    (mst_root_cid, mst_blocks, record_blocks)
}

fn build_mst_layer(
    entries: &[(String, Vec<u8>, usize)],
    layer: usize,
    blocks: &mut Vec<(Vec<u8>, Vec<u8>)>,
    seen_cids: &mut HashSet<Vec<u8>>,
) -> Option<Vec<u8>> {
    if entries.is_empty() {
        return None;
    }
    let split_indices: Vec<usize> = entries
        .iter()
        .enumerate()
        .filter_map(|(idx, (_, _, h))| (*h == layer).then_some(idx))
        .collect();

    let left_slice = if split_indices.is_empty() {
        entries
    } else {
        &entries[..split_indices[0]]
    };
    let left_cid = if layer == 0 || left_slice.is_empty() {
        None
    } else {
        build_mst_layer(left_slice, layer - 1, blocks, seen_cids)
    };

    let mut node_entries = Vec::with_capacity(split_indices.len());
    let mut prev_key = String::new();
    for (pos, &entry_idx) in split_indices.iter().enumerate() {
        let (full_key, val_cid, _) = &entries[entry_idx];
        let right_start = entry_idx + 1;
        let right_end = if pos + 1 < split_indices.len() {
            split_indices[pos + 1]
        } else {
            entries.len()
        };
        let right_slice = &entries[right_start..right_end];
        let right_cid = if layer == 0 || right_slice.is_empty() {
            None
        } else {
            build_mst_layer(right_slice, layer - 1, blocks, seen_cids)
        };

        let prefix_len = common_prefix_len(prev_key.as_bytes(), full_key.as_bytes());
        let suffix = full_key.as_bytes()[prefix_len..].to_vec();
        node_entries.push(Cbor::Map(vec![
            ("p".into(), Cbor::Uint(prefix_len as u64)),
            ("k".into(), Cbor::Bytes(suffix)),
            ("v".into(), Cbor::Link(val_cid.clone())),
            (
                "t".into(),
                match right_cid {
                    Some(c) => Cbor::Link(c),
                    None => Cbor::Null,
                },
            ),
        ]));
        prev_key = full_key.clone();
    }

    let node_bytes = Cbor::Map(vec![
        (
            "l".into(),
            match left_cid {
                Some(c) => Cbor::Link(c),
                None => Cbor::Null,
            },
        ),
        ("e".into(), Cbor::Array(node_entries)),
    ])
    .encode();
    let node_cid = cid_v1_dag_cbor(&node_bytes);
    if seen_cids.insert(node_cid.clone()) {
        blocks.push((node_cid.clone(), node_bytes));
    }
    Some(node_cid)
}

/// Signs an ATProto v3 commit over `(did, rev, mst_root_cid)` with P-256 low-S
/// ECDSA and returns `(commit_cid_bytes, signed_commit_cbor)`.
pub fn sign_atproto_commit(
    did: &str,
    rev: &str,
    mst_root_cid: &[u8],
    p256_pkcs8_der: &[u8],
) -> Result<(Vec<u8>, Vec<u8>), String> {
    let unsigned_commit = Cbor::Map(vec![
        ("did".into(), Cbor::Text(did.into())),
        ("version".into(), Cbor::Uint(3)),
        ("data".into(), Cbor::Link(mst_root_cid.to_vec())),
        ("rev".into(), Cbor::Text(rev.into())),
        ("prev".into(), Cbor::Null),
    ])
    .encode();
    let sig = sign_p256_low_s(p256_pkcs8_der, &unsigned_commit)?;
    let signed_commit = Cbor::Map(vec![
        ("did".into(), Cbor::Text(did.into())),
        ("version".into(), Cbor::Uint(3)),
        ("data".into(), Cbor::Link(mst_root_cid.to_vec())),
        ("rev".into(), Cbor::Text(rev.into())),
        ("prev".into(), Cbor::Null),
        ("sig".into(), Cbor::Bytes(sig)),
    ])
    .encode();
    let commit_cid = cid_v1_dag_cbor(&signed_commit);
    Ok((commit_cid, signed_commit))
}

/// Encodes a CARv1 archive from an already-signed commit block + MST + record blocks.
pub fn encode_car_v1(
    commit_cid: &[u8],
    signed_commit: &[u8],
    mst_blocks: &[(Vec<u8>, Vec<u8>)],
    record_blocks: &[(Vec<u8>, Vec<u8>)],
) -> Vec<u8> {
    let header_cbor = Cbor::Map(vec![
        ("version".into(), Cbor::Uint(1)),
        ("roots".into(), Cbor::Array(vec![Cbor::Link(commit_cid.to_vec())])),
    ])
    .encode();

    let mut car = Vec::new();
    push_varint(&mut car, header_cbor.len() as u64);
    car.extend_from_slice(&header_cbor);

    push_car_block(&mut car, commit_cid, signed_commit);
    // Emit MST root first (last pushed in post-order) followed by inner MST nodes & records.
    for (cid, bytes) in mst_blocks.iter().rev() {
        push_car_block(&mut car, cid, bytes);
    }
    for (cid, bytes) in record_blocks {
        push_car_block(&mut car, cid, bytes);
    }
    car
}

/// Exports a signed ATProto v3 CARv1 repository (`application/vnd.ipld.car`)
/// containing the CARv1 header, P-256 low-S signed commit block, spec-compliant
/// MST nodes, and all `app.bsky.feed.post` DAG-CBOR record blocks.
pub fn export_repo_car(
    did: &str,
    rev: &str,
    p256_pkcs8_der: &[u8],
    records: &[(String, String, String)], // (rkey, text, created_at_rfc3339)
) -> Result<(String, Vec<u8>), String> {
    let (mst_root_cid, mst_blocks, record_blocks) = build_mst_tree(records);
    let (commit_cid, signed_commit) =
        sign_atproto_commit(did, rev, &mst_root_cid, p256_pkcs8_der)?;
    let car = encode_car_v1(&commit_cid, &signed_commit, &mst_blocks, &record_blocks);
    Ok((cid_to_string(&commit_cid), car))
}

/// Encodes an ATProto `com.atproto.sync.subscribeRepos` `#commit` WebSocket
/// binary frame (`[header_dag_cbor][body_dag_cbor]`) using a pre-built CARv1 slice
/// and commit CID so the emitted commit matches `getRepo`/`listRepos`/`getLatestCommit`.
#[allow(clippy::too_many_arguments)]
pub fn encode_subscribe_repos_commit_frame_from_car(
    seq: u64,
    did: &str,
    rev: &str,
    since: Option<&str>,
    action: &str,
    rkey: &str,
    record_cid: Option<&[u8]>,
    commit_cid_bytes: &[u8],
    car_bytes: Vec<u8>,
    time_rfc3339: &str,
) -> Vec<u8> {
    let header = Cbor::Map(vec![
        ("t".into(), Cbor::Text("#commit".into())),
        ("op".into(), Cbor::Uint(1)),
    ])
    .encode();

    let op_cid = match record_cid {
        Some(bytes) => Cbor::Link(bytes.to_vec()),
        None => Cbor::Null,
    };

    let op_entry = Cbor::Map(vec![
        ("action".into(), Cbor::Text(action.into())),
        ("path".into(), Cbor::Text(format!("app.bsky.feed.post/{rkey}"))),
        ("cid".into(), op_cid),
    ]);

    let body = Cbor::Map(vec![
        ("seq".into(), Cbor::Uint(seq)),
        ("rebase".into(), Cbor::Bool(false)),
        ("tooBig".into(), Cbor::Bool(false)),
        ("repo".into(), Cbor::Text(did.into())),
        ("commit".into(), Cbor::Link(commit_cid_bytes.to_vec())),
        ("rev".into(), Cbor::Text(rev.into())),
        (
            "since".into(),
            match since {
                Some(s) => Cbor::Text(s.into()),
                None => Cbor::Null,
            },
        ),
        ("blocks".into(), Cbor::Bytes(car_bytes)),
        ("ops".into(), Cbor::Array(vec![op_entry])),
        ("blobs".into(), Cbor::Array(Vec::new())),
        ("time".into(), Cbor::Text(time_rfc3339.into())),
    ])
    .encode();

    let mut frame = Vec::with_capacity(header.len() + body.len());
    frame.extend_from_slice(&header);
    frame.extend_from_slice(&body);
    frame
}

/// Encodes an ATProto `com.atproto.sync.subscribeRepos` `#commit` WebSocket
/// binary frame (`[header_dag_cbor][body_dag_cbor]`) containing the signed
/// CARv1 repo slice and operation list (`create`, `update`, or `delete`).
#[allow(clippy::too_many_arguments)]
pub fn encode_subscribe_repos_commit_frame(
    seq: u64,
    did: &str,
    rev: &str,
    since: Option<&str>,
    action: &str,
    rkey: &str,
    record_cid: Option<&[u8]>,
    p256_pkcs8_der: &[u8],
    records: &[(String, String, String)],
    time_rfc3339: &str,
) -> Result<Vec<u8>, String> {
    let (_commit_cid_str, car_bytes) = export_repo_car(did, rev, p256_pkcs8_der, records)?;
    let commit_cid_bytes = first_car_block_cid(&car_bytes)
        .ok_or_else(|| "failed to locate commit CID in CARv1".to_string())?;
    Ok(encode_subscribe_repos_commit_frame_from_car(
        seq,
        did,
        rev,
        since,
        action,
        rkey,
        record_cid,
        &commit_cid_bytes,
        car_bytes,
        time_rfc3339,
    ))
}

fn read_varint(buf: &[u8]) -> Option<(u64, usize)> {
    let mut val = 0u64;
    let mut shift = 0u32;
    for (i, &b) in buf.iter().enumerate().take(10) {
        val |= ((b & 0x7f) as u64) << shift;
        if b & 0x80 == 0 {
            return Some((val, i + 1));
        }
        shift += 7;
    }
    None
}

fn first_car_block_cid(car: &[u8]) -> Option<Vec<u8>> {
    let (hdr_len, hdr_off) = read_varint(car)?;
    let block_start = hdr_off.checked_add(hdr_len as usize)?;
    let rest = car.get(block_start..)?;
    let (_blk_len, blk_off) = read_varint(rest)?;
    let cid = rest.get(blk_off..blk_off + 36)?;
    Some(cid.to_vec())
}

fn push_car_block(out: &mut Vec<u8>, cid: &[u8], data: &[u8]) {
    push_varint(out, (cid.len() + data.len()) as u64);
    out.extend_from_slice(cid);
    out.extend_from_slice(data);
}

fn push_varint(out: &mut Vec<u8>, mut n: u64) {
    loop {
        let mut byte = (n & 0x7f) as u8;
        n >>= 7;
        if n != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if n == 0 {
            break;
        }
    }
}

fn common_prefix_len(a: &[u8], b: &[u8]) -> usize {
    a.iter().zip(b.iter()).take_while(|(x, y)| x == y).count()
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::signature::{ECDSA_P256_SHA256_FIXED, UnparsedPublicKey};

    #[test]
    fn generates_real_p256_multikey_cidv1_bafyrei_and_carv1_archive() {
        let (pkcs8, multibase) = generate_p256_keypair().unwrap();
        assert!(
            multibase.starts_with("zDna"),
            "expected P-256 multikey zDna..., got {multibase}"
        );
        assert!(
            multibase[1..].bytes().all(|b| BASE58_ALPHABET.contains(&b)),
            "multikey must be strict base58btc: {multibase}"
        );

        // Verify low-S normalization and cryptographic verification against the P-256 public key.
        let rng = SystemRandom::new();
        let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &pkcs8, &rng).unwrap();
        let msg = b"atproto-commit-test";
        let sig = sign_p256_low_s(&pkcs8, msg).unwrap();
        assert_eq!(sig.len(), 64);
        assert!(sig[32..64] <= P256_HALF_ORDER[..], "ECDSA s must be low-S");
        UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, kp.public_key().as_ref())
            .verify(msg, &sig)
            .expect("P-256 low-S signature must verify");

        let (cid, bytes) = encode_bsky_post_record("Hello ATProto", "2026-12-13T20:30:00Z");
        assert_eq!(cid[0], 0x01);
        assert_eq!(cid[1], 0x71);
        assert_eq!(cid[2], 0x12);
        assert_eq!(cid[3], 0x20);
        assert_eq!(cid.len(), 36);
        let cid_str = cid_to_string(&cid);
        assert!(cid_str.starts_with("bafyrei"), "expected bafyrei CIDv1, got {cid_str}");
        assert!(!bytes.is_empty());

        let (commit_cid_str, car) = export_repo_car(
            "did:web:alice.org",
            &generate_tid(),
            &pkcs8,
            &[("rkey1".into(), "Hello ATProto".into(), "2026-12-13T20:30:00Z".into())],
        )
        .unwrap();
        assert!(commit_cid_str.starts_with("bafyrei"));
        assert!(car.len() > 100);
    }

    #[test]
    fn tid_generation_is_spec_compliant_and_monotonic_and_mst_builds_multi_layer_tree() {
        let t1 = generate_tid();
        let t2 = generate_tid();
        assert!(is_valid_tid(&t1), "invalid tid: {t1}");
        assert!(is_valid_tid(&t2), "invalid tid: {t2}");
        assert!(t2 > t1, "TIDs must be strictly monotonic: {t1} vs {t2}");
        assert!(!is_valid_tid("3lct2a")); // too short
        assert!(!is_valid_tid("zzzzzzzzzzzzz")); // top bit set

        // Official ATProto MST height test vectors (fanout=4, leading zero 2-bit pairs of SHA-256).
        assert_eq!(mst_key_height(b"2653ae71"), 0);
        assert_eq!(mst_key_height(b"blue"), 1);
        assert_eq!(mst_key_height(b"app.bsky.feed.post/454397e440ec"), 4);

        // Multi-layer tree with 30 records splits into multiple MST blocks (not a flat 1-node list).
        let recs: Vec<(String, String, String)> = (0..30)
            .map(|i| {
                (
                    generate_tid(),
                    format!("post {i}"),
                    "2026-12-13T20:30:00Z".to_string(),
                )
            })
            .collect();
        let (_root, mst_blocks, rec_blocks) = build_mst_tree(&recs);
        assert_eq!(rec_blocks.len(), 30);
        assert!(
            mst_blocks.len() > 1,
            "expected multi-level MST with >1 node blocks for 30 records, got {}",
            mst_blocks.len()
        );
    }
}
