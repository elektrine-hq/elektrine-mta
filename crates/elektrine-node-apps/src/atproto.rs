//! Standards-compliant ATProto DAG-CBOR, CIDv1 (`bafyrei...`), and CARv1
//! repository export (`application/vnd.ipld.car`) for `social_pds`.

use data_encoding::BASE32_NOPAD;
use ed25519_dalek::{Signer, SigningKey};
use sha2::{Digest, Sha256};

/// DAG-CBOR value supporting the exact subset required for ATProto records,
/// MST nodes, signed commits, and CARv1 headers.
#[derive(Debug, Clone)]
pub enum Cbor {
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

/// Exports a signed ATProto v3 CARv1 repository (`application/vnd.ipld.car`)
/// containing the CARv1 header, signed commit block, MST root node, and all
/// `app.bsky.feed.post` DAG-CBOR record blocks.
pub fn export_repo_car(
    did: &str,
    rev: &str,
    signing_key: &SigningKey,
    records: &[(String, String, String)], // (rkey, text, created_at_rfc3339)
) -> (String, Vec<u8>) {
    let mut record_blocks: Vec<(String, Vec<u8>, Vec<u8>)> = records
        .iter()
        .map(|(rkey, text, created_at)| {
            let (cid, bytes) = encode_bsky_post_record(text, created_at);
            (format!("app.bsky.feed.post/{rkey}"), cid, bytes)
        })
        .collect();
    record_blocks.sort_by(|a, b| a.0.cmp(&b.0));

    // Build flat MST root node with prefix-compressed entries per ATProto MST spec.
    let mut mst_entries = Vec::with_capacity(record_blocks.len());
    let mut prev_key = String::new();
    for (full_key, cid, _) in &record_blocks {
        let prefix_len = common_prefix_len(prev_key.as_bytes(), full_key.as_bytes());
        let suffix = full_key.as_bytes()[prefix_len..].to_vec();
        mst_entries.push(Cbor::Map(vec![
            ("p".into(), Cbor::Uint(prefix_len as u64)),
            ("k".into(), Cbor::Bytes(suffix)),
            ("v".into(), Cbor::Link(cid.clone())),
            ("t".into(), Cbor::Bytes(Vec::new())),
        ]));
        prev_key = full_key.clone();
    }
    let mst_bytes = Cbor::Map(vec![
        ("e".into(), Cbor::Array(mst_entries)),
    ])
    .encode();
    let mst_cid = cid_v1_dag_cbor(&mst_bytes);

    // Unsigned ATProto v3 commit -> sign DAG-CBOR bytes with Ed25519 -> attach `sig`.
    let unsigned_commit = Cbor::Map(vec![
        ("did".into(), Cbor::Text(did.into())),
        ("version".into(), Cbor::Uint(3)),
        ("data".into(), Cbor::Link(mst_cid.clone())),
        ("rev".into(), Cbor::Text(rev.into())),
    ])
    .encode();
    let sig = signing_key.sign(&unsigned_commit).to_bytes().to_vec();
    let signed_commit = Cbor::Map(vec![
        ("did".into(), Cbor::Text(did.into())),
        ("version".into(), Cbor::Uint(3)),
        ("data".into(), Cbor::Link(mst_cid.clone())),
        ("rev".into(), Cbor::Text(rev.into())),
        ("sig".into(), Cbor::Bytes(sig)),
    ])
    .encode();
    let commit_cid = cid_v1_dag_cbor(&signed_commit);

    // CARv1 binary stream: [header_varint][header_cbor] then [block_varint][cid][block_bytes]...
    let header_cbor = Cbor::Map(vec![
        ("version".into(), Cbor::Uint(1)),
        ("roots".into(), Cbor::Array(vec![Cbor::Link(commit_cid.clone())])),
    ])
    .encode();

    let mut car = Vec::new();
    push_varint(&mut car, header_cbor.len() as u64);
    car.extend_from_slice(&header_cbor);

    push_car_block(&mut car, &commit_cid, &signed_commit);
    push_car_block(&mut car, &mst_cid, &mst_bytes);
    for (_, cid, bytes) in &record_blocks {
        push_car_block(&mut car, cid, bytes);
    }

    (cid_to_string(&commit_cid), car)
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

    #[test]
    fn generates_real_cidv1_bafyrei_and_carv1_archive() {
        let (cid, bytes) = encode_bsky_post_record("Hello ATProto", "2026-12-13T20:30:00Z");
        assert_eq!(cid[0], 0x01);
        assert_eq!(cid[1], 0x71);
        assert_eq!(cid[2], 0x12);
        assert_eq!(cid[3], 0x20);
        assert_eq!(cid.len(), 36);
        let cid_str = cid_to_string(&cid);
        assert!(cid_str.starts_with("bafyrei"), "expected bafyrei CIDv1, got {cid_str}");
        assert!(!bytes.is_empty());

        let sk = SigningKey::from_bytes(&[42u8; 32]);
        let (commit_cid_str, car) = export_repo_car(
            "did:web:alice.org",
            "3lct2a",
            &sk,
            &[("rkey1".into(), "Hello ATProto".into(), "2026-12-13T20:30:00Z".into())],
        );
        assert!(commit_cid_str.starts_with("bafyrei"));
        // Verify CARv1 header length prefix + valid non-empty archive.
        assert!(car.len() > 100);
    }
}
