#![no_main]

use libfuzzer_sys::fuzz_target;

use elektrine_core::shamir::{ShamirShard, SHAMIR_SHARD_LEN, reconstruct_secret};

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = core::str::from_utf8(data) {
        let _ = ShamirShard::from_code(text);
    }

    let mut shards = Vec::new();
    for chunk in data.chunks_exact(SHAMIR_SHARD_LEN).take(15) {
        if let Ok(shard) = ShamirShard::from_bytes(chunk) {
            shards.push(shard);
        }
    }
    if !shards.is_empty() {
        let _ = reconstruct_secret(&shards);
    }
});
