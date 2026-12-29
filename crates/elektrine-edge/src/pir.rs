//! In-RAM 2-Server DPF-PIR Responder for `elektrine-edge` (`ca-edge-01` & `nl-edge-01`).
//!
//! Serves sub-millisecond private Key Transparency (`kt`) and Nerve breach (`breach`)
//! lookups over identical replicated RAM snapshots so neither edge server learns
//! which email address or password hash prefix a client is querying.

use std::collections::HashMap;
use std::sync::RwLock;

use data_encoding::BASE64;
use elektrine_core::{DPF_MAX_DOMAIN_BITS, DpfKey, dpf_pir_eval_flat_table};

const MAX_PIR_TABLE_BYTES: usize = 64 * 1024 * 1024; // 64 MiB cap per table in RAM

#[derive(Clone, Debug)]
pub struct PirTable {
    pub epoch: u64,
    pub domain_bits: u8,
    pub record_len: usize,
    pub flat_bytes: Vec<u8>,
}

#[derive(Default)]
pub struct EdgePirStore {
    tables: RwLock<HashMap<String, PirTable>>,
}

impl EdgePirStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn load_table(
        &self,
        name: &str,
        epoch: u64,
        domain_bits: u8,
        record_len: usize,
        flat_bytes: Vec<u8>,
    ) -> Result<(), String> {
        let trimmed = name.trim();
        if trimmed.is_empty() || !matches!(trimmed, "kt" | "breach") {
            return Err("unsupported PIR table (expected 'kt' or 'breach')".into());
        }
        if domain_bits == 0 || domain_bits > DPF_MAX_DOMAIN_BITS {
            return Err("invalid domain_bits".into());
        }
        if record_len == 0 || flat_bytes.len() > MAX_PIR_TABLE_BYTES {
            return Err("invalid record_len or table exceeds 64 MiB RAM cap".into());
        }
        let max_items = 1usize << domain_bits;
        if !flat_bytes.len().is_multiple_of(record_len) || flat_bytes.len() / record_len > max_items
        {
            return Err("flat_bytes length misaligned with record_len or domain_bits".into());
        }
        let mut guard = self.tables.write().unwrap_or_else(|e| e.into_inner());
        guard.insert(
            trimmed.to_string(),
            PirTable {
                epoch,
                domain_bits,
                record_len,
                flat_bytes,
            },
        );
        Ok(())
    }

    pub fn query_b64(&self, name: &str, key_b64: &str) -> Result<(u64, String), (u16, String)> {
        let key_bytes = BASE64
            .decode(key_b64.trim().as_bytes())
            .map_err(|_| (400, "invalid base64 DPF key".to_string()))?;
        let key = DpfKey::from_bytes(&key_bytes)
            .map_err(|_| (400, "malformed DPF key".to_string()))?;

        let guard = self.tables.read().unwrap_or_else(|e| e.into_inner());
        let table = guard
            .get(name.trim())
            .ok_or_else(|| (404, format!("PIR table '{name}' not loaded")))?;
        if key.domain_bits != table.domain_bits {
            return Err((
                400,
                format!(
                    "DPF domain_bits {} does not match table domain_bits {}",
                    key.domain_bits, table.domain_bits
                ),
            ));
        }

        let share = dpf_pir_eval_flat_table(&key, &table.flat_bytes, table.record_len)
            .map_err(|_| (400, "DPF evaluation failed".to_string()))?;
        Ok((table.epoch, BASE64.encode(&share)))
    }

    pub fn metadata_json(&self) -> serde_json::Value {
        let guard = self.tables.read().unwrap_or_else(|e| e.into_inner());
        let mut map = serde_json::Map::new();
        for (name, tbl) in guard.iter() {
            map.insert(
                name.clone(),
                serde_json::json!({
                    "epoch": tbl.epoch,
                    "domain_bits": tbl.domain_bits,
                    "record_len": tbl.record_len,
                    "num_items": tbl.flat_bytes.len() / tbl.record_len,
                }),
            );
        }
        serde_json::Value::Object(map)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use elektrine_core::{dpf_gen, dpf_pir_combine};

    #[test]
    fn two_edge_pir_stores_recover_record_privately() {
        let ca_edge = EdgePirStore::new();
        let nl_edge = EdgePirStore::new();
        let domain_bits = 8u8;
        let record_len = 32usize;
        let mut table = vec![0u8; (1 << domain_bits) * record_len];
        for i in 0..(1 << domain_bits) {
            table[i * record_len] = i as u8;
            table[i * record_len + 1] = (i as u8).wrapping_mul(3);
        }
        ca_edge
            .load_table("kt", 7, domain_bits, record_len, table.clone())
            .unwrap();
        nl_edge
            .load_table("kt", 7, domain_bits, record_len, table.clone())
            .unwrap();

        let (k0, k1) = dpf_gen(173, domain_bits).unwrap();
        let (ep0, s0_b64) = ca_edge
            .query_b64("kt", &BASE64.encode(&k0.to_bytes()))
            .unwrap();
        let (ep1, s1_b64) = nl_edge
            .query_b64("kt", &BASE64.encode(&k1.to_bytes()))
            .unwrap();
        assert_eq!(ep0, 7);
        assert_eq!(ep1, 7);

        let s0 = BASE64.decode(s0_b64.as_bytes()).unwrap();
        let s1 = BASE64.decode(s1_b64.as_bytes()).unwrap();
        let recovered = dpf_pir_combine(&s0, &s1).unwrap();
        assert_eq!(recovered, table[173 * record_len..174 * record_len]);
    }
}
