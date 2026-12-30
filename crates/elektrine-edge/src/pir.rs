//! In-RAM 2-Server DPF-PIR Responder for `elektrine-edge` (`ca-edge-01` & `nl-edge-01`).
//!
//! Serves sub-millisecond private Key Transparency (`kt`) and Nerve breach (`breach`)
//! lookups over identical replicated RAM snapshots so neither edge server learns
//! which email address or password hash prefix a client is querying.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, RwLock};

use data_encoding::BASE64;
use elektrine_core::{DPF_MAX_DOMAIN_BITS, DpfKey, dpf_pir_eval_flat_table};

const MAX_PIR_TABLE_BYTES: usize = 64 * 1024 * 1024; // 64 MiB cap per table in RAM
/// Keep the latest 2 epochs per PIR table in a ring buffer so rolling sync
/// transitions across edges do not cause epoch-mismatch fallbacks.
const MAX_PIR_EPOCHS_PER_TABLE: usize = 2;

#[derive(Clone, Debug)]
pub struct PirTable {
    pub epoch: u64,
    pub domain_bits: u8,
    pub record_len: usize,
    pub flat_bytes: Vec<u8>,
}

#[derive(Default)]
pub struct EdgePirStore {
    tables: RwLock<HashMap<String, VecDeque<Arc<PirTable>>>>,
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
        let table = Arc::new(PirTable {
            epoch,
            domain_bits,
            record_len,
            flat_bytes,
        });
        let mut guard = self.tables.write().unwrap_or_else(|e| e.into_inner());
        let ring = guard.entry(trimmed.to_string()).or_default();
        if let Some(pos) = ring.iter().position(|t| t.epoch == epoch) {
            ring.remove(pos);
        }
        while ring.len() >= MAX_PIR_EPOCHS_PER_TABLE {
            ring.pop_front();
        }
        ring.push_back(table);
        Ok(())
    }

    /// Clones an `Arc<PirTable>` under a brief read lock and releases the lock
    /// immediately so expensive DPF evaluation never blocks concurrent sync writers.
    pub fn get_table(
        &self,
        name: &str,
        requested_epoch: Option<u64>,
    ) -> Result<Arc<PirTable>, (u16, String)> {
        let trimmed = name.trim();
        let guard = self.tables.read().unwrap_or_else(|e| e.into_inner());
        let ring = guard
            .get(trimmed)
            .ok_or_else(|| (404, format!("PIR table '{name}' not loaded")))?;
        match requested_epoch {
            Some(ep) => ring
                .iter()
                .rev()
                .find(|t| t.epoch == ep)
                .cloned()
                .ok_or_else(|| {
                    (
                        404,
                        format!("PIR table '{name}' epoch {ep} not available"),
                    )
                }),
            None => ring
                .back()
                .cloned()
                .ok_or_else(|| (404, format!("PIR table '{name}' not loaded"))),
        }
    }

    pub fn eval_table_b64(table: &PirTable, key_b64: &str) -> Result<(u64, String), (u16, String)> {
        let key_bytes = BASE64
            .decode(key_b64.trim().as_bytes())
            .map_err(|_| (400, "invalid base64 DPF key".to_string()))?;
        let key = DpfKey::from_bytes(&key_bytes)
            .map_err(|_| (400, "malformed DPF key".to_string()))?;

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

    pub fn query_b64(&self, name: &str, key_b64: &str) -> Result<(u64, String), (u16, String)> {
        self.query_epoch_b64(name, None, key_b64)
    }

    pub fn query_epoch_b64(
        &self,
        name: &str,
        requested_epoch: Option<u64>,
        key_b64: &str,
    ) -> Result<(u64, String), (u16, String)> {
        let table = self.get_table(name, requested_epoch)?;
        Self::eval_table_b64(&table, key_b64)
    }

    pub fn metadata_json(&self) -> serde_json::Value {
        let guard = self.tables.read().unwrap_or_else(|e| e.into_inner());
        let mut map = serde_json::Map::new();
        for (name, ring) in guard.iter() {
            let Some(latest) = ring.back() else {
                continue;
            };
            let epochs: Vec<u64> = ring.iter().map(|t| t.epoch).collect();
            map.insert(
                name.clone(),
                serde_json::json!({
                    "epoch": latest.epoch,
                    "available_epochs": epochs,
                    "domain_bits": latest.domain_bits,
                    "record_len": latest.record_len,
                    "num_items": latest.flat_bytes.len() / latest.record_len,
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

        // M-15: Loading epoch 8 keeps epoch 7 accessible in the 2-epoch ring buffer,
        // and loading epoch 9 evicts epoch 7 while keeping 8 and 9.
        let mut table_v8 = table.clone();
        table_v8[173 * record_len] = 0xAA;
        ca_edge.load_table("kt", 8, domain_bits, record_len, table_v8.clone()).unwrap();
        let (ep_latest, _) = ca_edge.query_b64("kt", &BASE64.encode(&k0.to_bytes())).unwrap();
        assert_eq!(ep_latest, 8);
        let (ep_prev, s0_prev_b64) = ca_edge
            .query_epoch_b64("kt", Some(7), &BASE64.encode(&k0.to_bytes()))
            .unwrap();
        assert_eq!(ep_prev, 7);
        assert_eq!(s0_prev_b64, s0_b64);

        ca_edge.load_table("kt", 9, domain_bits, record_len, table_v8).unwrap();
        assert!(ca_edge.query_epoch_b64("kt", Some(7), &BASE64.encode(&k0.to_bytes())).is_err());
        assert_eq!(
            ca_edge.query_epoch_b64("kt", Some(8), &BASE64.encode(&k0.to_bytes())).unwrap().0,
            8
        );
    }
}
