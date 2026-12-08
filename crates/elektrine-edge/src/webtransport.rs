//! WebTransport (HTTP/3 QUIC Datagrams) binary framing, latest-wins jitter-free
//! state sequencing, FRONT Rayleigh traffic morphing, and `/.well-known/webtransport`
//! capability discovery for Elektrine's real-time 3D World & Rally engine.

#[path = "front.rs"]
pub mod front;

use front::{
    DEFAULT_CELL_BYTES, FrontConfig, FrontError, FrontFrame, FrontRng, FrontSchedule,
    FrontTrafficShaper, decode_cell, encode_dummy_cell, encode_real_cell,
};
use serde::{Deserialize, Serialize};

pub const MAX_WEBTRANSPORT_DATAGRAM_BYTES: usize = 1200;
pub const DATAGRAM_HEADER_LEN: usize = 5; // [frame_type: u8, seq: u32 BE]
pub const MAX_WEBTRANSPORT_FRONT_CELL_BYTES: usize =
    MAX_WEBTRANSPORT_DATAGRAM_BYTES - DATAGRAM_HEADER_LEN;

pub const FRAME_PING: u8 = 0x01;
pub const FRAME_PONG: u8 = 0x02;
pub const FRAME_STATE_UPDATE: u8 = 0x10;
pub const FRAME_INPUT_TICK: u8 = 0x11;
pub const FRAME_FRONT_DUMMY: u8 = 0x20;
pub const FRAME_FRONT_CELL: u8 = 0x21;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WtDatagram {
    pub frame_type: u8,
    pub seq: u32,
    pub payload: Vec<u8>,
}

impl WtDatagram {
    /// Builds a FRONT dummy WebTransport datagram filled with CSPRNG noise
    /// matching the fixed `cell_bytes` wire footprint (default 1024 bytes).
    pub fn new_front_dummy(seq: u32, cell_bytes: usize) -> Result<Self, FrontError> {
        if cell_bytes > MAX_WEBTRANSPORT_FRONT_CELL_BYTES {
            return Err(FrontError::CellTooLarge {
                cell_bytes,
                max_bytes: MAX_WEBTRANSPORT_FRONT_CELL_BYTES,
            });
        }
        let payload = encode_dummy_cell(cell_bytes)?;
        Ok(Self {
            frame_type: FRAME_FRONT_DUMMY,
            seq,
            payload,
        })
    }

    /// Builds a FRONT fixed-cell real WebTransport datagram whose wire length
    /// matches `WtDatagram::new_front_dummy(_, cell_bytes)` exactly.
    pub fn new_front_cell(
        seq: u32,
        real_payload: &[u8],
        cell_bytes: usize,
    ) -> Result<Self, FrontError> {
        if cell_bytes > MAX_WEBTRANSPORT_FRONT_CELL_BYTES {
            return Err(FrontError::CellTooLarge {
                cell_bytes,
                max_bytes: MAX_WEBTRANSPORT_FRONT_CELL_BYTES,
            });
        }
        let payload = encode_real_cell(real_payload, cell_bytes)?;
        Ok(Self {
            frame_type: FRAME_FRONT_CELL,
            seq,
            payload,
        })
    }

    /// Returns true if this datagram is a FRONT dummy cover packet that must be
    /// silently stripped before application dispatch or sequence-window updates.
    pub fn is_front_dummy(&self) -> bool {
        if self.frame_type == FRAME_FRONT_DUMMY {
            return true;
        }
        if self.frame_type == FRAME_FRONT_CELL {
            return matches!(decode_cell(&self.payload), Ok(FrontFrame::Dummy));
        }
        false
    }

    /// Decodes a FRONT-framed datagram, returning `Ok(None)` when a dummy frame
    /// is silently stripped and `Ok(Some(bytes))` for real payloads.
    pub fn decode_front_payload(&self) -> Result<Option<Vec<u8>>, FrontError> {
        if self.frame_type == FRAME_FRONT_DUMMY {
            return Ok(None);
        }
        if self.frame_type == FRAME_FRONT_CELL {
            return match decode_cell(&self.payload)? {
                FrontFrame::Real(bytes) => Ok(Some(bytes)),
                FrontFrame::Dummy => Ok(None),
            };
        }
        Ok(Some(self.payload.clone()))
    }

    pub fn encode(&self) -> Result<Vec<u8>, &'static str> {
        if DATAGRAM_HEADER_LEN + self.payload.len() > MAX_WEBTRANSPORT_DATAGRAM_BYTES {
            return Err("WebTransport datagram exceeds 1200-byte QUIC MTU budget");
        }
        let mut out = Vec::with_capacity(DATAGRAM_HEADER_LEN + self.payload.len());
        out.push(self.frame_type);
        out.extend_from_slice(&self.seq.to_be_bytes());
        out.extend_from_slice(&self.payload);
        Ok(out)
    }

    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < DATAGRAM_HEADER_LEN || raw.len() > MAX_WEBTRANSPORT_DATAGRAM_BYTES {
            return None;
        }
        let frame_type = raw[0];
        let seq = u32::from_be_bytes([raw[1], raw[2], raw[3], raw[4]]);
        Some(Self {
            frame_type,
            seq,
            payload: raw[DATAGRAM_HEADER_LEN..].to_vec(),
        })
    }
}

/// Integrates `FrontTrafficShaper` with WebTransport datagram framing and
/// latest-wins sequence tracking so dummy cover packets respect the QUIC MTU
/// and overhead ratio cap while never advancing the real sequence window.
#[derive(Debug)]
pub struct WtFrontChannel {
    shaper: FrontTrafficShaper,
    rx_window: DatagramSequenceWindow,
    tx_seq: u32,
    dummies_stripped: u64,
}

impl WtFrontChannel {
    pub fn new(config: FrontConfig) -> Result<Self, FrontError> {
        if config.cell_bytes > MAX_WEBTRANSPORT_FRONT_CELL_BYTES {
            return Err(FrontError::CellTooLarge {
                cell_bytes: config.cell_bytes,
                max_bytes: MAX_WEBTRANSPORT_FRONT_CELL_BYTES,
            });
        }
        let shaper = FrontTrafficShaper::new(config)?;
        Ok(Self {
            shaper,
            rx_window: DatagramSequenceWindow::default(),
            tx_seq: 0,
            dummies_stripped: 0,
        })
    }

    pub fn with_defaults() -> Self {
        Self::new(FrontConfig::default()).expect("default FrontConfig fits within QUIC MTU")
    }

    pub fn shaper(&self) -> &FrontTrafficShaper {
        &self.shaper
    }

    pub fn dummies_stripped(&self) -> u64 {
        self.dummies_stripped
    }

    /// Wraps a real payload into a fixed-size FRONT cell WebTransport datagram
    /// and credits its wire size toward the FRONT overhead budget.
    pub fn encode_real_datagram(&mut self, real_payload: &[u8]) -> Result<Vec<u8>, FrontError> {
        self.tx_seq = self.tx_seq.wrapping_add(1);
        let cell_bytes = self.shaper.config().cell_bytes;
        let datagram = WtDatagram::new_front_cell(self.tx_seq, real_payload, cell_bytes)?;
        let wire = datagram
            .encode()
            .map_err(|_| FrontError::CellTooLarge {
                cell_bytes,
                max_bytes: MAX_WEBTRANSPORT_FRONT_CELL_BYTES,
            })?;
        self.shaper.record_real(cell_bytes);
        Ok(wire)
    }

    /// Generates a budget-capped server FRONT Rayleigh dummy burst schedule.
    pub fn plan_server_burst(
        &self,
        rng: &mut impl FrontRng,
    ) -> Result<FrontSchedule, FrontError> {
        self.shaper.plan_server_burst(rng)
    }

    /// Emits a fixed-size FRONT dummy WebTransport datagram if the overhead cap
    /// permits, or `Ok(None)` once the cap is reached.
    pub fn emit_dummy_datagram(&mut self) -> Result<Option<Vec<u8>>, FrontError> {
        let cell_bytes = self.shaper.config().cell_bytes;
        if !self.shaper.can_emit_dummy(cell_bytes) {
            return Ok(None);
        }
        let datagram = WtDatagram::new_front_dummy(0, cell_bytes)?;
        let wire = datagram
            .encode()
            .map_err(|_| FrontError::CellTooLarge {
                cell_bytes,
                max_bytes: MAX_WEBTRANSPORT_FRONT_CELL_BYTES,
            })?;
        self.shaper.record_dummy(cell_bytes);
        Ok(Some(wire))
    }

    /// Processes an inbound WebTransport datagram:
    /// - Strips FRONT dummy frames silently (returning `Ok(None)`) without
    ///   touching `DatagramSequenceWindow`.
    /// - Enforces latest-wins sequencing and unpads real FRONT cells.
    pub fn receive_datagram(&mut self, raw: &[u8]) -> Option<WtDatagram> {
        let mut datagram = WtDatagram::decode(raw)?;
        if datagram.is_front_dummy() {
            self.dummies_stripped = self.dummies_stripped.saturating_add(1);
            return None;
        }
        if datagram.frame_type == FRAME_FRONT_CELL {
            match datagram.decode_front_payload() {
                Ok(Some(unpadded)) => datagram.payload = unpadded,
                Ok(None) => {
                    self.dummies_stripped = self.dummies_stripped.saturating_add(1);
                    return None;
                }
                Err(_) => return None,
            }
        }
        if !self.rx_window.accept(datagram.seq) {
            return None;
        }
        Some(datagram)
    }
}

/// Tracks latest-seen sequence numbers per unreliable datagram channel so stale
/// out-of-order QUIC datagrams are dropped immediately without TCP HOL stalls.
#[derive(Debug, Default)]
pub struct DatagramSequenceWindow {
    last_seq: Option<u32>,
}

impl DatagramSequenceWindow {
    pub fn accept(&mut self, seq: u32) -> bool {
        match self.last_seq {
            None => {
                self.last_seq = Some(seq);
                true
            }
            Some(prev) => {
                // RFC 1982 serial number arithmetic (handles u32 wraparound)
                let diff = seq.wrapping_sub(prev);
                if diff > 0 && diff < 0x8000_0000 {
                    self.last_seq = Some(seq);
                    true
                } else {
                    false
                }
            }
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebTransportDiscovery {
    pub version: &'static str,
    pub enabled: bool,
    pub url: String,
    pub fallback_websocket_path: &'static str,
    pub max_datagram_size: usize,
    pub protocols: Vec<&'static str>,
    #[serde(default)]
    pub front_padding: bool,
    #[serde(default)]
    pub front_cell_bytes: usize,
}

pub fn discovery_document(host: &str) -> WebTransportDiscovery {
    let clean_host = host.split(':').next().unwrap_or("elektrine.com").trim();
    let effective_host = if clean_host.is_empty() {
        "elektrine.com"
    } else {
        clean_host
    };
    WebTransportDiscovery {
        version: "elektrine-wt-v1",
        enabled: false,
        url: format!("https://{effective_host}/wt/world"),
        fallback_websocket_path: "/live/websocket",
        max_datagram_size: MAX_WEBTRANSPORT_DATAGRAM_BYTES,
        protocols: vec!["elektrine.world.v1", "elektrine.rally.v1"],
        front_padding: false,
        front_cell_bytes: DEFAULT_CELL_BYTES,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct DeterministicRng(u64);

    impl FrontRng for DeterministicRng {
        fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), FrontError> {
            for b in dest.iter_mut() {
                self.0 = self
                    .0
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                *b = (self.0 >> 56) as u8;
            }
            Ok(())
        }
    }

    #[test]
    fn encodes_decodes_datagrams_and_drops_out_of_order_packets() {
        let d1 = WtDatagram {
            frame_type: FRAME_STATE_UPDATE,
            seq: 10,
            payload: b"pos=1,2,3".to_vec(),
        };
        let wire = d1.encode().unwrap();
        assert_eq!(WtDatagram::decode(&wire), Some(d1));

        // Reject oversized datagram > 1200 bytes
        let big = WtDatagram {
            frame_type: FRAME_STATE_UPDATE,
            seq: 11,
            payload: vec![0u8; 1200],
        };
        assert!(big.encode().is_err());

        // Latest-wins sequence window accepts monotonic & wraparound, drops stale/dup
        let mut win = DatagramSequenceWindow::default();
        assert!(win.accept(10));
        assert!(win.accept(12));
        assert!(!win.accept(11)); // out-of-order stale dropped
        assert!(!win.accept(12)); // duplicate dropped

        // Wraparound across u32::MAX -> 0
        let mut wrap = DatagramSequenceWindow::default();
        assert!(wrap.accept(u32::MAX));
        assert!(wrap.accept(0));
        assert!(!wrap.accept(u32::MAX)); // stale pre-wrap dropped
    }

    #[test]
    fn discovery_document_reports_disabled_until_quic_listener_is_wired() {
        let doc = discovery_document("elektrine.com:443");
        assert!(!doc.enabled);
        assert_eq!(doc.url, "https://elektrine.com/wt/world");
        assert_eq!(doc.max_datagram_size, 1200);
        assert!(doc.protocols.contains(&"elektrine.world.v1"));
        assert!(!doc.front_padding);
        assert_eq!(doc.front_cell_bytes, DEFAULT_CELL_BYTES);
    }

    #[test]
    fn wt_datagram_front_dummy_and_real_cells_share_exact_wire_size() {
        let real = WtDatagram::new_front_cell(7, b"tick=42", DEFAULT_CELL_BYTES).unwrap();
        let dummy = WtDatagram::new_front_dummy(0, DEFAULT_CELL_BYTES).unwrap();

        assert!(!real.is_front_dummy());
        assert!(dummy.is_front_dummy());

        let real_wire = real.encode().unwrap();
        let dummy_wire = dummy.encode().unwrap();
        assert_eq!(real_wire.len(), DATAGRAM_HEADER_LEN + DEFAULT_CELL_BYTES);
        assert_eq!(dummy_wire.len(), DATAGRAM_HEADER_LEN + DEFAULT_CELL_BYTES);

        let decoded_real = WtDatagram::decode(&real_wire).unwrap();
        let decoded_dummy = WtDatagram::decode(&dummy_wire).unwrap();
        assert_eq!(
            decoded_real.decode_front_payload().unwrap(),
            Some(b"tick=42".to_vec())
        );
        assert_eq!(decoded_dummy.decode_front_payload().unwrap(), None);

        // Normal legacy datagram whose payload begins with 0x02 is NOT misclassified as dummy
        let legacy = WtDatagram {
            frame_type: FRAME_STATE_UPDATE,
            seq: 8,
            payload: vec![front::FRONT_FRAME_DUMMY, 0xaa, 0xbb],
        };
        assert!(!legacy.is_front_dummy());

        // Oversized cell exceeding QUIC MTU is rejected cleanly
        assert!(matches!(
            WtDatagram::new_front_dummy(0, MAX_WEBTRANSPORT_FRONT_CELL_BYTES + 1),
            Err(FrontError::CellTooLarge { .. })
        ));
    }

    #[test]
    fn wt_front_channel_shapes_bursts_caps_overhead_and_strips_dummies_silently() {
        let mut tx = WtFrontChannel::with_defaults();
        let mut rx = WtFrontChannel::with_defaults();
        let mut rng = DeterministicRng(0xdead_beef_cafe_babe);

        // Send 8 real datagrams (default 25% cap permits 2 dummy datagrams)
        let mut real_wires = Vec::new();
        for i in 0..8u8 {
            let wire = tx.encode_real_datagram(&[i, i + 1]).unwrap();
            assert_eq!(wire.len(), DATAGRAM_HEADER_LEN + DEFAULT_CELL_BYTES);
            real_wires.push(wire);
        }

        let schedule = tx.plan_server_burst(&mut rng).unwrap();
        assert!((1..=2).contains(&schedule.len()));

        let d1 = tx.emit_dummy_datagram().unwrap().expect("dummy 1 allowed");
        let d2 = tx.emit_dummy_datagram().unwrap().expect("dummy 2 allowed");
        assert!(tx.emit_dummy_datagram().unwrap().is_none(), "25% cap reached");
        assert!((tx.shaper().overhead_ratio() - 0.25).abs() < 1e-9);

        // Interleave dummy datagrams before and between real datagrams; receiver strips
        // dummies silently without affecting latest-wins sequence window.
        assert!(rx.receive_datagram(&d1).is_none());
        let r0 = rx.receive_datagram(&real_wires[0]).unwrap();
        assert_eq!(r0.seq, 1);
        assert_eq!(r0.payload, vec![0, 1]);

        assert!(rx.receive_datagram(&d2).is_none());
        let r1 = rx.receive_datagram(&real_wires[1]).unwrap();
        assert_eq!(r1.seq, 2);
        assert_eq!(r1.payload, vec![1, 2]);
        assert_eq!(rx.dummies_stripped(), 2);

        // Malformed FRONT cell never panics and is dropped cleanly
        let bad = WtDatagram {
            frame_type: FRAME_FRONT_CELL,
            seq: 99,
            payload: vec![front::FRONT_FRAME_REAL, 0xff, 0xff, 0x00],
        }
        .encode()
        .unwrap();
        assert!(rx.receive_datagram(&bad).is_none());
    }
}
