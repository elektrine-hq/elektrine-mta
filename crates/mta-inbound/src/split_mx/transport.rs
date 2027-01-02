use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use elektrine_core::hmac_sha256_slices;
use elektrine_ra_peer::handshake::load_allowed_measurements_env_or_file;
use elektrine_ra_peer::{
    LocalRaIdentity, RaAeadCipher, RaClientHello, RaPeerMode, RaServerHello, RaVerifyPolicy,
    VerifiedPeerIdentity, parse_ra_mode_env,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::time::timeout;
use zeroize::Zeroizing;

use super::{MAX_RPC_FRAME_BYTES, SPLIT_MX_IO_TIMEOUT, SPLIT_MX_PEER_COOLDOWN};

// ----------------------------------------------------------------------------
// Mutual AMD SEV-SNP Peer Attestation Config & Authenticated Wire Transport
// ----------------------------------------------------------------------------

pub(super) const SPLIT_MX_RA_V4_MAGIC: [u8; 4] = *b"EMX4";
pub(super) const SPLIT_MX_RA_CONTEXT: &str = "elektrine-split-mx-v4";
pub(super) const MAX_SPLIT_MX_RA_HELLO_BYTES: usize = 64 * 1024;

#[derive(Clone)]
pub struct SplitMxRaConfig {
    pub mode: RaPeerMode,
    pub identity: Arc<RwLock<Option<Arc<LocalRaIdentity>>>>,
    retry_gate: Arc<Mutex<Option<std::time::Instant>>>,
    last_error: Arc<RwLock<Option<String>>>,
    pub policy: RaVerifyPolicy,
}

impl SplitMxRaConfig {
    pub fn disabled() -> Self {
        Self {
            mode: RaPeerMode::Off,
            identity: Arc::new(RwLock::new(None)),
            retry_gate: Arc::new(Mutex::new(None)),
            last_error: Arc::new(RwLock::new(None)),
            policy: RaVerifyPolicy::for_roles(&["mx"], Vec::new()),
        }
    }

    pub fn with_identity(
        mode: RaPeerMode,
        identity: Option<Arc<LocalRaIdentity>>,
        policy: RaVerifyPolicy,
    ) -> Self {
        Self {
            mode,
            identity: Arc::new(RwLock::new(identity)),
            retry_gate: Arc::new(Mutex::new(None)),
            last_error: Arc::new(RwLock::new(None)),
            policy,
        }
    }

    pub fn from_env() -> Self {
        let mode = parse_ra_mode_env("SPLIT_MX_RA_MODE", RaPeerMode::Auto);
        let allowed_measurements =
            load_allowed_measurements_env_or_file("SPLIT_MX_RA_ALLOWED_MEASUREMENTS", &["mx"]);
        if mode == RaPeerMode::Required && allowed_measurements.is_empty() {
            eprintln!(
                "ERROR: SPLIT_MX_RA_MODE=required but no pinned SEV-SNP measurements found (set SPLIT_MX_RA_ALLOWED_MEASUREMENTS or provide /etc/elektrine/uki_measurements.json); Split-MX RA handshakes will fail closed"
            );
        }
        let policy = RaVerifyPolicy::for_roles(&["mx"], allowed_measurements);
        let (identity, last_err) = if mode == RaPeerMode::Off {
            (None, None)
        } else {
            match LocalRaIdentity::capture_live("mx") {
                Ok(id) => (Some(Arc::new(id)), None),
                Err(err) => {
                    if mode == RaPeerMode::Required {
                        eprintln!("WARN: SPLIT_MX_RA_MODE=required initial SEV-SNP RA capture failed (will retry): {err}");
                    }
                    (None, Some(err))
                }
            }
        };
        Self {
            mode,
            identity: Arc::new(RwLock::new(identity)),
            retry_gate: Arc::new(Mutex::new(None)),
            last_error: Arc::new(RwLock::new(last_err)),
            policy,
        }
    }

    pub fn get_or_init_identity(&self) -> Option<Arc<LocalRaIdentity>> {
        if self.mode == RaPeerMode::Off {
            return None;
        }
        if let Some(id) = self.identity.read().ok().and_then(|g| g.clone()) {
            return Some(id);
        }
        let Ok(mut gate) = self.retry_gate.lock() else {
            return None;
        };
        if let Some(id) = self.identity.read().ok().and_then(|g| g.clone()) {
            return Some(id);
        }
        let now = std::time::Instant::now();
        if gate.is_some_and(|last| now.duration_since(last) < Duration::from_secs(5)) {
            return None;
        }
        *gate = Some(now);
        let capture_res = if tokio::runtime::Handle::try_current()
            .is_ok_and(|h| h.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread)
        {
            tokio::task::block_in_place(|| LocalRaIdentity::capture_live("mx"))
        } else {
            LocalRaIdentity::capture_live("mx")
        };
        match capture_res {
            Ok(id) => {
                let arc = Arc::new(id);
                if let Ok(mut g) = self.identity.write() {
                    *g = Some(Arc::clone(&arc));
                }
                if let Ok(mut g) = self.last_error.write() {
                    *g = None;
                }
                Some(arc)
            }
            Err(err) => {
                if let Ok(mut g) = self.last_error.write() {
                    *g = Some(err);
                }
                None
            }
        }
    }

    pub fn last_error(&self) -> Option<String> {
        self.last_error.read().ok().and_then(|g| g.clone())
    }

    pub(super) fn should_try_v4(&self) -> bool {
        match self.mode {
            RaPeerMode::Off => false,
            RaPeerMode::Auto => self.get_or_init_identity().is_some(),
            RaPeerMode::Required => true,
        }
    }
}

pub(super) fn default_split_mx_ra_config() -> &'static SplitMxRaConfig {
    static CFG: std::sync::OnceLock<SplitMxRaConfig> = std::sync::OnceLock::new();
    CFG.get_or_init(SplitMxRaConfig::from_env)
}

pub(super) struct AuthChannel {
    reader: OwnedReadHalf,
    writer: OwnedWriteHalf,
    hmac_key: Zeroizing<Vec<u8>>,
    pub(super) session_id: [u8; 32],
    send_dir: &'static [u8],
    recv_dir: &'static [u8],
    send_seq: u64,
    recv_seq: u64,
    aead: Option<RaAeadCipher>,
    pub(super) peer_ra: Option<VerifiedPeerIdentity>,
}

impl AuthChannel {
    pub(super) fn compute_frame_mac(
        hmac_key: &[u8],
        session_id: &[u8; 32],
        dir: &[u8],
        seq: u64,
        payload: &[u8],
    ) -> [u8; 32] {
        let seq_bytes = seq.to_be_bytes();
        hmac_sha256_slices(
            hmac_key,
            &[
                b"elektrine-split-mx-wire-v3\0",
                session_id,
                dir,
                &seq_bytes,
                payload,
            ],
        )
    }

    pub(super) async fn connect_client_v4(
        stream: TcpStream,
        hmac_key: Vec<u8>,
        ra: &SplitMxRaConfig,
    ) -> Result<Self, String> {
        Self::connect_client_v4_with_version(stream, hmac_key, ra, false).await
    }

    pub(super) async fn connect_client_v4_with_version(
        mut stream: TcpStream,
        hmac_key: Vec<u8>,
        ra: &SplitMxRaConfig,
        use_legacy_v1_hello: bool,
    ) -> Result<Self, String> {
        let _ = stream.set_nodelay(true);
        if ra.mode == RaPeerMode::Required && ra.policy.verify_opts.allowed_measurements.is_empty() {
            return Err(
                "SPLIT_MX_RA_MODE=required failed closed: no pinned SEV-SNP measurements configured"
                    .to_string(),
            );
        }
        let id = ra.get_or_init_identity().ok_or_else(|| {
            let detail = ra.last_error().unwrap_or_else(|| "none available".to_string());
            format!("split-MX RA v4 requires a live AMD SEV-SNP identity ({detail})")
        })?;
        let (hs_state, c_hello) = if use_legacy_v1_hello {
            id.begin_client_handshake_v1(SPLIT_MX_RA_CONTEXT)?
        } else {
            id.begin_client_handshake(SPLIT_MX_RA_CONTEXT)?
        };
        let payload = serde_json::to_vec(&c_hello)
            .map_err(|e| format!("serialize split-MX RA client hello: {e}"))?;
        if payload.len() > MAX_SPLIT_MX_RA_HELLO_BYTES {
            return Err("split-MX RA client hello exceeds size limit".to_string());
        }
        let mac = hmac_sha256_slices(&hmac_key, &[b"elektrine-split-mx-ra-c2s-v4\0", &payload]);
        let mut frame = Vec::with_capacity(4 + 4 + 32 + payload.len());
        frame.extend_from_slice(&SPLIT_MX_RA_V4_MAGIC);
        frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        frame.extend_from_slice(&mac);
        frame.extend_from_slice(&payload);
        timeout(SPLIT_MX_IO_TIMEOUT, stream.write_all(&frame))
            .await
            .map_err(|_| "split-MX RA v4 handshake write timeout".to_string())?
            .map_err(|e| format!("split-MX RA v4 handshake write failed: {e}"))?;

        let mut hdr = [0u8; 40];
        timeout(SPLIT_MX_IO_TIMEOUT, stream.read_exact(&mut hdr))
            .await
            .map_err(|_| "split-MX RA v4 server hello timeout".to_string())?
            .map_err(|e| format!("split-MX RA v4 server hello read failed: {e}"))?;
        if hdr[..4] != SPLIT_MX_RA_V4_MAGIC {
            return Err("split-MX server did not speak RA v4".to_string());
        }
        let resp_len = u32::from_be_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]) as usize;
        if resp_len == 0 || resp_len > MAX_SPLIT_MX_RA_HELLO_BYTES {
            return Err("split-MX RA v4 server hello exceeds size limit".to_string());
        }
        let mut resp_bytes = vec![0u8; resp_len];
        timeout(SPLIT_MX_IO_TIMEOUT, stream.read_exact(&mut resp_bytes))
            .await
            .map_err(|_| "split-MX RA v4 server hello body timeout".to_string())?
            .map_err(|e| format!("split-MX RA v4 server hello body read failed: {e}"))?;
        let expected_mac = hmac_sha256_slices(
            &hmac_key,
            &[b"elektrine-split-mx-ra-s2c-v4\0", &resp_bytes],
        );
        if !bool::from(hdr[8..40].ct_eq(&expected_mac)) {
            return Err("split-MX RA v4 server hello HMAC mismatch".to_string());
        }
        let s_hello: RaServerHello = serde_json::from_slice(&resp_bytes)
            .map_err(|e| format!("invalid split-MX RA v4 server hello json: {e}"))?;
        let keys = id.finish_client_handshake(hs_state, &s_hello, &ra.policy, Some(&hmac_key))?;
        let aead = RaAeadCipher::new(&keys, true)?;
        let (reader, writer) = stream.into_split();

        Ok(Self {
            reader,
            writer,
            hmac_key: Zeroizing::new(hmac_key),
            session_id: keys.session_id,
            send_dir: b"c2s",
            recv_dir: b"s2c",
            send_seq: 0,
            recv_seq: 0,
            aead: Some(aead),
            peer_ra: Some(keys.peer),
        })
    }

    pub(super) async fn connect_client(mut stream: TcpStream, hmac_key: Vec<u8>) -> Result<Self, String> {
        let _ = stream.set_nodelay(true);
        let mut nonce_a = [0u8; 32];
        getrandom::fill(&mut nonce_a).map_err(|e| e.to_string())?;
        let mac_a = hmac_sha256_slices(&hmac_key, &[b"elektrine-split-mx-hs-c2s-v3\0", &nonce_a]);
        let mut hello = [0u8; 64];
        hello[..32].copy_from_slice(&nonce_a);
        hello[32..64].copy_from_slice(&mac_a);
        timeout(SPLIT_MX_IO_TIMEOUT, stream.write_all(&hello))
            .await
            .map_err(|_| "split-MX auth handshake write timeout".to_string())?
            .map_err(|e| format!("split-MX auth handshake write failed: {e}"))?;

        let mut resp = [0u8; 64];
        timeout(SPLIT_MX_IO_TIMEOUT, stream.read_exact(&mut resp))
            .await
            .map_err(|_| "split-MX auth handshake read timeout".to_string())?
            .map_err(|e| format!("split-MX auth handshake read failed: {e}"))?;
        let mut nonce_b = [0u8; 32];
        nonce_b.copy_from_slice(&resp[..32]);
        let expected_b = hmac_sha256_slices(
            &hmac_key,
            &[b"elektrine-split-mx-hs-s2c-v3\0", &nonce_a, &nonce_b],
        );
        if !bool::from(resp[32..64].ct_eq(&expected_b)) {
            return Err("split-MX server auth handshake HMAC mismatch".to_string());
        }
        let mut h = Sha256::new();
        h.update(b"elektrine-split-mx-session-v3\0");
        h.update(nonce_a);
        h.update(nonce_b);
        let session_id: [u8; 32] = h.finalize().into();
        let (reader, writer) = stream.into_split();

        Ok(Self {
            reader,
            writer,
            hmac_key: Zeroizing::new(hmac_key),
            session_id,
            send_dir: b"c2s",
            recv_dir: b"s2c",
            send_seq: 0,
            recv_seq: 0,
            aead: None,
            peer_ra: None,
        })
    }

    pub(super) async fn accept_server_with_ra(
        mut stream: TcpStream,
        hmac_key: Vec<u8>,
        ra: &SplitMxRaConfig,
    ) -> Result<Self, String> {
        let _ = stream.set_nodelay(true);
        let mut prefix = [0u8; 4];
        timeout(SPLIT_MX_IO_TIMEOUT, stream.read_exact(&mut prefix))
            .await
            .map_err(|_| "split-MX auth handshake read timeout".to_string())?
            .map_err(|e| format!("split-MX auth handshake read failed: {e}"))?;

        if prefix == SPLIT_MX_RA_V4_MAGIC {
            if ra.mode == RaPeerMode::Off {
                return Err("split-MX RA v4 disabled on server".to_string());
            }
            if ra.mode == RaPeerMode::Required && ra.policy.verify_opts.allowed_measurements.is_empty() {
                return Err(
                    "SPLIT_MX_RA_MODE=required failed closed: no pinned SEV-SNP measurements configured"
                        .to_string(),
                );
            }
            let id = ra.get_or_init_identity().ok_or_else(|| {
                let detail = ra.last_error().unwrap_or_else(|| "none available".to_string());
                format!("split-MX RA v4 requested but server lacks live AMD SEV-SNP identity ({detail})")
            })?;
            let mut rest_hdr = [0u8; 36];
            timeout(SPLIT_MX_IO_TIMEOUT, stream.read_exact(&mut rest_hdr))
                .await
                .map_err(|_| "split-MX RA v4 header read timeout".to_string())?
                .map_err(|e| format!("split-MX RA v4 header read failed: {e}"))?;
            let len = u32::from_be_bytes([rest_hdr[0], rest_hdr[1], rest_hdr[2], rest_hdr[3]]) as usize;
            if len == 0 || len > MAX_SPLIT_MX_RA_HELLO_BYTES {
                return Err("split-MX RA v4 client hello exceeds size limit".to_string());
            }
            let mut payload = vec![0u8; len];
            timeout(SPLIT_MX_IO_TIMEOUT, stream.read_exact(&mut payload))
                .await
                .map_err(|_| "split-MX RA v4 body read timeout".to_string())?
                .map_err(|e| format!("split-MX RA v4 body read failed: {e}"))?;
            let expected_mac =
                hmac_sha256_slices(&hmac_key, &[b"elektrine-split-mx-ra-c2s-v4\0", &payload]);
            if !bool::from(rest_hdr[4..36].ct_eq(&expected_mac)) {
                return Err("split-MX RA v4 client hello HMAC mismatch".to_string());
            }
            let c_hello: RaClientHello = serde_json::from_slice(&payload)
                .map_err(|e| format!("invalid split-MX RA v4 client hello json: {e}"))?;
            let (s_hello, keys) = id.respond_server_handshake(
                SPLIT_MX_RA_CONTEXT,
                &c_hello,
                &ra.policy,
                Some(&hmac_key),
            )?;
            let resp_bytes = serde_json::to_vec(&s_hello)
                .map_err(|e| format!("serialize split-MX RA server hello: {e}"))?;
            if resp_bytes.len() > MAX_SPLIT_MX_RA_HELLO_BYTES {
                return Err("split-MX RA server hello exceeds size limit".to_string());
            }
            let resp_mac = hmac_sha256_slices(
                &hmac_key,
                &[b"elektrine-split-mx-ra-s2c-v4\0", &resp_bytes],
            );
            let mut resp_frame = Vec::with_capacity(4 + 4 + 32 + resp_bytes.len());
            resp_frame.extend_from_slice(&SPLIT_MX_RA_V4_MAGIC);
            resp_frame.extend_from_slice(&(resp_bytes.len() as u32).to_be_bytes());
            resp_frame.extend_from_slice(&resp_mac);
            resp_frame.extend_from_slice(&resp_bytes);
            timeout(SPLIT_MX_IO_TIMEOUT, stream.write_all(&resp_frame))
                .await
                .map_err(|_| "split-MX RA v4 server hello write timeout".to_string())?
                .map_err(|e| format!("split-MX RA v4 server hello write failed: {e}"))?;
            let aead = RaAeadCipher::new(&keys, false)?;
            let (reader, writer) = stream.into_split();

            return Ok(Self {
                reader,
                writer,
                hmac_key: Zeroizing::new(hmac_key),
                session_id: keys.session_id,
                send_dir: b"s2c",
                recv_dir: b"c2s",
                send_seq: 0,
                recv_seq: 0,
                aead: Some(aead),
                peer_ra: Some(keys.peer),
            });
        }

        if ra.mode == RaPeerMode::Required {
            return Err(
                "SPLIT_MX_RA_MODE=required: rejecting unattested legacy v3 split-MX peer"
                    .to_string(),
            );
        }

        let mut hello = [0u8; 64];
        hello[..4].copy_from_slice(&prefix);
        timeout(SPLIT_MX_IO_TIMEOUT, stream.read_exact(&mut hello[4..]))
            .await
            .map_err(|_| "split-MX auth handshake read timeout".to_string())?
            .map_err(|e| format!("split-MX auth handshake read failed: {e}"))?;
        let mut nonce_a = [0u8; 32];
        nonce_a.copy_from_slice(&hello[..32]);
        let expected_a =
            hmac_sha256_slices(&hmac_key, &[b"elektrine-split-mx-hs-c2s-v3\0", &nonce_a]);
        if !bool::from(hello[32..64].ct_eq(&expected_a)) {
            return Err("split-MX client auth handshake HMAC mismatch".to_string());
        }

        let mut nonce_b = [0u8; 32];
        getrandom::fill(&mut nonce_b).map_err(|e| e.to_string())?;
        let mac_b = hmac_sha256_slices(
            &hmac_key,
            &[b"elektrine-split-mx-hs-s2c-v3\0", &nonce_a, &nonce_b],
        );
        let mut resp = [0u8; 64];
        resp[..32].copy_from_slice(&nonce_b);
        resp[32..64].copy_from_slice(&mac_b);
        timeout(SPLIT_MX_IO_TIMEOUT, stream.write_all(&resp))
            .await
            .map_err(|_| "split-MX auth handshake write timeout".to_string())?
            .map_err(|e| format!("split-MX auth handshake write failed: {e}"))?;

        let mut h = Sha256::new();
        h.update(b"elektrine-split-mx-session-v3\0");
        h.update(nonce_a);
        h.update(nonce_b);
        let session_id: [u8; 32] = h.finalize().into();
        let (reader, writer) = stream.into_split();

        Ok(Self {
            reader,
            writer,
            hmac_key: Zeroizing::new(hmac_key),
            session_id,
            send_dir: b"s2c",
            recv_dir: b"c2s",
            send_seq: 0,
            recv_seq: 0,
            aead: None,
            peer_ra: None,
        })
    }

    pub(super) fn build_outbound_frame(&mut self, payload: &[u8]) -> Result<Vec<u8>, String> {
        if payload.len() > MAX_RPC_FRAME_BYTES {
            return Err("split-MX frame exceeds size limit".to_string());
        }
        let seq = self.send_seq;
        self.send_seq = self
            .send_seq
            .checked_add(1)
            .ok_or_else(|| "split-MX send_seq overflow".to_string())?;
        let sealed;
        let wire_payload: &[u8] = if let Some(ref aead) = self.aead {
            sealed = aead.seal(seq, payload)?;
            &sealed
        } else {
            payload
        };
        let mac = Self::compute_frame_mac(
            &self.hmac_key,
            &self.session_id,
            self.send_dir,
            seq,
            wire_payload,
        );
        let len = (wire_payload.len() as u32).to_be_bytes();
        let mut frame = Vec::with_capacity(4 + 32 + wire_payload.len());
        frame.extend_from_slice(&len);
        frame.extend_from_slice(&mac);
        frame.extend_from_slice(wire_payload);
        Ok(frame)
    }

    pub(super) async fn read_inbound_frame(
        reader: &mut OwnedReadHalf,
        hmac_key: &[u8],
        session_id: &[u8; 32],
        recv_dir: &'static [u8],
        seq: u64,
        aead: Option<&RaAeadCipher>,
    ) -> Result<Vec<u8>, String> {
        let mut hdr = [0u8; 36];
        timeout(SPLIT_MX_IO_TIMEOUT, reader.read_exact(&mut hdr))
            .await
            .map_err(|_| "split-MX read timeout".to_string())?
            .map_err(|e| format!("split-MX read failed: {e}"))?;
        let len = u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) as usize;
        if len > MAX_RPC_FRAME_BYTES.saturating_add(16) {
            return Err("split-MX incoming frame exceeds limit".to_string());
        }
        let mut payload = vec![0u8; len];
        if len > 0 {
            timeout(SPLIT_MX_IO_TIMEOUT, reader.read_exact(&mut payload))
                .await
                .map_err(|_| "split-MX payload timeout".to_string())?
                .map_err(|e| format!("split-MX payload read failed: {e}"))?;
        }
        let expected = Self::compute_frame_mac(hmac_key, session_id, recv_dir, seq, &payload);
        if !bool::from(hdr[4..36].ct_eq(&expected)) {
            return Err("split-MX HMAC authentication failed".to_string());
        }
        if let Some(aead) = aead {
            aead.open(seq, &payload)
        } else {
            Ok(payload)
        }
    }

    pub(super) async fn send_bytes(&mut self, payload: &[u8]) -> Result<(), String> {
        let frame = self.build_outbound_frame(payload)?;
        timeout(SPLIT_MX_IO_TIMEOUT, self.writer.write_all(&frame))
            .await
            .map_err(|_| "split-MX write timeout".to_string())?
            .map_err(|e| format!("split-MX write failed: {e}"))?;
        Ok(())
    }

    pub(super) async fn recv_bytes(&mut self) -> Result<Vec<u8>, String> {
        let seq = self.recv_seq;
        self.recv_seq = self
            .recv_seq
            .checked_add(1)
            .ok_or_else(|| "split-MX recv_seq overflow".to_string())?;
        Self::read_inbound_frame(
            &mut self.reader,
            &self.hmac_key,
            &self.session_id,
            self.recv_dir,
            seq,
            self.aead.as_ref(),
        )
        .await
    }

    /// Full-duplex simultaneous frame exchange over TCP (`write_all` + `read_exact`
    /// concurrently), doubling WAN throughput on dual-execution garbled circuits
    /// and halving RTTs on symmetric commit/open rounds.
    pub(super) async fn send_and_recv_bytes(&mut self, outbound: &[u8]) -> Result<Vec<u8>, String> {
        let frame = self.build_outbound_frame(outbound)?;
        let recv_seq = self.recv_seq;
        self.recv_seq = self
            .recv_seq
            .checked_add(1)
            .ok_or_else(|| "split-MX recv_seq overflow".to_string())?;

        let writer = &mut self.writer;
        let reader = &mut self.reader;
        let hmac_key = &self.hmac_key;
        let session_id = &self.session_id;
        let recv_dir = self.recv_dir;
        let aead = self.aead.as_ref();

        let write_fut = async {
            timeout(SPLIT_MX_IO_TIMEOUT, writer.write_all(&frame))
                .await
                .map_err(|_| "split-MX write timeout".to_string())?
                .map_err(|e| format!("split-MX write failed: {e}"))?;
            Ok::<(), String>(())
        };
        let read_fut = Self::read_inbound_frame(reader, hmac_key, session_id, recv_dir, recv_seq, aead);

        let ((), inbound) = tokio::try_join!(write_fut, read_fut)?;
        Ok(inbound)
    }

    pub(super) async fn send_json<T: Serialize>(&mut self, msg: &T) -> Result<(), String> {
        let bytes = serde_json::to_vec(msg).map_err(|e| e.to_string())?;
        self.send_bytes(&bytes).await
    }

    pub(super) async fn recv_json<T: for<'de> Deserialize<'de>>(&mut self) -> Result<T, String> {
        let bytes = self.recv_bytes().await?;
        serde_json::from_slice(&bytes).map_err(|e| format!("invalid split-MX json: {e}"))
    }
}


pub(super) static SPLIT_MX_SERVER_GC_SEM: std::sync::OnceLock<tokio::sync::Semaphore> =
    std::sync::OnceLock::new();
pub(super) static SPLIT_MX_CLIENT_GC_SEM: std::sync::OnceLock<tokio::sync::Semaphore> =
    std::sync::OnceLock::new();

pub(super) fn split_mx_server_gc_sem() -> &'static tokio::sync::Semaphore {
    // Bound concurrent CPU-intensive Half-Gates Yao GC evaluations on mx-2
    // strictly around spawn_blocking (never across WAN I/O) so concurrent
    // Split-MX handshakes never head-of-line block or spike mlockall RSS.
    SPLIT_MX_SERVER_GC_SEM.get_or_init(|| tokio::sync::Semaphore::new(2))
}

pub(super) fn split_mx_client_gc_sem() -> &'static tokio::sync::Semaphore {
    // Bound concurrent CPU-intensive Half-Gates Yao GC evaluations on mx-1
    // strictly around spawn_blocking (never across WAN I/O).
    SPLIT_MX_CLIENT_GC_SEM.get_or_init(|| tokio::sync::Semaphore::new(2))
}

#[inline]
pub(super) fn release_gc_heap_pages() {
    // Under mlockall(MCL_FUTURE), freed glibc arena pages stay locked in RSS
    // unless trimmed back to the kernel.
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    unsafe {
        unsafe extern "C" {
            fn malloc_trim(pad: usize) -> std::ffi::c_int;
        }
        let _ = malloc_trim(0);
    }
}


pub(super) fn peer_cooldown_map() -> &'static std::sync::Mutex<std::collections::HashMap<String, std::time::Instant>> {
    static COOLDOWNS: std::sync::OnceLock<
        std::sync::Mutex<std::collections::HashMap<String, std::time::Instant>>,
    > = std::sync::OnceLock::new();
    COOLDOWNS.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
}

pub(super) fn is_loopback_peer(addr: &str) -> bool {
    addr.parse::<std::net::SocketAddr>()
        .map(|sa| sa.ip().is_loopback())
        .unwrap_or_else(|_| addr.starts_with("127.") || addr.starts_with("localhost:"))
}

pub(super) fn peer_in_cooldown(addr: &str) -> bool {
    if is_loopback_peer(addr) {
        return false;
    }
    let now = std::time::Instant::now();
    if let Ok(mut map) = peer_cooldown_map().lock()
        && let Some(&until) = map.get(addr)
    {
        if now < until {
            return true;
        }
        map.remove(addr);
    }
    false
}

pub(super) fn mark_peer_unhealthy(addr: &str) {
    if is_loopback_peer(addr) {
        return;
    }
    if let Ok(mut map) = peer_cooldown_map().lock() {
        map.insert(addr.to_string(), std::time::Instant::now() + SPLIT_MX_PEER_COOLDOWN);
    }
}

pub(super) fn mark_peer_healthy(addr: &str) {
    if let Ok(mut map) = peer_cooldown_map().lock() {
        map.remove(addr);
    }
}
