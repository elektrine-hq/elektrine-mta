use std::sync::{Arc, Mutex};

use data_encoding::BASE64;
use elektrine_core::{
    GC_APP_SECRETS_EVAL_BITS, GC_HANDSHAKE_EVAL_BITS, KeyEpoch, KtVerifyingKey, PartyId,
    SealedEodFusedAuth, SplitMxX25519Share, build_tls13_server_cert_verify_preimage,
    derive_session_key_bind_block, gc_app_secrets_eval_masked, gc_app_secrets_garble_auth,
    gc_handshake_eval_masked, gc_handshake_garble, zeroize_with_fence,
};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::net::{TcpListener, TcpStream};
use zeroize::Zeroizing;

use super::identity::{SplitMxThresholdTlsIdentity, validate_csr_hostname_with_allowlist};
use super::protocol::*;
use super::transport::{
    AuthChannel, SplitMxRaConfig, default_split_mx_ra_config, release_gc_heap_pages,
    split_mx_server_gc_sem,
};
use super::{
    MAX_ENVELOPE_RECORD_BYTES, MAX_ENVELOPE_RECORDS, MAX_ENVELOPE_TOTAL_BYTES,
    MAX_SEALED_RECORD_EOD_CHECKS,
};

pub(super) type PlaintextFallbackVerifier = Arc<
    dyn Fn(
            &str,
        )
            -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<bool, String>> + Send>>
        + Send
        + Sync,
>;

pub struct SplitMxPeerServer {
    hmac_key: Zeroizing<Vec<u8>>,
    threshold_tls: Option<SplitMxThresholdTlsIdentity>,
    kt_verifying_key: Option<KtVerifyingKey>,
    require_kt: bool,
    kt_witness_pubkeys: Vec<(String, KtVerifyingKey)>,
    kt_witness_quorum: usize,
    kt_checkpoint_origin: String,
    kt_monotonic_state: Arc<Mutex<crate::phoenix_bridge::KtMonotonicState>>,
    burner_master_key: Option<Zeroizing<[u8; 64]>>,
    allowed_csr_hosts: Vec<String>,
    phoenix_bridge: Option<Arc<crate::phoenix_bridge::PhoenixBridgeConfig>>,
    plaintext_fallback_verifier: Option<PlaintextFallbackVerifier>,
    ra_config: SplitMxRaConfig,
}


impl SplitMxPeerServer {
    pub fn new(hmac_key: Vec<u8>) -> Self {
        Self {
            hmac_key: Zeroizing::new(hmac_key),
            threshold_tls: None,
            kt_verifying_key: None,
            require_kt: false,
            kt_witness_pubkeys: Vec::new(),
            kt_witness_quorum: 0,
            kt_checkpoint_origin: crate::phoenix_bridge::DEFAULT_KT_CHECKPOINT_ORIGIN.to_string(),
            kt_monotonic_state: Arc::new(Mutex::new(
                crate::phoenix_bridge::KtMonotonicState::default(),
            )),
            burner_master_key: None,
            allowed_csr_hosts: Vec::new(),
            phoenix_bridge: None,
            plaintext_fallback_verifier: None,
            ra_config: SplitMxRaConfig::disabled(),
        }
    }

    pub fn new_with_threshold_tls(
        hmac_key: Vec<u8>,
        threshold_tls: Option<SplitMxThresholdTlsIdentity>,
    ) -> Self {
        Self {
            hmac_key: Zeroizing::new(hmac_key),
            threshold_tls,
            kt_verifying_key: load_split_mx_kt_key_from_env(),
            require_kt: !allow_unverified_kt_from_env(),
            kt_witness_pubkeys: Vec::new(),
            kt_witness_quorum: 0,
            kt_checkpoint_origin: crate::phoenix_bridge::DEFAULT_KT_CHECKPOINT_ORIGIN.to_string(),
            kt_monotonic_state: Arc::new(Mutex::new(
                crate::phoenix_bridge::KtMonotonicState::default(),
            )),
            burner_master_key: load_split_mx_burner_key_from_env(),
            allowed_csr_hosts: load_split_mx_allowed_csr_hosts_from_env(),
            phoenix_bridge: None,
            plaintext_fallback_verifier: None,
            ra_config: default_split_mx_ra_config().clone(),
        }
    }

    pub fn with_ra_config(mut self, ra_config: SplitMxRaConfig) -> Self {
        self.ra_config = ra_config;
        self
    }

    /// Attaches `mx-2`'s independent Phoenix recipient verifier so `OpenPlaintextFallback`
    /// only releases `client_app_key_b` when `mx-2` itself confirms the envelope `RCPT TO`
    /// exists, has no Hybrid PQ V4 mailbox key, AND passes witnessed Key Transparency SMT
    /// non-membership verification (failing closed on missing or invalid KT proofs).
    pub fn with_phoenix_bridge(
        mut self,
        bridge: Arc<crate::phoenix_bridge::PhoenixBridgeConfig>,
    ) -> Self {
        self.phoenix_bridge = Some(bridge);
        self
    }

    /// Attaches a custom async verifier for `OpenPlaintextFallback` (primarily for tests).
    pub fn with_plaintext_fallback_verifier<F, Fut>(mut self, f: F) -> Self
    where
        F: Fn(String) -> Fut + Send + Sync + 'static,
        Fut: std::future::Future<Output = Result<bool, String>> + Send + 'static,
    {
        self.plaintext_fallback_verifier =
            Some(Arc::new(move |rcpt: &str| Box::pin(f(rcpt.to_string()))));
        self
    }

    pub fn with_kt_verifying_key(mut self, kt_key: KtVerifyingKey) -> Self {
        self.kt_verifying_key = Some(kt_key);
        self.require_kt = true;
        self
    }

    pub fn with_kt_witnesses(
        mut self,
        witness_pubkeys: Vec<(String, KtVerifyingKey)>,
        quorum: usize,
        checkpoint_origin: String,
    ) -> Self {
        self.kt_witness_pubkeys = witness_pubkeys;
        self.kt_witness_quorum = quorum;
        self.kt_checkpoint_origin = checkpoint_origin;
        self
    }

    pub fn with_require_kt(mut self, require_kt: bool) -> Self {
        self.require_kt = require_kt;
        self
    }

    pub fn with_allowed_csr_hosts(mut self, hosts: Vec<String>) -> Self {
        self.allowed_csr_hosts = hosts
            .into_iter()
            .map(|h| h.trim().trim_end_matches('.').to_ascii_lowercase())
            .filter(|h| !h.is_empty())
            .collect();
        self
    }

    pub fn with_burner_master_key(mut self, key: [u8; 64]) -> Self {
        self.burner_master_key = Some(Zeroizing::new(key));
        self
    }

    pub async fn serve(self: Arc<Self>, listener: TcpListener) -> std::io::Result<()> {
        loop {
            let (stream, _addr) = listener.accept().await?;
            let srv = Arc::clone(&self);
            tokio::spawn(async move {
                let _ = srv.handle_connection(stream).await;
            });
        }
    }

    async fn handle_connection(&self, stream: TcpStream) -> Result<(), String> {
        let mut ch =
            AuthChannel::accept_server_with_ra(stream, self.hmac_key.to_vec(), &self.ra_config)
                .await?;
        let (mut iknp_s, mut iknp_r) = setup_bidirectional_iknp_server(&mut ch).await?;

        let mut x25519_b: Option<SplitMxX25519Share> = None;
        let mut client_u: Option<[u8; 32]> = None;
        let mut joint_server_u: Option<[u8; 32]> = None;
        let mut saved_th_sh: Option<[u8; 32]> = None;
        let mut derived_1_b: Option<[u8; 32]> = None;
        let mut cert_verify_signed = false;
        let mut key_b: Option<Zeroizing<[u8; 16]>> = None;
        let mut session_key_bind_tag: Option<[u8; 16]> = None;
        let mut sealed_state_tag: Option<[u8; 16]> = None;
        let mut ghash_h_powers_b: Vec<[u8; 16]> = Vec::new();
        let mut client_app_iv: Option<[u8; 12]> = None;
        let mut client_app_seq: u64 = 0;
        let mut envelope_closed = false;
        let mut envelope_records: usize = 0;
        let mut envelope_bytes: usize = 0;
        let mut envelope_line_buf: Vec<u8> = Vec::new();
        let mut envelope_rcpt_to: Option<String> = None;
        let mut sealed_record_mode = false;
        let mut sealed_eod_checks: usize = 0;
        let mut tail5_b = [0u8; 5];
        let mut tail_len_b: u8 = 0;
        let mut eod_seen = false;

        loop {
            let cmd: PeerCmd = match ch.recv_json().await {
                Ok(c) => c,
                Err(_) => break,
            };
            match cmd {
                PeerCmd::InitHandshake {
                    client_x25519_u_b64,
                    mx1_edwards_pub_b64,
                } => {
                    let cu: [u8; 32] = decode_fixed_b64(&client_x25519_u_b64)?;
                    let pub_a: [u8; 32] = decode_fixed_b64(&mx1_edwards_pub_b64)?;
                    let share = SplitMxX25519Share::generate().map_err(|e| e.to_string())?;
                    let pub_b = share.edwards_public_bytes();
                    let combined_u = SplitMxX25519Share::combine_to_x25519_public(&pub_a, &pub_b)
                        .map_err(|e| e.to_string())?;
                    x25519_b = Some(share);
                    client_u = Some(cu);
                    joint_server_u = Some(combined_u);
                    ch.send_json(&InitHandshakeResp {
                        mx2_edwards_pub_b64: BASE64.encode(&pub_b),
                    })
                    .await?;
                }
                PeerCmd::DeriveHandshakeSecrets { th_sh_b64 } => {
                    let th_sh: [u8; 32] = decode_fixed_b64(&th_sh_b64)?;
                    saved_th_sh = Some(th_sh);
                    let share = x25519_b
                        .take()
                        .ok_or_else(|| "missing x25519_b".to_string())?;
                    let cu = client_u
                        .take()
                        .ok_or_else(|| "missing client_u".to_string())?;
                    let (x2, y2) = share
                        .compute_edwards_affine_share(&cu)
                        .map_err(|e| e.to_string())?;

                    let u_b = run_2pc_x25519_additive_share(
                        PartyId::B,
                        x2,
                        y2,
                        &mut ch,
                        &mut iknp_s,
                        &mut iknp_r,
                    )
                    .await?;

                    // Full-duplex concurrent Dual-Execution with Committed Equality Check:
                    // Exec 1 (B garbles, A evaluates) and Exec 2 (A garbles masked, B evaluates masked)
                    // run simultaneously over full-duplex TCP.
                    let d0 = tls13_derived_0();
                    let u_b_le = Zeroizing::new(u_b.to_le_bytes());
                    let (mat2, rec2) = iknp_r
                        .extend(&*u_b_le, GC_HANDSHAKE_EVAL_BITS)
                        .map_err(|e| e.to_string())?;
                    let mat1_raw = ch.send_and_recv_bytes(&encode_iknp_matrix(&mat2)).await?;
                    let mat1 = decode_iknp_matrix(&mat1_raw)?;
                    drop(mat1_raw);
                    let snd1 = iknp_s.process_matrix(&mat1).map_err(|e| e.to_string())?;

                    let (payload1, d1_b) = {
                        let _gc_permit = split_mx_server_gc_sem()
                            .acquire()
                            .await
                            .map_err(|_| "split-mx GC semaphore closed".to_string())?;
                        tokio::task::spawn_blocking(move || {
                            gc_handshake_garble(u_b, &d0, &th_sh, &snd1)
                        })
                        .await
                        .map_err(|e| format!("GC handshake garble join error: {e}"))?
                        .map_err(|e| e.to_string())?
                    };
                    let wire1 = encode_gc_payload(&payload1);
                    drop(payload1);
                    release_gc_heap_pages();

                    let p2_raw = ch.send_and_recv_bytes(&wire1).await?;
                    drop(wire1);
                    let p2 = decode_gc_payload(&p2_raw)?;
                    drop(p2_raw);

                    let (c2_b, s2_b, d2_b) = {
                        let _gc_permit = split_mx_server_gc_sem()
                            .acquire()
                            .await
                            .map_err(|_| "split-mx GC semaphore closed".to_string())?;
                        tokio::task::spawn_blocking(move || {
                            gc_handshake_eval_masked(u_b, &d0, &th_sh, &p2, &rec2)
                        })
                        .await
                        .map_err(|e| format!("GC handshake dual-exec eval join error: {e}"))?
                        .map_err(|e| e.to_string())?
                    };
                    release_gc_heap_pages();

                    let mut diff_b = Zeroizing::new([0u8; 96]);
                    diff_b[0..32].copy_from_slice(&c2_b);
                    diff_b[32..64].copy_from_slice(&s2_b);
                    for i in 0..32 {
                        diff_b[64 + i] = d1_b[i] ^ d2_b[i];
                    }
                    verify_dual_exec_equality(PartyId::B, &mut ch, b"handshake", &*diff_b).await?;
                    derived_1_b = Some(d1_b);
                }
                PeerCmd::SignCertVerify {
                    transcript_before_sh_b64,
                    server_hello_b64,
                    ee_msg_b64,
                    cert_msg_b64,
                } => {
                    if derived_1_b.is_none() || key_b.is_some() || cert_verify_signed {
                        return Err(
                            "SignCertVerify allowed once between handshake and app secrets"
                                .to_string(),
                        );
                    }
                    let id = self.threshold_tls.as_ref().ok_or_else(|| {
                        "mx-2 has no threshold TLS identity configured".to_string()
                    })?;
                    let expected_joint_u = joint_server_u
                        .ok_or_else(|| "missing joint_server_u from InitHandshake".to_string())?;
                    let expected_th_sh = saved_th_sh.ok_or_else(|| {
                        "missing saved_th_sh from DeriveHandshakeSecrets".to_string()
                    })?;

                    let tx_before_sh = BASE64
                        .decode(transcript_before_sh_b64.as_bytes())
                        .map_err(|_| "bad transcript_before_sh_b64".to_string())?;
                    let sh_bytes = BASE64
                        .decode(server_hello_b64.as_bytes())
                        .map_err(|_| "bad server_hello_b64".to_string())?;
                    let ee_bytes = BASE64
                        .decode(ee_msg_b64.as_bytes())
                        .map_err(|_| "bad ee_msg_b64".to_string())?;
                    let cert_bytes = BASE64
                        .decode(cert_msg_b64.as_bytes())
                        .map_err(|_| "bad cert_msg_b64".to_string())?;

                    // Structurally parse raw TLS 1.3 handshake transcript messages and verify
                    // ServerHello embeds the joint 2PC X25519 key in its real key_share (0x0033)
                    // extension and matches the exact th_sh used in DeriveHandshakeSecrets.
                    if tx_before_sh.len() > 32_768
                        || sh_bytes.len() > 4096
                        || ee_bytes.len() > 4096
                        || cert_bytes.len() > 32_768
                    {
                        return Err(
                            "oversized TLS 1.3 handshake transcript in SignCertVerify".to_string()
                        );
                    }
                    validate_tls13_transcript_before_server_hello(&tx_before_sh)?;
                    parse_and_verify_tls13_server_hello_key_share(&sh_bytes, &expected_joint_u)?;
                    if validate_tls_handshake_frames(&ee_bytes, Some(0x08))? != 1
                        || validate_tls_handshake_frames(&cert_bytes, Some(0x0b))? != 1
                    {
                        return Err(
                            "invalid EncryptedExtensions or Certificate framing in SignCertVerify"
                                .to_string(),
                        );
                    }

                    let mut tx_hasher = Sha256::new();
                    tx_hasher.update(&tx_before_sh);
                    tx_hasher.update(&sh_bytes);
                    let computed_th_sh: [u8; 32] = tx_hasher.clone().finalize().into();
                    if !bool::from(computed_th_sh.ct_eq(&expected_th_sh)) {
                        return Err("SignCertVerify transcript th_sh mismatch".to_string());
                    }
                    tx_hasher.update(&ee_bytes);
                    tx_hasher.update(&cert_bytes);
                    let th_cert: [u8; 32] = tx_hasher.finalize().into();

                    let preimage = build_tls13_server_cert_verify_preimage(&th_cert)
                        .map_err(|e| format!("CertVerify preimage error: {e}"))?;
                    match id {
                        SplitMxThresholdTlsIdentity::P256(key) => {
                            let _ = run_2pc_sign_cert_verify_p256(
                                PartyId::B,
                                key,
                                &preimage,
                                &mut ch,
                                &mut iknp_s,
                                &mut iknp_r,
                            )
                            .await?;
                        }
                        SplitMxThresholdTlsIdentity::FrostEd25519 {
                            share,
                            peer_verifying_share,
                        } => {
                            let _ = run_2pc_sign_cert_verify_frost(
                                PartyId::B,
                                share,
                                peer_verifying_share,
                                &preimage,
                                &mut ch,
                            )
                            .await?;
                        }
                    }
                    cert_verify_signed = true;
                }
                PeerCmd::SignCsr { hostname } => {
                    if x25519_b.is_some()
                        || derived_1_b.is_some()
                        || key_b.is_some()
                        || cert_verify_signed
                    {
                        return Err(
                            "SignCsr only allowed as standalone session command".to_string()
                        );
                    }
                    let clean_host =
                        validate_csr_hostname_with_allowlist(&hostname, &self.allowed_csr_hosts)?;
                    let id = self.threshold_tls.as_ref().ok_or_else(|| {
                        "mx-2 has no threshold TLS identity configured".to_string()
                    })?;
                    let spki_der = id.spki_der()?;
                    let cri_der =
                        crate::enclave_tls::build_pkcs10_csr_cri_der(&clean_host, &spki_der);
                    match id {
                        SplitMxThresholdTlsIdentity::P256(key) => {
                            let _ = run_2pc_sign_cert_verify_p256(
                                PartyId::B,
                                key,
                                &cri_der,
                                &mut ch,
                                &mut iknp_s,
                                &mut iknp_r,
                            )
                            .await?;
                        }
                        SplitMxThresholdTlsIdentity::FrostEd25519 {
                            share,
                            peer_verifying_share,
                        } => {
                            let _ = run_2pc_sign_cert_verify_frost(
                                PartyId::B,
                                share,
                                peer_verifying_share,
                                &cri_der,
                                &mut ch,
                            )
                            .await?;
                        }
                    }
                    break;
                }
                PeerCmd::DeriveAppSecrets { th_sf_b64 } => {
                    let th_sf: [u8; 32] = decode_fixed_b64(&th_sf_b64)?;
                    let d1_b = derived_1_b
                        .take()
                        .ok_or_else(|| "missing derived_1_b".to_string())?;
                    let key_bind_block = derive_session_key_bind_block(&ch.session_id);

                    // Full-duplex concurrent Dual-Execution with Committed Equality Check:
                    // Exec 1 (B garbles, A evaluates) and Exec 2 (A garbles masked, B evaluates masked)
                    // transfer their garbled tables simultaneously over full-duplex TCP.
                    let (mat2, rec2) = iknp_r
                        .extend(&d1_b, GC_APP_SECRETS_EVAL_BITS)
                        .map_err(|e| e.to_string())?;
                    let mat1_raw = ch.send_and_recv_bytes(&encode_iknp_matrix(&mat2)).await?;
                    let mat1 = decode_iknp_matrix(&mat1_raw)?;
                    drop(mat1_raw);
                    let snd1 = iknp_s.process_matrix(&mat1).map_err(|e| e.to_string())?;

                    let (
                        payload1,
                        iv_share_b,
                        key_share_b,
                        kbt_share_b,
                        iv_label_pairs,
                        kbt_label_pairs,
                    ) = {
                        let _gc_permit = split_mx_server_gc_sem()
                            .acquire()
                            .await
                            .map_err(|_| "split-mx GC semaphore closed".to_string())?;
                        tokio::task::spawn_blocking(move || {
                            gc_app_secrets_garble_auth(&d1_b, &th_sf, &key_bind_block, &snd1)
                        })
                        .await
                        .map_err(|e| format!("GC app garble join error: {e}"))?
                        .map_err(|e| e.to_string())?
                    };
                    let wire1 = encode_gc_payload(&payload1);
                    drop(payload1);
                    release_gc_heap_pages();

                    let p2_raw = ch.send_and_recv_bytes(&wire1).await?;
                    drop(wire1);
                    let p2 = decode_gc_payload(&p2_raw)?;
                    drop(p2_raw);

                    let (sap2_b, iv2_b, key2_b, kbt2_b) = {
                        let _gc_permit = split_mx_server_gc_sem()
                            .acquire()
                            .await
                            .map_err(|_| "split-mx GC semaphore closed".to_string())?;
                        tokio::task::spawn_blocking(move || {
                            gc_app_secrets_eval_masked(&d1_b, &th_sf, &key_bind_block, &p2, &rec2)
                        })
                        .await
                        .map_err(|e| format!("GC app dual-exec eval join error: {e}"))?
                        .map_err(|e| e.to_string())?
                    };
                    release_gc_heap_pages();

                    // Verify dual-execution equality BEFORE revealing a single bit of iv_share_b or kbt_share_b!
                    let mut diff_b = Zeroizing::new([0u8; 76]);
                    diff_b[0..32].copy_from_slice(&sap2_b);
                    for i in 0..12 {
                        diff_b[32 + i] = iv_share_b[i] ^ iv2_b[i];
                    }
                    for i in 0..16 {
                        diff_b[44 + i] = key_share_b[i] ^ key2_b[i];
                        diff_b[60 + i] = kbt_share_b[i] ^ kbt2_b[i];
                    }
                    verify_dual_exec_equality(PartyId::B, &mut ch, b"app_secrets", &*diff_b)
                        .await?;

                    // Require mx-1 to open (iv_share_a, kbt_share_a) authenticated against
                    // Exec-1 Yao GC output wire labels BEFORE mx-2 releases iv_share_b!
                    let open_frame = ch.recv_bytes().await?;
                    if open_frame.len() != 12 + 32 + 16 + 32 {
                        return Err(
                            "invalid authenticated iv_share_a/kbt_a frame from mx-1".to_string()
                        );
                    }
                    let iv_share_a: [u8; 12] = open_frame[0..12].try_into().unwrap();
                    let iv_digest: [u8; 32] = open_frame[12..44].try_into().unwrap();
                    let kbt_share_a: [u8; 16] = open_frame[44..60].try_into().unwrap();
                    let kbt_digest: [u8; 32] = open_frame[60..92].try_into().unwrap();
                    iv_label_pairs.verify_open_digest(
                        &ch.session_id,
                        "iv_share_a",
                        &iv_share_a,
                        96,
                        &iv_digest,
                    )?;
                    kbt_label_pairs.verify_open_digest(
                        &ch.session_id,
                        "key_bind_tag_a",
                        &kbt_share_a,
                        128,
                        &kbt_digest,
                    )?;
                    let mut full_iv = [0u8; 12];
                    for i in 0..12 {
                        full_iv[i] = iv_share_a[i] ^ iv_share_b[i];
                    }
                    let mut full_kbt = [0u8; 16];
                    for i in 0..16 {
                        full_kbt[i] = kbt_share_a[i] ^ kbt_share_b[i];
                    }
                    key_b = Some(Zeroizing::new(key_share_b));
                    session_key_bind_tag = Some(full_kbt);
                    sealed_state_tag = None;
                    ghash_h_powers_b.clear();
                    client_app_iv = Some(full_iv);
                    client_app_seq = 0;

                    let mut resp = [0u8; 12 + 16];
                    resp[0..12].copy_from_slice(&iv_share_b);
                    resp[12..28].copy_from_slice(&kbt_share_b);
                    ch.send_bytes(&resp).await?;
                }
                PeerCmd::DecryptEnvelopeRecord {
                    nonce_b64,
                    aad_b64,
                    ciphertext_b64,
                    expected_tag_b64,
                } => {
                    // ONE-WAY RATCHET: refuse to open ANY plaintext once DATA seen or SealedRecordMode active!
                    if sealed_record_mode || envelope_closed {
                        return Err(
                            "Envelope decryption forbidden after DATA/SealedRecordMode".to_string()
                        );
                    }
                    let key = *key_b
                        .as_deref()
                        .ok_or_else(|| "missing key_b".to_string())?;
                    let expected_kbt = session_key_bind_tag
                        .ok_or_else(|| "missing session_key_bind_tag".to_string())?;
                    let base_iv =
                        client_app_iv.ok_or_else(|| "missing client_app_iv".to_string())?;
                    let nonce: [u8; 12] = decode_fixed_b64(&nonce_b64)?;
                    let expected_nonce = compute_tls13_record_nonce(&base_iv, client_app_seq);
                    if !bool::from(nonce.ct_eq(&expected_nonce)) {
                        return Err(
                            "non-monotonic TLS 1.3 record nonce rejected by mx-2".to_string()
                        );
                    }
                    client_app_seq = client_app_seq
                        .checked_add(1)
                        .ok_or_else(|| "client_app_seq overflow".to_string())?;

                    let aad = BASE64
                        .decode(aad_b64.as_bytes())
                        .map_err(|_| "bad aad".to_string())?;
                    let ct = BASE64
                        .decode(ciphertext_b64.as_bytes())
                        .map_err(|_| "bad ct".to_string())?;
                    if ct.is_empty() || ct.len() > MAX_ENVELOPE_RECORD_BYTES {
                        return Err("Envelope record exceeds 2KB cap".to_string());
                    }
                    if envelope_records >= MAX_ENVELOPE_RECORDS
                        || envelope_bytes.saturating_add(ct.len()) > MAX_ENVELOPE_TOTAL_BYTES
                    {
                        return Err(
                            "Envelope total byte/record budget exceeded on mx-2".to_string()
                        );
                    }
                    envelope_records += 1;
                    envelope_bytes += ct.len();

                    let tag: [u8; 16] = decode_fixed_b64(&expected_tag_b64)?;
                    let (mut ks_b, ks_auth) = run_2pc_gcm_record(
                        PartyId::B,
                        key,
                        &expected_kbt,
                        &nonce,
                        &aad,
                        &ct,
                        &tag,
                        &mut ghash_h_powers_b,
                        &mut ch,
                        &mut iknp_s,
                        &mut iknp_r,
                    )
                    .await?;
                    let ks_label_pairs = match ks_auth.into_garbler() {
                        Ok(pairs) => pairs,
                        Err(err) => {
                            zeroize_with_fence(&mut ks_b);
                            return Err(err);
                        }
                    };

                    // Require mx-1 to open ks_a authenticated against Exec-1 Yao GC output
                    // wire labels BEFORE validating SMTP commands or releasing ks_b!
                    let ks_open_frame = ch.recv_bytes().await?;
                    if ks_open_frame.len() != ct.len() + 32 {
                        zeroize_with_fence(&mut ks_b);
                        return Err("envelope authenticated ks_a length mismatch".to_string());
                    }
                    let ks_a = &ks_open_frame[..ct.len()];
                    let ks_digest: [u8; 32] = ks_open_frame[ct.len()..].try_into().unwrap();
                    if let Err(err) = ks_label_pairs.verify_open_digest(
                        &ch.session_id,
                        "ks_a",
                        ks_a,
                        ct.len() * 8,
                        &ks_digest,
                    ) {
                        zeroize_with_fence(&mut ks_b);
                        return Err(err);
                    }
                    let mut plain = Zeroizing::new(Vec::with_capacity(ct.len()));
                    for i in 0..ct.len() {
                        plain.push(ct[i] ^ ks_a[i] ^ ks_b[i]);
                    }
                    let mut end = plain.len();
                    while end > 0 && plain[end - 1] == 0 {
                        end -= 1;
                    }
                    if end == 0 {
                        zeroize_with_fence(&mut ks_b);
                        return Err("empty TLS 1.3 inner envelope plaintext".to_string());
                    }
                    let inner_type = plain[end - 1];
                    let payload = &plain[..end - 1];
                    match inner_type {
                        0x15 => {
                            if payload.len() != 2 {
                                zeroize_with_fence(&mut ks_b);
                                return Err("invalid TLS alert length in envelope".to_string());
                            }
                            envelope_closed = true;
                        }
                        0x17 => {
                            if let Err(err) = validate_envelope_smtp_chunk(
                                &mut envelope_line_buf,
                                payload,
                                &mut envelope_closed,
                                &mut envelope_rcpt_to,
                            ) {
                                zeroize_with_fence(&mut ks_b);
                                return Err(err);
                            }
                        }
                        _ => {
                            zeroize_with_fence(&mut ks_b);
                            return Err(format!(
                                "unexpected TLS 1.3 inner record type 0x{inner_type:02x} in envelope"
                            ));
                        }
                    }
                    ch.send_bytes(&ks_b).await?;
                    zeroize_with_fence(&mut ks_b);
                }
                PeerCmd::EnterSealedRecordData {
                    epoch,
                    x25519_pub_b64,
                    mlkem768_ek_b64,
                    kt_proof,
                } => {
                    if sealed_record_mode {
                        return Err(
                            "EnterSealedRecordData already active on mx-2".to_string(),
                        );
                    }
                    let key = *key_b
                        .as_deref()
                        .ok_or_else(|| "missing key_b".to_string())?;
                    let key_epoch = KeyEpoch::new(
                        u8::try_from(epoch).map_err(|_| "invalid key epoch".to_string())?,
                    )
                    .map_err(|e| e.to_string())?;
                    let xpub: [u8; 32] = decode_fixed_b64(&x25519_pub_b64)?;
                    let ek: [u8; 1184] = decode_fixed_b64(&mlkem768_ek_b64)?;
                    let effective_kt_key = self.kt_verifying_key.as_ref().or_else(|| {
                        self.phoenix_bridge
                            .as_ref()
                            .and_then(|b| b.kt_verify_pubkey.as_ref())
                    });
                    if let Some(kt_key) = effective_kt_key {
                        let rcpt = envelope_rcpt_to.as_deref().ok_or_else(|| {
                            "EnterSealedRecordData requires prior RCPT TO in SMTP envelope when KT verification is enabled"
                                .to_string()
                        })?;
                        // For Monarch email domains, mx-1 and Phoenix bind VRF KT
                        // proofs to "monarch-blind-route:<hex(unblinded_token)>" so
                        // Phoenix never sees plaintext recipient addresses. mx-2
                        // independently blinds its 2PC-decrypted envelope RCPT TO
                        // against /api/mta/blind-route so it verifies the exact KT
                        // target without trusting mx-1.
                        let kt_target = if let Some(ref bridge) = self.phoenix_bridge
                            && bridge.is_monarch_email_domain(rcpt)
                        {
                            match bridge.blind_monarch_route_tokens(rcpt).await {
                                Ok(Some(tokens)) => tokens.kt_target,
                                Ok(None) if bridge.is_candidate_stateless_burner_email(rcpt) => {
                                    rcpt.to_string()
                                }
                                Ok(None) => {
                                    return Err(
                                        "EnterSealedRecordData Monarch blind-route failed closed: missing blind-route token for Monarch domain"
                                            .to_string(),
                                    );
                                }
                                Err(e) => {
                                    return Err(format!(
                                        "EnterSealedRecordData Monarch blind-route KT target resolution failed: {e}"
                                    ));
                                }
                            }
                        } else {
                            rcpt.to_string()
                        };
                        let edge_seal = crate::phoenix_bridge::EdgeSealConfig::HybridPqV4 {
                            epoch: key_epoch,
                            x25519_pub: xpub,
                            mlkem768_ek: Box::new(ek),
                            kt_proof,
                        };
                        let now_ms = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .unwrap_or_default()
                            .as_millis()
                            .min(u128::from(u64::MAX)) as u64;
                        let (
                            witness_pubkeys,
                            witness_quorum,
                            checkpoint_origin,
                            max_past_age_ms,
                            max_future_skew_ms,
                            monotonic_state,
                            effective_burner_key,
                        ) = if let Some(ref bridge) = self.phoenix_bridge {
                            let (wp, wq, co) = if self.kt_witness_quorum > 0 {
                                (
                                    self.kt_witness_pubkeys.as_slice(),
                                    self.kt_witness_quorum,
                                    self.kt_checkpoint_origin.as_str(),
                                )
                            } else {
                                (
                                    bridge.kt_witness_pubkeys.as_slice(),
                                    bridge.kt_witness_quorum,
                                    bridge.kt_checkpoint_origin.as_str(),
                                )
                            };
                            let bkey = self.burner_master_key.as_deref().or_else(|| {
                                bridge.burner_master_key.as_deref().map(|k| &**k)
                            });
                            (
                                wp,
                                wq,
                                co,
                                bridge.kt_max_sth_age_ms,
                                bridge.kt_max_future_skew_ms,
                                &bridge.kt_monotonic_state,
                                bkey,
                            )
                        } else {
                            (
                                self.kt_witness_pubkeys.as_slice(),
                                self.kt_witness_quorum,
                                self.kt_checkpoint_origin.as_str(),
                                crate::phoenix_bridge::DEFAULT_KT_MAX_STH_AGE_MS,
                                crate::phoenix_bridge::DEFAULT_KT_MAX_FUTURE_SKEW_MS,
                                &self.kt_monotonic_state,
                                self.burner_master_key.as_deref(),
                            )
                        };
                        let freshness = elektrine_core::KtFreshnessWindow {
                            now_ms,
                            max_past_age_ms,
                            max_future_skew_ms,
                        };
                        if witness_quorum > 0 {
                            crate::phoenix_bridge::verify_edge_seal_kt_witness_cosignatures(
                                &edge_seal,
                                witness_pubkeys,
                                witness_quorum,
                                checkpoint_origin,
                                freshness,
                            )
                            .map_err(|e| {
                                format!(
                                    "EnterSealedRecordData KT witness cosignature verification failed: {e}"
                                )
                            })?;
                        }
                        crate::phoenix_bridge::verify_edge_seal_kt_proof_with_policy(
                            &kt_target,
                            &edge_seal,
                            kt_key,
                            effective_burner_key,
                            freshness,
                            Some(monotonic_state),
                        )
                        .map_err(|e| {
                            format!("EnterSealedRecordData recipient KT verification failed: {e}")
                        })?;
                    } else if self.require_kt {
                        return Err(
                            "EnterSealedRecordData failed closed: KT verification required but no KT verifying key is configured"
                                .to_string(),
                        );
                    }
                    let sealed_key_b = build_sealed_key_share_v4_json(
                        epoch,
                        &xpub,
                        &ek,
                        &key,
                        elektrine_core::SPLIT_MX_KEY_SHARE_B_KIND,
                    )?;
                    envelope_closed = true;
                    sealed_record_mode = true;
                    sealed_eod_checks = 0;
                    tail5_b = [0u8; 5];
                    tail_len_b = 0;
                    sealed_state_tag = None;
                    eod_seen = false;
                    ch.send_json(&EnterSealedRecordDataResp { sealed_key_b })
                        .await?;
                }
                PeerCmd::CheckSealedRecordEod {
                    record_seq,
                    nonce_b64,
                    aad_b64,
                    ciphertext_b64,
                    expected_tag_b64,
                } => {
                    if !sealed_record_mode || eod_seen {
                        return Err("Not in active SealedRecordMode".to_string());
                    }
                    if sealed_eod_checks >= MAX_SEALED_RECORD_EOD_CHECKS {
                        return Err("SealedRecordMode EOD check limit exceeded on mx-2".to_string());
                    }
                    // Enforce STRICTLY sequential record_seq == client_app_seq so mx-1
                    // cannot skip, replay, or probe arbitrary offsets/records.
                    if record_seq != client_app_seq {
                        return Err(
                            "non-sequential TLS 1.3 record_seq rejected in SealedRecordMode"
                                .to_string(),
                        );
                    }
                    let key = *key_b
                        .as_deref()
                        .ok_or_else(|| "missing key_b".to_string())?;
                    let expected_kbt = session_key_bind_tag
                        .ok_or_else(|| "missing session_key_bind_tag".to_string())?;
                    let base_iv =
                        client_app_iv.ok_or_else(|| "missing client_app_iv".to_string())?;
                    let nonce: [u8; 12] = decode_fixed_b64(&nonce_b64)?;
                    let expected_nonce = compute_tls13_record_nonce(&base_iv, record_seq);
                    if !bool::from(nonce.ct_eq(&expected_nonce)) {
                        return Err(
                            "mismatched TLS 1.3 nonce for record_seq in SealedRecordMode"
                                .to_string(),
                        );
                    }
                    let aad = BASE64
                        .decode(aad_b64.as_bytes())
                        .map_err(|_| "bad aad_b64 in CheckSealedRecordEod".to_string())?;
                    let ct = BASE64
                        .decode(ciphertext_b64.as_bytes())
                        .map_err(|_| "bad ciphertext_b64 in CheckSealedRecordEod".to_string())?;
                    let expected_tag: [u8; 16] = decode_fixed_b64(&expected_tag_b64)?;
                    if ct.is_empty() || ct.len() > 16_384 + 256 {
                        return Err("invalid TLS 1.3 ciphertext length for EOD check".to_string());
                    }
                    validate_tls13_record_aad(&aad, ct.len())?;

                    let ct_len = ct.len();
                    let last_blk = (ct_len - 1) / 16;
                    let first_blk = last_blk.saturating_sub(2);
                    let tail_ct = &ct[first_blk * 16..];
                    let is_partial_tail = first_blk > 0;

                    client_app_seq = record_seq
                        .checked_add(1)
                        .ok_or_else(|| "client_app_seq overflow".to_string())?;
                    sealed_eod_checks += 1;

                    let need_h = ghash_h_powers_b.is_empty();
                    let mut j0 = [0u8; 16];
                    j0[..12].copy_from_slice(&nonce);
                    j0[12..16].copy_from_slice(&1u32.to_be_bytes());
                    let mut tail_ctr_blocks = Vec::with_capacity(3);
                    for blk in first_blk..=last_blk {
                        let ctr = (blk as u32)
                            .checked_add(2)
                            .ok_or_else(|| "CTR counter overflow".to_string())?;
                        let mut b = [0u8; 16];
                        b[..12].copy_from_slice(&nonce);
                        b[12..16].copy_from_slice(&ctr.to_be_bytes());
                        tail_ctr_blocks.push(b);
                    }

                    // Run the SINGLE fused Dual-Execution garbled circuit that expands AES-128
                    // from `key_a ^ key_b`, verifies `key_bind_tag` and `prev_state_tag`,
                    // computes `[H]`, `J0`, and tail plaintext XOR inside the same circuit,
                    // evaluates RFC 8446 zero-strip + `0x17` + `\r\n.\r\n` EOD, and outputs
                    // masked `(valid_app, is_eod, next_state_tag)`!
                    let (fused_b, fused_auth) = run_2pc_sealed_record_eod_fused(
                        PartyId::B,
                        key,
                        &expected_kbt,
                        &tail5_b,
                        tail_len_b,
                        sealed_state_tag.as_ref(),
                        record_seq,
                        need_h,
                        j0,
                        &tail_ctr_blocks,
                        tail_ct,
                        is_partial_tail,
                        &mut ch,
                        &mut iknp_s,
                        &mut iknp_r,
                    )
                    .await?;
                    let gb_auth = match fused_auth {
                        SealedEodFusedAuth::Garbler(a) => a,
                        SealedEodFusedAuth::Eval(_) => {
                            return Err("expected garbler fused EOD auth".to_string());
                        }
                    };
                    if let Some(h_b) = fused_b.h_share {
                        ghash_h_powers_b.push(h_b);
                    }

                    // Verify the full TLS 1.3 record's AES-128-GCM tag over (aad, ct)
                    // BEFORE revealing bits_b or next_state_tag_b so unauthenticated
                    // ciphertexts leak zero bits!
                    run_2pc_gcm_verify_tag_with_j0(
                        PartyId::B,
                        fused_b.j0_share,
                        &aad,
                        &ct,
                        &expected_tag,
                        &mut ghash_h_powers_b,
                        &mut ch,
                        &mut iknp_s,
                        &mut iknp_r,
                    )
                    .await?;

                    // Require mx-1 to open (bits_a, next_state_tag_a) authenticated against
                    // Exec-1 Yao GC output wire labels BEFORE validating valid_app or
                    // releasing (bits_b, next_state_tag_b)!
                    let open_frame = ch.recv_bytes().await?;
                    if open_frame.len() != 1 + 32 + 16 + 32 {
                        return Err(
                            "invalid authenticated mx-1 sealed EOD bit/state frame".to_string()
                        );
                    }
                    let bits_a = open_frame[0];
                    if (bits_a & !0x03) != 0 {
                        return Err("invalid upper bits in mx-1 sealed EOD bit share".to_string());
                    }
                    let bits_digest: [u8; 32] = open_frame[1..33].try_into().unwrap();
                    let next_state_a: [u8; 16] = open_frame[33..49].try_into().unwrap();
                    let next_state_digest: [u8; 32] = open_frame[49..81].try_into().unwrap();
                    gb_auth.bits.verify_open_digest(
                        &ch.session_id,
                        "bits_a",
                        &[bits_a],
                        2,
                        &bits_digest,
                    )?;
                    gb_auth.next_state.verify_open_digest(
                        &ch.session_id,
                        "next_state_tag_a",
                        &next_state_a,
                        128,
                        &next_state_digest,
                    )?;

                    // Reveal ONLY the 2 boolean bits (valid_app, is_eod) and next_state_tag_b.
                    let bits_b = (fused_b.eod.valid_app_bit & 1) | ((fused_b.eod.eod_bit & 1) << 1);
                    let opened_bits = bits_b ^ bits_a;
                    let valid_app = (opened_bits & 1) == 1;
                    let is_eod = ((opened_bits >> 1) & 1) == 1;
                    if !valid_app {
                        return Err(
                            "unexpected TLS 1.3 inner content type or excessive padding in SealedRecordMode"
                                .to_string(),
                        );
                    }
                    let mut full_next_state = [0u8; 16];
                    for i in 0..16 {
                        full_next_state[i] = next_state_a[i] ^ fused_b.next_state_tag[i];
                    }
                    tail5_b = fused_b.eod.next_tail5;
                    tail_len_b = fused_b.eod.next_len;
                    sealed_state_tag = Some(full_next_state);
                    if is_eod {
                        eod_seen = true;
                        key_b = None;
                        session_key_bind_tag = None;
                        sealed_state_tag = None;
                        ghash_h_powers_b.clear();
                    }
                    let mut resp_frame = [0u8; 1 + 16];
                    resp_frame[0] = bits_b;
                    resp_frame[1..17].copy_from_slice(&fused_b.next_state_tag);
                    ch.send_bytes(&resp_frame).await?;
                    ch.send_json(&CheckSealedRecordEodResp { is_eod }).await?;
                }
                PeerCmd::OpenPlaintextFallback {
                    kt_non_membership_proof,
                } => {
                    if sealed_record_mode || !envelope_closed {
                        return Err(
                            "OpenPlaintextFallback only allowed immediately after DATA before SealedRecordMode"
                                .to_string(),
                        );
                    }
                    let rcpt = envelope_rcpt_to.as_deref().ok_or_else(|| {
                        "OpenPlaintextFallback requires prior RCPT TO in SMTP envelope".to_string()
                    })?;
                    if let Some(ref bridge) = self.phoenix_bridge {
                        if bridge.require_edge_seal || bridge.is_monarch_email_domain(rcpt) {
                            return Err(
                                "OpenPlaintextFallback refused for require_edge_seal or Monarch email domain"
                                    .to_string(),
                            );
                        }
                        let ver = bridge
                            .verify_recipient_with_seal(rcpt)
                            .await
                            .map_err(|e| format!("mx-2 recipient verification failed: {e}"))?;
                        bridge
                            .verify_plaintext_fallback_kt_non_membership(
                                rcpt,
                                &ver,
                                kt_non_membership_proof.as_ref(),
                                self.kt_verifying_key.as_ref(),
                                self.require_kt,
                            )
                            .await
                            .map_err(|e| {
                                format!("OpenPlaintextFallback KT non-membership check failed: {e}")
                            })?;
                    } else {
                        let verifier = self.plaintext_fallback_verifier.as_ref().ok_or_else(|| {
                            "OpenPlaintextFallback failed closed: no recipient verifier configured on mx-2"
                                .to_string()
                        })?;
                        let allowed = (verifier)(rcpt).await?;
                        if !allowed {
                            return Err(
                                "OpenPlaintextFallback refused: recipient requires Hybrid PQ V4 Split-MX"
                                    .to_string(),
                            );
                        }
                        if self.require_kt || self.kt_verifying_key.is_some() {
                            let kt_key = self.kt_verifying_key.as_ref().ok_or_else(|| {
                                "OpenPlaintextFallback failed closed: KT verification required but no KT verifying key is configured"
                                    .to_string()
                            })?;
                            let smt_proof = kt_non_membership_proof.as_ref().ok_or_else(|| {
                                "OpenPlaintextFallback failed closed: missing verified KT SMT non-membership proof"
                                    .to_string()
                            })?;
                            let now_ms = std::time::SystemTime::now()
                                .duration_since(std::time::UNIX_EPOCH)
                                .unwrap_or_default()
                                .as_millis()
                                .min(u128::from(u64::MAX)) as u64;
                            let freshness = elektrine_core::KtFreshnessWindow {
                                now_ms,
                                max_past_age_ms: crate::phoenix_bridge::DEFAULT_KT_MAX_STH_AGE_MS,
                                max_future_skew_ms:
                                    crate::phoenix_bridge::DEFAULT_KT_MAX_FUTURE_SKEW_MS,
                            };
                            crate::phoenix_bridge::verify_kt_smt_non_membership_proof(
                                rcpt,
                                smt_proof,
                                None,
                                kt_key,
                                self.burner_master_key.as_deref(),
                                &self.kt_witness_pubkeys,
                                self.kt_witness_quorum,
                                &self.kt_checkpoint_origin,
                                freshness,
                                Some(&self.kt_monotonic_state),
                            )
                            .map_err(|e| {
                                format!("OpenPlaintextFallback KT SMT verification failed: {e}")
                            })?;
                        }
                    }
                    let key_share_b = key_b.take().ok_or_else(|| "missing key_b".to_string())?;
                    let _ = session_key_bind_tag.take();
                    let _ = sealed_state_tag.take();
                    ghash_h_powers_b.clear();
                    ch.send_json(&OpenPlaintextFallbackResp {
                        client_app_key_b_b64: BASE64.encode(&*key_share_b),
                    })
                    .await?;
                    // One-shot handoff: end the 2PC peer session immediately.
                    break;
                }
                PeerCmd::Close => break,
            }
        }
        Ok(())
    }
}

