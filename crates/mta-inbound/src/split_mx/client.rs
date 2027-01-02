use data_encoding::BASE64;
use elektrine_core::{
    GC_APP_SECRETS_EVAL_BITS, GC_HANDSHAKE_EVAL_BITS, IknpReceiver, IknpSender, PartyId,
    SealedEodFusedAuth, SplitMxX25519Share, build_tls13_server_cert_verify_preimage,
    derive_session_key_bind_block, gc_app_secrets_eval_auth, gc_app_secrets_garble_masked,
    gc_handshake_eval, gc_handshake_garble_masked,
};
use elektrine_ra_peer::{RaPeerMode, VerifiedPeerIdentity};
use rustls::SignatureScheme;
use serde_json::Value as JsonValue;
use tokio::net::TcpStream;
use tokio::time::timeout;
use zeroize::Zeroizing;

use super::identity::{SplitMxThresholdTlsIdentity, validate_csr_hostname};
use super::protocol::*;
use super::transport::{
    AuthChannel, SplitMxRaConfig, default_split_mx_ra_config, mark_peer_healthy,
    mark_peer_unhealthy, peer_in_cooldown, release_gc_heap_pages, split_mx_client_gc_sem,
};
use super::{AppTrafficSecrets, HandshakeTrafficSecrets, SPLIT_MX_CONNECT_TIMEOUT};

// ----------------------------------------------------------------------------
// Primary Peer Client (`mx-1`): holds only A-shares
// ----------------------------------------------------------------------------

pub struct SplitMxPeerClient {
    ch: AuthChannel,
    iknp_s: IknpSender,
    iknp_r: IknpReceiver,
    x25519_a: Option<SplitMxX25519Share>,
    client_u: Option<[u8; 32]>,
    derived_1_a: Option<[u8; 32]>,
    key_a: Option<Zeroizing<[u8; 16]>>,
    session_key_bind_tag: Option<[u8; 16]>,
    sealed_state_tag: Option<[u8; 16]>,
    ghash_h_powers_a: Vec<[u8; 16]>,
    tail5_a: [u8; 5],
    tail_len_a: u8,
    #[cfg(test)]
    pub(super) tamper_iv_share_a_bit: Option<usize>,
    #[cfg(test)]
    pub(super) tamper_ks_a_bit: Option<usize>,
    #[cfg(test)]
    pub(super) tamper_bits_a_bit: Option<usize>,
    #[cfg(test)]
    pub(super) tamper_key_a_xor: Option<[u8; 16]>,
    #[cfg(test)]
    pub(super) tamper_eod_prev_tail5_a_xor: Option<[u8; 5]>,
    #[cfg(test)]
    pub(super) tamper_eod_prev_len_a_xor: Option<u8>,
}


impl SplitMxPeerClient {
    /// Connects to one of the configured `mx-2` peers (comma-separated) with a fast
    /// connect timeout, per-peer cooldown, and mutual AMD SEV-SNP RA v4 authentication
    /// when configured (default `auto`).
    pub async fn connect(peer_addr: &str, hmac_key: &[u8]) -> Result<Self, String> {
        Self::connect_with_ra(peer_addr, hmac_key, default_split_mx_ra_config()).await
    }

    pub async fn connect_with_ra(
        peer_addr: &str,
        hmac_key: &[u8],
        ra: &SplitMxRaConfig,
    ) -> Result<Self, String> {
        let candidates: Vec<&str> = peer_addr
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
        if candidates.is_empty() {
            return Err("no split-MX peer address configured".to_string());
        }
        let mut last_err = String::from("all split-MX peers in cooldown");
        for addr in candidates {
            if peer_in_cooldown(addr) {
                last_err = format!("split-MX peer {addr} in cooldown");
                continue;
            }
            let mut ch = if ra.should_try_v4() {
                let connect_res = timeout(SPLIT_MX_CONNECT_TIMEOUT, TcpStream::connect(addr)).await;
                let stream = match connect_res {
                    Ok(Ok(s)) => s,
                    Ok(Err(e)) => {
                        mark_peer_unhealthy(addr);
                        last_err = format!("split-MX connect failed to {addr}: {e}");
                        continue;
                    }
                    Err(_) => {
                        mark_peer_unhealthy(addr);
                        last_err = format!("split-MX connect timeout to {addr}");
                        continue;
                    }
                };
                let v4_res = match AuthChannel::connect_client_v4(stream, hmac_key.to_vec(), ra).await
                {
                    Ok(ch) => Ok(ch),
                    Err(v2_err) if ra.policy.allow_legacy_v1_hello => {
                        // Rolling UKI upgrade compatibility: peer may still run pre-v2 RA hello.
                        match timeout(SPLIT_MX_CONNECT_TIMEOUT, TcpStream::connect(addr)).await {
                            Ok(Ok(retry_stream)) => {
                                AuthChannel::connect_client_v4_with_version(
                                    retry_stream,
                                    hmac_key.to_vec(),
                                    ra,
                                    true,
                                )
                                .await
                                .map_err(|_| v2_err)
                            }
                            _ => Err(v2_err),
                        }
                    }
                    Err(e) => Err(e),
                };
                match v4_res {
                    Ok(ch) => ch,
                    Err(e) => {
                        mark_peer_unhealthy(addr);
                        last_err = e;
                        continue;
                    }
                }
            } else {
                if ra.mode == RaPeerMode::Required {
                    return Err(last_err);
                }
                let connect_res =
                    timeout(SPLIT_MX_CONNECT_TIMEOUT, TcpStream::connect(addr)).await;
                let stream = match connect_res {
                    Ok(Ok(s)) => s,
                    Ok(Err(e)) => {
                        mark_peer_unhealthy(addr);
                        last_err = format!("split-MX connect failed to {addr}: {e}");
                        continue;
                    }
                    Err(_) => {
                        mark_peer_unhealthy(addr);
                        last_err = format!("split-MX connect timeout to {addr}");
                        continue;
                    }
                };
                match AuthChannel::connect_client(stream, hmac_key.to_vec()).await {
                    Ok(ch) => ch,
                    Err(e) => {
                        mark_peer_unhealthy(addr);
                        last_err = e;
                        continue;
                    }
                }
            };

            let (iknp_s, iknp_r) = match setup_bidirectional_iknp_client(&mut ch).await {
                Ok(pair) => pair,
                Err(e) => {
                    mark_peer_unhealthy(addr);
                    last_err = e;
                    continue;
                }
            };
            mark_peer_healthy(addr);
            return Ok(Self {
                ch,
                iknp_s,
                iknp_r,
                x25519_a: None,
                client_u: None,
                derived_1_a: None,
                key_a: None,
                session_key_bind_tag: None,
                sealed_state_tag: None,
                ghash_h_powers_a: Vec::new(),
                tail5_a: [0u8; 5],
                tail_len_a: 0,
                #[cfg(test)]
                tamper_iv_share_a_bit: None,
                #[cfg(test)]
                tamper_ks_a_bit: None,
                #[cfg(test)]
                tamper_bits_a_bit: None,
                #[cfg(test)]
                tamper_key_a_xor: None,
                #[cfg(test)]
                tamper_eod_prev_tail5_a_xor: None,
                #[cfg(test)]
                tamper_eod_prev_len_a_xor: None,
            });
        }
        Err(last_err)
    }

    pub fn verified_peer_ra(&self) -> Option<&VerifiedPeerIdentity> {
        self.ch.peer_ra.as_ref()
    }

    /// Generates `mx-1` + `mx-2` additive X25519 shares and returns the combined
    /// RFC 7748 32-byte Montgomery public key for TLS 1.3 `ServerHello`.
    pub async fn init_handshake(&mut self, client_x25519_u: &[u8; 32]) -> Result<[u8; 32], String> {
        let share_a = SplitMxX25519Share::generate().map_err(|e| e.to_string())?;
        let pub_a = share_a.edwards_public_bytes();
        self.ch
            .send_json(&PeerCmd::InitHandshake {
                client_x25519_u_b64: BASE64.encode(client_x25519_u),
                mx1_edwards_pub_b64: BASE64.encode(&pub_a),
            })
            .await?;
        let resp: InitHandshakeResp = self.ch.recv_json().await?;
        let pub_b: [u8; 32] = decode_fixed_b64(&resp.mx2_edwards_pub_b64)?;
        let combined_u = SplitMxX25519Share::combine_to_x25519_public(&pub_a, &pub_b)
            .map_err(|e| e.to_string())?;
        self.x25519_a = Some(share_a);
        self.client_u = Some(*client_x25519_u);
        Ok(combined_u)
    }

    /// Runs interactive 2PC X25519 + A2B + HKDF-Extract + Derive-Secret to obtain
    /// ONLY the handshake traffic secrets while keeping `handshake_secret` and
    /// `derived_1` strictly secret-shared.
    pub async fn derive_handshake_secrets(
        &mut self,
        th_sh: &[u8; 32],
    ) -> Result<HandshakeTrafficSecrets, String> {
        let share = self
            .x25519_a
            .take()
            .ok_or_else(|| "missing x25519_a".to_string())?;
        let cu = self
            .client_u
            .take()
            .ok_or_else(|| "missing client_u".to_string())?;
        let (x1, y1) = share
            .compute_edwards_affine_share(&cu)
            .map_err(|e| e.to_string())?;

        self.ch
            .send_json(&PeerCmd::DeriveHandshakeSecrets {
                th_sh_b64: BASE64.encode(th_sh),
            })
            .await?;

        let u_a = run_2pc_x25519_additive_share(
            PartyId::A,
            x1,
            y1,
            &mut self.ch,
            &mut self.iknp_s,
            &mut self.iknp_r,
        )
        .await?;

        // Full-duplex concurrent Dual-Execution with Committed Equality Check:
        // Exec 1 (mx-2 garbles, mx-1 evaluates) and Exec 2 (mx-1 garbles masked, mx-2 evaluates masked)
        // run simultaneously over full-duplex TCP.
        let d0 = tls13_derived_0();
        let u_a_le = Zeroizing::new(u_a.to_le_bytes());
        let (mat1, rec1) = self
            .iknp_r
            .extend(&*u_a_le, GC_HANDSHAKE_EVAL_BITS)
            .map_err(|e| e.to_string())?;
        let mat2_raw = self
            .ch
            .send_and_recv_bytes(&encode_iknp_matrix(&mat1))
            .await?;
        let mat2 = decode_iknp_matrix(&mat2_raw)?;
        drop(mat2_raw);
        let snd2 = self.iknp_s.process_matrix(&mat2).map_err(|e| e.to_string())?;

        let th_sh_copy2 = *th_sh;
        let (p2, cm2, sm2, dm2) = {
            let _gc_permit = split_mx_client_gc_sem()
                .acquire()
                .await
                .map_err(|_| "split-mx GC semaphore closed".to_string())?;
            tokio::task::spawn_blocking(move || {
                gc_handshake_garble_masked(u_a, &d0, &th_sh_copy2, &snd2)
            })
            .await
            .map_err(|e| format!("GC handshake dual-exec garble join error: {e}"))?
            .map_err(|e| e.to_string())?
        };
        let wire2 = encode_gc_payload(&p2);
        drop(p2);
        release_gc_heap_pages();

        let p1_raw = self.ch.send_and_recv_bytes(&wire2).await?;
        drop(wire2);
        let p1 = decode_gc_payload(&p1_raw)?;
        drop(p1_raw);

        let th_sh_copy = *th_sh;
        let (client_hs_secret, server_hs_secret, d1_a) = {
            let _gc_permit = split_mx_client_gc_sem()
                .acquire()
                .await
                .map_err(|_| "split-mx GC semaphore closed".to_string())?;
            tokio::task::spawn_blocking(move || {
                gc_handshake_eval(u_a, &d0, &th_sh_copy, &p1, &rec1)
            })
            .await
            .map_err(|e| format!("GC handshake eval join error: {e}"))?
            .map_err(|e| e.to_string())?
        };
        release_gc_heap_pages();

        let mut diff_a = Zeroizing::new([0u8; 96]);
        for i in 0..32 {
            diff_a[i] = client_hs_secret[i] ^ cm2[i];
            diff_a[32 + i] = server_hs_secret[i] ^ sm2[i];
            diff_a[64 + i] = d1_a[i] ^ dm2[i];
        }
        verify_dual_exec_equality(PartyId::A, &mut self.ch, b"handshake", &*diff_a).await?;

        self.derived_1_a = Some(d1_a);
        Ok(HandshakeTrafficSecrets {
            client_hs_secret,
            server_hs_secret,
        })
    }

    /// Jointly signs the RFC 8446 TLS 1.3 `CertificateVerify` handshake signature
    /// with `mx-2` using 2-of-2 Threshold ECDSA P-256 or 2-of-2 FROST Ed25519.
    /// Sends raw handshake transcript messages so `mx-2` independently verifies
    /// that `ServerHello` embeds the joint 2PC X25519 public key and computes
    /// `th_cert` itself before signing.
    pub async fn sign_cert_verify(
        &mut self,
        identity: &SplitMxThresholdTlsIdentity,
        transcript_before_sh: &[u8],
        server_hello: &[u8],
        ee_msg: &[u8],
        cert_msg: &[u8],
        th_cert: &[u8; 32],
    ) -> Result<(SignatureScheme, Vec<u8>), String> {
        let preimage = build_tls13_server_cert_verify_preimage(th_cert)
            .map_err(|e| format!("CertVerify preimage error: {e}"))?;
        self.ch
            .send_json(&PeerCmd::SignCertVerify {
                transcript_before_sh_b64: BASE64.encode(transcript_before_sh),
                server_hello_b64: BASE64.encode(server_hello),
                ee_msg_b64: BASE64.encode(ee_msg),
                cert_msg_b64: BASE64.encode(cert_msg),
            })
            .await?;
        let sig = match identity {
            SplitMxThresholdTlsIdentity::P256(key) => run_2pc_sign_cert_verify_p256(
                PartyId::A,
                key,
                &preimage,
                &mut self.ch,
                &mut self.iknp_s,
                &mut self.iknp_r,
            )
            .await?
            .ok_or_else(|| "missing 2PC P-256 signature".to_string())?,
            SplitMxThresholdTlsIdentity::FrostEd25519 {
                share,
                peer_verifying_share,
            } => run_2pc_sign_cert_verify_frost(
                PartyId::A,
                share,
                peer_verifying_share,
                &preimage,
                &mut self.ch,
            )
            .await?
            .ok_or_else(|| "missing 2PC FROST Ed25519 signature".to_string())?,
        };
        Ok((identity.scheme(), sig))
    }

    /// Jointly signs an RFC 2986 PKCS#10 CSR for `hostname` with `mx-2` under
    /// the 2-of-2 threshold TLS identity so an ACME CA can issue a real WebPKI
    /// certificate without either host ever holding the full private key.
    pub async fn sign_pkcs10_csr(
        &mut self,
        identity: &SplitMxThresholdTlsIdentity,
        hostname: &str,
    ) -> Result<String, String> {
        let clean_host = validate_csr_hostname(hostname)?;
        let spki_der = identity.spki_der()?;
        let cri_der = crate::enclave_tls::build_pkcs10_csr_cri_der(&clean_host, &spki_der);
        self.ch
            .send_json(&PeerCmd::SignCsr {
                hostname: clean_host,
            })
            .await?;
        let sig = match identity {
            SplitMxThresholdTlsIdentity::P256(key) => run_2pc_sign_cert_verify_p256(
                PartyId::A,
                key,
                &cri_der,
                &mut self.ch,
                &mut self.iknp_s,
                &mut self.iknp_r,
            )
            .await?
            .ok_or_else(|| "missing 2PC P-256 CSR signature".to_string())?,
            SplitMxThresholdTlsIdentity::FrostEd25519 {
                share,
                peer_verifying_share,
            } => run_2pc_sign_cert_verify_frost(
                PartyId::A,
                share,
                peer_verifying_share,
                &cri_der,
                &mut self.ch,
            )
            .await?
            .ok_or_else(|| "missing 2PC FROST Ed25519 CSR signature".to_string())?,
        };
        Ok(crate::enclave_tls::assemble_pkcs10_csr_pem(
            &cri_der,
            &identity.sig_alg_der(),
            &sig,
        ))
    }

    /// Runs interactive 2PC Master Secret + App Traffic Key Schedule + AES-128 Key Schedule.
    /// `client_app_key` NEVER materializes on either `mx-1` or `mx-2`.
    pub async fn derive_app_secrets(
        &mut self,
        th_sf: &[u8; 32],
    ) -> Result<AppTrafficSecrets, String> {
        let d1_a = self
            .derived_1_a
            .take()
            .ok_or_else(|| "missing derived_1_a".to_string())?;
        let key_bind_block = derive_session_key_bind_block(&self.ch.session_id);
        self.ch
            .send_json(&PeerCmd::DeriveAppSecrets {
                th_sf_b64: BASE64.encode(th_sf),
            })
            .await?;

        // Full-duplex concurrent Dual-Execution with Committed Equality Check:
        // Exec 1 (mx-2 garbles, mx-1 evaluates) and Exec 2 (mx-1 garbles masked, mx-2 evaluates masked)
        // transfer their garbled tables simultaneously over full-duplex TCP.
        let (mat1, rec1) = self
            .iknp_r
            .extend(&d1_a, GC_APP_SECRETS_EVAL_BITS)
            .map_err(|e| e.to_string())?;
        let mat2_raw = self
            .ch
            .send_and_recv_bytes(&encode_iknp_matrix(&mat1))
            .await?;
        let mat2 = decode_iknp_matrix(&mat2_raw)?;
        drop(mat2_raw);
        let snd2 = self.iknp_s.process_matrix(&mat2).map_err(|e| e.to_string())?;

        let th_sf_copy2 = *th_sf;
        let (p2, sap2_m, iv2_m, key2_m, kbt2_m) = {
            let _gc_permit = split_mx_client_gc_sem()
                .acquire()
                .await
                .map_err(|_| "split-mx GC semaphore closed".to_string())?;
            tokio::task::spawn_blocking(move || {
                gc_app_secrets_garble_masked(&d1_a, &th_sf_copy2, &key_bind_block, &snd2)
            })
            .await
            .map_err(|e| format!("GC app dual-exec garble join error: {e}"))?
            .map_err(|e| e.to_string())?
        };
        let wire2 = encode_gc_payload(&p2);
        drop(p2);
        release_gc_heap_pages();

        let p1_raw = self.ch.send_and_recv_bytes(&wire2).await?;
        drop(wire2);
        let p1 = decode_gc_payload(&p1_raw)?;
        drop(p1_raw);

        let th_sf_copy = *th_sf;
        let (
            server_app_secret,
            iv_share_a,
            key_share_a,
            kbt_share_a,
            iv_eval_labels,
            kbt_eval_labels,
        ) = {
            let _gc_permit = split_mx_client_gc_sem()
                .acquire()
                .await
                .map_err(|_| "split-mx GC semaphore closed".to_string())?;
            tokio::task::spawn_blocking(move || {
                gc_app_secrets_eval_auth(&d1_a, &th_sf_copy, &key_bind_block, &p1, &rec1)
            })
            .await
            .map_err(|e| format!("GC app eval join error: {e}"))?
            .map_err(|e| e.to_string())?
        };
        release_gc_heap_pages();

        // Verify dual-execution equality BEFORE revealing a single bit of iv_share_a or kbt_share_a!
        let mut diff_a = Zeroizing::new([0u8; 76]);
        for i in 0..32 {
            diff_a[i] = server_app_secret[i] ^ sap2_m[i];
        }
        for i in 0..12 {
            diff_a[32 + i] = iv_share_a[i] ^ iv2_m[i];
        }
        for i in 0..16 {
            diff_a[44 + i] = key_share_a[i] ^ key2_m[i];
            diff_a[60 + i] = kbt_share_a[i] ^ kbt2_m[i];
        }
        verify_dual_exec_equality(PartyId::A, &mut self.ch, b"app_secrets", &*diff_a).await?;

        let iv_digest = iv_eval_labels.compute_open_digest(&self.ch.session_id, "iv_share_a");
        let kbt_digest =
            kbt_eval_labels.compute_open_digest(&self.ch.session_id, "key_bind_tag_a");
        let mut open_frame = [0u8; 12 + 32 + 16 + 32];
        open_frame[0..12].copy_from_slice(&iv_share_a);
        #[cfg(test)]
        if let Some(bit_idx) = self.tamper_iv_share_a_bit.take()
            && bit_idx < 96
        {
            open_frame[bit_idx / 8] ^= 1u8 << (bit_idx % 8);
        }
        open_frame[12..44].copy_from_slice(&iv_digest);
        open_frame[44..60].copy_from_slice(&kbt_share_a);
        open_frame[60..92].copy_from_slice(&kbt_digest);
        self.ch.send_bytes(&open_frame).await?;
        let resp_raw = self.ch.recv_bytes().await?;
        if resp_raw.len() != 12 + 16 {
            return Err("invalid iv_share_b/kbt_b from mx-2".to_string());
        }
        let mut client_app_iv = [0u8; 12];
        for i in 0..12 {
            client_app_iv[i] = iv_share_a[i] ^ resp_raw[i];
        }
        let mut full_kbt = [0u8; 16];
        for i in 0..16 {
            full_kbt[i] = kbt_share_a[i] ^ resp_raw[12 + i];
        }
        self.key_a = Some(Zeroizing::new(key_share_a));
        self.session_key_bind_tag = Some(full_kbt);
        self.sealed_state_tag = None;
        self.ghash_h_powers_a.clear();
        Ok(AppTrafficSecrets {
            server_app_secret,
            client_app_iv,
        })
    }

    /// Decrypts a small SMTP envelope control record (`EHLO`, `MAIL FROM`, `RCPT TO`, `DATA`)
    /// via interactive 2PC AES-128-GCM. Permanently disabled once `DATA` or `enter_blind_data` runs.
    pub async fn decrypt_envelope_record(
        &mut self,
        nonce: &[u8; 12],
        aad: &[u8],
        ciphertext: &[u8],
        expected_tag: &[u8; 16],
    ) -> Result<Vec<u8>, String> {
        #[allow(unused_mut)]
        let mut key = *self
            .key_a
            .as_deref()
            .ok_or_else(|| "missing key_a".to_string())?;
        #[cfg(test)]
        if let Some(xor_delta) = self.tamper_key_a_xor.take() {
            for i in 0..16 {
                key[i] ^= xor_delta[i];
            }
        }
        let expected_kbt = self
            .session_key_bind_tag
            .ok_or_else(|| "missing session_key_bind_tag".to_string())?;
        self.ch
            .send_json(&PeerCmd::DecryptEnvelopeRecord {
                nonce_b64: BASE64.encode(nonce),
                aad_b64: BASE64.encode(aad),
                ciphertext_b64: BASE64.encode(ciphertext),
                expected_tag_b64: BASE64.encode(expected_tag),
            })
            .await?;
        let (ks_a, ks_auth) = run_2pc_gcm_record(
            PartyId::A,
            key,
            &expected_kbt,
            nonce,
            aad,
            ciphertext,
            expected_tag,
            &mut self.ghash_h_powers_a,
            &mut self.ch,
            &mut self.iknp_s,
            &mut self.iknp_r,
        )
        .await?;
        let ks_eval_labels = ks_auth.into_eval()?;
        let ks_digest = ks_eval_labels.compute_open_digest(&self.ch.session_id, "ks_a");
        // Send authenticated ks_a FIRST so mx-2 verifies Exec-1 GC labels and validates
        // SMTP envelope commands before releasing ks_b.
        let mut ks_open_frame = Vec::with_capacity(ks_a.len() + 32);
        ks_open_frame.extend_from_slice(&ks_a);
        #[cfg(test)]
        if let Some(bit_idx) = self.tamper_ks_a_bit.take()
            && bit_idx < ks_a.len() * 8
        {
            ks_open_frame[bit_idx / 8] ^= 1u8 << (bit_idx % 8);
        }
        ks_open_frame.extend_from_slice(&ks_digest);
        self.ch.send_bytes(&ks_open_frame).await?;
        let ks_b = self.ch.recv_bytes().await?;
        if ks_b.len() != ciphertext.len() {
            return Err("envelope ks_b length mismatch".to_string());
        }
        let mut plain = Vec::with_capacity(ciphertext.len());
        for i in 0..ciphertext.len() {
            plain.push(ciphertext[i] ^ ks_a[i] ^ ks_b[i]);
        }
        Ok(plain)
    }

    /// Permanently latches `mx-2` into `SealedRecordMode` and seals `client_app_key_a`
    /// (on `mx-1`) and `client_app_key_b` (on `mx-2`) directly to the recipient's
    /// X25519 + ML-KEM-768 mailbox public key so raw TLS 1.3 records can be stored
    /// untouched without per-block Yao Garbled Circuits.
    pub async fn enter_sealed_record_data_with_kt(
        &mut self,
        epoch: u32,
        x25519_pub: &[u8; 32],
        mlkem768_ek: &[u8; 1184],
        kt_proof: Option<&JsonValue>,
    ) -> Result<(JsonValue, JsonValue), String> {
        let key = *self
            .key_a
            .as_deref()
            .ok_or_else(|| "missing key_a".to_string())?;
        let sealed_key_a = build_sealed_key_share_v4_json(
            epoch,
            x25519_pub,
            mlkem768_ek,
            &key,
            elektrine_core::SPLIT_MX_KEY_SHARE_A_KIND,
        )?;
        self.ch
            .send_json(&PeerCmd::EnterSealedRecordData {
                epoch,
                x25519_pub_b64: BASE64.encode(x25519_pub),
                mlkem768_ek_b64: BASE64.encode(mlkem768_ek),
                kt_proof: kt_proof.cloned(),
            })
            .await?;
        let resp: EnterSealedRecordDataResp = self.ch.recv_json().await?;
        self.tail5_a = [0u8; 5];
        self.tail_len_a = 0;
        self.sealed_state_tag = None;
        Ok((sealed_key_a, resp.sealed_key_b))
    }

    /// Verifies a raw TLS 1.3 record's AES-128-GCM tag in 2PC (strictly sequential
    /// `record_seq == client_app_seq`) and evaluates RFC 8446 trailing zero-padding
    /// stripping + `0x17` inner type + `\r\n.\r\n` EOD detection completely inside
    /// a dual-execution 2PC garbled circuit so `mx-1` learns ONLY the 1-bit EOD flag.
    pub async fn check_sealed_record_eod(
        &mut self,
        record_seq: u64,
        nonce: &[u8; 12],
        aad: &[u8],
        ciphertext: &[u8],
        expected_tag: &[u8; 16],
    ) -> Result<bool, String> {
        #[allow(unused_mut)]
        let mut key = *self
            .key_a
            .as_deref()
            .ok_or_else(|| "missing key_a".to_string())?;
        #[cfg(test)]
        if let Some(xor_delta) = self.tamper_key_a_xor.take() {
            for i in 0..16 {
                key[i] ^= xor_delta[i];
            }
        }
        let expected_kbt = self
            .session_key_bind_tag
            .ok_or_else(|| "missing session_key_bind_tag".to_string())?;
        let ct_len = ciphertext.len();
        if ct_len == 0 || ct_len > 16_384 + 256 {
            return Err("invalid TLS 1.3 record ciphertext length in check_sealed_record_eod".to_string());
        }
        validate_tls13_record_aad(aad, ct_len)?;
        let last_blk = (ct_len - 1) / 16;
        let first_blk = last_blk.saturating_sub(2);
        let tail_ct = &ciphertext[first_blk * 16..];
        let is_partial_tail = first_blk > 0;

        self.ch
            .send_json(&PeerCmd::CheckSealedRecordEod {
                record_seq,
                nonce_b64: BASE64.encode(nonce),
                aad_b64: BASE64.encode(aad),
                ciphertext_b64: BASE64.encode(ciphertext),
                expected_tag_b64: BASE64.encode(expected_tag),
            })
            .await?;

        let need_h = self.ghash_h_powers_a.is_empty();
        let mut j0 = [0u8; 16];
        j0[..12].copy_from_slice(nonce);
        j0[12..16].copy_from_slice(&1u32.to_be_bytes());
        let mut tail_ctr_blocks = Vec::with_capacity(3);
        for blk in first_blk..=last_blk {
            let ctr = (blk as u32)
                .checked_add(2)
                .ok_or_else(|| "CTR counter overflow".to_string())?;
            let mut b = [0u8; 16];
            b[..12].copy_from_slice(nonce);
            b[12..16].copy_from_slice(&ctr.to_be_bytes());
            tail_ctr_blocks.push(b);
        }

        #[allow(unused_mut)]
        let mut prev_tail5_in = self.tail5_a;
        #[allow(unused_mut)]
        let mut prev_len_in = self.tail_len_a;
        #[cfg(test)]
        if let Some(xor_t5) = self.tamper_eod_prev_tail5_a_xor.take() {
            for i in 0..5 {
                prev_tail5_in[i] ^= xor_t5[i];
            }
        }
        #[cfg(test)]
        if let Some(xor_len) = self.tamper_eod_prev_len_a_xor.take() {
            prev_len_in ^= xor_len & 0x07;
        }

        let (fused_a, fused_auth) = run_2pc_sealed_record_eod_fused(
            PartyId::A,
            key,
            &expected_kbt,
            &prev_tail5_in,
            prev_len_in,
            self.sealed_state_tag.as_ref(),
            record_seq,
            need_h,
            j0,
            &tail_ctr_blocks,
            tail_ct,
            is_partial_tail,
            &mut self.ch,
            &mut self.iknp_s,
            &mut self.iknp_r,
        )
        .await?;
        let ev_auth = match fused_auth {
            SealedEodFusedAuth::Eval(a) => a,
            SealedEodFusedAuth::Garbler(_) => {
                return Err("expected evaluator fused EOD auth".to_string());
            }
        };
        if let Some(h_a) = fused_a.h_share {
            self.ghash_h_powers_a.push(h_a);
        }

        run_2pc_gcm_verify_tag_with_j0(
            PartyId::A,
            fused_a.j0_share,
            aad,
            ciphertext,
            expected_tag,
            &mut self.ghash_h_powers_a,
            &mut self.ch,
            &mut self.iknp_s,
            &mut self.iknp_r,
        )
        .await?;

        let bits_a = (fused_a.eod.valid_app_bit & 1) | ((fused_a.eod.eod_bit & 1) << 1);
        let bits_digest = ev_auth
            .bits
            .compute_open_digest(&self.ch.session_id, "bits_a");
        let next_state_digest = ev_auth
            .next_state
            .compute_open_digest(&self.ch.session_id, "next_state_tag_a");
        let mut open_frame = [0u8; 1 + 32 + 16 + 32];
        open_frame[0] = bits_a;
        #[cfg(test)]
        if let Some(bit_idx) = self.tamper_bits_a_bit.take()
            && bit_idx < 2
        {
            open_frame[0] ^= 1u8 << bit_idx;
        }
        open_frame[1..33].copy_from_slice(&bits_digest);
        open_frame[33..49].copy_from_slice(&fused_a.next_state_tag);
        open_frame[49..81].copy_from_slice(&next_state_digest);
        self.ch.send_bytes(&open_frame).await?;
        let resp_raw = self.ch.recv_bytes().await?;
        if resp_raw.len() != 1 + 16 || (resp_raw[0] & !0x03) != 0 {
            return Err("invalid mx-2 sealed EOD bit/state response".to_string());
        }
        let opened_bits = bits_a ^ resp_raw[0];
        let valid_app = (opened_bits & 1) == 1;
        let local_eod = ((opened_bits >> 1) & 1) == 1;
        if !valid_app {
            return Err(
                "unexpected TLS 1.3 inner content type or excessive padding in SealedRecordMode"
                    .to_string(),
            );
        }
        let mut full_next_state = [0u8; 16];
        for i in 0..16 {
            full_next_state[i] = fused_a.next_state_tag[i] ^ resp_raw[1 + i];
        }
        self.tail5_a = fused_a.eod.next_tail5;
        self.tail_len_a = fused_a.eod.next_len;
        self.sealed_state_tag = Some(full_next_state);

        let resp: CheckSealedRecordEodResp = self.ch.recv_json().await?;
        if resp.is_eod != local_eod {
            return Err("mx-2 EOD agreement mismatch in SealedRecordMode".to_string());
        }
        if resp.is_eod {
            self.key_a = None;
            self.session_key_bind_tag = None;
            self.sealed_state_tag = None;
            self.ghash_h_powers_a.clear();
        }
        Ok(resp.is_eod)
    }

    /// Requests `mx-2` to release its 16-byte `client_app_key` share so `mx-1` can
    /// read `DATA` directly for a non-Hybrid-PQ-V4 recipient (e.g., plain mailbox).
    /// `mx-2` independently verifies the envelope `RCPT TO` and requires a verified
    /// witnessed KT SMT non-membership proof when KT verification is enabled.
    pub async fn open_plaintext_fallback(&mut self) -> Result<Zeroizing<[u8; 16]>, String> {
        self.open_plaintext_fallback_with_kt(None).await
    }

    pub async fn open_plaintext_fallback_with_kt(
        &mut self,
        kt_non_membership_proof: Option<&JsonValue>,
    ) -> Result<Zeroizing<[u8; 16]>, String> {
        let key = *self
            .key_a
            .as_deref()
            .ok_or_else(|| "missing key_a".to_string())?;
        self.ch
            .send_json(&PeerCmd::OpenPlaintextFallback {
                kt_non_membership_proof: kt_non_membership_proof.cloned(),
            })
            .await?;
        let resp: OpenPlaintextFallbackResp = self.ch.recv_json().await?;
        let key_share_b: Zeroizing<[u8; 16]> =
            Zeroizing::new(decode_fixed_b64(&resp.client_app_key_b_b64)?);
        let mut full_key = Zeroizing::new([0u8; 16]);
        for i in 0..16 {
            full_key[i] = key[i] ^ key_share_b[i];
        }
        self.key_a = None;
        self.session_key_bind_tag = None;
        self.sealed_state_tag = None;
        self.ghash_h_powers_a.clear();
        Ok(full_key)
    }

    pub async fn close(mut self) {
        let _ = self.ch.send_json(&PeerCmd::Close).await;
    }
}

