use std::collections::BTreeMap;
use std::env;

use data_encoding::{BASE64, HEXLOWER_PERMISSIVE};
use elektrine_core::{
    BODY_BLOB_LEN, BaseOtSender, DKLS_MTA_GADGET_BITS, DklsMtaSenderProof, EvalOutputLabels,
    Fe25519, FrostKeyShare, FrostSignatureShare, FrostSigningCommitment,
    GC_AES_BLOCKS_KEY_EVAL_BITS, GarblerOutputLabelPairs, GcOpenAuth, GcPayload, Gf128TripleCursor,
    GmwGhashTag, IKNP_KAPPA, IknpExtMatrix, IknpReceiver, IknpSender, KeyEpoch, KtVerifyingKey,
    P256Point, P256Scalar, P256ThresholdKeyShare, P256ThresholdNonce, PartyId,
    SealedEodFusedAuth, SealedEodFusedOut, SealedEodFusedSpec, assemble_gf128_beaver_triples,
    base_ot_receiver_respond, build_tls13_hkdf_expand_payload, commit_p256_nonce_point,
    derive_session_key_bind_block, dkls_mta_p256_prepare_choices, dkls_mta_p256_receiver,
    dkls_mta_p256_sender, dkls_p256_signing_check_points, dual_exec_eq_commit, dual_exec_eq_tag,
    finalize_p256_threshold_signature, frost_aggregate, frost_commit, frost_sign_share,
    gc_aes128_blocks_eval, gc_aes128_blocks_eval_auth, gc_aes128_blocks_garble,
    gc_aes128_blocks_garble_auth, gc_sealed_eod_fused_eval_bits,
    gc_sealed_record_eod_fused_eval, gc_sealed_record_eod_fused_eval_auth,
    gc_sealed_record_eod_fused_garble, gc_sealed_record_eod_fused_garble_auth,
    gf128_mul_batch_finish, gf128_mul_batch_start, gf128_pack_choice_bits, gf128_square,
    ghash_eval_from_powers, hmac_sha256_slices, mta_pack_choice_bits, ot_gf128_cross_receiver,
    ot_gf128_cross_sender, ot_mta_mod_p_receiver, ot_mta_mod_p_sender, parse_kt_verifying_key_hex,
    seal_mailbox_hybrid_v4_blob, x25519_combine_mta_to_num_den,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value as JsonValue, json};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use super::transport::{
    AuthChannel, release_gc_heap_pages, split_mx_client_gc_sem, split_mx_server_gc_sem,
};
use super::{GC_CHUNK_AES_BLOCKS, MAX_ENVELOPE_RECORD_BYTES};

// ----------------------------------------------------------------------------
// Control Commands (mx-1 -> mx-2); zero key shares ever appear in any struct!
// ----------------------------------------------------------------------------

#[derive(Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub(super) enum PeerCmd {
    InitHandshake {
        client_x25519_u_b64: String,
        mx1_edwards_pub_b64: String,
    },
    DeriveHandshakeSecrets {
        th_sh_b64: String,
    },
    SignCertVerify {
        transcript_before_sh_b64: String,
        server_hello_b64: String,
        ee_msg_b64: String,
        cert_msg_b64: String,
    },
    SignCsr {
        hostname: String,
    },
    DeriveAppSecrets {
        th_sf_b64: String,
    },
    DecryptEnvelopeRecord {
        nonce_b64: String,
        aad_b64: String,
        ciphertext_b64: String,
        expected_tag_b64: String,
    },
    EnterSealedRecordData {
        epoch: u32,
        x25519_pub_b64: String,
        mlkem768_ek_b64: String,
        #[serde(default)]
        kt_proof: Option<JsonValue>,
    },
    CheckSealedRecordEod {
        record_seq: u64,
        nonce_b64: String,
        aad_b64: String,
        ciphertext_b64: String,
        expected_tag_b64: String,
    },
    OpenPlaintextFallback {
        #[serde(default)]
        kt_non_membership_proof: Option<JsonValue>,
    },
    Close,
}

#[derive(Serialize, Deserialize)]
pub(super) struct BaseOtInitMsg {
    pub(super) s_b_to_a_b64: String,
}

#[derive(Serialize, Deserialize)]
pub(super) struct BaseOtRespMsg {
    pub(super) r_a_to_b_b64: String,
    pub(super) s_a_to_b_b64: String,
}

#[derive(Serialize, Deserialize)]
pub(super) struct BaseOtFinishMsg {
    pub(super) r_b_to_a_b64: String,
}

#[derive(Serialize, Deserialize)]
pub(super) struct InitHandshakeResp {
    pub(super) mx2_edwards_pub_b64: String,
}

#[derive(Serialize, Deserialize)]
pub(super) struct EnterSealedRecordDataResp {
    pub(super) sealed_key_b: JsonValue,
}

#[derive(Serialize, Deserialize)]
pub(super) struct CheckSealedRecordEodResp {
    pub(super) is_eod: bool,
}

#[derive(Serialize, Deserialize)]
pub(super) struct OpenPlaintextFallbackResp {
    pub(super) client_app_key_b_b64: String,
}

// ----------------------------------------------------------------------------
// Shared Interactive 2PC Sub-Protocols (strictly symmetric over AuthChannel)
// ----------------------------------------------------------------------------

pub(super) async fn setup_bidirectional_iknp_client(
    ch: &mut AuthChannel,
) -> Result<(IknpSender, IknpReceiver), String> {
    // Direction 1: A = IKNP Sender (Base OT Receiver), B = IKNP Receiver (Base OT Sender)
    // Direction 2: B = IKNP Sender (Base OT Receiver), A = IKNP Receiver (Base OT Sender)
    let init: BaseOtInitMsg = ch.recv_json().await?;
    let s_b_to_a: [u8; 32] = decode_fixed_b64(&init.s_b_to_a_b64)?;

    let mut delta_a = [0u8; 16];
    getrandom::fill(&mut delta_a).map_err(|e| e.to_string())?;
    let (a_base_recv_keys, r_a_to_b) =
        base_ot_receiver_respond(&s_b_to_a, delta_a).map_err(|e| e.to_string())?;
    let (a_base_sender, s_a_to_b) = BaseOtSender::start().map_err(|e| e.to_string())?;

    let mut r_flat = Vec::with_capacity(IKNP_KAPPA * 32);
    for pt in &r_a_to_b {
        r_flat.extend_from_slice(pt);
    }
    ch.send_json(&BaseOtRespMsg {
        r_a_to_b_b64: BASE64.encode(&r_flat),
        s_a_to_b_b64: BASE64.encode(&s_a_to_b),
    })
    .await?;

    let fin: BaseOtFinishMsg = ch.recv_json().await?;
    let r_b_raw = BASE64
        .decode(fin.r_b_to_a_b64.as_bytes())
        .map_err(|_| "bad base OT r_b_to_a".to_string())?;
    if r_b_raw.len() != IKNP_KAPPA * 32 {
        return Err("invalid base OT point array length".to_string());
    }
    let mut r_b_pts = [[0u8; 32]; IKNP_KAPPA];
    for i in 0..IKNP_KAPPA {
        r_b_pts[i].copy_from_slice(&r_b_raw[i * 32..(i + 1) * 32]);
    }
    let a_base_send_keys = a_base_sender.finish(&r_b_pts).map_err(|e| e.to_string())?;

    Ok((
        IknpSender::from_base_receiver(a_base_recv_keys),
        IknpReceiver::from_base_sender(a_base_send_keys),
    ))
}

pub(super) async fn setup_bidirectional_iknp_server(
    ch: &mut AuthChannel,
) -> Result<(IknpSender, IknpReceiver), String> {
    let (b_base_sender, s_b_to_a) = BaseOtSender::start().map_err(|e| e.to_string())?;
    ch.send_json(&BaseOtInitMsg {
        s_b_to_a_b64: BASE64.encode(&s_b_to_a),
    })
    .await?;

    let resp: BaseOtRespMsg = ch.recv_json().await?;
    let r_a_raw = BASE64
        .decode(resp.r_a_to_b_b64.as_bytes())
        .map_err(|_| "bad base OT r_a_to_b".to_string())?;
    if r_a_raw.len() != IKNP_KAPPA * 32 {
        return Err("invalid base OT r_a_to_b length".to_string());
    }
    let mut r_a_pts = [[0u8; 32]; IKNP_KAPPA];
    for i in 0..IKNP_KAPPA {
        r_a_pts[i].copy_from_slice(&r_a_raw[i * 32..(i + 1) * 32]);
    }
    let b_base_send_keys = b_base_sender.finish(&r_a_pts).map_err(|e| e.to_string())?;

    let s_a_to_b: [u8; 32] = decode_fixed_b64(&resp.s_a_to_b_b64)?;
    let mut delta_b = [0u8; 16];
    getrandom::fill(&mut delta_b).map_err(|e| e.to_string())?;
    let (b_base_recv_keys, r_b_to_a) =
        base_ot_receiver_respond(&s_a_to_b, delta_b).map_err(|e| e.to_string())?;

    let mut r_flat = Vec::with_capacity(IKNP_KAPPA * 32);
    for pt in &r_b_to_a {
        r_flat.extend_from_slice(pt);
    }
    ch.send_json(&BaseOtFinishMsg {
        r_b_to_a_b64: BASE64.encode(&r_flat),
    })
    .await?;

    Ok((
        IknpSender::from_base_receiver(b_base_recv_keys),
        IknpReceiver::from_base_sender(b_base_send_keys),
    ))
}

pub(super) fn encode_iknp_matrix(m: &IknpExtMatrix) -> Vec<u8> {
    let mut out = Vec::with_capacity(16 + m.u_columns.len());
    out.extend_from_slice(&m.batch_id.to_be_bytes());
    out.extend_from_slice(&(m.num_ots as u64).to_be_bytes());
    out.extend_from_slice(&m.u_columns);
    out
}

pub(super) fn decode_iknp_matrix(raw: &[u8]) -> Result<IknpExtMatrix, String> {
    if raw.len() < 16 {
        return Err("truncated IKNP matrix".to_string());
    }
    let batch_id = u64::from_be_bytes(raw[0..8].try_into().unwrap());
    let num_ots = u64::from_be_bytes(raw[8..16].try_into().unwrap()) as usize;
    Ok(IknpExtMatrix {
        batch_id,
        num_ots,
        u_columns: raw[16..].to_vec(),
    })
}

pub(super) async fn exchange_gf128_triples(
    party: PartyId,
    count: usize,
    ch: &mut AuthChannel,
    iknp_s: &mut IknpSender,
    iknp_r: &mut IknpReceiver,
) -> Result<Gf128TripleCursor, String> {
    if count == 0 {
        return Ok(Gf128TripleCursor::new(Vec::new()));
    }
    let mut u = vec![[0u8; 16]; count];
    let mut v = vec![[0u8; 16]; count];
    for i in 0..count {
        getrandom::fill(&mut u[i]).map_err(|e| e.to_string())?;
        getrandom::fill(&mut v[i]).map_err(|e| e.to_string())?;
    }

    let choices = gf128_pack_choice_bits(&v);
    let (m_out, rb) = iknp_r
        .extend(&choices, count * 128)
        .map_err(|e| e.to_string())?;
    let m_out_bytes = encode_iknp_matrix(&m_out);

    let m_in_bytes = match party {
        PartyId::A => {
            ch.send_bytes(&m_out_bytes).await?;
            ch.recv_bytes().await?
        }
        PartyId::B => {
            let b = ch.recv_bytes().await?;
            ch.send_bytes(&m_out_bytes).await?;
            b
        }
    };
    let m_in = decode_iknp_matrix(&m_in_bytes)?;
    let sb = iknp_s.process_matrix(&m_in).map_err(|e| e.to_string())?;

    let (cross_out, corr_blocks) = ot_gf128_cross_sender(&u, &sb).map_err(|e| e.to_string())?;
    let mut corr_out = Vec::with_capacity(corr_blocks.len() * 16);
    for blk in &corr_blocks {
        corr_out.extend_from_slice(blk);
    }
    let corr_in_raw = match party {
        PartyId::A => {
            ch.send_bytes(&corr_out).await?;
            ch.recv_bytes().await?
        }
        PartyId::B => {
            let b = ch.recv_bytes().await?;
            ch.send_bytes(&corr_out).await?;
            b
        }
    };
    if corr_in_raw.len() != count * 128 * 16 {
        return Err("invalid GF128 OT correction size".to_string());
    }
    let corr_in = corr_in_raw.as_chunks::<16>().0.to_vec();
    let cross_in = ot_gf128_cross_receiver(&v, &corr_in, &rb).map_err(|e| e.to_string())?;
    let triples =
        assemble_gf128_beaver_triples(&u, &v, &cross_out, &cross_in).map_err(|e| e.to_string())?;
    Ok(Gf128TripleCursor::new(triples))
}

/// Runs `xs.len()` parallel `mod p` MtAs where `sender_party` holds `xs` and peer holds `ys`.
pub(super) async fn run_mta_sender(
    xs: &[Fe25519],
    ch: &mut AuthChannel,
    iknp_s: &mut IknpSender,
) -> Result<Vec<Fe25519>, String> {
    let m_raw = ch.recv_bytes().await?;
    let m = decode_iknp_matrix(&m_raw)?;
    let sb = iknp_s.process_matrix(&m).map_err(|e| e.to_string())?;
    let (a_shares, cts) = ot_mta_mod_p_sender(xs, &sb).map_err(|e| e.to_string())?;
    let mut ct_flat = Vec::with_capacity(cts.len() * 32);
    for ct in &cts {
        ct_flat.extend_from_slice(ct);
    }
    ch.send_bytes(&ct_flat).await?;
    Ok(a_shares)
}

pub(super) async fn run_mta_receiver(
    ys: &[Fe25519],
    ch: &mut AuthChannel,
    iknp_r: &mut IknpReceiver,
) -> Result<Vec<Fe25519>, String> {
    let choices = mta_pack_choice_bits(ys);
    let (m, rb) = iknp_r
        .extend(&choices, ys.len() * 255)
        .map_err(|e| e.to_string())?;
    ch.send_bytes(&encode_iknp_matrix(&m)).await?;
    let ct_flat = ch.recv_bytes().await?;
    if ct_flat.len() != ys.len() * 255 * 32 {
        return Err("invalid MtA ciphertext payload".to_string());
    }
    let cts = ct_flat.as_chunks::<32>().0.to_vec();
    ot_mta_mod_p_receiver(ys, &cts, &rb).map_err(|e| e.to_string())
}

pub(super) fn encode_dkls_mta_proof(proof: &DklsMtaSenderProof) -> Vec<u8> {
    let count = proof.x_hat_commit_pts.len();
    let total_ots = proof.cts.len();
    let mut out = Vec::with_capacity(8 + count * (65 + 32) + total_ots * (32 * 3));
    out.extend_from_slice(&(count as u32).to_be_bytes());
    out.extend_from_slice(&(total_ots as u32).to_be_bytes());
    for pt in &proof.x_hat_commit_pts {
        out.extend_from_slice(pt);
    }
    for xt in &proof.x_tilde {
        out.extend_from_slice(xt);
    }
    for c in &proof.cts {
        out.extend_from_slice(c);
    }
    for c in &proof.cts_hat {
        out.extend_from_slice(c);
    }
    for u in &proof.u_checks {
        out.extend_from_slice(u);
    }
    out
}

pub(super) fn decode_dkls_mta_proof(raw: &[u8], expected_count: usize) -> Result<DklsMtaSenderProof, String> {
    if raw.len() < 8 {
        return Err("truncated DKLS MtA proof".to_string());
    }
    let count = u32::from_be_bytes(raw[0..4].try_into().unwrap()) as usize;
    let total_ots = u32::from_be_bytes(raw[4..8].try_into().unwrap()) as usize;
    if count != expected_count || total_ots != expected_count * DKLS_MTA_GADGET_BITS {
        return Err("unexpected DKLS MtA proof dimensions".to_string());
    }
    let expected_len = 8 + count * (65 + 32) + total_ots * (32 * 3);
    if raw.len() != expected_len {
        return Err("DKLS MtA proof length mismatch".to_string());
    }
    let mut pos = 8;
    let mut x_hat_commit_pts = Vec::with_capacity(count);
    for _ in 0..count {
        let mut pt = [0u8; 65];
        pt.copy_from_slice(&raw[pos..pos + 65]);
        pos += 65;
        x_hat_commit_pts.push(pt);
    }
    let mut x_tilde = Vec::with_capacity(count);
    for _ in 0..count {
        let mut xt = [0u8; 32];
        xt.copy_from_slice(&raw[pos..pos + 32]);
        pos += 32;
        x_tilde.push(xt);
    }
    let mut cts = Vec::with_capacity(total_ots);
    for _ in 0..total_ots {
        let mut c = [0u8; 32];
        c.copy_from_slice(&raw[pos..pos + 32]);
        pos += 32;
        cts.push(c);
    }
    let mut cts_hat = Vec::with_capacity(total_ots);
    for _ in 0..total_ots {
        let mut c = [0u8; 32];
        c.copy_from_slice(&raw[pos..pos + 32]);
        pos += 32;
        cts_hat.push(c);
    }
    let mut u_checks = Vec::with_capacity(total_ots);
    for _ in 0..total_ots {
        let mut u = [0u8; 32];
        u.copy_from_slice(&raw[pos..pos + 32]);
        pos += 32;
        u_checks.push(u);
    }
    Ok(DklsMtaSenderProof {
        cts,
        cts_hat,
        x_hat_commit_pts,
        x_tilde,
        u_checks,
    })
}

pub(super) async fn run_dkls_mta_p256_sender(
    xs: &[P256Scalar],
    check_bases: &[P256Point],
    session_ctx: &[u8],
    ch: &mut AuthChannel,
    iknp_s: &mut IknpSender,
) -> Result<Vec<P256Scalar>, String> {
    let m_raw = ch.recv_bytes().await?;
    let m = decode_iknp_matrix(&m_raw)?;
    let sb = iknp_s.process_matrix(&m).map_err(|e| e.to_string())?;
    let (a_shares, proof) =
        dkls_mta_p256_sender(xs, check_bases, session_ctx, &sb).map_err(|e| e.to_string())?;
    ch.send_bytes(&encode_dkls_mta_proof(&proof)).await?;
    Ok(a_shares)
}

pub(super) async fn run_dkls_mta_p256_receiver(
    ys: &[P256Scalar],
    expected_x_pts: &[P256Point],
    check_bases: &[P256Point],
    session_ctx: &[u8],
    ch: &mut AuthChannel,
    iknp_r: &mut IknpReceiver,
) -> Result<Vec<P256Scalar>, String> {
    let encoding = dkls_mta_p256_prepare_choices(ys, session_ctx).map_err(|e| e.to_string())?;
    let (m, rb) = iknp_r
        .extend(&encoding.choice_bits, ys.len() * DKLS_MTA_GADGET_BITS)
        .map_err(|e| e.to_string())?;
    ch.send_bytes(&encode_iknp_matrix(&m)).await?;
    let proof_raw = ch.recv_bytes().await?;
    let proof = decode_dkls_mta_proof(&proof_raw, ys.len())?;
    dkls_mta_p256_receiver(
        &encoding,
        expected_x_pts,
        check_bases,
        session_ctx,
        &proof,
        &rb,
    )
    .map_err(|e| e.to_string())
}

pub(super) async fn run_2pc_sign_cert_verify_p256(
    party: PartyId,
    key: &P256ThresholdKeyShare,
    preimage: &[u8],
    ch: &mut AuthChannel,
    iknp_s: &mut IknpSender,
    iknp_r: &mut IknpReceiver,
) -> Result<Option<Vec<u8>>, String> {
    let msg_hash: [u8; 32] = Sha256::digest(preimage).into();
    let nonce = P256ThresholdNonce::generate().map_err(|e| e.to_string())?;
    let own_r = nonce.pub_point;

    // Commit-reveal nonce points R1, R2 so neither side can bias R_x
    let (r1, r2) = match party {
        PartyId::A => {
            let commit_1 = commit_p256_nonce_point(&own_r);
            ch.send_bytes(&commit_1).await?;
            let r2_raw = ch.recv_bytes().await?;
            let r2: [u8; 65] = r2_raw
                .try_into()
                .map_err(|_| "invalid mx-2 P-256 R2 point".to_string())?;
            ch.send_bytes(&own_r).await?;
            (own_r, r2)
        }
        PartyId::B => {
            let c1_raw = ch.recv_bytes().await?;
            let c1: [u8; 32] = c1_raw
                .try_into()
                .map_err(|_| "invalid mx-1 P-256 R1 commitment".to_string())?;
            ch.send_bytes(&own_r).await?;
            let r1_raw = ch.recv_bytes().await?;
            let r1: [u8; 65] = r1_raw
                .try_into()
                .map_err(|_| "invalid mx-1 P-256 R1 point".to_string())?;
            let expected_c1 = commit_p256_nonce_point(&r1);
            if !bool::from(c1.ct_eq(&expected_c1)) {
                return Err("mx-1 P-256 R1 commitment mismatch".to_string());
            }
            (r1, own_r)
        }
    };

    let peer_r = match party {
        PartyId::A => r2,
        PartyId::B => r1,
    };
    let (r_be, mta_inputs) = nonce
        .prepare_mta_inputs(key, &peer_r, &msg_hash)
        .map_err(|e| e.to_string())?;

    let q1_pubkey = match party {
        PartyId::A => key.own_pubkey(),
        PartyId::B => key.peer_pubkey(),
    };
    let (check_bases, expected_x_pts) =
        dkls_p256_signing_check_points(&r1, q1_pubkey, &r_be, &msg_hash)
            .map_err(|e| e.to_string())?;

    let mut session_ctx = Vec::with_capacity(32 + 65 * 3 + 32);
    session_ctx.extend_from_slice(&ch.session_id);
    session_ctx.extend_from_slice(&r1);
    session_ctx.extend_from_slice(&r2);
    session_ctx.extend_from_slice(key.group_pubkey());
    session_ctx.extend_from_slice(&msg_hash);

    match party {
        PartyId::A => {
            let alpha =
                run_dkls_mta_p256_sender(&mta_inputs, &check_bases, &session_ctx, ch, iknp_s)
                    .await?;
            let s1 = alpha[0].add(alpha[1]);
            let s2_raw = ch.recv_bytes().await?;
            let s2_be: [u8; 32] = s2_raw
                .try_into()
                .map_err(|_| "invalid mx-2 P-256 signature share".to_string())?;
            let s2 = P256Scalar::from_be_bytes_mod_n(&s2_be);
            let der_sig =
                finalize_p256_threshold_signature(key.group_pubkey(), &msg_hash, &r_be, s1, s2)
                    .map_err(|e| format!("2PC P-256 CertVerify verify failed: {e}"))?;
            Ok(Some(der_sig))
        }
        PartyId::B => {
            let beta = run_dkls_mta_p256_receiver(
                &mta_inputs,
                &expected_x_pts,
                &check_bases,
                &session_ctx,
                ch,
                iknp_r,
            )
            .await?;
            let s2 = beta[0].add(beta[1]);
            ch.send_bytes(&s2.to_be_bytes()).await?;
            Ok(None)
        }
    }
}

pub(super) async fn run_2pc_sign_cert_verify_frost(
    party: PartyId,
    share: &FrostKeyShare,
    peer_verifying_share: &[u8; 32],
    preimage: &[u8],
    ch: &mut AuthChannel,
) -> Result<Option<Vec<u8>>, String> {
    let (nonces, own_com) = frost_commit(share).map_err(|e| e.to_string())?;
    let mut com_wire = [0u8; 64];
    com_wire[..32].copy_from_slice(&own_com.hiding);
    com_wire[32..64].copy_from_slice(&own_com.binding);

    let peer_com_raw = exchange_round_bytes(party, ch, &com_wire).await?;
    if peer_com_raw.len() != 64 {
        return Err("invalid peer FROST commitment length".to_string());
    }
    let peer_id = match party {
        PartyId::A => 2u16,
        PartyId::B => 1u16,
    };
    let peer_com = FrostSigningCommitment {
        node_id: peer_id,
        hiding: peer_com_raw[..32].try_into().unwrap(),
        binding: peer_com_raw[32..64].try_into().unwrap(),
    };

    let commitments = match party {
        PartyId::A => vec![own_com, peer_com],
        PartyId::B => vec![peer_com, own_com],
    };
    let own_sig_share =
        frost_sign_share(share, nonces, &commitments, preimage).map_err(|e| e.to_string())?;

    match party {
        PartyId::A => {
            let peer_sig_raw = ch.recv_bytes().await?;
            let peer_share_bytes: [u8; 32] = peer_sig_raw
                .try_into()
                .map_err(|_| "invalid mx-2 FROST signature share".to_string())?;
            let peer_sig_share = FrostSignatureShare {
                node_id: 2,
                share: peer_share_bytes,
            };
            let mut vks = BTreeMap::new();
            vks.insert(1, share.verifying_share_bytes());
            vks.insert(2, *peer_verifying_share);
            let sig = frost_aggregate(
                &share.group_public_key_bytes(),
                &vks,
                &commitments,
                preimage,
                &[own_sig_share, peer_sig_share],
            )
            .map_err(|e| format!("2PC FROST Ed25519 CertVerify failed: {e}"))?;
            Ok(Some(sig.to_vec()))
        }
        PartyId::B => {
            ch.send_bytes(&own_sig_share.share).await?;
            Ok(None)
        }
    }
}

pub(super) fn compute_tls13_record_nonce(base_iv: &[u8; 12], seq: u64) -> [u8; 12] {
    let mut nonce = *base_iv;
    let seq_be = seq.to_be_bytes();
    for i in 0..8 {
        nonce[4 + i] ^= seq_be[i];
    }
    nonce
}

pub(super) fn is_valid_complete_envelope_line(line: &str) -> Option<bool> {
    if line.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7f) {
        return None;
    }
    let upper = line.to_ascii_uppercase();
    if upper == "DATA" || upper == "QUIT" {
        return Some(true);
    }
    if upper == "EHLO"
        || upper.starts_with("EHLO ")
        || upper == "HELO"
        || upper.starts_with("HELO ")
        || upper.starts_with("MAIL FROM:")
        || upper.starts_with("RCPT TO:")
        || upper == "RSET"
        || upper == "NOOP"
        || upper.starts_with("NOOP ")
    {
        return Some(false);
    }
    None
}

pub(super) fn is_valid_envelope_prefix(partial: &str) -> bool {
    if partial.is_empty() {
        return true;
    }
    if partial
        .bytes()
        .any(|b| (b < 0x20 && b != b'\t') || b == 0x7f)
    {
        return false;
    }
    let upper = partial.to_ascii_uppercase();
    const VERBS: &[&str] = &[
        "EHLO",
        "HELO",
        "MAIL FROM:",
        "RCPT TO:",
        "DATA",
        "RSET",
        "NOOP",
        "QUIT",
    ];
    for verb in VERBS {
        if upper.len() <= verb.len() {
            if verb.starts_with(&upper) {
                return true;
            }
        } else if (matches!(*verb, "EHLO" | "HELO" | "NOOP")
            && upper.starts_with(&format!("{verb} ")))
            || (matches!(*verb, "MAIL FROM:" | "RCPT TO:") && upper.starts_with(verb))
        {
            return true;
        }
    }
    false
}

pub(super) fn extract_smtp_rcpt_path(arg: &str) -> String {
    let trimmed = arg.trim();
    if let Some(start) = trimmed.find('<')
        && let Some(end) = trimmed[start + 1..].find('>')
    {
        return trimmed[start + 1..start + 1 + end]
            .trim()
            .to_ascii_lowercase();
    }
    trimmed
        .split_whitespace()
        .next()
        .unwrap_or("")
        .trim_matches(|c| c == '<' || c == '>')
        .to_ascii_lowercase()
}

/// Validates decrypted SMTP envelope bytes unilaterally on `mx-2` BEFORE releasing `ks_b`.
/// Latches `envelope_closed = true` immediately upon seeing `DATA\r\n` or `QUIT\r\n`,
/// and records the single `RCPT TO` recipient address so `EnterBlindData` can verify
/// recipient key binding against Key Transparency.
pub(super) fn validate_envelope_smtp_chunk(
    line_buf: &mut Vec<u8>,
    chunk: &[u8],
    envelope_closed: &mut bool,
    envelope_rcpt_to: &mut Option<String>,
) -> Result<(), String> {
    if *envelope_closed {
        return Err("Envelope already closed on mx-2".to_string());
    }
    line_buf.extend_from_slice(chunk);
    if line_buf.len() > MAX_ENVELOPE_RECORD_BYTES {
        return Err("SMTP envelope line exceeds cap".to_string());
    }
    let text = std::str::from_utf8(line_buf)
        .map_err(|_| "non-UTF8 bytes forbidden in SMTP envelope".to_string())?;
    let mut consumed = 0usize;
    let bytes = text.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'\n' {
            return Err("bare LF forbidden in SMTP envelope".to_string());
        }
        if bytes[i] == b'\r' {
            if i + 1 >= bytes.len() {
                // Trailing CR at record boundary; wait for LF in next record
                break;
            }
            if bytes[i + 1] != b'\n' {
                return Err("bare CR forbidden in SMTP envelope".to_string());
            }
            let line = &text[consumed..i];
            let Some(closes_envelope) = is_valid_complete_envelope_line(line) else {
                return Err("disallowed non-envelope command rejected by mx-2".to_string());
            };
            let upper = line.to_ascii_uppercase();
            if upper.starts_with("MAIL FROM:") || upper == "RSET" {
                *envelope_rcpt_to = None;
            } else if upper.starts_with("RCPT TO:") {
                let rcpt = extract_smtp_rcpt_path(&line[8..]);
                if rcpt.is_empty() || !rcpt.contains('@') {
                    return Err("invalid RCPT TO syntax rejected by mx-2".to_string());
                }
                if let Some(existing) = envelope_rcpt_to.as_ref()
                    && existing != &rcpt
                {
                    return Err(
                        "Split-MX allows only one RCPT TO recipient per transaction".to_string()
                    );
                }
                *envelope_rcpt_to = Some(rcpt);
            }
            consumed = i + 2;
            i = consumed;
            if closes_envelope {
                if consumed < bytes.len() {
                    return Err(
                        "trailing bytes after DATA/QUIT forbidden in envelope record".to_string(),
                    );
                }
                *envelope_closed = true;
                break;
            }
            continue;
        }
        i += 1;
    }
    let remainder = &text[consumed..];
    if !remainder.is_empty() {
        let check = remainder.strip_suffix('\r').unwrap_or(remainder);
        if !is_valid_envelope_prefix(check) {
            return Err("disallowed non-envelope prefix rejected by mx-2".to_string());
        }
    }
    line_buf.drain(..consumed);
    Ok(())
}

pub(super) async fn exchange_round_bytes(
    _party: PartyId,
    ch: &mut AuthChannel,
    wire_self: &[u8],
) -> Result<Vec<u8>, String> {
    ch.send_and_recv_bytes(wire_self).await
}

/// Public RFC 8446 constant: `derived_0 = Derive-Secret(HKDF-Extract(0, 0), "derived", "")`.
pub(super) fn tls13_derived_0() -> [u8; 32] {
    let early = hmac_sha256_slices(&[0u8; 32], &[&[0u8; 32]]);
    let empty_hash: [u8; 32] = Sha256::digest(b"").into();
    let label = build_tls13_hkdf_expand_payload(b"derived", &empty_hash, 32);
    hmac_sha256_slices(&early, &[&label])
}

pub(super) fn encode_gc_payload(p: &GcPayload) -> Vec<u8> {
    let total = 16
        + p.garbler_labels.len()
        + p.ot_masked_eval_labels.len()
        + p.garbled_table.len()
        + p.output_decoding.len();
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&(p.garbler_labels.len() as u32).to_be_bytes());
    out.extend_from_slice(&(p.ot_masked_eval_labels.len() as u32).to_be_bytes());
    out.extend_from_slice(&(p.garbled_table.len() as u32).to_be_bytes());
    out.extend_from_slice(&(p.output_decoding.len() as u32).to_be_bytes());
    out.extend_from_slice(&p.garbler_labels);
    out.extend_from_slice(&p.ot_masked_eval_labels);
    out.extend_from_slice(&p.garbled_table);
    out.extend_from_slice(&p.output_decoding);
    out
}

pub(super) fn decode_gc_payload(raw: &[u8]) -> Result<GcPayload, String> {
    if raw.len() < 16 {
        return Err("truncated GC payload header".to_string());
    }
    let l0 = u32::from_be_bytes(raw[0..4].try_into().unwrap()) as usize;
    let l1 = u32::from_be_bytes(raw[4..8].try_into().unwrap()) as usize;
    let l2 = u32::from_be_bytes(raw[8..12].try_into().unwrap()) as usize;
    let l3 = u32::from_be_bytes(raw[12..16].try_into().unwrap()) as usize;
    let expected = 16usize
        .checked_add(l0)
        .and_then(|v| v.checked_add(l1))
        .and_then(|v| v.checked_add(l2))
        .and_then(|v| v.checked_add(l3))
        .ok_or_else(|| "GC payload length overflow".to_string())?;
    if raw.len() != expected {
        return Err("GC payload length mismatch".to_string());
    }
    let mut pos = 16;
    let garbler_labels = raw[pos..pos + l0].to_vec();
    pos += l0;
    let ot_masked_eval_labels = raw[pos..pos + l1].to_vec();
    pos += l1;
    let garbled_table = raw[pos..pos + l2].to_vec();
    pos += l2;
    let output_decoding = raw[pos..pos + l3].to_vec();
    Ok(GcPayload {
        garbler_labels,
        ot_masked_eval_labels,
        garbled_table,
        output_decoding,
    })
}

/// Dual-Execution with Committed Equality Check (Malicious Garbler Defense).
/// Both parties commit to `SHA256(dom || session_id || ctx || diff_self)` before
/// opening, and abort immediately if commitments or tags diverge, BEFORE any
/// secret share (`iv_share_a`, `ks_a`, or EOD bit) is ever revealed.
pub(super) async fn verify_dual_exec_equality(
    party: PartyId,
    ch: &mut AuthChannel,
    context: &[u8],
    diff_self: &[u8],
) -> Result<(), String> {
    let tag_self = dual_exec_eq_tag(&ch.session_id, context, diff_self);
    let mut nonce_self = [0u8; 16];
    getrandom::fill(&mut nonce_self).map_err(|e| e.to_string())?;
    let (label_self, label_peer) = match party {
        PartyId::A => (b"party_a".as_slice(), b"party_b".as_slice()),
        PartyId::B => (b"party_b".as_slice(), b"party_a".as_slice()),
    };
    let commit_self =
        dual_exec_eq_commit(&ch.session_id, context, label_self, &nonce_self, &tag_self);

    let commit_peer_raw = exchange_round_bytes(party, ch, &commit_self).await?;
    let commit_peer: [u8; 32] = commit_peer_raw
        .try_into()
        .map_err(|_| "invalid dual-exec equality commitment length".to_string())?;

    let mut open_self = [0u8; 48];
    open_self[..16].copy_from_slice(&nonce_self);
    open_self[16..48].copy_from_slice(&tag_self);

    let session_id = ch.session_id;
    let verify_peer_open = |open_peer_raw: &[u8]| -> Result<(), String> {
        if open_peer_raw.len() != 48 {
            return Err("invalid dual-exec equality opening length".to_string());
        }
        let nonce_peer: [u8; 16] = open_peer_raw[..16].try_into().unwrap();
        let tag_peer: [u8; 32] = open_peer_raw[16..48].try_into().unwrap();
        let expected_commit_peer =
            dual_exec_eq_commit(&session_id, context, label_peer, &nonce_peer, &tag_peer);
        if !bool::from(commit_peer.ct_eq(&expected_commit_peer)) {
            return Err("malicious garbler detected: dual-exec commitment mismatch".to_string());
        }
        if !bool::from(tag_self.ct_eq(&tag_peer)) {
            return Err(
                "malicious garbler detected: dual-exec circuit outputs diverged; aborting before share reveal"
                    .to_string(),
            );
        }
        Ok(())
    };

    let open_peer_raw = ch.send_and_recv_bytes(&open_self).await?;
    verify_peer_open(&open_peer_raw)?;
    Ok(())
}

pub(super) fn ghash_powers_triples_needed(cur_len: usize, needed: usize) -> usize {
    let mut len = cur_len.max(1);
    if len == 1 && needed >= 2 {
        len = 2;
    }
    let mut total = 0usize;
    while len < needed {
        let base = len;
        let want_hi = needed.min(2 * base - 1);
        if want_hi > base {
            total += want_hi - base;
        }
        len = needed.min(2 * base);
    }
    total
}

pub(super) async fn ensure_ghash_powers_len(
    party: PartyId,
    h_powers: &mut Vec<[u8; 16]>,
    needed: usize,
    ch: &mut AuthChannel,
    iknp_s: &mut IknpSender,
    iknp_r: &mut IknpReceiver,
) -> Result<(), String> {
    if h_powers.is_empty() {
        return Err("missing initial GHASH H^1 share".to_string());
    }
    if h_powers.len() >= needed {
        return Ok(());
    }
    let triples_needed = ghash_powers_triples_needed(h_powers.len(), needed);
    let mut gf_cur = exchange_gf128_triples(party, triples_needed, ch, iknp_s, iknp_r).await?;
    if h_powers.len() == 1 && needed >= 2 {
        h_powers.push(gf128_square(&h_powers[0]));
    }
    while h_powers.len() < needed {
        let base = h_powers.len();
        let want_hi = needed.min(2 * base - 1);
        if want_hi > base {
            let count = want_hi - base;
            let xs = vec![h_powers[base - 1]; count];
            let ys = h_powers[0..count].to_vec();
            let (round, wire) =
                gf128_mul_batch_start(&xs, &ys, &mut gf_cur).map_err(|e| e.to_string())?;
            let peer_wire = exchange_round_bytes(party, ch, &wire).await?;
            let batch = gf128_mul_batch_finish(party, round, &peer_wire)
                .map_err(|e| e.to_string())?;
            h_powers.extend_from_slice(&batch);
        }
        if h_powers.len() < needed && h_powers.len() == 2 * base - 1 {
            h_powers.push(gf128_square(&h_powers[base - 1]));
        }
    }
    Ok(())
}

/// Verifies an AES-128-GCM authentication tag in 2PC using cached secret-shared
/// GHASH powers `h_powers` and `j0_share`, with commit-then-open on the tag shares
/// so neither party can adapt its share to forge tag acceptance.
#[allow(clippy::too_many_arguments)]
pub(super) async fn run_2pc_gcm_verify_tag_with_j0(
    party: PartyId,
    j0_share: [u8; 16],
    aad: &[u8],
    ciphertext: &[u8],
    expected_tag: &[u8; 16],
    h_powers: &mut Vec<[u8; 16]>,
    ch: &mut AuthChannel,
    iknp_s: &mut IknpSender,
    iknp_r: &mut IknpReceiver,
) -> Result<(), String> {
    let blocks = GmwGhashTag::build_ghash_blocks(aad, ciphertext);
    ensure_ghash_powers_len(party, h_powers, blocks.len(), ch, iknp_s, iknp_r).await?;
    let tag_share_self =
        ghash_eval_from_powers(&blocks, h_powers, &j0_share).map_err(|e| e.to_string())?;

    let mut nonce_self = [0u8; 16];
    getrandom::fill(&mut nonce_self).map_err(|e| e.to_string())?;
    let mut tag_pad_self = [0u8; 32];
    tag_pad_self[..16].copy_from_slice(&tag_share_self);
    let (label_self, label_peer) = match party {
        PartyId::A => (b"tag_a".as_slice(), b"tag_b".as_slice()),
        PartyId::B => (b"tag_b".as_slice(), b"tag_a".as_slice()),
    };
    let commit_self =
        dual_exec_eq_commit(&ch.session_id, b"gcm_tag", label_self, &nonce_self, &tag_pad_self);
    let commit_peer_raw = exchange_round_bytes(party, ch, &commit_self).await?;
    let commit_peer: [u8; 32] = commit_peer_raw
        .try_into()
        .map_err(|_| "invalid peer GHASH tag commitment".to_string())?;

    let mut open_self = [0u8; 32];
    open_self[..16].copy_from_slice(&nonce_self);
    open_self[16..32].copy_from_slice(&tag_share_self);

    let session_id = ch.session_id;
    let verify_peer_tag = |open_peer_raw: &[u8]| -> Result<(), String> {
        if open_peer_raw.len() != 32 {
            return Err("invalid peer GHASH tag opening".to_string());
        }
        let nonce_peer: [u8; 16] = open_peer_raw[..16].try_into().unwrap();
        let tag_share_peer: [u8; 16] = open_peer_raw[16..32].try_into().unwrap();
        let mut tag_pad_peer = [0u8; 32];
        tag_pad_peer[..16].copy_from_slice(&tag_share_peer);
        let expected_commit_peer = dual_exec_eq_commit(
            &session_id,
            b"gcm_tag",
            label_peer,
            &nonce_peer,
            &tag_pad_peer,
        );
        if !bool::from(commit_peer.ct_eq(&expected_commit_peer)) {
            return Err("peer GHASH tag commitment mismatch".to_string());
        }
        GmwGhashTag::verify_opened_tag(&tag_share_self, &tag_share_peer, expected_tag)
            .map_err(|_| "2PC AES-128-GCM tag verification failed".to_string())
    };

    let open_peer_raw = ch.send_and_recv_bytes(&open_self).await?;
    verify_peer_tag(&open_peer_raw)?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn run_2pc_gcm_record(
    party: PartyId,
    key_share: [u8; 16],
    expected_key_bind_tag: &[u8; 16],
    nonce: &[u8; 12],
    aad: &[u8],
    ciphertext: &[u8],
    expected_tag: &[u8; 16],
    h_powers: &mut Vec<[u8; 16]>,
    ch: &mut AuthChannel,
    iknp_s: &mut IknpSender,
    iknp_r: &mut IknpReceiver,
) -> Result<(Vec<u8>, GcOpenAuth), String> {
    let need_h = h_powers.is_empty();
    let num_payload_blocks = ciphertext.len().div_ceil(16);
    let total_aes_blocks = (if need_h { 1 } else { 0 }) + 1 + num_payload_blocks;

    let mut pub_blocks = Vec::with_capacity(total_aes_blocks);
    if need_h {
        pub_blocks.push([0u8; 16]);
    }
    let mut j0 = [0u8; 16];
    j0[..12].copy_from_slice(nonce);
    j0[12..16].copy_from_slice(&1u32.to_be_bytes());
    pub_blocks.push(j0);
    for b in 0..num_payload_blocks {
        let mut ctr = [0u8; 16];
        ctr[..12].copy_from_slice(nonce);
        ctr[12..16].copy_from_slice(&((b as u32) + 2).to_be_bytes());
        pub_blocks.push(ctr);
    }

    let (aes_out, aes_auth) = run_2pc_aes_ctr_blocks(
        party,
        key_share,
        expected_key_bind_tag,
        &pub_blocks,
        ch,
        iknp_s,
        iknp_r,
    )
    .await?;
    let j0_idx = if need_h {
        h_powers.push(aes_out[0]);
        1
    } else {
        0
    };
    let payload_offset = j0_idx + 1;

    run_2pc_gcm_verify_tag_with_j0(
        party,
        aes_out[j0_idx],
        aad,
        ciphertext,
        expected_tag,
        h_powers,
        ch,
        iknp_s,
        iknp_r,
    )
    .await?;

    let ks_auth = aes_auth.slice(payload_offset * 128, ciphertext.len() * 8)?;
    let mut ks_share = Vec::with_capacity(ciphertext.len());
    for i in 0..ciphertext.len() {
        ks_share.push(aes_out[payload_offset + (i / 16)][i % 16]);
    }
    drop(aes_out);
    release_gc_heap_pages();
    Ok((ks_share, ks_auth))
}

/// Runs the 3-round interactive `mod p` X25519 protocol, returning ONLY this party's
/// additive `F_p` share (`u_a + u_b == x25519(a1 + a2, u_c) mod p`), which is fed
/// directly into the 1-RTT Half-Gates Yao Garbled Circuit for A2B + TLS 1.3 HKDF.
pub(super) async fn run_2pc_x25519_additive_share(
    party: PartyId,
    x_self: Fe25519,
    y_self: Fe25519,
    ch: &mut AuthChannel,
    iknp_s: &mut IknpSender,
    iknp_r: &mut IknpReceiver,
) -> Result<Fe25519, String> {
    // Round 1: 3 parallel MtAs for x1*x2, y1*y2, (d*x1*y1)*(x2*y2)
    let r1 = match party {
        PartyId::A => {
            run_mta_sender(
                &[x_self, y_self, Fe25519::D.mul(x_self).mul(y_self)],
                ch,
                iknp_s,
            )
            .await?
        }
        PartyId::B => run_mta_receiver(&[x_self, y_self, x_self.mul(y_self)], ch, iknp_r).await?,
    };
    let (num, den) = x25519_combine_mta_to_num_den(party, r1[0], r1[1], r1[2]);

    // Round 2: Beaver inversion of den = den_a + den_b
    let r_self = Fe25519::random().map_err(|e| e.to_string())?;
    let (m1, m2) = match party {
        PartyId::A => {
            let a1 = run_mta_sender(&[r_self], ch, iknp_s).await?;
            let a2 = run_mta_receiver(&[den], ch, iknp_r).await?;
            (a1[0], a2[0])
        }
        PartyId::B => {
            let b1 = run_mta_receiver(&[den], ch, iknp_r).await?;
            let b2 = run_mta_sender(&[r_self], ch, iknp_s).await?;
            (b1[0], b2[0])
        }
    };
    let prod_self = r_self.mul(den).add(m1).add(m2);
    let prod_peer_bytes = exchange_round_bytes(party, ch, &prod_self.to_le_bytes()).await?;
    let prod_peer_arr: [u8; 32] = prod_peer_bytes
        .try_into()
        .map_err(|_| "bad Beaver inv prod".to_string())?;
    let prod_peer = Fe25519::from_le_bytes_mod_p(&prod_peer_arr);
    let prod_total = prod_self.add(prod_peer);
    if prod_total == Fe25519::ZERO {
        return Err("2PC X25519 degenerate point".to_string());
    }
    let inv_prod = prod_total.invert();
    let inv_self = r_self.mul(inv_prod);

    // Round 3: u = num * inv
    let (f1, f2) = match party {
        PartyId::A => {
            let a1 = run_mta_sender(&[num], ch, iknp_s).await?;
            let a2 = run_mta_receiver(&[inv_self], ch, iknp_r).await?;
            (a1[0], a2[0])
        }
        PartyId::B => {
            let b1 = run_mta_receiver(&[inv_self], ch, iknp_r).await?;
            let b2 = run_mta_sender(&[num], ch, iknp_s).await?;
            (b1[0], b2[0])
        }
    };
    Ok(num.mul(inv_self).add(f1).add(f2))
}

pub(super) fn build_sealed_key_share_v4_json(
    epoch: u32,
    x25519_pub: &[u8; 32],
    mlkem768_ek: &[u8; 1184],
    key_share_16: &[u8; 16],
    kind: &str,
) -> Result<JsonValue, String> {
    let key_epoch =
        KeyEpoch::new(u8::try_from(epoch).map_err(|_| "invalid key epoch".to_string())?)
            .map_err(|e| e.to_string())?;
    let payload_json = Zeroizing::new(
        serde_json::to_vec(&json!({
            "key_share_b64": BASE64.encode(key_share_16),
            "elektrine": {
                "purpose": "elektrine-private-mailbox",
                "version": 4,
                "kind": kind,
            }
        }))
        .map_err(|e| format!("failed to serialize split-MX key share payload: {e}"))?,
    );
    let sealed = seal_mailbox_hybrid_v4_blob(
        key_epoch,
        x25519_pub,
        mlkem768_ek,
        &payload_json,
        kind,
        BODY_BLOB_LEN.min(256),
    )
    .map_err(|e| format!("failed to seal split-MX key share: {e}"))?;
    Ok(json!({
        "version": 4,
        "format": "hybrid_x25519_mlkem768_xchacha20",
        "kind": kind,
        "epoch": epoch,
        "aad_context": {
            "kind": kind,
            "purpose": "elektrine-private-mailbox",
            "suite": "hybrid_x25519_mlkem768_xchacha20",
            "version": 4
        },
        "epk_x25519": BASE64.encode(&sealed.epk_x25519),
        "ct_mlkem768": BASE64.encode(&sealed.ct_mlkem768),
        "nonce": BASE64.encode(&sealed.nonce),
        "tag": BASE64.encode(&sealed.tag),
        "blob": BASE64.encode(&sealed.blob),
    }))
}

/// Runs Dual-Execution with Committed Equality Check for batched 2PC AES-128
/// encryption of `pub_blocks`, expanding the AES-128 key schedule inside the
/// garbled circuit from the 128-bit base key share (`key_a ^ key_b`) and
/// verifying `AES128(key_a ^ key_b, key_bind_block) == expected_key_bind_tag`
/// on every chunk before accepting any output.
/// Retains Execution-1 output wire labels (`mx-1`: active labels, `mx-2`: pairs)
/// so any subsequent `ks_a` opening is cryptographically authenticated.
pub(super) async fn run_2pc_aes_ctr_blocks(
    party: PartyId,
    key_share: [u8; 16],
    expected_key_bind_tag: &[u8; 16],
    pub_blocks: &[[u8; 16]],
    ch: &mut AuthChannel,
    iknp_s: &mut IknpSender,
    iknp_r: &mut IknpReceiver,
) -> Result<(Vec<[u8; 16]>, GcOpenAuth), String> {
    let key_share = Zeroizing::new(key_share);
    let key_bind_block = derive_session_key_bind_block(&ch.session_id);

    let gc_sem = match party {
        PartyId::A => split_mx_client_gc_sem(),
        PartyId::B => split_mx_server_gc_sem(),
    };

    let mut all_out = Vec::with_capacity(pub_blocks.len());
    let mut auth_acc = match party {
        PartyId::A => GcOpenAuth::Eval(EvalOutputLabels::empty()),
        PartyId::B => GcOpenAuth::Garbler(GarblerOutputLabelPairs::empty()),
    };

    let payload_chunk_cap = GC_CHUNK_AES_BLOCKS.saturating_sub(1).max(1);
    for chunk in pub_blocks.chunks(payload_chunk_cap) {
        let mut chunk_with_bind = Vec::with_capacity(chunk.len() + 1);
        chunk_with_bind.push(key_bind_block);
        chunk_with_bind.extend_from_slice(chunk);

        // Full-duplex concurrent Dual-Execution: both parties exchange OT
        // matrices in 1 RTT, garble in parallel, exchange garbled tables
        // simultaneously over full-duplex TCP, then evaluate in parallel.
        let (mat_self, rec_self) = iknp_r
            .extend(&*key_share, GC_AES_BLOCKS_KEY_EVAL_BITS)
            .map_err(|e| e.to_string())?;
        let mat_peer_raw = ch.send_and_recv_bytes(&encode_iknp_matrix(&mat_self)).await?;
        let mat_peer = decode_iknp_matrix(&mat_peer_raw)?;
        drop(mat_peer_raw);
        let snd_self = iknp_s.process_matrix(&mat_peer).map_err(|e| e.to_string())?;

        let key_copy_garb = *key_share;
        let chunk_garb = chunk_with_bind.clone();
        let (p_self, garb_out, garb_auth_opt) = {
            let _gc_permit = gc_sem
                .acquire()
                .await
                .map_err(|_| "split-mx GC semaphore closed".to_string())?;
            tokio::task::spawn_blocking(move || match party {
                PartyId::B => {
                    let (p, out, pairs) =
                        gc_aes128_blocks_garble_auth(&key_copy_garb, &chunk_garb, &snd_self)?;
                    Ok::<_, elektrine_core::CoreError>((p, out, Some(pairs)))
                }
                PartyId::A => {
                    let (p, out) = gc_aes128_blocks_garble(&key_copy_garb, &chunk_garb, &snd_self)?;
                    Ok((p, out, None))
                }
            })
            .await
            .map_err(|e| format!("GC garble join error: {e}"))?
            .map_err(|e| e.to_string())?
        };
        let wire_self = encode_gc_payload(&p_self);
        drop(p_self);
        release_gc_heap_pages();

        let p_peer_raw = ch.send_and_recv_bytes(&wire_self).await?;
        drop(wire_self);
        let p_peer = decode_gc_payload(&p_peer_raw)?;
        drop(p_peer_raw);

        let key_copy_eval = *key_share;
        let chunk_eval = chunk_with_bind;
        let (eval_out, eval_auth_opt) = {
            let _gc_permit = gc_sem
                .acquire()
                .await
                .map_err(|_| "split-mx GC semaphore closed".to_string())?;
            tokio::task::spawn_blocking(move || match party {
                PartyId::A => {
                    let (out, labels) =
                        gc_aes128_blocks_eval_auth(&key_copy_eval, &chunk_eval, &p_peer, &rec_self)?;
                    Ok::<_, elektrine_core::CoreError>((out, Some(labels)))
                }
                PartyId::B => {
                    let out = gc_aes128_blocks_eval(&key_copy_eval, &chunk_eval, &p_peer, &rec_self)?;
                    Ok((out, None))
                }
            })
            .await
            .map_err(|e| format!("GC eval join error: {e}"))?
            .map_err(|e| e.to_string())?
        };
        release_gc_heap_pages();

        // Exec 1 has B as garbler and A as evaluator; keep Exec 1 share on both sides.
        let (out1_self, out2_self) = match party {
            PartyId::A => (eval_out, garb_out),
            PartyId::B => (garb_out, eval_out),
        };

        let total_blocks = chunk.len() + 1;
        let mut diff = Zeroizing::new(Vec::with_capacity(total_blocks * 16));
        for k in 0..total_blocks {
            for j in 0..16 {
                diff.push(out1_self[k][j] ^ out2_self[k][j]);
            }
        }
        verify_dual_exec_equality(party, ch, b"aes128_blocks", &diff).await?;

        // Verify block 0 (`AES128(key_a ^ key_b, key_bind_block)`) matches the
        // session key-binding tag from DeriveAppSecrets BEFORE returning any block!
        match (&mut auth_acc, eval_auth_opt, garb_auth_opt) {
            (GcOpenAuth::Eval(acc), Some(labels), _) => {
                let kbt_labels = labels.slice(0, 128)?;
                let kbt_digest =
                    kbt_labels.compute_open_digest(&ch.session_id, "aes_key_bind_tag_a");
                let mut frame = [0u8; 16 + 32];
                frame[..16].copy_from_slice(&out1_self[0]);
                frame[16..48].copy_from_slice(&kbt_digest);
                ch.send_bytes(&frame).await?;
                let kbt_b_raw = ch.recv_bytes().await?;
                if kbt_b_raw.len() != 16 {
                    return Err("invalid aes_key_bind_tag_b from mx-2".to_string());
                }
                let mut reconstructed = [0u8; 16];
                for i in 0..16 {
                    reconstructed[i] = out1_self[0][i] ^ kbt_b_raw[i];
                }
                if !bool::from(reconstructed.ct_eq(expected_key_bind_tag)) {
                    return Err(
                        "Split-MX AES-128 key-binding tag mismatch: peer key_b diverged from DeriveAppSecrets"
                            .to_string(),
                    );
                }
                acc.extend(labels.slice(128, chunk.len() * 128)?);
            }
            (GcOpenAuth::Garbler(acc), _, Some(pairs)) => {
                let kbt_pairs = pairs.slice(0, 128)?;
                let frame = ch.recv_bytes().await?;
                if frame.len() != 16 + 32 {
                    return Err("invalid authenticated aes_key_bind_tag_a frame from mx-1".to_string());
                }
                let kbt_a: [u8; 16] = frame[..16].try_into().unwrap();
                let kbt_digest: [u8; 32] = frame[16..48].try_into().unwrap();
                kbt_pairs.verify_open_digest(
                    &ch.session_id,
                    "aes_key_bind_tag_a",
                    &kbt_a,
                    128,
                    &kbt_digest,
                )?;
                let mut reconstructed = [0u8; 16];
                for i in 0..16 {
                    reconstructed[i] = kbt_a[i] ^ out1_self[0][i];
                }
                if !bool::from(reconstructed.ct_eq(expected_key_bind_tag)) {
                    return Err(
                        "Split-MX AES-128 key-binding tag mismatch: rejecting mutated key_a from mx-1"
                            .to_string(),
                    );
                }
                ch.send_bytes(&out1_self[0]).await?;
                acc.extend(pairs.slice(128, chunk.len() * 128)?);
            }
            _ => return Err("internal GC output label role mismatch".to_string()),
        }
        all_out.extend_from_slice(&out1_self[1..]);
    }
    Ok((all_out, auth_acc))
}

/// Runs Dual-Execution with Committed Equality Check for the FUSED 2PC
/// `SealedRecordEod` garbled circuit: expands AES-128 from the 128-bit base
/// key share, verifies `key_bind_tag` and (for record >= 1) `prev_state_tag`,
/// computes `[H]`, `J0`, and tail keystream blocks inside the SAME circuit,
/// XORs with public `tail_ct`, evaluates RFC 8446 padding-strip + `0x17` +
/// `\r\n.\r\n` EOD, and outputs an authenticated `next_state_tag`.
#[allow(clippy::too_many_arguments)]
pub(super) async fn run_2pc_sealed_record_eod_fused(
    party: PartyId,
    key_self: [u8; 16],
    expected_key_bind_tag: &[u8; 16],
    prev_tail5_self: &[u8; 5],
    prev_len_self: u8,
    expected_prev_state_tag: Option<&[u8; 16]>,
    record_seq: u64,
    need_h: bool,
    j0_block: [u8; 16],
    tail_ctr_blocks: &[[u8; 16]],
    tail_ct: &[u8],
    is_partial_tail: bool,
    ch: &mut AuthChannel,
    iknp_s: &mut IknpSender,
    iknp_r: &mut IknpReceiver,
) -> Result<(SealedEodFusedOut, SealedEodFusedAuth), String> {
    let has_prev_state = expected_prev_state_tag.is_some();
    let eval_bits = gc_sealed_eod_fused_eval_bits(has_prev_state);
    let party_bytes = eval_bits / 8;
    let mut eval_bytes = Zeroizing::new(vec![0u8; party_bytes]);
    eval_bytes[0..16].copy_from_slice(&key_self);
    if has_prev_state {
        eval_bytes[16..21].copy_from_slice(prev_tail5_self);
        eval_bytes[21] = prev_len_self & 0x07;
    }

    let session_id = ch.session_id;
    let key_bind_block = derive_session_key_bind_block(&session_id);
    let gc_sem = match party {
        PartyId::A => split_mx_client_gc_sem(),
        PartyId::B => split_mx_server_gc_sem(),
    };

    let (mat_self, rec_self) = iknp_r
        .extend(&eval_bytes, eval_bits)
        .map_err(|e| e.to_string())?;
    let mat_peer_raw = ch.send_and_recv_bytes(&encode_iknp_matrix(&mat_self)).await?;
    let mat_peer = decode_iknp_matrix(&mat_peer_raw)?;
    drop(mat_peer_raw);
    let snd_self = iknp_s.process_matrix(&mat_peer).map_err(|e| e.to_string())?;

    let prev_tail5_g = *prev_tail5_self;
    let tail_ctr_g = tail_ctr_blocks.to_vec();
    let tail_ct_g = tail_ct.to_vec();
    let (p_self, garb_out, garb_auth_opt) = {
        let _gc_permit = gc_sem
            .acquire()
            .await
            .map_err(|_| "split-mx GC semaphore closed".to_string())?;
        tokio::task::spawn_blocking(move || {
            let spec = SealedEodFusedSpec {
                session_id: &session_id,
                key_bind_block,
                record_seq,
                has_prev_state,
                need_h,
                j0_block,
                tail_ctr_blocks: &tail_ctr_g,
                tail_ct: &tail_ct_g,
                is_partial_tail,
            };
            match party {
                PartyId::B => {
                    let (p, out, auth) = gc_sealed_record_eod_fused_garble_auth(
                        &key_self,
                        &prev_tail5_g,
                        prev_len_self,
                        &spec,
                        &snd_self,
                    )?;
                    Ok::<_, elektrine_core::CoreError>((p, out, Some(auth)))
                }
                PartyId::A => {
                    let (p, out) = gc_sealed_record_eod_fused_garble(
                        &key_self,
                        &prev_tail5_g,
                        prev_len_self,
                        &spec,
                        &snd_self,
                    )?;
                    Ok((p, out, None))
                }
            }
        })
        .await
        .map_err(|e| format!("GC fused EOD garble join error: {e}"))?
        .map_err(|e| e.to_string())?
    };
    let wire_self = encode_gc_payload(&p_self);
    drop(p_self);
    release_gc_heap_pages();

    let p_peer_raw = ch.send_and_recv_bytes(&wire_self).await?;
    drop(wire_self);
    let p_peer = decode_gc_payload(&p_peer_raw)?;
    drop(p_peer_raw);

    let prev_tail5_e = *prev_tail5_self;
    let tail_ctr_e = tail_ctr_blocks.to_vec();
    let tail_ct_e = tail_ct.to_vec();
    let (eval_out, eval_auth_opt) = {
        let _gc_permit = gc_sem
            .acquire()
            .await
            .map_err(|_| "split-mx GC semaphore closed".to_string())?;
        tokio::task::spawn_blocking(move || {
            let spec = SealedEodFusedSpec {
                session_id: &session_id,
                key_bind_block,
                record_seq,
                has_prev_state,
                need_h,
                j0_block,
                tail_ctr_blocks: &tail_ctr_e,
                tail_ct: &tail_ct_e,
                is_partial_tail,
            };
            match party {
                PartyId::A => {
                    let (out, auth) = gc_sealed_record_eod_fused_eval_auth(
                        &key_self,
                        &prev_tail5_e,
                        prev_len_self,
                        &spec,
                        &p_peer,
                        &rec_self,
                    )?;
                    Ok::<_, elektrine_core::CoreError>((out, Some(auth)))
                }
                PartyId::B => {
                    let out = gc_sealed_record_eod_fused_eval(
                        &key_self,
                        &prev_tail5_e,
                        prev_len_self,
                        &spec,
                        &p_peer,
                        &rec_self,
                    )?;
                    Ok((out, None))
                }
            }
        })
        .await
        .map_err(|e| format!("GC fused EOD eval join error: {e}"))?
        .map_err(|e| e.to_string())?
    };
    release_gc_heap_pages();

    let (out1_self, out2_self, fused_auth) = match party {
        PartyId::A => (
            eval_out,
            garb_out,
            SealedEodFusedAuth::Eval(
                eval_auth_opt.ok_or_else(|| "missing evaluator fused EOD labels".to_string())?,
            ),
        ),
        PartyId::B => (
            garb_out,
            eval_out,
            SealedEodFusedAuth::Garbler(
                garb_auth_opt.ok_or_else(|| "missing garbler fused EOD label pairs".to_string())?,
            ),
        ),
    };

    let d1 = out1_self.to_diff_bytes();
    let d2 = out2_self.to_diff_bytes();
    if d1.len() != d2.len() {
        return Err("fused EOD dual-exec diff length mismatch".to_string());
    }
    let mut diff = Zeroizing::new(Vec::with_capacity(d1.len()));
    for i in 0..d1.len() {
        diff.push(d1[i] ^ d2[i]);
    }
    verify_dual_exec_equality(party, ch, b"sealed_eod_fused", &diff).await?;

    // Authenticate `key_bind_tag` (and `prev_state_tag` when record >= 1) via
    // Exec-1 output wire labels BEFORE running GHASH or revealing EOD bits!
    match &fused_auth {
        SealedEodFusedAuth::Eval(ev_auth) => {
            let kbt_digest = ev_auth
                .kbt
                .compute_open_digest(&session_id, "eod_key_bind_tag_a");
            let mut frame = Vec::with_capacity(if has_prev_state { 96 } else { 48 });
            frame.extend_from_slice(&out1_self.key_bind_tag);
            frame.extend_from_slice(&kbt_digest);
            if let (Some(prev_tag_a), Some(prev_labels)) =
                (out1_self.prev_state_tag, ev_auth.prev_state.as_ref())
            {
                let prev_digest =
                    prev_labels.compute_open_digest(&session_id, "eod_prev_state_tag_a");
                frame.extend_from_slice(&prev_tag_a);
                frame.extend_from_slice(&prev_digest);
            }
            ch.send_bytes(&frame).await?;

            let resp = ch.recv_bytes().await?;
            let expected_resp_len = if has_prev_state { 32 } else { 16 };
            if resp.len() != expected_resp_len {
                return Err("invalid fused EOD tag response from mx-2".to_string());
            }
            let mut kbt_full = [0u8; 16];
            for i in 0..16 {
                kbt_full[i] = out1_self.key_bind_tag[i] ^ resp[i];
            }
            if !bool::from(kbt_full.ct_eq(expected_key_bind_tag)) {
                return Err(
                    "Split-MX fused EOD key-binding tag mismatch: peer key_b diverged".to_string(),
                );
            }
            if let (Some(prev_tag_a), Some(exp_prev)) =
                (out1_self.prev_state_tag, expected_prev_state_tag)
            {
                let mut prev_full = [0u8; 16];
                for i in 0..16 {
                    prev_full[i] = prev_tag_a[i] ^ resp[16 + i];
                }
                if !bool::from(prev_full.ct_eq(exp_prev)) {
                    return Err(
                        "Split-MX fused EOD prev_state_tag mismatch: peer EOD carry state diverged"
                            .to_string(),
                    );
                }
            }
        }
        SealedEodFusedAuth::Garbler(gb_auth) => {
            let expected_frame_len = if has_prev_state { 96 } else { 48 };
            let frame = ch.recv_bytes().await?;
            if frame.len() != expected_frame_len {
                return Err("invalid authenticated fused EOD tag frame from mx-1".to_string());
            }
            let kbt_a: [u8; 16] = frame[0..16].try_into().unwrap();
            let kbt_digest: [u8; 32] = frame[16..48].try_into().unwrap();
            gb_auth.kbt.verify_open_digest(
                &session_id,
                "eod_key_bind_tag_a",
                &kbt_a,
                128,
                &kbt_digest,
            )?;
            let mut kbt_full = [0u8; 16];
            for i in 0..16 {
                kbt_full[i] = kbt_a[i] ^ out1_self.key_bind_tag[i];
            }
            if !bool::from(kbt_full.ct_eq(expected_key_bind_tag)) {
                return Err(
                    "Split-MX fused EOD key-binding tag mismatch: rejecting mutated key_a from mx-1"
                        .to_string(),
                );
            }

            let mut resp = Vec::with_capacity(if has_prev_state { 32 } else { 16 });
            resp.extend_from_slice(&out1_self.key_bind_tag);
            if has_prev_state {
                let prev_a: [u8; 16] = frame[48..64].try_into().unwrap();
                let prev_digest: [u8; 32] = frame[64..96].try_into().unwrap();
                let prev_pairs = gb_auth
                    .prev_state
                    .as_ref()
                    .ok_or_else(|| "missing garbler prev_state_tag label pairs".to_string())?;
                prev_pairs.verify_open_digest(
                    &session_id,
                    "eod_prev_state_tag_a",
                    &prev_a,
                    128,
                    &prev_digest,
                )?;
                let prev_b = out1_self
                    .prev_state_tag
                    .ok_or_else(|| "missing garbler prev_state_tag share".to_string())?;
                let exp_prev = expected_prev_state_tag
                    .ok_or_else(|| "missing expected_prev_state_tag".to_string())?;
                let mut prev_full = [0u8; 16];
                for i in 0..16 {
                    prev_full[i] = prev_a[i] ^ prev_b[i];
                }
                if !bool::from(prev_full.ct_eq(exp_prev)) {
                    return Err(
                        "Split-MX fused EOD prev_state_tag mismatch: rejecting tampered carry state from mx-1"
                            .to_string(),
                    );
                }
                resp.extend_from_slice(&prev_b);
            }
            ch.send_bytes(&resp).await?;
        }
    }

    Ok((out1_self, fused_auth))
}

pub(super) fn decode_fixed_b64<const N: usize>(s: &str) -> Result<[u8; N], String> {
    let raw = BASE64
        .decode(s.as_bytes())
        .map_err(|_| "invalid base64".to_string())?;
    raw.try_into()
        .map_err(|_| format!("expected {N} bytes after base64 decode"))
}

// ----------------------------------------------------------------------------
// Secondary Peer Server (`mx-2`): holds only B-shares
// ----------------------------------------------------------------------------

pub(super) fn load_split_mx_kt_key_from_env() -> Option<KtVerifyingKey> {
    if let Ok(raw_b64) = env::var("SPLIT_MX_KT_PUBKEY_B64") {
        let trimmed = raw_b64.trim();
        if !trimmed.is_empty()
            && let Ok(bytes) = BASE64.decode(trimmed.as_bytes())
            && let Ok(arr) = <[u8; 32]>::try_from(bytes)
            && let Ok(vk) = KtVerifyingKey::from_bytes(&arr)
        {
            return Some(vk);
        }
    }
    if let Ok(raw_hex) = env::var("ELEKTRINE_KT_VERIFY_PUBKEY_HEX") {
        let trimmed = raw_hex.trim();
        if !trimmed.is_empty()
            && let Ok(vk) = parse_kt_verifying_key_hex(trimmed)
        {
            return Some(vk);
        }
    }
    None
}

pub(super) fn load_split_mx_burner_key_from_env() -> Option<Zeroizing<[u8; 64]>> {
    let raw = env::var("ELEKTRINE_BURNER_MASTER_KEY_HEX").ok()?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let bytes = HEXLOWER_PERMISSIVE.decode(trimmed.as_bytes()).ok()?;
    let arr: [u8; 64] = bytes.try_into().ok()?;
    Some(Zeroizing::new(arr))
}

pub(super) fn load_split_mx_allowed_csr_hosts_from_env() -> Vec<String> {
    env::var("SPLIT_MX_ALLOWED_CSR_HOSTS")
        .ok()
        .map(|raw| {
            raw.split(',')
                .map(|s| s.trim().trim_end_matches('.').to_ascii_lowercase())
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default()
}

pub(super) fn allow_unverified_kt_from_env() -> bool {
    env::var("SPLIT_MX_ALLOW_UNVERIFIED_KT")
        .ok()
        .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
        .unwrap_or(false)
}

/// Strictly parses an RFC 8446 TLS 1.3 handshake message buffer, verifying
/// that 1 or more handshake frames `(type: u8, len: u24, body)` consume the
/// exact byte slice with no trailing garbage and match `expected_first_type`.
pub(super) fn validate_tls_handshake_frames(
    buf: &[u8],
    expected_first_type: Option<u8>,
) -> Result<usize, String> {
    if buf.len() < 4 {
        return Err("truncated TLS 1.3 handshake message".to_string());
    }
    let mut pos = 0usize;
    let mut count = 0usize;
    while pos < buf.len() {
        if pos + 4 > buf.len() {
            return Err("truncated TLS 1.3 handshake header".to_string());
        }
        let msg_type = buf[pos];
        if count == 0
            && let Some(exp) = expected_first_type
            && msg_type != exp
        {
            return Err(format!(
                "unexpected TLS 1.3 handshake message type 0x{msg_type:02x}"
            ));
        }
        let body_len = ((buf[pos + 1] as usize) << 16)
            | ((buf[pos + 2] as usize) << 8)
            | (buf[pos + 3] as usize);
        let next = pos
            .checked_add(4)
            .and_then(|v| v.checked_add(body_len))
            .ok_or_else(|| "TLS 1.3 handshake frame length overflow".to_string())?;
        if next > buf.len() {
            return Err("TLS 1.3 handshake frame extends past buffer".to_string());
        }
        pos = next;
        count += 1;
    }
    Ok(count)
}

/// Validates the RFC 8446 TLS 1.3 transcript prefix before `ServerHello`.
/// Accepts either:
/// - Direct handshake: `[ClientHello (0x01)]`
/// - HelloRetryRequest (RFC 8446 Section 4.4.1):
///   `[message_hash (0xfe, 32-byte SHA-256), HelloRetryRequest (0x02, HRR sentinel random), ClientHello2 (0x01)]`
pub(super) fn validate_tls13_transcript_before_server_hello(buf: &[u8]) -> Result<(), String> {
    if buf.len() < 4 {
        return Err("truncated TLS 1.3 transcript before ServerHello".to_string());
    }
    let mut frames: Vec<(u8, &[u8])> = Vec::with_capacity(3);
    let mut pos = 0usize;
    while pos < buf.len() {
        if pos + 4 > buf.len() {
            return Err("truncated TLS 1.3 handshake header".to_string());
        }
        let msg_type = buf[pos];
        let body_len = ((buf[pos + 1] as usize) << 16)
            | ((buf[pos + 2] as usize) << 8)
            | (buf[pos + 3] as usize);
        let next = pos
            .checked_add(4)
            .and_then(|v| v.checked_add(body_len))
            .ok_or_else(|| "TLS 1.3 handshake frame length overflow".to_string())?;
        if next > buf.len() {
            return Err("TLS 1.3 handshake frame extends past buffer".to_string());
        }
        frames.push((msg_type, &buf[pos + 4..next]));
        if frames.len() > 3 {
            return Err("too many handshake frames before ServerHello".to_string());
        }
        pos = next;
    }

    match frames.as_slice() {
        [(0x01, _)] => Ok(()),
        [(0xfe, msg_hash_body), (0x02, hrr_body), (0x01, _)] => {
            if msg_hash_body.len() != 32 {
                return Err("invalid RFC 8446 message_hash length in HRR transcript".to_string());
            }
            if hrr_body.len() < 34 || hrr_body[2..34] != TLS13_HRR_RANDOM {
                return Err("expected HelloRetryRequest random in HRR transcript".to_string());
            }
            Ok(())
        }
        _ => Err("unexpected TLS 1.3 handshake transcript before ServerHello".to_string()),
    }
}

/// RFC 8446 Section 4.1.3 HelloRetryRequest sentinel random.
pub(super) const TLS13_HRR_RANDOM: [u8; 32] = [
    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
    0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
];

/// Parses an RFC 8446 TLS 1.3 `ServerHello` handshake message structurally and
/// verifies:
/// - Exact single handshake frame (`0x02`) with no trailing bytes
/// - `legacy_version == 0x0303`, non-HRR `random`, `cipher_suite == 0x1301`
///   (`TLS_AES_128_GCM_SHA256`), `legacy_compression_method == 0x00`
/// - Non-duplicate extensions containing BOTH `supported_versions (0x002b) == 0x0304`
///   AND `key_share (0x0033)` with `named_group == X25519 (0x001d)` matching
///   `expected_joint_u`.
pub(super) fn parse_and_verify_tls13_server_hello_key_share(
    sh_bytes: &[u8],
    expected_joint_u: &[u8; 32],
) -> Result<(), String> {
    let frames = validate_tls_handshake_frames(sh_bytes, Some(0x02))?;
    if frames != 1 {
        return Err("ServerHello buffer must contain exactly one handshake message".to_string());
    }
    let body = &sh_bytes[4..];
    // legacy_version (2) + random (32) + sid_len (1) + cipher_suite (2) + comp (1) + ext_len (2) = 40 min
    if body.len() < 40 {
        return Err("ServerHello body too short".to_string());
    }
    if body[0..2] != [0x03, 0x03] {
        return Err("ServerHello legacy_version must be 0x0303".to_string());
    }
    if bool::from(body[2..34].ct_eq(&TLS13_HRR_RANDOM)) {
        return Err("HelloRetryRequest random forbidden in SignCertVerify ServerHello".to_string());
    }
    let sid_len = body[34] as usize;
    if sid_len > 32 || body.len() < 35 + sid_len + 5 {
        return Err("ServerHello legacy_session_id_echo length invalid".to_string());
    }
    let cs_pos = 35 + sid_len;
    if body[cs_pos..cs_pos + 2] != [0x13, 0x01] {
        return Err("ServerHello cipher_suite must be TLS_AES_128_GCM_SHA256 (0x1301)".to_string());
    }
    if body[cs_pos + 2] != 0x00 {
        return Err("ServerHello compression method must be 0x00".to_string());
    }
    let ext_total = u16::from_be_bytes([body[cs_pos + 3], body[cs_pos + 4]]) as usize;
    let mut pos = cs_pos + 5;
    if pos + ext_total != body.len() {
        return Err("ServerHello extensions total length mismatch".to_string());
    }

    let mut seen_types: Vec<u16> = Vec::new();
    let mut saw_tls13_version = false;
    let mut saw_matching_key_share = false;
    while pos < body.len() {
        if pos + 4 > body.len() {
            return Err("truncated ServerHello extension header".to_string());
        }
        let ext_type = u16::from_be_bytes([body[pos], body[pos + 1]]);
        let ext_len = u16::from_be_bytes([body[pos + 2], body[pos + 3]]) as usize;
        pos += 4;
        if pos + ext_len > body.len() {
            return Err("truncated ServerHello extension payload".to_string());
        }
        if seen_types.contains(&ext_type) {
            return Err("duplicate extension type in ServerHello".to_string());
        }
        seen_types.push(ext_type);
        let ext_data = &body[pos..pos + ext_len];
        pos += ext_len;

        match ext_type {
            0x002b => {
                if ext_data != [0x03, 0x04] {
                    return Err(
                        "ServerHello supported_versions must be TLS 1.3 (0x0304)".to_string()
                    );
                }
                saw_tls13_version = true;
            }
            0x0033 => {
                if ext_data.len() != 36 || ext_data[0..4] != [0x00, 0x1d, 0x00, 0x20] {
                    return Err("ServerHello key_share must be a 32-byte X25519 entry".to_string());
                }
                if !bool::from(ext_data[4..36].ct_eq(expected_joint_u)) {
                    return Err(
                        "ServerHello key_share does not match joint 2PC X25519 public key"
                            .to_string(),
                    );
                }
                saw_matching_key_share = true;
            }
            _ => {}
        }
    }

    if !saw_tls13_version {
        return Err("ServerHello missing TLS 1.3 supported_versions extension".to_string());
    }
    if !saw_matching_key_share {
        return Err("ServerHello missing matching X25519 key_share extension".to_string());
    }
    Ok(())
}

pub(super) fn validate_tls13_record_aad(aad: &[u8], ct_len: usize) -> Result<(), String> {
    if aad.len() != 5 || aad[0] != 0x17 || aad[1] != 0x03 || aad[2] != 0x03 {
        return Err("invalid TLS 1.3 record AAD header".to_string());
    }
    let declared_len = u16::from_be_bytes([aad[3], aad[4]]) as usize;
    if declared_len != ct_len.saturating_add(16) {
        return Err("TLS 1.3 record AAD length mismatch".to_string());
    }
    Ok(())
}

