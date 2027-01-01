use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use data_encoding::HEXLOWER;
use serde::Deserialize;
use sha2::{Digest, Sha512};
use zeroize::{Zeroize, Zeroizing};

use uki_seal::bootstrap::{
    BootstrapSecretBundle, create_signed_bootstrap_envelope, parse_ed25519_signing_key,
    run_bootstrap_listener,
};
use uki_seal::edge_helpers::{acme_dns, export_acme_leaf, export_ech, sync_edge_platform_tls};
use uki_seal::import_network::{render_sanitized_network_units, write_sanitized_network_units};
use uki_seal::import_wireguard::import_wireguard_config;
use uki_seal::node_env::verify_node_env_file;
use uki_seal::node_helpers::{
    build_attestation_json_from_env, build_heartbeat_json_from_env,
    compute_dedicated_node_report_data, compute_node_bootstrap_report_data,
    detect_managed_daemons_mlockall, detect_rlimit_core_zero, fetch_kt_witness_pubkey,
    fetch_monarch_r255_pubkey, fetch_node_state_floor, generate_uuid_v4, post_json_bearer,
    run_node_attested_bootstrap_from_env,
};
use uki_seal::raw_store::{
    RawNetworkUnit, RawNodeMeta, init_raw_store, is_valid_raw_node_id, peek_raw_store_binding_mode,
    probe_raw_store, read_raw_meta, seal_directory_to_raw_store_with_binding,
    unseal_from_raw_store_with_min_seq_and_binding, write_raw_meta, write_seq_file,
};
use uki_seal::sev_snp::{
    SEV_SNP_REPORT_BYTES, derive_hardware_sealing_key, derive_hardware_upgrade_wrap_key,
    fetch_attestation_report_from_dev,
};
use uki_seal::stage_tree::{StageTreeConfig, stage_tree};
use uki_seal::vault::{
    BINDING_SEV_SNP_VCEK_POLICY_MEASUREMENT, BINDING_SEV_SNP_VCEK_POLICY_MEASUREMENT_MONARCH_HALF,
    BINDING_SEV_SNP_VCEK_POLICY_TCB_WRAP, VaultDomain, derive_monarch_split_hardware_sealing_key,
    derive_wrapped_hardware_sealing_key, harden_process_memory, load_monarch_unseal_half_file,
    load_optional_wrap_secret_from_env_file, load_wrap_secret_from_env_file,
};

fn usage() -> &'static str {
    "Usage:
  uki-seal check-hardware
  uki-seal raw-probe --device <dev>
  uki-seal raw-binding --device <dev> [--domain <secrets|caddy-cache|kt-witness-state|node-apps-state|mta-state>]
  uki-seal raw-init --device <dev> [--force]
  uki-seal raw-seal --device <dev> --src-dir <dir> [--domain <secrets|caddy-cache|kt-witness-state|node-apps-state|mta-state>] [--seq-file <path>] [--wrap-key-env <env_file>] [--monarch-half-file <path>]
  uki-seal raw-unseal --device <dev> --dest-dir <dir> [--domain <secrets|caddy-cache|kt-witness-state|node-apps-state|mta-state>] [--min-seq <u64>] [--seq-file <path>] [--wrap-key-env <env_file>] [--monarch-half-file <path>]
  uki-seal hmac-sha256  (reads key from UKI_HMAC_KEY env and message from stdin)
  uki-seal raw-meta-get --device <dev> [--out-network-dir <dir>]
  uki-seal raw-meta-set --device <dev> [--node-id <id>] [--network-dir <dir>]
  uki-seal bootstrap-listen --node-id <id> --bootstrap-pubkey <path> --out-vault <vault_path> --dest-dir <dir> [--listen [::]:8449] [--timeout-secs 300]
  uki-seal bootstrap-encrypt   (reads JSON {signing_key, guest_x25519_pub_b64, node_id, challenge_nonce_hex, expected_measurement, exp, bundle} on stdin)
  uki-seal import-wireguard <wg_conf_path> <network_out_dir> <key_out_dir>
  uki-seal export-ech [--ech-dir <dir>] [--out-dir <dir>]
  uki-seal acme-dns <add|remove> <fqdn> <value> [--env-file <path>]
  uki-seal node-report-data <pub_b64> <hostname> <boot_id> <role_mask_digest>
  uki-seal node-bootstrap-report-data <node_id> <bootstrap_nonce> <x25519_pub_b64>
  uki-seal node-app-report <binding> <out_path>
  uki-seal node-check-mlockall [proc_root]
  uki-seal node-check-rlimit-core [proc_root]
  uki-seal node-uuid
  uki-seal node-build-attestation
  uki-seal node-build-heartbeat
  uki-seal node-attested-bootstrap
  uki-seal node-fetch-kt-pubkey <url>
  uki-seal node-fetch-monarch-pubkey <url>  (reads NODE_HTTP_BEARER_TOKEN env)
  uki-seal node-fetch-state-floor <url> [timeout_secs]  (reads NODE_HTTP_BEARER_TOKEN env)
  uki-seal node-http-post <url> [timeout_secs]  (reads NODE_HTTP_BEARER_TOKEN env)
  uki-seal node-verify-env --input <path> [--require-digest]
  uki-seal stage-tree --src <dir> --dst <dir> [--only-file <name>] [--require-uid <uid>] [--max-depth <n>] [--max-file-bytes <n>] [--max-total-bytes <n>] [--max-files <n>]"
}

fn take_optional_str_flag(args: &[String], flag: &str) -> Result<Option<String>, String> {
    let mut i = 0;
    while i < args.len() {
        if args[i] == flag {
            let val = args
                .get(i + 1)
                .ok_or_else(|| format!("missing value for {flag}"))?;
            return Ok(Some(val.clone()));
        }
        i += 1;
    }
    Ok(None)
}

fn take_optional_flag(args: &[String], flag: &str) -> Result<Option<PathBuf>, String> {
    let mut i = 0;
    while i < args.len() {
        if args[i] == flag {
            let val = args
                .get(i + 1)
                .ok_or_else(|| format!("missing value for {flag}"))?;
            return Ok(Some(PathBuf::from(val)));
        }
        i += 1;
    }
    Ok(None)
}

fn take_flag(args: &[String], flag: &str) -> Result<PathBuf, String> {
    take_optional_flag(args, flag)?.ok_or_else(|| format!("missing required flag {flag}"))
}

fn take_str_flag(args: &[String], flag: &str) -> Result<String, String> {
    take_optional_str_flag(args, flag)?.ok_or_else(|| format!("missing required flag {flag}"))
}

fn load_secret_from_env_or_file(
    env_var: &str,
    file_path: Option<&Path>,
) -> Result<Zeroizing<String>, String> {
    if let Some(path) = file_path {
        let meta = std::fs::symlink_metadata(path)
            .map_err(|e| format!("failed to stat secret file {}: {e}", path.display()))?;
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err(format!(
                "refusing non-regular secret file {}",
                path.display()
            ));
        }
        if meta.len() > 4096 {
            return Err(format!("secret file {} exceeds 4096 bytes", path.display()));
        }
        let raw = Zeroizing::new(
            std::fs::read_to_string(path)
                .map_err(|e| format!("failed to read secret file {}: {e}", path.display()))?,
        );
        let trimmed = raw.trim().to_string();
        if trimmed.is_empty() {
            return Err(format!("secret file {} is empty", path.display()));
        }
        return Ok(Zeroizing::new(trimmed));
    }
    let raw = Zeroizing::new(
        std::env::var(env_var).map_err(|_| format!("missing {env_var} environment variable"))?,
    );
    let trimmed = raw.trim().to_string();
    if trimmed.is_empty() {
        return Err(format!("{env_var} environment variable is empty"));
    }
    Ok(Zeroizing::new(trimmed))
}

fn compute_hmac_sha256_hex(key: &[u8], msg: &[u8]) -> String {
    let mac = elektrine_core::hmac_sha256_slices(key, &[msg]);
    HEXLOWER.encode(&mac)
}

fn compute_node_app_report_data(binding: &str) -> [u8; 64] {
    Sha512::digest(binding.as_bytes()).into()
}

fn write_node_app_report_file(out_path: &Path, report: &[u8]) -> Result<(), String> {
    if report.len() != SEV_SNP_REPORT_BYTES {
        return Err(format!(
            "unexpected SEV-SNP report length {} (expected {SEV_SNP_REPORT_BYTES})",
            report.len()
        ));
    }
    if let Ok(meta) = std::fs::symlink_metadata(out_path) {
        if meta.file_type().is_symlink() {
            return Err(format!(
                "refusing to write SEV-SNP report through symlink {}",
                out_path.display()
            ));
        }
        if !meta.file_type().is_file() {
            return Err(format!(
                "refusing to overwrite non-regular file {}",
                out_path.display()
            ));
        }
    }
    let parent = out_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent).map_err(|e| {
        format!(
            "failed to create report directory {}: {e}",
            parent.display()
        )
    })?;

    let file_name = out_path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| format!("invalid report output path {}", out_path.display()))?;
    let mut rand_suffix = [0u8; 8];
    getrandom::fill(&mut rand_suffix)
        .map_err(|e| format!("failed to generate temporary report filename suffix: {e}"))?;
    let tmp_path = parent.join(format!(
        ".{file_name}.tmp.{}.{}",
        std::process::id(),
        HEXLOWER.encode(&rand_suffix)
    ));

    let write_res: Result<(), String> = (|| {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o444).custom_flags(libc::O_NOFOLLOW);
        }
        let mut file = opts.open(&tmp_path).map_err(|e| {
            format!(
                "failed to create temporary report file {}: {e}",
                tmp_path.display()
            )
        })?;
        file.write_all(report).map_err(|e| {
            format!(
                "failed to write temporary report file {}: {e}",
                tmp_path.display()
            )
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(std::fs::Permissions::from_mode(0o444))
                .map_err(|e| {
                    format!(
                        "failed to set 0444 permissions on {}: {e}",
                        tmp_path.display()
                    )
                })?;
        }
        drop(file);

        if let Ok(meta) = std::fs::symlink_metadata(out_path)
            && (meta.file_type().is_symlink() || !meta.file_type().is_file())
        {
            return Err(format!(
                "refusing to replace symlink or non-regular target {}",
                out_path.display()
            ));
        }

        std::fs::rename(&tmp_path, out_path).map_err(|e| {
            format!(
                "failed to atomically install report at {}: {e}",
                out_path.display()
            )
        })
    })();

    if write_res.is_err() {
        let _ = std::fs::remove_file(&tmp_path);
    }
    write_res
}

#[derive(Deserialize)]
struct BootstrapEncryptInput {
    signing_key: String,
    guest_x25519_pub_b64: String,
    node_id: String,
    challenge_nonce_hex: String,
    expected_measurement: String,
    exp: u64,
    bundle: BootstrapSecretBundle,
}

fn run() -> Result<(), (u8, String)> {
    let args: Vec<String> = std::env::args().collect();
    let Some(cmd) = args.get(1).map(String::as_str) else {
        return Err((1, usage().to_string()));
    };
    let rest = &args[2..];

    let map_err = |e: String| (1u8, e);

    match cmd {
        "check-hardware" => {
            if !rest.is_empty() {
                return Err((1, usage().to_string()));
            }
            let mut hw = derive_hardware_sealing_key().map_err(map_err)?;
            let prefix = HEXLOWER.encode(&hw.measurement[0..8]);
            hw.zeroize();
            println!("sev_snp_vault_ready=true measurement_prefix={prefix}");
            Ok(())
        }
        "raw-probe" => {
            let device = take_flag(rest, "--device").map_err(map_err)?;
            probe_raw_store(&device).map_err(map_err)?;
            println!("raw_vault=ELKRAW01 device={}", device.display());
            Ok(())
        }
        "raw-binding" => {
            let device = take_flag(rest, "--device").map_err(map_err)?;
            let domain = match take_optional_str_flag(rest, "--domain").map_err(map_err)? {
                Some(raw) => VaultDomain::parse(&raw).map_err(map_err)?,
                None => VaultDomain::Secrets,
            };
            let mode = peek_raw_store_binding_mode(&device, domain).map_err(map_err)?;
            let label = match mode {
                BINDING_SEV_SNP_VCEK_POLICY_MEASUREMENT => "vcek-policy-measurement",
                BINDING_SEV_SNP_VCEK_POLICY_TCB_WRAP => "vcek-policy-tcb-wrap",
                BINDING_SEV_SNP_VCEK_POLICY_MEASUREMENT_MONARCH_HALF => {
                    "vcek-policy-measurement-monarch-half"
                }
                other => return Err((1, format!("unsupported vault binding mode {other}"))),
            };
            println!("domain={} binding={label}", domain.as_str());
            Ok(())
        }
        "raw-init" => {
            let device = take_flag(rest, "--device").map_err(map_err)?;
            let force = rest.iter().any(|a| a == "--force");
            init_raw_store(&device, force).map_err(map_err)?;
            println!("raw_vault_initialized=ELKRAW01 device={}", device.display());
            Ok(())
        }
        "raw-seal" => {
            let device = take_flag(rest, "--device").map_err(map_err)?;
            let src_dir = take_flag(rest, "--src-dir").map_err(map_err)?;
            let seq_file = take_optional_flag(rest, "--seq-file").map_err(map_err)?;
            let wrap_key_env = take_optional_flag(rest, "--wrap-key-env").map_err(map_err)?;
            let monarch_half_file =
                take_optional_flag(rest, "--monarch-half-file").map_err(map_err)?;
            let domain = match take_optional_str_flag(rest, "--domain").map_err(map_err)? {
                Some(raw) => VaultDomain::parse(&raw).map_err(map_err)?,
                None => VaultDomain::Secrets,
            };
            let (mut hw, binding_mode, binding_label) = if let Some(ref half_path) =
                monarch_half_file
            {
                let mut base_hw = derive_hardware_sealing_key().map_err(map_err)?;
                let monarch_half = load_monarch_unseal_half_file(half_path).map_err(map_err)?;
                let split_hw = derive_monarch_split_hardware_sealing_key(&base_hw, &monarch_half);
                base_hw.zeroize();
                drop(monarch_half);
                (
                    split_hw.map_err(map_err)?,
                    BINDING_SEV_SNP_VCEK_POLICY_MEASUREMENT_MONARCH_HALF,
                    "vcek-policy-measurement-monarch-half",
                )
            } else if let Some(ref env_path) = wrap_key_env {
                if !domain.allows_upgrade_wrap_binding() {
                    return Err((
                        1,
                        format!(
                            "--wrap-key-env is disallowed for domain '{}' (secrets must remain measurement-bound)",
                            domain.as_str()
                        ),
                    ));
                }
                if let Some(wrap_secret) =
                    load_optional_wrap_secret_from_env_file(env_path, domain).map_err(map_err)?
                {
                    let mut chip_hw = derive_hardware_upgrade_wrap_key().map_err(map_err)?;
                    let wrapped = derive_wrapped_hardware_sealing_key(&chip_hw, &wrap_secret);
                    chip_hw.zeroize();
                    drop(wrap_secret);
                    (
                        wrapped.map_err(map_err)?,
                        BINDING_SEV_SNP_VCEK_POLICY_TCB_WRAP,
                        "vcek-policy-tcb-wrap",
                    )
                } else {
                    // No dedicated wrap key configured: stay strictly bound
                    // to GUEST_FIELD_MEASUREMENT rather than falling back to control-plane tokens.
                    (
                        derive_hardware_sealing_key().map_err(map_err)?,
                        BINDING_SEV_SNP_VCEK_POLICY_MEASUREMENT,
                        "vcek-policy-measurement",
                    )
                }
            } else {
                (
                    derive_hardware_sealing_key().map_err(map_err)?,
                    BINDING_SEV_SNP_VCEK_POLICY_MEASUREMENT,
                    "vcek-policy-measurement",
                )
            };
            let prefix = HEXLOWER.encode(&hw.measurement[0..8]);
            let res = seal_directory_to_raw_store_with_binding(
                &src_dir,
                &device,
                &hw,
                domain,
                binding_mode,
            );
            hw.zeroize();
            let (count, seq) = res.map_err(map_err)?;
            if let Some(ref sf) = seq_file {
                write_seq_file(sf, seq).map_err(map_err)?;
            }
            println!(
                "raw_sealed_files={count} seq={seq} domain={} binding={binding_label} measurement_prefix={prefix}",
                domain.as_str()
            );
            Ok(())
        }
        "raw-unseal" => {
            let device = take_flag(rest, "--device").map_err(map_err)?;
            let dest_dir = take_flag(rest, "--dest-dir").map_err(map_err)?;
            let seq_file = take_optional_flag(rest, "--seq-file").map_err(map_err)?;
            let wrap_key_env = take_optional_flag(rest, "--wrap-key-env").map_err(map_err)?;
            let monarch_half_file =
                take_optional_flag(rest, "--monarch-half-file").map_err(map_err)?;
            let min_seq = match take_optional_str_flag(rest, "--min-seq").map_err(map_err)? {
                Some(raw) => Some(
                    raw.trim()
                        .parse::<u64>()
                        .map_err(|e| (1, format!("invalid --min-seq '{raw}': {e}")))?,
                ),
                None => None,
            };
            let domain = match take_optional_str_flag(rest, "--domain").map_err(map_err)? {
                Some(raw) => VaultDomain::parse(&raw).map_err(map_err)?,
                None => VaultDomain::Secrets,
            };
            let slot_binding = peek_raw_store_binding_mode(&device, domain).map_err(map_err)?;
            if monarch_half_file.is_some()
                && slot_binding != BINDING_SEV_SNP_VCEK_POLICY_MEASUREMENT_MONARCH_HALF
            {
                return Err((
                    1,
                    format!(
                        "refusing raw vault downgrade for domain '{}': --monarch-half-file requires Mode 3 binding, found mode {}",
                        domain.as_str(),
                        slot_binding
                    ),
                ));
            }
            let (mut hw, binding_mode, binding_label) = match slot_binding {
                BINDING_SEV_SNP_VCEK_POLICY_MEASUREMENT => (
                    derive_hardware_sealing_key().map_err(map_err)?,
                    BINDING_SEV_SNP_VCEK_POLICY_MEASUREMENT,
                    "vcek-policy-measurement",
                ),
                BINDING_SEV_SNP_VCEK_POLICY_MEASUREMENT_MONARCH_HALF => {
                    let half_path = monarch_half_file.as_ref().ok_or_else(|| {
                        (
                            1,
                            format!(
                                "raw vault slot for domain '{}' requires Monarch Half 2 (--monarch-half-file)",
                                domain.as_str()
                            ),
                        )
                    })?;
                    let monarch_half = load_monarch_unseal_half_file(half_path).map_err(map_err)?;
                    let mut base_hw = derive_hardware_sealing_key().map_err(map_err)?;
                    let split_hw =
                        derive_monarch_split_hardware_sealing_key(&base_hw, &monarch_half);
                    base_hw.zeroize();
                    drop(monarch_half);
                    (
                        split_hw.map_err(map_err)?,
                        BINDING_SEV_SNP_VCEK_POLICY_MEASUREMENT_MONARCH_HALF,
                        "vcek-policy-measurement-monarch-half",
                    )
                }
                BINDING_SEV_SNP_VCEK_POLICY_TCB_WRAP => {
                    if !domain.allows_upgrade_wrap_binding() {
                        return Err((
                            1,
                            format!(
                                "refusing upgrade-wrap vault binding mode for domain '{}'",
                                domain.as_str()
                            ),
                        ));
                    }
                    let env_path = wrap_key_env.as_ref().ok_or_else(|| {
                        (
                            1,
                            format!(
                                "raw vault slot for domain '{}' uses upgrade-wrap binding and requires --wrap-key-env",
                                domain.as_str()
                            ),
                        )
                    })?;
                    let wrap_secret =
                        load_wrap_secret_from_env_file(env_path, domain).map_err(map_err)?;
                    let mut chip_hw = derive_hardware_upgrade_wrap_key().map_err(map_err)?;
                    let wrapped = derive_wrapped_hardware_sealing_key(&chip_hw, &wrap_secret);
                    chip_hw.zeroize();
                    drop(wrap_secret);
                    (
                        wrapped.map_err(map_err)?,
                        BINDING_SEV_SNP_VCEK_POLICY_TCB_WRAP,
                        "vcek-policy-tcb-wrap",
                    )
                }
                other => {
                    return Err((1, format!("unsupported vault binding mode {other}")));
                }
            };
            let prefix = HEXLOWER.encode(&hw.measurement[0..8]);
            let res = unseal_from_raw_store_with_min_seq_and_binding(
                &device,
                &dest_dir,
                &hw,
                domain,
                min_seq,
                binding_mode,
            );
            hw.zeroize();
            let (count, seq) = res.map_err(map_err)?;
            if let Some(ref sf) = seq_file {
                write_seq_file(sf, seq).map_err(map_err)?;
            }
            println!(
                "raw_unsealed_files={count} seq={seq} domain={} binding={binding_label} measurement_prefix={prefix}",
                domain.as_str()
            );
            Ok(())
        }
        "hmac-sha256" => {
            if !rest.is_empty() {
                return Err((
                    1,
                    "usage: UKI_HMAC_KEY=<key> uki-seal hmac-sha256 < message (keys on CLI argv are disallowed)".to_string(),
                ));
            }
            let key = load_secret_from_env_or_file("UKI_HMAC_KEY", None).map_err(map_err)?;
            const MAX_HMAC_STDIN_BYTES: u64 = 1024 * 1024;
            let mut msg = Zeroizing::new(Vec::new());
            std::io::stdin()
                .take(MAX_HMAC_STDIN_BYTES + 1)
                .read_to_end(&mut msg)
                .map_err(|e| (1, format!("failed to read stdin: {e}")))?;
            if (msg.len() as u64) > MAX_HMAC_STDIN_BYTES {
                return Err((1, "hmac-sha256 stdin exceeds 1 MiB limit".to_string()));
            }
            println!("{}", compute_hmac_sha256_hex(key.as_bytes(), &msg));
            Ok(())
        }
        "raw-meta-get" => {
            let device = take_flag(rest, "--device").map_err(map_err)?;
            let out_net_dir = take_optional_flag(rest, "--out-network-dir").map_err(map_err)?;
            let meta = read_raw_meta(&device).map_err(map_err)?;
            if let Some(dir) = out_net_dir {
                // Always parse & re-render raw block network metadata through import_network
                // because ELKMTA01 is protected only by an unkeyed BLAKE3 checksum.
                let raw_pairs: Vec<(String, String)> = meta
                    .network_units
                    .iter()
                    .map(|u| (u.filename.clone(), u.content.clone()))
                    .collect();
                write_sanitized_network_units(&raw_pairs, &dir).map_err(map_err)?;
            }
            if let Some(nid) = &meta.node_id
                && is_valid_raw_node_id(nid)
            {
                println!("{}", nid.trim());
            }
            Ok(())
        }
        "raw-meta-set" => {
            let device = take_flag(rest, "--device").map_err(map_err)?;
            let node_id = take_optional_str_flag(rest, "--node-id").map_err(map_err)?;
            let net_dir = take_optional_flag(rest, "--network-dir").map_err(map_err)?;
            let mut meta = read_raw_meta(&device).unwrap_or_else(|_| RawNodeMeta::default());
            if let Some(nid) = node_id {
                let clean = nid.trim().to_string();
                if !clean.is_empty() {
                    if !is_valid_raw_node_id(&clean) {
                        return Err((1, format!("invalid node_id: {clean}")));
                    }
                    meta.node_id = Some(clean);
                }
            }
            if let Some(dir) = net_dir
                && let Ok(rd) = std::fs::read_dir(&dir)
            {
                let mut raw_pairs = Vec::new();
                for entry in rd.flatten() {
                    if let Ok(name) = entry.file_name().into_string()
                        && name.starts_with("10-elektrine-disk-")
                        && name.ends_with(".network")
                        && let Ok(content) = std::fs::read_to_string(entry.path())
                    {
                        raw_pairs.push((name, content));
                    }
                }
                raw_pairs.sort_by(|a, b| a.0.cmp(&b.0));
                let sanitized = render_sanitized_network_units(&raw_pairs);
                if !sanitized.is_empty() {
                    meta.network_units = sanitized
                        .into_iter()
                        .map(|(filename, content)| RawNetworkUnit { filename, content })
                        .collect();
                }
            }
            write_raw_meta(&device, &meta).map_err(map_err)?;
            println!("raw_meta_updated=true");
            Ok(())
        }
        "bootstrap-listen" => {
            let node_id = take_str_flag(rest, "--node-id").map_err(map_err)?;
            let pubkey = take_flag(rest, "--bootstrap-pubkey").map_err(map_err)?;
            let out_vault = take_flag(rest, "--out-vault").map_err(map_err)?;
            let dest_dir = take_flag(rest, "--dest-dir").map_err(map_err)?;
            let listen = take_optional_str_flag(rest, "--listen")
                .map_err(map_err)?
                .unwrap_or_else(|| "[::]:8449".to_string());
            let timeout_secs = take_optional_str_flag(rest, "--timeout-secs")
                .map_err(map_err)?
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(300);
            let count = run_bootstrap_listener(
                &node_id,
                &pubkey,
                &out_vault,
                &dest_dir,
                &listen,
                timeout_secs,
            )
            .map_err(map_err)?;
            println!("attested_bootstrap_sealed_files={count}");
            Ok(())
        }
        "bootstrap-encrypt" => {
            let mut raw = Zeroizing::new(String::new());
            std::io::stdin()
                .read_to_string(&mut raw)
                .map_err(|e| (1, format!("failed to read stdin: {e}")))?;
            let inp: BootstrapEncryptInput =
                serde_json::from_str(&raw).map_err(|e| (1, format!("invalid JSON input: {e}")))?;
            let signing_key = parse_ed25519_signing_key(&inp.signing_key).map_err(map_err)?;
            let env = create_signed_bootstrap_envelope(
                &inp.bundle,
                &inp.guest_x25519_pub_b64,
                &inp.node_id,
                &inp.challenge_nonce_hex,
                &inp.expected_measurement,
                inp.exp,
                &signing_key,
            )
            .map_err(map_err)?;
            let json = serde_json::to_string(&env)
                .map_err(|e| (1, format!("failed to serialize envelope: {e}")))?;
            println!("{json}");
            Ok(())
        }
        "import-wireguard" => {
            if rest.len() < 3 {
                return Err((
                    1,
                    "usage: uki-seal import-wireguard <wg_conf_path> <network_out_dir> <key_out_dir>"
                        .to_string(),
                ));
            }
            import_wireguard_config(
                Path::new(&rest[0]),
                Path::new(&rest[1]),
                Path::new(&rest[2]),
            )
            .map_err(map_err)?;
            Ok(())
        }
        "export-ech" => {
            let ech_dir = take_optional_flag(rest, "--ech-dir")
                .map_err(map_err)?
                .unwrap_or_else(|| PathBuf::from("/run/caddy/ech/configs"));
            let out_dir = take_optional_flag(rest, "--out-dir")
                .map_err(map_err)?
                .unwrap_or_else(|| PathBuf::from("/run/elektrine-edge"));
            export_ech(&ech_dir, &out_dir).map_err(map_err)
        }
        "export-acme-leaf" => {
            let src = take_flag(rest, "--src").map_err(map_err)?;
            let out_dir = take_optional_flag(rest, "--out-dir")
                .map_err(map_err)?
                .unwrap_or_else(|| PathBuf::from("/run/elektrine/edge-acme"));
            export_acme_leaf(&src, &out_dir).map_err(map_err)
        }
        "sync-edge-platform-tls" => {
            let cert_dir = take_optional_flag(rest, "--cert-dir")
                .map_err(map_err)?
                .unwrap_or_else(|| PathBuf::from("/run/elektrine-edge/certs"));
            let env_file = take_optional_flag(rest, "--env-file")
                .map_err(map_err)?
                .unwrap_or_else(|| PathBuf::from("/etc/elektrine-edge/env"));
            let out_dir = take_optional_flag(rest, "--out-dir")
                .map_err(map_err)?
                .unwrap_or_else(|| PathBuf::from("/run/elektrine/caddy"));
            let changed =
                sync_edge_platform_tls(&cert_dir, &env_file, &out_dir).map_err(map_err)?;
            println!("changed={changed}");
            Ok(())
        }
        "acme-dns" => {
            let env_file = take_optional_flag(rest, "--env-file")
                .map_err(map_err)?
                .unwrap_or_else(|| {
                    std::env::var("EDGE_ENV_FILE")
                        .map(PathBuf::from)
                        .unwrap_or_else(|_| PathBuf::from("/etc/elektrine-edge/env"))
                });
            let mut pos: Vec<&str> = Vec::new();
            let mut i = 0;
            while i < rest.len() {
                if rest[i] == "--env-file" {
                    i += 2;
                    continue;
                }
                pos.push(rest[i].as_str());
                i += 1;
            }
            if pos.len() < 3 {
                return Err((
                    1,
                    "usage: uki-seal acme-dns <add|remove> <fqdn> <value> [--env-file <path>]"
                        .to_string(),
                ));
            }
            acme_dns(pos[0], pos[1], pos[2], &env_file).map_err(map_err)
        }
        "node-report-data" => {
            if rest.len() < 4 {
                return Err((
                    1,
                    "usage: uki-seal node-report-data <pub_b64> <hostname> <boot_id> <role_mask_digest>"
                        .to_string(),
                ));
            }
            let rd = compute_dedicated_node_report_data(&rest[0], &rest[1], &rest[2], &rest[3]);
            println!("{}", HEXLOWER.encode(&rd));
            Ok(())
        }
        "node-bootstrap-report-data" => {
            if rest.len() < 3 {
                return Err((
                    1,
                    "usage: uki-seal node-bootstrap-report-data <node_id> <bootstrap_nonce> <x25519_pub_b64>"
                        .to_string(),
                ));
            }
            let rd = compute_node_bootstrap_report_data(&rest[0], &rest[1], &rest[2]);
            println!("{}", HEXLOWER.encode(&rd));
            Ok(())
        }
        "node-app-report" => {
            if rest.len() != 2 {
                return Err((
                    1,
                    "usage: uki-seal node-app-report <binding> <out_path>".to_string(),
                ));
            }
            let binding = rest[0].trim();
            if binding.is_empty() {
                return Err((1, "node-app-report binding must not be empty".to_string()));
            }
            let out_path = Path::new(&rest[1]);
            let report_data = compute_node_app_report_data(binding);
            let dev_path = std::env::var("NODE_SEV_GUEST_DEV")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("/dev/sev-guest"));
            let (report, _measurement) =
                fetch_attestation_report_from_dev(&dev_path, &report_data).map_err(map_err)?;
            write_node_app_report_file(out_path, &report).map_err(map_err)?;
            println!(
                "node_app_report_written=true bytes={} path={}",
                report.len(),
                out_path.display()
            );
            Ok(())
        }
        "node-check-mlockall" => {
            let proc_root = rest.first().map(String::as_str).unwrap_or("/proc");
            println!(
                "{}",
                if detect_managed_daemons_mlockall(Path::new(proc_root)) {
                    "true"
                } else {
                    "false"
                }
            );
            Ok(())
        }
        "node-check-rlimit-core" => {
            let proc_root = rest.first().map(String::as_str).unwrap_or("/proc");
            println!("{}", detect_rlimit_core_zero(Path::new(proc_root)));
            Ok(())
        }
        "node-uuid" => {
            println!("{}", generate_uuid_v4().map_err(map_err)?);
            Ok(())
        }
        "node-build-attestation" => {
            let json = build_attestation_json_from_env().map_err(map_err)?;
            println!("{json}");
            Ok(())
        }
        "node-build-heartbeat" => {
            let json = build_heartbeat_json_from_env().map_err(map_err)?;
            println!("{json}");
            Ok(())
        }
        "node-attested-bootstrap" => {
            let env_text = run_node_attested_bootstrap_from_env()?;
            print!("{env_text}");
            Ok(())
        }
        "node-fetch-kt-pubkey" => {
            let url = rest
                .first()
                .ok_or_else(|| (1, "usage: uki-seal node-fetch-kt-pubkey <url>".to_string()))?;
            let pk = fetch_kt_witness_pubkey(url).map_err(map_err)?;
            if !pk.is_empty() {
                println!("{pk}");
            }
            Ok(())
        }
        "node-fetch-monarch-pubkey" => {
            if rest.is_empty() {
                return Err((
                    1,
                    "usage: NODE_HTTP_BEARER_TOKEN=<key> uki-seal node-fetch-monarch-pubkey <url>"
                        .to_string(),
                ));
            }
            if rest.len() > 1 {
                return Err((
                    1,
                    "passing api_key on CLI argv is disallowed; set NODE_HTTP_BEARER_TOKEN env var"
                        .to_string(),
                ));
            }
            let api_key =
                load_secret_from_env_or_file("NODE_HTTP_BEARER_TOKEN", None).map_err(map_err)?;
            let pk = fetch_monarch_r255_pubkey(&rest[0], &api_key).map_err(map_err)?;
            if !pk.is_empty() {
                println!("{pk}");
            }
            Ok(())
        }
        "node-fetch-state-floor" => {
            if rest.is_empty() {
                return Err((
                    1,
                    "usage: NODE_HTTP_BEARER_TOKEN=<token> uki-seal node-fetch-state-floor <url> [timeout_secs]".to_string(),
                ));
            }
            if rest.len() > 2 {
                return Err((
                    1,
                    "passing bearer_token on CLI argv is disallowed; set NODE_HTTP_BEARER_TOKEN env var".to_string(),
                ));
            }
            let timeout = match rest.get(1) {
                Some(raw) => raw.parse::<u64>().map_err(|_| {
                    (
                        1,
                        "passing bearer_token on CLI argv is disallowed; second arg must be timeout_secs and token must be in NODE_HTTP_BEARER_TOKEN env var".to_string(),
                    )
                })?,
                None => 15,
            };
            let bearer =
                load_secret_from_env_or_file("NODE_HTTP_BEARER_TOKEN", None).map_err(map_err)?;
            let floor = fetch_node_state_floor(&rest[0], &bearer, timeout).map_err(map_err)?;
            println!(
                "min_seq={} state_sha256={}",
                floor.min_seq, floor.state_sha256
            );
            Ok(())
        }
        "node-http-post" => {
            if rest.is_empty() {
                return Err((
                    1,
                    "usage: NODE_HTTP_BEARER_TOKEN=<token> uki-seal node-http-post <url> [timeout_secs]".to_string(),
                ));
            }
            if rest.len() > 2 {
                return Err((
                    1,
                    "passing bearer_token on CLI argv is disallowed; set NODE_HTTP_BEARER_TOKEN env var".to_string(),
                ));
            }
            let timeout = match rest.get(1) {
                Some(raw) => raw.parse::<u64>().map_err(|_| {
                    (
                        1,
                        "passing bearer_token on CLI argv is disallowed; second arg must be timeout_secs and token must be in NODE_HTTP_BEARER_TOKEN env var".to_string(),
                    )
                })?,
                None => 20,
            };
            let bearer =
                load_secret_from_env_or_file("NODE_HTTP_BEARER_TOKEN", None).map_err(map_err)?;
            let mut body = Zeroizing::new(Vec::new());
            std::io::stdin()
                .read_to_end(&mut body)
                .map_err(|e| (1, format!("failed to read stdin: {e}")))?;
            post_json_bearer(&rest[0], &bearer, &body, timeout).map_err(map_err)
        }
        "node-verify-env" => {
            let input = take_flag(rest, "--input").map_err(map_err)?;
            let require_digest = rest.iter().any(|a| a == "--require-digest")
                || Path::new("/etc/elektrine-uki-native").exists();
            let verified = verify_node_env_file(&input, require_digest).map_err(map_err)?;
            println!(
                "verified_node_env=true public_id={} roles={} role_mask_digest={}",
                verified.public_id, verified.roles_csv, verified.computed_role_mask_digest
            );
            Ok(())
        }
        "stage-tree" => {
            let src_dir = take_flag(rest, "--src").map_err(map_err)?;
            let dst_dir = take_flag(rest, "--dst").map_err(map_err)?;
            let only_file = take_optional_str_flag(rest, "--only-file").map_err(map_err)?;
            let require_uid = take_optional_str_flag(rest, "--require-uid")
                .map_err(map_err)?
                .map(|v| {
                    v.parse::<u32>()
                        .map_err(|e| (1u8, format!("invalid --require-uid {v}: {e}")))
                })
                .transpose()?;
            let max_depth = take_optional_str_flag(rest, "--max-depth")
                .map_err(map_err)?
                .map(|v| {
                    v.parse::<usize>()
                        .map_err(|e| (1u8, format!("invalid --max-depth {v}: {e}")))
                })
                .transpose()?
                .unwrap_or(8);
            let max_file_bytes = take_optional_str_flag(rest, "--max-file-bytes")
                .map_err(map_err)?
                .map(|v| {
                    v.parse::<u64>()
                        .map_err(|e| (1u8, format!("invalid --max-file-bytes {v}: {e}")))
                })
                .transpose()?
                .unwrap_or(4 * 1024 * 1024);
            let max_total_bytes = take_optional_str_flag(rest, "--max-total-bytes")
                .map_err(map_err)?
                .map(|v| {
                    v.parse::<u64>()
                        .map_err(|e| (1u8, format!("invalid --max-total-bytes {v}: {e}")))
                })
                .transpose()?
                .unwrap_or(32 * 1024 * 1024);
            let max_files = take_optional_str_flag(rest, "--max-files")
                .map_err(map_err)?
                .map(|v| {
                    v.parse::<usize>()
                        .map_err(|e| (1u8, format!("invalid --max-files {v}: {e}")))
                })
                .transpose()?
                .unwrap_or(512);
            let res = stage_tree(&StageTreeConfig {
                src_dir,
                dst_dir,
                only_file,
                require_uid,
                max_depth,
                max_file_bytes,
                max_total_bytes,
                max_files,
            })
            .map_err(map_err)?;
            println!(
                "file_count={} total_bytes={} sha256={}",
                res.file_count, res.total_bytes, res.sha256_hex
            );
            Ok(())
        }
        "-h" | "--help" | "help" => {
            println!("{}", usage());
            Ok(())
        }
        other => Err((1, format!("unknown subcommand: {other}\n{}", usage()))),
    }
}

fn main() -> ExitCode {
    harden_process_memory();
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err((code, err)) => {
            eprintln!("uki-seal: {err}");
            ExitCode::from(code)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hmac_sha256_matches_rfc4231_test_vector_2() {
        let mac = compute_hmac_sha256_hex(b"Jefe", b"what do ya want for nothing?");
        assert_eq!(
            mac,
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    #[test]
    fn h10_node_app_report_data_matches_sha512_and_writes_0444_refusing_symlinks() {
        let binding = "elektrine-arblarg-v1:chat.example.test";
        let expected: [u8; 64] = Sha512::digest(binding.as_bytes()).into();
        assert_eq!(compute_node_app_report_data(binding), expected);

        let dir = std::env::temp_dir().join(format!(
            "uki-seal-node-app-report-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let report_path = dir.join("arblarg.report");
        let report_bytes = vec![0x42u8; SEV_SNP_REPORT_BYTES];

        // Rejects wrong length.
        assert!(write_node_app_report_file(&report_path, &report_bytes[..100]).is_err());

        // Writes exact 1184 bytes with 0444 permissions.
        write_node_app_report_file(&report_path, &report_bytes).unwrap();
        let stored = std::fs::read(&report_path).unwrap();
        assert_eq!(stored, report_bytes);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::symlink_metadata(&report_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o444);
        }

        // Re-staging atomically replaces an existing 0444 regular report file.
        let report_bytes_2 = vec![0x24u8; SEV_SNP_REPORT_BYTES];
        write_node_app_report_file(&report_path, &report_bytes_2).unwrap();
        assert_eq!(std::fs::read(&report_path).unwrap(), report_bytes_2);

        // Refuses symlink destination.
        #[cfg(unix)]
        {
            let target = dir.join("real-target");
            std::fs::write(&target, b"do-not-overwrite").unwrap();
            let link = dir.join("evil.symlink");
            std::os::unix::fs::symlink(&target, &link).unwrap();
            let err = write_node_app_report_file(&link, &report_bytes).unwrap_err();
            assert!(err.contains("symlink"), "unexpected err: {err}");
            assert_eq!(std::fs::read(&target).unwrap(), b"do-not-overwrite");
        }

        let _ = std::fs::remove_dir_all(&dir);
    }
}
