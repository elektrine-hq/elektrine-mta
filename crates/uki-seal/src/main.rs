use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use data_encoding::HEXLOWER;
use zeroize::Zeroize;

use uki_seal::sev_snp::derive_hardware_sealing_key;
use uki_seal::vault::{
    VaultDomain, harden_process_memory, seal_directory_with_key_and_domain,
    shred_plaintext_secrets, unseal_to_directory_with_key_and_domain,
    verify_signed_bootstrap_manifest_with_context,
};

fn usage() -> &'static str {
    "Usage:
  uki-seal check-hardware
  uki-seal seal --src-dir <dir> --out <vault_path> [--domain <secrets|caddy-cache|kt-witness-state>] [--bootstrap-pubkey <path> --bootstrap-manifest <path>] [--node-id <id>]
  uki-seal verify-bootstrap --src-dir <dir> --bootstrap-pubkey <path> --bootstrap-manifest <path> [--node-id <id>]
  uki-seal unseal --vault <vault_path> --dest-dir <dir> [--domain <secrets|caddy-cache|kt-witness-state>]
  uki-seal shred --root <mount_dir>"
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
    let mut i = 0;
    while i < args.len() {
        if args[i] == flag {
            let val = args
                .get(i + 1)
                .ok_or_else(|| format!("missing value for {flag}"))?;
            return Ok(PathBuf::from(val));
        }
        i += 1;
    }
    Err(format!("missing required flag {flag}"))
}

fn run() -> Result<(), String> {
    let args: Vec<String> = std::env::args().collect();
    let Some(cmd) = args.get(1).map(String::as_str) else {
        return Err(usage().to_string());
    };
    let rest = &args[2..];

    match cmd {
        "check-hardware" => {
            if !rest.is_empty() {
                return Err(usage().to_string());
            }
            let mut hw = derive_hardware_sealing_key()?;
            let prefix = HEXLOWER.encode(&hw.measurement[0..8]);
            hw.zeroize();
            println!("sev_snp_vault_ready=true measurement_prefix={prefix}");
            Ok(())
        }
        "seal" => {
            let src_dir = take_flag(rest, "--src-dir")?;
            let out_path = take_flag(rest, "--out")?;
            let domain = match take_optional_str_flag(rest, "--domain")? {
                Some(raw) => VaultDomain::parse(&raw)?,
                None => VaultDomain::Secrets,
            };
            let node_id = take_optional_str_flag(rest, "--node-id")?;
            let pubkey = take_optional_flag(rest, "--bootstrap-pubkey")?;
            let manifest = take_optional_flag(rest, "--bootstrap-manifest")?;
            if pubkey.is_some() != manifest.is_some() {
                return Err(
                    "--bootstrap-pubkey and --bootstrap-manifest must be provided together"
                        .to_string(),
                );
            }
            let mut hw = derive_hardware_sealing_key()?;
            if let (Some(pk), Some(mf)) = (pubkey, manifest) {
                let now_unix = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                if let Err(err) = verify_signed_bootstrap_manifest_with_context(
                    &src_dir,
                    &mf,
                    &pk,
                    node_id.as_deref(),
                    Some(&hw.measurement),
                    now_unix,
                ) {
                    hw.zeroize();
                    return Err(err);
                }
            }
            let prefix = HEXLOWER.encode(&hw.measurement[0..8]);
            let res = seal_directory_with_key_and_domain(&src_dir, &out_path, &hw, domain);
            hw.zeroize();
            let count = res?;
            println!(
                "sealed_files={count} domain={} measurement_prefix={prefix}",
                domain.as_str()
            );
            Ok(())
        }
        "verify-bootstrap" => {
            let src_dir = take_flag(rest, "--src-dir")?;
            let pk = take_flag(rest, "--bootstrap-pubkey")?;
            let mf = take_flag(rest, "--bootstrap-manifest")?;
            let node_id = take_optional_str_flag(rest, "--node-id")?;
            let now_unix = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            let count = verify_signed_bootstrap_manifest_with_context(
                &src_dir,
                &mf,
                &pk,
                node_id.as_deref(),
                None,
                now_unix,
            )?;
            println!("verified_bootstrap_files={count}");
            Ok(())
        }
        "unseal" => {
            let vault_path = take_flag(rest, "--vault")?;
            let dest_dir = take_flag(rest, "--dest-dir")?;
            let domain = match take_optional_str_flag(rest, "--domain")? {
                Some(raw) => VaultDomain::parse(&raw)?,
                None => VaultDomain::Secrets,
            };
            let mut hw = derive_hardware_sealing_key()?;
            let prefix = HEXLOWER.encode(&hw.measurement[0..8]);
            let res = unseal_to_directory_with_key_and_domain(&vault_path, &dest_dir, &hw, domain);
            hw.zeroize();
            let count = res?;
            println!(
                "unsealed_files={count} domain={} measurement_prefix={prefix}",
                domain.as_str()
            );
            Ok(())
        }
        "shred" => {
            let root = take_flag(rest, "--root")?;
            let count = shred_plaintext_secrets(&root)?;
            println!("shredded_files={count}");
            Ok(())
        }
        "-h" | "--help" | "help" => {
            println!("{}", usage());
            Ok(())
        }
        other => Err(format!("unknown subcommand: {other}\n{}", usage())),
    }
}

fn main() -> ExitCode {
    harden_process_memory();
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("uki-seal: {err}");
            ExitCode::FAILURE
        }
    }
}
