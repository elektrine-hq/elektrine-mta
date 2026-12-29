use std::env;
use std::fs;
use std::io::{self, BufRead, Read, Write};
use std::net::TcpStream;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::Command;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use data_encoding::HEXLOWER;
use elektrine_core::zeroize_with_fence;
use serde_json::{Value as JsonValue, json};
use zeroize::Zeroizing;

use crate::frost::{generate_frost_ceremony, refresh_frost_tokens};
use crate::frost_client::FrostQuorumConfig;
use crate::http::compute_http_hmac_sha256_hex;
use crate::oracle::{
    compute_monarch_r255_rekey_delta, generate_monarch_ceremony, generate_monarch_r255_ceremony,
    reshare_monarch_tokens,
};
use crate::p256_tls::generate_p256_ceremony;
use crate::rsa_dkim::generate_rsa_dkim_ceremony;

const ENV_FILE_PATHS: &[&str] = &[
    "/etc/elektrine-oracle.env",
    "/opt/elektrine-monarch/monarch.env",
    "/opt/elektrine-mta/mta.env",
];
const DEFAULT_LOCAL_HTTP_ADDR: &str = "127.0.0.1:18081";

pub fn maybe_dispatch_cli(args: &[String]) -> Option<Result<(), Box<dyn std::error::Error>>> {
    let sub = args.get(1)?.as_str();
    match sub {
        "keygen" => Some(cmd_keygen(&args[2..])),
        "frost-keygen" => Some(cmd_frost_keygen(&args[2..])),
        "frost-refresh" => Some(cmd_frost_refresh()),
        "frost-unseal" => Some(cmd_frost_unseal(&args[2..])),
        "frost-seal" => Some(cmd_frost_seal(&args[2..])),
        "frost-sign" => Some(cmd_frost_sign(&args[2..])),
        "p256-keygen" => Some(cmd_p256_keygen(&args[2..])),
        "rsa-dkim-keygen" => Some(cmd_rsa_dkim_keygen(&args[2..])),
        "reshare" => Some(cmd_reshare(&args[2..])),
        "rekey-delta" => Some(cmd_rekey_delta(&args[2..])),
        "init" | "install" => Some(cmd_init()),
        "unseal" => Some(cmd_unseal(&args[2..])),
        "retire-previous" => Some(cmd_retire_previous()),
        "seal" => Some(cmd_seal()),
        "heartbeat" => Some(cmd_heartbeat(&args[2..])),
        "status" => Some(cmd_status()),
        "help" | "--help" | "-h" => {
            print_usage();
            Some(Ok(()))
        }
        _ => None,
    }
}

fn print_usage() {
    println!(
        "Monarch RAM Key-Share Node CLI\n\n\
         Commands:\n  \
           monarch keygen [--v2] [threshold nodes]        Generate app server env + node unseal tokens (default: 2 2; --v2 emits compact Ristretto255 mk2t tokens)\n  \
           monarch frost-keygen <key_id> [t n]            Generate RFC 9591 FROST Ed25519 threshold key ceremony (default: 2 3, e.g. edge_cp, kt_log, dnssec, dkim)\n  \
           monarch frost-refresh                          Proactively refresh all mf1 FROST shares (same group pubkey, invalidates any prior single-box share)\n  \
           monarch frost-unseal [--refresh]               Load an mf1:... FROST share into locked RAM\n  \
           monarch frost-seal [key_id]                    Wipe one or all FROST key shares + ephemeral nonces from RAM\n  \
           monarch frost-sign <key_id> <file> [--out f]   Threshold-sign a file (e.g. frontend-manifest.json) via 2-of-3 Monarch FROST quorum\n  \
           monarch p256-keygen <key_id> [t n]             Generate threshold ECDSA P-256 shares (default: 2 3, e.g. tls_p256, origin_seal, dnssec_*, acme_*)\n  \
           monarch rsa-dkim-keygen <key_id> [n]           Generate 2-of-N additive-pair threshold RSA-2048 DKIM shares (default: 3)\n  \
           monarch reshare <new_t> <new_n> [--from-shamir]  Re-split existing shares into fresh shares for the SAME root key (e.g. 2-of-2 -> 2-of-3)\n  \
           monarch rekey-delta [--old-shamir] [--new-shamir] Compute instant zero-plaintext Ristretto255 rotation delta Δ between old and new token quorums\n  \
           sudo monarch init                              One-time Linux node setup (disables swap, installs systemd unit, boots sealed)\n  \
           monarch unseal [--rotate | --previous]         Load share into locked RAM (--rotate demotes active -> previous; --previous loads retiring key)\n  \
           monarch retire-previous                        Wipe retiring previous key share from RAM after rotation migration completes\n  \
           monarch seal                                   Wipe all key shares from RAM immediately without powering off\n  \
           monarch heartbeat [ttl_secs]                   Renew the node's dead-man's switch timer over loopback\n  \
           monarch status                                 Show whether this node is SEALED or UNSEALED (active + previous + R255 slots)"
    );
}

fn cmd_p256_keygen(rest: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let key_id = rest
        .first()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .unwrap_or("tls_p256");
    let threshold: u16 = rest.get(1).and_then(|s| s.parse().ok()).unwrap_or(2);
    let max_signers: u16 = rest.get(2).and_then(|s| s.parse().ok()).unwrap_or(3);
    let out = generate_p256_ceremony(key_id, threshold, max_signers)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    println!(
        "# Monarch {}-of-{} Threshold ECDSA P-256 ceremony ({})",
        out.threshold, out.max_signers, out.key_id
    );
    println!("GROUP_PUBKEY_HEX={}", out.group_pubkey_hex);
    println!("SPKI_SHA256_HEX={}", out.spki_sha256_hex);
    for (nid, tok) in &out.node_tokens {
        println!("# Node {nid}");
        println!("{}", tok.as_str());
    }
    Ok(())
}

fn cmd_rsa_dkim_keygen(rest: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let key_id = rest
        .first()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .unwrap_or("dkim_rsa_elektrine_com");
    let max_signers: u16 = rest.get(1).and_then(|s| s.parse().ok()).unwrap_or(3);
    let out = generate_rsa_dkim_ceremony(key_id, max_signers)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    println!(
        "# Monarch 2-of-{} Threshold RSA-2048 DKIM ceremony ({})",
        max_signers, out.key_id
    );
    println!("DKIM_DNS_TXT={}", out.dkim_dns_txt);
    println!("SPKI_SHA256_HEX={}", out.spki_sha256_hex);
    println!("MODULUS_B64={}", out.modulus_b64);
    for (nid, tok) in &out.tokens {
        println!("# Node {nid}");
        println!("{}", tok.as_str());
    }
    Ok(())
}

fn cmd_keygen(rest: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let mut v2_r255 = false;
    let mut positional: Vec<&str> = Vec::new();
    for arg in rest {
        match arg.as_str() {
            "--v2" | "--r255" => v2_r255 = true,
            other if other.starts_with('-') => {
                return Err(format!("unknown keygen flag: {other}").into());
            }
            other => positional.push(other),
        }
    }

    let (threshold, nodes) = match positional.as_slice() {
        [] => (2u16, 2u16),
        [n_str] => {
            let n: u16 = n_str.parse()?;
            (n, n)
        }
        [t_str, n_str, ..] => (t_str.parse()?, n_str.parse()?),
    };

    let url_placeholders: Vec<String> = (1..=nodes)
        .map(|n| format!("http://<NODE_{n}_MESH_IP>:18081"))
        .collect();
    let node_ids: Vec<String> = (1..=nodes).map(|i| i.to_string()).collect();

    if v2_r255 {
        let ceremony = generate_monarch_r255_ceremony(nodes, threshold)?;
        let r255_pubkeys: Vec<String> = ceremony
            .r255_pubkeys
            .iter()
            .map(|(nid, pk)| format!("{nid}:{pk}"))
            .collect();
        println!(
            "=== 1. Paste into app server .env.production (Monarch v2 Updatable Ristretto255) ===\n\
             BLIND_HALF_A_SECRET={}\n\
             MONARCH_ORACLE_API_KEY={}\n\
             MONARCH_ORACLE_URLS={}\n\
             MONARCH_ORACLE_NODE_IDS={}\n\
             MONARCH_ORACLE_THRESHOLD={}\n\
             MONARCH_ORACLE_R255_PUBKEYS={}\n",
            *ceremony.half_a_secret_hex,
            *ceremony.oracle_api_key_hex,
            url_placeholders.join(","),
            node_ids.join(","),
            ceremony.threshold,
            r255_pubkeys.join(",")
        );
        println!(
            "=== 2. Save in your password manager (never in mta.env or on disk) ===\n\
             Mode: {}-of-{} (Ristretto255 mk2t)\n",
            ceremony.threshold, ceremony.nodes
        );
        for (nid, tok) in &ceremony.node_tokens {
            println!("Node {nid} unseal token:\n  {}\n", **tok);
        }
        return Ok(());
    }

    let ceremony = generate_monarch_ceremony(nodes, threshold)?;
    let v1_pubkeys: Vec<String> = ceremony
        .v1_pubkeys
        .iter()
        .map(|(nid, pk)| format!("{nid}:{pk}"))
        .collect();
    let r255_pubkeys: Vec<String> = ceremony
        .r255_pubkeys
        .iter()
        .map(|(nid, pk)| format!("{nid}:{pk}"))
        .collect();

    println!(
        "=== 1. Paste into app server .env.production ===\n\
         BLIND_HALF_A_SECRET={}\n\
         MONARCH_ORACLE_API_KEY={}\n\
         MONARCH_ORACLE_URLS={}\n\
         MONARCH_ORACLE_NODE_IDS={}\n\
         MONARCH_ORACLE_THRESHOLD={}\n\
         MONARCH_ORACLE_PUBKEYS={}",
        *ceremony.half_a_secret_hex,
        *ceremony.oracle_api_key_hex,
        url_placeholders.join(","),
        node_ids.join(","),
        ceremony.threshold,
        v1_pubkeys.join(",")
    );
    if !r255_pubkeys.is_empty() {
        println!("MONARCH_ORACLE_R255_PUBKEYS={}", r255_pubkeys.join(","));
    }
    println!();

    println!(
        "=== 2. Save in your password manager (never in mta.env or on disk) ===\n\
         Mode: {}-of-{}\n",
        ceremony.threshold, ceremony.nodes
    );

    for (nid, tok) in &ceremony.node_tokens {
        println!("Node {nid} unseal token:\n  {}\n", **tok);
    }

    println!(
        "=== 3. On each remote node ===\n  \
           sudo ./monarch init   # once (paste MONARCH_ORACLE_API_KEY when asked)\n  \
           sudo monarch unseal   # after boot (paste node unseal token)"
    );

    Ok(())
}

fn cmd_reshare(rest: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let mut positional: Vec<&str> = Vec::new();
    let mut explicit_shamir: Option<bool> = None;
    for arg in rest {
        match arg.as_str() {
            "--from-shamir" => explicit_shamir = Some(true),
            "--from-additive" => explicit_shamir = Some(false),
            other if other.starts_with('-') => {
                return Err(format!("unknown reshare flag: {other}").into());
            }
            other => positional.push(other),
        }
    }

    let (new_threshold, new_nodes) = match positional.as_slice() {
        [t_str, n_str] => (t_str.parse::<u16>()?, n_str.parse::<u16>()?),
        _ => {
            return Err(
                "usage: monarch reshare <new_threshold> <new_nodes> [--from-shamir | --from-additive]"
                    .into(),
            );
        }
    };

    let count_str = prompt_line("How many existing node tokens are you entering? [2]: ")?;
    let existing_count: usize = if count_str.is_empty() {
        2
    } else {
        count_str.parse()?
    };
    if existing_count == 0 || existing_count > 16 {
        return Err("existing token count must be between 1 and 16".into());
    }

    let mut tokens: Vec<Zeroizing<String>> = Vec::with_capacity(existing_count);
    for idx in 1..=existing_count {
        let mut raw = prompt_hidden(&format!("Paste existing token #{idx} (hidden): "))?;
        let trimmed = raw.trim().to_string();
        zeroize_with_fence(&mut *raw);
        if trimmed.is_empty() {
            for t in &mut tokens {
                zeroize_with_fence(&mut **t);
            }
            return Err(format!("token #{idx} was empty").into());
        }
        tokens.push(Zeroizing::new(trimmed));
    }

    let existing_is_shamir = match explicit_shamir {
        Some(v) => v,
        None => {
            if tokens.iter().all(|t| t.starts_with("mk1s:")) {
                false
            } else {
                let ans = prompt_line(
                    "Were these tokens from a Shamir threshold ceremony (t < n, e.g. 2-of-3)? [y/N]: ",
                )?;
                matches!(ans.to_ascii_lowercase().as_str(), "y" | "yes")
            }
        }
    };

    let refs: Vec<&str> = tokens.iter().map(|t| t.as_str()).collect();
    let res = reshare_monarch_tokens(&refs, existing_is_shamir, new_threshold, new_nodes);
    for t in &mut tokens {
        zeroize_with_fence(&mut **t);
    }
    let output = res?;

    println!(
        "=== Reshared Monarch Node Tokens ({}-of-{}, SAME root VOPRF key & alias_siv_key) ===\n\
         No database migration or BLIND_HALF_A_SECRET change required.\n\
         Update MONARCH_ORACLE_URLS, MONARCH_ORACLE_NODE_IDS, and MONARCH_ORACLE_THRESHOLD if node count changed.\n",
        output.threshold, output.nodes
    );
    if !output.v1_pubkeys.is_empty() {
        let pks: Vec<String> = output
            .v1_pubkeys
            .iter()
            .map(|(nid, pk)| format!("{nid}:{pk}"))
            .collect();
        println!("MONARCH_ORACLE_PUBKEYS={}\n", pks.join(","));
    }
    if !output.r255_pubkeys.is_empty() {
        let pks: Vec<String> = output
            .r255_pubkeys
            .iter()
            .map(|(nid, pk)| format!("{nid}:{pk}"))
            .collect();
        println!("MONARCH_ORACLE_R255_PUBKEYS={}\n", pks.join(","));
    }
    for (nid, tok) in &output.node_tokens {
        println!("Node {nid} fresh unseal token:\n  {}\n", **tok);
    }
    Ok(())
}

fn cmd_rekey_delta(rest: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let mut old_shamir = false;
    let mut new_shamir = false;
    for arg in rest {
        match arg.as_str() {
            "--old-shamir" => old_shamir = true,
            "--new-shamir" => new_shamir = true,
            other => return Err(format!("unknown rekey-delta flag: {other}").into()),
        }
    }

    let read_token_group =
        |label: &str| -> Result<Vec<Zeroizing<String>>, Box<dyn std::error::Error>> {
            let count_str = prompt_line(&format!("How many {label} node tokens? [2]: "))?;
            let count: usize = if count_str.is_empty() {
                2
            } else {
                count_str.parse()?
            };
            if count == 0 || count > 16 {
                return Err("token count must be between 1 and 16".into());
            }
            let mut toks: Vec<Zeroizing<String>> = Vec::with_capacity(count);
            for idx in 1..=count {
                let mut raw = prompt_hidden(&format!("Paste {label} token #{idx} (hidden): "))?;
                let trimmed = raw.trim().to_string();
                zeroize_with_fence(&mut *raw);
                if trimmed.is_empty() {
                    for t in &mut toks {
                        zeroize_with_fence(&mut **t);
                    }
                    return Err(format!("{label} token #{idx} was empty").into());
                }
                toks.push(Zeroizing::new(trimmed));
            }
            Ok(toks)
        };

    let mut old_tokens = read_token_group("OLD")?;
    let mut new_tokens = match read_token_group("NEW") {
        Ok(t) => t,
        Err(e) => {
            for t in &mut old_tokens {
                zeroize_with_fence(&mut **t);
            }
            return Err(e);
        }
    };

    let old_refs: Vec<&str> = old_tokens.iter().map(|t| t.as_str()).collect();
    let new_refs: Vec<&str> = new_tokens.iter().map(|t| t.as_str()).collect();
    let res = compute_monarch_r255_rekey_delta(&old_refs, old_shamir, &new_refs, new_shamir);
    for t in &mut old_tokens {
        zeroize_with_fence(&mut **t);
    }
    for t in &mut new_tokens {
        zeroize_with_fence(&mut **t);
    }
    let delta_hex = res?;

    println!(
        "=== Updatable Ristretto255 Instant Bulk Re-Key Delta ===\n\
         Run on elektrine_app (one atomic Postgres transaction, zero plaintext needed):\n  \
         Elektrine.Monarch.bulk_rekey_ristretto!(oracle_delta_hex: \"{}\")\n",
        *delta_hex
    );
    Ok(())
}

fn cmd_init() -> Result<(), Box<dyn std::error::Error>> {
    // SAFETY: `geteuid` has no preconditions or side effects.
    if unsafe { libc::geteuid() } != 0 {
        return Err("run with sudo: sudo ./monarch init".into());
    }

    let exe = env::current_exe()?;
    let target = Path::new("/usr/local/bin/monarch");
    if exe != target {
        let tmp_target = Path::new("/usr/local/bin/.monarch.new");
        fs::copy(&exe, tmp_target)?;
        fs::set_permissions(tmp_target, fs::Permissions::from_mode(0o755))?;
        fs::rename(tmp_target, target)?;
        println!("[ok] Installed /usr/local/bin/monarch");
    }

    crate::ram::disable_swap_and_verify()
        .map_err(|e| io::Error::other(format!("refusing init: {e}")))?;
    if let Ok(fstab) = fs::read_to_string("/etc/fstab") {
        let mut changed = false;
        let updated: Vec<String> = fstab
            .lines()
            .map(|line| {
                let trimmed = line.trim_start();
                if !trimmed.starts_with('#')
                    && trimmed
                        .split_whitespace()
                        .nth(2)
                        .is_some_and(|fs_type| fs_type == "swap")
                {
                    changed = true;
                    format!("# {line}")
                } else {
                    line.to_string()
                }
            })
            .collect();
        if changed {
            fs::write("/etc/fstab", updated.join("\n") + "\n")?;
        }
    }
    println!("[ok] Swap disabled");

    let detected_mesh = detect_mesh_ipv4();
    let mesh_prompt = match &detected_mesh {
        Some(ip) => format!("Mesh/VPN bind IP [{ip}]: "),
        None => "Mesh/VPN bind IP (100.x.x.x, or leave blank for 127.0.0.1 only): ".to_string(),
    };
    let entered_mesh = prompt_line(&mesh_prompt)?;
    let nb_ip = if entered_mesh.is_empty() {
        detected_mesh.unwrap_or_default()
    } else {
        entered_mesh
    };

    let existing_key = find_configured_api_key();
    let key_prompt = if existing_key.is_some() {
        "MONARCH_ORACLE_API_KEY [press Enter to keep existing]: "
    } else {
        "MONARCH_ORACLE_API_KEY (from 'monarch keygen'): "
    };
    let mut entered_key = prompt_hidden(key_prompt)?;
    let api_key = if entered_key.trim().is_empty() {
        existing_key.ok_or("MONARCH_ORACLE_API_KEY is required")?
    } else {
        let k = Zeroizing::new(entered_key.trim().to_string());
        zeroize_with_fence(&mut *entered_key);
        k
    };

    let listen = if nb_ip.is_empty() || nb_ip == "127.0.0.1" {
        DEFAULT_LOCAL_HTTP_ADDR.to_string()
    } else {
        format!("{DEFAULT_LOCAL_HTTP_ADDR},{nb_ip}:18081")
    };

    let env_contents = Zeroizing::new(format!(
        "ELEKTRINE_ORACLE_ONLY=1\n\
         ELEKTRINE_HTTP_API_LISTEN={listen}\n\
         MONARCH_ORACLE_API_KEY={}\n",
        *api_key
    ));
    write_secret_file_0600(
        Path::new("/etc/elektrine-oracle.env"),
        env_contents.as_bytes(),
    )?;
    println!("[ok] Wrote /etc/elektrine-oracle.env (0600, zero share on disk)");

    let unit = "\
[Unit]
Description=Elektrine Monarch RAM Key-Share Node
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
DynamicUser=yes
EnvironmentFile=/etc/elektrine-oracle.env
ExecStart=/usr/local/bin/monarch daemon
AmbientCapabilities=CAP_IPC_LOCK
CapabilityBoundingSet=CAP_IPC_LOCK
LimitCORE=0
LimitMEMLOCK=infinity
NoNewPrivileges=true
ProtectSystem=strict
PrivateTmp=true
Restart=always
RestartSec=2

[Install]
WantedBy=multi-user.target
";
    fs::write("/etc/systemd/system/elektrine-oracle.service", unit)?;
    let _ = Command::new("systemctl").arg("daemon-reload").status();
    let status = Command::new("systemctl")
        .args(["enable", "--now", "elektrine-oracle.service"])
        .status()?;
    if !status.success() {
        return Err("systemctl enable --now elektrine-oracle.service failed".into());
    }

    println!("[ok] Service started (currently SEALED in RAM).\n\nNext step: run `monarch unseal`");
    Ok(())
}

fn cmd_unseal(rest: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let mut rotate = false;
    let mut previous = false;
    for arg in rest {
        match arg.as_str() {
            "--rotate" => rotate = true,
            "--previous" => previous = true,
            other => return Err(format!("unknown unseal flag: {other}").into()),
        }
    }
    if rotate && previous {
        return Err("cannot combine --rotate and --previous".into());
    }

    let api_key = find_configured_control_api_key().ok_or(
        "Could not find MONARCH_ADMIN_API_KEY or MONARCH_ORACLE_API_KEY in env, /etc/elektrine-oracle.env, /opt/elektrine-monarch/monarch.env, or /opt/elektrine-mta/mta.env (try running with sudo if permissions are 0600)",
    )?;

    let prompt = if previous {
        "Paste retiring PREVIOUS node unseal token (hidden): "
    } else if rotate {
        "Paste NEW active node unseal token (current active will move to previous, hidden): "
    } else {
        "Paste node unseal token (hidden): "
    };
    let mut secret = prompt_hidden(prompt)?;
    let trimmed = secret.trim();
    if trimmed.is_empty() {
        zeroize_with_fence(&mut *secret);
        return Err("empty unseal input".into());
    }

    let field_name = if trimmed.starts_with("mk1s:")
        || trimmed.starts_with("mk1t:")
        || trimmed.starts_with("mk2t:")
        || trimmed.starts_with("mk2h:")
    {
        "share_token"
    } else {
        "blind_half_b"
    };
    let extra_fields = if previous {
        Some(",\"role\":\"previous\"")
    } else if rotate {
        Some(",\"promote_current_to_previous\":true")
    } else {
        None
    };
    let mut body_str = build_zeroizing_unseal_json_with_extra(field_name, trimmed, extra_fields);
    zeroize_with_fence(&mut *secret);

    let req_res = loopback_http_request(
        "POST",
        "/api/v1/blind/unseal",
        &api_key,
        Some(body_str.as_bytes()),
    );
    zeroize_with_fence(&mut *body_str);
    let (status, resp_body) = req_res?;

    let parsed: JsonValue = serde_json::from_str(&resp_body).unwrap_or_else(|_| json!({}));
    if status == 200 {
        let nid = parsed.get("node_id").and_then(|v| v.as_u64()).unwrap_or(1);
        let canary = parsed
            .get("canary")
            .and_then(|v| v.as_str())
            .unwrap_or("ok");
        if previous {
            println!("Loaded PREVIOUS retiring share on node {nid} in RAM (canary: {canary})");
        } else if rotate {
            let prev_canary = parsed
                .get("previous_canary")
                .and_then(|v| v.as_str())
                .unwrap_or("none");
            println!(
                "Rotated node {nid} in RAM (new active canary: {canary}, previous canary: {prev_canary})"
            );
        } else {
            println!("Unsealed node {nid} in RAM (canary: {canary})");
        }
        Ok(())
    } else {
        let err = parsed
            .get("error")
            .and_then(|v| v.as_str())
            .unwrap_or(&resp_body);
        Err(format!("unseal failed (HTTP {status}): {err}").into())
    }
}

fn cmd_retire_previous() -> Result<(), Box<dyn std::error::Error>> {
    let api_key = find_configured_control_api_key().ok_or(
        "Could not find MONARCH_ADMIN_API_KEY or MONARCH_ORACLE_API_KEY (try `sudo monarch retire-previous` if /etc/elektrine-oracle.env is 0600)",
    )?;
    let (status, resp_body) = loopback_http_request(
        "POST",
        "/api/v1/blind/retire-previous",
        &api_key,
        Some(b"{}"),
    )?;
    if status == 200 {
        println!("Retired previous key share. Wiped from RAM; active share unchanged.");
        Ok(())
    } else {
        Err(format!("retire-previous failed (HTTP {status}): {resp_body}").into())
    }
}

fn cmd_seal() -> Result<(), Box<dyn std::error::Error>> {
    let api_key = find_configured_control_api_key().ok_or(
        "Could not find MONARCH_ADMIN_API_KEY or MONARCH_ORACLE_API_KEY (try `sudo monarch seal` if /etc/elektrine-oracle.env is 0600)",
    )?;
    let (status, resp_body) =
        loopback_http_request("POST", "/api/v1/blind/seal", &api_key, Some(b"{}"))?;
    if status == 200 {
        println!("Sealed. Key share wiped from RAM.");
        Ok(())
    } else {
        Err(format!("seal failed (HTTP {status}): {resp_body}").into())
    }
}

fn cmd_heartbeat(rest: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let api_key = find_configured_control_api_key().ok_or(
        "Could not find MONARCH_ADMIN_API_KEY or MONARCH_ORACLE_API_KEY (try `sudo monarch heartbeat`)",
    )?;
    let body = match rest.first().and_then(|s| s.parse::<u64>().ok()) {
        Some(ttl) => json!({ "ttl_secs": ttl }).to_string(),
        None => "{}".to_string(),
    };
    let (status, resp_body) = loopback_http_request(
        "POST",
        "/api/v1/blind/heartbeat",
        &api_key,
        Some(body.as_bytes()),
    )?;
    if status == 200 {
        let parsed: JsonValue = serde_json::from_str(&resp_body).unwrap_or(json!({}));
        let rem = parsed
            .get("deadman_remaining_secs")
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        println!("Dead-man's switch renewed ({rem}s remaining).");
        Ok(())
    } else {
        Err(format!("heartbeat failed (HTTP {status}): {resp_body}").into())
    }
}

fn cmd_status() -> Result<(), Box<dyn std::error::Error>> {
    let api_key = find_configured_control_api_key().ok_or(
        "Could not find MONARCH_ADMIN_API_KEY or MONARCH_ORACLE_API_KEY (try `sudo monarch status` if /etc/elektrine-oracle.env is 0600)",
    )?;
    let (status, resp_body) = loopback_http_request("GET", "/status", &api_key, None)?;
    if status != 200 {
        return Err(format!("status failed (HTTP {status}): {resp_body}").into());
    }
    let parsed: JsonValue = serde_json::from_str(&resp_body)?;
    if parsed.get("monarch_enabled").and_then(|v| v.as_bool()) == Some(true) {
        let nid = parsed
            .get("monarch_node_id")
            .and_then(|v| v.as_u64())
            .unwrap_or(1);
        let canary = parsed
            .get("monarch_canary")
            .and_then(|v| v.as_str())
            .unwrap_or("-");
        if let Some(r255_canary) = parsed.get("monarch_r255_canary").and_then(|v| v.as_str()) {
            println!("UNSEALED (node {nid}, canary: {canary}, r255_canary: {r255_canary})");
        } else {
            println!("UNSEALED (node {nid}, canary: {canary})");
        }
    } else {
        println!("SEALED (waiting for `monarch unseal`)");
    }
    if parsed
        .get("monarch_previous_enabled")
        .and_then(|v| v.as_bool())
        == Some(true)
    {
        let prev_nid = parsed
            .get("monarch_previous_node_id")
            .and_then(|v| v.as_u64())
            .unwrap_or(1);
        let prev_canary = parsed
            .get("monarch_previous_canary")
            .and_then(|v| v.as_str())
            .unwrap_or("-");
        println!("PREVIOUS SLOT LOADED (node {prev_nid}, canary: {prev_canary})");
    }
    if let Some(frost_ids) = parsed.get("frost_key_ids").and_then(|v| v.as_array()) {
        let names: Vec<&str> = frost_ids.iter().filter_map(|v| v.as_str()).collect();
        if !names.is_empty() {
            println!("FROST KEYS UNSEALED: {}", names.join(", "));
        }
    }
    if let Some(reason) = parsed
        .get("monarch_auto_seal_reason")
        .and_then(|v| v.as_str())
    {
        println!("AUTO-SEALED: reason={reason}");
    }
    if parsed.get("deadman_enabled").and_then(|v| v.as_bool()) == Some(true) {
        let rem = parsed
            .get("deadman_remaining_secs")
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        println!("DEAD-MAN SWITCH: {rem}s remaining");
    }
    Ok(())
}

fn cmd_frost_keygen(rest: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let key_id = rest
        .first()
        .map(String::as_str)
        .ok_or("usage: monarch frost-keygen <key_id> [threshold nodes] (e.g. edge_cp 2 3)")?;
    let (threshold, nodes) = match rest.get(1..) {
        Some([t_str, n_str, ..]) => (t_str.parse::<u16>()?, n_str.parse::<u16>()?),
        Some([n_str]) => {
            let n = n_str.parse::<u16>()?;
            (n, n)
        }
        _ => (2u16, 3u16),
    };

    let ceremony = generate_frost_ceremony(key_id, threshold, nodes)?;
    let vs_csv = ceremony
        .verifying_shares
        .iter()
        .map(|(nid, hex_pk)| format!("{nid}:{hex_pk}"))
        .collect::<Vec<_>>()
        .join(",");

    println!("=== Monarch FROST(Ed25519, SHA-512) Ceremony ({threshold}-of-{nodes}) ===");
    println!("Key ID:       {}", ceremony.key_id);
    println!("Group Pubkey: {}", ceremony.group_pubkey_hex);
    println!();
    println!("Coordinator pinning env:");
    println!(
        "MONARCH_FROST_{}_GROUP_PUBKEY={}",
        ceremony.key_id.to_ascii_uppercase(),
        ceremony.group_pubkey_hex
    );
    println!(
        "MONARCH_FROST_{}_VERIFYING_SHARES={}",
        ceremony.key_id.to_ascii_uppercase(),
        vs_csv
    );
    println!(
        "MONARCH_FROST_{}_THRESHOLD={}",
        ceremony.key_id.to_ascii_uppercase(),
        ceremony.threshold
    );
    println!();
    println!("Per-node RAM unseal tokens (run `monarch frost-unseal` on each SEV-SNP host):");
    for (nid, tok) in &ceremony.node_tokens {
        println!("Node {nid}: {}", tok.as_str());
    }
    Ok(())
}

fn cmd_frost_refresh() -> Result<(), Box<dyn std::error::Error>> {
    eprintln!("Paste all mf1:... tokens for the quorum (one per line), then press Ctrl-D:");
    let stdin = io::stdin();
    let mut tokens: Vec<String> = Vec::new();
    for line in stdin.lock().lines() {
        let l = line?;
        let t = l.trim();
        if !t.is_empty() {
            tokens.push(t.to_string());
        }
    }
    let refreshed = refresh_frost_tokens(&tokens)?;
    for t in &mut tokens {
        zeroize_with_fence(t);
    }
    let vs_csv = refreshed
        .verifying_shares
        .iter()
        .map(|(nid, hex_pk)| format!("{nid}:{hex_pk}"))
        .collect::<Vec<_>>()
        .join(",");

    println!("=== Monarch FROST Proactive Share Refresh (SAME group pubkey) ===");
    println!("Key ID:       {}", refreshed.key_id);
    println!("Group Pubkey: {}", refreshed.group_pubkey_hex);
    println!(
        "MONARCH_FROST_{}_VERIFYING_SHARES={}",
        refreshed.key_id.to_ascii_uppercase(),
        vs_csv
    );
    println!();
    println!("Updated per-node tokens (run `monarch frost-unseal --refresh` on each host):");
    for (nid, tok) in &refreshed.node_tokens {
        println!("Node {nid}: {}", tok.as_str());
    }
    Ok(())
}

fn cmd_frost_unseal(rest: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let refresh = rest.iter().any(|a| a == "--refresh");
    let api_key = find_configured_control_api_key().ok_or(
        "Could not find MONARCH_ADMIN_API_KEY or MONARCH_ORACLE_API_KEY (try `sudo monarch frost-unseal`)",
    )?;
    eprint!("Paste mf1:... FROST share token: ");
    let _ = io::stderr().flush();
    let mut raw = Zeroizing::new(String::new());
    io::stdin().read_line(&mut raw)?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("empty FROST token".into());
    }
    let mut payload = Zeroizing::new(json!({ "token": trimmed, "refresh": refresh }).to_string());
    zeroize_with_fence(&mut *raw);

    let req_res = loopback_http_request(
        "POST",
        "/api/v1/frost/unseal",
        &api_key,
        Some(payload.as_bytes()),
    );
    zeroize_with_fence(&mut *payload);
    let (status, resp_body) = req_res?;
    if status == 200 {
        let parsed: JsonValue = serde_json::from_str(&resp_body).unwrap_or_else(|_| json!({}));
        println!(
            "Unsealed FROST key '{}' on node {} (group_pubkey: {})",
            parsed["key_id"].as_str().unwrap_or("?"),
            parsed["node_id"].as_u64().unwrap_or(0),
            parsed["group_pubkey_hex"].as_str().unwrap_or("?")
        );
        Ok(())
    } else {
        Err(format!("frost-unseal failed (HTTP {status}): {resp_body}").into())
    }
}

fn cmd_frost_seal(rest: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let api_key = find_configured_control_api_key().ok_or(
        "Could not find MONARCH_ADMIN_API_KEY or MONARCH_ORACLE_API_KEY (try `sudo monarch frost-seal`)",
    )?;
    let body = match rest.first().map(String::as_str) {
        Some(kid) => json!({ "key_id": kid }).to_string(),
        None => "{}".to_string(),
    };
    let (status, resp_body) = loopback_http_request(
        "POST",
        "/api/v1/frost/seal",
        &api_key,
        Some(body.as_bytes()),
    )?;
    if status == 200 {
        println!("Sealed FROST shares and wiped ephemeral nonces from RAM.");
        Ok(())
    } else {
        Err(format!("frost-seal failed (HTTP {status}): {resp_body}").into())
    }
}

fn cmd_frost_sign(rest: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let key_id = rest
        .first()
        .map(String::as_str)
        .ok_or("usage: monarch frost-sign <key_id> <file> [--out <sig_path>]")?;
    let file_path = rest
        .get(1)
        .map(String::as_str)
        .ok_or("usage: monarch frost-sign <key_id> <file> [--out <sig_path>]")?;
    let out_path = rest.windows(2).find_map(|w| {
        if w[0] == "--out" {
            Some(w[1].as_str())
        } else {
            None
        }
    });

    let quorum = FrostQuorumConfig::from_env(key_id)?.ok_or_else(|| {
        format!(
            "MONARCH_FROST_{}_GROUP_PUBKEY is not set",
            key_id.to_ascii_uppercase()
        )
    })?;
    let bytes = fs::read(file_path)?;
    let sig = quorum.sign_sync(&bytes)?;
    let sig_b64 = data_encoding::BASE64.encode(&sig);

    if let Some(out) = out_path {
        fs::write(out, format!("{sig_b64}\n"))?;
        println!(
            "Wrote FROST Ed25519 signature to {out} (group_pubkey: {})",
            quorum.group_pubkey_hex()
        );
    } else {
        println!("{sig_b64}");
    }
    Ok(())
}

fn find_configured_control_api_key() -> Option<Zeroizing<String>> {
    find_configured_key_from(&["MONARCH_ADMIN_API_KEY"]).or_else(find_configured_api_key)
}

fn find_configured_api_key() -> Option<Zeroizing<String>> {
    find_configured_key_from(&[
        "MONARCH_ORACLE_API_KEY",
        "MTA_HTTP_API_KEY",
        "MTA_OUTBOUND_API_KEY",
        "MTA_API_KEY",
    ])
}

fn find_configured_key_from(keys: &[&str]) -> Option<Zeroizing<String>> {
    for k in keys {
        if let Ok(val) = env::var(k) {
            let trimmed = val.trim().to_string();
            if !trimmed.is_empty() {
                return Some(Zeroizing::new(trimmed));
            }
        }
    }
    for path in ENV_FILE_PATHS {
        if let Ok(mut raw) = fs::read_to_string(path) {
            for line in raw.lines() {
                let t = line.trim();
                if t.starts_with('#') || t.is_empty() {
                    continue;
                }
                if let Some((k, v)) = t.split_once('=')
                    && keys.contains(&k.trim())
                {
                    let val = v.trim().trim_matches('"').trim_matches('\'').to_string();
                    if !val.is_empty() {
                        zeroize_with_fence(&mut raw);
                        return Some(Zeroizing::new(val));
                    }
                }
            }
            zeroize_with_fence(&mut raw);
        }
    }
    None
}

fn detect_mesh_ipv4() -> Option<String> {
    let out = Command::new("ip")
        .args(["-4", "-o", "addr", "show"])
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    for line in text.lines() {
        for tok in line.split_whitespace() {
            if let Some((ip_str, _prefix)) = tok.split_once('/') {
                let octets: Vec<u8> = ip_str
                    .split('.')
                    .filter_map(|p| p.parse::<u8>().ok())
                    .collect();
                if octets.len() == 4 && octets[0] == 100 && (64..=127).contains(&octets[1]) {
                    return Some(ip_str.to_string());
                }
            }
        }
    }
    None
}

fn prompt_line(prompt: &str) -> io::Result<String> {
    eprint!("{prompt}");
    io::stderr().flush()?;
    let mut s = String::new();
    io::stdin().lock().read_line(&mut s)?;
    Ok(s.trim().to_string())
}

fn prompt_hidden(prompt: &str) -> io::Result<Zeroizing<String>> {
    if let Ok(mut tty) = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")
    {
        use std::os::fd::AsRawFd;
        let fd = tty.as_raw_fd();
        let _ = tty.write_all(prompt.as_bytes());
        let _ = tty.flush();

        // SAFETY: `libc::termios` is a C POD struct valid for zero-initialization, and `fd` is open.
        let mut orig: libc::termios = unsafe { std::mem::zeroed() };
        // SAFETY: `fd` is an open `/dev/tty` descriptor and `orig` is valid writable memory.
        let had_termios = unsafe { libc::tcgetattr(fd, &mut orig) } == 0;
        if had_termios {
            let mut noecho = orig;
            noecho.c_lflag &= !libc::ECHO;
            // SAFETY: `fd` is open and `noecho` is an initialized `termios` copied from `orig`.
            unsafe {
                libc::tcsetattr(fd, libc::TCSANOW, &noecho);
            }
        }

        let mut reader = io::BufReader::new(&mut tty);
        let mut line = Zeroizing::new(String::new());
        let read_res = reader.read_line(&mut line);

        if had_termios {
            // SAFETY: Restoring the original `termios` settings on the open `/dev/tty` fd.
            unsafe {
                libc::tcsetattr(fd, libc::TCSANOW, &orig);
            }
            eprintln!();
        }

        read_res?;
        return Ok(line);
    }

    let mut line = Zeroizing::new(String::new());
    io::stdin().lock().read_line(&mut line)?;
    Ok(line)
}

fn resolve_local_http_addr() -> String {
    if let Ok(v) = env::var("MONARCH_LOCAL_ADDR") {
        let trimmed = v.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    for key in ["MONARCH_LISTEN", "ELEKTRINE_HTTP_API_LISTEN"] {
        if let Ok(v) = env::var(key)
            && let Some(first) = v.split(',').map(str::trim).find(|s| !s.is_empty())
        {
            return first.to_string();
        }
    }
    for path in ENV_FILE_PATHS {
        if let Ok(contents) = fs::read_to_string(path) {
            for line in contents.lines() {
                let line = line.trim();
                for key in [
                    "MONARCH_LOCAL_ADDR",
                    "MONARCH_LISTEN",
                    "ELEKTRINE_HTTP_API_LISTEN",
                ] {
                    if let Some(rest) = line.strip_prefix(&format!("{key}=")) {
                        let cleaned = rest.trim().trim_matches('"').trim_matches('\'');
                        if let Some(first) =
                            cleaned.split(',').map(str::trim).find(|s| !s.is_empty())
                        {
                            return first.to_string();
                        }
                    }
                }
            }
        }
    }
    DEFAULT_LOCAL_HTTP_ADDR.to_string()
}

fn resolve_control_socket_path() -> Option<String> {
    if let Ok(v) = env::var("MONARCH_CONTROL_SOCKET") {
        let trimmed = v.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_string());
        }
    }
    for path in ENV_FILE_PATHS {
        if let Ok(contents) = fs::read_to_string(path) {
            for line in contents.lines() {
                let line = line.trim();
                if let Some(rest) = line.strip_prefix("MONARCH_CONTROL_SOCKET=") {
                    let cleaned = rest.trim().trim_matches('"').trim_matches('\'');
                    if !cleaned.is_empty() {
                        return Some(cleaned.to_string());
                    }
                }
            }
        }
    }
    None
}

fn build_signed_loopback_http_head(
    method: &str,
    path: &str,
    api_key: &str,
    payload: &[u8],
) -> Result<Zeroizing<String>, Box<dyn std::error::Error>> {
    let method_upper = method.to_ascii_uppercase();
    let trimmed_key = api_key.trim();
    let hmac_hdrs = if trimmed_key.is_empty() {
        String::new()
    } else {
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
            .to_string();
        let mut nonce_raw = [0u8; 16];
        getrandom::fill(&mut nonce_raw)
            .map_err(|_| io::Error::other("OS CSPRNG unavailable for CLI HMAC nonce"))?;
        let nonce_hex = HEXLOWER.encode(&nonce_raw);
        let sig_hex = compute_http_hmac_sha256_hex(
            trimmed_key.as_bytes(),
            &method_upper,
            path,
            &ts,
            &nonce_hex,
            payload,
        );
        format!(
            "X-Elektrine-Timestamp: {ts}\r\n\
             X-Elektrine-Nonce: {nonce_hex}\r\n\
             X-Elektrine-Signature: {sig_hex}\r\n"
        )
    };
    Ok(Zeroizing::new(format!(
        "{method_upper} {path} HTTP/1.1\r\n\
         Host: localhost\r\n\
         X-API-Key: {trimmed_key}\r\n\
         {hmac_hdrs}\
         Content-Type: application/json\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n",
        payload.len()
    )))
}

fn send_and_read_http_over_stream<S: Read + Write>(
    stream: &mut S,
    method: &str,
    path: &str,
    api_key: &str,
    body: Option<&[u8]>,
) -> Result<(u16, String), Box<dyn std::error::Error>> {
    let payload = body.unwrap_or(b"");
    let mut req_head = build_signed_loopback_http_head(method, path, api_key, payload)?;
    stream.write_all(req_head.as_bytes())?;
    zeroize_with_fence(&mut *req_head);
    if !payload.is_empty() {
        stream.write_all(payload)?;
    }
    stream.flush()?;

    let mut resp = Vec::new();
    stream.read_to_end(&mut resp)?;
    let mut hdr_slots = [httparse::EMPTY_HEADER; 64];
    let mut parsed = httparse::Response::new(&mut hdr_slots);
    let (status_code, resp_body) = match parsed.parse(&resp) {
        Ok(httparse::Status::Complete(head_len)) => {
            let code = parsed.code.unwrap_or(500);
            let body_slice = resp.get(head_len..).unwrap_or_default();
            (code, String::from_utf8_lossy(body_slice).trim().to_string())
        }
        _ => (500, String::new()),
    };

    Ok((status_code, resp_body))
}

fn loopback_http_request(
    method: &str,
    path: &str,
    api_key: &str,
    body: Option<&[u8]>,
) -> Result<(u16, String), Box<dyn std::error::Error>> {
    if let Some(sock_path) = resolve_control_socket_path()
        && Path::new(&sock_path).exists()
    {
        let mut stream = UnixStream::connect(&sock_path)
            .map_err(|e| format!("could not connect to control socket {sock_path}: {e}"))?;
        stream.set_read_timeout(Some(Duration::from_secs(10)))?;
        stream.set_write_timeout(Some(Duration::from_secs(10)))?;
        return send_and_read_http_over_stream(&mut stream, method, path, api_key, body);
    }

    let addr = resolve_local_http_addr();
    let parsed_addr: std::net::SocketAddr = addr.parse().map_err(|_| {
        format!(
            "MONARCH_LOCAL_ADDR must be a numeric loopback or WireGuard/mesh CGNAT (100.64.0.0/10) socket address, got {addr:?}"
        )
    })?;
    if !parsed_addr.ip().is_loopback() && !crate::http::peer_is_mesh_cgnat(parsed_addr.ip()) {
        return Err(format!(
            "refusing to send Monarch control request to non-loopback / non-mesh address {parsed_addr}"
        )
        .into());
    }
    let mut stream = TcpStream::connect(parsed_addr)
        .map_err(|e| format!("could not connect to Monarch daemon at {parsed_addr}: {e}"))?;
    stream.set_read_timeout(Some(Duration::from_secs(10)))?;
    stream.set_write_timeout(Some(Duration::from_secs(10)))?;
    send_and_read_http_over_stream(&mut stream, method, path, api_key, body)
}

fn build_zeroizing_unseal_json_with_extra(
    field_name: &str,
    secret_val: &str,
    extra_fields: Option<&str>,
) -> Zeroizing<String> {
    use std::fmt::Write as _;

    let extra = extra_fields.unwrap_or("");
    let extra_escapes = secret_val
        .chars()
        .filter(|&c| matches!(c, '"' | '\\') || (c as u32) < 0x20)
        .count()
        * 5;
    let mut out = Zeroizing::new(String::with_capacity(
        field_name.len() + secret_val.len() + extra.len() + extra_escapes + 8,
    ));
    out.push_str("{\"");
    out.push_str(field_name);
    out.push_str("\":\"");
    for ch in secret_val.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{000C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(&mut *out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out.push_str(extra);
    out.push('}');
    out
}

fn write_secret_file_0600(path: &Path, data: &[u8]) -> io::Result<()> {
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)?;
    file.set_permissions(fs::Permissions::from_mode(0o600))?;
    file.write_all(data)?;
    file.sync_all()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zeroizing_unseal_json_escapes_rfc8259_specials() {
        let mk_tok = "mk1t:2:AbCdEf0123456789_-";
        let built_tok = build_zeroizing_unseal_json_with_extra("share_token", mk_tok, None);
        let parsed_tok: JsonValue = serde_json::from_str(&built_tok).expect("valid JSON");
        assert_eq!(parsed_tok["share_token"].as_str(), Some(mk_tok));

        let tricky = "quote\"slash\\tab\tcr\rlf\nbs\u{0008}ff\u{000C}nul\u{0000}ctrl\u{001F}end";
        let mut built_tricky = build_zeroizing_unseal_json_with_extra("blind_half_b", tricky, None);
        let parsed_tricky: JsonValue = serde_json::from_str(&built_tricky).expect("valid JSON");
        assert_eq!(parsed_tricky["blind_half_b"].as_str(), Some(tricky));
        zeroize_with_fence(&mut *built_tricky);
        assert!(built_tricky.is_empty());
    }

    #[test]
    fn write_secret_file_0600_sets_mode_atomically() {
        let path = std::env::temp_dir().join(format!(
            "elektrine-oracle-env-test-{}",
            uuid::Uuid::new_v4()
        ));

        write_secret_file_0600(&path, b"SECRET=1\n").unwrap();
        let meta = fs::metadata(&path).unwrap();
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        assert_eq!(fs::read(&path).unwrap(), b"SECRET=1\n");

        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        write_secret_file_0600(&path, b"SECRET=2\n").unwrap();
        let meta2 = fs::metadata(&path).unwrap();
        assert_eq!(meta2.permissions().mode() & 0o777, 0o600);
        assert_eq!(fs::read(&path).unwrap(), b"SECRET=2\n");

        let _ = fs::remove_file(&path);
    }

    #[test]
    fn cli_loopback_head_includes_valid_hmac_headers() {
        use crate::http::{HmacReplayVerifier, HttpHeadOutcome, read_http_head};

        let secret = "cli-hmac-test-secret";
        let payload = br#"{"role":"active"}"#;
        let head = build_signed_loopback_http_head("POST", "/api/v1/blind/unseal", secret, payload)
            .expect("signed head");
        assert!(head.contains("X-Elektrine-Timestamp:"));
        assert!(head.contains("X-Elektrine-Nonce:"));
        assert!(head.contains("X-Elektrine-Signature:"));

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let mut reader = tokio::io::BufReader::new(head.as_bytes());
            let mut rl = Vec::new();
            let mut lb = Zeroizing::new(Vec::new());
            let mut hb = Zeroizing::new(Vec::new());
            let parsed = match read_http_head(&mut reader, &mut rl, &mut lb, &mut hb, false)
                .await
                .unwrap()
            {
                HttpHeadOutcome::Parsed(p) => p,
                _ => panic!("expected parsed HTTP head"),
            };
            let verifier =
                HmacReplayVerifier::new(Zeroizing::new(secret.as_bytes().to_vec()), true);
            assert!(verifier.verify_and_record(&parsed, payload).is_ok());
            assert!(verifier.verify_and_record(&parsed, payload).is_err());
        });
    }
}
