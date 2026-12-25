use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use std::process;

use fission_origin::server::{serve, FissionState, ServerConfig};
use fission_origin::sri::{build_shell_csp, render_html_shell, scan_asset_dir, ShellConfig};
use tokio::net::TcpListener;

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let sub = args.first().map(|s| s.as_str()).unwrap_or("help");

    match sub {
        "serve" => run_serve(&args[1..]).await,
        "sri-html" => run_sri_html(&args[1..]),
        _ => {
            print_usage();
            if sub != "help" && sub != "--help" && sub != "-h" {
                process::exit(2);
            }
        }
    }
}

fn print_usage() {
    eprintln!(
        "fission-origin: standalone Elektrine Fission (m-of-m XOR) origin sidecar + Blind-L4 SRI shell generator\n\n\
         USAGE:\n\
           fission-origin serve [OPTIONS]\n\
             --listen <ADDR>                 Bind address (default: 0.0.0.0:8080, env: FISSION_LISTEN)\n\
             --upstream <HOST:PORT>          Local customer backend (default: 127.0.0.1:3000, env: FISSION_UPSTREAM)\n\
             --shares <M>                    Minimum distinct XOR shares m (2..=16, default: 2, env: FISSION_SHARES)\n\
             --origin-auth-secret <SECRET>   Master HMAC secret for per-edge HKDF auth (env: FISSION_ORIGIN_AUTH_SECRET)\n\
             --edge-auth-secrets <MAP>       Explicit per-edge secrets JSON or CSV edge1=sec1,edge2=sec2 (env: FISSION_EDGE_AUTH_SECRETS)\n\
             --allowed-origins <CSV>         Allowed CORS origins, e.g. https://customer.com (env: FISSION_ALLOWED_ORIGINS)\n\
             --protect <CSV>                 Strict-mode path prefixes (default: /login,/api/, env: FISSION_PROTECT_PREFIXES)\n\
             --no-strict                     Allow non-XOR requests to protected prefixes\n\
             --no-local-waf                  Disable local post-recombination L7 WAF\n\
             --shell-dir <DIR>               Build & serve RAM-cached Blind-L4 SRI HTML shell for assets in DIR\n\
             --shell-file <FILE>             Serve pre-built Blind-L4 HTML shell from FILE\n\
             --cdn-origin <URL>              Enclave L7 CDN origin for SRI tags (e.g. https://cdn.customer.com)\n\
             --edges <CSV>                   Pinned Fission edge origins (e.g. https://edge1.customer.com,https://edge2.customer.com)\n\
             --title <TEXT>                  HTML <title> for generated shell (default: App)\n\n\
           fission-origin sri-html [OPTIONS]\n\
             --assets-dir <DIR>              Directory containing built .js/.css assets (required)\n\
             --cdn-origin <URL>              Enclave L7 CDN origin (required)\n\
             --edges <CSV>                   Comma-separated Fission edge origins (required)\n\
             --protect <CSV>                 Protected path prefixes (default: /login,/api/)\n\
             --title <TEXT>                  HTML <title> (default: App)\n\
             --template <FILE>               Optional custom HTML template with {{{{FISSION_META}}}} / {{{{FISSION_SRI_SCRIPTS}}}}\n\
             --out <FILE>                    Output HTML file (stdout if omitted)\n"
    );
}

fn flag_val(args: &[String], name: &str, env_key: Option<&str>) -> Option<String> {
    for i in 0..args.len() {
        if args[i] == name
            && let Some(v) = args.get(i + 1)
        {
            return Some(v.clone());
        }
        if let Some(rest) = args[i].strip_prefix(&format!("{name}=")) {
            return Some(rest.to_string());
        }
    }
    env_key.and_then(|k| std::env::var(k).ok()).filter(|v| !v.is_empty())
}

fn has_flag(args: &[String], name: &str) -> bool {
    args.iter().any(|a| a == name)
}

fn split_csv(val: &str) -> Vec<String> {
    val.split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

fn parse_edge_auth_secrets(raw: &str) -> HashMap<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return HashMap::new();
    }
    if trimmed.starts_with('{')
        && let Ok(serde_json::Value::Object(map)) = serde_json::from_str::<serde_json::Value>(trimmed)
    {
        return map
            .into_iter()
            .filter_map(|(k, v)| {
                let k = k.trim().to_string();
                let v = v.as_str()?.trim().to_string();
                if !k.is_empty() && !v.is_empty() {
                    Some((k, v))
                } else {
                    None
                }
            })
            .collect();
    }
    let mut out = HashMap::new();
    for pair in trimmed.split(',') {
        if let Some((k, v)) = pair.split_once('=') {
            let k = k.trim();
            let v = v.trim();
            if !k.is_empty() && !v.is_empty() {
                out.insert(k.to_string(), v.to_string());
            }
        }
    }
    out
}

fn run_sri_html(args: &[String]) {
    let Some(assets_dir) = flag_val(args, "--assets-dir", None) else {
        eprintln!("error: --assets-dir is required");
        process::exit(2);
    };
    let Some(cdn_origin) = flag_val(args, "--cdn-origin", None) else {
        eprintln!("error: --cdn-origin is required");
        process::exit(2);
    };
    let Some(edges_csv) = flag_val(args, "--edges", None) else {
        eprintln!("error: --edges is required");
        process::exit(2);
    };

    let assets = match scan_asset_dir(&PathBuf::from(&assets_dir)) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("error scanning {assets_dir}: {e}");
            process::exit(1);
        }
    };

    let cfg = ShellConfig {
        title: flag_val(args, "--title", None).unwrap_or_else(|| "App".to_string()),
        cdn_origin,
        fission_edges: split_csv(&edges_csv),
        protected_paths: flag_val(args, "--protect", None)
            .map(|v| split_csv(&v))
            .unwrap_or_else(|| vec!["/login".to_string(), "/api/".to_string()]),
        strict: !has_flag(args, "--no-strict"),
        root_element_id: flag_val(args, "--root-id", None).unwrap_or_else(|| "app".to_string()),
    };

    let template = flag_val(args, "--template", None).map(|p| {
        fs::read_to_string(&p).unwrap_or_else(|e| {
            eprintln!("error reading template {p}: {e}");
            process::exit(1);
        })
    });

    let html = render_html_shell(&cfg, &assets, template.as_deref());
    let csp = build_shell_csp(&cfg);

    if let Some(out_path) = flag_val(args, "--out", None) {
        if let Err(e) = fs::write(&out_path, &html) {
            eprintln!("error writing {out_path}: {e}");
            process::exit(1);
        }
        eprintln!(
            "wrote {out_path} ({} bytes, {} SRI-pinned assets)\nRecommended CSP:\n{csp}",
            html.len(),
            assets.len()
        );
    } else {
        print!("{html}");
    }
}

async fn run_serve(args: &[String]) {
    let listen = flag_val(args, "--listen", Some("FISSION_LISTEN"))
        .unwrap_or_else(|| "0.0.0.0:8080".to_string());
    let upstream = flag_val(args, "--upstream", Some("FISSION_UPSTREAM"))
        .unwrap_or_else(|| "127.0.0.1:3000".to_string());
    let shares: usize = flag_val(args, "--shares", Some("FISSION_SHARES"))
        .and_then(|v| v.parse().ok())
        .unwrap_or(2);
    let origin_auth_secret = flag_val(args, "--origin-auth-secret", Some("FISSION_ORIGIN_AUTH_SECRET"));
    let edge_auth_secrets = flag_val(args, "--edge-auth-secrets", Some("FISSION_EDGE_AUTH_SECRETS"))
        .map(|v| parse_edge_auth_secrets(&v))
        .unwrap_or_default();
    let allowed_origins = flag_val(args, "--allowed-origins", Some("FISSION_ALLOWED_ORIGINS"))
        .map(|v| split_csv(&v))
        .unwrap_or_default();
    let protected_prefixes = flag_val(args, "--protect", Some("FISSION_PROTECT_PREFIXES"))
        .map(|v| split_csv(&v))
        .unwrap_or_else(|| vec!["/login".to_string(), "/api/".to_string()]);
    let strict = !has_flag(args, "--no-strict");
    let local_waf = !has_flag(args, "--no-local-waf");

    let mut shell_html: Option<Vec<u8>> = None;
    let mut shell_csp: Option<String> = None;

    if let Some(shell_file) = flag_val(args, "--shell-file", Some("FISSION_SHELL_FILE")) {
        match fs::read(&shell_file) {
            Ok(bytes) => shell_html = Some(bytes),
            Err(e) => {
                eprintln!("error reading --shell-file {shell_file}: {e}");
                process::exit(1);
            }
        }
    } else if let Some(shell_dir) = flag_val(args, "--shell-dir", Some("FISSION_SHELL_DIR")) {
        let cdn_origin = flag_val(args, "--cdn-origin", Some("FISSION_CDN_ORIGIN"))
            .unwrap_or_else(|| "https://cdn.example.com".to_string());
        let edges = flag_val(args, "--edges", Some("FISSION_EDGES"))
            .map(|v| split_csv(&v))
            .unwrap_or_default();
        let assets = scan_asset_dir(&PathBuf::from(&shell_dir)).unwrap_or_else(|e| {
            eprintln!("error scanning --shell-dir {shell_dir}: {e}");
            process::exit(1);
        });
        let scfg = ShellConfig {
            title: flag_val(args, "--title", Some("FISSION_SHELL_TITLE"))
                .unwrap_or_else(|| "App".to_string()),
            cdn_origin,
            fission_edges: edges,
            protected_paths: protected_prefixes.clone(),
            strict,
            root_element_id: flag_val(args, "--root-id", None).unwrap_or_else(|| "app".to_string()),
        };
        shell_csp = Some(build_shell_csp(&scfg));
        shell_html = Some(render_html_shell(&scfg, &assets, None).into_bytes());
    }

    let cfg = ServerConfig {
        upstream_addr: upstream.clone(),
        required_shares: shares,
        origin_auth_secret,
        edge_auth_secrets,
        allowed_origins,
        strict,
        protected_prefixes,
        local_waf,
        shell_html,
        shell_csp,
        ..ServerConfig::default()
    };

    let listener = TcpListener::bind(&listen).await.unwrap_or_else(|e| {
        eprintln!("failed to bind {listen}: {e}");
        process::exit(1);
    });
    eprintln!(
        "fission-origin listening on {listen} -> upstream {upstream} (m={shares}, strict={strict}, local_waf={local_waf})"
    );
    if let Err(e) = serve(listener, FissionState::new(cfg)).await {
        eprintln!("server error: {e}");
        process::exit(1);
    }
}
