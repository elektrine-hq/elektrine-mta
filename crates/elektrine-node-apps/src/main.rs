use std::net::SocketAddr;
use std::process::ExitCode;

use elektrine_node_apps::{ap_relay, arblarg, social_pds};

fn harden_process() {
    #[cfg(unix)]
    {
        let rlim = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: `setrlimit(RLIMIT_CORE, 0)` takes a valid POD `libc::rlimit`.
        let _ = unsafe { libc::setrlimit(libc::RLIMIT_CORE, &rlim) };
    }
    #[cfg(target_os = "linux")]
    {
        // SAFETY: `prctl(PR_SET_DUMPABLE, 0)` and `mlockall` take plain scalar flags.
        let _ = unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) };
        let _ = unsafe { libc::mlockall(libc::MCL_CURRENT | libc::MCL_FUTURE) };
    }
}

fn parse_listen(args: &[String], default: &str) -> Result<SocketAddr, String> {
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--listen" {
            let val = args
                .get(i + 1)
                .ok_or_else(|| "missing value for --listen".to_string())?;
            return val
                .parse::<SocketAddr>()
                .map_err(|e| format!("invalid --listen addr '{val}': {e}"));
        }
        i += 1;
    }
    if let Ok(env_addr) = std::env::var("NODE_APP_LISTEN") {
        return env_addr
            .parse::<SocketAddr>()
            .map_err(|e| format!("invalid NODE_APP_LISTEN '{env_addr}': {e}"));
    }
    default
        .parse::<SocketAddr>()
        .map_err(|e| format!("invalid default listen addr: {e}"))
}

#[tokio::main]
async fn main() -> ExitCode {
    harden_process();
    let args: Vec<String> = std::env::args().collect();
    let Some(cmd) = args.get(1).map(String::as_str) else {
        eprintln!("Usage: elektrine-node-apps <arblarg|social-pds|ap-relay> [--listen <addr>]");
        return ExitCode::from(2);
    };

    let res = match cmd {
        "arblarg" => match parse_listen(&args[2..], "127.0.0.1:18410") {
            Ok(addr) => arblarg::run_server(addr).await,
            Err(e) => Err(e),
        },
        "social-pds" => match parse_listen(&args[2..], "127.0.0.1:18420") {
            Ok(addr) => social_pds::run_server(addr).await,
            Err(e) => Err(e),
        },
        "ap-relay" => match parse_listen(&args[2..], "127.0.0.1:18430") {
            Ok(addr) => ap_relay::run_server(addr).await,
            Err(e) => Err(e),
        },
        _ => {
            eprintln!("Unknown subcommand '{cmd}' (expected arblarg, social-pds, or ap-relay)");
            return ExitCode::from(2);
        }
    };

    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("elektrine-node-apps ({cmd}) error: {e}");
            ExitCode::FAILURE
        }
    }
}
