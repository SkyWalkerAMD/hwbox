//! Lightweight zero-dependency CLI parser and subcommand dispatcher.

pub mod analyze;
pub mod api;
pub mod bundle;
pub mod collect;
pub mod doctor;
pub mod events;
pub mod watch;

use std::path::PathBuf;

use hwbox_proto::{PRODUCT_NAME, PRODUCT_VERSION};

use crate::blackbox::udp::run_receiver;
use crate::config::HwboxConfig;

/// Entry point for the `hwbox` CLI. Returns the process exit code.
pub fn run_cli(args: Vec<String>) -> i32 {
    // CRITICAL `api` PRE-ROUTING RULE:
    // If ANY argument in `args[1..]` is `"api"` (even with bogus leading options
    // like `hwbox --bogus api status --api 1`), route IMMEDIATELY to `commands::api::run_api`
    // so it emits 0 stderr, a single-line JSON envelope, and exit code 1 on errors.
    if args.iter().skip(1).any(|a| a == "api") {
        return api::run_api(&args);
    }

    let Some(cmd) = args.get(1).map(String::as_str) else {
        print_usage();
        return 1;
    };

    match cmd {
        "-h" | "--help" | "help" => {
            print_usage();
            0
        }
        "-V" | "--version" | "version" => {
            println!("{PRODUCT_NAME} {PRODUCT_VERSION}");
            0
        }
        "doctor" => doctor::run(&args[2..]),
        "collect" => collect::run(&args[2..]),
        "watch" => watch::run(&args[2..]),
        "analyze" => analyze::run(&args[2..]),
        "events" => events::run(&args[2..]),
        "bundle" => bundle::run(&args[2..]),
        "receiver" => run_receiver_cmd(&args[2..]),
        other => {
            eprintln!("error: unknown subcommand '{other}' (run `{PRODUCT_NAME} --help`)");
            1
        }
    }
}

fn print_usage() {
    println!(
        "{PRODUCT_NAME} {PRODUCT_VERSION} - Linux Server Hardware Fault Blackbox & Post-Mortem Forensic Suite

USAGE:
    {PRODUCT_NAME} <COMMAND> [OPTIONS]

COMMANDS:
    doctor   [--config PATH] [--json] [--state-dir DIR] [--test-providers]
             Check hardware telemetry & forensic readiness with remediation hints
    collect  [--config PATH] [--force] [--state-dir DIR]
             Early-boot oneshot forensic collector and P0-P4 root-cause classifier
    watch    [--config PATH] [--once] [--state-dir DIR]
             Continuous blackbox ring recorder and runtime fault detector
    analyze  [latest|<incident_id>] [--state-dir DIR]
             Display human-readable verdict, correlations, and timeline
    events   [--subsystem NAME] [--severity LEVEL] [--limit N] [--state-dir DIR]
             Filter hardware fault events across stored incidents
    bundle   [latest|<incident_id>] -o <out.tar.gz> [--redact] [--state-dir DIR]
             Create deterministic support archive with optional redaction
    receiver --bind <ip:port> --out <dir> [--max-packets N]
             Receive mirrored blackbox UDP frames into per-source ring files
    api      <action> --api <V> [--request-id ID] [--incident ID] [--limit N] [--state-dir DIR]
             Zero-stderr machine-readable JSON interface (version|status|latest|list|report)

OPTIONS:
    -h, --help       Print help information
    -V, --version    Print version information"
    );
}

fn run_receiver_cmd(args: &[String]) -> i32 {
    let mut bind_addr: Option<String> = None;
    let mut out_dir: Option<PathBuf> = None;
    let mut max_packets: Option<u64> = None;
    let mut config_path: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "-h" || arg == "--help" {
            println!(
                "Usage: {PRODUCT_NAME} receiver --bind <ip:port> --out <dir> [--max-packets N] [--config PATH]"
            );
            return 0;
        }
        if let Some(val) = arg.strip_prefix("--bind=") {
            bind_addr = Some(val.to_string());
        } else if arg == "--bind" {
            i += 1;
            let Some(val) = args.get(i) else {
                eprintln!("error: --bind requires <ip:port>");
                return 1;
            };
            bind_addr = Some(val.clone());
        } else if let Some(val) = arg.strip_prefix("--out=") {
            out_dir = Some(PathBuf::from(val));
        } else if arg == "--out" {
            i += 1;
            let Some(val) = args.get(i) else {
                eprintln!("error: --out requires <dir>");
                return 1;
            };
            out_dir = Some(PathBuf::from(val));
        } else if let Some(val) = arg.strip_prefix("--max-packets=") {
            match val.parse::<u64>() {
                Ok(n) => max_packets = Some(n),
                Err(_) => {
                    eprintln!("error: invalid --max-packets value '{val}'");
                    return 1;
                }
            }
        } else if arg == "--max-packets" {
            i += 1;
            let Some(val) = args.get(i) else {
                eprintln!("error: --max-packets requires <N>");
                return 1;
            };
            match val.parse::<u64>() {
                Ok(n) => max_packets = Some(n),
                Err(_) => {
                    eprintln!("error: invalid --max-packets value '{val}'");
                    return 1;
                }
            }
        } else if let Some(val) = arg.strip_prefix("--config=") {
            config_path = Some(PathBuf::from(val));
        } else if arg == "--config" {
            i += 1;
            let Some(val) = args.get(i) else {
                eprintln!("error: --config requires <PATH>");
                return 1;
            };
            config_path = Some(PathBuf::from(val));
        } else {
            eprintln!("error: unknown argument '{arg}' for receiver");
            return 1;
        }
        i += 1;
    }

    let Some(bind) = bind_addr else {
        eprintln!("error: receiver requires --bind <ip:port>");
        return 1;
    };
    let Some(out) = out_dir else {
        eprintln!("error: receiver requires --out <dir>");
        return 1;
    };

    let cfg = match HwboxConfig::load(config_path.as_deref()) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("error: failed to load config: {e}");
            return 1;
        }
    };

    let stop_flag = match hwbox_os::install_shutdown_signal_flag() {
        Ok(f) => f,
        Err(e) => {
            eprintln!("error: failed to install shutdown signal handler: {e}");
            return 1;
        }
    };

    match run_receiver(&bind, &out, stop_flag, max_packets, cfg.ring_size_bytes) {
        Ok(stats) => {
            println!(
                "receiver stopped: received={} invalid={} out_of_order={} dropped_est={} sources={}",
                stats.received, stats.invalid, stats.out_of_order, stats.dropped_est, stats.sources
            );
            0
        }
        Err(e) => {
            eprintln!("error: receiver failed: {e}");
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn argv(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn cli_help_and_version_exit_zero() {
        assert_eq!(run_cli(argv(&["hwbox", "--version"])), 0);
        assert_eq!(run_cli(argv(&["hwbox", "-V"])), 0);
        assert_eq!(run_cli(argv(&["hwbox", "--help"])), 0);
        assert_eq!(run_cli(argv(&["hwbox", "-h"])), 0);
    }

    #[test]
    fn cli_routes_api_with_bogus_leading_flags_to_api_usage_exit_one() {
        assert_eq!(
            run_cli(argv(&[
                "hwbox",
                "--bogus",
                "api",
                "status",
                "--api",
                "1",
                "--request-id",
                "req-99"
            ])),
            1
        );
        assert_eq!(run_cli(argv(&["hwbox", "api", "version", "--api", "1"])), 0);
    }
}
