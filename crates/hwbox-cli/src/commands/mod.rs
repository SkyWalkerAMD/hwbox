//! Lightweight zero-dependency CLI parser and subcommand dispatcher.

pub mod analyze;
pub mod api;
pub mod bundle;
pub mod collect;
pub mod doctor;
pub mod events;
pub mod receiver;
pub mod triage;
pub mod watch;

use hwbox_proto::{PRODUCT_NAME, PRODUCT_VERSION};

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
        "triage" => triage::run(&args[2..]),
        "analyze" => analyze::run(&args[2..]),
        "events" => events::run(&args[2..]),
        "bundle" => bundle::run(&args[2..]),
        "receiver" => receiver::run(&args[2..]),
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
    collect  [--config PATH] [--force] [--no-raw-snapshots] [--state-dir DIR]
             Early-boot oneshot forensic collector and P0-P4 root-cause classifier
    watch    [--config PATH] [--once] [--state-dir DIR]
             Continuous blackbox ring recorder and runtime fault detector
    triage   [--refresh|--force] [--incident ID] [--frames [N]] [--json] [--bundle [PATH]] [--state-dir DIR]
             One-click post-crash diagnostics (verdict, continuity, hardware reset, blackbox, folded logs, doctor)
    analyze  [latest|<incident_id>] [--ring <PATH>] [--list-boots] [--prev-boot] [--boot-hash HEX]
             [--tail-sec N] [--dump-frames [N]] [--idle-poll|--no-host-cmdline] [--json] [--state-dir DIR]
             Display verdict, correlations, timeline, or offline blackbox ring forensics
    events   [--subsystem NAME] [--severity LEVEL] [--limit N] [--state-dir DIR]
             Filter hardware fault events across stored incidents
    bundle   [latest|<incident_id>|--incident ID|--last <1..10>|--live] [--full-ring]
             [-o <out.tar.gz>] [--redact|--raw-id] [--no-collect] [--state-dir DIR]
             Create self-contained deterministic support archive (zero-PSK guarantee)
    receiver [--bind <ip:port>] [--data-dir <dir>] [--psk-file <path>] [--require-auth]
             [--ring-size-mib <N>] [--max-hosts <N>] [--rate-limit-pps <N>] [--max-packets <N>]
             Receive authenticated remote UDP blackbox packets into per-host ring files
    api      <action> --api <V> [--request-id ID] [--incident ID] [--limit N] [--state-dir DIR]
             Zero-stderr machine-readable JSON interface (version|status|latest|list|report)

OPTIONS:
    -h, --help       Print help information
    -V, --version    Print version information"
    );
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
