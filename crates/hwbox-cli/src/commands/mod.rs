//! Lightweight zero-dependency CLI parser and subcommand dispatcher.

pub mod analyze;
pub mod api;
pub(crate) mod api_grab;
pub mod bundle;
pub mod check;
pub mod collect;
pub mod doctor;
pub mod events;
pub mod grab;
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
        "grab" => grab::run(&args[2..]),
        "check" => check::run(&args[2..]),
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

pub(crate) fn format_usage() -> String {
    format!(
        "{PRODUCT_NAME} {PRODUCT_VERSION} - Linux Server Hardware Fault Blackbox & Post-Mortem Forensic Suite

USAGE:
    {PRODUCT_NAME} <COMMAND> [OPTIONS]

QUICK COMMANDS (Recommended):
    grab     [-o PATH] [--last <0..10>] [--no-full-ring] [--no-collect] [--redact|--raw-id]
             [--history] [--since-boots <1..50>] [--since-days <1..365>]
             [--since-utc <RFC3339>] [--until-utc <RFC3339>] [--collectors <LIST>]
             [--max-archive-bytes <SIZE>] [--neutral-root <NAME>]
             [--context-json <PATH|JSON>] [--correlation-id <ID>]
             [--collector-timeout <sec|Ns|Nms>] [--total-timeout <sec|Ns|Nms>]
             [-q|--quiet] [--json] [--config PATH] [--state-dir DIR]
             One-command support capture (live snapshot + recent incidents + full ring + boot history + terminal card)
    check    [-n|--frames <0..20>] [--test-providers] [-v|--verbose] [--strict] [--json]
             [--history] [--since-boots <1..50>] [--since-days <1..365>]
             [--since-utc <RFC3339>] [--until-utc <RFC3339>] [--collectors <LIST>]
             [--context-json <PATH|JSON>] [--correlation-id <ID>]
             [--collector-timeout <sec|Ns|Nms>] [--total-timeout <sec|Ns|Nms>]
             [--config PATH] [--state-dir DIR]
             One-command read-only health dashboard (watch ring, live tail frames, latest incident, doctor warnings)

CORE & ADVANCED COMMANDS:
    triage   [--refresh|--force] [--incident ID] [--frames [N]] [--json] [--bundle [PATH]]
             [--history] [--since-boots <1..50>] [--since-days <1..365>]
             [--collector-timeout <sec|Ns|Nms>] [--total-timeout <sec|Ns|Nms>] [--state-dir DIR]
             One-click post-crash diagnostics (verdict, continuity, hardware reset, blackbox, folded logs, doctor)
    bundle   [latest|<incident_id>|--incident ID|--last <1..10>|--live] [--full-ring]
             [-o <out.tar.gz>] [--redact|--raw-id] [--no-collect] [--state-dir DIR]
             Create self-contained deterministic support archive (zero-PSK guarantee)
    analyze  [latest|<incident_id>] [--ring <PATH>] [--list-boots] [--prev-boot] [--boot-hash HEX]
             [--tail-sec N] [--dump-frames [N]] [--idle-poll|--no-host-cmdline] [--json] [--state-dir DIR]
             Display verdict, correlations, timeline, or offline blackbox ring forensics
    doctor   [--config PATH] [--json] [--state-dir DIR] [--test-providers]
             Check hardware telemetry & forensic readiness with remediation hints
    events   [--subsystem NAME] [--severity LEVEL] [--limit N] [--state-dir DIR]
             Filter hardware fault events across stored incidents
    collect  [--config PATH] [--force] [--no-raw-snapshots] [--history] [--since-boots <1..50>]
             [--since-days <1..365>] [--collector-timeout <sec|Ns|Nms>] [--total-timeout <sec|Ns|Nms>]
             [--state-dir DIR]
             Early-boot oneshot forensic collector and P0-P4 root-cause classifier
    watch    [--config PATH] [--once] [--state-dir DIR]
             Continuous blackbox ring recorder and runtime fault detector
    receiver [--bind <ip:port>] [--data-dir <dir>] [--psk-file <path>] [--require-auth]
             [--ring-size-mib <N>] [--max-hosts <N>] [--rate-limit-pps <N>] [--max-packets <N>]
             Receive authenticated remote UDP blackbox packets into per-host ring files
    api      <action> --api <V> [--request-id ID] [--incident ID] [--limit N] [--history]
             [--since-boots <1..50>] [--since-days <1..365>] [--since-utc <RFC3339>]
             [--until-utc <RFC3339>] [--collectors <LIST>] [--since-baseline <FILE>]
             [--context-json <PATH|JSON>] [--correlation-id <ID>] [--max-archive-bytes <SIZE>]
             [--neutral-root <NAME>] [-o PATH] [--collector-timeout <sec|Ns|Nms>]
             [--total-timeout <sec|Ns|Nms>] [--state-dir DIR]
             Zero-stderr machine-readable JSON interface (version|status|latest|list|report|diagnostics|grab)
    version  Print {PRODUCT_NAME} version information

OPTIONS:
    -h, --help       Print help information
    -V, --version    Print version information"
    )
}

fn print_usage() {
    println!("{}", format_usage());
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
        assert_eq!(run_cli(argv(&["hwbox", "version"])), 0);
        assert_eq!(run_cli(argv(&["hwbox", "--help"])), 0);
        assert_eq!(run_cli(argv(&["hwbox", "-h"])), 0);
        assert_eq!(run_cli(argv(&["hwbox", "help"])), 0);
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

    #[test]
    fn format_usage_places_quick_commands_before_core_and_lists_all_subcommands() {
        let usage = format_usage();
        assert!(usage.contains(PRODUCT_NAME));
        assert!(usage.contains(PRODUCT_VERSION));

        let quick_pos = usage
            .find("QUICK COMMANDS (Recommended):")
            .expect("QUICK COMMANDS (Recommended) section missing");
        let core_pos = usage
            .find("CORE & ADVANCED COMMANDS:")
            .expect("CORE & ADVANCED COMMANDS section missing");
        let options_pos = usage.find("OPTIONS:").expect("OPTIONS section missing");

        assert!(
            quick_pos < core_pos,
            "QUICK COMMANDS (Recommended) must appear before CORE & ADVANCED COMMANDS"
        );
        assert!(
            core_pos < options_pos,
            "CORE & ADVANCED COMMANDS must appear before OPTIONS"
        );

        let quick_section = &usage[quick_pos..core_pos];
        assert!(quick_section.contains("\n    grab     "));
        assert!(quick_section.contains("\n    check    "));
        assert!(quick_section.contains("--no-full-ring"));
        assert!(quick_section.contains("--strict"));

        let core_section = &usage[core_pos..options_pos];
        for legacy in [
            "triage", "bundle", "analyze", "doctor", "events", "collect", "watch", "receiver",
            "api", "version",
        ] {
            let needle = format!("\n    {legacy} ");
            assert!(
                core_section.contains(&needle),
                "legacy subcommand '{legacy}' missing from CORE & ADVANCED COMMANDS"
            );
        }
        assert!(!core_section.contains("\n    grab "));
        assert!(!core_section.contains("\n    check "));

        let options_section = &usage[options_pos..];
        assert!(options_section.contains("-h, --help"));
        assert!(options_section.contains("-V, --version"));
    }

    #[test]
    fn cli_routes_all_legacy_subcommands_and_rejects_unknown() {
        for legacy in [
            "triage", "bundle", "analyze", "doctor", "events", "collect", "watch", "receiver",
        ] {
            assert_eq!(
                run_cli(argv(&["hwbox", legacy, "--help"])),
                0,
                "legacy subcommand '{legacy} --help' must exit 0"
            );
        }
        assert_eq!(run_cli(argv(&["hwbox", "version"])), 0);
        assert_eq!(run_cli(argv(&["hwbox", "api", "version", "--api", "1"])), 0);
        assert_eq!(run_cli(argv(&["hwbox"])), 1);
        assert_eq!(run_cli(argv(&["hwbox", "unknown-cmd"])), 1);
    }

    #[test]
    fn cli_routes_grab_and_check_subcommands() {
        assert_eq!(
            run_cli(argv(&["hwbox", "grab", "--help"])),
            grab::run(&argv(&["--help"]))
        );
        assert_eq!(
            run_cli(argv(&["hwbox", "check", "--help"])),
            check::run(&argv(&["--help"]))
        );
    }
}
