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
pub mod wizard;

use hwbox_proto::{PRODUCT_NAME, PRODUCT_VERSION};

/// Entry point for the `hwbox` CLI. Returns the process exit code.
pub fn run_cli(args: Vec<String>) -> i32 {
    // CRITICAL `api` PRE-ROUTING RULE:
    // If ANY argument in `args[1..]` is `"api"` (even with bogus leading options
    // like `hwbox --bogus api status --api 1`), route IMMEDIATELY to `commands::api::run_api`
    // so it emits 0 stderr, a single-line JSON envelope, and exit code 1 on errors.
    if !is_known_non_api_entry(args.get(1).map(String::as_str))
        && args.iter().skip(1).any(|a| a == "api")
    {
        return api::run_api(&args);
    }

    let Some(cmd) = args.get(1).map(String::as_str) else {
        if wizard::is_interactive() {
            return wizard::run_menu(&[]);
        }
        print_usage_compact();
        return 0;
    };

    match cmd {
        "--help-all" => {
            print_usage_all();
            0
        }
        "help" if args.get(2).map(String::as_str) == Some("--all") => {
            print_usage_all();
            0
        }
        "-h" | "--help" | "help" => {
            print_usage_compact();
            0
        }
        "-V" | "--version" | "version" => {
            println!("{PRODUCT_NAME} {PRODUCT_VERSION}");
            0
        }
        "menu" => wizard::run_menu(&args[2..]),
        "grab" | "pack" | "log" => grab::run(&args[2..]),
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

fn is_known_non_api_entry(first_arg: Option<&str>) -> bool {
    matches!(
        first_arg,
        Some(
            "grab"
                | "pack"
                | "log"
                | "menu"
                | "check"
                | "doctor"
                | "collect"
                | "watch"
                | "triage"
                | "analyze"
                | "events"
                | "bundle"
                | "receiver"
                | "-h"
                | "--help"
                | "-V"
                | "--version"
                | "help"
                | "version"
                | "--help-all"
        )
    )
}

#[cfg(test)]
pub(crate) fn format_usage() -> String {
    format_usage_compact()
}

pub(crate) fn format_usage_compact() -> String {
    format!(
        "{PRODUCT_NAME} - Read-only Linux crash blackbox & hardware triage

USAGE:
    {PRODUCT_NAME} [COMMAND] [OPTIONS]

EXAMPLES:
    {PRODUCT_NAME}                               Interactive wizard (TTY)
    {PRODUCT_NAME} grab                          Full diagnostic bundle (18 collectors, 16M cap)
    {PRODUCT_NAME} grab --fast --format zip      Fast ZIP (skips 6 slow/external collectors)
    {PRODUCT_NAME} check                         Quick health check

COMMANDS:
    grab   (aliases: pack, log)  Capture diagnostic bundle (.tar.gz or .zip)
    check                        Quick read-only node health check
    menu                         Open interactive wizard menu

OPTIONS:
    -h, --help                   Show this concise help
    --help-all                   Show all commands (advanced, daemon, API)
    -V, --version                Print version ({PRODUCT_NAME} {PRODUCT_VERSION})

Run '{PRODUCT_NAME} --help-all' (or '{PRODUCT_NAME} help --all') to list advanced, daemon, and machine API commands."
    )
}

pub(crate) fn format_usage_all() -> String {
    format!(
        "{PRODUCT_NAME} {PRODUCT_VERSION} - Linux Server Hardware Fault Blackbox & Post-Mortem Forensic Suite

USAGE:
    {PRODUCT_NAME} [COMMAND] [OPTIONS]

QUICK COMMANDS (Recommended):
    grab     (aliases: pack, log)
             [-o PATH] [--format tar.gz|tgz|zip] [--full|--fast] [--last <0..10>] [--no-full-ring]
             [--no-collect] [--redact|--raw|--raw-id] [--redact-net] [--lang zh|en]
             [--history|--no-history] [-y|--yes]
             [--since-boots <1..50>] [--since-days <1..365>]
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
    menu     [-o PATH] [--no-collect] [--neutral-root <NAME>] [--config PATH]
             Interactive guided menu for packaging diagnostics or running a node health check

CORE & ADVANCED COMMANDS:
    triage   [--refresh|--force] [--incident ID] [--frames [N]] [--json] [--bundle [PATH]]
             [--history] [--since-boots <1..50>] [--since-days <1..365>]
             [--collector-timeout <sec|Ns|Nms>] [--total-timeout <sec|Ns|Nms>] [--state-dir DIR]
             One-click post-crash diagnostics (verdict, continuity, hardware reset, blackbox, folded logs, doctor)
    bundle   [latest|<incident_id>|--incident ID|--last <1..10>|--live] [--full-ring]
             [-o <out.tar.gz>] [--redact|--raw-id] [--redact-net] [--no-collect] [--state-dir DIR]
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
             [--neutral-root <NAME>] [--format <tar.gz|tgz|zip>] [--redact-net] [--lang zh|en] [-o PATH]
             [--collector-timeout <sec|Ns|Nms>] [--total-timeout <sec|Ns|Nms>] [--state-dir DIR]
             Zero-stderr machine-readable JSON interface (version|status|latest|list|report|diagnostics|grab)
    version  Print {PRODUCT_NAME} version information

OPTIONS:
    -h, --help       Print concise help information
    --help-all       Print all commands (including advanced, daemon, and machine API)
    -V, --version    Print version information"
    )
}

fn print_usage_compact() {
    println!("{}", format_usage_compact());
}

fn print_usage_all() {
    println!("{}", format_usage_all());
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsString;
    use std::sync::Mutex;

    static ENV_LOCK: Mutex<()> = Mutex::new(());

    struct EnvGuard {
        key: &'static str,
        prev: Option<OsString>,
    }

    impl EnvGuard {
        fn set(key: &'static str, value: &str) -> Self {
            let prev = std::env::var_os(key);
            std::env::set_var(key, value);
            Self { key, prev }
        }
    }

    impl Drop for EnvGuard {
        fn drop(&mut self) {
            match &self.prev {
                Some(v) => std::env::set_var(self.key, v),
                None => std::env::remove_var(self.key),
            }
        }
    }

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
        assert_eq!(run_cli(argv(&["hwbox", "--help-all"])), 0);
        assert_eq!(run_cli(argv(&["hwbox", "help", "--all"])), 0);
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
    fn format_usage_compact_is_concise_and_lists_daily_commands() {
        let compact = format_usage_compact();
        assert_eq!(format_usage(), compact);
        assert!(
            compact.lines().count() <= 28,
            "compact help must stay <= 28 lines, got {}:\n{compact}",
            compact.lines().count()
        );
        for required in [
            PRODUCT_NAME,
            PRODUCT_VERSION,
            "USAGE:",
            "EXAMPLES:",
            "COMMANDS:",
            "OPTIONS:",
            "grab",
            "pack",
            "log",
            "check",
            "menu",
            "-h, --help",
            "--help-all",
            "-V, --version",
            "Run 'hwbox --help-all' (or 'hwbox help --all') to list advanced, daemon, and machine API commands.",
        ] {
            assert!(
                compact.contains(required),
                "compact help missing '{required}':\n{compact}"
            );
        }
        for legacy in [
            "triage", "bundle", "analyze", "doctor", "events", "collect", "watch", "receiver",
            "api", "version",
        ] {
            let needle = format!("\n    {legacy} ");
            assert!(
                !compact.contains(&needle),
                "legacy command '{legacy}' must not be dumped in compact help:\n{compact}"
            );
        }
    }

    #[test]
    fn format_usage_all_places_quick_commands_before_core_and_lists_all_subcommands() {
        let usage = format_usage_all();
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
        for required in [
            "\n    grab     ",
            "pack",
            "log",
            "--fast",
            "--full",
            "--raw",
            "--no-history",
            "--format",
            "-y|--yes",
            "--no-full-ring",
            "\n    check    ",
            "--strict",
            "\n    menu     ",
        ] {
            assert!(
                quick_section.contains(required),
                "QUICK COMMANDS section missing '{required}':\n{quick_section}"
            );
        }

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
        assert!(!core_section.contains("\n    menu "));

        let options_section = &usage[options_pos..];
        assert!(options_section.contains("-h, --help"));
        assert!(options_section.contains("--help-all"));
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
        assert_eq!(run_cli(argv(&["hwbox", "unknown-cmd"])), 1);
    }

    #[test]
    fn bare_hwbox_and_menu_non_interactive_exit_zero() {
        let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _non_interactive = EnvGuard::set(wizard::ENV_NON_INTERACTIVE, "1");
        assert!(!wizard::is_interactive());
        assert_eq!(run_cli(argv(&["hwbox"])), 0);
        assert_eq!(run_cli(argv(&["hwbox", "menu"])), 0);
    }

    #[test]
    fn cli_routes_grab_aliases_and_check_subcommands() {
        let grab_help = grab::run(&argv(&["--help"]));
        assert_eq!(grab_help, 0);
        assert_eq!(run_cli(argv(&["hwbox", "grab", "--help"])), grab_help);
        assert_eq!(run_cli(argv(&["hwbox", "pack", "--help"])), grab_help);
        assert_eq!(run_cli(argv(&["hwbox", "log", "--help"])), grab_help);
        assert_eq!(
            run_cli(argv(&["hwbox", "check", "--help"])),
            check::run(&argv(&["--help"]))
        );
    }

    #[test]
    fn api_prerouter_does_not_hijack_non_api_command_option_values() {
        assert!(is_known_non_api_entry(Some("grab")));
        assert!(is_known_non_api_entry(Some("menu")));
        assert!(is_known_non_api_entry(Some("--help")));
        assert!(!is_known_non_api_entry(Some("api")));
        assert!(!is_known_non_api_entry(Some("--bogus")));
        assert!(!is_known_non_api_entry(None));

        // Option values equal to "api" on known commands must stay routed to those commands.
        assert_eq!(run_cli(argv(&["hwbox", "grab", "-o", "api", "--help"])), 0);
        assert_eq!(
            run_cli(argv(&["hwbox", "grab", "--neutral-root", "api", "--help"])),
            0
        );
        assert_eq!(run_cli(argv(&["hwbox", "menu", "-o", "api", "--help"])), 0);
    }
}
