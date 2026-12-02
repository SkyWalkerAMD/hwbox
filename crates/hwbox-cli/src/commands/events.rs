//! `hwbox events` subcommand: scan and filter fault events across stored incidents.

use std::path::PathBuf;

use hwbox_proto::fault::{Severity, Subsystem};

use crate::config::HwboxConfig;
use crate::store::{format_utc_iso8601, IncidentStore};

pub fn run(args: &[String]) -> i32 {
    let mut subsystem_filter: Option<Subsystem> = None;
    let mut severity_filter: Option<Severity> = None;
    let mut limit: Option<usize> = None;
    let mut state_dir: Option<PathBuf> = None;
    let mut config_path: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "-h" || arg == "--help" {
            println!(
                "Usage: hwbox events [--subsystem NAME] [--severity LEVEL] [--limit N] [--state-dir DIR] [--config PATH]"
            );
            return 0;
        }
        if let Some(val) = arg.strip_prefix("--subsystem=") {
            match Subsystem::from_name(val) {
                Some(s) => subsystem_filter = Some(s),
                None => {
                    eprintln!("error: unknown --subsystem '{val}'");
                    return 1;
                }
            }
        } else if arg == "--subsystem" {
            i += 1;
            let Some(val) = args.get(i) else {
                eprintln!("error: --subsystem requires <NAME>");
                return 1;
            };
            match Subsystem::from_name(val) {
                Some(s) => subsystem_filter = Some(s),
                None => {
                    eprintln!("error: unknown --subsystem '{val}'");
                    return 1;
                }
            }
        } else if let Some(val) = arg.strip_prefix("--severity=") {
            match Severity::from_name(val) {
                Some(s) => severity_filter = Some(s),
                None => {
                    eprintln!(
                        "error: unknown --severity '{val}' (expected: info, warning, error, fatal)"
                    );
                    return 1;
                }
            }
        } else if arg == "--severity" {
            i += 1;
            let Some(val) = args.get(i) else {
                eprintln!("error: --severity requires <LEVEL>");
                return 1;
            };
            match Severity::from_name(val) {
                Some(s) => severity_filter = Some(s),
                None => {
                    eprintln!(
                        "error: unknown --severity '{val}' (expected: info, warning, error, fatal)"
                    );
                    return 1;
                }
            }
        } else if let Some(val) = arg.strip_prefix("--limit=") {
            match val.parse::<usize>() {
                Ok(n) => limit = Some(n),
                Err(_) => {
                    eprintln!("error: invalid --limit '{val}'");
                    return 1;
                }
            }
        } else if arg == "--limit" {
            i += 1;
            let Some(val) = args.get(i) else {
                eprintln!("error: --limit requires <N>");
                return 1;
            };
            match val.parse::<usize>() {
                Ok(n) => limit = Some(n),
                Err(_) => {
                    eprintln!("error: invalid --limit '{val}'");
                    return 1;
                }
            }
        } else if let Some(val) = arg.strip_prefix("--state-dir=") {
            state_dir = Some(PathBuf::from(val));
        } else if arg == "--state-dir" {
            i += 1;
            let Some(val) = args.get(i) else {
                eprintln!("error: --state-dir requires <DIR>");
                return 1;
            };
            state_dir = Some(PathBuf::from(val));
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
            eprintln!("error: unknown argument '{arg}' for events");
            return 1;
        }
        i += 1;
    }

    let cfg = match HwboxConfig::load(config_path.as_deref()) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("error: failed to load config: {e}");
            return 1;
        }
    };
    let effective_state = state_dir.unwrap_or(cfg.state_dir);
    let store = IncidentStore::new(effective_state, cfg.retention_max_incidents);

    let incident_ids = match store.list_incidents() {
        Ok(ids) => ids,
        Err(e) => {
            eprintln!("error: failed to list incidents: {e}");
            return 1;
        }
    };

    let mut emitted = 0usize;
    'outer: for id in &incident_ids {
        let report = match store.load_incident(id) {
            Ok(r) => r,
            Err(e) => {
                eprintln!("warning: skipping unreadable incident {id}: {e}");
                continue;
            }
        };
        for ev in &report.events {
            if let Some(sub) = subsystem_filter {
                if ev.subsystem != sub {
                    continue;
                }
            }
            if let Some(sev) = severity_filter {
                if ev.severity != sev {
                    continue;
                }
            }
            if let Some(max) = limit {
                if emitted >= max {
                    break 'outer;
                }
            }
            let ts = match ev.aligned_ts_s {
                Some(s) => format_utc_iso8601(s),
                None => format_utc_iso8601(report.created_at_s),
            };
            println!(
                "{} {} [{:<7}] {:<14} {:<26} {}",
                id,
                ts,
                ev.severity.as_str().to_ascii_uppercase(),
                ev.subsystem.as_str(),
                ev.code,
                ev.summary
            );
            emitted += 1;
        }
    }

    if emitted == 0 {
        println!("no matching events");
    }
    0
}
