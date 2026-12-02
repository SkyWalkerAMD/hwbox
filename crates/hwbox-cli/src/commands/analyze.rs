//! `hwbox analyze` subcommand: human-readable incident verdict, correlations, and timeline.

use std::path::PathBuf;

use hwbox_proto::ingest::{
    THROTTLE_FAN_FAULT, THROTTLE_POWER_LIMIT, THROTTLE_PROCHOT, THROTTLE_PSU_REDUNDANCY_LOST,
    THROTTLE_THERMAL, THROTTLE_VRM_ALERT,
};
use hwbox_proto::report::{Confidence, IncidentKind, IncidentReport};

use crate::config::HwboxConfig;
use crate::store::{format_utc_iso8601, IncidentStore};

pub fn run(args: &[String]) -> i32 {
    let mut target = "latest".to_string();
    let mut target_set = false;
    let mut state_dir: Option<PathBuf> = None;
    let mut config_path: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "-h" || arg == "--help" {
            println!(
                "Usage: hwbox analyze [latest|<incident_id>] [--state-dir DIR] [--config PATH]"
            );
            return 0;
        }
        if let Some(val) = arg.strip_prefix("--state-dir=") {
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
        } else if arg.starts_with('-') {
            eprintln!("error: unknown option '{arg}' for analyze");
            return 1;
        } else if !target_set {
            target = arg.to_string();
            target_set = true;
        } else {
            eprintln!("error: unexpected positional argument '{arg}'");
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

    let report = match store.load_incident(&target) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("error: {e}");
            return 1;
        }
    };

    print!("{}", render_report(&report));
    0
}

pub fn render_report(report: &IncidentReport) -> String {
    let mut out = String::new();
    let kind_str = match report.kind {
        IncidentKind::BootCollect => "boot_collect",
        IncidentKind::RuntimeFault => "runtime_fault",
    };
    let conf_str = match report.verdict.confidence {
        Confidence::High => "high",
        Confidence::Medium => "medium",
        Confidence::Low => "low",
    };

    out.push_str(&format!("Incident:    {}\n", report.incident_id));
    out.push_str(&format!("Kind:        {kind_str}\n"));
    out.push_str(&format!(
        "Created:     {} ({})\n",
        format_utc_iso8601(report.created_at_s),
        report.created_at_s
    ));
    out.push_str(&format!("Boot ID:     {}\n", report.boot_id));
    if let Some(ref prev) = report.prev_boot_id {
        out.push_str(&format!("Prev Boot:   {prev}\n"));
    }
    out.push_str(&format!(
        "Host:        {} (kernel={}, arch={}, lockdown={}, secure_boot={})\n",
        report.host.hostname,
        report.host.kernel,
        report.host.arch,
        report.host.lockdown,
        match report.host.secure_boot {
            Some(true) => "enabled",
            Some(false) => "disabled",
            None => "unknown",
        }
    ));

    out.push_str("\n=== VERDICT ===\n");
    out.push_str(&format!(
        "Priority:    {}\n",
        report.verdict.priority.as_str()
    ));
    out.push_str(&format!(
        "Category:    {}\n",
        report.verdict.category.as_str()
    ));
    out.push_str(&format!("Confidence:  {conf_str}\n"));
    out.push_str(&format!("Summary:     {}\n", report.verdict.summary));

    if !report.verdict.primary_evidence_ids.is_empty() {
        out.push_str(&format!(
            "Primary:     {}\n",
            report.verdict.primary_evidence_ids.join(", ")
        ));
    }
    if !report.verdict.secondary_evidence_ids.is_empty() {
        out.push_str(&format!(
            "Secondary:   {}\n",
            report.verdict.secondary_evidence_ids.join(", ")
        ));
    }
    if !report.verdict.conflicts.is_empty() {
        out.push_str("Conflicts:\n");
        for conflict in &report.verdict.conflicts {
            out.push_str(&format!("  [CONFLICT] {conflict}\n"));
        }
    }

    if report.bmc_clock.bmc_present {
        out.push_str("\n=== BMC CLOCK ===\n");
        out.push_str(&format!(
            "Valid:       {} (delta_s={:?}, host_s={:?}, bmc_s={:?})\n",
            report.bmc_clock.bmc_clock_valid,
            report.bmc_clock.delta_s,
            report.bmc_clock.host_sample_s,
            report.bmc_clock.bmc_sample_s
        ));
    }

    if let Some(ref srs) = report.silent_reset_summary {
        out.push_str("\n=== SILENT RESET / PRE-DEATH BLACKBOX SUMMARY ===\n");
        out.push_str(&format!("10s Frames:      {}\n", srs.window_frames_10s));
        if let Some(w) = srs.peak_pkg_power_w {
            out.push_str(&format!("Peak Pkg Power:  {w:.2} W\n"));
        }
        if let Some(w) = srs.peak_psu_input_w {
            out.push_str(&format!("Peak PSU Input:  {w:.2} W\n"));
        }
        if let Some(t) = srs.peak_cpu_temp_c {
            out.push_str(&format!("Peak CPU Temp:   {t:.2} C\n"));
        }
        if let Some(t) = srs.peak_dimm_temp_c {
            out.push_str(&format!("Peak DIMM Temp:  {t:.2} C\n"));
        }
        if let Some(t) = srs.peak_vrm_temp_c {
            out.push_str(&format!("Peak VRM Temp:   {t:.2} C\n"));
        }
        if let Some(mhz) = srs.peak_core_mhz {
            out.push_str(&format!("Peak Core Freq:  {mhz} MHz\n"));
        }
        if let Some(mv) = srs.min_vcore_mv {
            out.push_str(&format!("Min Vcore:       {mv} mV\n"));
        }
        if let Some(dw) = srs.delta_pkg_power_w {
            out.push_str(&format!("3s dPkg Power:   {dw:+.2} W\n"));
        }
        if let Some(db) = srs.delta_cpu_busy_pct {
            out.push_str(&format!("3s dCPU Busy:    {db:+.2} %\n"));
        }
        out.push_str(&format!(
            "Throttle Flags:  0x{:08x} ({})\n",
            srs.throttle_flags_seen,
            format_throttle_flags(srs.throttle_flags_seen)
        ));
        if !srs.precursor_soft_errors_5m.is_empty() {
            out.push_str("Precursors (5m):\n");
            for item in &srs.precursor_soft_errors_5m {
                out.push_str(&format!("  - {item}\n"));
            }
        }
    }

    if !report.correlations.is_empty() {
        out.push_str("\n=== CORRELATIONS ===\n");
        for grp in &report.correlations {
            let subs: Vec<&str> = grp.subsystems.iter().map(|s| s.as_str()).collect();
            out.push_str(&format!(
                "  - {:?} [{}] ({}): {}\n",
                grp.key,
                subs.join("+"),
                grp.event_ids.join(", "),
                grp.summary
            ));
        }
    }

    if !report.timeline.is_empty() {
        out.push_str("\n=== TIMELINE ===\n");
        for entry in &report.timeline {
            let ts = match entry.aligned_ts_s {
                Some(s) => format_utc_iso8601(s),
                None => "unaligned           ".to_string(),
            };
            out.push_str(&format!(
                "  {ts} [{:<7}] {:<14} ({}) {}\n",
                entry.severity.as_str().to_ascii_uppercase(),
                entry.subsystem.as_str(),
                entry.event_id,
                entry.summary
            ));
        }
    }

    if !report.collectors_status.is_empty() {
        out.push_str("\n=== COLLECTORS ===\n");
        for cs in &report.collectors_status {
            let detail = cs.detail.as_deref().unwrap_or("");
            if detail.is_empty() {
                out.push_str(&format!("  - {:<16} {:?}\n", cs.name, cs.status));
            } else {
                out.push_str(&format!("  - {:<16} {:?} ({detail})\n", cs.name, cs.status));
            }
        }
    }

    out
}

fn format_throttle_flags(flags: u32) -> String {
    if flags == 0 {
        return "none".to_string();
    }
    let mut parts = Vec::new();
    if (flags & THROTTLE_PROCHOT) != 0 {
        parts.push("PROCHOT");
    }
    if (flags & THROTTLE_THERMAL) != 0 {
        parts.push("THERMAL");
    }
    if (flags & THROTTLE_POWER_LIMIT) != 0 {
        parts.push("POWER_LIMIT");
    }
    if (flags & THROTTLE_PSU_REDUNDANCY_LOST) != 0 {
        parts.push("PSU_REDUNDANCY_LOST");
    }
    if (flags & THROTTLE_VRM_ALERT) != 0 {
        parts.push("VRM_ALERT");
    }
    if (flags & THROTTLE_FAN_FAULT) != 0 {
        parts.push("FAN_FAULT");
    }
    if parts.is_empty() {
        "unknown".to_string()
    } else {
        parts.join("|")
    }
}
