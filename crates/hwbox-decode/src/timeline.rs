//! Cross-subsystem hardware correlation (PCIe BDF, SMBIOS Handle <-> DIMM Locator)
//! and aligned timeline builder.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};

use hwbox_proto::api::sanitize_control_chars;
use hwbox_proto::fault::{CorrelationKey, FaultEvent, Subsystem};
use hwbox_proto::report::{CorrelationGroup, TimelineEntry};

use crate::smbios::SmbiosDimm;

#[derive(Debug, Default)]
struct GroupAccumulator {
    subsystems: BTreeSet<Subsystem>,
    event_ids: Vec<String>,
    seen_event_ids: BTreeSet<String>,
}

/// Group events sharing a hardware correlation key (`PcieBdf`, `SmbiosHandle`, `DimmLocator`, or
/// `CpuSocket`), resolving `DimmLocator <-> SmbiosHandle` via `dimms` so CPER memory module
/// handles and EDAC DIMM labels merge into a single `CorrelationGroup`.
pub fn build_correlations(events: &[FaultEvent], dimms: &[SmbiosDimm]) -> Vec<CorrelationGroup> {
    let mut groups: BTreeMap<CorrelationKey, GroupAccumulator> = BTreeMap::new();
    let mut locator_display: BTreeMap<String, String> = BTreeMap::new();

    for event in events {
        let mut canonical_keys: BTreeSet<CorrelationKey> = BTreeSet::new();
        for key in &event.correlation_keys {
            match key {
                CorrelationKey::PcieBdf(bdf) => {
                    let norm = sanitize_control_chars(bdf).trim().to_ascii_lowercase();
                    if !norm.is_empty() {
                        canonical_keys.insert(CorrelationKey::PcieBdf(norm));
                    }
                }
                CorrelationKey::SmbiosHandle(handle) => {
                    canonical_keys.insert(CorrelationKey::SmbiosHandle(*handle));
                }
                CorrelationKey::DimmLocator(loc) => {
                    let cleaned = sanitize_control_chars(loc).trim().to_string();
                    if cleaned.is_empty() {
                        continue;
                    }
                    if let Some(dimm) = find_matching_dimm(&cleaned, dimms) {
                        canonical_keys.insert(CorrelationKey::SmbiosHandle(dimm.handle));
                    } else {
                        let norm_key = cleaned.to_ascii_lowercase();
                        locator_display.entry(norm_key.clone()).or_insert(cleaned);
                        canonical_keys.insert(CorrelationKey::DimmLocator(norm_key));
                    }
                }
                CorrelationKey::CpuSocket(socket) => {
                    canonical_keys.insert(CorrelationKey::CpuSocket(*socket));
                }
                CorrelationKey::BootId(_) => {
                    // BootId is shared by all events in an incident, not a hardware correlation.
                }
            }
        }

        for canon_key in canonical_keys {
            let entry = groups.entry(canon_key).or_default();
            entry.subsystems.insert(event.subsystem);
            if entry.seen_event_ids.insert(event.event_id.clone()) {
                entry.event_ids.push(event.event_id.clone());
            }
        }
    }

    let mut out = Vec::new();
    for (raw_key, acc) in groups {
        if acc.event_ids.len() < 2 {
            continue;
        }
        let key = match raw_key {
            CorrelationKey::DimmLocator(norm) => {
                let display = locator_display.get(&norm).cloned().unwrap_or(norm);
                CorrelationKey::DimmLocator(display)
            }
            other => other,
        };
        let subsystems: Vec<Subsystem> = acc.subsystems.into_iter().collect();
        let sub_names: Vec<&'static str> = subsystems.iter().map(Subsystem::as_str).collect();
        let summary = format_group_summary(&key, dimms, acc.event_ids.len(), &sub_names);
        out.push(CorrelationGroup {
            key,
            subsystems,
            event_ids: acc.event_ids,
            summary,
        });
    }

    out
}

/// Build an ordered timeline sorted by `aligned_ts_s` ascending (`None` last), then `event_id`.
pub fn build_timeline(events: &[FaultEvent]) -> Vec<TimelineEntry> {
    let mut entries: Vec<TimelineEntry> = events
        .iter()
        .map(|ev| {
            let source = ev
                .details
                .get("source")
                .and_then(|v| v.as_str())
                .map(|s| sanitize_control_chars(s.trim()))
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| ev.subsystem.as_str().to_string());
            TimelineEntry {
                aligned_ts_s: ev.aligned_ts_s,
                source,
                subsystem: ev.subsystem,
                severity: ev.severity,
                event_id: ev.event_id.clone(),
                summary: ev.summary.clone(),
            }
        })
        .collect();

    entries.sort_by(|a, b| match (a.aligned_ts_s, b.aligned_ts_s) {
        (Some(ta), Some(tb)) => ta.cmp(&tb).then_with(|| a.event_id.cmp(&b.event_id)),
        (Some(_), None) => Ordering::Less,
        (None, Some(_)) => Ordering::Greater,
        (None, None) => a.event_id.cmp(&b.event_id),
    });

    entries
}

fn find_matching_dimm<'a>(locator: &str, dimms: &'a [SmbiosDimm]) -> Option<&'a SmbiosDimm> {
    let norm = sanitize_control_chars(locator).trim().to_ascii_lowercase();
    if norm.is_empty() {
        return None;
    }

    for dimm in dimms {
        let dev = sanitize_control_chars(&dimm.device_locator)
            .trim()
            .to_ascii_lowercase();
        if !dev.is_empty() && dev == norm {
            return Some(dimm);
        }
    }

    for dimm in dimms {
        let bank = sanitize_control_chars(&dimm.bank_locator)
            .trim()
            .to_ascii_lowercase();
        if !bank.is_empty() && bank == norm {
            return Some(dimm);
        }
    }

    let tokens: Vec<&str> = norm
        .split(|c: char| c.is_whitespace() || matches!(c, '/' | ':' | ',' | '|' | '(' | ')'))
        .filter(|t| !t.is_empty())
        .collect();

    for dimm in dimms {
        let dev = sanitize_control_chars(&dimm.device_locator)
            .trim()
            .to_ascii_lowercase();
        let bank = sanitize_control_chars(&dimm.bank_locator)
            .trim()
            .to_ascii_lowercase();
        if !dev.is_empty()
            && !bank.is_empty()
            && (norm == format!("{bank} {dev}")
                || norm == format!("{bank}/{dev}")
                || norm == format!("{dev} {bank}")
                || norm == format!("{dev}/{bank}"))
        {
            return Some(dimm);
        }
        if !dev.is_empty() && tokens.iter().any(|&tok| tok == dev) {
            return Some(dimm);
        }
    }

    None
}

fn format_group_summary(
    key: &CorrelationKey,
    dimms: &[SmbiosDimm],
    event_count: usize,
    sub_names: &[&'static str],
) -> String {
    let subs = sub_names.join(", ");
    match key {
        CorrelationKey::PcieBdf(bdf) => {
            format!("PCIe {bdf}: {event_count} correlated events across {subs}")
        }
        CorrelationKey::SmbiosHandle(handle) => {
            if let Some(dimm) = dimms.iter().find(|d| d.handle == *handle) {
                let loc = sanitize_control_chars(dimm.device_locator.trim());
                let serial = sanitize_control_chars(dimm.serial.trim());
                if !loc.is_empty() && !serial.is_empty() {
                    return format!(
                        "SMBIOS handle 0x{handle:04x} ({loc}, {serial}): {event_count} correlated events across {subs}"
                    );
                }
                if !loc.is_empty() {
                    return format!(
                        "SMBIOS handle 0x{handle:04x} ({loc}): {event_count} correlated events across {subs}"
                    );
                }
            }
            format!("SMBIOS handle 0x{handle:04x}: {event_count} correlated events across {subs}")
        }
        CorrelationKey::DimmLocator(loc) => {
            format!("DIMM {loc}: {event_count} correlated events across {subs}")
        }
        CorrelationKey::CpuSocket(socket) => {
            format!("CPU socket {socket}: {event_count} correlated events across {subs}")
        }
        CorrelationKey::BootId(boot) => {
            format!("Boot {boot}: {event_count} correlated events across {subs}")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hwbox_proto::fault::Severity;
    use serde_json::json;

    #[test]
    fn merges_cper_smbios_handle_and_edac_dimm_locator_into_one_group() {
        let dimms = vec![SmbiosDimm {
            handle: 0x0012,
            size_mb: 65536,
            device_locator: "DIMM_A1".to_string(),
            bank_locator: "BANK 0".to_string(),
            speed_mts: Some(4800),
            configured_speed_mts: Some(4800),
            extended_speed_mts: None,
            extended_configured_speed_mts: None,
            manufacturer: "SimMemory".to_string(),
            serial: "SN-SIM-0001".to_string(),
            part_number: "SIM-64G".to_string(),
        }];

        let mut cper_ev = FaultEvent::new(
            "cper-mem-1",
            Subsystem::AcpiCper,
            Severity::Fatal,
            "CPER_MEM_UE",
            "CPER uncorrectable memory error",
        );
        cper_ev
            .correlation_keys
            .push(CorrelationKey::SmbiosHandle(0x0012));

        let mut edac_ev = FaultEvent::new(
            "edac-mem-1",
            Subsystem::MemoryEdac,
            Severity::Fatal,
            "EDAC_MEM_UE",
            "EDAC uncorrectable memory error on DIMM_A1",
        );
        edac_ev
            .correlation_keys
            .push(CorrelationKey::DimmLocator("dimm_a1".to_string()));

        let groups = build_correlations(&[cper_ev, edac_ev], &dimms);
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].key, CorrelationKey::SmbiosHandle(0x0012));
        assert_eq!(groups[0].event_ids, vec!["cper-mem-1", "edac-mem-1"]);
        assert_eq!(
            groups[0].subsystems,
            vec![Subsystem::MemoryEdac, Subsystem::AcpiCper]
        );
        assert!(groups[0].summary.contains("DIMM_A1"));
        assert!(groups[0].summary.contains("SN-SIM-0001"));
    }

    #[test]
    fn correlates_pcie_bdf_case_insensitively_across_subsystems() {
        let mut aer_ev = FaultEvent::new(
            "pcie-1",
            Subsystem::PcieAer,
            Severity::Fatal,
            "PCIE_AER_FATAL",
            "Fatal AER on 0000:3b:00.0",
        );
        aer_ev
            .correlation_keys
            .push(CorrelationKey::PcieBdf("0000:3B:00.0".to_string()));

        let mut nvme_ev = FaultEvent::new(
            "nvme-1",
            Subsystem::StorageNvme,
            Severity::Error,
            "NVME_MEDIA_ERRORS",
            "NVMe media error",
        );
        nvme_ev
            .correlation_keys
            .push(CorrelationKey::PcieBdf("0000:3b:00.0".to_string()));

        // Isolated event should not create a single-event correlation group.
        let mut solo = FaultEvent::new(
            "pcie-solo",
            Subsystem::PcieAer,
            Severity::Warning,
            "PCIE_LINK_WIDTH_DEGRADED",
            "Other device",
        );
        solo.correlation_keys
            .push(CorrelationKey::PcieBdf("0000:99:00.0".to_string()));

        let groups = build_correlations(&[aer_ev, nvme_ev, solo], &[]);
        assert_eq!(groups.len(), 1);
        assert_eq!(
            groups[0].key,
            CorrelationKey::PcieBdf("0000:3b:00.0".to_string())
        );
        assert_eq!(groups[0].event_ids, vec!["pcie-1", "nvme-1"]);
    }

    #[test]
    fn timeline_sorts_aligned_ts_ascending_none_last_then_event_id() {
        let mut e1 = FaultEvent::new("ev-b", Subsystem::BmcIpmi, Severity::Fatal, "A", "b");
        e1.aligned_ts_s = Some(200);
        e1.details = json!({"source": "ipmi_sel"});

        let mut e2 = FaultEvent::new("ev-a", Subsystem::CpuMca, Severity::Fatal, "B", "a");
        e2.aligned_ts_s = Some(200);

        let mut e3 = FaultEvent::new(
            "ev-early",
            Subsystem::MemoryEdac,
            Severity::Warning,
            "C",
            "c",
        );
        e3.aligned_ts_s = Some(100);

        let e4 = FaultEvent::new("ev-none-z", Subsystem::Watchdog, Severity::Error, "D", "d");
        let e5 = FaultEvent::new("ev-none-a", Subsystem::Watchdog, Severity::Error, "E", "e");

        let timeline = build_timeline(&[e4, e1, e5, e2, e3]);
        let ids: Vec<&str> = timeline.iter().map(|t| t.event_id.as_str()).collect();
        assert_eq!(
            ids,
            vec!["ev-early", "ev-a", "ev-b", "ev-none-a", "ev-none-z"]
        );
        assert_eq!(timeline[2].source, "ipmi_sel");
        assert_eq!(timeline[1].source, "cpu_mca");
    }
}
