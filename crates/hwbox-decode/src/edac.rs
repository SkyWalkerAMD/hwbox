//! EDAC `dimm*`/`csrow*` delta tracker, 5-minute CE storm detector, counter-reset guard,
//! and SMBIOS Type 17 DIMM cross-mapping.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use hwbox_proto::api::sanitize_control_chars;
use hwbox_proto::fault::{CorrelationKey, FaultEvent, Severity, Subsystem};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::smbios::SmbiosDimm;

/// 5-minute sliding window in monotonic nanoseconds for EDAC CE storm detection.
pub const EDAC_CE_STORM_WINDOW_NS: u64 = 300 * 1_000_000_000;
/// Single-DIMM CE delta threshold within 5 minutes to trigger `EDAC_CE_STORM`.
pub const EDAC_SINGLE_DIMM_STORM_THRESHOLD: u64 = 10;
/// Host-wide CE delta threshold within 5 minutes to trigger `EDAC_CE_STORM`.
pub const EDAC_TOTAL_STORM_THRESHOLD: u64 = 50;
/// Escalation threshold where `EDAC_CE_STORM` upgrades from `Warning` to `Error`.
pub const EDAC_CE_STORM_ERROR_THRESHOLD: u64 = 100;

/// Point-in-time EDAC counter sample for one DIMM or csrow.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EdacDimmSample {
    pub mc: String,
    pub dimm_id: String,
    pub label: String,
    pub ce_count: u64,
    pub ue_count: u64,
    pub size_mb: Option<u64>,
    pub mem_type: Option<String>,
}

/// Stateful EDAC monitor for `watch` mode delta tracking and 5-minute CE storm sliding windows.
#[derive(Debug, Clone, Default)]
pub struct EdacMonitorState {
    baselines: BTreeMap<(String, String), (u64, u64)>,
    per_dimm_ce_window: BTreeMap<(String, String), VecDeque<(u64, u64)>>,
    total_ce_window: VecDeque<(u64, u64)>,
    next_event_seq: u64,
}

impl EdacMonitorState {
    pub fn new() -> Self {
        Self::default()
    }

    /// Evaluate an initial boot-time EDAC snapshot (delegates to module-level helper).
    pub fn snapshot_initial_events(
        samples: &[EdacDimmSample],
        dimms: &[SmbiosDimm],
    ) -> Vec<FaultEvent> {
        snapshot_initial_events(samples, dimms)
    }

    /// Seed baselines from a snapshot without emitting delta events.
    pub fn seed_baseline(&mut self, samples: &[EdacDimmSample]) {
        for sample in samples {
            let key = sample_key(sample);
            self.baselines
                .insert(key, (sample.ce_count, sample.ue_count));
        }
    }

    /// Process a new EDAC poll at explicit monotonic timestamp `now_mono_ns`.
    pub fn update(
        &mut self,
        now_mono_ns: u64,
        samples: &[EdacDimmSample],
        dimms: &[SmbiosDimm],
    ) -> Vec<FaultEvent> {
        self.prune_windows(now_mono_ns);

        let mut events = Vec::new();
        let mut host_delta_ce: u64 = 0;
        let mut host_contributing_keys: Vec<CorrelationKey> = Vec::new();
        let mut host_contributing_dimms: Vec<String> = Vec::new();

        for sample in samples {
            let key = sample_key(sample);
            let matched_dimm = match_smbios_dimm(&sample.label, dimms);
            let corr_keys = build_correlation_keys(sample, matched_dimm);

            let Some(&(prev_ce, prev_ue)) = self.baselines.get(&key) else {
                // First observation establishes baseline without emitting spurious delta alerts.
                self.baselines
                    .insert(key, (sample.ce_count, sample.ue_count));
                continue;
            };

            if sample.ce_count < prev_ce || sample.ue_count < prev_ue {
                // Counter decreased (EDAC module reload / register reset): reset baseline cleanly.
                self.baselines
                    .insert(key.clone(), (sample.ce_count, sample.ue_count));
                self.per_dimm_ce_window.remove(&key);
                let mut ev = self.make_event(
                    "reset",
                    sample,
                    Severity::Info,
                    "EDAC_COUNTER_RESET",
                    format!(
                        "EDAC counter reset on {}/{} ({}): CE {}->{}, UE {}->{}",
                        sanitize_control_chars(&sample.mc),
                        sanitize_control_chars(&sample.dimm_id),
                        display_locator(sample, matched_dimm),
                        prev_ce,
                        sample.ce_count,
                        prev_ue,
                        sample.ue_count
                    ),
                    corr_keys,
                    build_sample_details(
                        sample,
                        matched_dimm,
                        json!({
                            "prev_ce_count": prev_ce,
                            "prev_ue_count": prev_ue,
                        }),
                    ),
                );
                ev.timestamp_ns = i64::try_from(now_mono_ns).ok();
                events.push(ev);
                continue;
            }

            let delta_ce = sample.ce_count - prev_ce;
            let delta_ue = sample.ue_count - prev_ue;
            self.baselines
                .insert(key.clone(), (sample.ce_count, sample.ue_count));

            if delta_ue > 0 {
                let mut ev = self.make_event(
                    "ue",
                    sample,
                    Severity::Fatal,
                    "EDAC_MEM_UE",
                    format!(
                        "EDAC uncorrectable memory error (+{} UE, total {}) on {}/{} ({})",
                        delta_ue,
                        sample.ue_count,
                        sanitize_control_chars(&sample.mc),
                        sanitize_control_chars(&sample.dimm_id),
                        display_locator(sample, matched_dimm)
                    ),
                    corr_keys.clone(),
                    build_sample_details(
                        sample,
                        matched_dimm,
                        json!({
                            "delta_ue": delta_ue,
                            "delta_ce": delta_ce,
                        }),
                    ),
                );
                ev.timestamp_ns = i64::try_from(now_mono_ns).ok();
                events.push(ev);
            }

            if delta_ce > 0 {
                host_delta_ce = host_delta_ce.saturating_add(delta_ce);
                for k in &corr_keys {
                    if !host_contributing_keys.contains(k) {
                        host_contributing_keys.push(k.clone());
                    }
                }
                host_contributing_dimms.push(format!(
                    "{}/{}",
                    sanitize_control_chars(&sample.mc),
                    sanitize_control_chars(&sample.dimm_id)
                ));

                let dimm_queue = self.per_dimm_ce_window.entry(key).or_default();
                dimm_queue.push_back((now_mono_ns, delta_ce));
                let dimm_window_ce = sum_window(dimm_queue);

                let ce_severity = if delta_ce >= EDAC_SINGLE_DIMM_STORM_THRESHOLD
                    || dimm_window_ce >= EDAC_SINGLE_DIMM_STORM_THRESHOLD
                {
                    Severity::Warning
                } else {
                    Severity::Info
                };

                let mut ce_ev = self.make_event(
                    "ce",
                    sample,
                    ce_severity,
                    "EDAC_MEM_CE",
                    format!(
                        "EDAC correctable memory error (+{} CE, total {}, 5m window {}) on {}/{} ({})",
                        delta_ce,
                        sample.ce_count,
                        dimm_window_ce,
                        sanitize_control_chars(&sample.mc),
                        sanitize_control_chars(&sample.dimm_id),
                        display_locator(sample, matched_dimm)
                    ),
                    corr_keys.clone(),
                    build_sample_details(
                        sample,
                        matched_dimm,
                        json!({
                            "delta_ce": delta_ce,
                            "window_ce_5m": dimm_window_ce,
                            "window_seconds": EDAC_CE_STORM_WINDOW_NS / 1_000_000_000,
                        }),
                    ),
                );
                ce_ev.timestamp_ns = i64::try_from(now_mono_ns).ok();
                events.push(ce_ev);

                if dimm_window_ce >= EDAC_SINGLE_DIMM_STORM_THRESHOLD {
                    let storm_sev = if dimm_window_ce >= EDAC_CE_STORM_ERROR_THRESHOLD {
                        Severity::Error
                    } else {
                        Severity::Warning
                    };
                    let mut storm_ev = self.make_event(
                        "storm",
                        sample,
                        storm_sev,
                        "EDAC_CE_STORM",
                        format!(
                            "EDAC CE storm on {}/{} ({}): {} CEs in 5m window (threshold {})",
                            sanitize_control_chars(&sample.mc),
                            sanitize_control_chars(&sample.dimm_id),
                            display_locator(sample, matched_dimm),
                            dimm_window_ce,
                            EDAC_SINGLE_DIMM_STORM_THRESHOLD
                        ),
                        corr_keys,
                        build_sample_details(
                            sample,
                            matched_dimm,
                            json!({
                                "scope": "dimm",
                                "delta_ce": delta_ce,
                                "window_ce_5m": dimm_window_ce,
                                "threshold": EDAC_SINGLE_DIMM_STORM_THRESHOLD,
                                "window_seconds": EDAC_CE_STORM_WINDOW_NS / 1_000_000_000,
                            }),
                        ),
                    );
                    storm_ev.timestamp_ns = i64::try_from(now_mono_ns).ok();
                    events.push(storm_ev);
                }
            }
        }

        if host_delta_ce > 0 {
            self.total_ce_window.push_back((now_mono_ns, host_delta_ce));
            let host_window_ce = sum_window(&self.total_ce_window);
            if host_window_ce >= EDAC_TOTAL_STORM_THRESHOLD {
                self.next_event_seq = self.next_event_seq.saturating_add(1);
                let storm_sev = if host_window_ce >= EDAC_CE_STORM_ERROR_THRESHOLD {
                    Severity::Error
                } else {
                    Severity::Warning
                };
                let mut ev = FaultEvent::new(
                    format!("edac-host-storm-{}", self.next_event_seq),
                    Subsystem::MemoryEdac,
                    storm_sev,
                    "EDAC_CE_STORM",
                    format!(
                        "Host-wide EDAC CE storm: {} CEs in 5m window (threshold {})",
                        host_window_ce, EDAC_TOTAL_STORM_THRESHOLD
                    ),
                );
                ev.timestamp_ns = i64::try_from(now_mono_ns).ok();
                ev.correlation_keys = host_contributing_keys;
                ev.details = json!({
                    "source": "edac",
                    "scope": "host",
                    "delta_ce": host_delta_ce,
                    "window_ce_5m": host_window_ce,
                    "threshold": EDAC_TOTAL_STORM_THRESHOLD,
                    "window_seconds": EDAC_CE_STORM_WINDOW_NS / 1_000_000_000,
                    "contributing_dimms": host_contributing_dimms,
                });
                events.push(ev);
            }
        }

        events
    }

    fn prune_windows(&mut self, now_mono_ns: u64) {
        prune_queue(&mut self.total_ce_window, now_mono_ns);
        for queue in self.per_dimm_ce_window.values_mut() {
            prune_queue(queue, now_mono_ns);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn make_event(
        &mut self,
        tag: &str,
        sample: &EdacDimmSample,
        severity: Severity,
        code: &str,
        summary: String,
        correlation_keys: Vec<CorrelationKey>,
        details: serde_json::Value,
    ) -> FaultEvent {
        self.next_event_seq = self.next_event_seq.saturating_add(1);
        let id = format!(
            "edac-{}-{}-{}-{}",
            tag,
            sanitize_id_segment(&sample.mc),
            sanitize_id_segment(&sample.dimm_id),
            self.next_event_seq
        );
        let mut ev = FaultEvent::new(id, Subsystem::MemoryEdac, severity, code, summary);
        ev.correlation_keys = correlation_keys;
        ev.details = details;
        ev
    }
}

/// Evaluate boot-time `collect` EDAC counter snapshot without stateful delta tracking.
pub fn snapshot_initial_events(
    samples: &[EdacDimmSample],
    dimms: &[SmbiosDimm],
) -> Vec<FaultEvent> {
    let mut events = Vec::new();
    let mut total_ce: u64 = 0;
    let mut host_corr_keys: Vec<CorrelationKey> = Vec::new();
    let mut seen_keys: BTreeSet<CorrelationKey> = BTreeSet::new();

    for (idx, sample) in samples.iter().enumerate() {
        let matched_dimm = match_smbios_dimm(&sample.label, dimms);
        let corr_keys = build_correlation_keys(sample, matched_dimm);

        if sample.ue_count > 0 {
            let mut ev = FaultEvent::new(
                format!(
                    "edac-init-ue-{}-{}-{}",
                    sanitize_id_segment(&sample.mc),
                    sanitize_id_segment(&sample.dimm_id),
                    idx
                ),
                Subsystem::MemoryEdac,
                Severity::Fatal,
                "EDAC_MEM_UE",
                format!(
                    "EDAC uncorrectable memory error count {} observed on {}/{} ({})",
                    sample.ue_count,
                    sanitize_control_chars(&sample.mc),
                    sanitize_control_chars(&sample.dimm_id),
                    display_locator(sample, matched_dimm)
                ),
            );
            ev.correlation_keys = corr_keys.clone();
            ev.details =
                build_sample_details(sample, matched_dimm, json!({ "initial_snapshot": true }));
            events.push(ev);
        }

        if sample.ce_count > 0 {
            total_ce = total_ce.saturating_add(sample.ce_count);
            for k in &corr_keys {
                if seen_keys.insert(k.clone()) {
                    host_corr_keys.push(k.clone());
                }
            }

            let ce_sev = if sample.ce_count >= EDAC_SINGLE_DIMM_STORM_THRESHOLD {
                Severity::Warning
            } else {
                Severity::Info
            };
            let mut ce_ev = FaultEvent::new(
                format!(
                    "edac-init-ce-{}-{}-{}",
                    sanitize_id_segment(&sample.mc),
                    sanitize_id_segment(&sample.dimm_id),
                    idx
                ),
                Subsystem::MemoryEdac,
                ce_sev,
                "EDAC_MEM_CE",
                format!(
                    "EDAC correctable memory error count {} observed on {}/{} ({})",
                    sample.ce_count,
                    sanitize_control_chars(&sample.mc),
                    sanitize_control_chars(&sample.dimm_id),
                    display_locator(sample, matched_dimm)
                ),
            );
            ce_ev.correlation_keys = corr_keys.clone();
            ce_ev.details =
                build_sample_details(sample, matched_dimm, json!({ "initial_snapshot": true }));
            events.push(ce_ev);

            if sample.ce_count >= EDAC_SINGLE_DIMM_STORM_THRESHOLD {
                let storm_sev = if sample.ce_count >= EDAC_CE_STORM_ERROR_THRESHOLD {
                    Severity::Error
                } else {
                    Severity::Warning
                };
                let mut storm_ev = FaultEvent::new(
                    format!(
                        "edac-init-storm-{}-{}-{}",
                        sanitize_id_segment(&sample.mc),
                        sanitize_id_segment(&sample.dimm_id),
                        idx
                    ),
                    Subsystem::MemoryEdac,
                    storm_sev,
                    "EDAC_CE_STORM",
                    format!(
                        "EDAC high CE count ({}) on {}/{} ({})",
                        sample.ce_count,
                        sanitize_control_chars(&sample.mc),
                        sanitize_control_chars(&sample.dimm_id),
                        display_locator(sample, matched_dimm)
                    ),
                );
                storm_ev.correlation_keys = corr_keys;
                storm_ev.details = build_sample_details(
                    sample,
                    matched_dimm,
                    json!({
                        "initial_snapshot": true,
                        "scope": "dimm",
                        "threshold": EDAC_SINGLE_DIMM_STORM_THRESHOLD,
                    }),
                );
                events.push(storm_ev);
            }
        }
    }

    if total_ce >= EDAC_TOTAL_STORM_THRESHOLD {
        let storm_sev = if total_ce >= EDAC_CE_STORM_ERROR_THRESHOLD {
            Severity::Error
        } else {
            Severity::Warning
        };
        let mut ev = FaultEvent::new(
            "edac-init-host-storm",
            Subsystem::MemoryEdac,
            storm_sev,
            "EDAC_CE_STORM",
            format!(
                "Host-wide EDAC high CE count ({} total, threshold {})",
                total_ce, EDAC_TOTAL_STORM_THRESHOLD
            ),
        );
        ev.correlation_keys = host_corr_keys;
        ev.details = json!({
            "source": "edac",
            "initial_snapshot": true,
            "scope": "host",
            "total_ce_count": total_ce,
            "threshold": EDAC_TOTAL_STORM_THRESHOLD,
        });
        events.push(ev);
    }

    events
}

/// Cross-map an EDAC DIMM label against SMBIOS Type 17 records using case-insensitive trimmed
/// matching on `device_locator`, `bank_locator`, and combined/tokenized forms.
pub fn match_smbios_dimm<'a>(label: &str, dimms: &'a [SmbiosDimm]) -> Option<&'a SmbiosDimm> {
    let norm_label = normalize_locator(label);
    if norm_label.is_empty() {
        return None;
    }

    // Pass 1: exact match on device_locator.
    for dimm in dimms {
        let dev = normalize_locator(&dimm.device_locator);
        if !dev.is_empty() && dev == norm_label {
            return Some(dimm);
        }
    }

    // Pass 2: exact match on bank_locator.
    for dimm in dimms {
        let bank = normalize_locator(&dimm.bank_locator);
        if !bank.is_empty() && bank == norm_label {
            return Some(dimm);
        }
    }

    // Pass 3: combined bank + device locator or token match inside compound EDAC labels.
    let label_tokens: Vec<&str> = norm_label
        .split(|c: char| c.is_whitespace() || matches!(c, '/' | ':' | ',' | '|' | '(' | ')'))
        .filter(|t| !t.is_empty())
        .collect();

    for dimm in dimms {
        let dev = normalize_locator(&dimm.device_locator);
        let bank = normalize_locator(&dimm.bank_locator);
        if !dev.is_empty()
            && !bank.is_empty()
            && (norm_label == format!("{bank} {dev}")
                || norm_label == format!("{bank}/{dev}")
                || norm_label == format!("{dev} {bank}")
                || norm_label == format!("{dev}/{bank}"))
        {
            return Some(dimm);
        }
        if !dev.is_empty() && label_tokens.iter().any(|&tok| tok == dev) {
            return Some(dimm);
        }
    }

    None
}

fn normalize_locator(s: &str) -> String {
    sanitize_control_chars(s).trim().to_ascii_lowercase()
}

fn sample_key(sample: &EdacDimmSample) -> (String, String) {
    (sample.mc.clone(), sample.dimm_id.clone())
}

fn prune_queue(queue: &mut VecDeque<(u64, u64)>, now_mono_ns: u64) {
    while let Some(&(ts, _)) = queue.front() {
        if now_mono_ns.saturating_sub(ts) > EDAC_CE_STORM_WINDOW_NS {
            queue.pop_front();
        } else {
            break;
        }
    }
}

fn sum_window(queue: &VecDeque<(u64, u64)>) -> u64 {
    queue
        .iter()
        .fold(0u64, |acc, &(_, count)| acc.saturating_add(count))
}

fn display_locator(sample: &EdacDimmSample, dimm: Option<&SmbiosDimm>) -> String {
    if let Some(d) = dimm {
        let loc = sanitize_control_chars(d.device_locator.trim());
        if !loc.is_empty() {
            return loc;
        }
    }
    let lbl = sanitize_control_chars(sample.label.trim());
    if !lbl.is_empty() {
        lbl
    } else {
        format!(
            "{}/{}",
            sanitize_control_chars(&sample.mc),
            sanitize_control_chars(&sample.dimm_id)
        )
    }
}

fn build_correlation_keys(
    sample: &EdacDimmSample,
    dimm: Option<&SmbiosDimm>,
) -> Vec<CorrelationKey> {
    let mut keys = Vec::new();
    if let Some(d) = dimm {
        keys.push(CorrelationKey::SmbiosHandle(d.handle));
        let dev = sanitize_control_chars(d.device_locator.trim());
        if !dev.is_empty() {
            keys.push(CorrelationKey::DimmLocator(dev));
        } else {
            let lbl = sanitize_control_chars(sample.label.trim());
            if !lbl.is_empty() {
                keys.push(CorrelationKey::DimmLocator(lbl));
            }
        }
    } else {
        let lbl = sanitize_control_chars(sample.label.trim());
        if !lbl.is_empty() {
            keys.push(CorrelationKey::DimmLocator(lbl));
        }
    }
    keys
}

fn build_sample_details(
    sample: &EdacDimmSample,
    dimm: Option<&SmbiosDimm>,
    extra: serde_json::Value,
) -> serde_json::Value {
    let mut map = serde_json::Map::new();
    map.insert("source".into(), json!("edac"));
    map.insert("mc".into(), json!(sanitize_control_chars(&sample.mc)));
    map.insert(
        "dimm_id".into(),
        json!(sanitize_control_chars(&sample.dimm_id)),
    );
    map.insert("label".into(), json!(sanitize_control_chars(&sample.label)));
    map.insert("ce_count".into(), json!(sample.ce_count));
    map.insert("ue_count".into(), json!(sample.ue_count));
    if let Some(size) = sample.size_mb {
        map.insert("size_mb".into(), json!(size));
    }
    if let Some(ref mt) = sample.mem_type {
        map.insert("mem_type".into(), json!(sanitize_control_chars(mt)));
    }
    if let Some(d) = dimm {
        map.insert("smbios_handle".into(), json!(d.handle));
        map.insert(
            "device_locator".into(),
            json!(sanitize_control_chars(&d.device_locator)),
        );
        map.insert(
            "bank_locator".into(),
            json!(sanitize_control_chars(&d.bank_locator)),
        );
        map.insert(
            "manufacturer".into(),
            json!(sanitize_control_chars(&d.manufacturer)),
        );
        map.insert(
            "part_number".into(),
            json!(sanitize_control_chars(&d.part_number)),
        );
        map.insert("serial".into(), json!(sanitize_control_chars(&d.serial)));
    }
    if let serde_json::Value::Object(extra_map) = extra {
        for (k, v) in extra_map {
            map.insert(k, v);
        }
    }
    serde_json::Value::Object(map)
}

fn sanitize_id_segment(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    if out.is_empty() {
        "unknown".to_string()
    } else {
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_dimms() -> Vec<SmbiosDimm> {
        vec![
            SmbiosDimm {
                handle: 0x0012,
                size_mb: 65536,
                device_locator: "DIMM_A1".to_string(),
                bank_locator: "NODE 0 CHANNEL 0".to_string(),
                speed_mts: Some(4800),
                configured_speed_mts: Some(4800),
                extended_speed_mts: None,
                extended_configured_speed_mts: None,
                manufacturer: "SimMemory".to_string(),
                serial: "SN-SIM-0001".to_string(),
                part_number: "SIM-DDR5-64G".to_string(),
            },
            SmbiosDimm {
                handle: 0x0013,
                size_mb: 65536,
                device_locator: "DIMM_B1".to_string(),
                bank_locator: "NODE 0 CHANNEL 1".to_string(),
                speed_mts: Some(4800),
                configured_speed_mts: Some(4800),
                extended_speed_mts: None,
                extended_configured_speed_mts: None,
                manufacturer: "SimMemory".to_string(),
                serial: "SN-SIM-0002".to_string(),
                part_number: "SIM-DDR5-64G".to_string(),
            },
        ]
    }

    fn make_sample(mc: &str, dimm_id: &str, label: &str, ce: u64, ue: u64) -> EdacDimmSample {
        EdacDimmSample {
            mc: mc.to_string(),
            dimm_id: dimm_id.to_string(),
            label: label.to_string(),
            ce_count: ce,
            ue_count: ue,
            size_mb: Some(65536),
            mem_type: Some("DDR5".to_string()),
        }
    }

    #[test]
    fn snapshot_initial_detects_ue_and_smbios_mapping() {
        let dimms = sample_dimms();
        let samples = vec![make_sample("mc0", "dimm0", "  dimm_a1 ", 0, 2)];
        let events = snapshot_initial_events(&samples, &dimms);
        assert_eq!(events.len(), 1);
        let ev = &events[0];
        assert_eq!(ev.code, "EDAC_MEM_UE");
        assert_eq!(ev.severity, Severity::Fatal);
        assert!(ev
            .correlation_keys
            .contains(&CorrelationKey::SmbiosHandle(0x0012)));
        assert!(ev
            .correlation_keys
            .contains(&CorrelationKey::DimmLocator("DIMM_A1".to_string())));
        assert_eq!(ev.details["manufacturer"], "SimMemory");
        assert_eq!(ev.details["part_number"], "SIM-DDR5-64G");
        assert_eq!(ev.details["serial"], "SN-SIM-0001");
    }

    #[test]
    fn update_sets_baseline_then_detects_ue_and_counter_reset() {
        let dimms = sample_dimms();
        let mut state = EdacMonitorState::default();

        // First observation only establishes baseline.
        let e0 = state.update(
            1_000,
            &[make_sample("mc0", "dimm0", "DIMM_A1", 5, 0)],
            &dimms,
        );
        assert!(e0.is_empty());

        // UE increments -> immediate Fatal EDAC_MEM_UE.
        let e1 = state.update(
            2_000,
            &[make_sample("mc0", "dimm0", "DIMM_A1", 5, 1)],
            &dimms,
        );
        assert_eq!(e1.len(), 1);
        assert_eq!(e1[0].code, "EDAC_MEM_UE");
        assert_eq!(e1[0].severity, Severity::Fatal);

        // Counter drops -> reset without underflow, emit EDAC_COUNTER_RESET Info.
        let e2 = state.update(
            3_000,
            &[make_sample("mc0", "dimm0", "DIMM_A1", 0, 0)],
            &dimms,
        );
        assert_eq!(e2.len(), 1);
        assert_eq!(e2[0].code, "EDAC_COUNTER_RESET");
        assert_eq!(e2[0].severity, Severity::Info);
        assert_eq!(e2[0].details["prev_ce_count"], 5);
        assert_eq!(e2[0].details["prev_ue_count"], 1);

        // Subsequent delta works from new baseline (0, 0).
        let e3 = state.update(
            4_000,
            &[make_sample("mc0", "dimm0", "DIMM_A1", 2, 0)],
            &dimms,
        );
        assert_eq!(e3.len(), 1);
        assert_eq!(e3[0].code, "EDAC_MEM_CE");
        assert_eq!(e3[0].details["delta_ce"], 2);
    }

    #[test]
    fn single_dimm_ce_storm_sliding_window_and_expiry() {
        let dimms = sample_dimms();
        let mut state = EdacMonitorState::default();
        let t0 = 10_000_000_000u64;

        assert!(state
            .update(t0, &[make_sample("mc0", "dimm0", "DIMM_A1", 0, 0)], &dimms)
            .is_empty());

        // +6 CE at t0 + 10s -> below storm threshold (10).
        let e1 = state.update(
            t0 + 10_000_000_000,
            &[make_sample("mc0", "dimm0", "DIMM_A1", 6, 0)],
            &dimms,
        );
        assert!(e1.iter().any(|e| e.code == "EDAC_MEM_CE"));
        assert!(!e1.iter().any(|e| e.code == "EDAC_CE_STORM"));

        // +4 CE at t0 + 200s -> 10 in 5m window -> EDAC_CE_STORM Warning.
        let e2 = state.update(
            t0 + 200_000_000_000,
            &[make_sample("mc0", "dimm0", "DIMM_A1", 10, 0)],
            &dimms,
        );
        let storm = e2
            .iter()
            .find(|e| e.code == "EDAC_CE_STORM")
            .expect("expected single-dimm storm");
        assert_eq!(storm.severity, Severity::Warning);
        assert_eq!(storm.details["window_ce_5m"], 10);

        // Advance beyond 5m from t0 + 10s (now at t0 + 350s): first +6 expired, only +4 remains.
        // Adding +3 -> window = 7 (< 10), so NO storm!
        let e3 = state.update(
            t0 + 350_000_000_000,
            &[make_sample("mc0", "dimm0", "DIMM_A1", 13, 0)],
            &dimms,
        );
        assert!(e3.iter().any(|e| e.code == "EDAC_MEM_CE"));
        assert!(!e3.iter().any(|e| e.code == "EDAC_CE_STORM"));

        // Large jump (+100) escalates storm to Severity::Error.
        let e4 = state.update(
            t0 + 360_000_000_000,
            &[make_sample("mc0", "dimm0", "DIMM_A1", 113, 0)],
            &dimms,
        );
        let err_storm = e4
            .iter()
            .find(|e| e.code == "EDAC_CE_STORM" && e.details["scope"] == "dimm")
            .expect("expected escalated storm");
        assert_eq!(err_storm.severity, Severity::Error);
    }

    #[test]
    fn host_wide_ce_storm_across_many_dimms() {
        let mut state = EdacMonitorState::default();
        let init: Vec<EdacDimmSample> = (0..10)
            .map(|i| make_sample("mc0", &format!("dimm{i}"), &format!("DIMM_{i}"), 0, 0))
            .collect();
        assert!(state.update(1_000, &init, &[]).is_empty());

        // Each DIMM adds 5 CEs (< 10 per DIMM), but host total is 50 (>= 50 host threshold).
        let next: Vec<EdacDimmSample> = (0..10)
            .map(|i| make_sample("mc0", &format!("dimm{i}"), &format!("DIMM_{i}"), 5, 0))
            .collect();
        let events = state.update(2_000, &next, &[]);
        let host_storms: Vec<&FaultEvent> = events
            .iter()
            .filter(|e| e.code == "EDAC_CE_STORM" && e.details["scope"] == "host")
            .collect();
        assert_eq!(host_storms.len(), 1);
        assert_eq!(host_storms[0].severity, Severity::Warning);
        assert_eq!(host_storms[0].details["window_ce_5m"], 50);
    }

    #[test]
    fn match_smbios_by_bank_locator_and_tokenized_label() {
        let dimms = sample_dimms();
        let by_bank = match_smbios_dimm("node 0 channel 1", &dimms).expect("bank match");
        assert_eq!(by_bank.handle, 0x0013);

        let by_token = match_smbios_dimm("CPU0:DIMM_A1", &dimms).expect("token match");
        assert_eq!(by_token.handle, 0x0012);
    }
}
