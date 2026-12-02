//! PCIe AER counter parser, delta monitor, 60-second correctable burst window,
//! link width degradation detector, and ASPM idle speed-downshift filter.

use std::collections::{BTreeMap, VecDeque};

use hwbox_proto::api::sanitize_control_chars;
use hwbox_proto::fault::{CorrelationKey, FaultEvent, Severity, Subsystem};
use serde::{Deserialize, Serialize};
use serde_json::json;

/// 60-second sliding window in monotonic nanoseconds for PCIe correctable AER bursts.
pub const PCIE_AER_BURST_WINDOW_NS: u64 = 60 * 1_000_000_000;
/// Correctable AER delta threshold within 60 seconds to trigger `PCIE_AER_COR_BURST`.
pub const PCIE_AER_COR_BURST_THRESHOLD: u64 = 20;

/// Parsed PCIe AER sysfs counter maps (`aer_dev_correctable`, `aer_dev_nonfatal`, `aer_dev_fatal`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PcieAerCounters {
    pub correctable: BTreeMap<String, u64>,
    pub nonfatal: BTreeMap<String, u64>,
    pub fatal: BTreeMap<String, u64>,
}

impl PcieAerCounters {
    /// Sum individual counter entries excluding `TOTAL_ERR_*` aggregate keys.
    pub fn total_excluding_aggregate(map: &BTreeMap<String, u64>) -> u64 {
        total_excluding_aggregate(map)
    }

    pub fn correctable_total(&self) -> u64 {
        effective_counter_total(&self.correctable)
    }

    pub fn nonfatal_total(&self) -> u64 {
        effective_counter_total(&self.nonfatal)
    }

    pub fn fatal_total(&self) -> u64 {
        effective_counter_total(&self.fatal)
    }
}

/// Point-in-time PCIe device link state and AER counter snapshot.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PcieDeviceSample {
    pub bdf: String,
    pub root_port_bdf: Option<String>,
    pub vendor: String,
    pub device: String,
    pub class: String,
    pub current_link_speed: Option<String>,
    pub max_link_speed: Option<String>,
    pub current_link_width: Option<u32>,
    pub max_link_width: Option<u32>,
    pub aer: PcieAerCounters,
}

/// Stateful PCIe AER monitor for `watch` mode delta tracking and 60s correctable bursts.
#[derive(Debug, Clone, Default)]
pub struct PcieAerMonitorState {
    baselines: BTreeMap<String, (u64, u64, u64)>,
    cor_window: BTreeMap<String, VecDeque<(u64, u64)>>,
    last_reported_degraded_width: BTreeMap<String, (u32, u32)>,
    next_event_seq: u64,
}

impl PcieAerMonitorState {
    pub fn new() -> Self {
        Self::default()
    }

    /// Evaluate a boot-time PCIe AER & link snapshot (delegates to module-level `evaluate_snapshot`).
    pub fn evaluate_snapshot(samples: &[PcieDeviceSample]) -> Vec<FaultEvent> {
        evaluate_snapshot(samples)
    }

    /// Process a new PCIe AER poll at explicit monotonic timestamp `now_mono_ns`.
    pub fn update(&mut self, now_mono_ns: u64, samples: &[PcieDeviceSample]) -> Vec<FaultEvent> {
        self.prune_windows(now_mono_ns);

        let mut events = Vec::new();
        for sample in samples {
            let bdf = normalize_bdf(&sample.bdf);
            if bdf.is_empty() {
                continue;
            }
            let corr_keys = build_correlation_keys(sample, &bdf);
            let cur_cor = sample.aer.correctable_total();
            let cur_nf = sample.aer.nonfatal_total();
            let cur_f = sample.aer.fatal_total();

            // Check link width degradation (never speed-only!).
            if let Some((cur_w, max_w)) = degraded_link_width(sample) {
                let should_report = match self.last_reported_degraded_width.get(&bdf) {
                    None => true,
                    Some(&(prev_cur, prev_max)) => cur_w < prev_cur || max_w != prev_max,
                };
                if should_report {
                    self.last_reported_degraded_width
                        .insert(bdf.clone(), (cur_w, max_w));
                    let mut ev = self.make_event(
                        "width",
                        &bdf,
                        Severity::Warning,
                        "PCIE_LINK_WIDTH_DEGRADED",
                        format!("PCIe {bdf} link width degraded: x{cur_w} (max x{max_w})"),
                        corr_keys.clone(),
                        build_device_details(sample, &bdf, false, json!({})),
                    );
                    ev.timestamp_ns = i64::try_from(now_mono_ns).ok();
                    events.push(ev);
                }
            } else {
                // Link width recovered; clear remembered state so future drops report again.
                self.last_reported_degraded_width.remove(&bdf);
            }

            let Some(&(prev_cor, prev_nf, prev_f)) = self.baselines.get(&bdf) else {
                self.baselines.insert(bdf, (cur_cor, cur_nf, cur_f));
                continue;
            };

            if cur_cor < prev_cor || cur_nf < prev_nf || cur_f < prev_f {
                // Device reset or counter rollover: re-baseline without underflow.
                self.baselines.insert(bdf.clone(), (cur_cor, cur_nf, cur_f));
                self.cor_window.remove(&bdf);
                let mut ev = self.make_event(
                    "reset",
                    &bdf,
                    Severity::Info,
                    "PCIE_AER_COUNTER_RESET",
                    format!(
                        "PCIe {bdf} AER counters reset: cor {prev_cor}->{cur_cor}, nonfatal {prev_nf}->{cur_nf}, fatal {prev_f}->{cur_f}"
                    ),
                    corr_keys,
                    build_device_details(
                        sample,
                        &bdf,
                        false,
                        json!({
                            "prev_correctable": prev_cor,
                            "prev_nonfatal": prev_nf,
                            "prev_fatal": prev_f,
                        }),
                    ),
                );
                ev.timestamp_ns = i64::try_from(now_mono_ns).ok();
                events.push(ev);
                continue;
            }

            let delta_cor = cur_cor - prev_cor;
            let delta_nf = cur_nf - prev_nf;
            let delta_f = cur_f - prev_f;
            self.baselines.insert(bdf.clone(), (cur_cor, cur_nf, cur_f));

            if delta_f > 0 {
                let mut ev = self.make_event(
                    "fatal",
                    &bdf,
                    Severity::Fatal,
                    "PCIE_AER_FATAL",
                    format!("PCIe {bdf} fatal AER error (+{delta_f}, total {cur_f})"),
                    corr_keys.clone(),
                    build_device_details(
                        sample,
                        &bdf,
                        true,
                        json!({
                            "delta_fatal": delta_f,
                            "fatal_total": cur_f,
                            "fatal_counters": &sample.aer.fatal,
                        }),
                    ),
                );
                ev.timestamp_ns = i64::try_from(now_mono_ns).ok();
                events.push(ev);
            }

            if delta_nf > 0 {
                let mut ev = self.make_event(
                    "nonfatal",
                    &bdf,
                    Severity::Error,
                    "PCIE_AER_NONFATAL",
                    format!("PCIe {bdf} non-fatal AER error (+{delta_nf}, total {cur_nf})"),
                    corr_keys.clone(),
                    build_device_details(
                        sample,
                        &bdf,
                        true,
                        json!({
                            "delta_nonfatal": delta_nf,
                            "nonfatal_total": cur_nf,
                            "nonfatal_counters": &sample.aer.nonfatal,
                        }),
                    ),
                );
                ev.timestamp_ns = i64::try_from(now_mono_ns).ok();
                events.push(ev);
            }

            if delta_cor > 0 {
                let queue = self.cor_window.entry(bdf.clone()).or_default();
                queue.push_back((now_mono_ns, delta_cor));
                let window_cor = queue
                    .iter()
                    .fold(0u64, |acc, &(_, c)| acc.saturating_add(c));
                if window_cor >= PCIE_AER_COR_BURST_THRESHOLD {
                    let mut ev = self.make_event(
                        "cor-burst",
                        &bdf,
                        Severity::Warning,
                        "PCIE_AER_COR_BURST",
                        format!(
                            "PCIe {bdf} correctable AER burst: {window_cor} errors in 60s window (threshold {PCIE_AER_COR_BURST_THRESHOLD})"
                        ),
                        corr_keys,
                        build_device_details(
                            sample,
                            &bdf,
                            true,
                            json!({
                                "delta_correctable": delta_cor,
                                "window_cor_60s": window_cor,
                                "threshold": PCIE_AER_COR_BURST_THRESHOLD,
                                "window_seconds": PCIE_AER_BURST_WINDOW_NS / 1_000_000_000,
                                "correctable_counters": &sample.aer.correctable,
                            }),
                        ),
                    );
                    ev.timestamp_ns = i64::try_from(now_mono_ns).ok();
                    events.push(ev);
                }
            }
        }

        events
    }

    fn prune_windows(&mut self, now_mono_ns: u64) {
        for queue in self.cor_window.values_mut() {
            while let Some(&(ts, _)) = queue.front() {
                if now_mono_ns.saturating_sub(ts) > PCIE_AER_BURST_WINDOW_NS {
                    queue.pop_front();
                } else {
                    break;
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn make_event(
        &mut self,
        tag: &str,
        bdf: &str,
        severity: Severity,
        code: &str,
        summary: String,
        correlation_keys: Vec<CorrelationKey>,
        details: serde_json::Value,
    ) -> FaultEvent {
        self.next_event_seq = self.next_event_seq.saturating_add(1);
        let id = format!(
            "pcie-{}-{}-{}",
            tag,
            bdf.replace([':', '.'], "_"),
            self.next_event_seq
        );
        let mut ev = FaultEvent::new(id, Subsystem::PcieAer, severity, code, summary);
        ev.correlation_keys = correlation_keys;
        ev.details = details;
        ev
    }
}

/// Parse Linux sysfs PCIe AER key-value text (`"KEY VALUE"` per line).
pub fn parse_aer_kv_text(text: &str) -> BTreeMap<String, u64> {
    let mut map = BTreeMap::new();
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.split_whitespace();
        let Some(raw_key) = parts.next() else {
            continue;
        };
        let Some(raw_val) = parts.next() else {
            continue;
        };
        let key = sanitize_control_chars(raw_key.trim_end_matches(':'));
        if key.is_empty() {
            continue;
        }
        let parsed = if let Some(hex) = raw_val
            .strip_prefix("0x")
            .or_else(|| raw_val.strip_prefix("0X"))
        {
            u64::from_str_radix(hex, 16).ok()
        } else {
            raw_val.parse::<u64>().ok()
        };
        if let Some(val) = parsed {
            map.insert(key, val);
        }
    }
    map
}

/// Sum individual AER error counts while excluding `TOTAL_ERR_*` aggregate summary keys.
pub fn total_excluding_aggregate(map: &BTreeMap<String, u64>) -> u64 {
    map.iter()
        .filter(|(k, _)| !is_aggregate_key(k))
        .fold(0u64, |acc, (_, &v)| acc.saturating_add(v))
}

fn is_aggregate_key(key: &str) -> bool {
    key.starts_with("TOTAL_ERR_")
}

fn effective_counter_total(map: &BTreeMap<String, u64>) -> u64 {
    let individual = total_excluding_aggregate(map);
    if individual > 0 {
        return individual;
    }
    map.iter()
        .filter(|(k, _)| is_aggregate_key(k))
        .fold(0u64, |acc, (_, &v)| acc.saturating_add(v))
}

/// Evaluate a boot-time snapshot of PCIe devices.
///
/// - `fatal > 0` => `PCIE_AER_FATAL` (`Fatal`)
/// - `nonfatal > 0` => `PCIE_AER_NONFATAL` (`Error`)
/// - `current_link_width < max_link_width` => `PCIE_LINK_WIDTH_DEGRADED` (`Warning`)
/// - Speed-only downshifts with zero AER errors NEVER emit alerts (ASPM idle filter).
pub fn evaluate_snapshot(samples: &[PcieDeviceSample]) -> Vec<FaultEvent> {
    let mut events = Vec::new();
    for (idx, sample) in samples.iter().enumerate() {
        let bdf = normalize_bdf(&sample.bdf);
        if bdf.is_empty() {
            continue;
        }
        let corr_keys = build_correlation_keys(sample, &bdf);
        let bdf_slug = bdf.replace([':', '.'], "_");
        let fatal_total = sample.aer.fatal_total();
        let nonfatal_total = sample.aer.nonfatal_total();

        if fatal_total > 0 {
            let mut ev = FaultEvent::new(
                format!("pcie-init-fatal-{bdf_slug}-{idx}"),
                Subsystem::PcieAer,
                Severity::Fatal,
                "PCIE_AER_FATAL",
                format!("PCIe {bdf} fatal AER errors observed (count {fatal_total})"),
            );
            ev.correlation_keys = corr_keys.clone();
            ev.details = build_device_details(
                sample,
                &bdf,
                true,
                json!({
                    "initial_snapshot": true,
                    "fatal_total": fatal_total,
                    "fatal_counters": &sample.aer.fatal,
                }),
            );
            events.push(ev);
        }

        if nonfatal_total > 0 {
            let mut ev = FaultEvent::new(
                format!("pcie-init-nonfatal-{bdf_slug}-{idx}"),
                Subsystem::PcieAer,
                Severity::Error,
                "PCIE_AER_NONFATAL",
                format!("PCIe {bdf} non-fatal AER errors observed (count {nonfatal_total})"),
            );
            ev.correlation_keys = corr_keys.clone();
            ev.details = build_device_details(
                sample,
                &bdf,
                true,
                json!({
                    "initial_snapshot": true,
                    "nonfatal_total": nonfatal_total,
                    "nonfatal_counters": &sample.aer.nonfatal,
                }),
            );
            events.push(ev);
        }

        if let Some((cur_w, max_w)) = degraded_link_width(sample) {
            let mut ev = FaultEvent::new(
                format!("pcie-init-width-{bdf_slug}-{idx}"),
                Subsystem::PcieAer,
                Severity::Warning,
                "PCIE_LINK_WIDTH_DEGRADED",
                format!("PCIe {bdf} link width degraded: x{cur_w} (max x{max_w})"),
            );
            ev.correlation_keys = corr_keys;
            ev.details =
                build_device_details(sample, &bdf, false, json!({ "initial_snapshot": true }));
            events.push(ev);
        }
    }
    events
}

fn normalize_bdf(raw: &str) -> String {
    sanitize_control_chars(raw).trim().to_ascii_lowercase()
}

fn build_correlation_keys(sample: &PcieDeviceSample, bdf: &str) -> Vec<CorrelationKey> {
    let mut keys = vec![CorrelationKey::PcieBdf(bdf.to_string())];
    if let Some(ref rp) = sample.root_port_bdf {
        let norm_rp = normalize_bdf(rp);
        if !norm_rp.is_empty() && norm_rp != bdf {
            keys.push(CorrelationKey::PcieBdf(norm_rp));
        }
    }
    keys
}

fn degraded_link_width(sample: &PcieDeviceSample) -> Option<(u32, u32)> {
    match (sample.current_link_width, sample.max_link_width) {
        (Some(cur), Some(max)) if max > 0 && cur < max => Some((cur, max)),
        _ => None,
    }
}

fn parse_link_speed_gts(raw: &str) -> Option<f64> {
    let token = raw.split_whitespace().next()?;
    let val = token.parse::<f64>().ok()?;
    if val.is_finite() && val > 0.0 {
        Some(val)
    } else {
        None
    }
}

fn is_link_speed_degraded(sample: &PcieDeviceSample) -> bool {
    match (&sample.current_link_speed, &sample.max_link_speed) {
        (Some(cur_s), Some(max_s)) => {
            match (parse_link_speed_gts(cur_s), parse_link_speed_gts(max_s)) {
                (Some(cur), Some(max)) => cur + 1e-6 < max,
                _ => false,
            }
        }
        _ => false,
    }
}

fn build_device_details(
    sample: &PcieDeviceSample,
    bdf: &str,
    include_speed_degradation: bool,
    extra: serde_json::Value,
) -> serde_json::Value {
    let mut map = serde_json::Map::new();
    map.insert("source".into(), json!("pcie_aer"));
    map.insert("bdf".into(), json!(bdf));
    if let Some(ref rp) = sample.root_port_bdf {
        let norm_rp = normalize_bdf(rp);
        if !norm_rp.is_empty() {
            map.insert("root_port_bdf".into(), json!(norm_rp));
        }
    }
    map.insert(
        "vendor".into(),
        json!(sanitize_control_chars(&sample.vendor)),
    );
    map.insert(
        "device".into(),
        json!(sanitize_control_chars(&sample.device)),
    );
    map.insert("class".into(), json!(sanitize_control_chars(&sample.class)));
    if let Some(cur_w) = sample.current_link_width {
        map.insert("current_link_width".into(), json!(cur_w));
    }
    if let Some(max_w) = sample.max_link_width {
        map.insert("max_link_width".into(), json!(max_w));
    }
    if include_speed_degradation {
        let speed_degraded = is_link_speed_degraded(sample);
        map.insert("link_speed_degraded".into(), json!(speed_degraded));
        if let Some(ref cur_s) = sample.current_link_speed {
            map.insert(
                "current_link_speed".into(),
                json!(sanitize_control_chars(cur_s)),
            );
        }
        if let Some(ref max_s) = sample.max_link_speed {
            map.insert(
                "max_link_speed".into(),
                json!(sanitize_control_chars(max_s)),
            );
        }
    }
    if let serde_json::Value::Object(extra_map) = extra {
        for (k, v) in extra_map {
            map.insert(k, v);
        }
    }
    serde_json::Value::Object(map)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_device(bdf: &str) -> PcieDeviceSample {
        PcieDeviceSample {
            bdf: bdf.to_string(),
            root_port_bdf: Some("0000:3a:00.0".to_string()),
            vendor: "0x10de".to_string(),
            device: "0x26b5".to_string(),
            class: "0x030200".to_string(),
            current_link_speed: Some("16.0 GT/s PCIe".to_string()),
            max_link_speed: Some("16.0 GT/s PCIe".to_string()),
            current_link_width: Some(16),
            max_link_width: Some(16),
            aer: PcieAerCounters::default(),
        }
    }

    #[test]
    fn parse_aer_kv_and_exclude_aggregate() {
        let raw = "\
RxErr 1
BadTLP 3
BadDLLP 2
TOTAL_ERR_COR 6
badline
# comment
";
        let map = parse_aer_kv_text(raw);
        assert_eq!(map.get("BadTLP"), Some(&3));
        assert_eq!(map.get("TOTAL_ERR_COR"), Some(&6));
        assert_eq!(total_excluding_aggregate(&map), 6);

        let counters = PcieAerCounters {
            correctable: map,
            ..Default::default()
        };
        assert_eq!(counters.correctable_total(), 6);

        // Aggregate-only fallback still works safely.
        let agg_only = parse_aer_kv_text("TOTAL_ERR_FATAL 4\n");
        assert_eq!(total_excluding_aggregate(&agg_only), 0);
        let c2 = PcieAerCounters {
            fatal: agg_only,
            ..Default::default()
        };
        assert_eq!(c2.fatal_total(), 4);
    }

    #[test]
    fn aspm_speed_downshift_without_aer_emits_zero_events() {
        let mut dev = make_device("0000:3b:00.0");
        dev.current_link_speed = Some("2.5 GT/s PCIe".to_string());
        dev.max_link_speed = Some("16.0 GT/s PCIe".to_string());

        assert!(evaluate_snapshot(&[dev.clone()]).is_empty());

        let mut state = PcieAerMonitorState::default();
        assert!(state.update(1_000, &[dev.clone()]).is_empty());
        assert!(state.update(2_000, &[dev]).is_empty());
    }

    #[test]
    fn snapshot_detects_fatal_nonfatal_width_and_attaches_speed_on_aer() {
        let mut dev = make_device("0000:3B:00.0");
        dev.current_link_speed = Some("8.0 GT/s PCIe".to_string());
        dev.max_link_speed = Some("16.0 GT/s PCIe".to_string());
        dev.current_link_width = Some(8);
        dev.max_link_width = Some(16);
        dev.aer.fatal = parse_aer_kv_text("SurpriseDown 1\nTOTAL_ERR_FATAL 1\n");
        dev.aer.nonfatal = parse_aer_kv_text("CmpltTO 2\nTOTAL_ERR_NONFATAL 2\n");

        let events = evaluate_snapshot(&[dev]);
        assert_eq!(events.len(), 3);

        let fatal = events.iter().find(|e| e.code == "PCIE_AER_FATAL").unwrap();
        assert_eq!(fatal.severity, Severity::Fatal);
        assert_eq!(fatal.details["link_speed_degraded"], true);
        assert!(fatal
            .correlation_keys
            .contains(&CorrelationKey::PcieBdf("0000:3b:00.0".to_string())));
        assert!(fatal
            .correlation_keys
            .contains(&CorrelationKey::PcieBdf("0000:3a:00.0".to_string())));

        let nf = events
            .iter()
            .find(|e| e.code == "PCIE_AER_NONFATAL")
            .unwrap();
        assert_eq!(nf.severity, Severity::Error);
        assert_eq!(nf.details["link_speed_degraded"], true);

        let width = events
            .iter()
            .find(|e| e.code == "PCIE_LINK_WIDTH_DEGRADED")
            .unwrap();
        assert_eq!(width.severity, Severity::Warning);
    }

    #[test]
    fn update_cor_burst_window_and_counter_reset() {
        let mut state = PcieAerMonitorState::default();
        let mut dev = make_device("0000:41:00.0");
        dev.current_link_speed = Some("8.0 GT/s PCIe".to_string());
        let t0 = 100_000_000_000u64;

        // Baseline
        assert!(state.update(t0, &[dev.clone()]).is_empty());

        // +12 correctable at t0 + 10s (below 20)
        dev.aer.correctable = parse_aer_kv_text("BadTLP 12\nTOTAL_ERR_COR 12\n");
        assert!(state.update(t0 + 10_000_000_000, &[dev.clone()]).is_empty());

        // +8 correctable at t0 + 50s -> 20 in 60s window => PCIE_AER_COR_BURST
        dev.aer.correctable = parse_aer_kv_text("BadTLP 20\nTOTAL_ERR_COR 20\n");
        let burst = state.update(t0 + 50_000_000_000, &[dev.clone()]);
        assert_eq!(burst.len(), 1);
        assert_eq!(burst[0].code, "PCIE_AER_COR_BURST");
        assert_eq!(burst[0].severity, Severity::Warning);
        assert_eq!(burst[0].details["window_cor_60s"], 20);
        assert_eq!(burst[0].details["link_speed_degraded"], true);

        // Counter drops -> reset without underflow
        dev.aer.correctable = parse_aer_kv_text("BadTLP 0\nTOTAL_ERR_COR 0\n");
        let reset = state.update(t0 + 55_000_000_000, &[dev.clone()]);
        assert_eq!(reset.len(), 1);
        assert_eq!(reset[0].code, "PCIE_AER_COUNTER_RESET");
        assert_eq!(reset[0].severity, Severity::Info);

        // Advance past 60s window: +5 -> no burst
        dev.aer.correctable = parse_aer_kv_text("BadTLP 5\nTOTAL_ERR_COR 5\n");
        assert!(state.update(t0 + 130_000_000_000, &[dev]).is_empty());
    }
}
