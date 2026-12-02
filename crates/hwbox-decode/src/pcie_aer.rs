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
    /// Optional `max_link_width` read from the device's direct parent PCIe bridge/root port.
    #[serde(default)]
    pub parent_max_link_width: Option<u32>,
    pub aer: PcieAerCounters,
}

/// Return `true` when `class_str` represents a PCI-to-PCI bridge (`0x0604xx`, e.g. `0x060400`
/// or `0x060401`), tolerating optional `0x`/`0X` prefixes and surrounding whitespace.
pub fn is_pcie_bridge_class(class_str: &str) -> bool {
    let trimmed = class_str.trim();
    if trimmed.is_empty() {
        return false;
    }
    let hex = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    if hex.is_empty() {
        return false;
    }
    match u32::from_str_radix(hex, 16) {
        Ok(val) => (val & 0xFFFF_FF00) == 0x060400,
        Err(_) => false,
    }
}

/// Compute the effective expected maximum link width for a PCIe device by clamping its
/// `max_link_width` against its direct parent bridge/root port's `parent_max_link_width`
/// when both are positive.
pub fn effective_max_link_width(sample: &PcieDeviceSample) -> Option<u32> {
    let dev_max = sample.max_link_width.filter(|&w| w > 0)?;
    Some(match sample.parent_max_link_width {
        Some(p) if p > 0 => dev_max.min(p),
        _ => dev_max,
    })
}

/// Stateful PCIe AER monitor for `watch` mode delta tracking and 60s correctable bursts.
#[derive(Debug, Clone, Default)]
pub struct PcieAerMonitorState {
    baselines: BTreeMap<String, (u64, u64, u64)>,
    cor_window: BTreeMap<String, VecDeque<(u64, u64)>>,
    width_baselines: BTreeMap<String, u32>,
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

        let aer_map = build_aer_presence_map(samples);
        let mut aer_inc_map: BTreeMap<String, bool> = BTreeMap::new();
        for s in samples {
            let bdf = normalize_bdf(&s.bdf);
            if bdf.is_empty() {
                continue;
            }
            if let Some(&(prev_cor, prev_nf, prev_f)) = self.baselines.get(&bdf) {
                let cur_cor = s.aer.correctable_total();
                let cur_nf = s.aer.nonfatal_total();
                let cur_f = s.aer.fatal_total();
                let inc = cur_cor > prev_cor || cur_nf > prev_nf || cur_f > prev_f;
                *aer_inc_map.entry(bdf).or_insert(false) |= inc;
            }
        }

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

            // PCIe bridges (0x0604xx) NEVER emit link width mismatch/degradation events;
            // non-bridge endpoints track baseline width and emit Warning on dynamic runtime drops
            // or when below effective max with AER errors present.
            if !is_pcie_bridge_class(&sample.class) {
                let eff_max_opt = effective_max_link_width(sample);
                let below_eff = below_expected_link_width(sample);
                let has_any_aer = sample_or_root_port_has_aer(sample, &aer_map);
                let has_aer_inc = sample_or_root_port_has_aer_flag(sample, &bdf, &aer_inc_map);

                if let Some(cur_w) = sample.current_link_width.filter(|&w| w > 0) {
                    match self.width_baselines.get(&bdf).copied() {
                        None => {
                            self.width_baselines.insert(bdf.clone(), cur_w);
                            if let Some((w, eff_max)) = below_eff {
                                if has_any_aer {
                                    self.last_reported_degraded_width
                                        .insert(bdf.clone(), (w, eff_max));
                                    let mut ev = self.make_event(
                                        "width",
                                        &bdf,
                                        Severity::Warning,
                                        "PCIE_LINK_WIDTH_DEGRADED",
                                        format!(
                                            "PCIe {bdf} link width degraded: x{w} (effective max x{eff_max}) with AER errors present"
                                        ),
                                        corr_keys.clone(),
                                        build_device_details(
                                            sample,
                                            &bdf,
                                            false,
                                            json!({
                                                "static_zero_aer": false,
                                                "effective_max_link_width": eff_max,
                                                "parent_max_link_width": sample.parent_max_link_width,
                                            }),
                                        ),
                                    );
                                    ev.timestamp_ns = i64::try_from(now_mono_ns).ok();
                                    events.push(ev);
                                }
                            }
                        }
                        Some(prev_w) => {
                            if cur_w < prev_w {
                                self.width_baselines.insert(bdf.clone(), cur_w);
                                let mut ev = self.make_event(
                                    "width-drop",
                                    &bdf,
                                    Severity::Warning,
                                    "PCIE_LINK_WIDTH_RUNTIME_DROP",
                                    format!(
                                        "PCIe {bdf} runtime link width drop: x{prev_w} -> x{cur_w}"
                                    ),
                                    corr_keys.clone(),
                                    build_device_details(
                                        sample,
                                        &bdf,
                                        false,
                                        json!({
                                            "runtime_drop": true,
                                            "prev_link_width": prev_w,
                                            "current_link_width": cur_w,
                                            "effective_max_link_width": eff_max_opt,
                                            "parent_max_link_width": sample.parent_max_link_width,
                                        }),
                                    ),
                                );
                                ev.timestamp_ns = i64::try_from(now_mono_ns).ok();
                                events.push(ev);
                            } else if cur_w > prev_w {
                                self.width_baselines.insert(bdf.clone(), cur_w);
                            }

                            if let Some((w, eff_max)) = below_eff {
                                if has_aer_inc
                                    && self.last_reported_degraded_width.get(&bdf)
                                        != Some(&(w, eff_max))
                                {
                                    self.last_reported_degraded_width
                                        .insert(bdf.clone(), (w, eff_max));
                                    let mut ev = self.make_event(
                                        "width",
                                        &bdf,
                                        Severity::Warning,
                                        "PCIE_LINK_WIDTH_DEGRADED",
                                        format!(
                                            "PCIe {bdf} link width degraded: x{w} (effective max x{eff_max}) with AER errors incrementing"
                                        ),
                                        corr_keys.clone(),
                                        build_device_details(
                                            sample,
                                            &bdf,
                                            false,
                                            json!({
                                                "static_zero_aer": false,
                                                "effective_max_link_width": eff_max,
                                                "parent_max_link_width": sample.parent_max_link_width,
                                            }),
                                        ),
                                    );
                                    ev.timestamp_ns = i64::try_from(now_mono_ns).ok();
                                    events.push(ev);
                                }
                            } else {
                                // Link width matches effective max; clear remembered state.
                                self.last_reported_degraded_width.remove(&bdf);
                            }
                        }
                    }
                }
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
/// - PCIe bridges (`0x0604xx`) NEVER emit `PCIE_LINK_WIDTH_*` events (AER counters still captured).
/// - Non-bridge endpoints with `0 < current_link_width < effective_max_link_width`:
///   - Zero AER on both endpoint & upstream Root Port => `PCIE_LINK_WIDTH_STATIC_MISMATCH` (`Info`)
///   - Any AER (> 0) on endpoint or upstream Root Port => `PCIE_LINK_WIDTH_DEGRADED` (`Warning`)
/// - Speed-only downshifts with zero AER errors NEVER emit alerts (ASPM idle filter).
pub fn evaluate_snapshot(samples: &[PcieDeviceSample]) -> Vec<FaultEvent> {
    let aer_map = build_aer_presence_map(samples);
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

        if let Some((cur_w, eff_max)) = below_expected_link_width(sample) {
            let has_aer = sample_or_root_port_has_aer(sample, &aer_map);
            let (sev, code, static_zero_aer, summary) = if has_aer {
                (
                    Severity::Warning,
                    "PCIE_LINK_WIDTH_DEGRADED",
                    false,
                    format!(
                        "PCIe {bdf} link width degraded: x{cur_w} (effective max x{eff_max}) with AER errors present"
                    ),
                )
            } else {
                (
                    Severity::Info,
                    "PCIE_LINK_WIDTH_STATIC_MISMATCH",
                    true,
                    format!(
                        "PCIe {bdf} static link width x{cur_w} below effective max x{eff_max} (zero AER)"
                    ),
                )
            };
            let mut ev = FaultEvent::new(
                format!("pcie-init-width-{bdf_slug}-{idx}"),
                Subsystem::PcieAer,
                sev,
                code,
                summary,
            );
            ev.correlation_keys = corr_keys;
            ev.details = build_device_details(
                sample,
                &bdf,
                false,
                json!({
                    "initial_snapshot": true,
                    "static_zero_aer": static_zero_aer,
                    "effective_max_link_width": eff_max,
                    "parent_max_link_width": sample.parent_max_link_width,
                }),
            );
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

fn build_aer_presence_map(samples: &[PcieDeviceSample]) -> BTreeMap<String, bool> {
    let mut map = BTreeMap::new();
    for sample in samples {
        let bdf = normalize_bdf(&sample.bdf);
        if bdf.is_empty() {
            continue;
        }
        let has_aer = sample.aer.correctable_total() > 0
            || sample.aer.nonfatal_total() > 0
            || sample.aer.fatal_total() > 0;
        *map.entry(bdf).or_insert(false) |= has_aer;
    }
    map
}

fn sample_or_root_port_has_aer(
    sample: &PcieDeviceSample,
    aer_map: &BTreeMap<String, bool>,
) -> bool {
    let own = sample.aer.correctable_total() > 0
        || sample.aer.nonfatal_total() > 0
        || sample.aer.fatal_total() > 0;
    if own {
        return true;
    }
    sample
        .root_port_bdf
        .as_deref()
        .map(normalize_bdf)
        .filter(|rp| !rp.is_empty())
        .and_then(|rp| aer_map.get(&rp).copied())
        .unwrap_or(false)
}

fn sample_or_root_port_has_aer_flag(
    sample: &PcieDeviceSample,
    norm_bdf: &str,
    flag_map: &BTreeMap<String, bool>,
) -> bool {
    if flag_map.get(norm_bdf).copied().unwrap_or(false) {
        return true;
    }
    sample
        .root_port_bdf
        .as_deref()
        .map(normalize_bdf)
        .filter(|rp| !rp.is_empty())
        .and_then(|rp| flag_map.get(&rp).copied())
        .unwrap_or(false)
}

fn below_expected_link_width(sample: &PcieDeviceSample) -> Option<(u32, u32)> {
    if is_pcie_bridge_class(&sample.class) {
        return None;
    }
    let eff_max = effective_max_link_width(sample)?;
    let cur = sample.current_link_width?;
    if cur > 0 && cur < eff_max {
        Some((cur, eff_max))
    } else {
        None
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
            parent_max_link_width: None,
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

    #[test]
    fn pcie_bridge_class_skips_width_events_while_preserving_aer() {
        assert!(is_pcie_bridge_class("0x060400"));
        assert!(is_pcie_bridge_class("0X060401"));
        assert!(is_pcie_bridge_class(" 060400 "));
        assert!(!is_pcie_bridge_class("0x030200"));
        assert!(!is_pcie_bridge_class("0x060000"));
        assert!(!is_pcie_bridge_class(""));
        assert!(!is_pcie_bridge_class("invalid"));

        // Bridge with x4 current vs x16 max and zero AER emits zero events.
        let mut bridge = make_device("0000:3a:00.0");
        bridge.root_port_bdf = None;
        bridge.class = "0x060400".to_string();
        bridge.current_link_width = Some(4);
        bridge.max_link_width = Some(16);
        assert!(evaluate_snapshot(&[bridge.clone()]).is_empty());

        // Subtractive bridge (0x060401) with fatal AER emits AER fatal, NEVER link width event.
        bridge.class = "0x060401".to_string();
        bridge.aer.fatal = parse_aer_kv_text("SurpriseDown 1\nTOTAL_ERR_FATAL 1\n");
        let events = evaluate_snapshot(&[bridge.clone()]);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].code, "PCIE_AER_FATAL");

        // In watch mode, bridge width changes NEVER emit PCIE_LINK_WIDTH_* either.
        let mut state = PcieAerMonitorState::default();
        bridge.aer.fatal.clear();
        assert!(state.update(1_000, &[bridge.clone()]).is_empty());
        bridge.current_link_width = Some(2);
        assert!(state.update(2_000, &[bridge]).is_empty());
    }

    #[test]
    fn parent_max_link_width_clamps_effective_max_and_silences_matched_slot() {
        let mut dev = make_device("0000:12:00.0");
        dev.current_link_width = Some(4);
        dev.max_link_width = Some(8);
        dev.parent_max_link_width = Some(4);

        assert_eq!(effective_max_link_width(&dev), Some(4));
        assert!(evaluate_snapshot(&[dev.clone()]).is_empty());

        let mut state = PcieAerMonitorState::default();
        assert!(state.update(1_000, &[dev.clone()]).is_empty());
        assert!(state.update(2_000, &[dev]).is_empty());

        // When parent_max_link_width is None or 0, falls back to dev_max.
        let mut fallback = make_device("0000:12:00.1");
        fallback.max_link_width = Some(8);
        fallback.parent_max_link_width = Some(0);
        assert_eq!(effective_max_link_width(&fallback), Some(8));
    }

    #[test]
    fn static_zero_aer_endpoint_emits_info_while_endpoint_or_root_port_aer_emits_warning() {
        let mut rp = make_device("0000:3a:00.0");
        rp.root_port_bdf = None;
        rp.class = "0x060400".to_string();
        rp.current_link_width = Some(4);
        rp.max_link_width = Some(4);

        let mut ep = make_device("0000:3b:00.0");
        ep.root_port_bdf = Some("0000:3a:00.0".to_string());
        ep.current_link_width = Some(2);
        ep.max_link_width = Some(4);
        ep.parent_max_link_width = Some(4);

        // Both endpoint & root port have zero AER -> Info PCIE_LINK_WIDTH_STATIC_MISMATCH
        let static_events = evaluate_snapshot(&[rp.clone(), ep.clone()]);
        assert_eq!(static_events.len(), 1);
        assert_eq!(static_events[0].severity, Severity::Info);
        assert_eq!(static_events[0].code, "PCIE_LINK_WIDTH_STATIC_MISMATCH");
        assert_eq!(static_events[0].details["initial_snapshot"], true);
        assert_eq!(static_events[0].details["static_zero_aer"], true);
        assert_eq!(static_events[0].details["effective_max_link_width"], 4);
        assert_eq!(static_events[0].details["parent_max_link_width"], 4);

        // Upstream root port has correctable AER (> 0) -> Warning PCIE_LINK_WIDTH_DEGRADED!
        rp.aer.correctable = parse_aer_kv_text("BadTLP 1\nTOTAL_ERR_COR 1\n");
        let rp_aer_events = evaluate_snapshot(&[ep.clone(), rp.clone()]);
        assert_eq!(rp_aer_events.len(), 1);
        assert_eq!(rp_aer_events[0].severity, Severity::Warning);
        assert_eq!(rp_aer_events[0].code, "PCIE_LINK_WIDTH_DEGRADED");
        assert_eq!(rp_aer_events[0].details["static_zero_aer"], false);
        assert_eq!(rp_aer_events[0].details["effective_max_link_width"], 4);
        assert_eq!(rp_aer_events[0].details["parent_max_link_width"], 4);

        // Endpoint itself has correctable AER (> 0) -> Warning PCIE_LINK_WIDTH_DEGRADED!
        rp.aer.correctable.clear();
        ep.aer.correctable = parse_aer_kv_text("RxErr 2\nTOTAL_ERR_COR 2\n");
        let ep_aer_events = evaluate_snapshot(&[rp, ep]);
        assert_eq!(ep_aer_events.len(), 1);
        assert_eq!(ep_aer_events[0].severity, Severity::Warning);
        assert_eq!(ep_aer_events[0].code, "PCIE_LINK_WIDTH_DEGRADED");
        assert_eq!(ep_aer_events[0].details["static_zero_aer"], false);
    }

    #[test]
    fn watch_runtime_width_drop_emits_warning_and_static_zero_aer_is_silent() {
        let mut state = PcieAerMonitorState::default();

        // Device A: static mismatch x2/x4 with zero AER -> silent on initial watch observation
        let mut dev_a = make_device("0000:51:00.0");
        dev_a.current_link_width = Some(2);
        dev_a.max_link_width = Some(4);

        // Device B: healthy x16/x16 initially, then drops to x8 at runtime
        let mut dev_b = make_device("0000:52:00.0");
        dev_b.current_link_width = Some(16);
        dev_b.max_link_width = Some(16);

        assert!(state
            .update(1_000, &[dev_a.clone(), dev_b.clone()])
            .is_empty());

        // Dynamic runtime drop x16 -> x8 on Device B emits Warning PCIE_LINK_WIDTH_RUNTIME_DROP
        dev_b.current_link_width = Some(8);
        let evs = state.update(2_000, &[dev_a.clone(), dev_b.clone()]);
        assert_eq!(evs.len(), 1);
        assert_eq!(evs[0].severity, Severity::Warning);
        assert_eq!(evs[0].code, "PCIE_LINK_WIDTH_RUNTIME_DROP");
        assert_eq!(evs[0].details["runtime_drop"], true);
        assert_eq!(evs[0].details["prev_link_width"], 16);
        assert_eq!(evs[0].details["current_link_width"], 8);
        assert_eq!(evs[0].details["effective_max_link_width"], 16);

        // Steady x8 on next tick does not spam
        assert!(state
            .update(3_000, &[dev_a.clone(), dev_b.clone()])
            .is_empty());

        // AER increment on statically mismatched Device A escalates to Warning PCIE_LINK_WIDTH_DEGRADED once
        dev_a.aer.correctable = parse_aer_kv_text("BadTLP 1\nTOTAL_ERR_COR 1\n");
        let aer_esc = state.update(4_000, &[dev_a.clone(), dev_b.clone()]);
        assert_eq!(aer_esc.len(), 1);
        assert_eq!(aer_esc[0].severity, Severity::Warning);
        assert_eq!(aer_esc[0].code, "PCIE_LINK_WIDTH_DEGRADED");

        // Another small AER increment does not duplicate PCIE_LINK_WIDTH_DEGRADED
        dev_a.aer.correctable = parse_aer_kv_text("BadTLP 2\nTOTAL_ERR_COR 2\n");
        assert!(state.update(5_000, &[dev_a, dev_b]).is_empty());
    }
}
