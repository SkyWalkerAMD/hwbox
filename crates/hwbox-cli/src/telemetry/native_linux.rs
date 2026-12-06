//! Pure-Rust native Linux hwmon / RAPL powercap / cpufreq / procfs fallback provider.

use std::collections::{BTreeMap, BTreeSet};

use hwbox_os::{Clock, OsError, SysfsAccess};
use hwbox_proto::ingest::{
    IngestFrameV1, PRESENCE_CORE_MHZ_AVG, PRESENCE_CORE_MHZ_MAX, PRESENCE_CPU_BUSY,
    PRESENCE_CPU_TEMP, PRESENCE_DIMM_TEMP, PRESENCE_DRAM_POWER, PRESENCE_MEM_USED,
    PRESENCE_PKG_POWER, PRESENCE_PPT_LIMIT, PRESENCE_TJMAX, PRESENCE_VRM_TEMP,
};

const MIN_PPT_LIMIT_UW: u64 = 1_000;
const MAX_PPT_LIMIT_UW: u64 = 5_000_000_000;
const MAX_RAPL_POWER_MW: u64 = 5_000_000;
const MIN_CPUFREQ_KHZ: u64 = 100_000;
const MAX_CPUFREQ_KHZ: u64 = 15_000_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RaplDomainKind {
    Package,
    Dram,
    Other,
}

#[derive(Debug, Clone, Copy)]
struct RaplReading {
    energy_uj: u64,
    mono_ns: u64,
    max_range_uj: Option<u64>,
}

#[derive(Debug, Clone, Copy)]
struct CpuStatTotals {
    total: u64,
    idle: u64,
}

/// Stateful pure-Rust Linux sysfs/procfs telemetry collector.
///
/// Tracks previous RAPL energy counters (handling `max_energy_range_uj` wraparound)
/// and previous `/proc/stat` jiffies to compute power and CPU busy deltas without
/// spawning any external subprocesses. Strictly leaves `presence_mask` bits at 0
/// for any metric absent from `sysfs`.
#[derive(Debug, Default)]
pub struct NativeLinuxProvider {
    prev_rapl: BTreeMap<String, RaplReading>,
    prev_cpu_stat: Option<CpuStatTotals>,
}

impl NativeLinuxProvider {
    pub fn new() -> Self {
        Self::default()
    }

    /// Backfill ONLY metrics absent from `frame` (`presence_mask` bit == 0) using
    /// pure-Rust sysfs/procfs readers. Never overwrites any field already populated
    /// by a higher-priority provider and never modifies `provider_kind` / `provider_state`.
    pub fn backfill_missing_fields(
        &mut self,
        frame: &mut IngestFrameV1,
        sysfs: &dyn SysfsAccess,
        clock: &dyn Clock,
    ) -> usize {
        let mut populated = 0usize;
        populated += self.sample_hwmon(frame, sysfs);
        populated += self.sample_thermal_zones(frame, sysfs);
        populated += self.sample_rapl(frame, sysfs, clock);
        populated += self.sample_cpufreq(frame, sysfs);
        populated += self.sample_cpu_busy(frame, sysfs);
        populated += self.sample_meminfo(frame, sysfs);
        populated
    }

    /// Sample all available sysfs/procfs metrics into `frame` without overwriting
    /// metrics already populated by a higher-priority provider. Returns the count
    /// of newly populated fields.
    pub fn sample_into_frame(
        &mut self,
        frame: &mut IngestFrameV1,
        sysfs: &dyn SysfsAccess,
        clock: &dyn Clock,
    ) -> usize {
        self.backfill_missing_fields(frame, sysfs, clock)
    }

    fn sample_thermal_zones(&self, frame: &mut IngestFrameV1, sysfs: &dyn SysfsAccess) -> usize {
        if frame.has_presence(PRESENCE_CPU_TEMP) {
            return 0;
        }
        let Some(mc) = read_thermal_zone_cpu_temp_mc(sysfs) else {
            return 0;
        };
        frame.set_cpu_temp_max_mc(Some(mc));
        1
    }

    fn sample_hwmon(&self, frame: &mut IngestFrameV1, sysfs: &dyn SysfsAccess) -> usize {
        if frame.has_presence(PRESENCE_CPU_TEMP)
            && frame.has_presence(PRESENCE_TJMAX)
            && frame.has_presence(PRESENCE_DIMM_TEMP)
            && frame.has_presence(PRESENCE_VRM_TEMP)
        {
            return 0;
        }
        let Ok(entries) = sysfs.list_dir("sys/class/hwmon") else {
            return 0;
        };

        let mut cpu_temp_max: Option<i32> = None;
        let mut tjmax_max: Option<i32> = None;
        let mut dimm_temp_max: Option<i32> = None;
        let mut vrm_temp_max: Option<i32> = None;
        let mut fallback_temp_max: Option<i32> = None;

        for hwmon in entries {
            if !hwmon.starts_with("hwmon") {
                continue;
            }
            let base = format!("sys/class/hwmon/{hwmon}");
            let chip_name = sysfs
                .read_to_string(&format!("{base}/name"))
                .map(|s| s.trim().to_ascii_lowercase())
                .unwrap_or_default();

            let Ok(files) = sysfs.list_dir(&base) else {
                continue;
            };
            for file in files {
                let Some(prefix) = file.strip_suffix("_input") else {
                    continue;
                };
                if !prefix.starts_with("temp") {
                    continue;
                }
                let Ok(raw_val) = sysfs.read_to_string(&format!("{base}/{file}")) else {
                    continue;
                };
                let Ok(mc) = raw_val.trim().parse::<i32>() else {
                    continue;
                };
                if !(-50_000..=200_000).contains(&mc) {
                    continue;
                }

                let label = sysfs
                    .read_to_string(&format!("{base}/{prefix}_label"))
                    .map(|s| s.trim().to_ascii_lowercase())
                    .unwrap_or_default();

                if is_hwmon_dimm(&chip_name, &label) {
                    update_max_i32(&mut dimm_temp_max, mc);
                } else if is_hwmon_vrm(&chip_name, &label) {
                    update_max_i32(&mut vrm_temp_max, mc);
                } else if is_hwmon_cpu(&chip_name, &label) {
                    update_max_i32(&mut cpu_temp_max, mc);
                    if let Ok(crit_raw) = sysfs.read_to_string(&format!("{base}/{prefix}_crit")) {
                        if let Ok(crit_mc) = crit_raw.trim().parse::<i32>() {
                            if (50_000..=150_000).contains(&crit_mc) {
                                update_max_i32(&mut tjmax_max, crit_mc);
                            }
                        }
                    }
                } else if chip_name.is_empty() && label.is_empty() {
                    update_max_i32(&mut fallback_temp_max, mc);
                }
            }
        }

        let effective_cpu = cpu_temp_max.or(fallback_temp_max);
        let mut count = 0usize;

        if !frame.has_presence(PRESENCE_CPU_TEMP) {
            if let Some(mc) = effective_cpu {
                frame.set_cpu_temp_max_mc(Some(mc));
                count += 1;
            }
        }
        if !frame.has_presence(PRESENCE_TJMAX) {
            if let Some(mc) = tjmax_max {
                frame.set_tjmax_mc(Some(mc));
                count += 1;
            }
        }
        if !frame.has_presence(PRESENCE_DIMM_TEMP) {
            if let Some(mc) = dimm_temp_max {
                frame.set_dimm_temp_max_mc(Some(mc));
                count += 1;
            }
        }
        if !frame.has_presence(PRESENCE_VRM_TEMP) {
            if let Some(mc) = vrm_temp_max {
                frame.set_vrm_temp_max_mc(Some(mc));
                count += 1;
            }
        }

        count
    }

    fn sample_rapl(
        &mut self,
        frame: &mut IngestFrameV1,
        sysfs: &dyn SysfsAccess,
        clock: &dyn Clock,
    ) -> usize {
        let Ok(top_entries) = sysfs.list_dir("sys/class/powercap") else {
            return 0;
        };

        // Collect unique RAPL domain paths (both top-level intel-rapl:0 / intel-rapl:0:0
        // and nested intel-rapl:0/intel-rapl:0:0), deduplicated by domain name.
        let mut domains: BTreeMap<String, String> = BTreeMap::new();
        let mut top_pkgs: Vec<String> = Vec::new();

        for entry in top_entries {
            if !entry.starts_with("intel-rapl:") {
                continue;
            }
            let rel = format!("sys/class/powercap/{entry}");
            domains.entry(entry.clone()).or_insert_with(|| rel.clone());
            // Single-colon entries like intel-rapl:0 may contain child sub-domains.
            if entry.matches(':').count() == 1 {
                top_pkgs.push(entry);
            }
        }

        for pkg in top_pkgs {
            let pkg_dir = format!("sys/class/powercap/{pkg}");
            if let Ok(sub_entries) = sysfs.list_dir(&pkg_dir) {
                for sub in sub_entries {
                    if sub.starts_with("intel-rapl:") {
                        let rel = format!("{pkg_dir}/{sub}");
                        domains.entry(sub).or_insert(rel);
                    }
                }
            }
        }

        if domains.is_empty() {
            return 0;
        }

        let now_ns = clock.now_monotonic_ns();
        let mut pkg_mw_total: u64 = 0;
        let mut pkg_seen = false;
        let mut dram_mw_total: u64 = 0;
        let mut dram_seen = false;
        let mut ppt_mw_total: u64 = 0;
        let mut ppt_seen = false;
        let mut seen_keys: BTreeSet<String> = BTreeSet::new();

        for (domain_id, rel_dir) in domains {
            let Ok(energy_raw) = sysfs.read_to_string(&format!("{rel_dir}/energy_uj")) else {
                continue;
            };
            let Ok(energy_uj) = energy_raw.trim().parse::<u64>() else {
                continue;
            };
            let max_range_uj = sysfs
                .read_to_string(&format!("{rel_dir}/max_energy_range_uj"))
                .ok()
                .and_then(|s| s.trim().parse::<u64>().ok())
                .filter(|&v| v > 0);
            let name = sysfs
                .read_to_string(&format!("{rel_dir}/name"))
                .map(|s| s.trim().to_ascii_lowercase())
                .unwrap_or_default();

            let kind = classify_rapl_domain(&domain_id, &name);
            seen_keys.insert(domain_id.clone());

            if kind == RaplDomainKind::Package {
                if let Ok(limit_raw) =
                    sysfs.read_to_string(&format!("{rel_dir}/constraint_0_power_limit_uw"))
                {
                    if let Ok(uw) = limit_raw.trim().parse::<u64>() {
                        if (MIN_PPT_LIMIT_UW..=MAX_PPT_LIMIT_UW).contains(&uw) {
                            ppt_mw_total = ppt_mw_total.saturating_add(uw / 1000);
                            ppt_seen = true;
                        }
                    }
                }
            }

            if let Some(prev) = self.prev_rapl.get(&domain_id) {
                if now_ns > prev.mono_ns {
                    let dt_ns = now_ns - prev.mono_ns;
                    let delta_uj = compute_rapl_delta_uj(
                        prev.energy_uj,
                        energy_uj,
                        max_range_uj.or(prev.max_range_uj),
                    );
                    if let Some(duj) = delta_uj {
                        // Power(mW) = (delta_uj * 10^-6 J / (dt_ns * 10^-9 s)) * 1000
                        //           = (delta_uj * 1_000_000) / dt_ns
                        let mw_u128 = (duj.saturating_mul(1_000_000) + u128::from(dt_ns) / 2)
                            / u128::from(dt_ns);
                        if mw_u128 <= u128::from(MAX_RAPL_POWER_MW) {
                            let mw = mw_u128 as u64;
                            match kind {
                                RaplDomainKind::Package => {
                                    pkg_mw_total = pkg_mw_total.saturating_add(mw);
                                    pkg_seen = true;
                                }
                                RaplDomainKind::Dram => {
                                    dram_mw_total = dram_mw_total.saturating_add(mw);
                                    dram_seen = true;
                                }
                                RaplDomainKind::Other => {}
                            }
                        }
                    }
                }
            }

            self.prev_rapl.insert(
                domain_id,
                RaplReading {
                    energy_uj,
                    mono_ns: now_ns,
                    max_range_uj,
                },
            );
        }

        // Remove stale domains if sysfs topology changed.
        self.prev_rapl.retain(|k, _| seen_keys.contains(k));

        let mut count = 0usize;
        if pkg_seen && pkg_mw_total <= MAX_RAPL_POWER_MW && !frame.has_presence(PRESENCE_PKG_POWER)
        {
            frame.set_pkg_power_mw(Some(pkg_mw_total as u32));
            count += 1;
        }
        if dram_seen
            && dram_mw_total <= MAX_RAPL_POWER_MW
            && !frame.has_presence(PRESENCE_DRAM_POWER)
        {
            frame.set_dram_power_mw(Some(dram_mw_total as u32));
            count += 1;
        }
        if ppt_seen && ppt_mw_total <= MAX_RAPL_POWER_MW && !frame.has_presence(PRESENCE_PPT_LIMIT)
        {
            frame.set_ppt_limit_mw(Some(ppt_mw_total as u32));
            count += 1;
        }
        count
    }

    fn sample_cpufreq(&self, frame: &mut IngestFrameV1, sysfs: &dyn SysfsAccess) -> usize {
        // If a primary provider already reported either core_mhz_avg or core_mhz_max
        // (e.g. `turbostat` sets `core_mhz_avg` only), skip sysfs cpufreq entirely so
        // native-linux never shadows the primary frequency in downstream consumers
        // using `core_mhz_max_opt().or_else(|| core_mhz_avg_opt())`.
        if frame.has_presence(PRESENCE_CORE_MHZ_AVG) || frame.has_presence(PRESENCE_CORE_MHZ_MAX) {
            return 0;
        }

        let Ok(entries) = sysfs.list_dir("sys/devices/system/cpu") else {
            return 0;
        };

        let mut sum_khz: u128 = 0;
        let mut max_khz: u64 = 0;
        let mut cpu_count: u64 = 0;

        for entry in entries {
            let Some(rest) = entry.strip_prefix("cpu") else {
                continue;
            };
            if rest.is_empty() || !rest.bytes().all(|b| b.is_ascii_digit()) {
                continue;
            }
            let path = format!("sys/devices/system/cpu/{entry}/cpufreq/scaling_cur_freq");
            let Ok(raw) = sysfs.read_to_string(&path) else {
                continue;
            };
            let Ok(khz) = raw.trim().parse::<u64>() else {
                continue;
            };
            if !(MIN_CPUFREQ_KHZ..=MAX_CPUFREQ_KHZ).contains(&khz) {
                continue;
            }
            sum_khz += u128::from(khz);
            if khz > max_khz {
                max_khz = khz;
            }
            cpu_count += 1;
        }

        if cpu_count == 0 {
            return 0;
        }

        let avg_khz = (sum_khz / u128::from(cpu_count)) as u64;
        let avg_mhz = ((avg_khz + 500) / 1000).min(u64::from(u32::MAX)) as u32;
        let max_mhz = ((max_khz + 500) / 1000).min(u64::from(u32::MAX)) as u32;

        let mut count = 0usize;
        if !frame.has_presence(PRESENCE_CORE_MHZ_AVG) {
            frame.set_core_mhz_avg(Some(avg_mhz));
            count += 1;
        }
        if !frame.has_presence(PRESENCE_CORE_MHZ_MAX) {
            frame.set_core_mhz_max(Some(max_mhz));
            count += 1;
        }
        count
    }

    fn sample_cpu_busy(&mut self, frame: &mut IngestFrameV1, sysfs: &dyn SysfsAccess) -> usize {
        let Ok(raw) = sysfs.read_to_string("proc/stat") else {
            return 0;
        };
        let Some(cur) = parse_proc_stat_cpu(&raw) else {
            return 0;
        };

        let mut count = 0usize;
        if let Some(prev) = self.prev_cpu_stat {
            if cur.total > prev.total {
                let dt_total = cur.total - prev.total;
                let dt_idle = cur.idle.saturating_sub(prev.idle).min(dt_total);
                let busy = dt_total - dt_idle;
                let bp = ((u128::from(busy) * 10_000 + u128::from(dt_total) / 2)
                    / u128::from(dt_total))
                .min(10_000) as u16;
                if !frame.has_presence(PRESENCE_CPU_BUSY) {
                    frame.set_cpu_busy_bp(Some(bp));
                    count += 1;
                }
            }
        }
        self.prev_cpu_stat = Some(cur);
        count
    }

    fn sample_meminfo(&self, frame: &mut IngestFrameV1, sysfs: &dyn SysfsAccess) -> usize {
        if frame.has_presence(PRESENCE_MEM_USED) {
            return 0;
        }
        let Ok(raw) = sysfs.read_to_string("proc/meminfo") else {
            return 0;
        };
        let Some(bp) = parse_meminfo_used_bp(&raw) else {
            return 0;
        };
        frame.set_mem_used_bp(Some(bp));
        1
    }
}

/// Pure-Rust zero-subprocess probe summarizing native Linux sysfs telemetry sources
/// (CPU temperature hwmon/thermal_zone chip, RAPL powercap availability, and cpufreq).
pub fn probe_sysfs_sensor_summary(sysfs: &dyn SysfsAccess) -> String {
    let hwmon_temp = probe_cpu_temp_source(sysfs);
    let powercap = if probe_powercap_present(sysfs) {
        "ok"
    } else {
        "absent"
    };
    let cpufreq = if probe_cpufreq_present(sysfs) {
        "ok"
    } else {
        "absent"
    };
    format!("hwmon_temp={hwmon_temp}, powercap={powercap}, cpufreq={cpufreq}")
}

fn is_known_cpu_hwmon_chip(chip: &str) -> bool {
    chip.contains("k10temp") || chip.contains("coretemp") || chip.contains("zenpower")
}

fn probe_cpu_temp_source(sysfs: &dyn SysfsAccess) -> String {
    let mut cpu_chips: BTreeSet<String> = BTreeSet::new();
    let mut saw_anonymous_hwmon = false;

    if let Ok(entries) = sysfs.list_dir("sys/class/hwmon") {
        for hwmon in entries {
            if !hwmon.starts_with("hwmon") {
                continue;
            }
            let base = format!("sys/class/hwmon/{hwmon}");
            let chip_name = sysfs
                .read_to_string(&format!("{base}/name"))
                .map(|s| s.trim().to_ascii_lowercase())
                .unwrap_or_default();

            let mut saw_any_temp_input = false;
            let mut has_valid_cpu_temp = false;
            let mut has_anon_temp = false;

            if let Ok(files) = sysfs.list_dir(&base) {
                for file in files {
                    let Some(prefix) = file.strip_suffix("_input") else {
                        continue;
                    };
                    if !prefix.starts_with("temp") {
                        continue;
                    }
                    saw_any_temp_input = true;
                    let valid = match sysfs.read_to_string(&format!("{base}/{file}")) {
                        Ok(raw_val) => raw_val
                            .trim()
                            .parse::<i32>()
                            .is_ok_and(|mc| (-50_000..=200_000).contains(&mc)),
                        Err(OsError::PermissionDenied(_)) => true,
                        Err(_) => false,
                    };
                    if !valid {
                        continue;
                    }
                    let label = sysfs
                        .read_to_string(&format!("{base}/{prefix}_label"))
                        .map(|s| s.trim().to_ascii_lowercase())
                        .unwrap_or_default();

                    if is_hwmon_dimm(&chip_name, &label) || is_hwmon_vrm(&chip_name, &label) {
                        continue;
                    }
                    if is_hwmon_cpu(&chip_name, &label) {
                        has_valid_cpu_temp = true;
                    } else if chip_name.is_empty() && label.is_empty() {
                        has_anon_temp = true;
                    }
                }
            }

            if has_valid_cpu_temp || (!saw_any_temp_input && is_known_cpu_hwmon_chip(&chip_name)) {
                if !chip_name.is_empty() {
                    cpu_chips.insert(chip_name);
                } else {
                    saw_anonymous_hwmon = true;
                }
            } else if has_anon_temp {
                saw_anonymous_hwmon = true;
            }
        }
    }

    if !cpu_chips.is_empty() {
        return cpu_chips.into_iter().collect::<Vec<_>>().join("+");
    }
    if saw_anonymous_hwmon {
        return "hwmon".to_string();
    }
    if read_thermal_zone_cpu_temp_mc(sysfs).is_some() {
        return "thermal_zone".to_string();
    }
    "absent".to_string()
}

fn probe_powercap_present(sysfs: &dyn SysfsAccess) -> bool {
    let Ok(entries) = sysfs.list_dir("sys/class/powercap") else {
        return false;
    };
    entries.into_iter().any(|entry| {
        entry.starts_with("intel-rapl:")
            && sysfs.exists(&format!("sys/class/powercap/{entry}/energy_uj"))
    })
}

fn probe_cpufreq_present(sysfs: &dyn SysfsAccess) -> bool {
    let Ok(entries) = sysfs.list_dir("sys/devices/system/cpu") else {
        return false;
    };
    for entry in entries {
        let Some(rest) = entry.strip_prefix("cpu") else {
            continue;
        };
        if rest.is_empty() || !rest.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let path = format!("sys/devices/system/cpu/{entry}/cpufreq/scaling_cur_freq");
        match sysfs.read_to_string(&path) {
            Ok(raw)
                if raw
                    .trim()
                    .parse::<u64>()
                    .is_ok_and(|khz| (MIN_CPUFREQ_KHZ..=MAX_CPUFREQ_KHZ).contains(&khz)) =>
            {
                return true;
            }
            Err(OsError::PermissionDenied(_)) => return true,
            _ => {}
        }
    }
    false
}

fn is_thermal_zone_cpu_specific(zone_type: &str) -> bool {
    zone_type.contains("x86_pkg_temp")
        || zone_type.contains("k10temp")
        || zone_type.contains("coretemp")
        || zone_type.contains("zenpower")
        || zone_type.contains("tcpu")
        || zone_type.contains("cpu")
        || zone_type.contains("package")
        || zone_type.contains("pkg")
        || zone_type.contains("soc")
}

fn is_thermal_zone_acpitz(zone_type: &str) -> bool {
    zone_type.contains("acpitz")
}

fn read_thermal_zone_cpu_temp_mc(sysfs: &dyn SysfsAccess) -> Option<i32> {
    let entries = sysfs.list_dir("sys/class/thermal").ok()?;
    let mut specific_max: Option<i32> = None;
    let mut acpitz_max: Option<i32> = None;

    for zone in entries {
        if !zone.starts_with("thermal_zone") {
            continue;
        }
        let base = format!("sys/class/thermal/{zone}");
        let Ok(raw_type) = sysfs.read_to_string(&format!("{base}/type")) else {
            continue;
        };
        let zone_type = raw_type.trim().to_ascii_lowercase();
        let is_specific = is_thermal_zone_cpu_specific(&zone_type);
        let is_acpi = !is_specific && is_thermal_zone_acpitz(&zone_type);
        if !is_specific && !is_acpi {
            continue;
        }

        let Ok(raw_temp) = sysfs.read_to_string(&format!("{base}/temp")) else {
            continue;
        };
        let Ok(mc) = raw_temp.trim().parse::<i32>() else {
            continue;
        };
        if !(-50_000..=200_000).contains(&mc) {
            continue;
        }

        if is_specific {
            update_max_i32(&mut specific_max, mc);
        } else {
            update_max_i32(&mut acpitz_max, mc);
        }
    }

    specific_max.or(acpitz_max)
}

/// Compute microjoule delta handling a single counter wraparound at `max_range_uj`.
pub fn compute_rapl_delta_uj(prev_uj: u64, cur_uj: u64, max_range_uj: Option<u64>) -> Option<u128> {
    if cur_uj >= prev_uj {
        Some(u128::from(cur_uj - prev_uj))
    } else if let Some(max_range) = max_range_uj {
        if max_range >= prev_uj && max_range > 0 {
            Some(u128::from(max_range - prev_uj) + u128::from(cur_uj))
        } else {
            None
        }
    } else {
        None
    }
}

fn classify_rapl_domain(domain_id: &str, name: &str) -> RaplDomainKind {
    if name.starts_with("package") {
        RaplDomainKind::Package
    } else if name.contains("dram") {
        RaplDomainKind::Dram
    } else if name.is_empty() && domain_id.matches(':').count() == 1 {
        RaplDomainKind::Package
    } else {
        RaplDomainKind::Other
    }
}

fn is_hwmon_dimm(chip: &str, label: &str) -> bool {
    chip.contains("jc42")
        || chip.contains("spd5118")
        || chip.contains("dimm")
        || chip.contains("ddr")
        || label.contains("dimm")
        || label.contains("dram")
        || label.contains("mem")
}

fn is_hwmon_vrm(chip: &str, label: &str) -> bool {
    chip.contains("vrm")
        || chip.contains("xdpe")
        || chip.contains("mp28")
        || chip.contains("mp29")
        || chip.contains("isl68")
        || chip.contains("isl69")
        || chip.contains("raa22")
        || chip.contains("tps53")
        || chip.contains("ir35")
        || chip.contains("ir38")
        || label.contains("vrm")
        || label.contains("vr ")
        || label.contains("mos")
}

fn is_hwmon_cpu(chip: &str, label: &str) -> bool {
    chip.contains("coretemp")
        || chip.contains("k10temp")
        || chip.contains("zenpower")
        || chip.contains("cpu")
        || label.contains("package")
        || label.contains("tctl")
        || label.contains("tdie")
        || label.contains("tccd")
        || label.contains("core")
        || label.contains("cpu")
}

fn parse_proc_stat_cpu(raw: &str) -> Option<CpuStatTotals> {
    let line = raw.lines().find(|l| l.starts_with("cpu "))?;
    let mut parts = line.split_whitespace();
    let _label = parts.next()?;
    let mut cols = [0u64; 8];
    let mut count = 0usize;
    for slot in &mut cols {
        match parts.next().and_then(|s| s.parse::<u64>().ok()) {
            Some(v) => {
                *slot = v;
                count += 1;
            }
            None => break,
        }
    }
    if count < 4 {
        return None;
    }
    // cols: [user, nice, system, idle, iowait, irq, softirq, steal]
    let idle = cols[3].saturating_add(cols[4]);
    let total = cols.iter().fold(0u64, |acc, &v| acc.saturating_add(v));
    Some(CpuStatTotals { total, idle })
}

fn parse_meminfo_used_bp(raw: &str) -> Option<u16> {
    let mut mem_total: Option<u64> = None;
    let mut mem_avail: Option<u64> = None;
    let mut mem_free: Option<u64> = None;
    let mut buffers: Option<u64> = None;
    let mut cached: Option<u64> = None;

    for line in raw.lines() {
        let Some((key, rest)) = line.split_once(':') else {
            continue;
        };
        let val = rest
            .split_whitespace()
            .next()
            .and_then(|s| s.parse::<u64>().ok());
        match key.trim() {
            "MemTotal" => mem_total = val,
            "MemAvailable" => mem_avail = val,
            "MemFree" => mem_free = val,
            "Buffers" => buffers = val,
            "Cached" => cached = val,
            _ => {}
        }
    }

    let total = mem_total.filter(|&t| t > 0)?;
    let avail = mem_avail.or_else(|| {
        Some(
            mem_free?
                .saturating_add(buffers.unwrap_or(0))
                .saturating_add(cached.unwrap_or(0)),
        )
    })?;
    let used = total.saturating_sub(avail);
    let bp = ((u128::from(used) * 10_000 + u128::from(total) / 2) / u128::from(total)).min(10_000)
        as u16;
    Some(bp)
}

fn update_max_i32(slot: &mut Option<i32>, val: i32) {
    *slot = Some(match *slot {
        Some(cur) => cur.max(val),
        None => val,
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use hwbox_os::{MockClock, OsError};
    use std::collections::BTreeMap;

    #[derive(Default)]
    struct MemSysfs {
        files: BTreeMap<String, String>,
    }

    impl MemSysfs {
        fn set(&mut self, path: &str, content: impl Into<String>) {
            self.files
                .insert(path.trim_start_matches('/').to_string(), content.into());
        }
    }

    impl SysfsAccess for MemSysfs {
        fn read_to_string(&self, rel_path: &str) -> Result<String, OsError> {
            let key = rel_path.trim_start_matches('/');
            self.files
                .get(key)
                .cloned()
                .ok_or_else(|| OsError::NotFound(key.to_string()))
        }

        fn read_bytes(&self, rel_path: &str) -> Result<Vec<u8>, OsError> {
            self.read_to_string(rel_path).map(|s| s.into_bytes())
        }

        fn list_dir(&self, rel_path: &str) -> Result<Vec<String>, OsError> {
            let prefix = rel_path.trim_matches('/');
            let prefix_slash = if prefix.is_empty() {
                String::new()
            } else {
                format!("{prefix}/")
            };
            let mut entries = BTreeSet::new();
            for k in self.files.keys() {
                if let Some(rest) = k.strip_prefix(&prefix_slash) {
                    if let Some((first, _)) = rest.split_once('/') {
                        entries.insert(first.to_string());
                    } else if !rest.is_empty() {
                        entries.insert(rest.to_string());
                    }
                }
            }
            if entries.is_empty() {
                Err(OsError::NotFound(prefix.to_string()))
            } else {
                Ok(entries.into_iter().collect())
            }
        }

        fn exists(&self, rel_path: &str) -> bool {
            let key = rel_path.trim_start_matches('/');
            self.files.contains_key(key)
                || self.files.keys().any(|k| k.starts_with(&format!("{key}/")))
        }

        fn read_link(&self, rel_path: &str) -> Result<String, OsError> {
            Err(OsError::NotFound(rel_path.to_string()))
        }
    }

    #[test]
    fn native_linux_rapl_wraparound_and_all_sysfs_metrics() {
        let clock = MockClock::from_secs(1_700_000_000, 100);
        let mut sysfs = MemSysfs::default();

        // HWMON: CPU coretemp + DIMM jc42 + VRM xdpe
        sysfs.set("sys/class/hwmon/hwmon0/name", "coretemp\n");
        sysfs.set("sys/class/hwmon/hwmon0/temp1_label", "Package id 0\n");
        sysfs.set("sys/class/hwmon/hwmon0/temp1_input", "81500\n");
        sysfs.set("sys/class/hwmon/hwmon0/temp1_crit", "100000\n");
        sysfs.set("sys/class/hwmon/hwmon1/name", "jc42\n");
        sysfs.set("sys/class/hwmon/hwmon1/temp1_input", "47250\n");
        sysfs.set("sys/class/hwmon/hwmon2/name", "xdpe12284\n");
        sysfs.set("sys/class/hwmon/hwmon2/temp1_label", "vrm\n");
        sysfs.set("sys/class/hwmon/hwmon2/temp1_input", "73000\n");

        // RAPL: package-0 near wraparound (max = 1_000_000_000 uJ) + dram
        sysfs.set("sys/class/powercap/intel-rapl:0/name", "package-0\n");
        sysfs.set("sys/class/powercap/intel-rapl:0/energy_uj", "900000000\n");
        sysfs.set(
            "sys/class/powercap/intel-rapl:0/max_energy_range_uj",
            "1000000000\n",
        );
        sysfs.set(
            "sys/class/powercap/intel-rapl:0/constraint_0_power_limit_uw",
            "350000000\n",
        );
        sysfs.set("sys/class/powercap/intel-rapl:0:0/name", "dram\n");
        sysfs.set("sys/class/powercap/intel-rapl:0:0/energy_uj", "50000000\n");
        sysfs.set(
            "sys/class/powercap/intel-rapl:0:0/max_energy_range_uj",
            "1000000000\n",
        );

        // CPUFREQ: 2 cores (4000 MHz, 4400 MHz)
        sysfs.set(
            "sys/devices/system/cpu/cpu0/cpufreq/scaling_cur_freq",
            "4000000\n",
        );
        sysfs.set(
            "sys/devices/system/cpu/cpu1/cpufreq/scaling_cur_freq",
            "4400000\n",
        );

        // proc/stat tick 1
        sysfs.set("proc/stat", "cpu  1000 0 200 800 0 0 0 0\n");
        // proc/meminfo: 25% used
        sysfs.set(
            "proc/meminfo",
            "MemTotal:       100000 kB\nMemAvailable:    75000 kB\n",
        );

        let mut prov = NativeLinuxProvider::new();

        // Tick 1: instant metrics populate, delta metrics (RAPL, CPU busy) stay absent (no fabricated 0!)
        let mut f1 = IngestFrameV1::new_telemetry(1, "boot-nat", clock.now_monotonic_ns(), 0);
        prov.sample_into_frame(&mut f1, &sysfs, &clock);
        assert_eq!(f1.cpu_temp_max_mc_opt(), Some(81_500));
        assert_eq!(f1.tjmax_mc_opt(), Some(100_000));
        assert_eq!(f1.dimm_temp_max_mc_opt(), Some(47_250));
        assert_eq!(f1.vrm_temp_max_mc_opt(), Some(73_000));
        assert_eq!(f1.ppt_limit_mw_opt(), Some(350_000));
        assert_eq!(f1.core_mhz_avg_opt(), Some(4200));
        assert_eq!(f1.core_mhz_max_opt(), Some(4400));
        assert_eq!(f1.mem_used_bp_opt(), Some(2500));
        assert_eq!(f1.pkg_power_mw_opt(), None);
        assert_eq!(f1.dram_power_mw_opt(), None);
        assert_eq!(f1.cpu_busy_bp_opt(), None);

        // Advance 1 second and wrap package RAPL counter:
        // prev = 900_000_000, max = 1_000_000_000, cur = 150_000_000 => delta = 250_000_000 uJ => 250 W = 250_000 mW!
        // DRAM: prev = 50_000_000, cur = 80_000_000 => delta = 30_000_000 uJ => 30 W = 30_000 mW!
        // CPU stat: +750 busy (user+sys), +250 idle => 75% busy = 7500 bp!
        clock.advance_secs(1);
        sysfs.set("sys/class/powercap/intel-rapl:0/energy_uj", "150000000\n");
        sysfs.set("sys/class/powercap/intel-rapl:0:0/energy_uj", "80000000\n");
        sysfs.set("proc/stat", "cpu  1600 0 350 1050 0 0 0 0\n");

        let mut f2 = IngestFrameV1::new_telemetry(2, "boot-nat", clock.now_monotonic_ns(), 0);
        prov.sample_into_frame(&mut f2, &sysfs, &clock);
        assert_eq!(f2.pkg_power_mw_opt(), Some(250_000));
        assert_eq!(f2.dram_power_mw_opt(), Some(30_000));
        assert_eq!(f2.cpu_busy_bp_opt(), Some(7500));
        // Unmapped fields stay strictly absent
        assert_eq!(f2.vcore_mv_opt(), None);
        assert_eq!(f2.psu_input_mw_opt(), None);
        assert_eq!(f2.mem_mts_opt(), None);
    }

    #[test]
    fn native_linux_empty_sysfs_leaves_presence_mask_zero() {
        let clock = MockClock::from_secs(1_700_000_000, 10);
        let empty = MemSysfs::default();
        let mut prov = NativeLinuxProvider::new();
        let mut frame = IngestFrameV1::new_telemetry(1, "boot-empty", 10, 20);
        let count = prov.sample_into_frame(&mut frame, &empty, &clock);
        assert_eq!(count, 0);
        assert_eq!(frame.presence_mask, 0);
    }

    #[test]
    fn amd_k10temp_and_intel_coretemp_safe_max_across_labels() {
        let clock = MockClock::from_secs(1_700_000_000, 10);

        // AMD k10temp: Tctl / Tdie / Tccd* with out-of-range bogus entries filtered out
        let mut amd_sysfs = MemSysfs::default();
        amd_sysfs.set("sys/class/hwmon/hwmon0/name", "k10temp\n");
        amd_sysfs.set("sys/class/hwmon/hwmon0/temp1_label", "Tctl\n");
        amd_sysfs.set("sys/class/hwmon/hwmon0/temp1_input", "76500\n");
        amd_sysfs.set("sys/class/hwmon/hwmon0/temp2_label", "Tdie\n");
        amd_sysfs.set("sys/class/hwmon/hwmon0/temp2_input", "74000\n");
        amd_sysfs.set("sys/class/hwmon/hwmon0/temp3_label", "Tccd1\n");
        amd_sysfs.set("sys/class/hwmon/hwmon0/temp3_input", "81250\n");
        amd_sysfs.set("sys/class/hwmon/hwmon0/temp4_label", "Tccd2\n");
        amd_sysfs.set("sys/class/hwmon/hwmon0/temp4_input", "79000\n");
        amd_sysfs.set("sys/class/hwmon/hwmon0/temp5_label", "Tccd3\n");
        amd_sysfs.set("sys/class/hwmon/hwmon0/temp5_input", "255000\n"); // out of range
        amd_sysfs.set("sys/class/hwmon/hwmon0/temp6_label", "Tccd4\n");
        amd_sysfs.set("sys/class/hwmon/hwmon0/temp6_input", "-100000\n"); // out of range

        let mut prov = NativeLinuxProvider::new();
        let mut f_amd = IngestFrameV1::new_telemetry(1, "boot-amd", 10, 20);
        prov.sample_into_frame(&mut f_amd, &amd_sysfs, &clock);
        assert_eq!(f_amd.cpu_temp_max_mc_opt(), Some(81_250));

        // Intel coretemp: Package id 0 + Core * + crit TjMax
        let mut intel_sysfs = MemSysfs::default();
        intel_sysfs.set("sys/class/hwmon/hwmon0/name", "coretemp\n");
        intel_sysfs.set("sys/class/hwmon/hwmon0/temp1_label", "Package id 0\n");
        intel_sysfs.set("sys/class/hwmon/hwmon0/temp1_input", "78000\n");
        intel_sysfs.set("sys/class/hwmon/hwmon0/temp1_crit", "100000\n");
        intel_sysfs.set("sys/class/hwmon/hwmon0/temp2_label", "Core 0\n");
        intel_sysfs.set("sys/class/hwmon/hwmon0/temp2_input", "84500\n");
        intel_sysfs.set("sys/class/hwmon/hwmon0/temp3_label", "Core 1\n");
        intel_sysfs.set("sys/class/hwmon/hwmon0/temp3_input", "80000\n");

        let mut f_intel = IngestFrameV1::new_telemetry(2, "boot-intel", 20, 30);
        prov.sample_into_frame(&mut f_intel, &intel_sysfs, &clock);
        assert_eq!(f_intel.cpu_temp_max_mc_opt(), Some(84_500));
        assert_eq!(f_intel.tjmax_mc_opt(), Some(100_000));
    }

    #[test]
    fn thermal_zone_fallback_handles_types_bounds_and_hwmon_precedence() {
        let clock = MockClock::from_secs(1_700_000_000, 10);
        let mut prov = NativeLinuxProvider::new();

        // 1. Non-CPU zones + out-of-range CPU zone -> stays absent
        let mut sysfs = MemSysfs::default();
        sysfs.set("sys/class/thermal/thermal_zone0/type", "iwlwifi_1\n");
        sysfs.set("sys/class/thermal/thermal_zone0/temp", "49000\n");
        sysfs.set("sys/class/thermal/thermal_zone1/type", "nvme\n");
        sysfs.set("sys/class/thermal/thermal_zone1/temp", "43000\n");
        sysfs.set("sys/class/thermal/thermal_zone2/type", "x86_pkg_temp\n");
        sysfs.set("sys/class/thermal/thermal_zone2/temp", "200001\n");
        sysfs.set("sys/class/thermal/thermal_zone3/type", "cpu-thermal\n");
        sysfs.set("sys/class/thermal/thermal_zone3/temp", "-50001\n");

        let mut f1 = IngestFrameV1::new_telemetry(1, "boot-tz", 10, 20);
        prov.sample_into_frame(&mut f1, &sysfs, &clock);
        assert_eq!(f1.cpu_temp_max_mc_opt(), None);

        // 2. acpitz fallback when no dedicated CPU zone exists
        sysfs.set("sys/class/thermal/thermal_zone4/type", "acpitz\n");
        sysfs.set("sys/class/thermal/thermal_zone4/temp", "55000\n");
        let mut f2 = IngestFrameV1::new_telemetry(2, "boot-tz", 20, 30);
        prov.sample_into_frame(&mut f2, &sysfs, &clock);
        assert_eq!(f2.cpu_temp_max_mc_opt(), Some(55_000));

        // 3. Dedicated CPU/package/SoC/tcpu zones take precedence over acpitz (even if acpitz is higher)
        sysfs.set("sys/class/thermal/thermal_zone4/temp", "85000\n");
        sysfs.set("sys/class/thermal/thermal_zone5/type", "x86_pkg_temp\n");
        sysfs.set("sys/class/thermal/thermal_zone5/temp", "67500\n");
        sysfs.set("sys/class/thermal/thermal_zone6/type", "SoC-thermal\n");
        sysfs.set("sys/class/thermal/thermal_zone6/temp", "69000\n");
        sysfs.set("sys/class/thermal/thermal_zone7/type", "TCPU\n");
        sysfs.set("sys/class/thermal/thermal_zone7/temp", "71250\n");
        let mut f3 = IngestFrameV1::new_telemetry(3, "boot-tz", 30, 40);
        prov.sample_into_frame(&mut f3, &sysfs, &clock);
        assert_eq!(f3.cpu_temp_max_mc_opt(), Some(71_250));

        // 4. hwmon CPU sensor wins over thermal_zone when both exist
        sysfs.set("sys/class/hwmon/hwmon0/name", "k10temp\n");
        sysfs.set("sys/class/hwmon/hwmon0/temp1_label", "Tctl\n");
        sysfs.set("sys/class/hwmon/hwmon0/temp1_input", "64000\n");
        let mut f4 = IngestFrameV1::new_telemetry(4, "boot-tz", 40, 50);
        prov.sample_into_frame(&mut f4, &sysfs, &clock);
        assert_eq!(f4.cpu_temp_max_mc_opt(), Some(64_000));
    }

    #[test]
    fn cpufreq_guard_never_shadows_primary_core_frequency() {
        let clock = MockClock::from_secs(1_700_000_000, 10);
        let mut sysfs = MemSysfs::default();
        sysfs.set(
            "sys/devices/system/cpu/cpu0/cpufreq/scaling_cur_freq",
            "3200000\n",
        );
        sysfs.set(
            "sys/devices/system/cpu/cpu1/cpufreq/scaling_cur_freq",
            "3600000\n",
        );
        sysfs.set("sys/class/hwmon/hwmon0/name", "k10temp\n");
        sysfs.set("sys/class/hwmon/hwmon0/temp1_input", "73000\n");
        sysfs.set(
            "proc/meminfo",
            "MemTotal: 100000 kB\nMemAvailable: 70000 kB\n",
        );

        let mut prov = NativeLinuxProvider::new();

        // Case 1: Primary (e.g. turbostat) populated core_mhz_avg=4800 only -> must NOT write core_mhz_max!
        let mut f_avg = IngestFrameV1::new_telemetry(1, "boot-freq", 10, 20);
        f_avg.set_core_mhz_avg(Some(4800));
        let added_avg = prov.backfill_missing_fields(&mut f_avg, &sysfs, &clock);
        assert_eq!(added_avg, 2); // cpu_temp + mem_used only
        assert_eq!(f_avg.core_mhz_avg_opt(), Some(4800));
        assert_eq!(f_avg.core_mhz_max_opt(), None);
        assert_eq!(f_avg.cpu_temp_max_mc_opt(), Some(73_000));
        assert_eq!(f_avg.mem_used_bp_opt(), Some(3000));

        // Case 2: Primary populated core_mhz_max=5100 only -> must NOT write core_mhz_avg!
        let mut f_max = IngestFrameV1::new_telemetry(2, "boot-freq", 20, 30);
        f_max.set_core_mhz_max(Some(5100));
        let added_max = prov.backfill_missing_fields(&mut f_max, &sysfs, &clock);
        assert_eq!(added_max, 2);
        assert_eq!(f_max.core_mhz_max_opt(), Some(5100));
        assert_eq!(f_max.core_mhz_avg_opt(), None);

        // Case 3: Neither frequency present -> cpufreq populates both avg and max
        let mut f_none = IngestFrameV1::new_telemetry(3, "boot-freq", 30, 40);
        let added_none = prov.backfill_missing_fields(&mut f_none, &sysfs, &clock);
        assert_eq!(added_none, 4);
        assert_eq!(f_none.core_mhz_avg_opt(), Some(3400));
        assert_eq!(f_none.core_mhz_max_opt(), Some(3600));
    }

    #[test]
    fn probe_sysfs_sensor_summary_reports_hwmon_thermal_powercap_cpufreq() {
        let empty = MemSysfs::default();
        assert_eq!(
            probe_sysfs_sensor_summary(&empty),
            "hwmon_temp=absent, powercap=absent, cpufreq=absent"
        );

        let mut amd = MemSysfs::default();
        amd.set("sys/class/hwmon/hwmon0/name", "k10temp\n");
        amd.set("sys/class/hwmon/hwmon0/temp1_label", "Tctl\n");
        amd.set("sys/class/hwmon/hwmon0/temp1_input", "70000\n");
        amd.set(
            "sys/devices/system/cpu/cpu0/cpufreq/scaling_cur_freq",
            "4100000\n",
        );
        assert_eq!(
            probe_sysfs_sensor_summary(&amd),
            "hwmon_temp=k10temp, powercap=absent, cpufreq=ok"
        );

        let mut intel_2s = MemSysfs::default();
        intel_2s.set("sys/class/hwmon/hwmon0/name", "coretemp\n");
        intel_2s.set("sys/class/hwmon/hwmon0/temp1_input", "65000\n");
        intel_2s.set("sys/class/hwmon/hwmon1/name", "coretemp\n");
        intel_2s.set("sys/class/hwmon/hwmon1/temp1_input", "67000\n");
        intel_2s.set("sys/class/powercap/intel-rapl:0/energy_uj", "123456\n");
        intel_2s.set(
            "sys/devices/system/cpu/cpu0/cpufreq/scaling_cur_freq",
            "3800000\n",
        );
        assert_eq!(
            probe_sysfs_sensor_summary(&intel_2s),
            "hwmon_temp=coretemp, powercap=ok, cpufreq=ok"
        );

        let mut tz_only = MemSysfs::default();
        tz_only.set("sys/class/hwmon/hwmon0/name", "jc42\n");
        tz_only.set("sys/class/hwmon/hwmon0/temp1_input", "42000\n");
        tz_only.set("sys/class/thermal/thermal_zone0/type", "x86_pkg_temp\n");
        tz_only.set("sys/class/thermal/thermal_zone0/temp", "61000\n");
        assert_eq!(
            probe_sysfs_sensor_summary(&tz_only),
            "hwmon_temp=thermal_zone, powercap=absent, cpufreq=absent"
        );
    }

    #[test]
    fn rapl_ppt_and_cpufreq_enforce_physical_sanity_bounds() {
        let clock = MockClock::from_secs(1_700_000_000, 100);
        let mut prov = NativeLinuxProvider::new();

        // 1. Out-of-range PPT limit (< 1000 uW and > 5000 W) and out-of-range cpufreq (< 100 MHz, > 15 GHz)
        let mut sysfs = MemSysfs::default();
        sysfs.set("sys/class/powercap/intel-rapl:0/name", "package-0\n");
        sysfs.set("sys/class/powercap/intel-rapl:0/energy_uj", "10000000\n");
        sysfs.set(
            "sys/class/powercap/intel-rapl:0/constraint_0_power_limit_uw",
            "999\n",
        );
        sysfs.set(
            "sys/devices/system/cpu/cpu0/cpufreq/scaling_cur_freq",
            "99999\n",
        );
        sysfs.set(
            "sys/devices/system/cpu/cpu1/cpufreq/scaling_cur_freq",
            "15000001\n",
        );

        let mut f1 = IngestFrameV1::new_telemetry(1, "boot-bounds", clock.now_monotonic_ns(), 0);
        prov.sample_into_frame(&mut f1, &sysfs, &clock);
        assert_eq!(
            f1.ppt_limit_mw_opt(),
            None,
            "999 uW must not truncate to 0 mW"
        );
        assert_eq!(f1.core_mhz_avg_opt(), None);
        assert_eq!(f1.core_mhz_max_opt(), None);
        assert_eq!(
            probe_sysfs_sensor_summary(&sysfs),
            "hwmon_temp=absent, powercap=ok, cpufreq=absent"
        );

        // 2. Implausible RAPL power spike (> 5000 W over tiny dt_ns) + > 5000 W PPT limit rejected
        clock.advance_ms(1); // 1 ms
        sysfs.set("sys/class/powercap/intel-rapl:0/energy_uj", "20000000\n"); // +10 J / 1 ms = 10,000 W > 5000 W!
        sysfs.set(
            "sys/class/powercap/intel-rapl:0/constraint_0_power_limit_uw",
            "5000000001\n",
        );
        let mut f2 = IngestFrameV1::new_telemetry(2, "boot-bounds", clock.now_monotonic_ns(), 0);
        prov.sample_into_frame(&mut f2, &sysfs, &clock);
        assert_eq!(
            f2.pkg_power_mw_opt(),
            None,
            "> 5000 W RAPL glitch must be discarded"
        );
        assert_eq!(
            f2.ppt_limit_mw_opt(),
            None,
            "> 5000 W PPT limit must be discarded"
        );

        // 3. Exact boundary values (1000 uW = 1 mW, 5000 W RAPL, 100 MHz..15 GHz cpufreq) accepted
        clock.advance_secs(1);
        sysfs.set("sys/class/powercap/intel-rapl:0/energy_uj", "5020000000\n"); // +5000 J / 1 s = 5000 W
        sysfs.set(
            "sys/class/powercap/intel-rapl:0/constraint_0_power_limit_uw",
            "5000000000\n",
        );
        sysfs.set(
            "sys/devices/system/cpu/cpu0/cpufreq/scaling_cur_freq",
            "100000\n",
        );
        sysfs.set(
            "sys/devices/system/cpu/cpu1/cpufreq/scaling_cur_freq",
            "15000000\n",
        );
        let mut f3 = IngestFrameV1::new_telemetry(3, "boot-bounds", clock.now_monotonic_ns(), 0);
        prov.sample_into_frame(&mut f3, &sysfs, &clock);
        assert_eq!(f3.pkg_power_mw_opt(), Some(5_000_000));
        assert_eq!(f3.ppt_limit_mw_opt(), Some(5_000_000));
        assert_eq!(f3.core_mhz_avg_opt(), Some(7550));
        assert_eq!(f3.core_mhz_max_opt(), Some(15_000));
        assert_eq!(
            probe_sysfs_sensor_summary(&sysfs),
            "hwmon_temp=absent, powercap=ok, cpufreq=ok"
        );
    }
}
