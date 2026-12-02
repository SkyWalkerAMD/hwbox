//! Pure-Rust native Linux hwmon / RAPL powercap / cpufreq / procfs fallback provider.

use std::collections::{BTreeMap, BTreeSet};

use hwbox_os::{Clock, SysfsAccess};
use hwbox_proto::ingest::{
    IngestFrameV1, PRESENCE_CORE_MHZ_AVG, PRESENCE_CORE_MHZ_MAX, PRESENCE_CPU_BUSY,
    PRESENCE_CPU_TEMP, PRESENCE_DIMM_TEMP, PRESENCE_DRAM_POWER, PRESENCE_MEM_USED,
    PRESENCE_PKG_POWER, PRESENCE_PPT_LIMIT, PRESENCE_TJMAX, PRESENCE_VRM_TEMP,
};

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

    /// Sample all available sysfs/procfs metrics into `frame` without overwriting
    /// metrics already populated by a higher-priority provider. Returns the count
    /// of newly populated fields.
    pub fn sample_into_frame(
        &mut self,
        frame: &mut IngestFrameV1,
        sysfs: &dyn SysfsAccess,
        clock: &dyn Clock,
    ) -> usize {
        let mut populated = 0usize;
        populated += self.sample_hwmon(frame, sysfs);
        populated += self.sample_rapl(frame, sysfs, clock);
        populated += self.sample_cpufreq(frame, sysfs);
        populated += self.sample_cpu_busy(frame, sysfs);
        populated += self.sample_meminfo(frame, sysfs);
        populated
    }

    fn sample_hwmon(&self, frame: &mut IngestFrameV1, sysfs: &dyn SysfsAccess) -> usize {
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
                        if uw > 0 {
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
                        let mw = ((duj.saturating_mul(1_000_000) + u128::from(dt_ns) / 2)
                            / u128::from(dt_ns))
                        .min(u128::from(u32::MAX)) as u64;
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
        if pkg_seen && !frame.has_presence(PRESENCE_PKG_POWER) {
            frame.set_pkg_power_mw(Some(pkg_mw_total.min(u64::from(u32::MAX)) as u32));
            count += 1;
        }
        if dram_seen && !frame.has_presence(PRESENCE_DRAM_POWER) {
            frame.set_dram_power_mw(Some(dram_mw_total.min(u64::from(u32::MAX)) as u32));
            count += 1;
        }
        if ppt_seen && !frame.has_presence(PRESENCE_PPT_LIMIT) {
            frame.set_ppt_limit_mw(Some(ppt_mw_total.min(u64::from(u32::MAX)) as u32));
            count += 1;
        }
        count
    }

    fn sample_cpufreq(&self, frame: &mut IngestFrameV1, sysfs: &dyn SysfsAccess) -> usize {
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
            if khz == 0 {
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
}
