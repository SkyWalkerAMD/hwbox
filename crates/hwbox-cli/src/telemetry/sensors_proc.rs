//! Optional `sensors -j` supplemental provider.

use std::path::PathBuf;
use std::sync::atomic::AtomicBool;

use hwbox_os::Clock;
use hwbox_proto::ingest::{
    IngestFrameV1, PRESENCE_CPU_TEMP, PRESENCE_DIMM_TEMP, PRESENCE_PSU_INPUT, PRESENCE_VCORE,
    PRESENCE_VRM_TEMP, THROTTLE_FAN_FAULT,
};
use serde_json::Value;

use crate::telemetry::dropin_exec::{
    run_scrubbed_command_bytes, run_scrubbed_command_bytes_interruptible,
};

const DEFAULT_SENSORS_TIMEOUT_MS: u64 = 1_500;

/// Extracted supplemental readings from `sensors -j`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SensorsOverlay {
    pub cpu_temp_max_mc: Option<i32>,
    pub dimm_temp_max_mc: Option<i32>,
    pub vrm_temp_max_mc: Option<i32>,
    pub board_temp_max_mc: Option<i32>,
    pub vcore_mv: Option<u32>,
    pub psu_input_mw: Option<u32>,
    pub fan_fault: bool,
}

impl SensorsOverlay {
    pub fn has_any(&self) -> bool {
        self.cpu_temp_max_mc.is_some()
            || self.dimm_temp_max_mc.is_some()
            || self.vrm_temp_max_mc.is_some()
            || self.board_temp_max_mc.is_some()
            || self.vcore_mv.is_some()
            || self.psu_input_mw.is_some()
            || self.fan_fault
    }
}

/// Parse `sensors -j` JSON output into a `SensorsOverlay`.
pub fn parse_sensors_json(val: &Value) -> SensorsOverlay {
    let mut overlay = SensorsOverlay::default();
    let Some(root_obj) = val.as_object() else {
        return overlay;
    };

    for (chip_name, chip_val) in root_obj {
        let Some(chip_obj) = chip_val.as_object() else {
            continue;
        };
        let chip_lc = chip_name.to_ascii_lowercase();

        for (feat_name, feat_val) in chip_obj {
            let Some(feat_obj) = feat_val.as_object() else {
                continue;
            };
            let feat_lc = feat_name.to_ascii_lowercase();

            for (sub_key, sub_val) in feat_obj {
                let Some(num) = sub_val.as_f64() else {
                    continue;
                };
                if !num.is_finite() {
                    continue;
                }
                let sub_lc = sub_key.to_ascii_lowercase();

                if sub_lc.starts_with("temp") && sub_lc.ends_with("_input") {
                    if !(-50.0..=200.0).contains(&num) {
                        continue;
                    }
                    let mc = (num * 1000.0).round() as i32;
                    if is_dimm_temp(&chip_lc, &feat_lc) {
                        update_max_i32(&mut overlay.dimm_temp_max_mc, mc);
                    } else if is_vrm_temp(&chip_lc, &feat_lc) {
                        update_max_i32(&mut overlay.vrm_temp_max_mc, mc);
                    } else if is_cpu_temp(&chip_lc, &feat_lc) {
                        update_max_i32(&mut overlay.cpu_temp_max_mc, mc);
                    } else if is_board_temp(&chip_lc, &feat_lc) {
                        update_max_i32(&mut overlay.board_temp_max_mc, mc);
                    }
                } else if sub_lc.starts_with("in")
                    && sub_lc.ends_with("_input")
                    && is_vcore_voltage(&chip_lc, &feat_lc)
                {
                    if (0.1..=3.0).contains(&num) {
                        let mv = (num * 1000.0).round() as u32;
                        update_max_u32(&mut overlay.vcore_mv, mv);
                    }
                } else if sub_lc.starts_with("power")
                    && sub_lc.ends_with("_input")
                    && is_psu_power(&chip_lc, &feat_lc)
                {
                    if (0.0..=50_000.0).contains(&num) {
                        let mw = (num * 1000.0).round() as u32;
                        update_max_u32(&mut overlay.psu_input_mw, mw);
                    }
                } else if sub_lc.starts_with("fan") && sub_lc.ends_with("_alarm") && num >= 1.0 {
                    overlay.fan_fault = true;
                }
            }
        }
    }

    overlay
}

/// Apply supplemental readings from `overlay` onto `frame` ONLY for metrics that
/// are currently missing (`presence_mask` bit == 0). NEVER overwrites already-present metrics.
pub fn apply_sensors_overlay_to_frame(
    overlay: &SensorsOverlay,
    frame: &mut IngestFrameV1,
) -> usize {
    let mut populated = 0usize;

    if !frame.has_presence(PRESENCE_VRM_TEMP) {
        if let Some(mc) = overlay.vrm_temp_max_mc {
            frame.set_vrm_temp_max_mc(Some(mc));
            populated += 1;
        }
    }
    if !frame.has_presence(PRESENCE_DIMM_TEMP) {
        if let Some(mc) = overlay.dimm_temp_max_mc {
            frame.set_dimm_temp_max_mc(Some(mc));
            populated += 1;
        }
    }
    if !frame.has_presence(PRESENCE_CPU_TEMP) {
        if let Some(mc) = overlay.cpu_temp_max_mc {
            frame.set_cpu_temp_max_mc(Some(mc));
            populated += 1;
        }
    }
    if !frame.has_presence(PRESENCE_VCORE) {
        if let Some(mv) = overlay.vcore_mv {
            frame.set_vcore_mv(Some(mv));
            populated += 1;
        }
    }
    if !frame.has_presence(PRESENCE_PSU_INPUT) {
        if let Some(mw) = overlay.psu_input_mw {
            frame.set_psu_input_mw(Some(mw));
            populated += 1;
        }
    }
    if overlay.fan_fault {
        let cur = frame.throttle_flags_opt().unwrap_or(0);
        frame.set_throttle_flags(Some(cur | THROTTLE_FAN_FAULT));
        populated += 1;
    }

    populated
}

/// Optional `sensors -j` runner.
#[derive(Debug)]
pub struct SensorsProvider {
    enabled: bool,
    binary_path: Option<PathBuf>,
    timeout_ms: u64,
    detail: String,
}

impl SensorsProvider {
    pub fn new(enabled: bool) -> Self {
        let binary_path = if enabled { find_sensors_binary() } else { None };
        let detail = if !enabled {
            "disabled in config".to_string()
        } else if let Some(ref p) = binary_path {
            format!("available at {}", p.display())
        } else {
            "sensors binary not found".to_string()
        };

        Self {
            enabled,
            binary_path,
            timeout_ms: DEFAULT_SENSORS_TIMEOUT_MS,
            detail,
        }
    }

    pub fn is_available(&self) -> bool {
        self.enabled && self.binary_path.is_some()
    }

    pub fn detail(&self) -> &str {
        &self.detail
    }

    /// Execute `sensors -j` and parse the resulting JSON overlay, returning `None`
    /// if disabled, unavailable, interrupted by `stop_flag`, timed out, or unparseable.
    pub fn sample_interruptible(
        &self,
        clock: &dyn Clock,
        stop_flag: Option<&AtomicBool>,
    ) -> Option<SensorsOverlay> {
        if !self.enabled {
            return None;
        }
        let binary = self.binary_path.as_ref()?;
        let exe = binary.to_string_lossy();
        let args = vec!["-j".to_string()];
        let stdout = match stop_flag {
            Some(flag) => run_scrubbed_command_bytes_interruptible(
                &exe,
                &args,
                self.timeout_ms,
                clock,
                Some(flag),
            ),
            None => run_scrubbed_command_bytes(&exe, &args, self.timeout_ms, clock),
        }
        .ok()?;
        let val = serde_json::from_slice::<Value>(&stdout).ok()?;
        let overlay = parse_sensors_json(&val);
        overlay.has_any().then_some(overlay)
    }
}

fn find_sensors_binary() -> Option<PathBuf> {
    #[cfg(unix)]
    {
        for candidate in ["/usr/bin/sensors", "/bin/sensors", "/usr/sbin/sensors"] {
            let p = std::path::Path::new(candidate);
            if p.is_file() {
                return Some(p.to_path_buf());
            }
        }
        None
    }
    #[cfg(not(unix))]
    {
        None
    }
}

fn is_dimm_temp(chip: &str, feat: &str) -> bool {
    chip.contains("jc42")
        || chip.contains("spd5118")
        || chip.contains("dimm")
        || chip.contains("ddr")
        || feat.contains("dimm")
        || feat.contains("dram")
        || feat.contains("mem")
}

fn is_vrm_temp(chip: &str, feat: &str) -> bool {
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
        || feat.contains("vrm")
        || feat.contains("vr_temp")
        || feat.contains("vr temp")
        || feat.contains("mos")
}

fn is_cpu_temp(chip: &str, feat: &str) -> bool {
    chip.contains("coretemp")
        || chip.contains("k10temp")
        || chip.contains("zenpower")
        || chip.contains("cpu")
        || feat.contains("package id")
        || feat.contains("tctl")
        || feat.contains("tdie")
        || feat.contains("tccd")
        || feat.contains("core ")
        || feat.contains("cpu")
}

fn is_board_temp(chip: &str, feat: &str) -> bool {
    feat.contains("systin")
        || feat.contains("board")
        || feat.contains("mb")
        || feat.contains("pch")
        || feat.contains("ambient")
        || feat.contains("system")
        || feat.contains("auxtin")
        || chip.contains("nct")
        || chip.contains("it87")
        || chip.contains("acpi")
}

fn is_vcore_voltage(chip: &str, feat: &str) -> bool {
    feat.contains("vcore")
        || (feat.contains("vout")
            && (chip.contains("xdpe")
                || chip.contains("mp28")
                || chip.contains("mp29")
                || chip.contains("isl68")
                || chip.contains("isl69")
                || chip.contains("raa22")
                || chip.contains("vrm")))
}

fn is_psu_power(chip: &str, feat: &str) -> bool {
    chip.contains("psu")
        || chip.contains("pmbus")
        || feat.contains("psu")
        || feat.contains("pin")
        || feat.contains("input")
}

fn update_max_i32(slot: &mut Option<i32>, val: i32) {
    *slot = Some(match *slot {
        Some(cur) => cur.max(val),
        None => val,
    });
}

fn update_max_u32(slot: &mut Option<u32>, val: u32) {
    *slot = Some(match *slot {
        Some(cur) => cur.max(val),
        None => val,
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_sensors_json_and_never_overwrite_present_metrics() {
        let sample = serde_json::json!({
            "coretemp-isa-0000": {
                "Adapter": "ISA adapter",
                "Package id 0": { "temp1_input": 78.5 }
            },
            "jc42-i2c-0-18": {
                "Adapter": "SMBus adapter",
                "temp1": { "temp1_input": 49.25 }
            },
            "xdpe12284-i2c-1-60": {
                "Adapter": "SMBus adapter",
                "VRM Temp": { "temp1_input": 82.0 },
                "vout1": { "in2_input": 1.19 }
            },
            "nct6798-isa-0290": {
                "Adapter": "ISA adapter",
                "SYSTIN": { "temp1_input": 38.0 },
                "fan1": { "fan1_input": 0.0, "fan1_alarm": 1.0 }
            }
        });

        let overlay = parse_sensors_json(&sample);
        assert_eq!(overlay.cpu_temp_max_mc, Some(78_500));
        assert_eq!(overlay.dimm_temp_max_mc, Some(49_250));
        assert_eq!(overlay.vrm_temp_max_mc, Some(82_000));
        assert_eq!(overlay.board_temp_max_mc, Some(38_000));
        assert_eq!(overlay.vcore_mv, Some(1190));
        assert!(overlay.fan_fault);

        // Pre-populate CPU temp from higher-priority provider -> MUST NOT be overwritten!
        let mut frame = IngestFrameV1::new_telemetry(1, "boot-s", 10, 20);
        frame.set_cpu_temp_max_mc(Some(85_000));
        let added = apply_sensors_overlay_to_frame(&overlay, &mut frame);
        assert_eq!(added, 4); // vrm, dimm, vcore, fan_fault
        assert_eq!(frame.cpu_temp_max_mc_opt(), Some(85_000)); // untouched!
        assert_eq!(frame.vrm_temp_max_mc_opt(), Some(82_000));
        assert_eq!(frame.dimm_temp_max_mc_opt(), Some(49_250));
        assert_eq!(frame.vcore_mv_opt(), Some(1190));
        assert_eq!(frame.throttle_flags_opt(), Some(THROTTLE_FAN_FAULT));
    }
}
