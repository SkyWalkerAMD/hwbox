//! Pure decoders for Intel PCH (`GEN_PMCON_A`/`GEN_PMCON_B`) and AMD FCH (`S5_RESET_STATUS`)
//! chipset reset status registers and fault-event synthesis.

use hwbox_proto::api::sanitize_control_chars;
use hwbox_proto::fault::{CorrelationKey, FaultEvent, Severity, Subsystem};
use serde::{Deserialize, Serialize};
use serde_json::json;

/// Canonical chipset reset event codes wired into `classifier.rs`.
pub const CODE_CHIPSET_THERMAL_TRIP: &str = "CHIPSET_THERMAL_TRIP";
pub const CODE_CHIPSET_PWR_FLR: &str = "CHIPSET_PWR_FLR";
pub const CODE_CHIPSET_PWR_GOOD_FAIL: &str = "CHIPSET_PWR_GOOD_FAIL";
pub const CODE_CHIPSET_AMD_SYNC_FLOOD: &str = "CHIPSET_AMD_SYNC_FLOOD";
pub const CODE_CHIPSET_AMD_TRIPLE_FAULT: &str = "CHIPSET_AMD_TRIPLE_FAULT";
pub const CODE_CHIPSET_AMD_S5_RESET_INFO: &str = "CHIPSET_AMD_S5_RESET_INFO";
pub const CODE_CHIPSET_WATCHDOG_RESET: &str = "CHIPSET_WATCHDOG_RESET";
pub const CODE_CHIPSET_GRACEFUL_SHUTDOWN: &str = "CHIPSET_GRACEFUL_SHUTDOWN";

/// Linux `WDIOF_CARDRESET` bit indicating a hardware watchdog timeout reset.
const WDIOF_CARDRESET_BIT: u32 = 0x0020;

/// Decoded Intel PCH `GEN_PMCON_A` / `GEN_PMCON_B` bitfields.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntelGenPmconDecoded {
    pub gen_pmcon_a: u32,
    pub gen_pmcon_b: u32,
    pub pwr_flr: bool,
    pub sus_pwr_flr: bool,
    pub host_rst_sts: bool,
    pub gen_rst_sts: bool,
    pub rtc_pwr_sts: bool,
    pub disb: bool,
    pub syspwr_flr: bool,
    pub global_rst_or_thermtrip: bool,
    pub flags: Vec<String>,
}

/// Decoded AMD FCH `PMxC0 S5_RESET_STATUS` bitfields calibrated to Linux
/// `arch/x86/kernel/cpu/amd.c` (`s5_reset_status`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AmdFchS5ResetDecoded {
    pub raw: u32,
    pub thermal_trip: bool,
    pub user_reset: bool,
    pub fail_boot_rst: bool,
    pub pin_rst: bool,
    pub power_btn: bool,
    pub shutdown: bool,
    pub watchdog_rst: bool,
    pub software_rst: bool,
    pub sync_flood: bool,
    pub mp1_wdt: bool,
    pub pwr_good_fail: bool,
    pub int_thermal_trip: bool,
    pub triple_fault: bool,
    pub flags: Vec<String>,
}

/// Decode Intel PCH `GEN_PMCON_A` (`0xA0..0xA4`) and `GEN_PMCON_B` (`0xA4..0xA8`) registers.
pub fn decode_intel_gen_pmcon(gen_pmcon_a: u32, gen_pmcon_b: u32) -> IntelGenPmconDecoded {
    let pwr_flr = (gen_pmcon_b & (1 << 1)) != 0;
    let rtc_pwr_sts = (gen_pmcon_b & (1 << 2)) != 0;
    let sus_pwr_flr = (gen_pmcon_b & (1 << 5)) != 0 || (gen_pmcon_a & (1 << 14)) != 0;
    let gen_rst_sts = (gen_pmcon_b & (1 << 9)) != 0 || (gen_pmcon_a & (1 << 16)) != 0;
    let host_rst_sts = (gen_pmcon_b & (1 << 16)) != 0 || (gen_pmcon_a & (1 << 9)) != 0;
    let syspwr_flr = (gen_pmcon_b & (1 << 17)) != 0;
    let global_rst_or_thermtrip = (gen_pmcon_b & (1 << 18)) != 0;
    let disb = (gen_pmcon_a & (1 << 23)) != 0;

    let mut flags = Vec::new();
    if pwr_flr {
        flags.push("PWR_FLR".to_string());
    }
    if sus_pwr_flr {
        flags.push("SUS_PWR_FLR".to_string());
    }
    if rtc_pwr_sts {
        flags.push("RTC_PWR_STS".to_string());
    }
    if host_rst_sts {
        flags.push("HOST_RST_STS".to_string());
    }
    if gen_rst_sts {
        flags.push("GEN_RST_STS".to_string());
    }
    if disb {
        flags.push("DISB".to_string());
    }
    if syspwr_flr {
        flags.push("SYSPWR_FLR".to_string());
    }
    if global_rst_or_thermtrip {
        flags.push("GLOBAL_RST_OR_THERMTRIP".to_string());
    }

    IntelGenPmconDecoded {
        gen_pmcon_a,
        gen_pmcon_b,
        pwr_flr,
        sus_pwr_flr,
        host_rst_sts,
        gen_rst_sts,
        rtc_pwr_sts,
        disb,
        syspwr_flr,
        global_rst_or_thermtrip,
        flags,
    }
}

/// Decode AMD FCH `PMxC0 S5_RESET_STATUS` register bitfields calibrated to Linux
/// `arch/x86/kernel/cpu/amd.c`:
/// - Bit 0 (`0x0000_0001`): `BP_THERMTRIP_L` (`thermal_trip`)
/// - Bit 1 (`0x0000_0002`): `BP_PWRBTN_L` (`power_btn`)
/// - Bit 2 (`0x0000_0004`): `SHUTDOWN_MSG` (`shutdown`)
/// - Bit 4 (`0x0000_0010`): `USER_RESET` (`user_reset`)
/// - Bit 9 (`0x0000_0200`): `INT_THERMTRIP` (`int_thermal_trip`)
/// - Bit 16 (`0x0001_0000`): `BP_SYSRESET_L` (`pin_rst`)
/// - Bit 20 (`0x0010_0000`): `SW_CF9` (non-fault software CF9 flag)
/// - Bit 21 (`0x0020_0000`): `ACPI_PWR_STATE` (non-fault ACPI state flag)
/// - Bit 22 (`0x0040_0000`): `SOFTWARE_RST` (`software_rst`)
/// - Bit 23 (`0x0080_0000`): `TRIPLE_FAULT` (`triple_fault`)
/// - Bit 24 (`0x0100_0000`): `PWR_GOOD_FAIL` (`pwr_good_fail`)
/// - Bit 27 (`0x0800_0000`): `SYNC_FLOOD` (`sync_flood`)
/// - Bit 29 (`0x2000_0000`): `WATCHDOG_RST` (`watchdog_rst`)
pub fn decode_amd_fch_s5_reset_status(raw: u32) -> AmdFchS5ResetDecoded {
    let thermal_trip = (raw & (1 << 0)) != 0;
    let power_btn = (raw & (1 << 1)) != 0;
    let shutdown = (raw & (1 << 2)) != 0;
    let user_reset = (raw & (1 << 4)) != 0;
    let int_thermal_trip = (raw & (1 << 9)) != 0;
    let pin_rst = (raw & (1 << 16)) != 0;
    let sw_cf9 = (raw & (1 << 20)) != 0;
    let acpi_pwr_state = (raw & (1 << 21)) != 0;
    let software_rst = (raw & (1 << 22)) != 0;
    let triple_fault = (raw & (1 << 23)) != 0;
    let pwr_good_fail = (raw & (1 << 24)) != 0;
    let sync_flood = (raw & (1 << 27)) != 0;
    let watchdog_rst = (raw & (1 << 29)) != 0;

    // Retained fields for ABI compatibility; not aliased onto non-fault ACPI/SW bits.
    let fail_boot_rst = false;
    let mp1_wdt = false;

    let mut flags = Vec::new();
    for (active, name) in [
        (thermal_trip, "THERMAL_TRIP"),
        (power_btn, "POWER_BTN"),
        (shutdown, "SHUTDOWN"),
        (user_reset, "USER_RESET"),
        (int_thermal_trip, "INT_THERMAL_TRIP"),
        (pin_rst, "PIN_RST"),
        (sw_cf9, "SW_CF9"),
        (acpi_pwr_state, "ACPI_PWR_STATE"),
        (software_rst, "SOFTWARE_RST"),
        (triple_fault, "TRIPLE_FAULT"),
        (pwr_good_fail, "PWR_GOOD_FAIL"),
        (sync_flood, "SYNC_FLOOD"),
        (watchdog_rst, "WATCHDOG_RST"),
    ] {
        if active {
            flags.push(name.to_string());
        }
    }

    AmdFchS5ResetDecoded {
        raw,
        thermal_trip,
        user_reset,
        fail_boot_rst,
        pin_rst,
        power_btn,
        shutdown,
        watchdog_rst,
        software_rst,
        sync_flood,
        mp1_wdt,
        pwr_good_fail,
        int_thermal_trip,
        triple_fault,
        flags,
    }
}

/// Extract an AMD FCH `S5_RESET_STATUS` value from kernel/journal log lines (pure Rust, 0 regex).
///
/// Recognizes:
/// - `x86/amd: Previous system reset reason [0x00300800]: ...`
/// - `Previous system reset reason: 0x...`
/// - `S5_RESET_STATUS=0x...` / `S5_RESET_STATUS: 0x...`
/// - `PMxC0=0x...` / `PMxC0: 0x...`
///
/// Falls back to `1 << 27` (`0x0800_0000`, `SYNC_FLOOD`) if an explicit `SyncFlood` line appears
/// without a hex register value.
pub fn extract_amd_s5_reset_status_from_logs(lines: &[String]) -> Option<(u32, String)> {
    let mut sync_flood_line: Option<String> = None;

    for line in lines {
        if let Some(val) = extract_hex_after_keyword(line, "previous system reset reason")
            .or_else(|| extract_hex_after_keyword(line, "s5_reset_status"))
            .or_else(|| extract_hex_after_keyword(line, "pmxc0"))
        {
            if val != u32::MAX {
                return Some((val, sanitize_control_chars(line.trim())));
            }
        }
        if sync_flood_line.is_none() {
            let lower = line.to_ascii_lowercase();
            if lower.contains("syncflood")
                || lower.contains("sync flood")
                || lower.contains("sync_flood")
            {
                sync_flood_line = Some(sanitize_control_chars(line.trim()));
            }
        }
    }

    sync_flood_line.map(|matched| (1u32 << 27, matched))
}

fn extract_hex_after_keyword(line: &str, keyword_lower: &str) -> Option<u32> {
    let lower = line.to_ascii_lowercase();
    let idx = lower.find(keyword_lower)?;
    let rest = line.get(idx + keyword_lower.len()..)?;
    let trimmed = rest.trim_start_matches([' ', '\t', '=', ':', '[', '(']);
    let token: String = trimmed
        .chars()
        .take_while(|c| c.is_ascii_hexdigit() || *c == 'x' || *c == 'X')
        .collect();
    if token.is_empty() {
        return None;
    }
    let hex = token
        .strip_prefix("0x")
        .or_else(|| token.strip_prefix("0X"))
        .unwrap_or(&token);
    if hex.is_empty() {
        return None;
    }
    u32::from_str_radix(hex, 16).ok()
}

fn is_tco_watchdog_cardreset(wdt_identity: Option<&str>, wdt_bootstatus: Option<u32>) -> bool {
    let Some(ident) = wdt_identity else {
        return false;
    };
    let lower = ident.trim().to_ascii_lowercase();
    let known_tco = lower.contains("itco") || lower.contains("sp5100");
    known_tco && wdt_bootstatus.is_some_and(|bs| (bs & WDIOF_CARDRESET_BIT) != 0)
}

fn normalize_bdf(bdf: &str) -> String {
    let clean = sanitize_control_chars(bdf).trim().to_ascii_lowercase();
    let bytes = clean.as_bytes();
    if bytes.len() == 12
        && bytes[4] == b'_'
        && bytes[7] == b'_'
        && bytes[10] == b'.'
        && bytes[0..4].iter().all(u8::is_ascii_hexdigit)
        && bytes[5..7].iter().all(u8::is_ascii_hexdigit)
        && bytes[8..10].iter().all(u8::is_ascii_hexdigit)
        && bytes[11].is_ascii_hexdigit()
    {
        return format!(
            "{}:{}:{}.{}",
            &clean[0..4],
            &clean[5..7],
            &clean[8..10],
            &clean[11..12]
        );
    }
    clean
}

fn bdf_slug(bdf: &str) -> String {
    let slug: String = bdf
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect();
    if slug.is_empty() {
        "chipset".to_string()
    } else {
        slug
    }
}

/// Convert decoded Intel PCH `GEN_PMCON_A`/`GEN_PMCON_B` (when safely readable from legacy LPC
/// `00:1f.0` or standalone PMC `00:1f.2`) and optional `iTCO_wdt` bootstatus into canonical
/// `FaultEvent` records.
///
/// Passing `decoded = None` supports MMIO-only modern Intel eSPI platforms where PCI config
/// `0xA0`/`0xA4` must never be read, emitting only `CHIPSET_WATCHDOG_RESET` when `iTCO_wdt`
/// reports `WDIOF_CARDRESET` without fabricating `gen_pmcon_a`/`gen_pmcon_b` register values.
pub fn intel_chipset_reset_to_fault_events(
    bdf: &str,
    vendor_id: u16,
    device_id: u16,
    decoded: Option<&IntelGenPmconDecoded>,
    wdt_identity: Option<&str>,
    wdt_bootstatus: Option<u32>,
) -> Vec<FaultEvent> {
    let norm_bdf = normalize_bdf(bdf);
    let slug = bdf_slug(&norm_bdf);
    let corr_keys = if norm_bdf.is_empty() {
        Vec::new()
    } else {
        vec![CorrelationKey::PcieBdf(norm_bdf.clone())]
    };

    let base_details = json!({
        "source": "chipset_reset",
        "platform": "intel_pch",
        "bdf": norm_bdf,
        "vendor_id": format!("0x{vendor_id:04x}"),
        "device_id": format!("0x{device_id:04x}"),
        "gen_pmcon_a": decoded.map(|d| format!("0x{:08x}", d.gen_pmcon_a)),
        "gen_pmcon_b": decoded.map(|d| format!("0x{:08x}", d.gen_pmcon_b)),
        "flags": decoded.map(|d| d.flags.clone()).unwrap_or_default(),
        "watchdog_identity": wdt_identity.map(sanitize_control_chars),
        "watchdog_bootstatus": wdt_bootstatus,
    });

    let mut events = Vec::new();

    if let Some(dec) = decoded {
        if dec.global_rst_or_thermtrip {
            let mut ev = FaultEvent::new(
                format!("chipset-intel-thermtrip-{slug}"),
                Subsystem::ChipsetReset,
                Severity::Fatal,
                CODE_CHIPSET_THERMAL_TRIP,
                format!(
                    "Intel PCH {norm_bdf} ({vendor_id:04x}:{device_id:04x}) reported GLOBAL_RST_OR_THERMTRIP (GEN_PMCON_B=0x{:08x})",
                    dec.gen_pmcon_b
                ),
            );
            ev.correlation_keys = corr_keys.clone();
            ev.details = base_details.clone();
            events.push(ev);
        }

        if dec.pwr_flr || dec.syspwr_flr {
            let mut ev = FaultEvent::new(
                format!("chipset-intel-pwrflr-{slug}"),
                Subsystem::ChipsetReset,
                Severity::Error,
                CODE_CHIPSET_PWR_FLR,
                format!(
                    "Intel PCH {norm_bdf} ({vendor_id:04x}:{device_id:04x}) reported power failure (GEN_PMCON_B=0x{:08x}, flags=[{}])",
                    dec.gen_pmcon_b,
                    dec.flags.join(",")
                ),
            );
            ev.correlation_keys = corr_keys.clone();
            ev.details = base_details.clone();
            events.push(ev);
        }
    }

    if is_tco_watchdog_cardreset(wdt_identity, wdt_bootstatus) {
        let ident = wdt_identity.unwrap_or("iTCO_wdt");
        let bs = wdt_bootstatus.unwrap_or(0);
        let mut ev = FaultEvent::new(
            format!("chipset-intel-wdt-{slug}"),
            Subsystem::ChipsetReset,
            Severity::Error,
            CODE_CHIPSET_WATCHDOG_RESET,
            format!(
                "Intel PCH {norm_bdf} watchdog {ident} reported WDIOF_CARDRESET (bootstatus=0x{bs:04x})"
            ),
        );
        ev.correlation_keys = corr_keys;
        let mut details = base_details;
        if let Some(obj) = details.as_object_mut() {
            // Derived from the same Linux watchdog sysfs interface as `watchdog` collector;
            // keep canonical source `"watchdog"` so classifier confidence is not double-counted.
            obj.insert("source".to_string(), json!("watchdog"));
            obj.insert(
                "chipset_probe_source".to_string(),
                json!(if decoded.is_some() {
                    "chipset_reset"
                } else {
                    "watchdog_bootstatus"
                }),
            );
        }
        ev.details = details;
        events.push(ev);
    }

    events
}

/// Convert decoded AMD FCH `S5_RESET_STATUS` and optional `sp5100_tco` watchdog bootstatus into
/// canonical `FaultEvent` records.
pub fn amd_chipset_reset_to_fault_events(
    bdf: &str,
    vendor_id: u16,
    device_id: u16,
    decoded: Option<&AmdFchS5ResetDecoded>,
    wdt_identity: Option<&str>,
    wdt_bootstatus: Option<u32>,
    source: &str,
) -> Vec<FaultEvent> {
    amd_chipset_reset_to_fault_events_with_raw(
        bdf,
        vendor_id,
        device_id,
        decoded,
        wdt_identity,
        wdt_bootstatus,
        source,
        None,
    )
}

/// Convert decoded AMD FCH `S5_RESET_STATUS`, optional `sp5100_tco` watchdog bootstatus, and
/// optional raw kernel/journal source line into canonical `FaultEvent` records.
#[allow(clippy::too_many_arguments)]
pub fn amd_chipset_reset_to_fault_events_with_raw(
    bdf: &str,
    vendor_id: u16,
    device_id: u16,
    decoded: Option<&AmdFchS5ResetDecoded>,
    wdt_identity: Option<&str>,
    wdt_bootstatus: Option<u32>,
    source: &str,
    raw_line: Option<&str>,
) -> Vec<FaultEvent> {
    let norm_bdf = normalize_bdf(bdf);
    let slug = bdf_slug(&norm_bdf);
    let clean_source = sanitize_control_chars(source.trim());
    let corr_keys = if norm_bdf.is_empty() {
        Vec::new()
    } else {
        vec![CorrelationKey::PcieBdf(norm_bdf.clone())]
    };

    let raw_hex = decoded.map(|d| format!("0x{:08x}", d.raw));
    let flags: Vec<String> = decoded.map(|d| d.flags.clone()).unwrap_or_default();
    let clean_raw_line = raw_line.map(|s| sanitize_control_chars(s.trim()));

    let base_details = json!({
        "source": if clean_source.is_empty() { "chipset_reset" } else { clean_source.as_str() },
        "platform": "amd_fch",
        "bdf": norm_bdf,
        "vendor_id": format!("0x{vendor_id:04x}"),
        "device_id": format!("0x{device_id:04x}"),
        "status_reg_hex": raw_hex,
        "amd_s5_reset_status": raw_hex,
        "raw_line": clean_raw_line,
        "flags": flags,
        "watchdog_identity": wdt_identity.map(sanitize_control_chars),
        "watchdog_bootstatus": wdt_bootstatus,
    });

    let mut events = Vec::new();

    let has_thermal = decoded.is_some_and(|d| d.thermal_trip || d.int_thermal_trip);
    let has_pwr_good_fail = decoded.is_some_and(|d| d.pwr_good_fail);
    let has_sync_flood = decoded.is_some_and(|d| d.sync_flood);
    let has_triple_fault = decoded.is_some_and(|d| d.triple_fault);
    let has_wdt_bit = decoded.is_some_and(|d| d.watchdog_rst || d.mp1_wdt);
    let has_tco_wdt = is_tco_watchdog_cardreset(wdt_identity, wdt_bootstatus);
    let has_other_fault = decoded.is_some_and(|d| d.fail_boot_rst);

    if has_thermal {
        let raw = decoded.map_or(0, |d| d.raw);
        let mut ev = FaultEvent::new(
            format!("chipset-amd-thermtrip-{slug}"),
            Subsystem::ChipsetReset,
            Severity::Fatal,
            CODE_CHIPSET_THERMAL_TRIP,
            format!(
                "AMD FCH {norm_bdf} ({vendor_id:04x}:{device_id:04x}) reported thermal trip (S5_RESET_STATUS=0x{raw:08x})"
            ),
        );
        ev.correlation_keys = corr_keys.clone();
        ev.details = base_details.clone();
        events.push(ev);
    }

    if has_pwr_good_fail {
        let raw = decoded.map_or(0, |d| d.raw);
        let mut ev = FaultEvent::new(
            format!("chipset-amd-pwrgood-{slug}"),
            Subsystem::ChipsetReset,
            Severity::Error,
            CODE_CHIPSET_PWR_GOOD_FAIL,
            format!(
                "AMD FCH {norm_bdf} ({vendor_id:04x}:{device_id:04x}) reported PWR_GOOD_FAIL (S5_RESET_STATUS=0x{raw:08x})"
            ),
        );
        ev.correlation_keys = corr_keys.clone();
        ev.details = base_details.clone();
        events.push(ev);
    }

    if has_sync_flood {
        let raw = decoded.map_or(0, |d| d.raw);
        let mut ev = FaultEvent::new(
            format!("chipset-amd-syncflood-{slug}"),
            Subsystem::ChipsetReset,
            Severity::Fatal,
            CODE_CHIPSET_AMD_SYNC_FLOOD,
            format!(
                "AMD FCH {norm_bdf} ({vendor_id:04x}:{device_id:04x}) reported SYNC_FLOOD (S5_RESET_STATUS=0x{raw:08x})"
            ),
        );
        ev.correlation_keys = corr_keys.clone();
        ev.details = base_details.clone();
        events.push(ev);
    }

    if has_triple_fault {
        let raw = decoded.map_or(0, |d| d.raw);
        let mut ev = FaultEvent::new(
            format!("chipset-amd-triplefault-{slug}"),
            Subsystem::ChipsetReset,
            Severity::Fatal,
            CODE_CHIPSET_AMD_TRIPLE_FAULT,
            format!(
                "AMD FCH {norm_bdf} ({vendor_id:04x}:{device_id:04x}) reported TRIPLE_FAULT (S5_RESET_STATUS=0x{raw:08x})"
            ),
        );
        ev.correlation_keys = corr_keys.clone();
        ev.details = base_details.clone();
        events.push(ev);
    }

    if has_wdt_bit || has_tco_wdt {
        let mut ev = FaultEvent::new(
            format!("chipset-amd-wdt-{slug}"),
            Subsystem::ChipsetReset,
            Severity::Error,
            CODE_CHIPSET_WATCHDOG_RESET,
            format!(
                "AMD FCH {norm_bdf} ({vendor_id:04x}:{device_id:04x}) reported watchdog reset (source={clean_source})"
            ),
        );
        ev.correlation_keys = corr_keys.clone();
        let mut details = base_details.clone();
        if !has_wdt_bit && has_tco_wdt {
            if let Some(obj) = details.as_object_mut() {
                // Watchdog-only path reads the same Linux watchdog sysfs node as `watchdog`.
                obj.insert("source".to_string(), json!("watchdog"));
                obj.insert("chipset_probe_source".to_string(), json!(clean_source));
            }
        }
        ev.details = details;
        events.push(ev);
    }

    let any_fault = has_thermal
        || has_pwr_good_fail
        || has_sync_flood
        || has_triple_fault
        || has_wdt_bit
        || has_tco_wdt
        || has_other_fault;

    if !any_fault {
        if let Some(d) = decoded {
            if d.shutdown || d.power_btn {
                let raw = d.raw;
                let mut ev = FaultEvent::new(
                    format!("chipset-amd-shutdown-{slug}"),
                    Subsystem::ChipsetReset,
                    Severity::Info,
                    CODE_CHIPSET_GRACEFUL_SHUTDOWN,
                    format!(
                        "AMD FCH {norm_bdf} ({vendor_id:04x}:{device_id:04x}) recorded clean shutdown/power-button bit (S5_RESET_STATUS=0x{raw:08x})"
                    ),
                );
                ev.correlation_keys = corr_keys;
                ev.details = base_details;
                events.push(ev);
            } else if d.raw != 0 {
                let raw = d.raw;
                let flag_list = if d.flags.is_empty() {
                    "none".to_string()
                } else {
                    d.flags.join(",")
                };
                let mut ev = FaultEvent::new(
                    format!("chipset-amd-s5-info-{slug}"),
                    Subsystem::ChipsetReset,
                    Severity::Info,
                    CODE_CHIPSET_AMD_S5_RESET_INFO,
                    format!(
                        "AMD FCH {norm_bdf} ({vendor_id:04x}:{device_id:04x}) S5_RESET_STATUS=0x{raw:08x} non-fault bits ({flag_list})"
                    ),
                );
                ev.correlation_keys = corr_keys;
                ev.details = base_details;
                events.push(ev);
            }
        }
    }

    events
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_intel_gen_pmcon_all_bits_and_events() {
        let pmcon_a = (1 << 9) | (1 << 14) | (1 << 16) | (1 << 23);
        let pmcon_b = (1 << 1) | (1 << 2) | (1 << 17) | (1 << 18);
        let dec = decode_intel_gen_pmcon(pmcon_a, pmcon_b);

        assert!(dec.pwr_flr);
        assert!(dec.sus_pwr_flr);
        assert!(dec.rtc_pwr_sts);
        assert!(dec.host_rst_sts);
        assert!(dec.gen_rst_sts);
        assert!(dec.disb);
        assert!(dec.syspwr_flr);
        assert!(dec.global_rst_or_thermtrip);
        assert_eq!(
            dec.flags,
            vec![
                "PWR_FLR",
                "SUS_PWR_FLR",
                "RTC_PWR_STS",
                "HOST_RST_STS",
                "GEN_RST_STS",
                "DISB",
                "SYSPWR_FLR",
                "GLOBAL_RST_OR_THERMTRIP",
            ]
        );

        let evs = intel_chipset_reset_to_fault_events(
            "0000:00:1F.2",
            0x8086,
            0xA1A1,
            Some(&dec),
            Some("iTCO_wdt"),
            Some(0x20),
        );
        let codes: Vec<&str> = evs.iter().map(|e| e.code.as_str()).collect();
        assert_eq!(
            codes,
            vec![
                CODE_CHIPSET_THERMAL_TRIP,
                CODE_CHIPSET_PWR_FLR,
                CODE_CHIPSET_WATCHDOG_RESET,
            ]
        );
        assert_eq!(evs[0].severity, Severity::Fatal);
        assert_eq!(evs[1].severity, Severity::Error);
        assert_eq!(evs[2].severity, Severity::Error);
        assert!(evs[0]
            .correlation_keys
            .contains(&CorrelationKey::PcieBdf("0000:00:1f.2".to_string())));

        // Legacy C610 00:1f.0 (0x8D44) PWR_FLR -> CODE_CHIPSET_PWR_FLR only;
        // Windows fixture underscore BDF "0000_00_1f.0" normalizes to canonical "0000:00:1f.0".
        let legacy_dec = decode_intel_gen_pmcon(1 << 23, 1 << 1);
        let legacy_evs = intel_chipset_reset_to_fault_events(
            "0000_00_1F.0",
            0x8086,
            0x8D44,
            Some(&legacy_dec),
            None,
            None,
        );
        assert_eq!(legacy_evs.len(), 1);
        assert_eq!(legacy_evs[0].code, CODE_CHIPSET_PWR_FLR);
        assert_eq!(legacy_evs[0].details["bdf"], "0000:00:1f.0");
        assert!(legacy_evs[0]
            .correlation_keys
            .contains(&CorrelationKey::PcieBdf("0000:00:1f.0".to_string())));

        // Modern Intel W790 eSPI (00:1f.0, 0x7A8A) watchdog-only path (decoded = None):
        // must never fabricate gen_pmcon_a/gen_pmcon_b and emits ONLY watchdog reset when set.
        let wdt_only = intel_chipset_reset_to_fault_events(
            "0000:00:1f.0",
            0x8086,
            0x7A8A,
            None,
            Some("iTCO_wdt"),
            Some(0x20),
        );
        assert_eq!(wdt_only.len(), 1);
        assert_eq!(wdt_only[0].code, CODE_CHIPSET_WATCHDOG_RESET);
        assert!(wdt_only[0].details["gen_pmcon_a"].is_null());
        assert!(wdt_only[0].details["gen_pmcon_b"].is_null());
        assert_eq!(wdt_only[0].details["source"], "watchdog");
        assert_eq!(
            wdt_only[0].details["chipset_probe_source"],
            "watchdog_bootstatus"
        );

        let no_wdt = intel_chipset_reset_to_fault_events(
            "0000:00:1f.0",
            0x8086,
            0x7A8A,
            None,
            Some("iTCO_wdt"),
            Some(0x00),
        );
        assert!(no_wdt.is_empty());
    }

    #[test]
    fn decode_amd_fch_s5_reset_status_all_bits_and_graceful_vs_fault_rules() {
        // Linux arch/x86/kernel/cpu/amd.c calibrated bits:
        // Bit 0 thermal_trip, Bit 2 shutdown, Bit 9 int_thermal_trip, Bit 23 triple_fault,
        // Bit 24 pwr_good_fail, Bit 27 sync_flood, Bit 29 watchdog_rst.
        let fault_raw =
            (1 << 0) | (1 << 2) | (1 << 9) | (1 << 23) | (1 << 24) | (1 << 27) | (1 << 29);
        let dec = decode_amd_fch_s5_reset_status(fault_raw);
        assert!(dec.thermal_trip);
        assert!(dec.int_thermal_trip);
        assert!(dec.triple_fault);
        assert!(dec.sync_flood);
        assert!(dec.watchdog_rst);
        assert!(dec.pwr_good_fail);
        assert!(dec.shutdown);

        // When fault bits are set alongside shutdown, CHIPSET_GRACEFUL_SHUTDOWN must NOT be emitted
        let evs = amd_chipset_reset_to_fault_events(
            "0000:00:14.0",
            0x1022,
            0x790B,
            Some(&dec),
            None,
            None,
            "boot0_kmsg",
        );
        let codes: Vec<&str> = evs.iter().map(|e| e.code.as_str()).collect();
        assert!(codes.contains(&CODE_CHIPSET_THERMAL_TRIP));
        assert!(codes.contains(&CODE_CHIPSET_PWR_GOOD_FAIL));
        assert!(codes.contains(&CODE_CHIPSET_AMD_SYNC_FLOOD));
        assert!(codes.contains(&CODE_CHIPSET_AMD_TRIPLE_FAULT));
        assert!(codes.contains(&CODE_CHIPSET_WATCHDOG_RESET));
        assert!(!codes.contains(&CODE_CHIPSET_GRACEFUL_SHUTDOWN));
        assert!(!codes.contains(&CODE_CHIPSET_AMD_S5_RESET_INFO));

        // Non-fault register 0x00300800 (Bit 21 ACPI_PWR_STATE, Bit 20 SW_CF9, Bit 11)
        // MUST NOT set watchdog_rst/shutdown/power_btn and emits only Info CHIPSET_AMD_S5_RESET_INFO.
        let info_dec = decode_amd_fch_s5_reset_status(0x0030_0800);
        assert!(!info_dec.watchdog_rst);
        assert!(!info_dec.shutdown);
        assert!(!info_dec.power_btn);
        assert!(!info_dec.thermal_trip);
        assert!(!info_dec.sync_flood);
        assert!(!info_dec.triple_fault);
        let info_evs = amd_chipset_reset_to_fault_events_with_raw(
            "0000:00:14.0",
            0x1022,
            0x790B,
            Some(&info_dec),
            None,
            None,
            "boot0_kmsg",
            Some("x86/amd: Previous system reset reason [0x00300800]: ..."),
        );
        assert_eq!(info_evs.len(), 1);
        assert_eq!(info_evs[0].code, CODE_CHIPSET_AMD_S5_RESET_INFO);
        assert_eq!(info_evs[0].severity, Severity::Info);
        assert_eq!(info_evs[0].details["status_reg_hex"], "0x00300800");
        assert!(info_evs[0].details["raw_line"]
            .as_str()
            .unwrap()
            .contains("0x00300800"));

        // Clean shutdown/power_btn (Bit 1 + Bit 2) with zero fault bits -> Info CHIPSET_GRACEFUL_SHUTDOWN
        let clean = decode_amd_fch_s5_reset_status((1 << 1) | (1 << 2));
        let clean_evs = amd_chipset_reset_to_fault_events(
            "0000:00:14.3",
            0x1022,
            0x790E,
            Some(&clean),
            None,
            None,
            "amd_sysfs",
        );
        assert_eq!(clean_evs.len(), 1);
        assert_eq!(clean_evs[0].code, CODE_CHIPSET_GRACEFUL_SHUTDOWN);
        assert_eq!(clean_evs[0].severity, Severity::Info);
        assert_eq!(clean_evs[0].subsystem, Subsystem::ChipsetReset);

        // Watchdog-only via sp5100_tco
        let wdt_evs = amd_chipset_reset_to_fault_events(
            "0000:00:14.0",
            0x1022,
            0x790B,
            None,
            Some("sp5100_tco"),
            Some(0x20),
            "watchdog_bootstatus",
        );
        assert_eq!(wdt_evs.len(), 1);
        assert_eq!(wdt_evs[0].code, CODE_CHIPSET_WATCHDOG_RESET);
        assert_eq!(wdt_evs[0].severity, Severity::Error);
    }

    #[test]
    fn extract_amd_s5_reset_status_from_logs_handles_previous_reset_s5_pmxc0_and_syncflood() {
        let lines_prev = vec![
            "Booting Linux on node-sim-amd".to_string(),
            "[    0.214560] x86/amd: Previous system reset reason [0x00300800]: software/ACPI state"
                .to_string(),
        ];
        let (val_prev, matched_prev) = extract_amd_s5_reset_status_from_logs(&lines_prev).unwrap();
        assert_eq!(val_prev, 0x0030_0800);
        assert!(matched_prev.contains("Previous system reset reason"));

        let lines_prev_colon = vec!["kernel: Previous system reset reason: 0x08000000".to_string()];
        let (val_pc, _) = extract_amd_s5_reset_status_from_logs(&lines_prev_colon).unwrap();
        assert_eq!(val_pc, 0x0800_0000);

        let lines_s5 = vec![
            "Booting Linux on node-sim-01".to_string(),
            "amd_fch: S5_RESET_STATUS=0x08000001 detected".to_string(),
        ];
        let (val, matched) = extract_amd_s5_reset_status_from_logs(&lines_s5).unwrap();
        assert_eq!(val, 0x0800_0001);
        assert!(matched.contains("S5_RESET_STATUS"));

        let lines_pm = vec!["fch: PMxC0=0x08000000".to_string()];
        let (val_pm, _) = extract_amd_s5_reset_status_from_logs(&lines_pm).unwrap();
        assert_eq!(val_pm, 0x0800_0000);

        let lines_sf =
            vec!["kernel: [Hardware Error] AMD FCH SyncFlood reset detected".to_string()];
        let (val_sf, _) = extract_amd_s5_reset_status_from_logs(&lines_sf).unwrap();
        assert_eq!(val_sf, 1 << 27);

        assert!(extract_amd_s5_reset_status_from_logs(&["normal boot".to_string()]).is_none());
    }
}
