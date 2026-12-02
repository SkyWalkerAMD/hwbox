//! Linux `<uapi/linux/watchdog.h>` `WDIOF_*` bootstatus bitmask decoder.

use hwbox_proto::api::sanitize_control_chars;
use hwbox_proto::fault::{FaultEvent, Severity, Subsystem};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::cursor::DecodeError;

/// Reset due to CPU/system overheat (`<uapi/linux/watchdog.h>`).
pub const WDIOF_OVERHEAT: u32 = 0x0001;
/// Fan failed (`<uapi/linux/watchdog.h>`).
pub const WDIOF_FANFAULT: u32 = 0x0002;
/// External relay 1 (`<uapi/linux/watchdog.h>`).
pub const WDIOF_EXTERN1: u32 = 0x0004;
/// External relay 2 (`<uapi/linux/watchdog.h>`).
pub const WDIOF_EXTERN2: u32 = 0x0008;
/// Power bad / power fault / brownout (`<uapi/linux/watchdog.h>`).
pub const WDIOF_POWERUNDER: u32 = 0x0010;
/// Card previously reset the CPU (watchdog timeout) (`<uapi/linux/watchdog.h>`).
pub const WDIOF_CARDRESET: u32 = 0x0020;
/// Power over voltage (`<uapi/linux/watchdog.h>`).
pub const WDIOF_POWEROVER: u32 = 0x0040;

/// Decoded watchdog `bootstatus` bitmask.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct WatchdogBootStatus {
    pub raw: u32,
    pub overheat: bool,
    pub fanfault: bool,
    pub extern1: bool,
    pub extern2: bool,
    pub powerunder: bool,
    pub cardreset: bool,
    pub powerover: bool,
}

/// Decode a raw `u32` Linux watchdog `bootstatus` bitmask into structured flags.
pub fn decode_bootstatus(raw: u32) -> WatchdogBootStatus {
    WatchdogBootStatus {
        raw,
        overheat: (raw & WDIOF_OVERHEAT) != 0,
        fanfault: (raw & WDIOF_FANFAULT) != 0,
        extern1: (raw & WDIOF_EXTERN1) != 0,
        extern2: (raw & WDIOF_EXTERN2) != 0,
        powerunder: (raw & WDIOF_POWERUNDER) != 0,
        cardreset: (raw & WDIOF_CARDRESET) != 0,
        powerover: (raw & WDIOF_POWEROVER) != 0,
    }
}

/// Parse `/sys/class/watchdog/watchdog*/bootstatus` text (supports `0x`/`0X` hex or decimal).
pub fn parse_bootstatus_str(text: &str) -> Result<WatchdogBootStatus, DecodeError> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err(DecodeError::InvalidFormat {
            context: "watchdog_bootstatus",
            detail: "empty bootstatus string".to_string(),
        });
    }
    let raw = if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        if hex.is_empty() {
            return Err(DecodeError::InvalidFormat {
                context: "watchdog_bootstatus",
                detail: "missing hex digits after 0x prefix".to_string(),
            });
        }
        u32::from_str_radix(hex, 16)
    } else {
        trimmed.parse::<u32>()
    }
    .map_err(|e| DecodeError::InvalidFormat {
        context: "watchdog_bootstatus",
        detail: format!("invalid watchdog bootstatus '{trimmed}': {e}"),
    })?;

    Ok(decode_bootstatus(raw))
}

/// Translate decoded watchdog `bootstatus` flags into `FaultEvent` records.
pub fn watchdog_to_fault_events(dev_name: &str, status: &WatchdogBootStatus) -> Vec<FaultEvent> {
    let dev_clean = sanitize_control_chars(dev_name.trim());
    let slug = sanitize_id_segment(&dev_clean);
    let details = json!({
        "source": "watchdog",
        "device": dev_clean,
        "raw": status.raw,
        "raw_hex": format!("0x{:08x}", status.raw),
        "overheat": status.overheat,
        "fanfault": status.fanfault,
        "extern1": status.extern1,
        "extern2": status.extern2,
        "powerunder": status.powerunder,
        "cardreset": status.cardreset,
        "powerover": status.powerover,
    });

    let mut events = Vec::new();

    if status.overheat {
        let mut ev = FaultEvent::new(
            format!("watchdog-overheat-{slug}"),
            Subsystem::Watchdog,
            Severity::Fatal,
            "WATCHDOG_OVERHEAT",
            format!(
                "Watchdog {dev_clean} reported WDIOF_OVERHEAT (0x{:04x})",
                status.raw
            ),
        );
        ev.details = details.clone();
        events.push(ev);
    }

    if status.powerunder {
        let mut ev = FaultEvent::new(
            format!("watchdog-powerunder-{slug}"),
            Subsystem::Watchdog,
            Severity::Fatal,
            "WATCHDOG_POWERUNDER",
            format!(
                "Watchdog {dev_clean} reported WDIOF_POWERUNDER (0x{:04x})",
                status.raw
            ),
        );
        ev.details = details.clone();
        events.push(ev);
    }

    if status.powerover {
        let mut ev = FaultEvent::new(
            format!("watchdog-powerover-{slug}"),
            Subsystem::Watchdog,
            Severity::Fatal,
            "WATCHDOG_POWEROVER",
            format!(
                "Watchdog {dev_clean} reported WDIOF_POWEROVER (0x{:04x})",
                status.raw
            ),
        );
        ev.details = details.clone();
        events.push(ev);
    }

    if status.cardreset {
        let mut ev = FaultEvent::new(
            format!("watchdog-cardreset-{slug}"),
            Subsystem::Watchdog,
            Severity::Error,
            "WATCHDOG_CARDRESET",
            format!(
                "Watchdog {dev_clean} reported WDIOF_CARDRESET timeout reset (0x{:04x})",
                status.raw
            ),
        );
        ev.details = details.clone();
        events.push(ev);
    }

    if status.fanfault {
        let mut ev = FaultEvent::new(
            format!("watchdog-fanfault-{slug}"),
            Subsystem::Watchdog,
            Severity::Warning,
            "WATCHDOG_FANFAULT",
            format!(
                "Watchdog {dev_clean} reported WDIOF_FANFAULT (0x{:04x})",
                status.raw
            ),
        );
        ev.details = details;
        events.push(ev);
    }

    events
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
        "watchdog".to_string()
    } else {
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_individual_wdiof_bits() {
        assert_eq!(WDIOF_OVERHEAT, 0x0001);
        assert_eq!(WDIOF_FANFAULT, 0x0002);
        assert_eq!(WDIOF_EXTERN1, 0x0004);
        assert_eq!(WDIOF_EXTERN2, 0x0008);
        assert_eq!(WDIOF_POWERUNDER, 0x0010);
        assert_eq!(WDIOF_CARDRESET, 0x0020);
        assert_eq!(WDIOF_POWEROVER, 0x0040);

        let all = decode_bootstatus(0x007F);
        assert!(all.overheat);
        assert!(all.fanfault);
        assert!(all.extern1);
        assert!(all.extern2);
        assert!(all.powerunder);
        assert!(all.cardreset);
        assert!(all.powerover);

        let zero = decode_bootstatus(0);
        assert!(watchdog_to_fault_events("watchdog0", &zero).is_empty());
    }

    #[test]
    fn parse_hex_and_decimal_bootstatus() {
        let hex = parse_bootstatus_str("0x20\n").unwrap();
        assert!(hex.cardreset);
        assert!(!hex.overheat);

        let dec = parse_bootstatus_str("  32 ").unwrap();
        assert_eq!(hex, dec);

        let upper_hex = parse_bootstatus_str("0X51").unwrap();
        assert!(upper_hex.overheat);
        assert!(upper_hex.powerunder);
        assert!(upper_hex.powerover);

        assert!(parse_bootstatus_str("").is_err());
        assert!(parse_bootstatus_str("0x").is_err());
        assert!(parse_bootstatus_str("-1").is_err());
        assert!(parse_bootstatus_str("xyz").is_err());
    }

    #[test]
    fn watchdog_events_emit_expected_codes_and_severities() {
        let status = decode_bootstatus(
            WDIOF_OVERHEAT | WDIOF_POWERUNDER | WDIOF_POWEROVER | WDIOF_CARDRESET | WDIOF_FANFAULT,
        );
        let events = watchdog_to_fault_events("watchdog0", &status);
        assert_eq!(events.len(), 5);

        let find = |code: &str| events.iter().find(|e| e.code == code).unwrap();
        assert_eq!(find("WATCHDOG_OVERHEAT").severity, Severity::Fatal);
        assert_eq!(find("WATCHDOG_POWERUNDER").severity, Severity::Fatal);
        assert_eq!(find("WATCHDOG_POWEROVER").severity, Severity::Fatal);
        assert_eq!(find("WATCHDOG_CARDRESET").severity, Severity::Error);
        assert_eq!(find("WATCHDOG_FANFAULT").severity, Severity::Warning);
    }
}
