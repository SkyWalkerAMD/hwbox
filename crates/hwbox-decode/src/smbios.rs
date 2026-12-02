//! SMBIOS Type 17 (Memory Device) and Type 38 (IPMI Device) parser.
//! Frozen public DTOs for cross-module use (`edac.rs`, `cper.rs`, `timeline.rs`).

use hwbox_proto::api::sanitize_control_chars;
use serde::{Deserialize, Serialize};

use crate::cursor::{ByteCursor, DecodeError};

/// Maximum number of SMBIOS structures allowed in a single table scan.
pub const MAX_SMBIOS_STRUCTURES: usize = 4096;

const SMBIOS_TYPE_MEMORY_DEVICE: u8 = 17;
const SMBIOS_TYPE_IPMI_DEVICE: u8 = 38;
const SMBIOS_TYPE_END_OF_TABLE: u8 = 127;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SmbiosDimm {
    pub handle: u16,
    pub size_mb: u64,
    pub device_locator: String,
    pub bank_locator: String,
    pub speed_mts: Option<u16>,
    pub configured_speed_mts: Option<u16>,
    pub manufacturer: String,
    pub serial: String,
    pub part_number: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SmbiosIpmiDevice {
    pub handle: u16,
    pub interface_type: u8,
    pub spec_revision: u8,
    pub i2c_slave_addr: u8,
    pub base_address: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SmbiosTable {
    pub dimms: Vec<SmbiosDimm>,
    pub ipmi_devices: Vec<SmbiosIpmiDevice>,
}

/// Extract a 1-based SMBIOS string from the unformatted string table and sanitize control chars.
fn get_smbios_string(strings: &[&[u8]], index: u8) -> String {
    if index == 0 {
        return String::new();
    }
    match strings.get(usize::from(index - 1)) {
        Some(raw) => {
            let lossy = String::from_utf8_lossy(raw);
            sanitize_control_chars(&lossy).trim_matches(' ').to_string()
        }
        None => String::new(),
    }
}

fn read_u16_opt(formatted: &[u8], offset: usize) -> Option<u16> {
    let slice = formatted.get(offset..offset + 2)?;
    Some(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u32_opt(formatted: &[u8], offset: usize) -> Option<u32> {
    let slice = formatted.get(offset..offset + 4)?;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_u64_opt(formatted: &[u8], offset: usize) -> Option<u64> {
    let slice = formatted.get(offset..offset + 8)?;
    Some(u64::from_le_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ]))
}

fn parse_type17(handle: u16, formatted: &[u8], strings: &[&[u8]]) -> SmbiosDimm {
    let size_mb = match read_u16_opt(formatted, 12) {
        None | Some(0x0000) | Some(0xFFFF) => 0,
        Some(0x7FFF) => {
            if let Some(ext) = read_u32_opt(formatted, 28) {
                u64::from(ext & 0x7FFF_FFFF)
            } else {
                0
            }
        }
        Some(raw_size) if (raw_size & 0x8000) != 0 => u64::from(raw_size & 0x7FFF) / 1024,
        Some(raw_size) => u64::from(raw_size),
    };

    let device_locator = formatted
        .get(16)
        .map(|&idx| get_smbios_string(strings, idx))
        .unwrap_or_default();
    let bank_locator = formatted
        .get(17)
        .map(|&idx| get_smbios_string(strings, idx))
        .unwrap_or_default();
    let speed_mts = read_u16_opt(formatted, 21).filter(|&v| v != 0);
    let manufacturer = formatted
        .get(23)
        .map(|&idx| get_smbios_string(strings, idx))
        .unwrap_or_default();
    let serial = formatted
        .get(24)
        .map(|&idx| get_smbios_string(strings, idx))
        .unwrap_or_default();
    let part_number = formatted
        .get(26)
        .map(|&idx| get_smbios_string(strings, idx))
        .unwrap_or_default();
    let configured_speed_mts = read_u16_opt(formatted, 32).filter(|&v| v != 0);

    SmbiosDimm {
        handle,
        size_mb,
        device_locator,
        bank_locator,
        speed_mts,
        configured_speed_mts,
        manufacturer,
        serial,
        part_number,
    }
}

fn parse_type38(handle: u16, formatted: &[u8]) -> SmbiosIpmiDevice {
    let interface_type = formatted.get(4).copied().unwrap_or(0);
    let spec_revision = formatted.get(5).copied().unwrap_or(0);
    let i2c_slave_addr = formatted.get(6).copied().unwrap_or(0);
    let base_address = read_u64_opt(formatted, 8).unwrap_or(0);

    SmbiosIpmiDevice {
        handle,
        interface_type,
        spec_revision,
        i2c_slave_addr,
        base_address,
    }
}

/// Scan an SMBIOS string-set section starting at `cur.pos()` until `\0\0`.
/// Strictly advances `cur` past the double-NUL terminator or returns `DecodeError::Truncated`.
fn parse_string_table<'a>(cur: &mut ByteCursor<'a>) -> Result<Vec<&'a [u8]>, DecodeError> {
    let mut strings = Vec::new();
    let rem = cur.remaining_slice();
    if rem.len() < 2 {
        return Err(DecodeError::Truncated {
            context: "smbios.strings",
            offset: cur.pos(),
            needed: 2,
            remaining: rem.len(),
        });
    }

    // Empty string set: immediate \0\0.
    if rem[0] == 0 && rem[1] == 0 {
        cur.skip(2, "smbios.strings")?;
        return Ok(strings);
    }

    loop {
        let start = cur.pos();
        let tail = cur.remaining_slice();
        let rel_nul = tail
            .iter()
            .position(|&b| b == 0)
            .ok_or(DecodeError::Truncated {
                context: "smbios.strings",
                offset: start,
                needed: 2,
                remaining: tail.len(),
            })?;

        let s = cur.read_bytes(rel_nul, "smbios.string")?;
        // Consume the NUL byte terminating this string.
        cur.skip(1, "smbios.string_nul")?;
        strings.push(s);

        // Peek at the next byte: if it is NUL, we hit the \0\0 end-of-structure marker.
        match cur.remaining_slice().first() {
            Some(&0) => {
                cur.skip(1, "smbios.strings_end")?;
                break;
            }
            Some(_) => {
                // Another string follows; cursor has strictly advanced by rel_nul + 1 >= 1.
            }
            None => {
                return Err(DecodeError::Truncated {
                    context: "smbios.strings_end",
                    offset: cur.pos(),
                    needed: 1,
                    remaining: 0,
                });
            }
        }
    }

    Ok(strings)
}

pub fn parse_smbios_dmi(bytes: &[u8]) -> Result<SmbiosTable, DecodeError> {
    let mut table = SmbiosTable::default();
    let mut cur = ByteCursor::new(bytes);
    let mut count: usize = 0;

    while !cur.is_empty() {
        count += 1;
        if count > MAX_SMBIOS_STRUCTURES {
            return Err(DecodeError::LimitExceeded {
                context: "smbios",
                limit: MAX_SMBIOS_STRUCTURES,
            });
        }

        let struct_start = cur.pos();
        let hdr = cur.slice_at(struct_start, 4, "smbios.header")?;
        let struct_type = hdr[0];
        let struct_len = usize::from(hdr[1]);
        let handle = u16::from_le_bytes([hdr[2], hdr[3]]);

        if struct_len < 4 {
            return Err(DecodeError::InvalidFormat {
                context: "smbios",
                detail: format!("structure length {struct_len} < 4 at offset {struct_start}"),
            });
        }

        let formatted = cur.read_bytes(struct_len, "smbios.formatted")?;
        let strings = parse_string_table(&mut cur)?;

        if cur.pos() <= struct_start {
            return Err(DecodeError::LoopDetected {
                context: "smbios",
                id: struct_start as u64,
            });
        }

        match struct_type {
            SMBIOS_TYPE_MEMORY_DEVICE => {
                table.dimms.push(parse_type17(handle, formatted, &strings));
            }
            SMBIOS_TYPE_IPMI_DEVICE => {
                table.ipmi_devices.push(parse_type38(handle, formatted));
            }
            SMBIOS_TYPE_END_OF_TABLE => {
                break;
            }
            _ => {}
        }
    }

    Ok(table)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_structure(struct_type: u8, handle: u16, body: &[u8], strings: &[&[u8]]) -> Vec<u8> {
        let len = 4 + body.len();
        assert!(len <= 255);
        let mut out = Vec::new();
        out.push(struct_type);
        out.push(len as u8);
        out.extend_from_slice(&handle.to_le_bytes());
        out.extend_from_slice(body);
        if strings.is_empty() {
            out.extend_from_slice(&[0, 0]);
        } else {
            for s in strings {
                out.extend_from_slice(s);
                out.push(0);
            }
            out.push(0);
        }
        out
    }

    fn build_type17(
        handle: u16,
        size_field: u16,
        ext_size: u32,
        speed: u16,
        cfg_speed: u16,
        strings: &[&[u8]],
    ) -> Vec<u8> {
        // 34-byte formatted section -> body has 30 bytes (offsets 4..34).
        let mut formatted = vec![0u8; 34];
        formatted[0] = SMBIOS_TYPE_MEMORY_DEVICE;
        formatted[1] = 34;
        formatted[2..4].copy_from_slice(&handle.to_le_bytes());
        formatted[12..14].copy_from_slice(&size_field.to_le_bytes());
        formatted[16] = 1; // device_locator
        formatted[17] = 2; // bank_locator
        formatted[21..23].copy_from_slice(&speed.to_le_bytes());
        formatted[23] = 3; // manufacturer
        formatted[24] = 4; // serial
        formatted[26] = 5; // part_number
        formatted[28..32].copy_from_slice(&ext_size.to_le_bytes());
        formatted[32..34].copy_from_slice(&cfg_speed.to_le_bytes());

        let mut out = formatted;
        let mut str_idx = 0u8;
        let field_offsets = [16usize, 17, 23, 24, 26];
        for (i, s) in strings.iter().enumerate() {
            if let Some(&off) = field_offsets.get(i) {
                if s.is_empty() {
                    out[off] = 0;
                } else {
                    str_idx += 1;
                    out[off] = str_idx;
                }
            }
        }
        let non_empty: Vec<&[u8]> = strings.iter().copied().filter(|s| !s.is_empty()).collect();
        if non_empty.is_empty() {
            out.extend_from_slice(&[0, 0]);
        } else {
            for s in non_empty {
                out.extend_from_slice(s);
                out.push(0);
            }
            out.push(0);
        }
        out
    }

    #[test]
    fn parse_empty_table() {
        let tbl = parse_smbios_dmi(&[]).unwrap();
        assert!(tbl.dimms.is_empty());
        assert!(tbl.ipmi_devices.is_empty());
    }

    #[test]
    fn parse_type17_standard_extended_kb_unknown_and_sanitization() {
        let mut dmi = Vec::new();

        // Standard 16384 MB (16 GB) DIMM with control chars in locator/serial.
        dmi.extend_from_slice(&build_type17(
            0x001A,
            16384,
            0,
            4800,
            4400,
            &[
                b"DIMM_A1\x07",
                b"NODE 0 ",
                b"SimVendor",
                b"SN-SIM-0001\x1f",
                b"PN-DDR5-16G",
            ],
        ));

        // Extended size 65536 MB (64 GB) via 0x7FFF sentinel.
        dmi.extend_from_slice(&build_type17(
            0x001B,
            0x7FFF,
            65536,
            5600,
            5200,
            &[
                b"DIMM_B1",
                b"NODE 0",
                b"SimVendor",
                b"SN-SIM-0002",
                b"PN-DDR5-64G",
            ],
        ));

        // KB unit bit15 set: 2048 KB -> 2 MB.
        dmi.extend_from_slice(&build_type17(
            0x001C,
            0x8000 | 2048,
            0,
            0,
            0,
            &[
                b"DIMM_C1",
                b"NODE 1",
                b"SimVendor",
                b"SN-SIM-0003",
                b"PN-KB",
            ],
        ));

        // Unknown size 0xFFFF -> 0 MB.
        dmi.extend_from_slice(&build_type17(
            0x001D,
            0xFFFF,
            0,
            3200,
            0,
            &[b"DIMM_D1", b"NODE 1", b"", b"", b""],
        ));

        // Type 38 IPMI device.
        let mut t38_body = vec![0u8; 12]; // formatted len = 16
        t38_body[0] = 0x01; // KCS
        t38_body[1] = 0x20; // IPMI 2.0
        t38_body[2] = 0x20; // I2C slave addr
        t38_body[4..12].copy_from_slice(&0x0000_0000_0000_0CA3u64.to_le_bytes());
        dmi.extend_from_slice(&build_structure(
            SMBIOS_TYPE_IPMI_DEVICE,
            0x0026,
            &t38_body,
            &[],
        ));

        // End of table + trailing garbage (must stop cleanly at Type 127).
        dmi.extend_from_slice(&build_structure(SMBIOS_TYPE_END_OF_TABLE, 0x00FE, &[], &[]));
        dmi.extend_from_slice(&[0x00, 0x01]);

        let tbl = parse_smbios_dmi(&dmi).unwrap();
        assert_eq!(tbl.dimms.len(), 4);
        assert_eq!(tbl.ipmi_devices.len(), 1);

        let d0 = &tbl.dimms[0];
        assert_eq!(d0.handle, 0x001A);
        assert_eq!(d0.size_mb, 16384);
        assert_eq!(d0.device_locator, "DIMM_A1\u{FFFD}");
        assert_eq!(d0.bank_locator, "NODE 0");
        assert_eq!(d0.speed_mts, Some(4800));
        assert_eq!(d0.configured_speed_mts, Some(4400));
        assert_eq!(d0.manufacturer, "SimVendor");
        assert_eq!(d0.serial, "SN-SIM-0001\u{FFFD}");
        assert_eq!(d0.part_number, "PN-DDR5-16G");

        let d1 = &tbl.dimms[1];
        assert_eq!(d1.handle, 0x001B);
        assert_eq!(d1.size_mb, 65536);
        assert_eq!(d1.speed_mts, Some(5600));
        assert_eq!(d1.configured_speed_mts, Some(5200));

        let d2 = &tbl.dimms[2];
        assert_eq!(d2.size_mb, 2);
        assert_eq!(d2.speed_mts, None);
        assert_eq!(d2.configured_speed_mts, None);

        let d3 = &tbl.dimms[3];
        assert_eq!(d3.size_mb, 0);
        assert_eq!(d3.speed_mts, Some(3200));
        assert_eq!(d3.configured_speed_mts, None);

        let ipmi = &tbl.ipmi_devices[0];
        assert_eq!(ipmi.handle, 0x0026);
        assert_eq!(ipmi.interface_type, 0x01);
        assert_eq!(ipmi.spec_revision, 0x20);
        assert_eq!(ipmi.i2c_slave_addr, 0x20);
        assert_eq!(ipmi.base_address, 0x0CA3);
    }

    #[test]
    fn rejects_short_header_length_less_than_four() {
        let malformed = [17u8, 3, 0x01, 0x00, 0x00, 0x00];
        let err = parse_smbios_dmi(&malformed).unwrap_err();
        assert!(matches!(err, DecodeError::InvalidFormat { .. }));
    }

    #[test]
    fn rejects_unterminated_string_table() {
        // Formatted len 4, string without terminating \0\0.
        let malformed = [17u8, 4, 0x01, 0x00, b'A', b'B', 0x00];
        let err = parse_smbios_dmi(&malformed).unwrap_err();
        assert!(matches!(err, DecodeError::Truncated { .. }));
    }

    #[test]
    fn rejects_truncated_formatted_area() {
        let malformed = [17u8, 34, 0x01, 0x00, 0x00, 0x00];
        let err = parse_smbios_dmi(&malformed).unwrap_err();
        assert!(matches!(err, DecodeError::Truncated { .. }));
    }

    #[test]
    fn enforces_max_structures_limit() {
        let mut dmi = Vec::new();
        for i in 0..=(MAX_SMBIOS_STRUCTURES as u16) {
            dmi.extend_from_slice(&build_structure(0x01, i, &[], &[]));
        }
        let err = parse_smbios_dmi(&dmi).unwrap_err();
        assert_eq!(
            err,
            DecodeError::LimitExceeded {
                context: "smbios",
                limit: MAX_SMBIOS_STRUCTURES,
            }
        );
    }

    #[test]
    fn short_type17_short_type38_and_oob_string_index_do_not_panic() {
        let mut dmi = Vec::new();

        // Short SMBIOS 2.1 Type 17 (len 21): 0x7FFF without extended size field, oob string index 99.
        let mut t17_body = vec![0u8; 17]; // total formatted len = 21
        t17_body[8..10].copy_from_slice(&0x7FFFu16.to_le_bytes()); // offset 12..14
        t17_body[12] = 99; // offset 16 (device_locator) out of bounds
        t17_body[13] = 1; // offset 17 (bank_locator) valid
        dmi.extend_from_slice(&build_structure(
            SMBIOS_TYPE_MEMORY_DEVICE,
            0x0040,
            &t17_body,
            &[b"BANK_0"],
        ));

        // Short Type 38 (len 8, missing base_address@8..16).
        let t38_body = [0x02u8, 0x20, 0x42, 0xFF];
        dmi.extend_from_slice(&build_structure(
            SMBIOS_TYPE_IPMI_DEVICE,
            0x0041,
            &t38_body,
            &[],
        ));

        let tbl = parse_smbios_dmi(&dmi).unwrap();
        assert_eq!(tbl.dimms.len(), 1);
        assert_eq!(tbl.dimms[0].size_mb, 0);
        assert_eq!(tbl.dimms[0].device_locator, "");
        assert_eq!(tbl.dimms[0].bank_locator, "BANK_0");
        assert_eq!(tbl.dimms[0].speed_mts, None);
        assert_eq!(tbl.dimms[0].configured_speed_mts, None);

        assert_eq!(tbl.ipmi_devices.len(), 1);
        assert_eq!(tbl.ipmi_devices[0].interface_type, 0x02);
        assert_eq!(tbl.ipmi_devices[0].base_address, 0);
    }
}
