//! pstore raw text, bounded zlib `*.enc.z` decompression, and kernel panic extraction (Agent A).

use std::io::Read;

use flate2::read::ZlibDecoder;
use hwbox_proto::api::sanitize_control_chars;
use hwbox_proto::fault::{FaultEvent, Severity, Subsystem};
use serde::{Deserialize, Serialize};

use crate::cursor::DecodeError;

/// Maximum decompressed payload size allowed from a single pstore record (4 MiB).
pub const MAX_PSTORE_DECOMPRESSED_BYTES: usize = 4 * 1024 * 1024;

const MAX_CALL_TRACE_LINES: usize = 16;
const MAX_EXCERPT_LINES: usize = 24;
const MAX_EXCERPT_CHARS: usize = 2048;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PanicSignature {
    pub headline: Option<String>,
    pub rip: Option<String>,
    pub call_trace: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PstoreDecoded {
    pub filename: String,
    pub decompressed_bytes: usize,
    pub panic: Option<PanicSignature>,
    pub text_excerpt: String,
}

/// Decompress a zlib-encoded pstore payload with a strict 4 MiB bomb guard.
pub fn decompress_pstore_zlib(compressed: &[u8]) -> Result<Vec<u8>, DecodeError> {
    let decoder = ZlibDecoder::new(compressed);
    let mut limited = decoder.take((MAX_PSTORE_DECOMPRESSED_BYTES as u64).saturating_add(1));
    let mut out = Vec::new();
    limited
        .read_to_end(&mut out)
        .map_err(|e| DecodeError::DecompressionFailed {
            detail: e.to_string(),
        })?;

    if out.len() > MAX_PSTORE_DECOMPRESSED_BYTES {
        return Err(DecodeError::DecompressionLimitExceeded {
            limit: MAX_PSTORE_DECOMPRESSED_BYTES,
        });
    }

    Ok(out)
}

fn is_call_trace_terminator(line: &str) -> bool {
    let trimmed = line.trim();
    trimmed.is_empty()
        || trimmed.contains("---[ end trace")
        || trimmed.contains("Modules linked in:")
        || trimmed.contains("Code:")
        || trimmed.contains("CR2:")
        || trimmed.contains("Kernel Offset:")
}

fn extract_panic_signature(text: &str) -> Option<PanicSignature> {
    let mut panic_headline: Option<String> = None;
    let mut oops_or_bug_headline: Option<String> = None;
    let mut rip: Option<String> = None;
    let mut call_trace: Vec<String> = Vec::new();
    let mut in_call_trace = false;

    for raw_line in text.lines() {
        let clean = sanitize_control_chars(raw_line).trim().to_string();

        if panic_headline.is_none() && clean.contains("Kernel panic - not syncing") {
            panic_headline = Some(clean.clone());
        } else if oops_or_bug_headline.is_none()
            && (clean.contains("Oops:") || clean.contains("BUG:"))
        {
            oops_or_bug_headline = Some(clean.clone());
        }

        if rip.is_none() && clean.contains("RIP:") {
            rip = Some(clean.clone());
        }

        if in_call_trace {
            if call_trace.len() >= MAX_CALL_TRACE_LINES || is_call_trace_terminator(&clean) {
                in_call_trace = false;
            } else {
                call_trace.push(clean);
            }
        } else if clean.contains("Call Trace:") && call_trace.is_empty() {
            in_call_trace = true;
        }
    }

    let headline = panic_headline.or(oops_or_bug_headline);
    if headline.is_none() && rip.is_none() && call_trace.is_empty() {
        None
    } else {
        Some(PanicSignature {
            headline,
            rip,
            call_trace,
        })
    }
}

fn build_excerpt(text: &str) -> String {
    let mut out = String::new();
    for (idx, line) in text.lines().take(MAX_EXCERPT_LINES).enumerate() {
        let clean = sanitize_control_chars(line);
        if idx > 0 {
            if out.len() + 1 > MAX_EXCERPT_CHARS {
                break;
            }
            out.push('\n');
        }
        let remaining = MAX_EXCERPT_CHARS.saturating_sub(out.len());
        if clean.len() <= remaining {
            out.push_str(&clean);
        } else {
            for ch in clean.chars() {
                if out.len() + ch.len_utf8() > MAX_EXCERPT_CHARS {
                    break;
                }
                out.push(ch);
            }
            break;
        }
    }
    out
}

pub fn decode_pstore_file(filename: &str, bytes: &[u8]) -> Result<PstoreDecoded, DecodeError> {
    let raw = if filename.ends_with(".enc.z") || filename.ends_with(".z") {
        decompress_pstore_zlib(bytes)?
    } else {
        if bytes.len() > MAX_PSTORE_DECOMPRESSED_BYTES {
            return Err(DecodeError::LimitExceeded {
                context: "pstore.raw",
                limit: MAX_PSTORE_DECOMPRESSED_BYTES,
            });
        }
        bytes.to_vec()
    };

    let decompressed_bytes = raw.len();
    let text = String::from_utf8_lossy(&raw);
    let panic = extract_panic_signature(&text);
    let text_excerpt = build_excerpt(&text);

    Ok(PstoreDecoded {
        filename: sanitize_control_chars(filename),
        decompressed_bytes,
        panic,
        text_excerpt,
    })
}

fn sanitize_event_id_fragment(name: &str) -> String {
    let mut out = String::with_capacity(name.len().min(48));
    for ch in name.chars().take(48) {
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' || ch == '.' {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    if out.is_empty() {
        "unnamed".to_string()
    } else {
        out
    }
}

pub fn pstore_to_fault_events(decoded: &PstoreDecoded) -> Vec<FaultEvent> {
    let Some(panic) = &decoded.panic else {
        return Vec::new();
    };

    let is_panic = panic
        .headline
        .as_deref()
        .map(|h| h.contains("Kernel panic"))
        .unwrap_or(false);

    let (code, severity) = if is_panic {
        ("KERNEL_PANIC", Severity::Fatal)
    } else {
        ("KERNEL_OOPS", Severity::Error)
    };

    let summary = panic
        .headline
        .clone()
        .or_else(|| panic.rip.clone())
        .unwrap_or_else(|| {
            format!(
                "Kernel crash trace captured in pstore ({})",
                decoded.filename
            )
        });

    let mut ev = FaultEvent::new(
        format!("pstore-{}", sanitize_event_id_fragment(&decoded.filename)),
        Subsystem::KernelCrash,
        severity,
        code,
        summary,
    );
    ev.details = serde_json::json!({
        "filename": decoded.filename,
        "decompressed_bytes": decoded.decompressed_bytes,
        "headline": panic.headline,
        "rip": panic.rip,
        "call_trace": panic.call_trace,
    });
    vec![ev]
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use flate2::write::ZlibEncoder;
    use flate2::Compression;

    use super::*;

    fn zlib_compress(input: &[u8]) -> Vec<u8> {
        let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
        enc.write_all(input).unwrap();
        enc.finish().unwrap()
    }

    #[test]
    fn decode_zlib_enc_z_panic_and_call_trace_capped_at_16() {
        let mut log = String::from(
            "Oops#1 Part1\n\
             <1>[  420.111222] BUG: unable to handle page fault for address: ffff888000000000\n\
             <4>[  420.111230] RIP: 0010:sim_driver_fault+0x1c/0x40 [sim_mod]\n\
             <4>[  420.111240] Call Trace:\n",
        );
        for i in 0..25 {
            log.push_str(&format!("<4>[  420.1112{i:02}]  frame_fn_{i}+0x10/0x20\n"));
        }
        log.push_str("<4>[  420.111300] ---[ end trace 0000000000000000 ]---\n");
        log.push_str(
            "<0>[  420.111400] Kernel panic - not syncing: Fatal exception in interrupt\n",
        );

        let compressed = zlib_compress(log.as_bytes());
        let decoded = decode_pstore_file("dmesg-efi-170000000001001.enc.z", &compressed).unwrap();
        assert_eq!(decoded.decompressed_bytes, log.len());

        let sig = decoded.panic.as_ref().unwrap();
        assert!(sig
            .headline
            .as_deref()
            .unwrap()
            .contains("Kernel panic - not syncing"));
        assert!(sig.rip.as_deref().unwrap().contains("sim_driver_fault"));
        assert_eq!(sig.call_trace.len(), 16);
        assert!(sig.call_trace[0].contains("frame_fn_0"));
        assert!(sig.call_trace[15].contains("frame_fn_15"));

        let evs = pstore_to_fault_events(&decoded);
        assert_eq!(evs.len(), 1);
        assert_eq!(evs[0].code, "KERNEL_PANIC");
        assert_eq!(evs[0].severity, Severity::Fatal);
        assert_eq!(evs[0].subsystem, Subsystem::KernelCrash);
    }

    #[test]
    fn decode_raw_oops_emits_kernel_oops_error() {
        let log = "[   55.000100] Oops: 0002 [#1] SMP NOPTI\n\
                   [   55.000110] RIP: 0010:demo_fn+0x08/0x10\n\
                   [   55.000120] Call Trace:\n\
                   [   55.000130]  <TASK>\n\
                   [   55.000140]  caller_a+0x12/0x30\n\
                   [   55.000150]  </TASK>\n\
                   [   55.000160] Modules linked in: sim_mod\n";
        let decoded = decode_pstore_file("dmesg-ramoops-0", log.as_bytes()).unwrap();
        let sig = decoded.panic.as_ref().unwrap();
        assert!(sig.headline.as_deref().unwrap().contains("Oops:"));
        assert_eq!(sig.call_trace.len(), 3);

        let evs = pstore_to_fault_events(&decoded);
        assert_eq!(evs.len(), 1);
        assert_eq!(evs[0].code, "KERNEL_OOPS");
        assert_eq!(evs[0].severity, Severity::Error);
    }

    #[test]
    fn non_panic_pstore_produces_no_fault_events() {
        let decoded = decode_pstore_file("console-ramoops-0", b"Booting node-sim-01 ok\n").unwrap();
        assert!(decoded.panic.is_none());
        assert!(pstore_to_fault_events(&decoded).is_empty());
    }

    #[test]
    fn zlib_bomb_rejected_at_4mib_limit() {
        let oversized = vec![b'A'; MAX_PSTORE_DECOMPRESSED_BYTES + 1024];
        let bomb = zlib_compress(&oversized);
        // Verify bomb compresses dramatically smaller than limit.
        assert!(bomb.len() < 64 * 1024);

        let err = decompress_pstore_zlib(&bomb).unwrap_err();
        assert_eq!(
            err,
            DecodeError::DecompressionLimitExceeded {
                limit: MAX_PSTORE_DECOMPRESSED_BYTES,
            }
        );

        let err2 = decode_pstore_file("dmesg-efi-bomb.enc.z", &bomb).unwrap_err();
        assert_eq!(
            err2,
            DecodeError::DecompressionLimitExceeded {
                limit: MAX_PSTORE_DECOMPRESSED_BYTES,
            }
        );
    }

    #[test]
    fn corrupt_zlib_returns_decompression_failed() {
        let err = decompress_pstore_zlib(&[0x78, 0x9C, 0xFF, 0xFF, 0x00]).unwrap_err();
        assert!(matches!(err, DecodeError::DecompressionFailed { .. }));
    }

    #[test]
    fn dot_z_suffix_and_control_char_sanitization() {
        let payload = b"Kernel panic - not syncing: bad\x07ctrl\nRIP: 0010:fn_x\x1f\n";
        let compressed = zlib_compress(payload);
        let decoded = decode_pstore_file("dmesg-efi-1.z", &compressed).unwrap();
        let sig = decoded.panic.as_ref().unwrap();
        assert_eq!(
            sig.headline.as_deref(),
            Some("Kernel panic - not syncing: bad\u{FFFD}ctrl")
        );
        assert_eq!(sig.rip.as_deref(), Some("RIP: 0010:fn_x\u{FFFD}"));
    }
}
