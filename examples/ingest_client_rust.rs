#![forbid(unsafe_code)]
//! Reference Channel B (Unix Datagram `hwbox-ingest-v1`) Rust client.
//!
//! Demonstrates building a canonical 256-byte `IngestFrameV1` frame with
//! `presence_mask` helpers and IEEE CRC32, and sending it non-blocking to
//! `/run/hwbox/ingest.sock` without any external dependencies.
//!
//! Usage:
//!   cargo run --example ingest_client_rust -- --dry-run
//!   cargo run --example ingest_client_rust -- --socket /run/hwbox/ingest.sock

use std::env;
use std::fs;
use std::time::{SystemTime, UNIX_EPOCH};

use hwbox_proto::ingest::{IngestFrameV1, FRAME_SIZE, PROVIDER_INGEST, PROVIDER_STATE_OK};

const DEFAULT_SOCKET_PATH: &str = "/run/hwbox/ingest.sock";
const FALLBACK_BOOT_ID: &str = "11111111-2222-3333-4444-555555555555";

fn read_boot_id() -> String {
    fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| FALLBACK_BOOT_ID.to_string())
}

fn current_wall_ns() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_nanos()).ok())
        .unwrap_or(1_700_000_000_000_000_000)
}

fn build_sample_frame() -> IngestFrameV1 {
    let boot_id = read_boot_id();
    let wall_ns = current_wall_ns();
    let mono_ns: u64 = 1_000_000_000;

    let mut frame = IngestFrameV1::new_telemetry(1, &boot_id, mono_ns, wall_ns);
    frame.provider_kind = PROVIDER_INGEST;
    frame.provider_state = PROVIDER_STATE_OK;
    frame.set_pkg_power_mw(Some(285_500));
    frame.set_cpu_temp_max_mc(Some(84_250));
    frame.set_tjmax_mc(Some(100_000));
    frame.set_vcore_mv(Some(1_180));
    frame.set_core_mhz_max(Some(4_850));
    frame.set_cpu_busy_bp(Some(8_750));
    frame.set_throttle_flags(Some(0));
    frame
}

fn main() {
    let mut socket_path = DEFAULT_SOCKET_PATH.to_string();
    let mut dry_run = false;

    let mut args = env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--dry-run" => dry_run = true,
            "--socket" => {
                if let Some(p) = args.next() {
                    socket_path = p;
                } else {
                    eprintln!("error: --socket requires a path argument");
                    std::process::exit(2);
                }
            }
            "-h" | "--help" => {
                println!(
                    "Usage: ingest_client_rust [--dry-run] [--socket <PATH>]\n\
                     Default socket: {DEFAULT_SOCKET_PATH}"
                );
                return;
            }
            other => {
                eprintln!("error: unknown argument: {other}");
                std::process::exit(2);
            }
        }
    }

    let frame = build_sample_frame();
    let encoded: [u8; FRAME_SIZE] = frame.encode();
    let crc32 = u32::from_le_bytes([encoded[252], encoded[253], encoded[254], encoded[255]]);

    if dry_run {
        println!(
            "ingest_client_rust: dry-run OK (size={}, provider_kind={}, presence_mask=0x{:016x}, crc32=0x{:08x})",
            encoded.len(),
            frame.provider_kind,
            frame.presence_mask,
            crc32
        );
        return;
    }

    send_frame(&encoded, &frame, crc32, &socket_path);
}

#[cfg(unix)]
fn send_frame(encoded: &[u8; FRAME_SIZE], frame: &IngestFrameV1, crc32: u32, socket_path: &str) {
    use std::io::ErrorKind;
    use std::os::unix::net::UnixDatagram;

    let sock = match UnixDatagram::unbound() {
        Ok(s) => s,
        Err(e) => {
            eprintln!("ingest_client_rust: failed to create UnixDatagram socket: {e}");
            std::process::exit(1);
        }
    };
    if let Err(e) = sock.set_nonblocking(true) {
        eprintln!("ingest_client_rust: failed to set non-blocking mode: {e}");
        std::process::exit(1);
    }

    match sock.send_to(encoded, socket_path) {
        Ok(sent) => {
            println!(
                "ingest_client_rust: sent {sent} bytes to {socket_path} (presence_mask=0x{:016x}, crc32=0x{crc32:08x})",
                frame.presence_mask
            );
        }
        Err(e)
            if matches!(
                e.kind(),
                ErrorKind::WouldBlock | ErrorKind::NotFound | ErrorKind::ConnectionRefused
            ) =>
        {
            println!(
                "ingest_client_rust: socket unavailable or busy ({socket_path}: {e}); frame dropped non-blocking (crc32=0x{crc32:08x})"
            );
        }
        Err(e) => {
            eprintln!("ingest_client_rust: send_to({socket_path}) failed: {e}");
            std::process::exit(1);
        }
    }
}

#[cfg(not(unix))]
fn send_frame(encoded: &[u8; FRAME_SIZE], frame: &IngestFrameV1, crc32: u32, socket_path: &str) {
    println!(
        "ingest_client_rust: Unix datagram sockets are not available on this platform; encoded {} bytes for {} (presence_mask=0x{:016x}, crc32=0x{:08x})",
        encoded.len(),
        socket_path,
        frame.presence_mask,
        crc32
    );
}
