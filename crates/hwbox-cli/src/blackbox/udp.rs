//! Non-blocking UDP frame mirror and `hwbox receiver` collector.

use std::collections::HashMap;
use std::fs;
use std::io::ErrorKind;
use std::net::{IpAddr, SocketAddr, ToSocketAddrs, UdpSocket};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use hwbox_proto::ingest::{IngestFrameV1, FRAME_SIZE, FRAME_TYPE_FAULT_PULSE, FRAME_TYPE_MARKER};
use hwbox_proto::udp::{sanitize_remote_hostname, HwboxUdpPacketV1, UDP_PACKET_SIZE};
use serde::{Deserialize, Serialize};

use crate::blackbox::ring::RingBuffer;
use crate::config::{load_psk_file, RemoteUdpConfig, MAX_REMOTE_UDP_TARGETS};

/// Hard upper bound on distinct source-IP ring files created by a single `run_receiver`
/// instance so spoofed/flooding UDP sources cannot cause unbounded disk allocation.
#[allow(dead_code)]
pub const MAX_RECEIVER_SOURCES: usize = 64;

/// Non-blocking fire-and-forget UDP mirror for `IngestFrameV1` frames.
#[derive(Debug)]
pub struct UdpMirror {
    socket: UdpSocket,
    target: SocketAddr,
}

impl UdpMirror {
    /// Resolve `target` (`host:port`) and open a non-blocking UDP socket.
    pub fn new(target: &str) -> Result<Self, String> {
        let addr = target
            .to_socket_addrs()
            .map_err(|e| format!("failed to resolve UDP mirror target '{target}': {e}"))?
            .next()
            .ok_or_else(|| format!("UDP mirror target '{target}' resolved to no addresses"))?;

        let bind_addr = match addr {
            SocketAddr::V4(_) => "0.0.0.0:0",
            SocketAddr::V6(_) => "[::]:0",
        };
        let socket = UdpSocket::bind(bind_addr)
            .map_err(|e| format!("failed to bind UDP mirror socket ({bind_addr}): {e}"))?;
        socket
            .set_nonblocking(true)
            .map_err(|e| format!("failed to set UDP mirror socket non-blocking: {e}"))?;

        Ok(Self {
            socket,
            target: addr,
        })
    }

    /// Encode and send a 256-byte frame without blocking the caller.
    /// Returns `false` on any socket error or would-block condition.
    pub fn send_frame(&self, frame: &IngestFrameV1) -> bool {
        let encoded = frame.encode();
        matches!(self.socket.send_to(&encoded, self.target), Ok(n) if n == FRAME_SIZE)
    }
}

/// Non-blocking multi-target UDP blackbox forwarder emitting 364-byte `HwboxUdpPacketV1`
/// packets with optional HMAC-SHA256 authentication and telemetry frame decimation.
#[derive(Debug)]
pub struct RemoteUdpForwarder {
    v4_socket: Option<UdpSocket>,
    v6_socket: Option<UdpSocket>,
    targets: Vec<SocketAddr>,
    hostname: String,
    psk: Option<Vec<u8>>,
    send_every_n_frames: u32,
    telemetry_counter: u64,
}

impl RemoteUdpForwarder {
    /// Build a non-blocking remote UDP forwarder from validated `[remote_udp]` config.
    ///
    /// - Validates hostname (`hostname_override` or `fallback_hostname`) via
    ///   `sanitize_remote_hostname`.
    /// - If `cfg.psk_file` is configured and fails to load, returns `Err` immediately so
    ///   callers disable forwarding rather than silently falling back to unsigned packets.
    /// - Caps targets at `MAX_REMOTE_UDP_TARGETS` (4) and skips unresolvable targets with
    ///   a stderr warning.
    pub fn new(cfg: &RemoteUdpConfig, fallback_hostname: &str) -> Result<Self, String> {
        let raw_hostname = cfg
            .hostname_override
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| fallback_hostname.trim());
        let hostname = sanitize_remote_hostname(raw_hostname)
            .map_err(|e| format!("invalid remote_udp hostname '{raw_hostname}': {e}"))?;

        let psk = match cfg.psk_file.as_deref() {
            Some(path) => Some(load_psk_file(path)?),
            None => None,
        };

        if cfg.targets.len() > MAX_REMOTE_UDP_TARGETS {
            eprintln!(
                "warning: remote_udp.targets has {} entries; capping to maximum {}",
                cfg.targets.len(),
                MAX_REMOTE_UDP_TARGETS
            );
        }

        let mut targets = Vec::new();
        for raw_target in cfg.targets.iter().take(MAX_REMOTE_UDP_TARGETS) {
            let trimmed = raw_target.trim();
            if trimmed.is_empty() {
                continue;
            }
            match trimmed.to_socket_addrs() {
                Ok(mut addrs) => {
                    if let Some(addr) = addrs.next() {
                        targets.push(addr);
                    } else {
                        eprintln!(
                            "warning: remote_udp target '{trimmed}' resolved to no addresses; skipping"
                        );
                    }
                }
                Err(e) => {
                    eprintln!(
                        "warning: failed to resolve remote_udp target '{trimmed}': {e}; skipping"
                    );
                }
            }
        }

        if targets.is_empty() {
            return Err("remote_udp enabled but no resolvable targets configured".to_string());
        }

        let need_v4 = targets.iter().any(SocketAddr::is_ipv4);
        let need_v6 = targets.iter().any(SocketAddr::is_ipv6);

        let v4_socket = if need_v4 {
            let sock = UdpSocket::bind("0.0.0.0:0")
                .map_err(|e| format!("failed to bind remote_udp IPv4 socket: {e}"))?;
            sock.set_nonblocking(true)
                .map_err(|e| format!("failed to set remote_udp IPv4 socket non-blocking: {e}"))?;
            Some(sock)
        } else {
            None
        };

        let v6_socket = if need_v6 {
            let sock = UdpSocket::bind("[::]:0")
                .map_err(|e| format!("failed to bind remote_udp IPv6 socket: {e}"))?;
            sock.set_nonblocking(true)
                .map_err(|e| format!("failed to set remote_udp IPv6 socket non-blocking: {e}"))?;
            Some(sock)
        } else {
            None
        };

        Ok(Self {
            v4_socket,
            v6_socket,
            targets,
            hostname,
            psk,
            send_every_n_frames: cfg.send_every_n_frames.max(1),
            telemetry_counter: 0,
        })
    }

    /// Forward `frame` as a 364-byte `HwboxUdpPacketV1` to all configured targets without
    /// blocking. Always sends `FRAME_TYPE_FAULT_PULSE` and `FRAME_TYPE_MARKER` immediately;
    /// telemetry frames follow `send_every_n_frames` decimation.
    ///
    /// Returns the number of target datagrams successfully submitted to the kernel.
    pub fn maybe_send_frame(&mut self, frame: &IngestFrameV1) -> usize {
        let is_immediate =
            frame.frame_type == FRAME_TYPE_FAULT_PULSE || frame.frame_type == FRAME_TYPE_MARKER;
        if !is_immediate {
            let step = u64::from(self.send_every_n_frames.max(1));
            let idx = self.telemetry_counter;
            self.telemetry_counter = self.telemetry_counter.wrapping_add(1);
            if idx % step != 0 {
                return 0;
            }
        }

        let Ok(pkt) = HwboxUdpPacketV1::new(&self.hostname, frame.clone()) else {
            return 0;
        };
        let Ok(encoded) = pkt.encode(self.psk.as_deref()) else {
            return 0;
        };

        let mut sent = 0usize;
        for &addr in &self.targets {
            let sock_opt = match addr {
                SocketAddr::V4(_) => self.v4_socket.as_ref(),
                SocketAddr::V6(_) => self.v6_socket.as_ref(),
            };
            if let Some(sock) = sock_opt {
                if matches!(sock.send_to(&encoded, addr), Ok(n) if n == UDP_PACKET_SIZE) {
                    sent += 1;
                }
            }
        }
        sent
    }

    #[cfg(test)]
    pub fn target_count(&self) -> usize {
        self.targets.len()
    }
}

/// Summary statistics returned by `run_receiver`.
#[allow(dead_code)]
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReceiverStats {
    pub received: u64,
    pub invalid: u64,
    pub out_of_order: u64,
    pub dropped_est: u64,
    pub sources: usize,
}

#[allow(dead_code)]
struct SourceState {
    ring: RingBuffer,
    last_seq: Option<u64>,
}

/// Bind a UDP socket on `bind_addr` and archive valid incoming `IngestFrameV1`
/// frames into per-source-IP ring files under `out_dir/<sanitized_ip>/blackbox.ring`.
#[allow(dead_code)]
pub fn run_receiver(
    bind_addr: &str,
    out_dir: &Path,
    stop_flag: Arc<AtomicBool>,
    max_packets: Option<u64>,
    ring_size_bytes: usize,
) -> Result<ReceiverStats, String> {
    let socket = UdpSocket::bind(bind_addr)
        .map_err(|e| format!("failed to bind UDP receiver on '{bind_addr}': {e}"))?;
    run_receiver_on_socket(socket, out_dir, stop_flag, max_packets, ring_size_bytes)
}

/// Run the receiver loop on an already-bound `UdpSocket`, capping distinct
/// source-IP ring files at `MAX_RECEIVER_SOURCES`.
#[allow(dead_code)]
pub fn run_receiver_on_socket(
    socket: UdpSocket,
    out_dir: &Path,
    stop_flag: Arc<AtomicBool>,
    max_packets: Option<u64>,
    ring_size_bytes: usize,
) -> Result<ReceiverStats, String> {
    run_receiver_on_socket_with_limit(
        socket,
        out_dir,
        stop_flag,
        max_packets,
        ring_size_bytes,
        MAX_RECEIVER_SOURCES,
    )
}

#[allow(dead_code)]
fn run_receiver_on_socket_with_limit(
    socket: UdpSocket,
    out_dir: &Path,
    stop_flag: Arc<AtomicBool>,
    max_packets: Option<u64>,
    ring_size_bytes: usize,
    max_sources: usize,
) -> Result<ReceiverStats, String> {
    fs::create_dir_all(out_dir)
        .map_err(|e| format!("failed to create receiver dir {}: {e}", out_dir.display()))?;
    socket
        .set_read_timeout(Some(Duration::from_millis(100)))
        .map_err(|e| format!("failed to set UDP receiver read timeout: {e}"))?;

    let mut stats = ReceiverStats::default();
    let mut processed: u64 = 0;
    let mut sources: HashMap<String, SourceState> = HashMap::new();
    let mut buf = [0u8; 512];

    while !stop_flag.load(Ordering::Relaxed) {
        if let Some(limit) = max_packets {
            if processed >= limit {
                break;
            }
        }

        match socket.recv_from(&mut buf) {
            Ok((n, peer)) => {
                processed = processed.saturating_add(1);
                let frame = match IngestFrameV1::decode(&buf[..n]) {
                    Ok(f) if f.seq > 0 => f,
                    _ => {
                        stats.invalid += 1;
                        continue;
                    }
                };

                let source_key = sanitize_ip(peer.ip());
                if !sources.contains_key(&source_key) && sources.len() >= max_sources {
                    // Reject excess unknown sources safely without allocating unbounded rings.
                    stats.dropped_est = stats.dropped_est.saturating_add(1);
                    continue;
                }

                stats.received += 1;
                let state = match sources.get_mut(&source_key) {
                    Some(s) => s,
                    None => {
                        let ring_path = out_dir.join(&source_key).join("blackbox.ring");
                        let ring = RingBuffer::open_or_create(&ring_path, ring_size_bytes)?;
                        sources.insert(
                            source_key.clone(),
                            SourceState {
                                ring,
                                last_seq: None,
                            },
                        );
                        sources.get_mut(&source_key).expect("just inserted source")
                    }
                };

                if let Some(last) = state.last_seq {
                    if frame.seq <= last {
                        stats.out_of_order += 1;
                    } else {
                        if frame.seq > last + 1 {
                            stats.dropped_est =
                                stats.dropped_est.saturating_add(frame.seq - last - 1);
                        }
                        state.last_seq = Some(frame.seq);
                    }
                } else {
                    state.last_seq = Some(frame.seq);
                }

                state.ring.write_frame(&frame)?;
            }
            Err(e)
                if matches!(
                    e.kind(),
                    ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
                ) =>
            {
                continue;
            }
            Err(e) => {
                return Err(format!("UDP receiver socket error: {e}"));
            }
        }
    }

    stats.sources = sources.len();
    Ok(stats)
}

/// Convert an `IpAddr` into a safe directory name across Linux and Windows.
pub fn sanitize_ip(ip: IpAddr) -> String {
    let raw = ip.to_string();
    let sanitized: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    if sanitized.is_empty() || sanitized == "." || sanitized == ".." {
        "unknown".to_string()
    } else {
        sanitized
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hwbox_proto::ingest::PROVIDER_NATIVE;
    use std::path::PathBuf;
    use std::sync::atomic::AtomicU64;
    use std::thread;

    static TEST_COUNTER: AtomicU64 = AtomicU64::new(1);

    fn temp_out_dir(tag: &str) -> PathBuf {
        let id = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "hwbox-udp-test-{}-{}-{}",
            std::process::id(),
            tag,
            id
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp out dir");
        dir
    }

    fn make_frame(seq: u64) -> IngestFrameV1 {
        let mut f = IngestFrameV1::new_telemetry(
            seq,
            "11111111-2222-3333-4444-555555555555",
            seq * 1_000_000_000,
            1_700_000_000_000_000_000,
        );
        f.provider_kind = PROVIDER_NATIVE;
        f.set_pkg_power_mw(Some(250_000));
        f
    }

    #[test]
    fn sanitize_ipv4_and_ipv6() {
        assert_eq!(sanitize_ip("192.0.2.10".parse().unwrap()), "192.0.2.10");
        assert_eq!(sanitize_ip("2001:db8::1".parse().unwrap()), "2001_db8__1");
    }

    #[test]
    fn udp_mirror_and_receiver_loopback_tracks_drops_ooo_and_invalid() {
        let out_dir = temp_out_dir("loopback");
        let sock = UdpSocket::bind("127.0.0.1:0").expect("bind loopback");
        let addr = sock.local_addr().expect("local addr");
        let stop = Arc::new(AtomicBool::new(false));
        let stop_rx = Arc::clone(&stop);
        let out_rx = out_dir.clone();

        // Expect 6 total packets: valid seqs [1, 2, 5, 3, 6] + 1 invalid packet.
        let handle = thread::spawn(move || {
            run_receiver_on_socket(sock, &out_rx, stop_rx, Some(6), FRAME_SIZE * 16)
        });

        let mirror = UdpMirror::new(&addr.to_string()).expect("create mirror");
        assert!(mirror.send_frame(&make_frame(1)));
        assert!(mirror.send_frame(&make_frame(2)));
        assert!(mirror.send_frame(&make_frame(5))); // dropped_est += 2 (seqs 3, 4)
        assert!(mirror.send_frame(&make_frame(3))); // out_of_order += 1
        assert!(mirror.send_frame(&make_frame(6))); // sequential after 5

        // Send 1 corrupted/invalid packet
        let raw_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        raw_sock.send_to(b"NOT_A_VALID_FRAME", addr).unwrap();

        let stats = handle.join().expect("join receiver").expect("receiver ok");
        assert_eq!(stats.received, 5);
        assert_eq!(stats.invalid, 1);
        assert_eq!(stats.out_of_order, 1);
        assert_eq!(stats.dropped_est, 2);
        assert_eq!(stats.sources, 1);

        let ring_path = out_dir.join("127.0.0.1").join("blackbox.ring");
        let stored = RingBuffer::read_valid_frames(&ring_path).expect("read stored ring");
        let seqs: Vec<u64> = stored.iter().map(|f| f.seq).collect();
        assert_eq!(seqs, vec![1, 2, 3, 5, 6]);

        let _ = fs::remove_dir_all(&out_dir);
    }

    #[test]
    fn udp_receiver_stops_cleanly_on_stop_flag() {
        let out_dir = temp_out_dir("stop");
        let sock = UdpSocket::bind("127.0.0.1:0").expect("bind loopback");
        let stop = Arc::new(AtomicBool::new(true));
        let stats = run_receiver_on_socket(sock, &out_dir, stop, None, FRAME_SIZE * 4)
            .expect("receiver stop");
        assert_eq!(stats.received, 0);
        assert_eq!(stats.sources, 0);
        let _ = fs::remove_dir_all(&out_dir);
    }

    #[test]
    fn udp_receiver_enforces_max_sources_cap_without_allocating_rings() {
        let out_dir = temp_out_dir("source-cap");
        let sock = UdpSocket::bind("127.0.0.1:0").expect("bind loopback");
        let addr = sock.local_addr().expect("local addr");
        let stop = Arc::new(AtomicBool::new(false));
        let stop_rx = Arc::clone(&stop);
        let out_rx = out_dir.clone();

        // Cap at 0 sources so any incoming unknown source hits the overflow guard cleanly.
        let handle = thread::spawn(move || {
            run_receiver_on_socket_with_limit(sock, &out_rx, stop_rx, Some(2), FRAME_SIZE * 4, 0)
        });

        let mirror = UdpMirror::new(&addr.to_string()).expect("create mirror");
        assert!(mirror.send_frame(&make_frame(1)));
        assert!(mirror.send_frame(&make_frame(2)));

        let stats = handle.join().expect("join receiver").expect("receiver ok");
        assert_eq!(stats.sources, 0);
        assert_eq!(stats.received, 0);
        assert_eq!(stats.invalid, 0);
        assert_eq!(stats.dropped_est, 2);
        assert!(!out_dir.join("127.0.0.1").exists());
        assert_eq!(MAX_RECEIVER_SOURCES, 64);

        let _ = fs::remove_dir_all(&out_dir);
    }

    #[test]
    fn remote_udp_forwarder_caps_targets_decimates_and_sends_faults_immediately() {
        let dir = temp_out_dir("fwd");
        let psk_path = dir.join("udp.psk");
        let psk = b"remote-udp-secret-key-0123456789";
        fs::write(&psk_path, psk).expect("write psk");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&psk_path, fs::Permissions::from_mode(0o600)).expect("chmod 600");
        }

        let rx = UdpSocket::bind("127.0.0.1:0").expect("bind rx");
        rx.set_read_timeout(Some(Duration::from_millis(500)))
            .expect("timeout");
        let rx_addr = rx.local_addr().expect("addr").to_string();

        // Provide 6 targets -> capped at MAX_REMOTE_UDP_TARGETS (4)
        let cfg = RemoteUdpConfig {
            enabled: true,
            targets: vec![
                rx_addr.clone(),
                "192.0.2.10:51400".to_string(),
                "192.0.2.11:51400".to_string(),
                "192.0.2.12:51400".to_string(),
                "192.0.2.13:51400".to_string(),
                "192.0.2.14:51400".to_string(),
            ],
            psk_file: Some(psk_path),
            hostname_override: Some("node-sim-01".to_string()),
            send_every_n_frames: 3,
        };

        let mut fwd = RemoteUdpForwarder::new(&cfg, "fallback-host").expect("init forwarder");
        assert_eq!(fwd.target_count(), MAX_REMOTE_UDP_TARGETS);

        // Telemetry seq=1 (idx 0 -> sent), seq=2 (idx 1 -> skipped), seq=3 (idx 2 -> skipped), seq=4 (idx 3 -> sent)
        assert_eq!(fwd.maybe_send_frame(&make_frame(1)), 4);
        assert_eq!(fwd.maybe_send_frame(&make_frame(2)), 0);
        // Marker and FAULT_PULSE sent immediately regardless of decimation counter
        let marker = IngestFrameV1::new_marker(
            10,
            "11111111-2222-3333-4444-555555555555",
            10_000_000_000,
            1_700_000_010_000_000_000,
            hwbox_proto::ingest::MARKER_WATCH_START,
            "watch_start",
        );
        assert_eq!(fwd.maybe_send_frame(&marker), 4);
        let mut pulse = IngestFrameV1::new_marker(
            11,
            "11111111-2222-3333-4444-555555555555",
            11_000_000_000,
            1_700_000_011_000_000_000,
            hwbox_proto::ingest::MARKER_RUNTIME_FAULT,
            "EDAC_CE_STORM",
        );
        pulse.frame_type = FRAME_TYPE_FAULT_PULSE;
        assert_eq!(fwd.maybe_send_frame(&pulse), 4);

        assert_eq!(fwd.maybe_send_frame(&make_frame(3)), 0);
        assert_eq!(fwd.maybe_send_frame(&make_frame(4)), 4);

        // Verify all 4 packets received on loopback socket verify with PSK
        let mut received_seqs = Vec::new();
        let mut buf = [0u8; 512];
        for _ in 0..4 {
            let (n, _) = rx.recv_from(&mut buf).expect("recv forwarded pkt");
            let pkt = HwboxUdpPacketV1::decode(&buf[..n], Some(psk), true).expect("decode signed");
            assert_eq!(pkt.hostname, "node-sim-01");
            assert!(pkt.is_authenticated());
            received_seqs.push(pkt.frame.seq);
        }
        assert_eq!(received_seqs, vec![1, 10, 11, 4]);

        // Bad PSK file must fail constructor rather than falling back to unsigned
        let bad_cfg = RemoteUdpConfig {
            enabled: true,
            targets: vec![rx_addr],
            psk_file: Some(dir.join("missing.psk")),
            hostname_override: Some("node-sim-01".to_string()),
            send_every_n_frames: 1,
        };
        assert!(RemoteUdpForwarder::new(&bad_cfg, "node-sim-01").is_err());

        let _ = fs::remove_dir_all(&dir);
    }
}
