#![forbid(unsafe_code)]

use hwbox_proto::api::{
    is_valid_request_id, parse_api_version, sanitize_control_chars, sanitize_json_value,
};
use hwbox_proto::hash::{boot_id_hash, fnv1a_64};
use hwbox_proto::ingest::{
    FrameError, IngestFrameV1, FRAME_MAGIC, FRAME_SIZE, FRAME_TYPE_FAULT_PULSE, FRAME_TYPE_MARKER,
    FRAME_TYPE_TELEMETRY, FRAME_VERSION, MARKER_CUSTOM, MARKER_RUNTIME_FAULT, PROVIDER_NATIVE,
    PROVIDER_STATE_OK,
};
use hwbox_proto::udp::{
    compute_packet_hmac, hmac_sha256, sanitize_remote_hostname, HwboxUdpPacketV1, UdpPacketError,
    UDP_FLAG_HMAC_SHA256, UDP_MAGIC, UDP_MAX_HOSTNAME_LEN, UDP_OFF_FLAGS, UDP_OFF_HMAC_SHA256,
    UDP_OFF_HOSTNAME, UDP_OFF_HOSTNAME_LEN, UDP_OFF_VERSION, UDP_PACKET_SIZE, UDP_VERSION,
};

/// Deterministic 64-bit xorshift PRNG (zero external dependencies, zero flakiness).
struct XorShift64 {
    state: u64,
}

impl XorShift64 {
    const fn new(seed: u64) -> Self {
        Self {
            state: if seed == 0 {
                0x9e37_79b9_7f4a_7c15
            } else {
                seed
            },
        }
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.state;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.state = x;
        x
    }

    fn next_u8(&mut self) -> u8 {
        (self.next_u64() & 0xff) as u8
    }

    fn next_usize(&mut self, bound: usize) -> usize {
        if bound == 0 {
            0
        } else {
            (self.next_u64() as usize) % bound
        }
    }

    fn fill_bytes(&mut self, buf: &mut [u8]) {
        for b in buf.iter_mut() {
            *b = self.next_u8();
        }
    }
}

fn recompute_crc(buf: &mut [u8; FRAME_SIZE]) {
    let crc = crc32fast::hash(&buf[0..252]);
    buf[252..256].copy_from_slice(&crc.to_le_bytes());
}

fn make_rich_frame(seq: u64, boot_id: &str, frame_type: u16) -> IngestFrameV1 {
    let mut f = IngestFrameV1::new_telemetry(
        seq,
        boot_id,
        seq.saturating_mul(1_000_000_000),
        1_700_000_000_000_000_000i64.saturating_add((seq as i64).saturating_mul(1_000_000_000)),
    );
    f.frame_type = frame_type;
    f.provider_kind = PROVIDER_NATIVE;
    f.provider_state = PROVIDER_STATE_OK;
    f.set_pkg_power_mw(Some(250_000u32.wrapping_add((seq as u32) * 100)));
    f.set_dram_power_mw(Some(35_000));
    f.set_psu_input_mw(Some(420_000));
    f.set_cpu_temp_max_mc(Some(72_500 + ((seq % 20) as i32) * 500));
    f.set_tjmax_mc(Some(100_000));
    f.set_dimm_temp_max_mc(Some(48_250));
    f.set_vrm_temp_max_mc(Some(64_000));
    f.set_core_mhz_avg(Some(3_800));
    f.set_core_mhz_max(Some(4_900));
    f.set_vcore_mv(Some(1_175));
    f.set_uncore_mhz(Some(2_400));
    f.set_mem_mts(Some(4_800));
    f.set_cpu_busy_bp(Some(8_500));
    f.set_mem_used_bp(Some(6_200));
    f.set_throttle_flags(Some(0x05));
    f.set_edac_ce_total(Some(seq));
    f.set_edac_ue_total(Some(0));
    f.set_pcie_aer_total(Some(seq * 2));
    f.set_irq_per_sec(Some(25_000));
    f.set_ppt_limit_mw(Some(350_000));
    f.marker_code = MARKER_CUSTOM;
    f.set_marker_detail("telemetry-ok");
    f
}

#[test]
fn rejects_all_invalid_frame_lengths() {
    // 0-byte and every 1..=255-byte prefix of a valid frame.
    let valid = make_rich_frame(1, "boot-len-check", FRAME_TYPE_TELEMETRY).encode();
    for len in 0..=255usize {
        let err = IngestFrameV1::decode(&valid[..len]).unwrap_err();
        assert_eq!(
            err,
            FrameError::InvalidLength {
                expected: FRAME_SIZE,
                actual: len,
            }
        );
        assert!(!err.to_string().is_empty());
    }

    // Oversized frames: 257, 300, 512, 1024 bytes.
    for len in [257usize, 300, 512, 1024] {
        let mut oversized = vec![0u8; len];
        oversized[..FRAME_SIZE].copy_from_slice(&valid);
        let err = IngestFrameV1::decode(&oversized).unwrap_err();
        assert_eq!(
            err,
            FrameError::InvalidLength {
                expected: FRAME_SIZE,
                actual: len,
            }
        );
    }
}

#[test]
fn rejects_bad_magic_bad_version_and_bad_frame_type() {
    let valid = make_rich_frame(7, "boot-hdr-check", FRAME_TYPE_TELEMETRY).encode();

    // Bad magic patterns (even with freshly recomputed CRC32).
    let bad_magics: [[u8; 4]; 6] = [
        [0, 0, 0, 0],
        *b"XWBH",
        *b"hwbx",
        *b"HWB\0",
        *b"HWBY",
        [0xff, 0xff, 0xff, 0xff],
    ];
    for magic in bad_magics {
        let mut buf = valid;
        buf[0..4].copy_from_slice(&magic);
        recompute_crc(&mut buf);
        assert_eq!(
            IngestFrameV1::decode(&buf).unwrap_err(),
            FrameError::InvalidMagic(magic)
        );
    }

    // Bad version values (with valid magic and valid CRC32).
    for version in [0u16, 2, 3, 255, 256, 0x0100, u16::MAX] {
        let mut buf = valid;
        buf[4..6].copy_from_slice(&version.to_le_bytes());
        recompute_crc(&mut buf);
        assert_eq!(
            IngestFrameV1::decode(&buf).unwrap_err(),
            FrameError::UnsupportedVersion(version)
        );
    }

    // Bad frame_type values (with valid magic, version=1, and valid CRC32).
    for ft in [0u16, 4, 5, 100, 255, u16::MAX] {
        let mut buf = valid;
        buf[6..8].copy_from_slice(&ft.to_le_bytes());
        recompute_crc(&mut buf);
        assert_eq!(
            IngestFrameV1::decode(&buf).unwrap_err(),
            FrameError::InvalidFrameType(ft)
        );
    }

    // All three valid frame types decode cleanly.
    for ft in [
        FRAME_TYPE_TELEMETRY,
        FRAME_TYPE_MARKER,
        FRAME_TYPE_FAULT_PULSE,
    ] {
        let f = make_rich_frame(9, "boot-ft-ok", ft);
        let raw = f.encode();
        let dec = IngestFrameV1::decode(&raw).expect("valid frame_type must decode");
        assert_eq!(dec.frame_type, ft);
        assert_eq!(dec.magic, FRAME_MAGIC);
        assert_eq!(dec.version, FRAME_VERSION);
    }
}

#[test]
fn single_bit_flip_on_every_byte_of_256b_frame_is_rejected() {
    let valid = make_rich_frame(42, "boot-bitflip-all", FRAME_TYPE_TELEMETRY).encode();

    for byte_idx in 0..FRAME_SIZE {
        for bit in 0..8u8 {
            let mut mutated = valid;
            mutated[byte_idx] ^= 1u8 << bit;
            let err = IngestFrameV1::decode(&mutated).unwrap_err();
            match byte_idx {
                0..=3 => assert!(
                    matches!(err, FrameError::InvalidMagic(_)),
                    "byte {byte_idx} bit {bit} expected InvalidMagic, got {err:?}"
                ),
                4..=5 => assert!(
                    matches!(err, FrameError::UnsupportedVersion(_)),
                    "byte {byte_idx} bit {bit} expected UnsupportedVersion, got {err:?}"
                ),
                _ => assert!(
                    matches!(err, FrameError::CrcMismatch { .. }),
                    "byte {byte_idx} bit {bit} expected CrcMismatch, got {err:?}"
                ),
            }
        }
    }
}

#[test]
fn half_write_torn_frames_are_always_rejected() {
    let frame_a = make_rich_frame(100, "boot-torn-a", FRAME_TYPE_TELEMETRY).encode();
    let frame_b = make_rich_frame(101, "boot-torn-b", FRAME_TYPE_FAULT_PULSE).encode();

    // Test every split point from 1..256 (including 128-byte half-write boundary).
    for split in 1..FRAME_SIZE {
        let mut torn = [0u8; FRAME_SIZE];
        torn[..split].copy_from_slice(&frame_a[..split]);
        torn[split..].copy_from_slice(&frame_b[split..]);
        if torn != frame_a && torn != frame_b {
            let res = IngestFrameV1::decode(&torn);
            assert!(
                res.is_err(),
                "torn frame at split {split} unexpectedly decoded as valid"
            );
        }

        // Also test prefix from valid frame A + zeroed suffix (unflushed power-loss tail).
        let mut zero_tail = [0u8; FRAME_SIZE];
        zero_tail[..split].copy_from_slice(&frame_a[..split]);
        if zero_tail != frame_a {
            assert!(
                IngestFrameV1::decode(&zero_tail).is_err(),
                "zero-tail torn frame at split {split} unexpectedly decoded"
            );
        }
    }
}

#[test]
fn control_char_and_utf8_boundary_injection_in_marker_detail() {
    // 1. Every C0 control byte (0x00..=0x1F) + DEL (0x7F) + ANSI escapes via setter.
    let mut all_ctrl = String::new();
    for b in 0u8..=0x1f {
        all_ctrl.push(b as char);
    }
    all_ctrl.push(0x7f as char);
    all_ctrl.push_str("\x1b[31mRED\x1b[0m\r\n");

    let mut frame = IngestFrameV1::new_marker(
        10,
        "boot-ctrl",
        5_000_000,
        1_700_000_000_000_000_000,
        MARKER_RUNTIME_FAULT,
        &all_ctrl,
    );
    let decoded = IngestFrameV1::decode(&frame.encode()).expect("valid marker frame");
    let detail = decoded.marker_detail_str();
    assert!(detail.len() <= 32 * 3);
    assert!(
        !detail
            .chars()
            .any(|c| (c as u32) <= 0x1f || (c as u32) == 0x7f),
        "marker_detail_str leaked control char: {detail:?}"
    );

    // 2. Multi-byte UTF-8 boundary truncation at 30/31/32 bytes must never panic.
    let utf8_cases = [
        format!("{}日", "a".repeat(30)),   // 30 + 3 = 33 bytes
        format!("{}日", "a".repeat(31)),   // 31 + 3 = 34 bytes
        format!("{}🚀", "a".repeat(29)),   // 29 + 4 = 33 bytes
        format!("{}🚀", "a".repeat(30)),   // 30 + 4 = 34 bytes
        format!("{}é", "a".repeat(31)),    // 31 + 2 = 33 bytes
        "🚀".repeat(12),                   // 48 bytes of 4-byte chars
        "\x00\x1b[2J\x07\x7f".to_string(), // control chars expanding to 3-byte U+FFFD
    ];
    for case in utf8_cases {
        frame.set_marker_detail(&case);
        let round = IngestFrameV1::decode(&frame.encode()).expect("roundtrip utf8 marker");
        let s = round.marker_detail_str();
        assert!(!s.chars().any(|c| (c as u32) <= 0x1f || (c as u32) == 0x7f));
    }

    // 3. Direct wire injection into marker_detail[152..184] with invalid UTF-8 + C0/DEL + no NUL.
    let wire_payloads: [[u8; 32]; 4] = [
        [0x01; 32], // 32 non-NUL control bytes, no NUL terminator
        [0x7f; 32], // 32 DEL bytes
        [
            0x1b, b'[', b'3', b'1', b'm', 0xff, 0xfe, 0x80, 0x0a, 0x0d, 0x07, 0x08, 0x0c, 0x0e,
            0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1c, 0x1d,
            0x1e, 0x1f, 0x7f, b'X',
        ],
        [
            b'O', b'K', 0x00, 0x1b, b'B', b'A', b'D', 0x07, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00,
        ],
    ];
    for payload in wire_payloads {
        let mut raw = make_rich_frame(55, "boot-wire-ctrl", FRAME_TYPE_MARKER).encode();
        raw[152..184].copy_from_slice(&payload);
        recompute_crc(&mut raw);
        let dec = IngestFrameV1::decode(&raw).expect("valid CRC wire-injected frame");
        let s = dec.marker_detail_str();
        assert!(
            !s.chars().any(|c| (c as u32) <= 0x1f || (c as u32) == 0x7f),
            "wire-injected marker_detail leaked control char: {s:?}"
        );
    }
}

#[test]
fn deterministic_1000_iterations_random_and_mutated_frames_never_panic() {
    let mut rng = XorShift64::new(0x5eed_cafe_1234_5678);
    let base_a = make_rich_frame(1_000, "boot-fuzz-a", FRAME_TYPE_TELEMETRY).encode();
    let base_b = make_rich_frame(1_001, "boot-fuzz-b", FRAME_TYPE_MARKER).encode();

    let mut random_len_rejected = 0usize;
    let mut multi_flip_rejected = 0usize;
    let mut forged_crc_decoded = 0usize;

    for iter in 0..1_000usize {
        // 1. Completely random byte stream of length 0..=512.
        let len = rng.next_usize(513);
        let mut rand_buf = vec![0u8; len];
        rng.fill_bytes(&mut rand_buf);
        let res = IngestFrameV1::decode(&rand_buf);
        if len != FRAME_SIZE {
            assert!(matches!(res, Err(FrameError::InvalidLength { .. })));
            random_len_rejected += 1;
        } else if let Ok(frame) = res {
            let _ = frame.marker_detail_str();
        }

        // 2. Multi-bit flips (2..=12 distinct positions) on a valid 256B frame.
        let mut flipped = if iter % 2 == 0 { base_a } else { base_b };
        let flips = 2 + rng.next_usize(11);
        for _ in 0..flips {
            let pos = rng.next_usize(FRAME_SIZE);
            let mask = 1u8 << rng.next_usize(8);
            flipped[pos] ^= mask;
        }
        if flipped != base_a && flipped != base_b {
            if let Ok(frame) = IngestFrameV1::decode(&flipped) {
                let _ = frame.marker_detail_str();
            } else {
                multi_flip_rejected += 1;
            }
        }

        // 3. Random torn combination of frame A and frame B at random split.
        let split = 1 + rng.next_usize(FRAME_SIZE - 1);
        let mut torn = [0u8; FRAME_SIZE];
        torn[..split].copy_from_slice(&base_a[..split]);
        torn[split..].copy_from_slice(&base_b[split..]);
        let _ = IngestFrameV1::decode(&torn);

        // 4. Random 256B payload with valid magic + version + recomputed CRC32 (forces full decode).
        let mut forged = [0u8; FRAME_SIZE];
        rng.fill_bytes(&mut forged);
        forged[0..4].copy_from_slice(&FRAME_MAGIC);
        forged[4..6].copy_from_slice(&FRAME_VERSION.to_le_bytes());
        let valid_ft = match iter % 4 {
            0 => FRAME_TYPE_TELEMETRY,
            1 => FRAME_TYPE_MARKER,
            2 => FRAME_TYPE_FAULT_PULSE,
            _ => (iter as u16).wrapping_add(10),
        };
        forged[6..8].copy_from_slice(&valid_ft.to_le_bytes());
        recompute_crc(&mut forged);

        match IngestFrameV1::decode(&forged) {
            Ok(frame) => {
                forged_crc_decoded += 1;
                let s = frame.marker_detail_str();
                assert!(!s.chars().any(|c| (c as u32) <= 0x1f || (c as u32) == 0x7f));
                let _ = frame.pkg_power_mw_opt();
                let _ = frame.cpu_temp_max_mc_opt();
                let _ = frame.tjmax_mc_opt();
                let _ = frame.cpu_busy_bp_opt();
                let _ = frame.mem_used_bp_opt();
                let _ = frame.throttle_flags_opt();
                let _ = frame.edac_ce_total_opt();
                let _ = frame.edac_ue_total_opt();
                let _ = frame.pcie_aer_total_opt();
            }
            Err(FrameError::InvalidFrameType(ft)) => {
                assert_eq!(ft, valid_ft);
            }
            Err(other) => {
                panic!(
                    "unexpected error for valid-header/valid-crc frame at iter {iter}: {other:?}"
                )
            }
        }
    }

    assert!(random_len_rejected > 900);
    assert!(multi_flip_rejected > 990);
    assert_eq!(forged_crc_decoded, 750);
}

#[test]
fn extreme_field_values_clamping_and_proto_helpers_never_panic() {
    let mut f = IngestFrameV1::new_telemetry(u64::MAX, "", u64::MAX, i64::MIN);
    f.set_pkg_power_mw(Some(u32::MAX));
    f.set_dram_power_mw(Some(u32::MAX));
    f.set_psu_input_mw(Some(u32::MAX));
    f.set_cpu_temp_max_mc(Some(i32::MIN));
    f.set_tjmax_mc(Some(i32::MAX));
    f.set_dimm_temp_max_mc(Some(i32::MIN));
    f.set_vrm_temp_max_mc(Some(i32::MAX));
    f.set_core_mhz_avg(Some(u32::MAX));
    f.set_core_mhz_max(Some(u32::MAX));
    f.set_vcore_mv(Some(u32::MAX));
    f.set_uncore_mhz(Some(u32::MAX));
    f.set_mem_mts(Some(u32::MAX));
    f.set_cpu_busy_bp(Some(u16::MAX));
    f.set_mem_used_bp(Some(u16::MAX));
    f.set_throttle_flags(Some(u32::MAX));
    f.set_edac_ce_total(Some(u64::MAX));
    f.set_edac_ue_total(Some(u64::MAX));
    f.set_pcie_aer_total(Some(u64::MAX));
    f.set_irq_per_sec(Some(u64::MAX));
    f.set_ppt_limit_mw(Some(u32::MAX));

    let dec = IngestFrameV1::decode(&f.encode()).expect("extreme values roundtrip");
    assert_eq!(dec.seq, u64::MAX);
    assert_eq!(dec.wall_ns, i64::MIN);
    assert_eq!(dec.cpu_temp_max_mc_opt(), Some(i32::MIN));
    assert_eq!(dec.tjmax_mc_opt(), Some(i32::MAX));
    assert_eq!(dec.cpu_busy_bp_opt(), Some(10_000));
    assert_eq!(dec.mem_used_bp_opt(), Some(10_000));

    // Proto utility fuzz: hash, sanitize, api version, request id.
    let mut rng = XorShift64::new(0xfeed_face_0000_0001);
    for _ in 0..200 {
        let len = rng.next_usize(128);
        let mut raw = vec![0u8; len];
        rng.fill_bytes(&mut raw);
        let _ = fnv1a_64(&raw);
        let s = String::from_utf8_lossy(&raw).into_owned();
        let _ = boot_id_hash(&s);
        let clean = sanitize_control_chars(&s);
        assert!(!clean
            .chars()
            .any(|c| (c as u32) <= 0x1f || (c as u32) == 0x7f));
        let _ = parse_api_version(&s);
        let _ = is_valid_request_id(&s);
        let _ = sanitize_json_value(serde_json::json!({ s.clone(): [s] }));
    }
}

#[test]
fn deterministic_1000_iterations_random_udp_packets_never_panic() {
    let mut rng = XorShift64::new(0x0200_0D90_CAFE_BABE);
    let psk = b"hwbox-v020-fuzz-psk-32-bytes-key";
    let alt_psk = b"hwbox-v020-alt-psk-different-key";
    let base_frame = make_rich_frame(42, "boot-udp-fuzz", FRAME_TYPE_TELEMETRY);
    let valid_signed = HwboxUdpPacketV1::new("node-sim-01", base_frame.clone())
        .expect("valid signed packet")
        .encode(Some(psk))
        .expect("encode signed packet");
    let valid_unsigned = HwboxUdpPacketV1::new("node-sim-01", base_frame)
        .expect("valid unsigned packet")
        .encode(None)
        .expect("encode unsigned packet");

    let mut random_len_rejected = 0usize;
    let mut signed_mutation_rejected = 0usize;
    let mut hostname_ok = 0usize;
    let mut hostname_err = 0usize;

    let auth_combos: [(Option<&[u8]>, bool); 4] = [
        (Some(psk.as_slice()), true),
        (Some(psk.as_slice()), false),
        (None, true),
        (None, false),
    ];

    for iter in 0..1_000usize {
        // 1. Random byte stream of length 0..=512 across all (psk, require_auth) combos.
        let len = rng.next_usize(513);
        let mut rand_buf = vec![0u8; len];
        rng.fill_bytes(&mut rand_buf);
        for &(key_opt, req_auth) in &auth_combos {
            let res = HwboxUdpPacketV1::decode(&rand_buf, key_opt, req_auth);
            if len != UDP_PACKET_SIZE {
                assert!(matches!(res, Err(UdpPacketError::InvalidLength { .. })));
                if key_opt.is_some() && req_auth {
                    random_len_rejected += 1;
                }
            } else if let Ok(pkt) = res {
                assert!(sanitize_remote_hostname(&pkt.hostname).is_ok());
            }
        }

        // 2. Mutated valid signed 364B packet (1..=8 random bit flips) must fail HMAC auth.
        let mut mut_signed = valid_signed;
        let flips = 1 + rng.next_usize(8);
        for _ in 0..flips {
            let pos = rng.next_usize(UDP_PACKET_SIZE);
            let mask = 1u8 << rng.next_usize(8);
            mut_signed[pos] ^= mask;
        }
        if mut_signed != valid_signed {
            assert!(
                HwboxUdpPacketV1::decode(&mut_signed, Some(psk), true).is_err(),
                "mutated signed UDP packet unexpectedly passed HMAC verification at iter {iter}"
            );
            signed_mutation_rejected += 1;
            let _ = HwboxUdpPacketV1::decode(&mut_signed, Some(alt_psk), false);
            let _ = HwboxUdpPacketV1::decode(&mut_signed, None, false);
        }

        // 3. Mutated valid unsigned 364B packet across auth/no-auth policies.
        let mut mut_unsigned = valid_unsigned;
        let u_pos = rng.next_usize(UDP_PACKET_SIZE);
        mut_unsigned[u_pos] ^= 1u8 << rng.next_usize(8);
        assert!(
            HwboxUdpPacketV1::decode(&mut_unsigned, Some(psk), true).is_err(),
            "unsigned mutated packet must never pass require_auth at iter {iter}"
        );
        let _ = HwboxUdpPacketV1::decode(&mut_unsigned, None, false);

        // 4. Forged HWBU packet with valid magic/version and freshly computed HMAC over random body.
        let mut forged = [0u8; UDP_PACKET_SIZE];
        rng.fill_bytes(&mut forged);
        forged[0..4].copy_from_slice(&UDP_MAGIC);
        forged[UDP_OFF_VERSION..UDP_OFF_VERSION + 2].copy_from_slice(&UDP_VERSION.to_le_bytes());
        let flags = if iter % 2 == 0 {
            UDP_FLAG_HMAC_SHA256
        } else {
            0u16
        };
        forged[UDP_OFF_FLAGS..UDP_OFF_FLAGS + 2].copy_from_slice(&flags.to_le_bytes());
        let host_len = (rng.next_usize(UDP_MAX_HOSTNAME_LEN + 8)) as u16;
        forged[UDP_OFF_HOSTNAME_LEN..UDP_OFF_HOSTNAME_LEN + 2]
            .copy_from_slice(&host_len.to_le_bytes());
        if iter % 3 == 0 {
            // Explicitly exercise traversal injection with valid HMAC.
            let evil = b"../evil";
            forged[UDP_OFF_HOSTNAME_LEN..UDP_OFF_HOSTNAME_LEN + 2]
                .copy_from_slice(&(evil.len() as u16).to_le_bytes());
            forged[UDP_OFF_HOSTNAME..UDP_OFF_HOSTNAME + UDP_MAX_HOSTNAME_LEN].fill(0);
            forged[UDP_OFF_HOSTNAME..UDP_OFF_HOSTNAME + evil.len()].copy_from_slice(evil);
        }
        let tag = compute_packet_hmac(psk, &forged);
        forged[UDP_OFF_HMAC_SHA256..UDP_OFF_HMAC_SHA256 + 32].copy_from_slice(&tag);
        if let Ok(pkt) = HwboxUdpPacketV1::decode(&forged, Some(psk), iter % 2 == 0) {
            assert!(!pkt.hostname.contains(".."));
            assert!(!pkt.hostname.starts_with('.'));
            assert!(!pkt.hostname.contains('/'));
            assert!(!pkt.hostname.contains('\\'));
            assert!((1..=UDP_MAX_HOSTNAME_LEN).contains(&pkt.hostname.len()));
        }

        // 5. Random strings passed to `sanitize_remote_hostname` + `hmac_sha256`.
        let h_len = rng.next_usize(96);
        let mut h_raw = vec![0u8; h_len];
        rng.fill_bytes(&mut h_raw);
        let h_str = String::from_utf8_lossy(&h_raw).into_owned();
        let _ = hmac_sha256(&h_raw, &rand_buf);
        match sanitize_remote_hostname(&h_str) {
            Ok(clean) => {
                hostname_ok += 1;
                assert!(!clean.is_empty() && clean.len() <= UDP_MAX_HOSTNAME_LEN);
                assert!(!clean.starts_with('.'));
                assert!(!clean.contains(".."));
                assert!(clean
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')));
            }
            Err(_) => {
                hostname_err += 1;
            }
        }
    }

    assert!(random_len_rejected > 950);
    assert!(signed_mutation_rejected > 990);
    assert!(hostname_err > 0);
    let _ = hostname_ok;
}
