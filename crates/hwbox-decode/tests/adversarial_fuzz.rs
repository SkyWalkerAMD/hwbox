#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::io::Write;

use flate2::write::ZlibEncoder;
use flate2::Compression;
use hwbox_decode::chipset_reset::{
    amd_chipset_reset_to_fault_events, decode_amd_fch_s5_reset_status, decode_intel_gen_pmcon,
    extract_amd_s5_reset_status_from_logs, intel_chipset_reset_to_fault_events,
    CODE_CHIPSET_AMD_SYNC_FLOOD, CODE_CHIPSET_GRACEFUL_SHUTDOWN, CODE_CHIPSET_PWR_FLR,
    CODE_CHIPSET_THERMAL_TRIP, CODE_CHIPSET_WATCHDOG_RESET,
};
use hwbox_decode::classifier::{classify_incident, slice_tail_window, ClassificationInput};
use hwbox_decode::cper::{
    cper_block_to_fault_events, format_uefi_guid, parse_bert_table_header, parse_cper_status_block,
    GUID_FIRMWARE_ERROR, GUID_IA32_X64_PROC, GUID_PCIE_ERROR, GUID_PLATFORM_MEMORY,
    GUID_PLATFORM_MEMORY2, GUID_PLATFORM_MEMORY2_ALT, GUID_PROCESSOR_GENERIC, MAX_CPER_ENTRIES,
};
use hwbox_decode::cursor::{ByteCursor, DecodeError};
use hwbox_decode::edac::{
    match_smbios_dimm, snapshot_initial_events, EdacDimmSample, EdacMonitorState,
};
use hwbox_decode::ipmi::{
    calibrate_bmc_clock, decode_chassis_status, decode_device_id, decode_restart_cause,
    decode_sel_entry_response, decode_sel_info, decode_sel_record, decode_sel_time,
    ipmi_to_fault_events, walk_sel_chain, RestartCause, BMC_CLOCK_VALID_MIN_UNIX_S,
    MAX_SEL_ENTRIES,
};
use hwbox_decode::ipmi_sel::{
    CODE_IPMI_SEL_OEM_RAW, IANA_ASUS, IANA_DELL, IANA_HPE, IANA_HPE_LEGACY, IANA_INTEL,
    IANA_LENOVO, IANA_LENOVO_LEGACY, IANA_OPENBMC, IANA_SUPERMICRO,
};
use hwbox_decode::kmsg::{
    classify_kernel_log_line, extract_pcie_bdfs, parse_kernel_logs, parse_kmsg_line,
};
use hwbox_decode::nvme::{
    evaluate_block_ioerr_snapshot, is_filtered_virtual_or_removable_block, nvme_to_fault_events,
    parse_block_ioerr_cnt, parse_nvme_error_log, parse_nvme_identify_elpe, parse_nvme_smart_log,
    BlockDeviceSample, BlockIoErrMonitorState, NVME_ERROR_LOG_ENTRY_LEN,
    NVME_IDENTIFY_ELPE_MIN_LEN, NVME_SMART_LOG_LEN,
};
use hwbox_decode::pcie_aer::{
    effective_max_link_width, evaluate_snapshot, is_pcie_bridge_class, parse_aer_kv_text,
    total_excluding_aggregate, PcieAerCounters, PcieAerMonitorState, PcieDeviceSample,
};
use hwbox_decode::pstore::{
    decode_pstore_file, decompress_pstore_zlib, pstore_to_fault_events,
    MAX_PSTORE_DECOMPRESSED_BYTES,
};
use hwbox_decode::smbios::{parse_smbios_dmi, SmbiosDimm, MAX_SMBIOS_STRUCTURES};
use hwbox_decode::timeline::{build_correlations, build_timeline};
use hwbox_decode::turbostat::TurbostatParser;
use hwbox_decode::watchdog::{decode_bootstatus, parse_bootstatus_str, watchdog_to_fault_events};
use hwbox_decode::wtmp::{
    parse_last_x_text, parse_wtmp_binary, wtmp_to_fault_events, UTMP_RECORD_SIZE, UT_BOOT_TIME,
    UT_RUN_LVL,
};
use hwbox_proto::fault::{CorrelationKey, FaultEvent, Severity, Subsystem};
use hwbox_proto::ingest::{
    IngestFrameV1, FRAME_TYPE_TELEMETRY, MARKER_PREPARE_FOR_SHUTDOWN, MARKER_SERVICE_STOP,
    MARKER_SHUTDOWN_SIGNAL, MARKER_WATCH_START,
};
use hwbox_proto::report::{BmcClockInfo, IncidentKind, RebootCategory, VerdictPriority};

/// Deterministic 64-bit xorshift PRNG (zero external fuzz dependencies).
struct XorShift64 {
    state: u64,
}

impl XorShift64 {
    const fn new(seed: u64) -> Self {
        Self {
            state: if seed == 0 {
                0x243f_6a88_85a3_08d3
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

fn zlib_compress(input: &[u8]) -> Vec<u8> {
    let mut enc = ZlibEncoder::new(Vec::new(), Compression::best());
    enc.write_all(input).expect("zlib write");
    enc.finish().expect("zlib finish")
}

fn guid_bytes_from_str(guid: &str) -> [u8; 16] {
    let parts: Vec<&str> = guid.split('-').collect();
    assert_eq!(parts.len(), 5);
    let d1 = u32::from_str_radix(parts[0], 16).unwrap();
    let d2 = u16::from_str_radix(parts[1], 16).unwrap();
    let d3 = u16::from_str_radix(parts[2], 16).unwrap();
    let d4_hi = u16::from_str_radix(parts[3], 16).unwrap();
    let d4_lo = u64::from_str_radix(parts[4], 16).unwrap();

    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&d1.to_le_bytes());
    out[4..6].copy_from_slice(&d2.to_le_bytes());
    out[6..8].copy_from_slice(&d3.to_le_bytes());
    out[8..10].copy_from_slice(&d4_hi.to_be_bytes());
    let lo_be = d4_lo.to_be_bytes();
    out[10..16].copy_from_slice(&lo_be[2..8]);
    out
}

fn build_gede(guid: &str, severity: u32, revision: u16, fru_text: &str, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&guid_bytes_from_str(guid));
    out.extend_from_slice(&severity.to_le_bytes());
    out.extend_from_slice(&revision.to_le_bytes());
    out.push(0x03); // fru_id + fru_text valid
    out.push(0x01); // primary flag
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out.extend_from_slice(&[0x11; 16]); // fru_id
    let mut fru = [0u8; 20];
    let fb = fru_text.as_bytes();
    fru[..fb.len().min(20)].copy_from_slice(&fb[..fb.len().min(20)]);
    out.extend_from_slice(&fru);
    if revision >= 0x0300 {
        out.extend_from_slice(&[0x05, 0x15, 0x10, 0x01, 0x02, 0x12, 0x26, 0x20]);
    }
    out.extend_from_slice(payload);
    out
}

fn wrap_cper_block(block_status: u32, block_sev: u32, entries_data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(20 + entries_data.len());
    out.extend_from_slice(&block_status.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&(entries_data.len() as u32).to_le_bytes());
    out.extend_from_slice(&block_sev.to_le_bytes());
    out.extend_from_slice(entries_data);
    out
}

fn build_std_sel16(record_id: u16, ts: u32, sensor_type: u8, offset: u8) -> [u8; 16] {
    let mut buf = [0u8; 16];
    buf[0..2].copy_from_slice(&record_id.to_le_bytes());
    buf[2] = 0x02;
    buf[3..7].copy_from_slice(&ts.to_le_bytes());
    buf[7..9].copy_from_slice(&0x0020u16.to_le_bytes());
    buf[9] = 0x04;
    buf[10] = sensor_type;
    buf[11] = 0x01;
    buf[12] = 0x6f;
    buf[13] = offset;
    buf
}

fn wrap_sel_entry(next_id: u16, rec16: &[u8; 16]) -> Vec<u8> {
    let mut resp = Vec::with_capacity(19);
    resp.push(0x00);
    resp.extend_from_slice(&next_id.to_le_bytes());
    resp.extend_from_slice(rec16);
    resp
}

fn build_smbios_struct(struct_type: u8, handle: u16, body: &[u8], strings: &[&[u8]]) -> Vec<u8> {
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

fn make_utmp_chunk(
    ut_type: i16,
    ut_pid: i32,
    ut_user: &str,
    tv_sec: i32,
) -> [u8; UTMP_RECORD_SIZE] {
    let mut buf = [0u8; UTMP_RECORD_SIZE];
    buf[0..2].copy_from_slice(&ut_type.to_le_bytes());
    buf[4..8].copy_from_slice(&ut_pid.to_le_bytes());
    buf[8] = b'~';
    let ub = ut_user.as_bytes();
    buf[44..44 + ub.len().min(32)].copy_from_slice(&ub[..ub.len().min(32)]);
    buf[340..344].copy_from_slice(&tv_sec.to_le_bytes());
    buf
}

fn make_valid_bert_header() -> Vec<u8> {
    let mut bert = vec![0u8; 48];
    bert[0..4].copy_from_slice(b"BERT");
    bert[4..8].copy_from_slice(&48u32.to_le_bytes());
    bert[36..40].copy_from_slice(&2048u32.to_le_bytes());
    bert[40..48].copy_from_slice(&0x0000_0000_7f00_0000u64.to_le_bytes());
    let sum = bert.iter().fold(0u8, |a, &b| a.wrapping_add(b));
    bert[9] = 0u8.wrapping_sub(sum);
    bert
}

#[test]
fn ipmi_all_decoders_truncation_and_sel_chain_adversarial() {
    // Valid fixtures for all 7 IPMI response/record decoders.
    let dev_id = [
        0x00u8, 0x20, 0x81, 0x83, 0x14, 0x02, 0xbf, 0x7c, 0x2a, 0x00, 0x34, 0x12,
    ];
    let chassis = [0x00u8, 0x21, 0x1f];
    let restart = [0x00u8, 0x04];
    let mut sel_info = vec![0x00u8, 0x51];
    sel_info.extend_from_slice(&12u16.to_le_bytes());
    sel_info.extend_from_slice(&4096u16.to_le_bytes());
    sel_info.extend_from_slice(&1_700_000_010u32.to_le_bytes());
    sel_info.extend_from_slice(&1_700_000_000u32.to_le_bytes());
    sel_info.push(0x80);
    let mut sel_time = vec![0x00u8];
    sel_time.extend_from_slice(&1_700_000_200u32.to_le_bytes());
    let sel_rec = build_std_sel16(1, 1_700_000_200, 0x07, 0x01);
    let sel_entry = wrap_sel_entry(0xffff, &sel_rec);

    // Byte-by-byte truncation (0..=N) for every IPMI decoder.
    for len in 0..=dev_id.len() {
        let res = decode_device_id(&dev_id[..len]);
        assert_eq!(res.is_ok(), len == dev_id.len());
    }
    for len in 0..=chassis.len() {
        let res = decode_chassis_status(&chassis[..len]);
        assert_eq!(res.is_ok(), len == chassis.len());
    }
    for len in 0..=restart.len() {
        let res = decode_restart_cause(&restart[..len]);
        assert_eq!(res.is_ok(), len == restart.len());
    }
    for len in 0..=sel_info.len() {
        let res = decode_sel_info(&sel_info[..len]);
        assert_eq!(res.is_ok(), len == sel_info.len());
    }
    for len in 0..=sel_time.len() {
        let res = decode_sel_time(&sel_time[..len]);
        assert_eq!(res.is_ok(), len == sel_time.len());
    }
    for len in 0..=sel_rec.len() {
        let res = decode_sel_record(&sel_rec[..len], Some(0x002a7c));
        assert_eq!(res.is_ok(), len == sel_rec.len());
    }
    for len in 0..=sel_entry.len() {
        let res = decode_sel_entry_response(&sel_entry[..len], Some(0x002a7c));
        assert_eq!(res.is_ok(), len == sel_entry.len());
    }

    // Oversized SEL record rejected cleanly.
    for extra in 17..=48 {
        assert!(matches!(
            decode_sel_record(&vec![0u8; extra], None),
            Err(DecodeError::InvalidFormat { .. })
        ));
    }

    // Non-zero completion codes rejected by all response decoders.
    for cc in [0x01u8, 0xc0, 0xc1, 0xcb, 0xff] {
        let mut buf = vec![cc];
        buf.extend_from_slice(&[0u8; 32]);
        assert!(matches!(
            decode_device_id(&buf),
            Err(DecodeError::InvalidFormat { .. })
        ));
        assert!(matches!(
            decode_chassis_status(&buf),
            Err(DecodeError::InvalidFormat { .. })
        ));
        assert!(matches!(
            decode_restart_cause(&buf),
            Err(DecodeError::InvalidFormat { .. })
        ));
        assert!(matches!(
            decode_sel_info(&buf),
            Err(DecodeError::InvalidFormat { .. })
        ));
        assert!(matches!(
            decode_sel_time(&buf),
            Err(DecodeError::InvalidFormat { .. })
        ));
        assert!(matches!(
            decode_sel_entry_response(&buf, None),
            Err(DecodeError::InvalidFormat { .. })
        ));
    }

    // Exhaustive SEL record_type sweep (0x00..=0xFF) + RestartCause sweep (0x00..=0xFF).
    for rec_type in 0u8..=255 {
        let mut raw = sel_rec;
        raw[2] = rec_type;
        let decoded = decode_sel_record(&raw, Some(0x123456)).expect("16B record always decodes");
        assert_eq!(decoded.record_type, rec_type);
        let _ = RestartCause::from_byte(rec_type);
    }

    // walk_sel_chain: self-loop (0 -> 0).
    let rec0 = build_std_sel16(0, 1_700_000_000, 0x07, 0x00);
    let self_loop = walk_sel_chain(None, |_| Ok(wrap_sel_entry(0x0000, &rec0))).unwrap_err();
    assert_eq!(
        self_loop,
        DecodeError::LoopDetected {
            context: "ipmi.sel_chain",
            id: 0,
        }
    );

    // walk_sel_chain: 2-cycle (0 -> 5 -> 0).
    let rec5 = build_std_sel16(5, 1_700_000_001, 0x08, 0x01);
    let two_cycle = walk_sel_chain(None, |id| match id {
        0 => Ok(wrap_sel_entry(5, &rec0)),
        5 => Ok(wrap_sel_entry(0, &rec5)),
        _ => unreachable!("cycle must be detected before unexpected id"),
    })
    .unwrap_err();
    assert_eq!(
        two_cycle,
        DecodeError::LoopDetected {
            context: "ipmi.sel_chain",
            id: 0,
        }
    );

    // walk_sel_chain: duplicate record_id returned from distinct fetch keys (0 -> next=2, fetch(2) returns record_id=1 again).
    let rec1 = build_std_sel16(1, 1_700_000_002, 0x0c, 0x01);
    let dup_err = walk_sel_chain(None, |id| match id {
        0 => Ok(wrap_sel_entry(2, &rec1)),
        2 => Ok(wrap_sel_entry(3, &rec1)),
        _ => unreachable!("duplicate record_id must abort immediately"),
    })
    .unwrap_err();
    assert_eq!(
        dup_err,
        DecodeError::LoopDetected {
            context: "ipmi.sel_chain",
            id: 1,
        }
    );

    // walk_sel_chain: 5,000-entry chain hitting the hard 4096 cap cleanly.
    let mut fetch_calls = 0usize;
    let capped = walk_sel_chain(None, |req_id| {
        fetch_calls += 1;
        let rec_id = if req_id == 0 { 1 } else { req_id };
        let next_id = if rec_id >= 5_000 { 0xffff } else { rec_id + 1 };
        let rec = build_std_sel16(rec_id, 1_700_000_000 + u32::from(rec_id), 0x0c, 0x00);
        Ok(wrap_sel_entry(next_id, &rec))
    })
    .expect("5000-entry chain must cap cleanly at MAX_SEL_ENTRIES");
    assert_eq!(capped.len(), MAX_SEL_ENTRIES);
    assert_eq!(fetch_calls, MAX_SEL_ENTRIES);

    // Extreme clock calibration and event generation never overflow.
    for (host, bmc) in [
        (i64::MIN, 0u32),
        (i64::MIN, u32::MAX),
        (i64::MAX, BMC_CLOCK_VALID_MIN_UNIX_S - 1),
        (i64::MAX, BMC_CLOCK_VALID_MIN_UNIX_S),
        (i64::MAX, u32::MAX),
        (0, u32::MAX),
    ] {
        let clk = calibrate_bmc_clock(host, bmc);
        let cs = decode_chassis_status(&chassis).unwrap();
        let evs = ipmi_to_fault_events(
            Some(&cs),
            Some(RestartCause::Watchdog),
            &capped[..4],
            &clk,
            Some(2),
        );
        assert!(!evs.is_empty());
    }
}

#[test]
fn cper_bert_truncation_overflow_limits_mixed_revs_and_all_six_guids() {
    // 1. BERT header byte-by-byte truncation (0..=48), checksum corruption, short/overflow length.
    let valid_bert = make_valid_bert_header();
    for len in 0..=valid_bert.len() {
        let res = parse_bert_table_header(&valid_bert[..len]);
        assert_eq!(res.is_ok(), len == valid_bert.len());
    }

    // Corrupt every single byte of valid BERT -> InvalidMagic (0..4), InvalidFormat/Truncated (4..8), or InvalidChecksum.
    for idx in 0..valid_bert.len() {
        let mut bad = valid_bert.clone();
        bad[idx] ^= 0x01;
        assert!(parse_bert_table_header(&bad).is_err());
    }

    // Short declared length < 48 and overflow u32::MAX length.
    for bad_len in [0u32, 1, 47, 49, 1024, u32::MAX] {
        let mut b = valid_bert.clone();
        b[4..8].copy_from_slice(&bad_len.to_le_bytes());
        b[9] = 0;
        let sum = b.iter().fold(0u8, |a, &x| a.wrapping_add(x));
        b[9] = 0u8.wrapping_sub(sum);
        let err = parse_bert_table_header(&b).unwrap_err();
        if bad_len < 48 {
            assert!(matches!(err, DecodeError::InvalidFormat { .. }));
        } else {
            assert!(matches!(
                err,
                DecodeError::Truncated { .. } | DecodeError::OutOfBounds { .. }
            ));
        }
    }

    // 2. CPER status block u32::MAX data_length and entry_count = 65 & 0x3FF.
    let mut max_data_len = vec![0u8; 20];
    max_data_len[0..4].copy_from_slice(&(1u32 << 4).to_le_bytes());
    max_data_len[12..16].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(matches!(
        parse_cper_status_block(&max_data_len),
        Err(DecodeError::Truncated { .. } | DecodeError::OutOfBounds { .. })
    ));

    for bad_count in [65u32, 0x3ffu32] {
        let raw = wrap_cper_block(bad_count << 4, 1, &[]);
        assert_eq!(
            parse_cper_status_block(&raw).unwrap_err(),
            DecodeError::LimitExceeded {
                context: "cper.block",
                limit: MAX_CPER_ENTRIES,
            }
        );
    }

    // GEDE entry claiming error_data_length = u32::MAX inside a valid status block.
    let mut gede_max_len = build_gede(GUID_FIRMWARE_ERROR, 1, 0x0300, "FW", &[0u8; 16]);
    gede_max_len[24..28].copy_from_slice(&u32::MAX.to_le_bytes());
    let blk_max_entry = wrap_cper_block(1u32 << 4, 1, &gede_max_len);
    assert!(matches!(
        parse_cper_status_block(&blk_max_entry),
        Err(DecodeError::Truncated { .. } | DecodeError::OutOfBounds { .. })
    ));

    // 3. Mixed rev2 (64B GEDE) + rev3 (72B GEDE) block covering all 6 GUID types + byte-by-byte truncation.
    let mut ia32 = vec![0u8; 128];
    ia32[0..8].copy_from_slice(&(0x01u64 | (1u64 << 2)).to_le_bytes());
    let mut mem1 = vec![0u8; 80];
    mem1[0..8].copy_from_slice(&((1u64 << 16) | (1u64 << 17)).to_le_bytes());
    mem1[76..78].copy_from_slice(&0x000Au16.to_le_bytes()); // card_handle
    mem1[78..80].copy_from_slice(&0x001Au16.to_le_bytes()); // module_handle
    let mut mem2 = vec![0u8; 96];
    mem2[0..8].copy_from_slice(&((1u64 << 18) | (1u64 << 19)).to_le_bytes());
    mem2[88..92].copy_from_slice(&0x0000_000Bu32.to_le_bytes()); // card_handle
    mem2[92..96].copy_from_slice(&0x0000_001Bu32.to_le_bytes()); // module_handle
    let mut pcie = vec![0u8; 208];
    pcie[0..8].copy_from_slice(&((1u64 << 3) | (1u64 << 7)).to_le_bytes());
    pcie[31] = 0; // func
    pcie[32] = 1; // dev
    pcie[33..35].copy_from_slice(&0x0000u16.to_le_bytes()); // seg (packed)
    pcie[35] = 0x3Bu8; // bus (packed)
    pcie[36] = 0xFFu8; // secondary_bus
    pcie[116..120].copy_from_slice(&0x0000_0010u32.to_le_bytes()); // aer_uncor_status
    pcie[128..132].copy_from_slice(&0x0000_0001u32.to_le_bytes()); // aer_cor_status
    let proc_gen = vec![0u8; 192];
    let mut fw = vec![0u8; 32];
    fw[1] = 2;

    let mut mixed_entries = Vec::new();
    mixed_entries.extend_from_slice(&build_gede(GUID_IA32_X64_PROC, 1, 0x0200, "CPU0", &ia32));
    mixed_entries.extend_from_slice(&build_gede(GUID_PLATFORM_MEMORY, 1, 0x0300, "DIMM0", &mem1));
    mixed_entries.extend_from_slice(&build_gede(
        GUID_PLATFORM_MEMORY2,
        2,
        0x0200,
        "DIMM1",
        &mem2,
    ));
    mixed_entries.extend_from_slice(&build_gede(GUID_PCIE_ERROR, 1, 0x0300, "PCIE0", &pcie));
    mixed_entries.extend_from_slice(&build_gede(
        GUID_PROCESSOR_GENERIC,
        0,
        0x0200,
        "PROC",
        &proc_gen,
    ));
    mixed_entries.extend_from_slice(&build_gede(GUID_FIRMWARE_ERROR, 0, 0x0300, "FW\x07", &fw));

    let mixed_block = wrap_cper_block(0x01 | (6u32 << 4), 1, &mixed_entries);
    let parsed = parse_cper_status_block(&mixed_block).expect("mixed rev2+rev3 block must parse");
    assert_eq!(parsed.sections.len(), 6);
    assert!(parsed.sections[0].timestamp_bcd.is_none()); // rev2 (64B)
    assert!(parsed.sections[1].timestamp_bcd.is_some()); // rev3 (72B)
    assert!(parsed.sections[2].timestamp_bcd.is_none()); // rev2 (64B)
    assert!(parsed.sections[3].timestamp_bcd.is_some()); // rev3 (72B)
    assert!(parsed.sections[4].timestamp_bcd.is_none()); // rev2 (64B)
    assert!(parsed.sections[5].timestamp_bcd.is_some()); // rev3 (72B)
    let evs = cper_block_to_fault_events(&parsed, "bert\x1b[0m", &[]);
    assert_eq!(evs.len(), 6);

    // Byte-by-byte truncation (0..=N) of the entire mixed CPER status block.
    for len in 0..=mixed_block.len() {
        let res = parse_cper_status_block(&mixed_block[..len]);
        assert_eq!(res.is_ok(), len == mixed_block.len());
    }

    // 4. Truncated payloads (0..min_len) for ALL 6 GUID types.
    let min_payload_lens: [(&str, usize); 6] = [
        (GUID_IA32_X64_PROC, 64),
        (GUID_PLATFORM_MEMORY, 73),
        (GUID_PLATFORM_MEMORY2, 62),
        (GUID_PCIE_ERROR, 40),
        (GUID_PROCESSOR_GENERIC, 16),
        (GUID_FIRMWARE_ERROR, 16),
    ];
    for (guid, min_len) in min_payload_lens {
        for plen in 0..min_len {
            let entry = build_gede(guid, 1, 0x0300, "TRUNC", &vec![0xffu8; plen]);
            let blk = wrap_cper_block(1u32 << 4, 1, &entry);
            assert!(
                matches!(
                    parse_cper_status_block(&blk),
                    Err(DecodeError::Truncated { .. })
                ),
                "guid {guid} payload len {plen} (< {min_len}) must fail with Truncated"
            );
        }
        // Exact min_len with zeroed validation bits parses cleanly (except IA32 with err_info_count=0).
        let ok_entry = build_gede(guid, 1, 0x0200, "EXACT", &vec![0u8; min_len]);
        let ok_blk = wrap_cper_block(1u32 << 4, 1, &ok_entry);
        assert!(parse_cper_status_block(&ok_blk).is_ok());
    }

    // IA32/X64 with max 6-bit err_info_count = 63 on a 64B payload -> Truncated cleanly.
    let mut ia32_many = vec![0u8; 64];
    ia32_many[0..8].copy_from_slice(&(63u64 << 2).to_le_bytes());
    let e = build_gede(GUID_IA32_X64_PROC, 1, 0x0300, "CPU", &ia32_many);
    let b = wrap_cper_block(1u32 << 4, 1, &e);
    assert!(matches!(
        parse_cper_status_block(&b),
        Err(DecodeError::Truncated { .. })
    ));
}

#[test]
fn smbios_malformed_truncation_oob_strings_and_structure_limit() {
    // 0-byte table is empty Ok.
    let empty = parse_smbios_dmi(&[]).unwrap();
    assert!(empty.dimms.is_empty());
    assert!(empty.ipmi_devices.is_empty());

    // len < 4 (0, 1, 2, 3) including zero-step length 0 -> InvalidFormat.
    for bad_len in 0u8..4 {
        let buf = [17u8, bad_len, 0x01, 0x00, 0x00, 0x00];
        assert!(
            matches!(
                parse_smbios_dmi(&buf),
                Err(DecodeError::InvalidFormat { .. })
            ),
            "struct len {bad_len} must be rejected"
        );
    }

    // Missing \0\0 terminator variants -> Truncated.
    let missing_term_cases: &[&[u8]] = &[
        &[17, 4, 1, 0],                   // no string bytes at all
        &[17, 4, 1, 0, 0],                // only single NUL
        &[17, 4, 1, 0, b'A', b'B'],       // string with no NUL
        &[17, 4, 1, 0, b'A', b'B', 0],    // string with single NUL, missing second NUL
        &[17, 4, 1, 0, b'A', 0, b'B', 0], // two strings, missing final NUL
    ];
    for case in missing_term_cases {
        assert!(matches!(
            parse_smbios_dmi(case),
            Err(DecodeError::Truncated { .. })
        ));
    }

    // OOB string index 255 in every Type 17 string field -> Ok with empty strings, zero panic.
    let mut t17_body = vec![0u8; 30]; // formatted len = 34
    t17_body[8..10].copy_from_slice(&16384u16.to_le_bytes()); // offset 12: size_mb
    t17_body[12] = 255; // offset 16: device_locator
    t17_body[13] = 255; // offset 17: bank_locator
    t17_body[19] = 255; // offset 23: manufacturer
    t17_body[20] = 255; // offset 24: serial
    t17_body[22] = 255; // offset 26: part_number
    let oob_dmi = build_smbios_struct(17, 0x0010, &t17_body, &[b"ONLY_ONE"]);
    let parsed = parse_smbios_dmi(&oob_dmi).expect("OOB string index must degrade cleanly");
    assert_eq!(parsed.dimms.len(), 1);
    assert_eq!(parsed.dimms[0].device_locator, "");
    assert_eq!(parsed.dimms[0].bank_locator, "");
    assert_eq!(parsed.dimms[0].manufacturer, "");
    assert_eq!(parsed.dimms[0].serial, "");
    assert_eq!(parsed.dimms[0].part_number, "");

    // Byte-by-byte truncation (0..=N) of a valid multi-structure DMI fixture (Type 17 + Type 38 + Type 127).
    let mut full_dmi = Vec::new();
    let mut t17_ok = vec![0u8; 30];
    t17_ok[8..10].copy_from_slice(&0x7fffu16.to_le_bytes());
    t17_ok[12] = 1;
    t17_ok[13] = 2;
    t17_ok[24..28].copy_from_slice(&65536u32.to_le_bytes());
    full_dmi.extend_from_slice(&build_smbios_struct(
        17,
        0x0011,
        &t17_ok,
        &[b"DIMM_A1", b"BANK0"],
    ));
    full_dmi.extend_from_slice(&build_smbios_struct(38, 0x0026, &[1u8; 12], &[]));
    full_dmi.extend_from_slice(&build_smbios_struct(127, 0x00fe, &[], &[]));

    for len in 0..=full_dmi.len() {
        let _ = parse_smbios_dmi(&full_dmi[..len]);
    }
    let full_parsed = parse_smbios_dmi(&full_dmi).expect("full DMI valid");
    assert_eq!(full_parsed.dimms.len(), 1);
    assert_eq!(full_parsed.ipmi_devices.len(), 1);

    // > 4096 structures hitting MAX_SMBIOS_STRUCTURES limit.
    let mut huge_dmi = Vec::with_capacity((MAX_SMBIOS_STRUCTURES + 2) * 6);
    for i in 0..=(MAX_SMBIOS_STRUCTURES as u16) {
        huge_dmi.extend_from_slice(&build_smbios_struct(0x01, i, &[], &[]));
    }
    assert_eq!(
        parse_smbios_dmi(&huge_dmi).unwrap_err(),
        DecodeError::LimitExceeded {
            context: "smbios",
            limit: MAX_SMBIOS_STRUCTURES,
        }
    );
}

#[test]
fn pstore_zlib_bomb_5mib_corrupt_streams_and_truncation() {
    // 5 MiB of zeros compresses to ~5 KiB; MUST return DecompressionLimitExceeded immediately.
    let five_mib = vec![0u8; 5 * 1024 * 1024];
    let bomb = zlib_compress(&five_mib);
    assert!(
        bomb.len() < 16 * 1024,
        "5 MiB zeros should compress tiny, got {} bytes",
        bomb.len()
    );

    assert_eq!(
        decompress_pstore_zlib(&bomb).unwrap_err(),
        DecodeError::DecompressionLimitExceeded {
            limit: MAX_PSTORE_DECOMPRESSED_BYTES,
        }
    );
    assert_eq!(
        decode_pstore_file("dmesg-efi-1.enc.z", &bomb).unwrap_err(),
        DecodeError::DecompressionLimitExceeded {
            limit: MAX_PSTORE_DECOMPRESSED_BYTES,
        }
    );

    // Exact 4 MiB boundary passes; 4 MiB + 1 byte fails.
    let exact_4mib = zlib_compress(&vec![b'x'; MAX_PSTORE_DECOMPRESSED_BYTES]);
    let decomp_ok = decompress_pstore_zlib(&exact_4mib).expect("exact 4 MiB must succeed");
    assert_eq!(decomp_ok.len(), MAX_PSTORE_DECOMPRESSED_BYTES);

    let over_by_one = zlib_compress(&vec![b'x'; MAX_PSTORE_DECOMPRESSED_BYTES + 1]);
    assert_eq!(
        decompress_pstore_zlib(&over_by_one).unwrap_err(),
        DecodeError::DecompressionLimitExceeded {
            limit: MAX_PSTORE_DECOMPRESSED_BYTES,
        }
    );

    // Uncompressed raw file exceeding 4 MiB rejected with LimitExceeded.
    assert_eq!(
        decode_pstore_file(
            "dmesg-ramoops-0",
            &vec![b'A'; MAX_PSTORE_DECOMPRESSED_BYTES + 1]
        )
        .unwrap_err(),
        DecodeError::LimitExceeded {
            context: "pstore.raw",
            limit: MAX_PSTORE_DECOMPRESSED_BYTES,
        }
    );

    // Byte-by-byte truncation (0..=N) of a valid compressed .enc.z panic log.
    let sample_log = b"Oops: 0002\nRIP: 0010:sim_fn+0x1/0x2\nCall Trace:\n fn_a\nKernel panic - not syncing: boom\n";
    let valid_z = zlib_compress(sample_log);
    for len in 0..=valid_z.len() {
        let res = decode_pstore_file("dmesg-efi-1.enc.z", &valid_z[..len]);
        if len == valid_z.len() {
            let dec = res.expect("full zlib stream must decode");
            assert_eq!(pstore_to_fault_events(&dec).len(), 1);
        } else {
            assert!(res.is_err(), "truncated zlib len {len} must fail");
        }
    }

    // Corrupted zlib streams (bad header, bad adler32, flipped deflate payload).
    let mut bad_adler = valid_z.clone();
    let last = bad_adler.len() - 1;
    bad_adler[last] ^= 0xff;
    assert!(matches!(
        decompress_pstore_zlib(&bad_adler),
        Err(DecodeError::DecompressionFailed { .. })
    ));

    for bad_stream in [
        &[][..],
        &[0x78][..],
        &[0x78, 0x9c][..],
        &[0x00, 0x00, 0x00, 0x00][..],
        &[0xff, 0xff, 0xff, 0xff, 0xff][..],
        &[0x78, 0x9c, 0xff, 0xff, 0xff, 0xff][..],
    ] {
        assert!(matches!(
            decompress_pstore_zlib(bad_stream),
            Err(DecodeError::DecompressionFailed { .. })
        ));
        assert!(decode_pstore_file("dmesg-efi-bad.enc.z", bad_stream).is_err());
    }
}

#[test]
fn wtmp_byte_by_byte_truncation_and_malformed_last_x() {
    // 400 bytes: 1 complete 384-byte record + 16-byte partial tail.
    let mut raw = Vec::with_capacity(400);
    raw.extend_from_slice(&make_utmp_chunk(UT_BOOT_TIME, 0, "reboot", 1_700_000_100));
    raw.extend_from_slice(&[0x5a; 16]);
    assert_eq!(raw.len(), 400);

    for len in 0..=400 {
        let summary = parse_wtmp_binary(&raw[..len]);
        if len < UTMP_RECORD_SIZE {
            assert!(summary.records.is_empty());
        } else {
            assert_eq!(summary.records.len(), 1);
            assert_eq!(summary.last_boot_s, Some(1_700_000_100));
        }
        let _ = wtmp_to_fault_events(&summary);
    }

    // Two complete records (shutdown + boot) + partial 383B tail.
    let mut two_plus_tail = Vec::new();
    two_plus_tail.extend_from_slice(&make_utmp_chunk(UT_RUN_LVL, 0, "shutdown", 1_700_000_050));
    two_plus_tail.extend_from_slice(&make_utmp_chunk(UT_BOOT_TIME, 0, "reboot", 1_700_000_100));
    two_plus_tail.extend_from_slice(&[0xff; UTMP_RECORD_SIZE - 1]);
    let s2 = parse_wtmp_binary(&two_plus_tail);
    assert_eq!(s2.records.len(), 2);
    assert!(s2.graceful_shutdown_before_boot);

    // Malformed `last -x` text cases (including edge timestamps, broken TZ, UTF-8, control chars).
    let malformed_texts = [
        "",
        "   \n\t\n",
        "wtmp begins never\n",
        "reboot\nshutdown\nrunlevel\n",
        "runlevel (to lvl \n",
        "runlevel (to lvl 0) 6.8.0 9999-99-99T99:99:99+99:99\n",
        "reboot system boot 6.8.0 2026-12-02T16:00:00+\n",
        "reboot system boot 6.8.0 2026-12-02T16:00:00+0\n",
        "reboot system boot 6.8.0 2026-12-02T16:00:00+09:\n",
        "reboot system boot 6.8.0 2026-12-02T16:00:00+ab:cd\n",
        "reboot system boot 6.8.0 2026-12-02T16:00:00-9999\n",
        "reboot system boot 6.8.0 2026-12-02T16:00:00+日本語\n",
        "reboot system boot 6.8.0 2026-12-02T16:00:00+09:日本\n",
        "reboot system boot 6.8.0 2026-12-02T16:00:00+aé:12\n",
        "shutdown system down 6.8.0 Mon Dec 99 25:99:99 99999999999999999\n",
        "reboot\x00system\x07boot 6.8.0 1969-01-01T00:00:00Z\n",
    ];
    for txt in malformed_texts {
        let sum = parse_last_x_text(txt);
        let _ = wtmp_to_fault_events(&sum);
    }
}

#[test]
fn nvme_byte_by_byte_truncation_and_invalid_ioerr_cnt() {
    // 512-byte fixtures for Identify, SMART, and Error Log.
    let mut identify = vec![0u8; 512];
    identify[262] = 63;

    let mut smart = vec![0u8; NVME_SMART_LOG_LEN];
    smart[0] = 0x1f;
    smart[1..3].copy_from_slice(&330u16.to_le_bytes());
    smart[3] = 5;
    smart[5] = 99;
    smart[160..176].copy_from_slice(&u128::MAX.to_le_bytes());
    smart[176..192].copy_from_slice(&u128::MAX.to_le_bytes());
    smart[192..196].copy_from_slice(&u32::MAX.to_le_bytes());
    smart[196..200].copy_from_slice(&u32::MAX.to_le_bytes());

    let mut err_log = vec![0u8; 512];
    for slot in 0..8 {
        let off = slot * NVME_ERROR_LOG_ENTRY_LEN;
        err_log[off..off + 8].copy_from_slice(&((slot as u64) + 1).to_le_bytes());
    }

    // Byte-by-byte truncation 0..=512 for Identify, SMART, and Error Log.
    for len in 0..=512usize {
        let id_res = parse_nvme_identify_elpe(&identify[..len]);
        assert_eq!(id_res.is_ok(), len >= NVME_IDENTIFY_ELPE_MIN_LEN);

        let sm_res = parse_nvme_smart_log(&smart[..len]);
        assert_eq!(sm_res.is_ok(), len == NVME_SMART_LOG_LEN);

        let el_res = parse_nvme_error_log(&err_log[..len]);
        if len % NVME_ERROR_LOG_ENTRY_LEN == 0 {
            assert_eq!(el_res.unwrap().len(), len / NVME_ERROR_LOG_ENTRY_LEN);
        } else {
            assert!(matches!(el_res, Err(DecodeError::Truncated { .. })));
        }
    }

    // Verify extreme SMART + Error Log event mapping never panics.
    let parsed_smart = parse_nvme_smart_log(&smart).unwrap();
    let parsed_errs = parse_nvme_error_log(&err_log).unwrap();
    let evs = nvme_to_fault_events(
        "nvme0\x07n1",
        Some("0000:01:00.0\x1b"),
        Some(&parsed_smart),
        &parsed_errs,
        Some(u64::MAX),
    );
    assert!(!evs.is_empty());

    // Invalid ioerr_cnt hex strings.
    let bad_hex = [
        "",
        "   ",
        "\n\r\t",
        "0x",
        "0X",
        "-1",
        "-0x1",
        "0x-1",
        "0xGGGG",
        "0x10000000000000000", // u64 overflow (17 hex digits)
        "zzzzzzzz",
        "0x12 34",
        "0x12\x00",
        "日本語",
    ];
    for s in bad_hex {
        assert!(
            matches!(
                parse_block_ioerr_cnt(s),
                Err(DecodeError::InvalidFormat { .. })
            ),
            "bad ioerr_cnt '{s:?}' must fail"
        );
    }
}

#[test]
fn watchdog_kmsg_turbostat_edac_pcie_aer_and_classifier_extremes() {
    // 1. Watchdog malformed / overflow / extreme inputs.
    for bad in [
        "",
        "   ",
        "0x",
        "0X",
        "-1",
        "4294967296",   // u32::MAX + 1
        "0x100000000",  // u32::MAX + 1 in hex
        "0xdeadbeef00", // overflow
        "not_a_num",
        "0x20 trailing",
        "日本語",
        "\x00\x07",
    ] {
        assert!(parse_bootstatus_str(bad).is_err());
    }
    let all_bits = decode_bootstatus(u32::MAX);
    assert_eq!(
        watchdog_to_fault_events("watchdog0\x07", &all_bits).len(),
        5
    );
    assert!(watchdog_to_fault_events("", &decode_bootstatus(0)).is_empty());

    // 2. kmsg malformed / overflow / UTF-8 / extreme inputs.
    let kmsg_cases = [
        "",
        " ",
        "\tSUBSYSTEM=pci",
        ";;;;",
        "999,1,2,-;priority u8 overflow",
        "3,99999999999999999999999,1,-;seq u64 overflow",
        "3,1,18446744073709551615,-;mce: [Hardware Error]: CPU 18446744073709551615 Bank 9999999999999999999: ffffffffffffffff ADDR 0xdeadbeef",
        "3,2,100,;empty flags",
        "[9999999999999999999999.999999999999] Kernel panic - not syncing: extreme dmesg ts",
        "[12.3] EDAC MC0: 1 UE memory read error on ",
        "[12.3] EDAC MC0: 1 UE memory read error on 日本語DIMM\x07",
        "18446744073709551615.9999999999 host unit: NVRM: Xid (PCI:0000:3b:00): 99999999999999999999",
        "9999999999999999999.999999 host unit: systemd[1]: Reached target Shutdown.",
        "NVRM: Xid 日本語: 79 PCI:0000:ff:ff",
        "NVRM: Xid (no-close-paren: 48",
        "pcieport 0000:zz:00.0 0000:ab:cd.f AER: Uncorrected (Non-Fatal) Fatal",
    ];
    for line in kmsg_cases {
        let _ = parse_kmsg_line(line);
        let _ = extract_pcie_bdfs(line);
        let _ = classify_kernel_log_line("kmsg\x07", u64::MAX, Some(i64::MAX), line);
        let _ = parse_kernel_logs("kmsg", line, Some(i64::MAX));
        let _ = parse_kernel_logs("kmsg", line, Some(i64::MIN));
    }

    // 3. turbostat extreme / malformed rows.
    let mut ts_parser = TurbostatParser::new();
    for line in [
        "",
        "   \t  ",
        "not a header 1 2 3",
        "Bzy_MHz Busy% PkgTmp PkgWatt CorWatt RAMWatt IRQ",
        "NaN inf -inf -1e308 1e308 999999999999999999999999 -",
        "4294967295.9 -0.001 1e999 - - - 18446744073709551615",
        "short_row",
        "1 2 3 4 5 6 7 8 9 10 11 12 extra_cols",
        "Bzy_MHz",
        "日本語",
        "\x00\x07\x1b",
    ] {
        let _ = ts_parser.feed_line(line);
    }

    // 4. edac extreme / overflow / counter-reset / backwards-clock inputs.
    let dimms = vec![SmbiosDimm {
        handle: 0x0010,
        size_mb: u64::MAX,
        device_locator: "DIMM_A1\x07".to_string(),
        bank_locator: "NODE 0".to_string(),
        speed_mts: Some(u16::MAX),
        configured_speed_mts: Some(u16::MAX),
        extended_speed_mts: None,
        extended_configured_speed_mts: None,
        manufacturer: "Sim".to_string(),
        serial: "SN1".to_string(),
        part_number: "PN1".to_string(),
    }];
    let s_max = EdacDimmSample {
        mc: "mc0\x07".to_string(),
        dimm_id: "dimm0".to_string(),
        label: "NODE 0/DIMM_A1".to_string(),
        ce_count: u64::MAX,
        ue_count: u64::MAX,
        size_mb: Some(u64::MAX),
        mem_type: Some("DDR5".to_string()),
    };
    let s_zero = EdacDimmSample {
        ce_count: 0,
        ue_count: 0,
        ..s_max.clone()
    };
    assert!(match_smbios_dimm("", &dimms).is_none());
    assert!(match_smbios_dimm("  \x07  ", &dimms).is_none());
    let init_evs = snapshot_initial_events(&[s_max.clone(), s_max.clone()], &dimms);
    assert!(!init_evs.is_empty());

    let mut edac_state = EdacMonitorState::new();
    let _ = edac_state.update(u64::MAX, std::slice::from_ref(&s_zero), &dimms);
    let _ = edac_state.update(u64::MAX, std::slice::from_ref(&s_max), &dimms);
    // Backwards monotonic clock + counter drop reset.
    let reset_evs = edac_state.update(0, &[s_zero], &dimms);
    assert!(reset_evs.iter().any(|e| e.code == "EDAC_COUNTER_RESET"));

    // 5. pcie_aer extreme / overflow / malformed inputs.
    let aer_map = parse_aer_kv_text(
        "\
RxErr 18446744073709551615
BadTLP 18446744073709551615
TOTAL_ERR_COR 18446744073709551615
BadHex 0x10000000000000000
NegVal -5
EmptyVal
: 123
\x07Key 0xff
",
    );
    assert_eq!(total_excluding_aggregate(&aer_map), u64::MAX);
    let mut dev = PcieDeviceSample {
        bdf: "0000:3b:00.0\x07".to_string(),
        root_port_bdf: Some("0000:3a:00.0".to_string()),
        vendor: "0x10de".to_string(),
        device: "0x26b5".to_string(),
        class: "0x030200".to_string(),
        current_link_speed: Some("NaN GT/s".to_string()),
        max_link_speed: Some("inf GT/s".to_string()),
        current_link_width: Some(0),
        max_link_width: Some(u32::MAX),
        parent_max_link_width: None,
        aer: PcieAerCounters {
            correctable: aer_map.clone(),
            nonfatal: aer_map.clone(),
            fatal: aer_map,
        },
    };
    let _ = evaluate_snapshot(std::slice::from_ref(&dev));
    let mut pcie_state = PcieAerMonitorState::new();
    let _ = pcie_state.update(u64::MAX, std::slice::from_ref(&dev));
    dev.aer = PcieAerCounters::default();
    let pcie_reset = pcie_state.update(0, &[dev]);
    assert!(pcie_reset
        .iter()
        .any(|e| e.code == "PCIE_AER_COUNTER_RESET"));

    // 6. Timeline + Classifier with extreme timestamps (i64::MIN / i64::MAX / u64::MAX).
    let mut ev_max = FaultEvent::new(
        "ev-max",
        Subsystem::MemoryEdac,
        Severity::Warning,
        "EDAC_MEM_CE",
        "extreme ts",
    );
    ev_max.aligned_ts_s = Some(i64::MAX);
    ev_max
        .correlation_keys
        .push(CorrelationKey::DimmLocator("DIMM_A1".to_string()));
    let mut ev_min = FaultEvent::new(
        "ev-min",
        Subsystem::AcpiCper,
        Severity::Warning,
        "CPER_MEM_CE",
        "min ts",
    );
    ev_min.aligned_ts_s = Some(i64::MIN);
    ev_min
        .correlation_keys
        .push(CorrelationKey::SmbiosHandle(0x0010));
    let _ = build_correlations(&[ev_max.clone(), ev_min.clone()], &dimms);
    let _ = build_timeline(&[ev_max.clone(), ev_min.clone()]);

    let extreme_frame = IngestFrameV1::new_telemetry(1, "boot-prev", u64::MAX, i64::MAX);
    let _ = classify_incident(&ClassificationInput {
        kind: IncidentKind::BootCollect,
        events: &[ev_max.clone(), ev_min.clone()],
        blackbox_frames: &[extreme_frame],
        prev_boot_id: Some("boot-prev"),
        current_boot_id: "boot-curr",
        boot_changed: true,
    });
    // Also test empty blackbox_frames so ref_wall_s falls back to max(ev.aligned_ts_s) == i64::MAX.
    let _ = classify_incident(&ClassificationInput {
        kind: IncidentKind::BootCollect,
        events: &[ev_max, ev_min],
        blackbox_frames: &[],
        prev_boot_id: Some("boot-prev"),
        current_boot_id: "boot-curr",
        boot_changed: true,
    });
}

#[test]
fn deterministic_1000_iterations_fuzz_all_binary_and_text_decoders() {
    let mut rng = XorShift64::new(0xd1ce_babe_cafe_f00d);
    let mut ts_parser = TurbostatParser::new();

    // Seed valid fixtures so mutations also explore deep parser branches, not just header rejection.
    let valid_bert = make_valid_bert_header();
    let valid_cper = wrap_cper_block(
        0x01 | (1u32 << 4),
        1,
        &build_gede(GUID_PLATFORM_MEMORY, 1, 0x0300, "DIMM0", &[0u8; 80]),
    );
    let valid_dmi = build_smbios_struct(17, 0x0010, &[0u8; 30], &[b"DIMM_A1"]);
    let valid_z = zlib_compress(b"Kernel panic - not syncing: fuzz\nRIP: 0010:f\n");

    for iter in 0..1_000usize {
        let len = rng.next_usize(600);
        let mut buf = vec![0u8; len];
        rng.fill_bytes(&mut buf);

        // On even iterations, splice mutated prefixes of valid fixtures to reach deep code paths.
        if iter % 4 == 0 && len >= 8 {
            let src = match (iter / 4) % 4 {
                0 => &valid_bert,
                1 => &valid_cper,
                2 => &valid_dmi,
                _ => &valid_z,
            };
            let copy_len = src.len().min(len);
            buf[..copy_len].copy_from_slice(&src[..copy_len]);
            let flips = 1 + rng.next_usize(6);
            for _ in 0..flips {
                let pos = rng.next_usize(len);
                buf[pos] ^= 1u8 << rng.next_usize(8);
            }
        }

        // ByteCursor primitives & overflow checks.
        let mut cur = ByteCursor::new(&buf);
        let _ = cur.read_u8("fuzz");
        let _ = cur.read_u16_le("fuzz");
        let _ = cur.read_i16_le("fuzz");
        let _ = cur.read_u32_le("fuzz");
        let _ = cur.read_i32_le("fuzz");
        let _ = cur.read_u64_le("fuzz");
        let _ = cur.read_u128_le("fuzz");
        let _ = cur.skip(usize::MAX, "fuzz_ovf");
        let _ = cur.slice_at(rng.next_usize(len + 4), usize::MAX, "fuzz_slice");

        // Binary decoders: IPMI
        let _ = decode_device_id(&buf);
        let _ = decode_chassis_status(&buf);
        let _ = decode_restart_cause(&buf);
        let _ = decode_sel_info(&buf);
        let _ = decode_sel_time(&buf);
        let _ = decode_sel_record(&buf, Some(0x002a7c));
        let _ = decode_sel_entry_response(&buf, None);

        // Binary decoders: CPER / BERT
        let _ = parse_bert_table_header(&buf);
        if let Ok(blk) = parse_cper_status_block(&buf) {
            let _ = cper_block_to_fault_events(&blk, "fuzz", &[]);
        }
        if buf.len() >= 16 {
            let mut g = [0u8; 16];
            g.copy_from_slice(&buf[..16]);
            let _ = format_uefi_guid(&g);
        }

        // Binary decoders: SMBIOS
        let _ = parse_smbios_dmi(&buf);

        // Binary/compressed decoders: pstore
        let _ = decompress_pstore_zlib(&buf);
        let _ = decode_pstore_file("dmesg-efi-fuzz.enc.z", &buf);
        if let Ok(dec) = decode_pstore_file("dmesg-ramoops-fuzz", &buf) {
            let _ = pstore_to_fault_events(&dec);
        }

        // Binary decoders: wtmp & NVMe
        let wtmp = parse_wtmp_binary(&buf);
        let _ = wtmp_to_fault_events(&wtmp);
        let _ = parse_nvme_identify_elpe(&buf);
        let _ = parse_nvme_smart_log(&buf);
        let _ = parse_nvme_error_log(&buf);

        // Text decoders on lossy UTF-8 derived from random bytes.
        let text = String::from_utf8_lossy(&buf);
        let _ = parse_last_x_text(&text);
        let _ = parse_block_ioerr_cnt(&text);
        let _ = parse_bootstatus_str(&text);
        let _ = parse_kmsg_line(&text);
        let _ = extract_pcie_bdfs(&text);
        let _ = classify_kernel_log_line("fuzz", iter as u64, Some(1_700_000_000), &text);
        let _ = parse_kernel_logs("fuzz", &text, Some(1_700_000_000));
        let _ = ts_parser.feed_line(&text);
        let aer_map: BTreeMap<String, u64> = parse_aer_kv_text(&text);
        let _ = total_excluding_aggregate(&aer_map);

        // v0.1.1 PCIe bridge class, parent width clamp, and block ioerr fuzzing.
        let _ = is_pcie_bridge_class(&text);
        let fuzz_pcie = PcieDeviceSample {
            bdf: text.chars().take(24).collect(),
            root_port_bdf: Some(text.chars().skip(4).take(24).collect()),
            vendor: "0x8086".to_string(),
            device: "0x15fb".to_string(),
            class: text.chars().take(16).collect(),
            current_link_speed: None,
            max_link_speed: None,
            current_link_width: Some((rng.next_u64() as u32) % 33),
            max_link_width: Some(rng.next_u64() as u32),
            parent_max_link_width: (iter % 3 != 0).then_some(rng.next_u64() as u32),
            aer: PcieAerCounters::default(),
        };
        let _ = effective_max_link_width(&fuzz_pcie);
        let _ = evaluate_snapshot(&[fuzz_pcie]);

        let fuzz_blk = BlockDeviceSample {
            name: text.chars().take(24).collect(),
            pcie_bdf: Some(text.chars().skip(2).take(24).collect()),
            ioerr_cnt: rng.next_u64(),
            iodone_cnt: (iter % 2 == 0).then_some(rng.next_u64()),
            removable: (iter % 3 == 0).then_some(rng.next_u8()),
            size_sectors: (iter % 4 != 0).then_some(rng.next_u64()),
            scsi_type: (iter % 5 == 0).then_some((rng.next_u64() % 16) as u32),
        };
        let _ = is_filtered_virtual_or_removable_block(&fuzz_blk);
        let _ = evaluate_block_ioerr_snapshot(std::slice::from_ref(&fuzz_blk));
        let mut blk_mon = BlockIoErrMonitorState::new();
        let _ = blk_mon.update(rng.next_u64(), std::slice::from_ref(&fuzz_blk));
        let mut blk_next = fuzz_blk;
        blk_next.ioerr_cnt = rng.next_u64();
        let _ = blk_mon.update(rng.next_u64(), &[blk_next]);
    }
}

#[test]
fn v011_pcie_bridge_parent_width_and_block_ioerr_adversarial() {
    // 1. is_pcie_bridge_class boundary, malformed, overflow, Unicode, and control-char inputs.
    for valid_bridge in [
        "0x060400",
        "0x060401",
        "0x0604ff",
        "0X060400",
        "  0x060400 \n",
        "060400",
        "00060401",
    ] {
        assert!(
            is_pcie_bridge_class(valid_bridge),
            "expected bridge class for {valid_bridge:?}"
        );
    }
    for non_bridge_or_malformed in [
        "",
        "   ",
        "0x",
        "0X",
        "0x020000",
        "0x010802",
        "0x060000",
        "0x060500",
        "0x1060400",
        "0x06040000",
        "0xFFFFFFFF",
        "0xFFFFFFFFFFFFFFFF",
        "-0x060400",
        "+0x060400",
        "0x0604GG",
        "not-hex",
        "0x060400 trailing",
        "0x060400\x00",
        "\x070x060400\x1b",
        "日本語",
    ] {
        assert!(
            !is_pcie_bridge_class(non_bridge_or_malformed),
            "expected non-bridge for {non_bridge_or_malformed:?}"
        );
    }

    // 2. effective_max_link_width extreme combinations (0, 1, u32::MAX, None).
    let width_cases: &[(Option<u32>, Option<u32>, Option<u32>)] = &[
        (None, None, None),
        (None, Some(8), None),
        (Some(0), None, None),
        (Some(0), Some(0), None),
        (Some(0), Some(u32::MAX), None),
        (Some(8), None, Some(8)),
        (Some(8), Some(0), Some(8)),
        (Some(8), Some(4), Some(4)),
        (Some(4), Some(8), Some(4)),
        (Some(8), Some(u32::MAX), Some(8)),
        (Some(u32::MAX), Some(0), Some(u32::MAX)),
        (Some(u32::MAX), Some(16), Some(16)),
        (Some(u32::MAX), Some(u32::MAX), Some(u32::MAX)),
    ];
    for &(dev_max, parent_max, expected) in width_cases {
        let s = PcieDeviceSample {
            bdf: "0000:10:00.0".to_string(),
            class: "0x020000".to_string(),
            current_link_width: Some(1),
            max_link_width: dev_max,
            parent_max_link_width: parent_max,
            ..PcieDeviceSample::default()
        };
        assert_eq!(
            effective_max_link_width(&s),
            expected,
            "effective_max_link_width({dev_max:?}, {parent_max:?})"
        );
        let _ = evaluate_snapshot(&[s]);
    }

    // 3. BlockDeviceSample, evaluate_block_ioerr_snapshot, and BlockIoErrMonitorState extremes.
    let extreme_samples = vec![
        BlockDeviceSample {
            name: "sda\x07\x1b".to_string(),
            pcie_bdf: Some("0000:10:00.0\x07".to_string()),
            ioerr_cnt: u64::MAX,
            iodone_cnt: Some(u64::MAX),
            removable: Some(0),
            size_sectors: Some(u64::MAX),
            scsi_type: Some(0),
        },
        BlockDeviceSample {
            name: "   \x00\x07  ".to_string(),
            pcie_bdf: None,
            ioerr_cnt: 5,
            iodone_cnt: None,
            removable: Some(0),
            size_sectors: Some(1024),
            scsi_type: Some(0),
        },
        BlockDeviceSample {
            name: "日本語disk".to_string(),
            pcie_bdf: Some("not-a-bdf".to_string()),
            ioerr_cnt: 1,
            iodone_cnt: Some(0),
            removable: Some(255),
            size_sectors: None,
            scsi_type: Some(u32::MAX),
        },
        BlockDeviceSample {
            name: "sdc".to_string(),
            pcie_bdf: None,
            ioerr_cnt: u64::MAX,
            iodone_cnt: None,
            removable: Some(1),
            size_sectors: Some(0),
            scsi_type: Some(0),
        },
        BlockDeviceSample {
            name: "sr0".to_string(),
            pcie_bdf: None,
            ioerr_cnt: 99,
            iodone_cnt: None,
            removable: Some(0),
            size_sectors: Some(2048),
            scsi_type: Some(5),
        },
        BlockDeviceSample {
            name: "loop0".to_string(),
            pcie_bdf: None,
            ioerr_cnt: 12,
            iodone_cnt: None,
            removable: Some(0),
            size_sectors: Some(4096),
            scsi_type: None,
        },
        BlockDeviceSample {
            name: "zram0".to_string(),
            pcie_bdf: None,
            ioerr_cnt: 7,
            iodone_cnt: None,
            removable: Some(0),
            size_sectors: Some(4096),
            scsi_type: None,
        },
        BlockDeviceSample {
            name: "mmcblk0".to_string(),
            pcie_bdf: None,
            ioerr_cnt: 3,
            iodone_cnt: None,
            removable: Some(0),
            size_sectors: Some(4096),
            scsi_type: None,
        },
    ];

    let (snap_evs, skipped) = evaluate_block_ioerr_snapshot(&extreme_samples);
    assert_eq!(skipped, 4, "sdc, sr0, loop0, zram0 must be filtered");
    assert!(
        snap_evs.iter().all(|e| e.severity == Severity::Info),
        "static snapshot events must all be Info"
    );
    assert!(
        snap_evs
            .iter()
            .any(|e| e.details["device"] == "mmcblk0" && e.details["ioerr_cnt"] == 3),
        "mmcblk0 must NOT be falsely filtered by md prefix"
    );
    for ev in &snap_evs {
        assert!(
            !ev.summary.bytes().any(|b| b < 0x20 || b == 0x7f),
            "control chars leaked in block summary: {:?}",
            ev.summary
        );
    }

    // Monitor wraparound: u64::MAX -> 0 (counter reset, no underflow) -> u64::MAX (delta == u64::MAX).
    let mut monitor = BlockIoErrMonitorState::new();
    let s_max = BlockDeviceSample {
        name: "sda\x07".to_string(),
        pcie_bdf: None,
        ioerr_cnt: u64::MAX,
        iodone_cnt: None,
        removable: Some(0),
        size_sectors: Some(1_000_000),
        scsi_type: Some(0),
    };
    let s_zero = BlockDeviceSample {
        ioerr_cnt: 0,
        ..s_max.clone()
    };
    assert!(monitor
        .update(u64::MAX, std::slice::from_ref(&s_max))
        .is_empty());

    let reset_evs = monitor.update(0, std::slice::from_ref(&s_zero));
    assert_eq!(reset_evs.len(), 1);
    assert_eq!(reset_evs[0].code, "BLOCK_IOERR_COUNTER_RESET");
    assert_eq!(reset_evs[0].severity, Severity::Info);
    assert_eq!(reset_evs[0].details["prev_ioerr_cnt"], u64::MAX);
    assert_eq!(reset_evs[0].details["ioerr_cnt"], 0);

    let max_inc_evs = monitor.update(u64::MAX, &[s_max]);
    assert_eq!(max_inc_evs.len(), 1);
    assert_eq!(max_inc_evs[0].code, "BLOCK_IOERR_INCREMENT");
    assert_eq!(max_inc_evs[0].severity, Severity::Error);
    assert_eq!(max_inc_evs[0].details["delta"], u64::MAX);
}

#[test]
fn v012_service_stop_superseded_shutdown_and_multi_boot_isolation_fuzz() {
    let mut rng = XorShift64::new(0x0012_CAFE_BEEF_5EED);
    let boot_ids = [
        "b0010000-0000-0000-0000-000000000001",
        "b0010000-0000-0000-0000-000000000002",
        "b0010000-0000-0000-0000-000000000003",
    ];
    let extreme_monos: [u64; 8] = [
        0,
        1,
        500_000_000,
        1_000_000_000,
        1_000_000_001,
        10_000_000_000,
        u64::MAX - 1,
        u64::MAX,
    ];
    let extreme_walls: [i64; 6] = [
        i64::MIN,
        -1,
        0,
        1_700_000_000_000_000_000,
        i64::MAX - 1,
        i64::MAX,
    ];
    let marker_pool: [u16; 4] = [
        MARKER_SERVICE_STOP,
        MARKER_SHUTDOWN_SIGNAL,
        MARKER_PREPARE_FOR_SHUTDOWN,
        MARKER_WATCH_START,
    ];

    // Phase 1: 1,000 randomized stress iterations mixing all v0.1.2 marker types, telemetry,
    // interleaved multi-boot_id hashes, and extreme/non-monotonic timestamps -> 0 panics.
    for iter in 0..1000usize {
        let count = (rng.next_u64() % 24) as usize + 1;
        let mut frames = Vec::with_capacity(count);
        for idx in 0..count {
            let boot = boot_ids[(rng.next_u64() as usize) % boot_ids.len()];
            let mono = if rng.next_u64() % 3 == 0 {
                extreme_monos[(rng.next_u64() as usize) % extreme_monos.len()]
            } else {
                rng.next_u64()
            };
            let wall = if rng.next_u64() % 3 == 0 {
                extreme_walls[(rng.next_u64() as usize) % extreme_walls.len()]
            } else {
                rng.next_u64() as i64
            };
            let seq = (iter as u64).wrapping_mul(32).wrapping_add(idx as u64 + 1);
            if rng.next_u64() % 2 == 0 {
                let code = marker_pool[(rng.next_u64() as usize) % marker_pool.len()];
                frames.push(IngestFrameV1::new_marker(
                    seq, boot, mono, wall, code, "fuzz",
                ));
            } else {
                let mut f = IngestFrameV1::new_telemetry(seq, boot, mono, wall);
                assert_eq!(f.frame_type, FRAME_TYPE_TELEMETRY);
                if rng.next_u64() % 2 == 0 {
                    f.set_pkg_power_mw(Some((rng.next_u64() % 600_000) as u32));
                }
                if rng.next_u64() % 2 == 0 {
                    f.set_cpu_temp_max_mc(Some((rng.next_u64() % 90_000) as i32));
                    f.set_tjmax_mc(Some(100_000));
                }
                frames.push(f);
            }
        }

        let input = ClassificationInput {
            kind: IncidentKind::BootCollect,
            events: &[],
            blackbox_frames: &frames,
            prev_boot_id: Some(boot_ids[0]),
            current_boot_id: boot_ids[1],
            boot_changed: rng.next_u64() % 2 == 0,
        };
        let out = classify_incident(&input);
        assert!(!out.verdict.summary.is_empty());
    }

    // Phase 2: Strict security/classification invariant — across 500 seeded iterations where
    // ONLY MARKER_SERVICE_STOP + MARKER_WATCH_START + telemetry frames exist (no shutdown
    // marker, no P0 events), `classify_incident` must NEVER return P0 / graceful_shutdown.
    for iter in 0..500usize {
        let count = (rng.next_u64() % 20) as usize + 2;
        let mut frames = Vec::with_capacity(count);
        for idx in 0..count {
            let boot = boot_ids[(rng.next_u64() as usize) % boot_ids.len()];
            let mono = extreme_monos[(rng.next_u64() as usize) % extreme_monos.len()]
                .wrapping_add(idx as u64 * 1_000_000_000);
            let wall = extreme_walls[(rng.next_u64() as usize) % extreme_walls.len()];
            let seq = (iter as u64) * 32 + idx as u64 + 1;
            match rng.next_u64() % 3 {
                0 => frames.push(IngestFrameV1::new_marker(
                    seq,
                    boot,
                    mono,
                    wall,
                    MARKER_SERVICE_STOP,
                    "service-stop",
                )),
                1 => frames.push(IngestFrameV1::new_marker(
                    seq,
                    boot,
                    mono,
                    wall,
                    MARKER_WATCH_START,
                    "watch-start",
                )),
                _ => {
                    let mut f = IngestFrameV1::new_telemetry(seq, boot, mono, wall);
                    f.set_pkg_power_mw(Some(250_000));
                    f.set_cpu_temp_max_mc(Some(70_000));
                    f.set_tjmax_mc(Some(100_000));
                    frames.push(f);
                }
            }
        }

        let input = ClassificationInput {
            kind: IncidentKind::BootCollect,
            events: &[],
            blackbox_frames: &frames,
            prev_boot_id: Some(boot_ids[0]),
            current_boot_id: boot_ids[1],
            boot_changed: true,
        };
        let out = classify_incident(&input);
        assert_ne!(
            out.verdict.priority,
            VerdictPriority::P0,
            "MARKER_SERVICE_STOP must never produce P0 (iter {iter})"
        );
        assert_ne!(
            out.verdict.category,
            RebootCategory::GracefulShutdown,
            "MARKER_SERVICE_STOP must never produce graceful_shutdown (iter {iter})"
        );
    }

    // Phase 3: Deterministic superseded-shutdown + cross-boot isolation invariant across 200
    // seeded iterations — shutdown marker on boot_0 followed by >1s telemetry or
    // MARKER_WATCH_START on boot_0 (plus a terminal MARKER_SHUTDOWN_SIGNAL on boot_1) must
    // never bleed boot_1's shutdown into boot_0, never yield P0, and always record conflict.
    for iter in 0..200usize {
        let mut frames = Vec::new();
        let shutdown_code = if iter % 2 == 0 {
            MARKER_SHUTDOWN_SIGNAL
        } else {
            MARKER_PREPARE_FOR_SHUTDOWN
        };
        let base_mono = 10_000_000_000u64 + (iter as u64) * 1_000_000_000;
        frames.push(IngestFrameV1::new_marker(
            1,
            boot_ids[0],
            base_mono,
            1_700_000_000_000_000_000,
            shutdown_code,
            "stale-shutdown",
        ));
        // Interleave a terminal shutdown marker from another boot_id (boot_1) — must be isolated.
        frames.push(IngestFrameV1::new_marker(
            2,
            boot_ids[1],
            base_mono + 500_000_000,
            1_700_000_000_500_000_000,
            MARKER_SHUTDOWN_SIGNAL,
            "other-boot-shutdown",
        ));
        if iter % 3 == 0 {
            frames.push(IngestFrameV1::new_marker(
                3,
                boot_ids[0],
                base_mono + 100_000_000,
                1_700_000_000_100_000_000,
                MARKER_WATCH_START,
                "restart",
            ));
        } else {
            let mut f = IngestFrameV1::new_telemetry(
                3,
                boot_ids[0],
                base_mono + 2_000_000_000,
                1_700_000_002_000_000_000,
            );
            f.set_pkg_power_mw(Some(280_000));
            frames.push(f);
        }

        let input = ClassificationInput {
            kind: IncidentKind::BootCollect,
            events: &[],
            blackbox_frames: &frames,
            prev_boot_id: Some(boot_ids[0]),
            current_boot_id: boot_ids[1],
            boot_changed: true,
        };
        let out = classify_incident(&input);
        assert_ne!(
            out.verdict.priority,
            VerdictPriority::P0,
            "superseded shutdown marker must never produce P0 (iter {iter})"
        );
        assert!(
            out.verdict
                .conflicts
                .iter()
                .any(|c| c == "stale_shutdown_marker_superseded_by_subsequent_activity"),
            "expected stale shutdown conflict (iter {iter}): {:?}",
            out.verdict.conflicts
        );
    }
}

#[test]
fn v013_slice_tail_window_and_classifier_extreme_timestamp_fuzz() {
    let mut rng = XorShift64::new(0x0013_7A11_F002_5EED);
    let boot_ids = [
        "b0130000-0000-0000-0000-000000000001",
        "b0130000-0000-0000-0000-000000000002",
    ];
    let base_wall: i64 = 1_700_000_000_000_000_000;
    let extreme_walls: [i64; 12] = [
        i64::MIN,
        i64::MIN + 1,
        -1_000_000_000,
        -1,
        0,
        1,
        base_wall - 20_000_000_000,
        base_wall - 1_500_000_000, // within 2s NTP skew
        base_wall,
        base_wall + 1_500_000_000, // 1.5s future NTP skew
        base_wall + 5_000_000_000, // >2s wild future timestamp
        i64::MAX,
    ];
    let extreme_monos: [u64; 10] = [
        0,
        1,
        500_000_000,
        1_000_000_000,
        5_000_000_000,
        10_000_000_000,
        6_657_000_000_000,
        6_660_000_000_000,
        u64::MAX - 1,
        u64::MAX,
    ];
    let windows: [u64; 6] = [
        0,
        1,
        3_000_000_000,
        10_000_000_000,
        300_000_000_000,
        u64::MAX,
    ];
    let marker_pool: [u16; 4] = [
        MARKER_SERVICE_STOP,
        MARKER_SHUTDOWN_SIGNAL,
        MARKER_PREPARE_FOR_SHUTDOWN,
        MARKER_WATCH_START,
    ];

    for iter in 0..1000usize {
        let count = (rng.next_u64() % 25) as usize;
        let mut frames = Vec::with_capacity(count);
        for _ in 0..count {
            let boot = boot_ids[(rng.next_u64() as usize) % boot_ids.len()];
            let seq = match rng.next_u64() % 6 {
                0 => 0,
                1 => u64::MAX,
                2 => 1,
                _ => rng.next_u64() % 50_000,
            };
            let mono = if rng.next_u64() % 3 != 0 {
                extreme_monos[(rng.next_u64() as usize) % extreme_monos.len()]
            } else {
                rng.next_u64()
            };
            let wall = if rng.next_u64() % 3 != 0 {
                extreme_walls[(rng.next_u64() as usize) % extreme_walls.len()]
            } else {
                rng.next_u64() as i64
            };

            if rng.next_u64() % 3 == 0 {
                let code = marker_pool[(rng.next_u64() as usize) % marker_pool.len()];
                frames.push(IngestFrameV1::new_marker(
                    seq, boot, mono, wall, code, "fuzz",
                ));
            } else {
                let mut f = IngestFrameV1::new_telemetry(seq, boot, mono, wall);
                if rng.next_u64() % 2 == 0 {
                    f.set_pkg_power_mw(Some((rng.next_u64() % 500_000) as u32));
                }
                if rng.next_u64() % 2 == 0 {
                    f.set_vcore_mv(Some((rng.next_u64() % 2_000) as u32));
                }
                if rng.next_u64() % 2 == 0 {
                    f.set_cpu_busy_bp(Some((rng.next_u64() % 10_001) as u16));
                }
                frames.push(f);
            }
        }

        let refs: Vec<&IngestFrameV1> = frames.iter().collect();
        let expected_anchor_key = refs.iter().map(|f| (f.seq, f.mono_ns)).max();

        for &win in &windows {
            let sliced = slice_tail_window(&refs, win);
            assert!(
                sliced.len() <= refs.len(),
                "sliced length exceeded input length (iter {iter}, win {win})"
            );
            if refs.is_empty() {
                assert!(sliced.is_empty());
            } else {
                assert!(
                    !sliced.is_empty(),
                    "non-empty input must yield non-empty tail slice (iter {iter}, win {win})"
                );
                let last = sliced.last().expect("non-empty sliced");
                assert_eq!(
                    Some((last.seq, last.mono_ns)),
                    expected_anchor_key,
                    "tail slice must anchor on max (seq, mono_ns) (iter {iter}, win {win})"
                );
                for pair in sliced.windows(2) {
                    assert!(
                        (pair[0].seq, pair[0].mono_ns) <= (pair[1].seq, pair[1].mono_ns),
                        "slice_tail_window output violated ascending (seq, mono_ns) invariant at iter {iter}, win {win}: ({}, {}) > ({}, {})",
                        pair[0].seq,
                        pair[0].mono_ns,
                        pair[1].seq,
                        pair[1].mono_ns
                    );
                }
            }
        }

        // Feed the exact same adversarial frames into `classify_incident` (0 panics).
        for boot_changed in [true, false] {
            let out = classify_incident(&ClassificationInput {
                kind: IncidentKind::BootCollect,
                events: &[],
                blackbox_frames: &frames,
                prev_boot_id: Some(boot_ids[0]),
                current_boot_id: boot_ids[1],
                boot_changed,
            });
            assert!(!out.verdict.summary.is_empty());
        }
    }
}

#[test]
fn deterministic_1000_iterations_chipset_reset_registers_and_logs_never_panic() {
    let mut rng = XorShift64::new(0x0200_C419_5E70_5EED);
    let wdt_identities: [Option<&str>; 5] = [
        None,
        Some("iTCO_wdt"),
        Some("SP5100 TCO timer"),
        Some("ipmi_watchdog"),
        Some("custom\x1b[31mwdt\x07"),
    ];
    let log_templates: [&str; 10] = [
        "amd_fch: S5_RESET_STATUS=0x01000000",
        "kernel: PMxC0: 0x00000004 thermal event",
        "kernel: S5_RESET_STATUS=0xffffffff invalid",
        "kernel: S5_RESET_STATUS=0x",
        "kernel: S5_RESET_STATUS=not_hex",
        "kernel: PMxC0=0xdeadbeefcafebabe1234 overflow",
        "kernel: AMD SyncFlood detected on socket 0",
        "kernel: sync_flood status cleared\x1b[2J\x07",
        "normal boot message without register",
        "S5_RESET_STATUS: 0x20200000",
    ];

    for iter in 0..1_000usize {
        let pmcon_a = match iter % 6 {
            0 => 0,
            1 => u32::MAX,
            2 => 1u32 << (iter % 32),
            _ => rng.next_u64() as u32,
        };
        let pmcon_b = match (iter / 6) % 6 {
            0 => 0,
            1 => u32::MAX,
            2 => 1u32 << (iter % 32),
            _ => rng.next_u64() as u32,
        };
        let amd_raw = match iter % 7 {
            0 => 0,
            1 => u32::MAX,
            2 => 1u32 << (iter % 32),
            _ => rng.next_u64() as u32,
        };

        let intel = decode_intel_gen_pmcon(pmcon_a, pmcon_b);
        assert_eq!(intel.gen_pmcon_a, pmcon_a);
        assert_eq!(intel.gen_pmcon_b, pmcon_b);
        assert_eq!(intel.pwr_flr, (pmcon_b & (1 << 1)) != 0);

        let amd = decode_amd_fch_s5_reset_status(amd_raw);
        assert_eq!(amd.raw, amd_raw);
        assert_eq!(amd.thermal_trip, (amd_raw & (1 << 0)) != 0);
        assert_eq!(amd.triple_fault, (amd_raw & (1 << 23)) != 0);
        assert_eq!(amd.pwr_good_fail, (amd_raw & (1 << 24)) != 0);
        assert_eq!(amd.sync_flood, (amd_raw & (1 << 27)) != 0);
        assert_eq!(amd.watchdog_rst, (amd_raw & (1 << 29)) != 0);

        // Build random + templated log lines and fuzz log extractor.
        let line_count = (rng.next_u64() % 6) as usize;
        let mut log_lines = Vec::with_capacity(line_count);
        for _ in 0..line_count {
            if rng.next_u64() % 2 == 0 {
                let tpl = log_templates[(rng.next_u64() as usize) % log_templates.len()];
                log_lines.push(tpl.to_string());
            } else {
                let rlen = (rng.next_u64() % 64) as usize;
                let mut raw_bytes = vec![0u8; rlen];
                for b in &mut raw_bytes {
                    *b = (rng.next_u64() & 0xff) as u8;
                }
                let mut line = String::from_utf8_lossy(&raw_bytes).into_owned();
                if rng.next_u64() % 3 == 0 {
                    line.push_str(&format!(" S5_RESET_STATUS=0x{:x}", rng.next_u64() as u32));
                }
                log_lines.push(line);
            }
        }
        if let Some((extracted_val, matched_line)) =
            extract_amd_s5_reset_status_from_logs(&log_lines)
        {
            assert_ne!(extracted_val, u32::MAX);
            assert!(
                !matched_line.bytes().any(|b| b < 0x20 || b == 0x7f),
                "control char leaked in matched AMD S5 log line: {matched_line:?}"
            );
            let _ = decode_amd_fch_s5_reset_status(extracted_val);
        }

        let bdf = if iter % 5 == 0 {
            "0000:00:1f.0\x1b[31m\x07"
        } else if iter % 5 == 1 {
            ""
        } else {
            "0000:00:14.0"
        };
        let wdt_id = wdt_identities[(rng.next_u64() as usize) % wdt_identities.len()];
        let wdt_bs = if rng.next_u64() % 2 == 0 {
            Some(rng.next_u64() as u32)
        } else {
            None
        };

        let intel_evs = intel_chipset_reset_to_fault_events(
            bdf,
            0x8086,
            0xA1A1,
            if iter % 8 == 0 { None } else { Some(&intel) },
            wdt_id,
            wdt_bs,
        );
        let amd_evs = amd_chipset_reset_to_fault_events(
            bdf,
            0x1022,
            0x790B,
            if iter % 8 == 0 { None } else { Some(&amd) },
            wdt_id,
            wdt_bs,
            if iter % 3 == 0 {
                "journald_log\x07"
            } else {
                "sysfs_s5_reset_status"
            },
        );

        for ev in intel_evs.iter().chain(amd_evs.iter()) {
            assert!(
                !ev.summary.bytes().any(|b| b < 0x20 || b == 0x7f),
                "control char leaked in chipset FaultEvent summary: {:?}",
                ev.summary
            );
        }

        // Feed synthesized chipset events into `classify_incident` -> 0 panics.
        let mut combined = intel_evs;
        combined.extend(amd_evs);
        let out = classify_incident(&ClassificationInput {
            kind: IncidentKind::BootCollect,
            events: &combined,
            blackbox_frames: &[],
            prev_boot_id: Some("boot-chipset-prev"),
            current_boot_id: "boot-chipset-curr",
            boot_changed: iter % 2 == 0,
        });
        assert!(!out.verdict.summary.is_empty());
    }

    // Explicit invariants for key Intel PCH & AMD FCH fault codes through `classify_incident`:
    // 1. Intel PWR_FLR -> P1 PowerLoss.
    let intel_pwr = decode_intel_gen_pmcon(0, 1 << 1);
    let pwr_evs = intel_chipset_reset_to_fault_events(
        "0000:00:1f.2",
        0x8086,
        0xA1A1,
        Some(&intel_pwr),
        None,
        None,
    );
    assert!(pwr_evs.iter().any(|e| e.code == CODE_CHIPSET_PWR_FLR));
    let pwr_out = classify_incident(&ClassificationInput {
        kind: IncidentKind::BootCollect,
        events: &pwr_evs,
        blackbox_frames: &[],
        prev_boot_id: Some("b-prev"),
        current_boot_id: "b-curr",
        boot_changed: true,
    });
    assert_eq!(pwr_out.verdict.priority, VerdictPriority::P1);
    assert_eq!(pwr_out.verdict.category, RebootCategory::PowerLoss);

    // 2. AMD SYNC_FLOOD (Bit 27) -> P2 SyncFlood.
    let amd_sf = decode_amd_fch_s5_reset_status(1 << 27);
    let sf_evs = amd_chipset_reset_to_fault_events(
        "0000:00:14.0",
        0x1022,
        0x790B,
        Some(&amd_sf),
        None,
        None,
        "journald_log",
    );
    assert!(sf_evs.iter().any(|e| e.code == CODE_CHIPSET_AMD_SYNC_FLOOD));
    let sf_out = classify_incident(&ClassificationInput {
        kind: IncidentKind::BootCollect,
        events: &sf_evs,
        blackbox_frames: &[],
        prev_boot_id: Some("b-prev"),
        current_boot_id: "b-curr",
        boot_changed: true,
    });
    assert_eq!(sf_out.verdict.priority, VerdictPriority::P2);
    assert_eq!(sf_out.verdict.category, RebootCategory::SyncFlood);

    // 3. AMD THERMAL_TRIP (Bit 0) -> P1 ThermalTrip; AMD WATCHDOG_RST (Bit 29) -> P3 WatchdogTimeout.
    let amd_th = decode_amd_fch_s5_reset_status(1 << 0);
    let th_evs = amd_chipset_reset_to_fault_events(
        "0000:00:14.0",
        0x1022,
        0x790B,
        Some(&amd_th),
        None,
        None,
        "sysfs_s5_reset_status",
    );
    assert!(th_evs.iter().any(|e| e.code == CODE_CHIPSET_THERMAL_TRIP));
    let th_out = classify_incident(&ClassificationInput {
        kind: IncidentKind::BootCollect,
        events: &th_evs,
        blackbox_frames: &[],
        prev_boot_id: Some("b-prev"),
        current_boot_id: "b-curr",
        boot_changed: true,
    });
    assert_eq!(th_out.verdict.priority, VerdictPriority::P1);
    assert_eq!(th_out.verdict.category, RebootCategory::ThermalTrip);

    let amd_wdt = decode_amd_fch_s5_reset_status(1 << 29);
    let wdt_evs = amd_chipset_reset_to_fault_events(
        "0000:00:14.0",
        0x1022,
        0x790B,
        Some(&amd_wdt),
        None,
        None,
        "sysfs_s5_reset_status",
    );
    assert!(wdt_evs
        .iter()
        .any(|e| e.code == CODE_CHIPSET_WATCHDOG_RESET));
    let wdt_out = classify_incident(&ClassificationInput {
        kind: IncidentKind::BootCollect,
        events: &wdt_evs,
        blackbox_frames: &[],
        prev_boot_id: Some("b-prev"),
        current_boot_id: "b-curr",
        boot_changed: true,
    });
    assert_eq!(wdt_out.verdict.priority, VerdictPriority::P3);
    assert_eq!(wdt_out.verdict.category, RebootCategory::WatchdogTimeout);

    // 4. Pure AMD SHUTDOWN (Bit 2) / SOFTWARE_RST (Bit 22) informational event never triggers P0-P3.
    let amd_graceful = decode_amd_fch_s5_reset_status((1 << 2) | (1 << 22));
    let gr_evs = amd_chipset_reset_to_fault_events(
        "0000:00:14.0",
        0x1022,
        0x790B,
        Some(&amd_graceful),
        None,
        None,
        "sysfs_s5_reset_status",
    );
    assert!(gr_evs
        .iter()
        .any(|e| e.code == CODE_CHIPSET_GRACEFUL_SHUTDOWN));
    let gr_out = classify_incident(&ClassificationInput {
        kind: IncidentKind::BootCollect,
        events: &gr_evs,
        blackbox_frames: &[],
        prev_boot_id: Some("b-prev"),
        current_boot_id: "b-curr",
        boot_changed: true,
    });
    assert_eq!(gr_out.verdict.priority, VerdictPriority::P4);
}

fn fuzz_guid_bytes(guid: &str) -> [u8; 16] {
    let parts: Vec<&str> = guid.split('-').collect();
    let d1 = u32::from_str_radix(parts[0], 16).expect("d1");
    let d2 = u16::from_str_radix(parts[1], 16).expect("d2");
    let d3 = u16::from_str_radix(parts[2], 16).expect("d3");
    let d4_hi = u16::from_str_radix(parts[3], 16).expect("d4_hi");
    let d4_lo = u64::from_str_radix(parts[4], 16).expect("d4_lo");
    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&d1.to_le_bytes());
    out[4..6].copy_from_slice(&d2.to_le_bytes());
    out[6..8].copy_from_slice(&d3.to_le_bytes());
    out[8..10].copy_from_slice(&d4_hi.to_be_bytes());
    let lo_be = d4_lo.to_be_bytes();
    out[10..16].copy_from_slice(&lo_be[2..8]);
    out
}

#[test]
fn deterministic_2000_iterations_cper_sections_and_oem_sel_never_panic() {
    let mut rng = XorShift64::new(0x0300_C9E4_0E35_5EED);
    let cper_guids: [&str; 5] = [
        GUID_IA32_X64_PROC,
        GUID_PLATFORM_MEMORY,
        GUID_PLATFORM_MEMORY2,
        GUID_PLATFORM_MEMORY2_ALT,
        GUID_PCIE_ERROR,
    ];
    let known_ianas: [u32; 9] = [
        IANA_SUPERMICRO,
        IANA_DELL,
        IANA_HPE_LEGACY,
        IANA_HPE,
        IANA_INTEL,
        IANA_LENOVO_LEGACY,
        IANA_LENOVO,
        IANA_ASUS,
        IANA_OPENBMC,
    ];
    let iana_pool: [u32; 12] = [
        IANA_SUPERMICRO,
        IANA_DELL,
        IANA_HPE_LEGACY,
        IANA_HPE,
        IANA_INTEL,
        IANA_LENOVO_LEGACY,
        IANA_LENOVO,
        IANA_ASUS,
        IANA_OPENBMC,
        99_999,
        0,
        0x00FF_FFFF,
    ];
    let dimms = vec![SmbiosDimm {
        handle: 0x001A,
        device_locator: "DIMM_B2".to_string(),
        bank_locator: "NODE 1".to_string(),
        manufacturer: "SimVendor".to_string(),
        serial: "SN-SIM-001A".to_string(),
        part_number: "PN-SIM-DDR5".to_string(),
        size_mb: 65_536,
        speed_mts: Some(5600),
        configured_speed_mts: Some(5600),
        extended_speed_mts: None,
        extended_configured_speed_mts: None,
    }];
    let clock = BmcClockInfo {
        bmc_present: true,
        bmc_clock_valid: true,
        host_sample_s: Some(1_700_300_000),
        bmc_sample_s: Some(1_700_300_000),
        delta_s: Some(0),
        dual_clock_detected: false,
    };

    let mut unknown_oem_checked = 0usize;

    for iter in 0..2_000usize {
        // --- Part 1: Adversarial CPER status blocks (IA32/X64, Memory1, Memory2/Alt, PCIe) ---
        let guid = cper_guids[iter % cper_guids.len()];
        let payload_len = match iter % 8 {
            0 => 0,
            1 => 15,
            2 => 63,
            3 => 72,
            4 => 80,
            5 => 96,
            6 => 208,
            _ => (rng.next_u64() % 320) as usize,
        };
        let mut payload = vec![0u8; payload_len];
        for b in &mut payload {
            *b = (rng.next_u64() & 0xff) as u8;
        }
        // Inject explicit overflow/misaligned claims on IA32/X64 sections.
        if guid == GUID_IA32_X64_PROC && payload.len() >= 8 {
            let evil_val = match iter % 3 {
                0 => u64::MAX, // max 63 err_info + max 63 ctx_info
                1 => (1 << 0) | (1 << 1) | (1u64 << 2) | (63u64 << 8),
                _ => rng.next_u64(),
            };
            payload[0..8].copy_from_slice(&evil_val.to_le_bytes());
        }
        if (guid == GUID_PLATFORM_MEMORY
            || guid == GUID_PLATFORM_MEMORY2
            || guid == GUID_PLATFORM_MEMORY2_ALT)
            && payload.len() >= 96
            && iter % 4 == 0
        {
            // Force SMBIOS handle 0x001A match occasionally.
            payload[78..80].copy_from_slice(&0x001Au16.to_le_bytes());
            payload[92..96].copy_from_slice(&0x001Au32.to_le_bytes());
        }

        let mut entry = Vec::with_capacity(72 + payload.len());
        entry.extend_from_slice(&fuzz_guid_bytes(guid));
        let sev = (rng.next_u64() % 5) as u32;
        entry.extend_from_slice(&sev.to_le_bytes());
        let rev: u16 = if iter % 3 == 0 { 0x0200 } else { 0x0300 };
        entry.extend_from_slice(&rev.to_le_bytes());
        entry.push((rng.next_u64() & 0xff) as u8);
        entry.push((rng.next_u64() & 0xff) as u8);
        let claimed_len: u32 = if iter % 17 == 0 {
            u32::MAX
        } else {
            payload.len() as u32
        };
        entry.extend_from_slice(&claimed_len.to_le_bytes());
        entry.extend_from_slice(&[0u8; 16]); // fru_id
        entry.extend_from_slice(&[b'A'; 20]); // fru_text
        if rev >= 0x0300 {
            entry.extend_from_slice(&[0u8; 8]); // timestamp
        }
        entry.extend_from_slice(&payload);

        let mut block_bytes = Vec::with_capacity(20 + entry.len());
        let entry_cnt: u32 = if iter % 23 == 0 { 100 } else { 1 };
        let block_status = 0x01 | (entry_cnt << 4);
        block_bytes.extend_from_slice(&block_status.to_le_bytes());
        block_bytes.extend_from_slice(&0u32.to_le_bytes());
        block_bytes.extend_from_slice(&0u32.to_le_bytes());
        let blk_data_len: u32 = if iter % 19 == 0 {
            u32::MAX
        } else {
            entry.len() as u32
        };
        block_bytes.extend_from_slice(&blk_data_len.to_le_bytes());
        block_bytes.extend_from_slice(&sev.to_le_bytes());
        block_bytes.extend_from_slice(&entry);

        // Also test truncated slices of the status block.
        let slice_len = if iter % 11 == 0 {
            (rng.next_u64() as usize) % block_bytes.len().max(1)
        } else {
            block_bytes.len()
        };
        if let Ok(parsed_block) = parse_cper_status_block(&block_bytes[..slice_len]) {
            let evs = cper_block_to_fault_events(&parsed_block, "acpi_bert", &dimms);
            for ev in &evs {
                assert!(
                    !ev.summary.bytes().any(|b| b < 0x20 || b == 0x7f),
                    "control char leaked in CPER summary: {:?}",
                    ev.summary
                );
            }
            let out = classify_incident(&ClassificationInput {
                kind: IncidentKind::BootCollect,
                events: &evs,
                blackbox_frames: &[],
                prev_boot_id: Some("boot-cper-prev"),
                current_boot_id: "boot-cper-curr",
                boot_changed: true,
            });
            assert!(!out.verdict.summary.is_empty());
        }

        // --- Part 2: Adversarial 16B IPMI SEL records across 0x02, 0xC0..=0xDF, 0xE0..=0xFF ---
        let mut raw_sel = [0u8; 16];
        for b in &mut raw_sel {
            *b = (rng.next_u64() & 0xff) as u8;
        }
        let rec_id = ((iter as u16) % 65_000).saturating_add(1);
        raw_sel[0..2].copy_from_slice(&rec_id.to_le_bytes());

        let rec_type: u8 = match iter % 3 {
            0 => 0x02,
            1 => 0xC0u8.wrapping_add((rng.next_u64() % 32) as u8), // 0xC0..=0xDF
            _ => 0xE0u8.wrapping_add((rng.next_u64() % 32) as u8), // 0xE0..=0xFF
        };
        raw_sel[2] = rec_type;

        let dev_iana_val = iana_pool[(rng.next_u64() as usize) % iana_pool.len()];
        let dev_iana = (dev_iana_val != 0).then_some(dev_iana_val);
        if (0xC0..=0xDF).contains(&rec_type) {
            let rec_iana = iana_pool[(rng.next_u64() as usize) % iana_pool.len()];
            raw_sel[7] = (rec_iana & 0xFF) as u8;
            raw_sel[8] = ((rec_iana >> 8) & 0xFF) as u8;
            raw_sel[9] = ((rec_iana >> 16) & 0xFF) as u8;
        }

        let sel_rec = decode_sel_record(&raw_sel, dev_iana).expect("16B SEL record decodes");
        let is_oem_path = rec_type >= 0xC0 || (rec_type == 0x02 && raw_sel[10] >= 0xC0);
        let is_known_iana = sel_rec
            .iana_mfg_id
            .is_some_and(|id| known_ianas.contains(&id));

        let evs = ipmi_to_fault_events(None, None, std::slice::from_ref(&sel_rec), &clock, None);
        let out = classify_incident(&ClassificationInput {
            kind: IncidentKind::BootCollect,
            events: &evs,
            blackbox_frames: &[],
            prev_boot_id: Some("boot-sel-prev"),
            current_boot_id: "boot-sel-curr",
            boot_changed: true,
        });
        assert!(!out.verdict.summary.is_empty());

        // Strict invariant: EVERY unknown-IANA OEM record emits strictly IPMI_SEL_OEM_RAW + Info
        // and NEVER escalates to P1/P2/P3!
        if is_oem_path && !is_known_iana {
            unknown_oem_checked += 1;
            assert_eq!(
                sel_rec.code, CODE_IPMI_SEL_OEM_RAW,
                "unknown IANA OEM record must emit IPMI_SEL_OEM_RAW (iter {iter}, iana={:?}, type=0x{rec_type:02x})",
                sel_rec.iana_mfg_id
            );
            assert_eq!(
                sel_rec.severity,
                Severity::Info,
                "unknown IANA OEM record must have Severity::Info (iter {iter})"
            );
            assert_eq!(
                out.verdict.priority,
                VerdictPriority::P4,
                "unknown IANA OEM record must NEVER escalate above P4 (iter {iter})"
            );
        }
    }

    assert!(
        unknown_oem_checked >= 200,
        "expected substantial unknown-IANA OEM fuzz coverage, checked {unknown_oem_checked}"
    );
}
