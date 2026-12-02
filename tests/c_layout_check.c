/*
 * c_layout_check.c - C11 ABI layout and canonical packet/frame test vector
 * verification for `schemas/ingest-v1.h` and `schemas/udp-v1.h`.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#include "../schemas/ingest-v1.h"
#include "../schemas/udp-v1.h"

#include <inttypes.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK_EQ(expr, expected)                                                   \
    do {                                                                           \
        uint64_t _got = (uint64_t)(expr);                                          \
        uint64_t _exp = (uint64_t)(expected);                                      \
        if (_got != _exp) {                                                        \
            fprintf(stderr, "FAIL: %s == %" PRIu64 " (0x%" PRIx64 "), expected %"  \
                    PRIu64 " (0x%" PRIx64 ")\n", #expr, _got, _got, _exp, _exp);   \
            return 1;                                                              \
        }                                                                          \
    } while (0)

static uint32_t ieee_crc32(const uint8_t *data, size_t len) {
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; ++i) {
        crc ^= (uint32_t)data[i];
        for (int bit = 0; bit < 8; ++bit) {
            uint32_t mask = (uint32_t)-(int32_t)(crc & 1u);
            crc = (crc >> 1) ^ (0xEDB88320u & mask);
        }
    }
    return ~crc;
}

static int host_is_little_endian(void) {
    uint16_t v = 0x0102u;
    const uint8_t *p = (const uint8_t *)&v;
    return p[0] == 0x02u;
}

int main(void) {
    if (!host_is_little_endian()) {
        fprintf(stderr, "FAIL: hwbox wire layout test requires a little-endian host\n");
        return 1;
    }

    /* Runtime verification of hwbox_ingest_frame_v1_t size and every field offset. */
    CHECK_EQ(sizeof(hwbox_ingest_frame_v1_t), 256u);
    CHECK_EQ(offsetof(hwbox_ingest_frame_v1_t, magic), 0u);
    CHECK_EQ(offsetof(hwbox_ingest_frame_v1_t, version), 4u);
    CHECK_EQ(offsetof(hwbox_ingest_frame_v1_t, frame_type), 6u);
    CHECK_EQ(offsetof(hwbox_ingest_frame_v1_t, flags), 8u);
    CHECK_EQ(offsetof(hwbox_ingest_frame_v1_t, provider_kind), 12u);
    CHECK_EQ(offsetof(hwbox_ingest_frame_v1_t, provider_state), 13u);
    CHECK_EQ(offsetof(hwbox_ingest_frame_v1_t, reserved0), 14u);
    CHECK_EQ(offsetof(hwbox_ingest_frame_v1_t, seq), 16u);
    CHECK_EQ(offsetof(hwbox_ingest_frame_v1_t, boot_id_hash), 24u);
    CHECK_EQ(offsetof(hwbox_ingest_frame_v1_t, mono_ns), 32u);
    CHECK_EQ(offsetof(hwbox_ingest_frame_v1_t, wall_ns), 40u);
    CHECK_EQ(offsetof(hwbox_ingest_frame_v1_t, presence_mask), 48u);
    CHECK_EQ(offsetof(hwbox_ingest_frame_v1_t, pkg_power_mw), 56u);
    CHECK_EQ(offsetof(hwbox_ingest_frame_v1_t, dram_power_mw), 60u);
    CHECK_EQ(offsetof(hwbox_ingest_frame_v1_t, psu_input_mw), 64u);
    CHECK_EQ(offsetof(hwbox_ingest_frame_v1_t, cpu_temp_max_mc), 68u);
    CHECK_EQ(offsetof(hwbox_ingest_frame_v1_t, tjmax_mc), 72u);
    CHECK_EQ(offsetof(hwbox_ingest_frame_v1_t, dimm_temp_max_mc), 76u);
    CHECK_EQ(offsetof(hwbox_ingest_frame_v1_t, vrm_temp_max_mc), 80u);
    CHECK_EQ(offsetof(hwbox_ingest_frame_v1_t, core_mhz_avg), 84u);
    CHECK_EQ(offsetof(hwbox_ingest_frame_v1_t, core_mhz_max), 88u);
    CHECK_EQ(offsetof(hwbox_ingest_frame_v1_t, vcore_mv), 92u);
    CHECK_EQ(offsetof(hwbox_ingest_frame_v1_t, uncore_mhz), 96u);
    CHECK_EQ(offsetof(hwbox_ingest_frame_v1_t, mem_mts), 100u);
    CHECK_EQ(offsetof(hwbox_ingest_frame_v1_t, cpu_busy_bp), 104u);
    CHECK_EQ(offsetof(hwbox_ingest_frame_v1_t, mem_used_bp), 106u);
    CHECK_EQ(offsetof(hwbox_ingest_frame_v1_t, throttle_flags), 108u);
    CHECK_EQ(offsetof(hwbox_ingest_frame_v1_t, edac_ce_total), 112u);
    CHECK_EQ(offsetof(hwbox_ingest_frame_v1_t, edac_ue_total), 120u);
    CHECK_EQ(offsetof(hwbox_ingest_frame_v1_t, pcie_aer_total), 128u);
    CHECK_EQ(offsetof(hwbox_ingest_frame_v1_t, irq_per_sec), 136u);
    CHECK_EQ(offsetof(hwbox_ingest_frame_v1_t, ppt_limit_mw), 144u);
    CHECK_EQ(offsetof(hwbox_ingest_frame_v1_t, marker_code), 148u);
    CHECK_EQ(offsetof(hwbox_ingest_frame_v1_t, reserved1), 150u);
    CHECK_EQ(offsetof(hwbox_ingest_frame_v1_t, marker_detail), 152u);
    CHECK_EQ(offsetof(hwbox_ingest_frame_v1_t, reserved2), 184u);
    CHECK_EQ(offsetof(hwbox_ingest_frame_v1_t, crc32), 252u);

    /* Marker code constants parity (0..=7, preserving existing 0..=6 values). */
    CHECK_EQ(HWBOX_MARKER_NONE, 0u);
    CHECK_EQ(HWBOX_MARKER_WATCH_START, 1u);
    CHECK_EQ(HWBOX_MARKER_SHUTDOWN_SIGNAL, 2u);
    CHECK_EQ(HWBOX_MARKER_PREPARE_FOR_SHUTDOWN, 3u);
    CHECK_EQ(HWBOX_MARKER_RUNTIME_FAULT, 4u);
    CHECK_EQ(HWBOX_MARKER_PROVIDER_SWITCH, 5u);
    CHECK_EQ(HWBOX_MARKER_CUSTOM, 6u);
    CHECK_EQ(HWBOX_MARKER_SERVICE_STOP, 7u);

    /* Construct deterministic canonical test frame matching Rust IngestFrameV1::encode(). */
    const char *boot_id = "11111111-2222-3333-4444-555555555555";
    hwbox_ingest_frame_v1_t frame;
    memset(&frame, 0, sizeof(frame));

    frame.magic[0] = HWBOX_FRAME_MAGIC_0;
    frame.magic[1] = HWBOX_FRAME_MAGIC_1;
    frame.magic[2] = HWBOX_FRAME_MAGIC_2;
    frame.magic[3] = HWBOX_FRAME_MAGIC_3;
    frame.version = HWBOX_FRAME_VERSION;
    frame.frame_type = HWBOX_FRAME_TYPE_TELEMETRY;
    frame.flags = 0u;
    frame.provider_kind = HWBOX_PROVIDER_NATIVE;
    frame.provider_state = HWBOX_PROVIDER_STATE_OK;
    frame.seq = UINT64_C(42);
    frame.boot_id_hash = hwbox_fnv1a_64((const uint8_t *)boot_id, strlen(boot_id));
    frame.mono_ns = UINT64_C(1000000000);
    frame.wall_ns = INT64_C(1700000000000000000);
    frame.presence_mask =
        HWBOX_PRESENCE_PKG_POWER |
        HWBOX_PRESENCE_CPU_TEMP |
        HWBOX_PRESENCE_TJMAX |
        HWBOX_PRESENCE_VCORE;
    frame.pkg_power_mw = UINT32_C(285500);
    frame.cpu_temp_max_mc = INT32_C(84250);
    frame.tjmax_mc = INT32_C(100000);
    frame.vcore_mv = UINT32_C(1180);

    frame.crc32 = ieee_crc32((const uint8_t *)&frame, 252u);

    /* Cross-language parity assertions (must match Rust hwbox_proto::ingest::IngestFrameV1). */
    CHECK_EQ(frame.boot_id_hash, UINT64_C(0x5ff56bf05c1d58f9));
    CHECK_EQ(frame.presence_mask, UINT64_C(0x0000000000000219));
    CHECK_EQ(frame.crc32, UINT32_C(0x1446ed07));

    /* Runtime verification of hwbox_udp_packet_v1_t size, constants, and all 8 field offsets. */
    CHECK_EQ(sizeof(hwbox_udp_packet_v1_t), 364u);
    CHECK_EQ(offsetof(hwbox_udp_packet_v1_t, magic), 0u);
    CHECK_EQ(offsetof(hwbox_udp_packet_v1_t, version), 4u);
    CHECK_EQ(offsetof(hwbox_udp_packet_v1_t, flags), 6u);
    CHECK_EQ(offsetof(hwbox_udp_packet_v1_t, hostname_len), 8u);
    CHECK_EQ(offsetof(hwbox_udp_packet_v1_t, reserved), 10u);
    CHECK_EQ(offsetof(hwbox_udp_packet_v1_t, hostname), 12u);
    CHECK_EQ(offsetof(hwbox_udp_packet_v1_t, hmac_sha256), 76u);
    CHECK_EQ(offsetof(hwbox_udp_packet_v1_t, frame), 108u);

    CHECK_EQ(HWBOX_UDP_PACKET_SIZE, 364u);
    CHECK_EQ(HWBOX_UDP_VERSION, 1u);
    CHECK_EQ(HWBOX_UDP_FLAG_HMAC_SHA256, 0x0001u);
    CHECK_EQ(HWBOX_UDP_MAX_HOSTNAME_LEN, 64u);
    CHECK_EQ(HWBOX_UDP_HMAC_LEN, 32u);
    CHECK_EQ(HWBOX_UDP_FRAME_LEN, 256u);

    /* Construct canonical hwbox_udp_packet_v1_t wrapping the canonical 256B frame. */
    const char *hostname = "node-sim-01";
    const size_t hostname_len = strlen(hostname);
    hwbox_udp_packet_v1_t pkt;
    memset(&pkt, 0, sizeof(pkt));

    pkt.magic[0] = HWBOX_UDP_MAGIC_0;
    pkt.magic[1] = HWBOX_UDP_MAGIC_1;
    pkt.magic[2] = HWBOX_UDP_MAGIC_2;
    pkt.magic[3] = HWBOX_UDP_MAGIC_3;
    pkt.version = HWBOX_UDP_VERSION;
    pkt.flags = 0u;
    pkt.hostname_len = (uint16_t)hostname_len;
    pkt.reserved = 0u;
    memcpy(pkt.hostname, hostname, hostname_len);
    memcpy(pkt.frame, &frame, sizeof(frame));

    const uint8_t *raw_pkt = (const uint8_t *)&pkt;
    CHECK_EQ(raw_pkt[0], (uint8_t)'H');
    CHECK_EQ(raw_pkt[1], (uint8_t)'W');
    CHECK_EQ(raw_pkt[2], (uint8_t)'B');
    CHECK_EQ(raw_pkt[3], (uint8_t)'U');
    CHECK_EQ(pkt.hostname_len, 11u);
    CHECK_EQ(memcmp(pkt.hostname, hostname, hostname_len), 0);
    CHECK_EQ(pkt.hostname[hostname_len], 0u);
    CHECK_EQ(memcmp(&raw_pkt[108], &frame, HWBOX_UDP_FRAME_LEN), 0);
    CHECK_EQ(raw_pkt[108], HWBOX_FRAME_MAGIC_0);
    CHECK_EQ(raw_pkt[109], HWBOX_FRAME_MAGIC_1);
    CHECK_EQ(raw_pkt[110], HWBOX_FRAME_MAGIC_2);
    CHECK_EQ(raw_pkt[111], HWBOX_FRAME_MAGIC_3);
    CHECK_EQ(ieee_crc32(&raw_pkt[108], 252u), UINT32_C(0x1446ed07));

    printf(
        "c_layout_check: OK (ingest_size=%zu, udp_size=%zu, boot_id_hash=0x%016" PRIx64
        ", presence_mask=0x%016" PRIx64 ", crc32=0x%08" PRIx32 ")\n",
        sizeof(hwbox_ingest_frame_v1_t),
        sizeof(hwbox_udp_packet_v1_t),
        frame.boot_id_hash,
        frame.presence_mask,
        frame.crc32
    );
    return 0;
}
