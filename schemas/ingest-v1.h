/*
 * hwbox-ingest-v1.h - Canonical 256-byte little-endian binary telemetry frame.
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * All fields are naturally aligned with zero implicit padding and little-endian
 * byte order. Any missing metric MUST leave its corresponding bit in
 * `presence_mask` cleared (0) rather than reporting a fabricated zero.
 */

#ifndef HWBOX_INGEST_V1_H
#define HWBOX_INGEST_V1_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define HWBOX_FRAME_SIZE            256u
#define HWBOX_FRAME_MAGIC_0         0x48u /* 'H' */
#define HWBOX_FRAME_MAGIC_1         0x57u /* 'W' */
#define HWBOX_FRAME_MAGIC_2         0x42u /* 'B' */
#define HWBOX_FRAME_MAGIC_3         0x58u /* 'X' */
#define HWBOX_FRAME_VERSION         1u

/* frame_type values */
#define HWBOX_FRAME_TYPE_TELEMETRY   1u
#define HWBOX_FRAME_TYPE_MARKER      2u
#define HWBOX_FRAME_TYPE_FAULT_PULSE 3u

/* provider_kind values */
#define HWBOX_PROVIDER_UNKNOWN       0u
#define HWBOX_PROVIDER_INGEST        1u
#define HWBOX_PROVIDER_EXEC_JSON     2u
#define HWBOX_PROVIDER_TURBOSTAT     3u
#define HWBOX_PROVIDER_SENSORS       4u
#define HWBOX_PROVIDER_NATIVE        5u

/* provider_state values */
#define HWBOX_PROVIDER_STATE_OK       0u
#define HWBOX_PROVIDER_STATE_DEGRADED 1u
#define HWBOX_PROVIDER_STATE_FALLBACK 2u

/* presence_mask bits (uint64_t) */
#define HWBOX_PRESENCE_PKG_POWER     (UINT64_C(1) << 0)
#define HWBOX_PRESENCE_DRAM_POWER    (UINT64_C(1) << 1)
#define HWBOX_PRESENCE_PSU_INPUT     (UINT64_C(1) << 2)
#define HWBOX_PRESENCE_CPU_TEMP      (UINT64_C(1) << 3)
#define HWBOX_PRESENCE_TJMAX         (UINT64_C(1) << 4)
#define HWBOX_PRESENCE_DIMM_TEMP     (UINT64_C(1) << 5)
#define HWBOX_PRESENCE_VRM_TEMP      (UINT64_C(1) << 6)
#define HWBOX_PRESENCE_CORE_MHZ_AVG  (UINT64_C(1) << 7)
#define HWBOX_PRESENCE_CORE_MHZ_MAX  (UINT64_C(1) << 8)
#define HWBOX_PRESENCE_VCORE         (UINT64_C(1) << 9)
#define HWBOX_PRESENCE_UNCORE_MHZ    (UINT64_C(1) << 10)
#define HWBOX_PRESENCE_MEM_MTS       (UINT64_C(1) << 11)
#define HWBOX_PRESENCE_CPU_BUSY      (UINT64_C(1) << 12)
#define HWBOX_PRESENCE_MEM_USED      (UINT64_C(1) << 13)
#define HWBOX_PRESENCE_THROTTLE      (UINT64_C(1) << 14)
#define HWBOX_PRESENCE_EDAC_CE       (UINT64_C(1) << 15)
#define HWBOX_PRESENCE_EDAC_UE       (UINT64_C(1) << 16)
#define HWBOX_PRESENCE_PCIE_AER      (UINT64_C(1) << 17)
#define HWBOX_PRESENCE_IRQ           (UINT64_C(1) << 18)
#define HWBOX_PRESENCE_PPT_LIMIT     (UINT64_C(1) << 19)

/* throttle_flags bits (uint32_t) */
#define HWBOX_THROTTLE_PROCHOT              (UINT32_C(1) << 0)
#define HWBOX_THROTTLE_THERMAL              (UINT32_C(1) << 1)
#define HWBOX_THROTTLE_POWER_LIMIT          (UINT32_C(1) << 2)
#define HWBOX_THROTTLE_PSU_REDUNDANCY_LOST  (UINT32_C(1) << 3)
#define HWBOX_THROTTLE_VRM_ALERT            (UINT32_C(1) << 4)
#define HWBOX_THROTTLE_FAN_FAULT            (UINT32_C(1) << 5)

/* marker_code values */
#define HWBOX_MARKER_NONE                 0u
#define HWBOX_MARKER_WATCH_START          1u
#define HWBOX_MARKER_SHUTDOWN_SIGNAL      2u
#define HWBOX_MARKER_PREPARE_FOR_SHUTDOWN 3u
#define HWBOX_MARKER_RUNTIME_FAULT        4u
#define HWBOX_MARKER_PROVIDER_SWITCH      5u
#define HWBOX_MARKER_CUSTOM               6u
#define HWBOX_MARKER_SERVICE_STOP         7u

/* FNV-1a 64-bit parameters for boot_id_hash */
#define HWBOX_FNV1A_64_OFFSET_BASIS UINT64_C(0xcbf29ce484222325)
#define HWBOX_FNV1A_64_PRIME        UINT64_C(0x100000001b3)

typedef struct hwbox_ingest_frame_v1 {
    uint8_t  magic[4];         /*   0..  4 */
    uint16_t version;          /*   4..  6 */
    uint16_t frame_type;       /*   6..  8 */
    uint32_t flags;            /*   8.. 12 */
    uint8_t  provider_kind;    /*  12.. 13 */
    uint8_t  provider_state;   /*  13.. 14 */
    uint8_t  reserved0[2];     /*  14.. 16 */
    uint64_t seq;              /*  16.. 24 */
    uint64_t boot_id_hash;     /*  24.. 32 */
    uint64_t mono_ns;          /*  32.. 40 */
    int64_t  wall_ns;          /*  40.. 48 */
    uint64_t presence_mask;    /*  48.. 56 */
    uint32_t pkg_power_mw;     /*  56.. 60 */
    uint32_t dram_power_mw;    /*  60.. 64 */
    uint32_t psu_input_mw;     /*  64.. 68 */
    int32_t  cpu_temp_max_mc;  /*  68.. 72 */
    int32_t  tjmax_mc;         /*  72.. 76 */
    int32_t  dimm_temp_max_mc; /*  76.. 80 */
    int32_t  vrm_temp_max_mc;  /*  80.. 84 */
    uint32_t core_mhz_avg;     /*  84.. 88 */
    uint32_t core_mhz_max;     /*  88.. 92 */
    uint32_t vcore_mv;         /*  92.. 96 */
    uint32_t uncore_mhz;       /*  96..100 */
    uint32_t mem_mts;          /* 100..104 */
    uint16_t cpu_busy_bp;      /* 104..106 */
    uint16_t mem_used_bp;      /* 106..108 */
    uint32_t throttle_flags;   /* 108..112 */
    uint64_t edac_ce_total;    /* 112..120 */
    uint64_t edac_ue_total;    /* 120..128 */
    uint64_t pcie_aer_total;   /* 128..136 */
    uint64_t irq_per_sec;      /* 136..144 */
    uint32_t ppt_limit_mw;     /* 144..148 */
    uint16_t marker_code;      /* 148..150 */
    uint8_t  reserved1[2];     /* 150..152 */
    uint8_t  marker_detail[32];/* 152..184 */
    uint8_t  reserved2[68];    /* 184..252 */
    uint32_t crc32;            /* 252..256 */
} hwbox_ingest_frame_v1_t;

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(hwbox_ingest_frame_v1_t) == 256, "hwbox_ingest_frame_v1_t must be 256 bytes");
_Static_assert(offsetof(hwbox_ingest_frame_v1_t, magic) == 0, "magic offset");
_Static_assert(offsetof(hwbox_ingest_frame_v1_t, version) == 4, "version offset");
_Static_assert(offsetof(hwbox_ingest_frame_v1_t, frame_type) == 6, "frame_type offset");
_Static_assert(offsetof(hwbox_ingest_frame_v1_t, flags) == 8, "flags offset");
_Static_assert(offsetof(hwbox_ingest_frame_v1_t, provider_kind) == 12, "provider_kind offset");
_Static_assert(offsetof(hwbox_ingest_frame_v1_t, provider_state) == 13, "provider_state offset");
_Static_assert(offsetof(hwbox_ingest_frame_v1_t, reserved0) == 14, "reserved0 offset");
_Static_assert(offsetof(hwbox_ingest_frame_v1_t, seq) == 16, "seq offset");
_Static_assert(offsetof(hwbox_ingest_frame_v1_t, boot_id_hash) == 24, "boot_id_hash offset");
_Static_assert(offsetof(hwbox_ingest_frame_v1_t, mono_ns) == 32, "mono_ns offset");
_Static_assert(offsetof(hwbox_ingest_frame_v1_t, wall_ns) == 40, "wall_ns offset");
_Static_assert(offsetof(hwbox_ingest_frame_v1_t, presence_mask) == 48, "presence_mask offset");
_Static_assert(offsetof(hwbox_ingest_frame_v1_t, pkg_power_mw) == 56, "pkg_power_mw offset");
_Static_assert(offsetof(hwbox_ingest_frame_v1_t, dram_power_mw) == 60, "dram_power_mw offset");
_Static_assert(offsetof(hwbox_ingest_frame_v1_t, psu_input_mw) == 64, "psu_input_mw offset");
_Static_assert(offsetof(hwbox_ingest_frame_v1_t, cpu_temp_max_mc) == 68, "cpu_temp_max_mc offset");
_Static_assert(offsetof(hwbox_ingest_frame_v1_t, tjmax_mc) == 72, "tjmax_mc offset");
_Static_assert(offsetof(hwbox_ingest_frame_v1_t, dimm_temp_max_mc) == 76, "dimm_temp_max_mc offset");
_Static_assert(offsetof(hwbox_ingest_frame_v1_t, vrm_temp_max_mc) == 80, "vrm_temp_max_mc offset");
_Static_assert(offsetof(hwbox_ingest_frame_v1_t, core_mhz_avg) == 84, "core_mhz_avg offset");
_Static_assert(offsetof(hwbox_ingest_frame_v1_t, core_mhz_max) == 88, "core_mhz_max offset");
_Static_assert(offsetof(hwbox_ingest_frame_v1_t, vcore_mv) == 92, "vcore_mv offset");
_Static_assert(offsetof(hwbox_ingest_frame_v1_t, uncore_mhz) == 96, "uncore_mhz offset");
_Static_assert(offsetof(hwbox_ingest_frame_v1_t, mem_mts) == 100, "mem_mts offset");
_Static_assert(offsetof(hwbox_ingest_frame_v1_t, cpu_busy_bp) == 104, "cpu_busy_bp offset");
_Static_assert(offsetof(hwbox_ingest_frame_v1_t, mem_used_bp) == 106, "mem_used_bp offset");
_Static_assert(offsetof(hwbox_ingest_frame_v1_t, throttle_flags) == 108, "throttle_flags offset");
_Static_assert(offsetof(hwbox_ingest_frame_v1_t, edac_ce_total) == 112, "edac_ce_total offset");
_Static_assert(offsetof(hwbox_ingest_frame_v1_t, edac_ue_total) == 120, "edac_ue_total offset");
_Static_assert(offsetof(hwbox_ingest_frame_v1_t, pcie_aer_total) == 128, "pcie_aer_total offset");
_Static_assert(offsetof(hwbox_ingest_frame_v1_t, irq_per_sec) == 136, "irq_per_sec offset");
_Static_assert(offsetof(hwbox_ingest_frame_v1_t, ppt_limit_mw) == 144, "ppt_limit_mw offset");
_Static_assert(offsetof(hwbox_ingest_frame_v1_t, marker_code) == 148, "marker_code offset");
_Static_assert(offsetof(hwbox_ingest_frame_v1_t, reserved1) == 150, "reserved1 offset");
_Static_assert(offsetof(hwbox_ingest_frame_v1_t, marker_detail) == 152, "marker_detail offset");
_Static_assert(offsetof(hwbox_ingest_frame_v1_t, reserved2) == 184, "reserved2 offset");
_Static_assert(offsetof(hwbox_ingest_frame_v1_t, crc32) == 252, "crc32 offset");
#elif defined(__cplusplus) && __cplusplus >= 201103L
static_assert(sizeof(hwbox_ingest_frame_v1_t) == 256, "hwbox_ingest_frame_v1_t must be 256 bytes");
#else
typedef char hwbox_ingest_frame_v1_size_check[(sizeof(hwbox_ingest_frame_v1_t) == 256) ? 1 : -1];
#endif

static inline uint64_t hwbox_fnv1a_64(const uint8_t *data, size_t len) {
    uint64_t h = HWBOX_FNV1A_64_OFFSET_BASIS;
    for (size_t i = 0; i < len; ++i) {
        h ^= (uint64_t)data[i];
        h *= HWBOX_FNV1A_64_PRIME;
    }
    return h;
}

#ifdef __cplusplus
}
#endif

#endif /* HWBOX_INGEST_V1_H */
