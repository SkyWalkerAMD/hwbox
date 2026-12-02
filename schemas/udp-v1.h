/*
 * schemas/udp-v1.h - Stable C11 wire layout definition for `hwbox-udp-v1`
 *
 * Fixed 364-byte little-endian remote UDP blackbox mirroring datagram carrying
 * a validated ASCII hostname, optional HMAC-SHA256 authentication tag, and a
 * full 256-byte `hwbox_ingest_frame_v1_t` payload.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef HWBOX_UDP_V1_H
#define HWBOX_UDP_V1_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define HWBOX_UDP_PACKET_SIZE       364u
#define HWBOX_UDP_MAGIC_0           ((uint8_t)'H')
#define HWBOX_UDP_MAGIC_1           ((uint8_t)'W')
#define HWBOX_UDP_MAGIC_2           ((uint8_t)'B')
#define HWBOX_UDP_MAGIC_3           ((uint8_t)'U')
#define HWBOX_UDP_VERSION           1u
#define HWBOX_UDP_FLAG_HMAC_SHA256  0x0001u
#define HWBOX_UDP_MAX_HOSTNAME_LEN  64u
#define HWBOX_UDP_HMAC_LEN          32u
#define HWBOX_UDP_FRAME_LEN         256u

typedef struct hwbox_udp_packet_v1 {
    uint8_t  magic[4];         /*   0..  4 : "HWBU" */
    uint16_t version;          /*   4..  6 : 1 (little-endian) */
    uint16_t flags;            /*   6..  8 : bit0 = HWBOX_UDP_FLAG_HMAC_SHA256 */
    uint16_t hostname_len;     /*   8.. 10 : 1..=64 */
    uint16_t reserved;         /*  10.. 12 : must be 0 */
    uint8_t  hostname[64];     /*  12.. 76 : zero-padded ASCII [A-Za-z0-9._-] */
    uint8_t  hmac_sha256[32];  /*  76..108 : HMAC-SHA256(psk, [0..76] || [108..364]) or zeros */
    uint8_t  frame[256];       /* 108..364 : raw 256-byte hwbox_ingest_frame_v1_t (HWBX + CRC32) */
} hwbox_udp_packet_v1_t;

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(hwbox_udp_packet_v1_t) == 364u, "hwbox_udp_packet_v1_t must be exactly 364 bytes");
_Static_assert(offsetof(hwbox_udp_packet_v1_t, magic) == 0u, "offset magic");
_Static_assert(offsetof(hwbox_udp_packet_v1_t, version) == 4u, "offset version");
_Static_assert(offsetof(hwbox_udp_packet_v1_t, flags) == 6u, "offset flags");
_Static_assert(offsetof(hwbox_udp_packet_v1_t, hostname_len) == 8u, "offset hostname_len");
_Static_assert(offsetof(hwbox_udp_packet_v1_t, reserved) == 10u, "offset reserved");
_Static_assert(offsetof(hwbox_udp_packet_v1_t, hostname) == 12u, "offset hostname");
_Static_assert(offsetof(hwbox_udp_packet_v1_t, hmac_sha256) == 76u, "offset hmac_sha256");
_Static_assert(offsetof(hwbox_udp_packet_v1_t, frame) == 108u, "offset frame");
#elif defined(__cplusplus) && __cplusplus >= 201103L
static_assert(sizeof(hwbox_udp_packet_v1_t) == 364u, "hwbox_udp_packet_v1_t must be exactly 364 bytes");
#else
typedef char hwbox_udp_packet_v1_size_check[(sizeof(hwbox_udp_packet_v1_t) == 364u) ? 1 : -1];
#endif

#ifdef __cplusplus
}
#endif

#endif /* HWBOX_UDP_V1_H */
