/*
 * examples/ingest_client_c.c - Pure C11 POSIX Channel B reference client for
 * `hwbox-ingest-v1` (256-byte Unix Datagram telemetry frames).
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Build:
 *   cc -std=c11 -Wall -Wextra -Werror examples/ingest_client_c.c -o /tmp/ingest_client_c
 *
 * Usage:
 *   /tmp/ingest_client_c --dry-run
 *   /tmp/ingest_client_c --socket /run/hwbox/ingest.sock
 */

#define _POSIX_C_SOURCE 200809L

#include "../schemas/ingest-v1.h"

#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#define HWBOX_DEFAULT_INGEST_SOCKET "/run/hwbox/ingest.sock"
#define HWBOX_FALLBACK_BOOT_ID      "11111111-2222-3333-4444-555555555555"

static uint32_t hwbox_ieee_crc32(const uint8_t *data, size_t len) {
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

static size_t read_boot_id(char *buf, size_t buf_len) {
    FILE *fp = fopen("/proc/sys/kernel/random/boot_id", "r");
    if (fp != NULL) {
        if (fgets(buf, (int)buf_len, fp) != NULL) {
            size_t n = strlen(buf);
            while (n > 0u && (buf[n - 1u] == '\n' || buf[n - 1u] == '\r' ||
                              buf[n - 1u] == ' ' || buf[n - 1u] == '\t')) {
                buf[--n] = '\0';
            }
            fclose(fp);
            if (n > 0u) {
                return n;
            }
        } else {
            fclose(fp);
        }
    }

    size_t fallback_len = strlen(HWBOX_FALLBACK_BOOT_ID);
    if (fallback_len >= buf_len) {
        fallback_len = buf_len - 1u;
    }
    memcpy(buf, HWBOX_FALLBACK_BOOT_ID, fallback_len);
    buf[fallback_len] = '\0';
    return fallback_len;
}

static uint64_t read_mono_ns(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) == 0 && ts.tv_sec >= 0 && ts.tv_nsec >= 0) {
        return (uint64_t)ts.tv_sec * UINT64_C(1000000000) + (uint64_t)ts.tv_nsec;
    }
    return UINT64_C(1000000000);
}

static int64_t read_wall_ns(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_REALTIME, &ts) == 0 && ts.tv_sec >= 0 && ts.tv_nsec >= 0) {
        return (int64_t)ts.tv_sec * INT64_C(1000000000) + (int64_t)ts.tv_nsec;
    }
    return INT64_C(1700000000000000000);
}

static void build_sample_frame(hwbox_ingest_frame_v1_t *frame) {
    char boot_id[128];
    size_t boot_id_len = read_boot_id(boot_id, sizeof(boot_id));

    memset(frame, 0, sizeof(*frame));
    frame->magic[0] = HWBOX_FRAME_MAGIC_0;
    frame->magic[1] = HWBOX_FRAME_MAGIC_1;
    frame->magic[2] = HWBOX_FRAME_MAGIC_2;
    frame->magic[3] = HWBOX_FRAME_MAGIC_3;
    frame->version = HWBOX_FRAME_VERSION;
    frame->frame_type = HWBOX_FRAME_TYPE_TELEMETRY;
    frame->flags = 0u;
    frame->provider_kind = HWBOX_PROVIDER_INGEST;
    frame->provider_state = HWBOX_PROVIDER_STATE_OK;
    frame->seq = UINT64_C(1);
    frame->boot_id_hash = hwbox_fnv1a_64((const uint8_t *)boot_id, boot_id_len);
    frame->mono_ns = read_mono_ns();
    frame->wall_ns = read_wall_ns();
    frame->presence_mask =
        HWBOX_PRESENCE_PKG_POWER |
        HWBOX_PRESENCE_CPU_TEMP |
        HWBOX_PRESENCE_TJMAX |
        HWBOX_PRESENCE_VCORE |
        HWBOX_PRESENCE_CORE_MHZ_MAX |
        HWBOX_PRESENCE_CPU_BUSY |
        HWBOX_PRESENCE_THROTTLE;
    frame->pkg_power_mw = UINT32_C(285500);
    frame->cpu_temp_max_mc = INT32_C(84250);
    frame->tjmax_mc = INT32_C(100000);
    frame->vcore_mv = UINT32_C(1180);
    frame->core_mhz_max = UINT32_C(4850);
    frame->cpu_busy_bp = UINT16_C(8750);
    frame->throttle_flags = UINT32_C(0);
    frame->crc32 = hwbox_ieee_crc32((const uint8_t *)frame, 252u);
}

int main(int argc, char **argv) {
    const char *socket_path = HWBOX_DEFAULT_INGEST_SOCKET;
    int dry_run = 0;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--dry-run") == 0) {
            dry_run = 1;
        } else if (strcmp(argv[i], "--socket") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "error: --socket requires a path argument\n");
                return 2;
            }
            socket_path = argv[++i];
        } else if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            printf("Usage: ingest_client_c [--dry-run] [--socket <PATH>]\n"
                   "Default socket: %s\n",
                   HWBOX_DEFAULT_INGEST_SOCKET);
            return 0;
        } else {
            fprintf(stderr, "error: unknown argument: %s\n", argv[i]);
            return 2;
        }
    }

    hwbox_ingest_frame_v1_t frame;
    build_sample_frame(&frame);

    if (dry_run) {
        printf("ingest_client_c: dry-run OK (size=%zu, presence_mask=0x%016" PRIx64
               ", crc32=0x%08" PRIx32 ")\n",
               sizeof(frame), frame.presence_mask, frame.crc32);
        return 0;
    }

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    size_t path_len = strlen(socket_path);
    if (path_len == 0u || path_len >= sizeof(addr.sun_path)) {
        fprintf(stderr, "error: socket path length out of bounds: %zu\n", path_len);
        return 2;
    }
    memcpy(addr.sun_path, socket_path, path_len + 1u);

    int fd = socket(AF_UNIX, SOCK_DGRAM, 0);
    if (fd < 0) {
        fprintf(stderr, "error: socket(AF_UNIX, SOCK_DGRAM) failed: %s\n", strerror(errno));
        return 1;
    }

    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) {
        fprintf(stderr, "error: fcntl(O_NONBLOCK) failed: %s\n", strerror(errno));
        close(fd);
        return 1;
    }

    ssize_t sent = sendto(
        fd,
        &frame,
        sizeof(frame),
        0,
        (const struct sockaddr *)&addr,
        (socklen_t)sizeof(addr)
    );
    if (sent < 0) {
        int err = errno;
        close(fd);
        if (err == EAGAIN || err == EWOULDBLOCK || err == ENOENT || err == ECONNREFUSED) {
            printf("ingest_client_c: socket unavailable or busy (%s: %s); frame dropped non-blocking (crc32=0x%08" PRIx32 ")\n",
                   socket_path, strerror(err), frame.crc32);
            return 0;
        }
        fprintf(stderr, "error: sendto(%s) failed: %s\n", socket_path, strerror(err));
        return 1;
    }

    close(fd);
    printf("ingest_client_c: sent %zd bytes to %s (presence_mask=0x%016" PRIx64
           ", crc32=0x%08" PRIx32 ")\n",
           sent, socket_path, frame.presence_mask, frame.crc32);
    return 0;
}
