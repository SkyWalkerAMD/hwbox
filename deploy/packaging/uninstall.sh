#!/usr/bin/env bash
set -euo pipefail

PREFIX="/usr"
SYSCONFDIR="/etc/hwbox"
STATEDIR="/var/lib/hwbox"
RUNDIR="/run/hwbox"
UNITDIR="/etc/systemd/system"
PRESETDIR="/usr/lib/systemd/system-preset"
PURGE=0

usage() {
    cat <<'EOF'
Usage: uninstall.sh [OPTIONS]

Remove hwbox binary and systemd units. State and config are preserved unless --purge is passed.

Options:
  --prefix DIR     Installation prefix for binary (default: /usr)
  --purge          Also remove /etc/hwbox, /var/lib/hwbox, and /run/hwbox
  -h, --help       Show this help text
EOF
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --prefix)
            if [ "$#" -lt 2 ]; then
                echo "error: --prefix requires a directory argument" >&2
                exit 1
            fi
            PREFIX="$2"
            shift 2
            ;;
        --purge)
            PURGE=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "error: unknown option: $1" >&2
            usage >&2
            exit 1
            ;;
    esac
done

if [ "$(id -u)" -ne 0 ]; then
    echo "error: uninstall.sh must be run as root" >&2
    exit 1
fi

if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
    systemctl stop hwbox-watch.service >/dev/null 2>&1 || true
    systemctl disable hwbox-watch.service >/dev/null 2>&1 || true
    systemctl stop hwbox-receiver.service >/dev/null 2>&1 || true
    systemctl disable hwbox-receiver.service >/dev/null 2>&1 || true
    systemctl disable hwbox-collect.service >/dev/null 2>&1 || true
fi

rm -f "${UNITDIR}/hwbox-watch.service" "${UNITDIR}/hwbox-receiver.service" "${UNITDIR}/hwbox-collect.service"
rm -f \
    "${UNITDIR}/hwbox-watch.service.d/10-hwbox-hardening.conf" \
    "${UNITDIR}/hwbox-collect.service.d/10-hwbox-hardening.conf" \
    "${UNITDIR}/hwbox-receiver.service.d/10-hwbox-hardening.conf"
rmdir "${UNITDIR}/hwbox-watch.service.d" 2>/dev/null || true
rmdir "${UNITDIR}/hwbox-collect.service.d" 2>/dev/null || true
rmdir "${UNITDIR}/hwbox-receiver.service.d" 2>/dev/null || true
rm -f /etc/systemd/journald.conf.d/60-hwbox-persistent.conf
rmdir /etc/systemd/journald.conf.d 2>/dev/null || true

SYSTEMD_TPL_DIR="${PREFIX}/share/hwbox/systemd"
rm -f \
    "${SYSTEMD_TPL_DIR}/hwbox-watch.hardening.conf" \
    "${SYSTEMD_TPL_DIR}/hwbox-watch.el7.conf" \
    "${SYSTEMD_TPL_DIR}/hwbox-collect.hardening.conf" \
    "${SYSTEMD_TPL_DIR}/hwbox-receiver.hardening.conf" \
    "${SYSTEMD_TPL_DIR}/hwbox-receiver.el7.conf" \
    "${SYSTEMD_TPL_DIR}/60-hwbox-persistent.conf"
rmdir "${SYSTEMD_TPL_DIR}" 2>/dev/null || true
rmdir "${PREFIX}/share/hwbox" 2>/dev/null || true
rm -f "${PRESETDIR}/85-hwbox.preset"

rm -f "${PREFIX}/bin/hwbox"

if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
    systemctl daemon-reload >/dev/null 2>&1 || true
fi

if [ "${PURGE}" -eq 1 ]; then
    rm -rf "${SYSCONFDIR}" "${STATEDIR}" "${RUNDIR}"
    echo "hwbox uninstalled and purged (${SYSCONFDIR}, ${STATEDIR}, ${RUNDIR} removed)"
else
    echo "hwbox uninstalled (preserved ${SYSCONFDIR} and ${STATEDIR}; pass --purge to remove)"
fi
