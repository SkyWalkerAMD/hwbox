#!/usr/bin/env bash
set -euo pipefail

# Cross-distro container smoke test for hwbox RPM/DEB packages.
# Usage: tests/distro_smoke.sh <package-path (.rpm|.deb)> [expected-version]

if [ "$#" -lt 1 ] || [ "$#" -gt 2 ]; then
    echo "Usage: $0 <package-path (.rpm|.deb)> [expected-version]" >&2
    exit 2
fi

PKG="$1"
EXPECTED_VERSION="${2:-0.8.0}"

if [ ! -f "$PKG" ]; then
    echo "error: package file not found: $PKG" >&2
    exit 1
fi

case "$PKG" in
    *.rpm)
        PKG_TYPE="rpm"
        ;;
    *.deb)
        PKG_TYPE="deb"
        ;;
    *)
        echo "error: unsupported package extension (expected .rpm or .deb): $PKG" >&2
        exit 1
        ;;
esac

TMP_STATE=""
SMOKE_GRAB=""
cleanup() {
    if [ -n "${SMOKE_GRAB:-}" ]; then
        rm -f "${SMOKE_GRAB}"
    fi
    if [ -n "${TMP_STATE:-}" ] && [ -d "${TMP_STATE}" ]; then
        rm -rf "${TMP_STATE}"
    fi
}
trap cleanup EXIT

echo "[smoke] Installing ${PKG_TYPE} package: ${PKG}"
if [ "$PKG_TYPE" = "rpm" ]; then
    rpm -ivh "$PKG"
else
    dpkg -i "$PKG"
fi

echo "[smoke] Verifying binary version (expected: hwbox ${EXPECTED_VERSION})"
ACTUAL_VERSION="$(/usr/bin/hwbox --version)"
if [ "$ACTUAL_VERSION" != "hwbox ${EXPECTED_VERSION}" ]; then
    echo "error: unexpected version output: got '${ACTUAL_VERSION}', expected 'hwbox ${EXPECTED_VERSION}'" >&2
    exit 1
fi

echo "[smoke] Verifying installed directories, example configs, and systemd units"
if [ ! -d /etc/hwbox/providers.d ]; then
    echo "error: /etc/hwbox/providers.d directory missing" >&2
    exit 1
fi
PROV_MODE="$(stat -c '%a' /etc/hwbox/providers.d)"
if [ "$PROV_MODE" != "755" ]; then
    echo "error: /etc/hwbox/providers.d mode is ${PROV_MODE}, expected 755" >&2
    exit 1
fi

for cfg_file in \
    /etc/hwbox/hwbox.toml.example \
    /etc/hwbox/providers.d/90-custom-json.toml.example; do
    if [ ! -f "$cfg_file" ]; then
        echo "error: missing example config file: $cfg_file" >&2
        exit 1
    fi
done

for unit in \
    hwbox-collect.service \
    hwbox-watch.service \
    hwbox-receiver.service; do
    if [ ! -f "/usr/lib/systemd/system/${unit}" ] && [ ! -f "/lib/systemd/system/${unit}" ]; then
        echo "error: missing systemd unit file: ${unit}" >&2
        exit 1
    fi
done

for tpl_file in \
    /usr/share/hwbox/systemd/hwbox-watch.hardening.conf \
    /usr/share/hwbox/systemd/hwbox-watch.el7.conf \
    /usr/share/hwbox/systemd/hwbox-collect.hardening.conf \
    /usr/share/hwbox/systemd/hwbox-receiver.hardening.conf \
    /usr/share/hwbox/systemd/hwbox-receiver.el7.conf \
    /usr/lib/systemd/system-preset/85-hwbox.preset; do
    if [ ! -f "$tpl_file" ]; then
        echo "error: missing systemd hardening/preset file: $tpl_file" >&2
        exit 1
    fi
done

echo "[smoke] Running offline check/grab/doctor/collect/analyze/triage/api checks in temporary state dir"
TMP_STATE="$(mktemp -d /tmp/hwbox-smoke.XXXXXX)"
SMOKE_GRAB="${TMP_STATE}/smoke-grab.tar.gz"

CHECK_STDOUT="${TMP_STATE}/check.out"
CHECK_STDERR="${TMP_STATE}/check.err"
/usr/bin/hwbox check --json --state-dir "${TMP_STATE}" >"${CHECK_STDOUT}" 2>"${CHECK_STDERR}"

if [ -s "${CHECK_STDERR}" ]; then
    echo "error: hwbox check --json wrote non-empty stderr:" >&2
    cat "${CHECK_STDERR}" >&2
    exit 1
fi

CHECK_LINES="$(wc -l < "${CHECK_STDOUT}" | tr -d '[:space:]')"
if [ "${CHECK_LINES}" != "1" ]; then
    echo "error: hwbox check --json stdout expected 1 line, got ${CHECK_LINES}" >&2
    cat "${CHECK_STDOUT}" >&2
    exit 1
fi

if ! grep -Fq '"schema_version":1' "${CHECK_STDOUT}"; then
    echo "error: hwbox check --json stdout missing '\"schema_version\":1':" >&2
    cat "${CHECK_STDOUT}" >&2
    exit 1
fi

if ! grep -Fq "\"hwbox_version\":\"${EXPECTED_VERSION}\"" "${CHECK_STDOUT}"; then
    echo "error: hwbox check --json stdout missing '\"hwbox_version\":\"${EXPECTED_VERSION}\"':" >&2
    cat "${CHECK_STDOUT}" >&2
    exit 1
fi

rm -f "${SMOKE_GRAB}"
/usr/bin/hwbox grab --no-collect --quiet --state-dir "${TMP_STATE}" -o "${SMOKE_GRAB}"

if [ ! -f "${SMOKE_GRAB}" ]; then
    echo "error: hwbox grab did not create archive: ${SMOKE_GRAB}" >&2
    exit 1
fi

GRAB_LIST="${TMP_STATE}/grab-list.txt"
tar -tzf "${SMOKE_GRAB}" >"${GRAB_LIST}"

if ! grep -Fq 'GRAB_SUMMARY.txt' "${GRAB_LIST}"; then
    echo "error: hwbox grab archive missing GRAB_SUMMARY.txt:" >&2
    cat "${GRAB_LIST}" >&2
    exit 1
fi

if ! grep -Fq 'manifest.json' "${GRAB_LIST}"; then
    echo "error: hwbox grab archive missing manifest.json:" >&2
    cat "${GRAB_LIST}" >&2
    exit 1
fi

if grep -Fq '.tar.gz' "${GRAB_LIST}"; then
    echo "error: hwbox grab archive unexpectedly contains nested .tar.gz:" >&2
    cat "${GRAB_LIST}" >&2
    exit 1
fi

rm -f "${SMOKE_GRAB}"

/usr/bin/hwbox doctor --state-dir "${TMP_STATE}" >/dev/null
/usr/bin/hwbox collect --force --state-dir "${TMP_STATE}" >/dev/null
/usr/bin/hwbox analyze latest --state-dir "${TMP_STATE}" >/dev/null
/usr/bin/hwbox triage --help >/dev/null

API_STDOUT="${TMP_STATE}/api-status.out"
API_STDERR="${TMP_STATE}/api-status.err"
/usr/bin/hwbox api status --api 1 --state-dir "${TMP_STATE}" >"${API_STDOUT}" 2>"${API_STDERR}"

if [ -s "${API_STDERR}" ]; then
    echo "error: hwbox api status wrote non-empty stderr:" >&2
    cat "${API_STDERR}" >&2
    exit 1
fi

LINE_COUNT="$(wc -l < "${API_STDOUT}" | tr -d '[:space:]')"
if [ "$LINE_COUNT" != "1" ]; then
    echo "error: hwbox api status stdout expected 1 line, got ${LINE_COUNT}" >&2
    cat "${API_STDOUT}" >&2
    exit 1
fi

if ! grep -Fq '"ok":true' "${API_STDOUT}"; then
    echo "error: hwbox api status stdout missing '\"ok\":true':" >&2
    cat "${API_STDOUT}" >&2
    exit 1
fi

DIAG_STDOUT="${TMP_STATE}/api-diagnostics.out"
DIAG_STDERR="${TMP_STATE}/api-diagnostics.err"
/usr/bin/hwbox api diagnostics --api 1 --state-dir "${TMP_STATE}" >"${DIAG_STDOUT}" 2>"${DIAG_STDERR}"

if [ -s "${DIAG_STDERR}" ]; then
    echo "error: hwbox api diagnostics wrote non-empty stderr:" >&2
    cat "${DIAG_STDERR}" >&2
    exit 1
fi

DIAG_LINES="$(wc -l < "${DIAG_STDOUT}" | tr -d '[:space:]')"
if [ "${DIAG_LINES}" != "1" ]; then
    echo "error: hwbox api diagnostics stdout expected 1 line, got ${DIAG_LINES}" >&2
    cat "${DIAG_STDOUT}" >&2
    exit 1
fi

if ! grep -Fq '"ok":true' "${DIAG_STDOUT}"; then
    echo "error: hwbox api diagnostics stdout missing '\"ok\":true':" >&2
    cat "${DIAG_STDOUT}" >&2
    exit 1
fi

if ! grep -Fq '"schema_version":"diagnostics-v1"' "${DIAG_STDOUT}"; then
    echo "error: hwbox api diagnostics stdout missing '\"schema_version\":\"diagnostics-v1\"':" >&2
    cat "${DIAG_STDOUT}" >&2
    exit 1
fi

echo "[smoke] Verifying idempotent in-place upgrade / reinstall"
if [ "$PKG_TYPE" = "rpm" ]; then
    rpm -Uvh --replacepkgs "$PKG"
else
    dpkg -i "$PKG"
fi

REINSTALLED_VERSION="$(/usr/bin/hwbox --version)"
if [ "$REINSTALLED_VERSION" != "hwbox ${EXPECTED_VERSION}" ]; then
    echo "error: unexpected version after reinstall: '${REINSTALLED_VERSION}'" >&2
    exit 1
fi

echo "[smoke] Verifying clean uninstall"
if [ "$PKG_TYPE" = "rpm" ]; then
    rpm -e hwbox
else
    dpkg -r hwbox
fi

if [ -e /usr/bin/hwbox ]; then
    echo "error: /usr/bin/hwbox still exists after uninstall" >&2
    exit 1
fi

for dropin in \
    /etc/systemd/system/hwbox-watch.service.d/10-hwbox-hardening.conf \
    /etc/systemd/system/hwbox-collect.service.d/10-hwbox-hardening.conf \
    /etc/systemd/system/hwbox-receiver.service.d/10-hwbox-hardening.conf; do
    if [ -e "$dropin" ]; then
        echo "error: managed drop-in still exists after uninstall: $dropin" >&2
        exit 1
    fi
done

echo "[smoke] PASS (${PKG_TYPE}, hwbox ${EXPECTED_VERSION})"
