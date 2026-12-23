#!/usr/bin/env bash
set -euo pipefail

# Cross-distro container smoke test for hwbox RPM/DEB packages.
# Usage: tests/distro_smoke.sh <package-path (.rpm|.deb)> [expected-version]

if [ "$#" -lt 1 ] || [ "$#" -gt 2 ]; then
    echo "Usage: $0 <package-path (.rpm|.deb)> [expected-version]" >&2
    exit 2
fi

PKG="$1"
EXPECTED_VERSION="${2:-0.9.1}"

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
SMOKE_ZIP=""
JOURNAL_SENTINEL="/var/log/journal/.hwbox-smoke-keep"
JOURNAL_SENTINEL_CREATED=0
cleanup() {
    if [ "${JOURNAL_SENTINEL_CREATED}" -eq 1 ]; then
        rm -f "${JOURNAL_SENTINEL}"
    fi
    if [ -n "${SMOKE_GRAB:-}" ]; then
        rm -f "${SMOKE_GRAB}"
    fi
    if [ -n "${SMOKE_ZIP:-}" ]; then
        rm -f "${SMOKE_ZIP}"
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
    /usr/share/hwbox/systemd/60-hwbox-persistent.conf \
    /usr/lib/systemd/system-preset/85-hwbox.preset; do
    if [ ! -f "$tpl_file" ]; then
        echo "error: missing systemd hardening/preset file: $tpl_file" >&2
        exit 1
    fi
done

JOURNALD_DROPIN="/etc/systemd/journald.conf.d/60-hwbox-persistent.conf"
if [ ! -f "${JOURNALD_DROPIN}" ]; then
    echo "error: missing journald persistence drop-in: ${JOURNALD_DROPIN}" >&2
    exit 1
fi
if [ ! -d /var/log/journal ]; then
    echo "error: missing persistent journal directory: /var/log/journal" >&2
    exit 1
fi
for jline in "Storage=persistent" "SystemMaxUse=500M"; do
    if ! grep -Fq "${jline}" "${JOURNALD_DROPIN}"; then
        echo "error: ${JOURNALD_DROPIN} missing '${jline}'" >&2
        exit 1
    fi
done

echo "[smoke] Verifying compact --help and full --help-all"
TMP_STATE="$(mktemp -d /tmp/hwbox-smoke.XXXXXX)"
SMOKE_GRAB="${TMP_STATE}/smoke-grab.tar.gz"
SMOKE_ZIP="${TMP_STATE}/smoke-grab.zip"

HELP_OUT="${TMP_STATE}/help.out"
/usr/bin/hwbox --help >"${HELP_OUT}"
HELP_LINES="$(wc -l < "${HELP_OUT}" | tr -d '[:space:]')"
if [ "${HELP_LINES}" -gt 30 ]; then
    echo "error: hwbox --help exceeded 30 lines (got ${HELP_LINES}):" >&2
    cat "${HELP_OUT}" >&2
    exit 1
fi
for token in grab check menu --help-all; do
    if ! grep -Fq -- "${token}" "${HELP_OUT}"; then
        echo "error: hwbox --help missing '${token}':" >&2
        cat "${HELP_OUT}" >&2
        exit 1
    fi
done

HELP_ALL_OUT="${TMP_STATE}/help-all.out"
/usr/bin/hwbox --help-all >"${HELP_ALL_OUT}"
for token in triage api receiver watch; do
    if ! grep -Fq -- "${token}" "${HELP_ALL_OUT}"; then
        echo "error: hwbox --help-all missing '${token}':" >&2
        cat "${HELP_ALL_OUT}" >&2
        exit 1
    fi
done

echo "[smoke] Running offline check/grab/pack(zip)/doctor/collect/analyze/triage/api checks in temporary state dir"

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

for req_entry in GRAB_SUMMARY.txt manifest.json DIAGNOSIS.md telemetry_tail.csv REPORT.html; do
    req_re="$(printf '%s' "${req_entry}" | sed 's/\./\\./g')"
    if ! grep -Eq "^([^/]+/)?${req_re}$" "${GRAB_LIST}"; then
        echo "error: hwbox grab archive missing top-level ${req_entry}:" >&2
        cat "${GRAB_LIST}" >&2
        exit 1
    fi
done

if grep -Fq '.tar.gz' "${GRAB_LIST}"; then
    echo "error: hwbox grab archive unexpectedly contains nested .tar.gz:" >&2
    cat "${GRAB_LIST}" >&2
    exit 1
fi

rm -f "${SMOKE_GRAB}"

rm -f "${SMOKE_ZIP}"
/usr/bin/hwbox pack --fast --format zip --yes --no-collect --state-dir "${TMP_STATE}" -o "${SMOKE_ZIP}" >/dev/null
if [ ! -f "${SMOKE_ZIP}" ]; then
    echo "error: hwbox pack --format zip did not create archive: ${SMOKE_ZIP}" >&2
    exit 1
fi
ZIP_MAGIC="$(od -An -tx1 -N4 "${SMOKE_ZIP}" | tr -d '[:space:]')"
if [ "${ZIP_MAGIC}" != "504b0304" ]; then
    echo "error: ${SMOKE_ZIP} has invalid ZIP magic bytes: got '${ZIP_MAGIC}', expected '504b0304'" >&2
    exit 1
fi
if command -v python3 >/dev/null 2>&1; then
    python3 - "${SMOKE_ZIP}" <<'PYEOF'
import sys, zipfile
path = sys.argv[1]
with zipfile.ZipFile(path, "r") as zf:
    bad = zf.testzip()
    if bad is not None:
        sys.stderr.write(f"error: corrupted ZIP member in {path}: {bad}\n")
        sys.exit(1)
    names = zf.namelist()
    for req in ("GRAB_SUMMARY.txt", "manifest.json", "DIAGNOSIS.md", "telemetry_tail.csv", "REPORT.html"):
        if not any(n == req or (n.count("/") == 1 and n.endswith("/" + req)) for n in names):
            sys.stderr.write(f"error: ZIP missing top-level {req}: {names}\n")
            sys.exit(1)
    nested = [n for n in names if n.lower().endswith((".tar.gz", ".tgz", ".zip"))]
    if nested:
        sys.stderr.write(f"error: ZIP contains nested archive(s): {nested}\n")
        sys.exit(1)
PYEOF
elif command -v unzip >/dev/null 2>&1; then
    ZIP_LIST="${TMP_STATE}/zip-list.txt"
    unzip -l "${SMOKE_ZIP}" >"${ZIP_LIST}"
    for req_entry in GRAB_SUMMARY.txt manifest.json DIAGNOSIS.md telemetry_tail.csv REPORT.html; do
        if ! awk -v target="${req_entry}" '$1 ~ /^[0-9]+$/ { p = $NF; sub(/^\.\//, "", p); n = split(p, a, "/"); if ((n == 1 && a[1] == target) || (n == 2 && a[2] == target)) found = 1 } END { exit(found ? 0 : 1) }' "${ZIP_LIST}"; then
            echo "error: hwbox pack ZIP missing top-level ${req_entry}:" >&2
            cat "${ZIP_LIST}" >&2
            exit 1
        fi
    done
    if awk '$1 ~ /^[0-9]+$/ && tolower($0) ~ /\.(tar\.gz|tgz|zip)[[:space:]]*$/ { found = 1 } END { exit(found ? 0 : 1) }' "${ZIP_LIST}"; then
        echo "error: hwbox pack ZIP unexpectedly contains nested archive:" >&2
        cat "${ZIP_LIST}" >&2
        exit 1
    fi
else
    echo "[smoke] warning: neither python3 nor unzip installed; skipping ZIP member inspection" >&2
fi
rm -f "${SMOKE_ZIP}"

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

API_GRAB_ZIP="${TMP_STATE}/api-grab.zip"
API_GRAB_STDOUT="${TMP_STATE}/api-grab.out"
API_GRAB_STDERR="${TMP_STATE}/api-grab.err"
/usr/bin/hwbox api grab --api 1 --format zip --no-collect --state-dir "${TMP_STATE}" -o "${API_GRAB_ZIP}" >"${API_GRAB_STDOUT}" 2>"${API_GRAB_STDERR}"

if [ -s "${API_GRAB_STDERR}" ]; then
    echo "error: hwbox api grab wrote non-empty stderr:" >&2
    cat "${API_GRAB_STDERR}" >&2
    exit 1
fi

API_GRAB_LINES="$(wc -l < "${API_GRAB_STDOUT}" | tr -d '[:space:]')"
if [ "${API_GRAB_LINES}" != "1" ]; then
    echo "error: hwbox api grab stdout expected 1 line, got ${API_GRAB_LINES}" >&2
    cat "${API_GRAB_STDOUT}" >&2
    exit 1
fi

if ! grep -Fq '"ok":true' "${API_GRAB_STDOUT}"; then
    echo "error: hwbox api grab stdout missing '\"ok\":true':" >&2
    cat "${API_GRAB_STDOUT}" >&2
    exit 1
fi

if ! grep -Fq '"archive_format":"zip"' "${API_GRAB_STDOUT}"; then
    echo "error: hwbox api grab stdout missing '\"archive_format\":\"zip\"':" >&2
    cat "${API_GRAB_STDOUT}" >&2
    exit 1
fi

if [ ! -f "${API_GRAB_ZIP}" ]; then
    echo "error: hwbox api grab --format zip did not create archive: ${API_GRAB_ZIP}" >&2
    exit 1
fi

API_ZIP_MAGIC="$(od -An -tx1 -N4 "${API_GRAB_ZIP}" | tr -d '[:space:]')"
if [ "${API_ZIP_MAGIC}" != "504b0304" ]; then
    echo "error: ${API_GRAB_ZIP} has invalid ZIP magic bytes: got '${API_ZIP_MAGIC}', expected '504b0304'" >&2
    exit 1
fi
rm -f "${API_GRAB_ZIP}"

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
if [ -e "${JOURNAL_SENTINEL}" ]; then
    echo "error: unexpected pre-existing sentinel file: ${JOURNAL_SENTINEL}" >&2
    exit 1
fi
printf 'keep\n' > "${JOURNAL_SENTINEL}"
JOURNAL_SENTINEL_CREATED=1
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
    /etc/systemd/system/hwbox-receiver.service.d/10-hwbox-hardening.conf \
    /etc/systemd/journald.conf.d/60-hwbox-persistent.conf; do
    if [ -e "$dropin" ]; then
        echo "error: managed drop-in still exists after uninstall: $dropin" >&2
        exit 1
    fi
done

if [ ! -f "${JOURNAL_SENTINEL}" ] || [ "$(cat "${JOURNAL_SENTINEL}")" != "keep" ]; then
    echo "error: uninstall removed or altered ${JOURNAL_SENTINEL} inside /var/log/journal" >&2
    exit 1
fi
rm -f "${JOURNAL_SENTINEL}"
JOURNAL_SENTINEL_CREATED=0

echo "[smoke] PASS (${PKG_TYPE}, hwbox ${EXPECTED_VERSION})"
