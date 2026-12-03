#!/usr/bin/env python3
"""Clean-room, safety-boundary, dependency, and line-ending audit gate for hwbox.

Uses Python 3 standard library only. Returns exit code 0 on pass and non-zero
on any violation.
"""

from __future__ import annotations

import hashlib
import os
import re
import sys
from pathlib import Path
from typing import Iterable

REPO_ROOT = Path(__file__).resolve().parent.parent

SKIP_DIRS = {
    ".git",
    "target",
    "__pycache__",
}

BINARY_EXTENSIONS = {
    ".bin",
    ".dat",
    ".deb",
    ".dll",
    ".exe",
    ".gz",
    ".ico",
    ".jpg",
    ".jpeg",
    ".o",
    ".pdf",
    ".png",
    ".ring",
    ".rpm",
    ".so",
    ".tar",
    ".xz",
    ".z",
    ".zip",
}

FORBID_UNSAFE_ROOTS = [
    Path("crates/hwbox-proto/src/lib.rs"),
    Path("crates/hwbox-decode/src/lib.rs"),
    Path("crates/hwbox-cli/src/main.rs"),
]

FORBID_UNSAFE_CRATE_DIRS = [
    Path("crates/hwbox-proto/src"),
    Path("crates/hwbox-proto/tests"),
    Path("crates/hwbox-decode/src"),
    Path("crates/hwbox-decode/tests"),
    Path("crates/hwbox-cli/src"),
    Path("crates/hwbox-cli/tests"),
]

FORBID_UNSAFE_TEST_DIRS = [
    Path("crates/hwbox-proto/tests"),
    Path("crates/hwbox-decode/tests"),
    Path("crates/hwbox-cli/tests"),
]

HWBOX_OS_SCAN_DIRS = [
    Path("crates/hwbox-os/src"),
    Path("crates/hwbox-os/tests"),
]

FORBID_UNSAFE_ATTR_RE = re.compile(r"#!\[\s*forbid\s*\(\s*unsafe_code\s*\)\s*\]")

FORBIDDEN_DEPS = (
    "tokio",
    "async-std",
    "rusqlite",
    "libsqlite3-sys",
)

# Neutral structural patterns that must never appear in a public clean-room repository.
STRUCTURAL_FORBIDDEN_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("lab_hostname", re.compile(r"\b[JKLM]6C-\d{3}\b", re.IGNORECASE)),
    (
        "rfc1918_ipv4",
        re.compile(
            r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|"
            r"172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|"
            r"192\.168\.\d{1,3}\.\d{1,3})\b"
        ),
    ),
    ("windows_user_path", re.compile(r"(?i)[A-Z]:\\Users\\|/mnt/c/Users/")),
    ("internal_agent_dir", re.compile(r"(?i)(?:\.gemini[/\\]|antigravity)")),
    ("private_cloud_path", re.compile(r"(?i)\bmy\s+drive[/\\]")),
]

# One-way SHA-256 digests of normalized lowercase tokens disallowed in
# clean-room public sources (keeps the audit script itself 100% clean-room).
DISALLOWED_TOKEN_SHA256: set[str] = {
    "0d29c6d3ecf0174fdd7c8d1091bda4a976c9b4285f6a527a94552ccc6cd2b59a",
    "12e7a69929c6089972cfd0943c4e010e346f7dfedb8b1753ef66a306cf84b970",
    "311b264a1d87c60e7c5cd47070c59313160649273ff6403bcfc61fb3895f26dc",
    "41d0f8f01a8221ed6b877c7bd5e4017f081081419a3b8d13946becbd7b2d36ef",
    "44edc63909dca5d750747ed25a64c230c87878ae8d4f21000f59fedb5229c001",
    "6cf379dc2b9c59ca001bd46825c387d4efc6215f699b436df38e529ca4313ae0",
    "6d4f8df2d8f783487ed55b6eb21d229dc82a78142ed5f61108b0487ebcded76b",
    "794e463b5e7ed537c81eb1449ab8e3fb5ddd028e380e098f7b8771c91cf17feb",
    "8464f351eb13361a6bccf230273b82201644e9349b0d95ec889087ec815460d4",
    "95e7e223c16fbecb7d9902771edff1fca352848d007abc74bb2967c256f5f57e",
    "aa81b66d537cfae241a043df5a3e6f96207712c26e3aec726cd32aac8ffa9de6",
    "c7057ff941f0f7e1bcca0afe93afaa2a6af672ab97ea5f3a06c4d240cdcc1314",
    "e781dba1cbe933817877885cbb29de61e1466bd938ced7986dbd9a5a4f30b4ba",
}

TOKEN_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{2,}")
SUBTOKEN_RE = re.compile(r"[A-Za-z0-9]{3,}")


def should_skip_dir(dirname: str) -> bool:
    if dirname in SKIP_DIRS:
        return True
    if dirname.startswith("_scratch-") or dirname.startswith("_tmp-release-"):
        return True
    return False


def iter_repo_files(root: Path) -> Iterable[Path]:
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if not should_skip_dir(d))
        for fname in sorted(filenames):
            yield Path(dirpath) / fname


def is_binary_file(path: Path, raw: bytes) -> bool:
    if path.suffix.lower() in BINARY_EXTENSIONS:
        return True
    if b"\x00" in raw:
        return True
    return False


def strip_rust_comments_and_strings(source: str, keep_strings: bool = False) -> str:
    """Return Rust source with comments (and optionally string literals) replaced by spaces,
    preserving exact newline positions for accurate line numbers."""
    out: list[str] = []
    i = 0
    n = len(source)
    block_depth = 0

    while i < n:
        ch = source[i]
        nxt = source[i + 1] if i + 1 < n else ""

        if block_depth > 0:
            if ch == "/" and nxt == "*":
                block_depth += 1
                out.append("  ")
                i += 2
            elif ch == "*" and nxt == "/":
                block_depth -= 1
                out.append("  ")
                i += 2
            elif ch == "\n":
                out.append("\n")
                i += 1
            else:
                out.append(" ")
                i += 1
            continue

        # Line comment
        if ch == "/" and nxt == "/":
            while i < n and source[i] != "\n":
                out.append(" ")
                i += 1
            continue

        # Block comment
        if ch == "/" and nxt == "*":
            block_depth = 1
            out.append("  ")
            i += 2
            continue

        # Raw string literal: r#"..."#, r"...", br#"..."#
        if ch in ("r", "b") and (
            (ch == "r" and (nxt in ('"', "#")))
            or (ch == "b" and nxt == "r" and i + 2 < n and source[i + 2] in ('"', "#"))
        ):
            start = i
            j = i + (2 if ch == "b" else 1)
            hashes = 0
            while j < n and source[j] == "#":
                hashes += 1
                j += 1
            if j < n and source[j] == '"':
                j += 1
                closing = '"' + ("#" * hashes)
                end_idx = source.find(closing, j)
                if end_idx == -1:
                    end_idx = n
                else:
                    end_idx += len(closing)
                segment = source[start:end_idx]
                if keep_strings:
                    out.append(segment)
                else:
                    out.append("".join("\n" if c == "\n" else " " for c in segment))
                i = end_idx
                continue

        # Regular string literal "..." or b"..."
        if ch == '"' or (ch == "b" and nxt == '"'):
            start = i
            j = i + (2 if ch == "b" else 1)
            while j < n:
                if source[j] == "\\" and j + 1 < n:
                    j += 2
                    continue
                if source[j] == '"':
                    j += 1
                    break
                j += 1
            segment = source[start:j]
            if keep_strings:
                out.append(segment)
            else:
                out.append("".join("\n" if c == "\n" else " " for c in segment))
            i = j
            continue

        # Character literal (avoid matching lifetimes like 'a)
        if ch == "'" and i + 2 < n:
            if source[i + 1] == "\\":
                end_q = source.find("'", i + 2)
                if end_q != -1 and end_q - i <= 10:
                    segment = source[i : end_q + 1]
                    out.append(segment if keep_strings else " " * len(segment))
                    i = end_q + 1
                    continue
            elif source[i + 2] == "'":
                segment = source[i : i + 3]
                out.append(segment if keep_strings else "   ")
                i += 3
                continue

        out.append(ch)
        i += 1

    return "".join(out)


def check_cleanroom_patterns(rel_path: Path, text: str, errors: list[str]) -> None:
    if rel_path.name == "Cargo.lock" or rel_path == Path("tests/audit_cleanroom.py"):
        return

    for line_no, line in enumerate(text.splitlines(), start=1):
        for rule_name, pattern in STRUCTURAL_FORBIDDEN_PATTERNS:
            match = pattern.search(line)
            if match:
                errors.append(
                    f"[cleanroom:{rule_name}] {rel_path.as_posix()}:{line_no}: "
                    f"disallowed match {match.group(0)!r}"
                )
        candidates = set(TOKEN_RE.findall(line)) | set(SUBTOKEN_RE.findall(line))
        for tok in candidates:
            digest = hashlib.sha256(tok.lower().encode("utf-8")).hexdigest()
            if digest in DISALLOWED_TOKEN_SHA256:
                errors.append(
                    f"[cleanroom:disallowed_token] {rel_path.as_posix()}:{line_no}: "
                    f"non-neutral identifier detected"
                )
                break


def has_uncommented_forbid_unsafe(source: str) -> bool:
    stripped = strip_rust_comments_and_strings(source, keep_strings=False)
    return FORBID_UNSAFE_ATTR_RE.search(stripped) is not None


def check_unsafe_boundaries(errors: list[str]) -> None:
    # 1. Required uncommented #![forbid(unsafe_code)] at safe crate roots.
    for rel in FORBID_UNSAFE_ROOTS:
        full = REPO_ROOT / rel
        if not full.exists():
            errors.append(f"[unsafe] missing required crate root: {rel.as_posix()}")
            continue
        text = full.read_text(encoding="utf-8")
        if not has_uncommented_forbid_unsafe(text):
            errors.append(
                f"[unsafe] missing uncommented #![forbid(unsafe_code)] in {rel.as_posix()}"
            )

    # 1b. Integration test crate roots in the 3 safe crates are separate Cargo crates
    #     and must also declare uncommented #![forbid(unsafe_code)].
    for test_dir in FORBID_UNSAFE_TEST_DIRS:
        full_dir = REPO_ROOT / test_dir
        if not full_dir.exists():
            continue
        for rs_file in sorted(full_dir.glob("*.rs")):
            rel = rs_file.relative_to(REPO_ROOT)
            text = rs_file.read_text(encoding="utf-8")
            if not has_uncommented_forbid_unsafe(text):
                errors.append(
                    f"[unsafe] missing uncommented #![forbid(unsafe_code)] in integration test {rel.as_posix()}"
                )

    # 1c. Rust example crate roots under examples/*.rs must declare uncommented
    #     #![forbid(unsafe_code)] and contain zero unsafe tokens.
    examples_dir = REPO_ROOT / "examples"
    if examples_dir.exists():
        for rs_file in sorted(examples_dir.glob("*.rs")):
            rel = rs_file.relative_to(REPO_ROOT)
            raw = rs_file.read_text(encoding="utf-8")
            if not has_uncommented_forbid_unsafe(raw):
                errors.append(
                    f"[unsafe] missing uncommented #![forbid(unsafe_code)] in example {rel.as_posix()}"
                )
            stripped = strip_rust_comments_and_strings(raw, keep_strings=False)
            stripped = FORBID_UNSAFE_ATTR_RE.sub(
                lambda m: " " * len(m.group(0)), stripped
            )
            for line_no, line in enumerate(stripped.splitlines(), start=1):
                if re.search(r"\bunsafe\b", line):
                    errors.append(
                        f"[unsafe] forbidden unsafe token in example {rel.as_posix()}:{line_no}"
                    )

    # 2. Zero unsafe tokens in src/ and tests/ of the 3 safe crates.
    for crate_dir in FORBID_UNSAFE_CRATE_DIRS:
        full_dir = REPO_ROOT / crate_dir
        if not full_dir.exists():
            continue
        for rs_file in sorted(full_dir.rglob("*.rs")):
            rel = rs_file.relative_to(REPO_ROOT)
            raw = rs_file.read_text(encoding="utf-8")
            stripped = strip_rust_comments_and_strings(raw, keep_strings=False)
            stripped = FORBID_UNSAFE_ATTR_RE.sub(
                lambda m: " " * len(m.group(0)), stripped
            )
            for line_no, line in enumerate(stripped.splitlines(), start=1):
                if re.search(r"\bunsafe\b", line):
                    errors.append(
                        f"[unsafe] forbidden unsafe token in {rel.as_posix()}:{line_no}"
                    )

    # 3. Every unsafe in crates/hwbox-os/{src,tests}/ must have a // SAFETY: comment within 5 preceding lines.
    for os_dir in HWBOX_OS_SCAN_DIRS:
        full_os_dir = REPO_ROOT / os_dir
        if not full_os_dir.exists():
            continue
        for rs_file in sorted(full_os_dir.rglob("*.rs")):
            rel = rs_file.relative_to(REPO_ROOT)
            raw = rs_file.read_text(encoding="utf-8")
            raw_lines = raw.splitlines()
            stripped = strip_rust_comments_and_strings(raw, keep_strings=False)
            for idx, line in enumerate(stripped.splitlines()):
                if re.search(r"\bunsafe\b", line):
                    start = max(0, idx - 5)
                    window = raw_lines[start : idx + 1]
                    if not any("// SAFETY:" in w for w in window):
                        errors.append(
                            f"[unsafe] {rel.as_posix()}:{idx + 1}: "
                            f"unsafe without '// SAFETY:' proof within 5 preceding lines"
                        )


def check_transmute_and_devmem(errors: list[str]) -> None:
    crates_dir = REPO_ROOT / "crates"
    if not crates_dir.exists():
        return

    dev_path_re = re.compile(r"""["'][^"']*/dev/(?:mem|port)\b[^"']*["']""")
    transmute_re = re.compile(r"\b(?:transmute|transmute_copy)\b")
    inline_asm_re = re.compile(r"\b(?:global_asm|naked_asm|asm)\s*!")

    for rs_file in sorted(crates_dir.rglob("*.rs")):
        rel = rs_file.relative_to(REPO_ROOT)
        raw = rs_file.read_text(encoding="utf-8")

        no_comments_no_strings = strip_rust_comments_and_strings(raw, keep_strings=False)
        for line_no, line in enumerate(no_comments_no_strings.splitlines(), start=1):
            m_tr = transmute_re.search(line)
            if m_tr:
                errors.append(
                    f"[transmute] forbidden {m_tr.group(0)} in {rel.as_posix()}:{line_no}"
                )
            m_asm = inline_asm_re.search(line)
            if m_asm:
                errors.append(
                    f"[inline-asm] forbidden {m_asm.group(0)} in {rel.as_posix()}:{line_no}"
                )

        no_comments_keep_strings = strip_rust_comments_and_strings(raw, keep_strings=True)
        for line_no, line in enumerate(no_comments_keep_strings.splitlines(), start=1):
            m = dev_path_re.search(line)
            if m:
                errors.append(
                    f"[devmem] forbidden raw device string {m.group(0)} in "
                    f"{rel.as_posix()}:{line_no}"
                )


def check_forbidden_dependencies(errors: list[str]) -> None:
    manifest_files: list[Path] = []
    root_toml = REPO_ROOT / "Cargo.toml"
    if root_toml.exists():
        manifest_files.append(root_toml)
    cargo_lock = REPO_ROOT / "Cargo.lock"
    if cargo_lock.exists():
        manifest_files.append(cargo_lock)
    crates_dir = REPO_ROOT / "crates"
    if crates_dir.exists():
        manifest_files.extend(sorted(crates_dir.glob("*/Cargo.toml")))

    dep_patterns = [
        (dep, re.compile(rf'(?m)(?:^\s*{re.escape(dep)}\s*=|name\s*=\s*"{re.escape(dep)}")'))
        for dep in FORBIDDEN_DEPS
    ]

    for mf in manifest_files:
        rel = mf.relative_to(REPO_ROOT)
        text = mf.read_text(encoding="utf-8")
        for dep, pat in dep_patterns:
            if pat.search(text):
                errors.append(f"[deps] forbidden dependency '{dep}' found in {rel.as_posix()}")


def check_encodings_and_release_ps1(errors: list[str]) -> None:
    for path in iter_repo_files(REPO_ROOT):
        rel = path.relative_to(REPO_ROOT)
        raw = path.read_bytes()
        if is_binary_file(path, raw):
            continue

        if raw.startswith(b"\xef\xbb\xbf"):
            errors.append(f"[encoding] UTF-8 BOM found in {rel.as_posix()}")

        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            errors.append(f"[encoding] invalid UTF-8 in {rel.as_posix()}: {exc}")
            continue

        if b"\r\n" in raw or b"\r" in raw:
            errors.append(f"[line-endings] CR/CRLF line ending found in {rel.as_posix()}")

        check_cleanroom_patterns(rel, text, errors)

    release_ps1 = REPO_ROOT / "release.ps1"
    if not release_ps1.exists():
        errors.append("[release.ps1] missing release.ps1")
    else:
        raw_ps1 = release_ps1.read_bytes()
        if raw_ps1.startswith(b"\xef\xbb\xbf"):
            errors.append("[release.ps1] UTF-8 BOM is forbidden")
        if b"\r" in raw_ps1:
            errors.append("[release.ps1] CRLF/CR line endings are forbidden (LF only)")
        for idx, b in enumerate(raw_ps1):
            if b >= 0x80:
                errors.append(
                    f"[release.ps1] non-ASCII byte 0x{b:02x} at byte offset {idx}"
                )
                break


def check_packaging_compat_and_ci_matrix(errors: list[str]) -> None:
    # 1. RPM spec cross-distro payload & container compatibility (guards M12).
    spec_path = REPO_ROOT / "deploy/packaging/hwbox.spec"
    if not spec_path.exists():
        errors.append("[packaging] missing deploy/packaging/hwbox.spec")
    else:
        spec_text = spec_path.read_text(encoding="utf-8")
        uncommented_spec = "\n".join(
            line for line in spec_text.splitlines() if not line.lstrip().startswith("#")
        )
        if not re.search(
            r"(?m)^\s*%define\s+_binary_payload\s+(?:w2\.xzdio|w9\.gzdio)\b",
            uncommented_spec,
        ):
            errors.append(
                "[packaging] deploy/packaging/hwbox.spec must define "
                "`%define _binary_payload w2.xzdio` (or w9.gzdio) for CentOS 7 compatibility"
            )
        if re.search(
            r"(?im)^\s*%define\s+_(?:binary|source)_payload\s+\S*zstd",
            uncommented_spec,
        ):
            errors.append(
                "[packaging] deploy/packaging/hwbox.spec must never use zstd RPM payload"
            )
        if not re.search(r"(?m)^\s*AutoReqProv:\s*no\b", uncommented_spec):
            errors.append(
                "[packaging] deploy/packaging/hwbox.spec must set `AutoReqProv: no` for static musl binary"
            )
        if re.search(r"(?m)^\s*Requires(?:\([^)]*\))?:\s*systemd\b", uncommented_spec):
            errors.append(
                "[packaging] deploy/packaging/hwbox.spec must not declare hard `Requires(...): systemd`"
            )

    # 2. Debian rules xz compression flag for dpkg compatibility (guards M13).
    rules_path = REPO_ROOT / "deploy/packaging/debian/rules"
    if not rules_path.exists():
        errors.append("[packaging] missing deploy/packaging/debian/rules")
    else:
        rules_text = rules_path.read_text(encoding="utf-8")
        if not re.search(
            r"(?m)^override_dh_builddeb:\s*\n\t[^\n]*\bdh_builddeb\b[^\n]*-Zxz\b",
            rules_text,
        ):
            errors.append(
                "[packaging] deploy/packaging/debian/rules must define `override_dh_builddeb:` "
                "with TAB-indented `dh_builddeb -- -Zxz`"
            )

    # 3. Cross-distro smoke test script safety & coverage.
    smoke_path = REPO_ROOT / "tests/distro_smoke.sh"
    if not smoke_path.exists():
        errors.append("[packaging] missing tests/distro_smoke.sh")
    else:
        smoke_text = smoke_path.read_text(encoding="utf-8")
        if not smoke_text.startswith("#!"):
            errors.append("[packaging] tests/distro_smoke.sh must begin with a #! shebang")
        if "hwbox-receiver.service" not in smoke_text:
            errors.append(
                "[packaging] tests/distro_smoke.sh must verify hwbox-receiver.service"
            )
        unguarded_rm_root = re.compile(
            r"(?m)(?:^|[;&|]\s*)rm\s+-[A-Za-z]*(?:r[A-Za-z]*f|f[A-Za-z]*r)[A-Za-z]*\s+/(?:\s|\*|$|;|\"|')"
        )
        for line_no, line in enumerate(smoke_text.splitlines(), start=1):
            if line.lstrip().startswith("#"):
                continue
            if unguarded_rm_root.search(line):
                errors.append(
                    f"[packaging] tests/distro_smoke.sh:{line_no}: forbidden unguarded `rm -rf /` pattern"
                )

    # 4. CI workflow DEB -Zxz flag, distro_smoke.sh invocation, and all 8 target distros.
    ci_path = REPO_ROOT / ".github/workflows/ci.yml"
    if not ci_path.exists():
        errors.append("[ci] missing .github/workflows/ci.yml")
    else:
        ci_text = ci_path.read_text(encoding="utf-8")
        if not re.search(r"dpkg-deb[^\n]*-Zxz\b", ci_text):
            errors.append(
                "[ci] .github/workflows/ci.yml must pass `-Zxz` to `dpkg-deb`"
            )
        rpm_build_section = ci_text.split("distro-matrix:", 1)[0]
        if not re.search(
            r"docker\s+run\b[\s\S]{0,1200}rockylinux:8[\s\S]{0,1200}rpmbuild\b",
            rpm_build_section,
        ):
            errors.append(
                "[ci] .github/workflows/ci.yml must build RPMs inside an EL8 (rockylinux:8) container"
            )
        if "rpm -qp --requires" not in rpm_build_section:
            errors.append(
                "[ci] .github/workflows/ci.yml must verify built RPM requires with `rpm -qp --requires`"
            )
        if "LargeFiles" not in rpm_build_section or "PayloadIsZstd" not in rpm_build_section:
            errors.append(
                "[ci] .github/workflows/ci.yml must reject rpmlib(LargeFiles) and rpmlib(PayloadIsZstd) in RPM requires"
            )
        if "tests/distro_smoke.sh" not in ci_text:
            errors.append(
                "[ci] .github/workflows/ci.yml must invoke `tests/distro_smoke.sh`"
            )
        required_distros = (
            "centos7.9",
            "rockylinux:8",
            "rockylinux:9",
            "rockylinux/rockylinux:10",
            "debian:12",
            "ubuntu:22.04",
            "ubuntu:24.04",
            "ubuntu:26.04",
        )
        for distro in required_distros:
            if distro not in ci_text:
                errors.append(
                    f"[ci] .github/workflows/ci.yml missing required distro matrix entry '{distro}'"
                )

        release_split = ci_text.split("\n  release:\n", 1)
        if len(release_split) != 2:
            errors.append(
                "[ci] .github/workflows/ci.yml missing top-level `release:` job definition"
            )
        else:
            rel_job = release_split[1]
            has_checkout = "actions/checkout" in rel_job
            has_gh_repo = (
                re.search(
                    r"(?m)^\s*GH_REPO:\s*\$\{\{\s*github\.repository\s*\}\}",
                    rel_job,
                )
                is not None
            )
            joined_rel_job = re.sub(r"\\\n", " ", rel_job)
            gh_cmds = [
                m.group(1)
                for line in joined_rel_job.splitlines()
                if not line.lstrip().startswith("#")
                for m in re.finditer(r"(?:^\s*|[;&|]\s*|\bif\s+)(gh\s+release\b[^\n]*)", line)
            ]
            if not gh_cmds:
                errors.append(
                    "[ci] .github/workflows/ci.yml `release` job must invoke `gh release`"
                )
            else:
                missing_repo_flag = [cmd for cmd in gh_cmds if "--repo" not in cmd]
                if not has_checkout and (not has_gh_repo or missing_repo_flag):
                    errors.append(
                        "[ci] .github/workflows/ci.yml `release` job without `actions/checkout` "
                        "must set `GH_REPO: ${{ github.repository }}` and pass `--repo` to every `gh release` command"
                    )


def check_bilingual_readme(errors: list[str]) -> None:
    en_path = REPO_ROOT / "README.md"
    zh_path = REPO_ROOT / "README.zh-CN.md"

    en_text: str | None = None
    zh_text: str | None = None

    if not en_path.is_file():
        errors.append("[docs] missing required README.md")
    else:
        en_text = en_path.read_text(encoding="utf-8")
        if not en_text.strip():
            errors.append("[docs] README.md must be non-empty")

    if not zh_path.is_file():
        errors.append("[docs] missing required README.zh-CN.md")
    else:
        zh_text = zh_path.read_text(encoding="utf-8")
        if not zh_text.strip():
            errors.append("[docs] README.zh-CN.md must be non-empty")

    if en_text is not None and "README.zh-CN.md" not in en_text:
        errors.append("[docs] README.md must cross-link README.zh-CN.md")
    if zh_text is not None and "README.md" not in zh_text:
        errors.append("[docs] README.zh-CN.md must cross-link README.md")


def main() -> int:
    errors: list[str] = []

    check_encodings_and_release_ps1(errors)
    check_unsafe_boundaries(errors)
    check_transmute_and_devmem(errors)
    check_forbidden_dependencies(errors)
    check_packaging_compat_and_ci_matrix(errors)
    check_bilingual_readme(errors)

    if errors:
        sys.stderr.write(f"audit_cleanroom: FAILED with {len(errors)} violation(s):\n")
        for err in errors:
            sys.stderr.write(f"  - {err}\n")
        return 1

    print(
        "audit_cleanroom: OK (clean-room, unsafe boundary, transmute/devmem, deps, "
        "packaging/ci, bilingual README, UTF-8/LF, pure-ASCII release.ps1)"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
