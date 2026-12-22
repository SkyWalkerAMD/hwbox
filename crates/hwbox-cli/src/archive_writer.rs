//! Deterministic dual-format archive writer (`.tar.gz` and pure-Rust `.zip`)
//! with strict member path validation, zero external ZIP dependencies, and
//! POSIX-safe inspection command formatting.

use std::io::Write;
use std::path::Path;

use crc32fast::Hasher;
use flate2::write::DeflateEncoder;
use flate2::Compression;

const ZIP_LFH_SIG: u32 = 0x0403_4b50;
const ZIP_CDH_SIG: u32 = 0x0201_4b50;
const ZIP_EOCD_SIG: u32 = 0x0605_4b50;

/// Unix creator (3) + PKZIP spec 2.0 (20).
const ZIP_VERSION_MADE_BY_UNIX_20: u16 = 0x0314;
/// PKZIP spec 2.0 (20).
const ZIP_VERSION_NEEDED_20: u16 = 0x0014;
/// General purpose bit 11 (UTF-8 filename encoding); bit 3 (data descriptor) is unset.
const ZIP_FLAG_UTF8: u16 = 0x0800;

const ZIP_METHOD_STORE: u16 = 0;
const ZIP_METHOD_DEFLATE: u16 = 8;

/// Fixed MS-DOS modification time `00:00:00`.
const ZIP_DOS_TIME_ZERO: u16 = 0x0000;
/// Fixed MS-DOS modification date `1980-01-01` (year=0, month=1, day=1).
const ZIP_DOS_DATE_EPOCH_1980: u16 = 0x0021;
/// Unix regular file mode `0o100644` stored in the upper 16 bits of external attributes.
const ZIP_UNIX_FILE_MODE_ATTR: u32 = 0o100_644u32 << 16;

/// Supported support-bundle archive formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ArchiveFormat {
    #[default]
    TarGz,
    Zip,
}

impl ArchiveFormat {
    /// Parse an explicit `--format` value (ASCII case-insensitive, trimmed).
    ///
    /// Accepts `tar.gz`, `tgz`, and `zip`; rejects everything else.
    pub fn parse(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        let lower = trimmed.to_ascii_lowercase();
        match lower.as_str() {
            "tar.gz" | "tgz" => Ok(Self::TarGz),
            "zip" => Ok(Self::Zip),
            _ => {
                let display: String = trimmed
                    .chars()
                    .map(|c| if c.is_control() { '?' } else { c })
                    .collect();
                Err(format!(
                    "invalid_archive_format: invalid --format '{display}': expected one of tar.gz|tgz|zip"
                ))
            }
        }
    }

    /// Infer archive format from an output path's file-name suffix (ASCII case-insensitive).
    pub fn from_path_hint(path: &Path) -> Option<Self> {
        let lower = path.file_name()?.to_string_lossy().to_ascii_lowercase();
        if lower.ends_with(".zip") {
            Some(Self::Zip)
        } else if lower.ends_with(".tar.gz") || lower.ends_with(".tgz") {
            Some(Self::TarGz)
        } else {
            None
        }
    }

    /// Resolve effective archive format and report whether an explicit format conflicted with `-o`.
    ///
    /// Precedence: `explicit` > `out_path` extension hint > `default_format`.
    pub fn resolve(
        explicit: Option<Self>,
        out_path: Option<&Path>,
        default_format: Self,
    ) -> (Self, bool) {
        let hint = out_path.and_then(Self::from_path_hint);
        match explicit {
            Some(fmt) => {
                let had_conflict = hint.is_some_and(|h| h != fmt);
                (fmt, had_conflict)
            }
            None => (hint.unwrap_or(default_format), false),
        }
    }

    /// Canonical format name stored in manifests and JSON API output.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::TarGz => "tar.gz",
            Self::Zip => "zip",
        }
    }

    /// Canonical file extension (without leading dot).
    pub fn extension(self) -> &'static str {
        match self {
            Self::TarGz => "tar.gz",
            Self::Zip => "zip",
        }
    }

    /// Format a POSIX-shell-safe command that lists the archive and prints `summary_rel`.
    pub fn inspect_cmd(self, out_path: &str, root: &str, summary_rel: &str) -> String {
        let q_out = posix_single_quote(out_path);
        let summary_path = if root.is_empty() {
            summary_rel.to_string()
        } else if summary_rel.is_empty() {
            root.to_string()
        } else {
            format!(
                "{}/{}",
                root.trim_end_matches('/'),
                summary_rel.trim_start_matches('/')
            )
        };
        let q_summary = posix_single_quote(&summary_path);
        match self {
            Self::TarGz => format!("tar -tzf {q_out} && tar -xOzf {q_out} {q_summary}"),
            Self::Zip => format!("unzip -l {q_out} && unzip -p {q_out} {q_summary}"),
        }
    }
}

fn posix_single_quote(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('\'');
    for ch in value.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

fn validate_zip_entry_path(path: &str) -> Result<(), String> {
    if path.is_empty() {
        return Err("refusing empty zip archive member path".to_string());
    }
    if path.contains('\\') {
        return Err(format!(
            "refusing zip archive member path with backslash: {path:?}"
        ));
    }
    if path.starts_with('/') {
        return Err(format!(
            "refusing absolute zip archive member path: {path:?}"
        ));
    }
    if path.ends_with('/') {
        return Err(format!(
            "refusing zip archive member path with trailing slash: {path:?}"
        ));
    }
    if path.bytes().any(|b| b < 0x20 || b == 0x7F) {
        return Err(format!(
            "refusing zip archive member path with control character: {path:?}"
        ));
    }
    let bytes = path.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Err(format!(
            "refusing zip archive member path with Windows drive prefix: {path:?}"
        ));
    }
    if path
        .split('/')
        .any(|seg| seg.is_empty() || seg == "." || seg == "..")
    {
        return Err(format!(
            "refusing unsafe zip archive member path segment: {path:?}"
        ));
    }
    Ok(())
}

struct CentralDirRecord {
    name: Vec<u8>,
    method: u16,
    crc32: u32,
    compressed_size: u32,
    uncompressed_size: u32,
    local_header_offset: u32,
}

/// Build a byte-for-byte deterministic archive in the requested format.
pub fn build_deterministic_archive(
    entries: Vec<(String, Vec<u8>)>,
    format: ArchiveFormat,
) -> Result<Vec<u8>, String> {
    match format {
        ArchiveFormat::TarGz => crate::commands::bundle::build_deterministic_tar_gz(entries),
        ArchiveFormat::Zip => build_deterministic_zip(entries),
    }
}

/// Build a byte-for-byte deterministic, pure-Rust `.zip` archive (UTF-8 bit 11,
/// forward slashes, fixed DOS timestamp `1980-01-01 00:00:00`, Unix mode `0o100644`,
/// no data descriptors, no ZIP64).
///
/// Empty payloads use method `0` (Stored); non-empty payloads use method `8` (raw RFC 1951 DEFLATE).
pub fn build_deterministic_zip(mut entries: Vec<(String, Vec<u8>)>) -> Result<Vec<u8>, String> {
    if entries.len() > u16::MAX as usize {
        return Err(format!(
            "zip archive entry count {} exceeds u16::MAX ({})",
            entries.len(),
            u16::MAX
        ));
    }

    for (path, _) in &entries {
        validate_zip_entry_path(path)?;
    }

    entries.sort_by(|a, b| a.0.cmp(&b.0));

    for pair in entries.windows(2) {
        if pair[0].0 == pair[1].0 {
            return Err(format!(
                "refusing duplicate zip archive member path: {:?}",
                pair[0].0
            ));
        }
    }

    let mut out = Vec::new();
    let mut cd_records = Vec::with_capacity(entries.len());

    for (path, payload) in entries {
        let name_bytes = path.as_bytes();
        let name_len = u16::try_from(name_bytes.len()).map_err(|_| {
            format!(
                "zip entry name length {} exceeds u16::MAX for {:?}",
                name_bytes.len(),
                path
            )
        })?;
        let uncompressed_size = u32::try_from(payload.len()).map_err(|_| {
            format!(
                "zip entry uncompressed size {} exceeds u32::MAX for {:?}",
                payload.len(),
                path
            )
        })?;
        let local_header_offset = u32::try_from(out.len()).map_err(|_| {
            format!(
                "zip local header offset {} exceeds u32::MAX for {:?}",
                out.len(),
                path
            )
        })?;

        let mut hasher = Hasher::new();
        hasher.update(&payload);
        let crc32 = hasher.finalize();

        let (method, compressed) = if payload.is_empty() {
            (ZIP_METHOD_STORE, Vec::new())
        } else {
            let mut encoder = DeflateEncoder::new(Vec::new(), Compression::default());
            encoder
                .write_all(&payload)
                .map_err(|e| format!("failed to deflate zip entry {path:?}: {e}"))?;
            let deflated = encoder
                .finish()
                .map_err(|e| format!("failed to finalize deflate stream for {path:?}: {e}"))?;
            (ZIP_METHOD_DEFLATE, deflated)
        };

        let compressed_size = u32::try_from(compressed.len()).map_err(|_| {
            format!(
                "zip entry compressed size {} exceeds u32::MAX for {:?}",
                compressed.len(),
                path
            )
        })?;

        // Local File Header (30 bytes fixed).
        out.extend_from_slice(&ZIP_LFH_SIG.to_le_bytes());
        out.extend_from_slice(&ZIP_VERSION_NEEDED_20.to_le_bytes());
        out.extend_from_slice(&ZIP_FLAG_UTF8.to_le_bytes());
        out.extend_from_slice(&method.to_le_bytes());
        out.extend_from_slice(&ZIP_DOS_TIME_ZERO.to_le_bytes());
        out.extend_from_slice(&ZIP_DOS_DATE_EPOCH_1980.to_le_bytes());
        out.extend_from_slice(&crc32.to_le_bytes());
        out.extend_from_slice(&compressed_size.to_le_bytes());
        out.extend_from_slice(&uncompressed_size.to_le_bytes());
        out.extend_from_slice(&name_len.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // extra_len
        out.extend_from_slice(name_bytes);
        out.extend_from_slice(&compressed);

        cd_records.push(CentralDirRecord {
            name: name_bytes.to_vec(),
            method,
            crc32,
            compressed_size,
            uncompressed_size,
            local_header_offset,
        });
    }

    let cd_offset_usize = out.len();
    let cd_offset = u32::try_from(cd_offset_usize)
        .map_err(|_| format!("zip central directory offset {cd_offset_usize} exceeds u32::MAX"))?;

    for rec in &cd_records {
        let name_len = u16::try_from(rec.name.len())
            .map_err(|_| "zip central directory name length exceeds u16::MAX".to_string())?;

        // Central Directory Header (46 bytes fixed).
        out.extend_from_slice(&ZIP_CDH_SIG.to_le_bytes());
        out.extend_from_slice(&ZIP_VERSION_MADE_BY_UNIX_20.to_le_bytes());
        out.extend_from_slice(&ZIP_VERSION_NEEDED_20.to_le_bytes());
        out.extend_from_slice(&ZIP_FLAG_UTF8.to_le_bytes());
        out.extend_from_slice(&rec.method.to_le_bytes());
        out.extend_from_slice(&ZIP_DOS_TIME_ZERO.to_le_bytes());
        out.extend_from_slice(&ZIP_DOS_DATE_EPOCH_1980.to_le_bytes());
        out.extend_from_slice(&rec.crc32.to_le_bytes());
        out.extend_from_slice(&rec.compressed_size.to_le_bytes());
        out.extend_from_slice(&rec.uncompressed_size.to_le_bytes());
        out.extend_from_slice(&name_len.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // extra_len
        out.extend_from_slice(&0u16.to_le_bytes()); // comment_len
        out.extend_from_slice(&0u16.to_le_bytes()); // disk_start
        out.extend_from_slice(&0u16.to_le_bytes()); // internal_attrs
        out.extend_from_slice(&ZIP_UNIX_FILE_MODE_ATTR.to_le_bytes());
        out.extend_from_slice(&rec.local_header_offset.to_le_bytes());
        out.extend_from_slice(&rec.name);
    }

    let cd_size_usize = out
        .len()
        .checked_sub(cd_offset_usize)
        .ok_or_else(|| "zip central directory size underflow".to_string())?;
    let cd_size = u32::try_from(cd_size_usize)
        .map_err(|_| format!("zip central directory size {cd_size_usize} exceeds u32::MAX"))?;
    let total_entries = u16::try_from(cd_records.len())
        .map_err(|_| format!("zip entry count {} exceeds u16::MAX", cd_records.len()))?;

    // End of Central Directory Record (22 bytes fixed).
    out.extend_from_slice(&ZIP_EOCD_SIG.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // disk_no
    out.extend_from_slice(&0u16.to_le_bytes()); // cd_disk
    out.extend_from_slice(&total_entries.to_le_bytes());
    out.extend_from_slice(&total_entries.to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // comment_len

    Ok(out)
}

#[cfg(test)]
fn read_u16_le(bytes: &[u8], offset: usize) -> Result<u16, String> {
    let end = offset
        .checked_add(2)
        .ok_or_else(|| "zip offset overflow reading u16".to_string())?;
    let slice = bytes
        .get(offset..end)
        .ok_or_else(|| format!("zip truncated reading u16 at offset {offset}"))?;
    Ok(u16::from_le_bytes([slice[0], slice[1]]))
}

#[cfg(test)]
fn read_u32_le(bytes: &[u8], offset: usize) -> Result<u32, String> {
    let end = offset
        .checked_add(4)
        .ok_or_else(|| "zip offset overflow reading u32".to_string())?;
    let slice = bytes
        .get(offset..end)
        .ok_or_else(|| format!("zip truncated reading u32 at offset {offset}"))?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

/// Strictly verify a deterministic `.zip` archive built by [`build_deterministic_zip`]
/// and extract all `(path, payload)` entries in archive order.
#[cfg(test)]
pub(crate) fn verify_and_extract_zip(bytes: &[u8]) -> Result<Vec<(String, Vec<u8>)>, String> {
    use flate2::read::DeflateDecoder;
    use std::io::Read;

    if bytes.len() < 22 {
        return Err("zip truncated: smaller than 22-byte EOCD".to_string());
    }

    let eocd_offset = bytes.len() - 22;
    let eocd_sig = read_u32_le(bytes, eocd_offset)?;
    if eocd_sig != ZIP_EOCD_SIG {
        return Err(format!(
            "invalid EOCD signature 0x{eocd_sig:08x} (possible trailing garbage)"
        ));
    }
    let disk_no = read_u16_le(bytes, eocd_offset + 4)?;
    let cd_disk = read_u16_le(bytes, eocd_offset + 6)?;
    let entries_on_disk = read_u16_le(bytes, eocd_offset + 8)?;
    let total_entries = read_u16_le(bytes, eocd_offset + 10)?;
    let cd_size = read_u32_le(bytes, eocd_offset + 12)?;
    let cd_offset = read_u32_le(bytes, eocd_offset + 16)?;
    let comment_len = read_u16_le(bytes, eocd_offset + 20)?;

    if disk_no != 0 || cd_disk != 0 {
        return Err("multi-disk zip archives are not expected".to_string());
    }
    if entries_on_disk != total_entries {
        return Err("zip EOCD entry count mismatch".to_string());
    }
    if comment_len != 0 {
        return Err(format!(
            "unexpected non-zero EOCD comment_len {comment_len}"
        ));
    }

    let cd_start = cd_offset as usize;
    let cd_end = cd_start
        .checked_add(cd_size as usize)
        .ok_or_else(|| "zip central directory bounds overflow".to_string())?;
    if cd_end != eocd_offset {
        return Err(format!(
            "zip central directory end {cd_end} != EOCD offset {eocd_offset}"
        ));
    }

    let mut cd_cursor = cd_start;
    let mut lfh_cursor = 0usize;
    let mut extracted = Vec::with_capacity(total_entries as usize);

    for idx in 0..total_entries {
        let cd_sig = read_u32_le(bytes, cd_cursor)?;
        if cd_sig != ZIP_CDH_SIG {
            return Err(format!(
                "invalid CDH signature 0x{cd_sig:08x} for entry {idx}"
            ));
        }
        let version_made_by = read_u16_le(bytes, cd_cursor + 4)?;
        let version_needed = read_u16_le(bytes, cd_cursor + 6)?;
        let flags = read_u16_le(bytes, cd_cursor + 8)?;
        let method = read_u16_le(bytes, cd_cursor + 10)?;
        let mod_time = read_u16_le(bytes, cd_cursor + 12)?;
        let mod_date = read_u16_le(bytes, cd_cursor + 14)?;
        let crc32 = read_u32_le(bytes, cd_cursor + 16)?;
        let compressed_size = read_u32_le(bytes, cd_cursor + 20)?;
        let uncompressed_size = read_u32_le(bytes, cd_cursor + 24)?;
        let name_len = read_u16_le(bytes, cd_cursor + 28)?;
        let extra_len = read_u16_le(bytes, cd_cursor + 30)?;
        let entry_comment_len = read_u16_le(bytes, cd_cursor + 32)?;
        let disk_start = read_u16_le(bytes, cd_cursor + 34)?;
        let internal_attrs = read_u16_le(bytes, cd_cursor + 36)?;
        let external_attrs = read_u32_le(bytes, cd_cursor + 38)?;
        let lfh_offset = read_u32_le(bytes, cd_cursor + 42)?;

        if version_made_by != ZIP_VERSION_MADE_BY_UNIX_20 {
            return Err(format!(
                "unexpected CDH version_made_by 0x{version_made_by:04x}"
            ));
        }
        if version_needed != ZIP_VERSION_NEEDED_20 {
            return Err(format!("unexpected CDH version_needed {version_needed}"));
        }
        if flags != ZIP_FLAG_UTF8 {
            return Err(format!(
                "unexpected CDH flags 0x{flags:04x} (expected 0x0800)"
            ));
        }
        if mod_time != ZIP_DOS_TIME_ZERO || mod_date != ZIP_DOS_DATE_EPOCH_1980 {
            return Err("unexpected non-deterministic DOS timestamp in CDH".to_string());
        }
        if extra_len != 0 || entry_comment_len != 0 || disk_start != 0 || internal_attrs != 0 {
            return Err("unexpected extra/comment/disk/internal_attrs in CDH".to_string());
        }
        if external_attrs != ZIP_UNIX_FILE_MODE_ATTR {
            return Err(format!(
                "unexpected CDH external_attrs 0x{external_attrs:08x} (expected Unix 0o100644)"
            ));
        }

        let cd_name_start = cd_cursor
            .checked_add(46)
            .ok_or_else(|| "CDH name offset overflow".to_string())?;
        let cd_name_end = cd_name_start
            .checked_add(name_len as usize)
            .ok_or_else(|| "CDH name end overflow".to_string())?;
        if cd_name_end > cd_end {
            return Err("CDH name extends past central directory".to_string());
        }
        let cd_name_bytes = &bytes[cd_name_start..cd_name_end];
        let name = std::str::from_utf8(cd_name_bytes)
            .map_err(|e| format!("CDH entry name is not valid UTF-8: {e}"))?
            .to_string();
        validate_zip_entry_path(&name)?;
        cd_cursor = cd_name_end;

        if lfh_offset as usize != lfh_cursor {
            return Err(format!(
                "LFH offset mismatch for {name:?}: expected {lfh_cursor}, got {lfh_offset}"
            ));
        }

        let lfh_sig = read_u32_le(bytes, lfh_cursor)?;
        if lfh_sig != ZIP_LFH_SIG {
            return Err(format!(
                "invalid LFH signature 0x{lfh_sig:08x} for {name:?}"
            ));
        }
        let lfh_version_needed = read_u16_le(bytes, lfh_cursor + 4)?;
        let lfh_flags = read_u16_le(bytes, lfh_cursor + 6)?;
        let lfh_method = read_u16_le(bytes, lfh_cursor + 8)?;
        let lfh_mod_time = read_u16_le(bytes, lfh_cursor + 10)?;
        let lfh_mod_date = read_u16_le(bytes, lfh_cursor + 12)?;
        let lfh_crc32 = read_u32_le(bytes, lfh_cursor + 14)?;
        let lfh_compressed_size = read_u32_le(bytes, lfh_cursor + 18)?;
        let lfh_uncompressed_size = read_u32_le(bytes, lfh_cursor + 22)?;
        let lfh_name_len = read_u16_le(bytes, lfh_cursor + 26)?;
        let lfh_extra_len = read_u16_le(bytes, lfh_cursor + 28)?;

        if lfh_version_needed != ZIP_VERSION_NEEDED_20
            || lfh_flags != ZIP_FLAG_UTF8
            || lfh_method != method
            || lfh_mod_time != ZIP_DOS_TIME_ZERO
            || lfh_mod_date != ZIP_DOS_DATE_EPOCH_1980
            || lfh_crc32 != crc32
            || lfh_compressed_size != compressed_size
            || lfh_uncompressed_size != uncompressed_size
            || lfh_name_len != name_len
            || lfh_extra_len != 0
        {
            return Err(format!("LFH metadata mismatch with CDH for {name:?}"));
        }

        let lfh_name_start = lfh_cursor
            .checked_add(30)
            .ok_or_else(|| "LFH name offset overflow".to_string())?;
        let lfh_name_end = lfh_name_start
            .checked_add(lfh_name_len as usize)
            .ok_or_else(|| "LFH name end overflow".to_string())?;
        let data_end = lfh_name_end
            .checked_add(compressed_size as usize)
            .ok_or_else(|| "LFH payload end overflow".to_string())?;
        if data_end > cd_start {
            return Err(format!(
                "LFH payload extends into central directory for {name:?}"
            ));
        }
        if &bytes[lfh_name_start..lfh_name_end] != cd_name_bytes {
            return Err(format!("LFH name bytes differ from CDH for {name:?}"));
        }
        let compressed = &bytes[lfh_name_end..data_end];
        lfh_cursor = data_end;

        let payload = match method {
            ZIP_METHOD_STORE => {
                if compressed.len() != uncompressed_size as usize {
                    return Err(format!("stored entry size mismatch for {name:?}"));
                }
                compressed.to_vec()
            }
            ZIP_METHOD_DEFLATE => {
                let mut decoder = DeflateDecoder::new(compressed);
                let mut decoded = Vec::new();
                let limit = (uncompressed_size as u64).saturating_add(1);
                decoder
                    .by_ref()
                    .take(limit)
                    .read_to_end(&mut decoded)
                    .map_err(|e| format!("deflate decode failed for {name:?}: {e}"))?;
                if decoded.len() != uncompressed_size as usize {
                    return Err(format!(
                        "deflate decoded size {} != expected {uncompressed_size} for {name:?}",
                        decoded.len()
                    ));
                }
                decoded
            }
            other => {
                return Err(format!(
                    "unsupported zip compression method {other} for {name:?}"
                ))
            }
        };

        let mut hasher = Hasher::new();
        hasher.update(&payload);
        let actual_crc = hasher.finalize();
        if actual_crc != crc32 {
            return Err(format!(
                "CRC-32 mismatch for {name:?}: expected 0x{crc32:08x}, got 0x{actual_crc:08x}"
            ));
        }

        extracted.push((name, payload));
    }

    if cd_cursor != cd_end {
        return Err("zip central directory contains unexpected trailing bytes".to_string());
    }
    if lfh_cursor != cd_start {
        return Err("zip local file section does not end at central directory offset".to_string());
    }

    Ok(extracted)
}

#[cfg(test)]
mod tests {
    use super::*;
    use hwbox_proto::hash::sha256_hex;

    #[test]
    fn archive_format_parse_accepts_supported_and_rejects_others() {
        assert_eq!(ArchiveFormat::parse("tar.gz"), Ok(ArchiveFormat::TarGz));
        assert_eq!(ArchiveFormat::parse("tgz"), Ok(ArchiveFormat::TarGz));
        assert_eq!(ArchiveFormat::parse("  TAR.GZ "), Ok(ArchiveFormat::TarGz));
        assert_eq!(ArchiveFormat::parse("TgZ"), Ok(ArchiveFormat::TarGz));
        assert_eq!(ArchiveFormat::parse("zip"), Ok(ArchiveFormat::Zip));
        assert_eq!(ArchiveFormat::parse(" ZIP\n"), Ok(ArchiveFormat::Zip));

        for bad in ["", "   ", "tar", "7z", "gz", "rar", "tar.bz2"] {
            let err = ArchiveFormat::parse(bad).expect_err("format should be rejected");
            assert!(
                err.contains("invalid_archive_format"),
                "missing error tag for {bad:?}: {err}"
            );
            assert!(
                err.contains("invalid --format"),
                "missing flag hint for {bad:?}: {err}"
            );
            assert!(
                err.contains("tar.gz|tgz|zip"),
                "missing allowed list for {bad:?}: {err}"
            );
        }
    }

    #[test]
    fn archive_format_path_hint_and_resolve_detect_conflicts() {
        assert_eq!(
            ArchiveFormat::from_path_hint(Path::new("/tmp/out.zip")),
            Some(ArchiveFormat::Zip)
        );
        assert_eq!(
            ArchiveFormat::from_path_hint(Path::new("BUNDLE.ZIP")),
            Some(ArchiveFormat::Zip)
        );
        assert_eq!(
            ArchiveFormat::from_path_hint(Path::new("/tmp/out.tar.gz")),
            Some(ArchiveFormat::TarGz)
        );
        assert_eq!(
            ArchiveFormat::from_path_hint(Path::new("out.TGZ")),
            Some(ArchiveFormat::TarGz)
        );
        assert_eq!(
            ArchiveFormat::from_path_hint(Path::new("/tmp/out.tar")),
            None
        );
        assert_eq!(ArchiveFormat::from_path_hint(Path::new("noext")), None);

        // Explicit format wins and reports conflict only when path hint disagrees.
        assert_eq!(
            ArchiveFormat::resolve(
                Some(ArchiveFormat::Zip),
                Some(Path::new("a.tar.gz")),
                ArchiveFormat::TarGz
            ),
            (ArchiveFormat::Zip, true)
        );
        assert_eq!(
            ArchiveFormat::resolve(
                Some(ArchiveFormat::TarGz),
                Some(Path::new("a.zip")),
                ArchiveFormat::TarGz
            ),
            (ArchiveFormat::TarGz, true)
        );
        assert_eq!(
            ArchiveFormat::resolve(
                Some(ArchiveFormat::TarGz),
                Some(Path::new("a.tgz")),
                ArchiveFormat::Zip
            ),
            (ArchiveFormat::TarGz, false)
        );
        assert_eq!(
            ArchiveFormat::resolve(
                Some(ArchiveFormat::Zip),
                Some(Path::new("a.bin")),
                ArchiveFormat::TarGz
            ),
            (ArchiveFormat::Zip, false)
        );
        assert_eq!(
            ArchiveFormat::resolve(None, Some(Path::new("a.zip")), ArchiveFormat::TarGz),
            (ArchiveFormat::Zip, false)
        );
        assert_eq!(
            ArchiveFormat::resolve(None, Some(Path::new("a.bin")), ArchiveFormat::Zip),
            (ArchiveFormat::Zip, false)
        );
        assert_eq!(
            ArchiveFormat::resolve(None, None, ArchiveFormat::TarGz),
            (ArchiveFormat::TarGz, false)
        );
        assert_eq!(ArchiveFormat::TarGz.as_str(), "tar.gz");
        assert_eq!(ArchiveFormat::TarGz.extension(), "tar.gz");
        assert_eq!(ArchiveFormat::Zip.as_str(), "zip");
        assert_eq!(ArchiveFormat::Zip.extension(), "zip");
    }

    #[test]
    fn inspect_cmd_quotes_posix_single_quotes_safely() {
        let tar_cmd =
            ArchiveFormat::TarGz.inspect_cmd("/tmp/diag.tar.gz", "diag-root", "GRAB_SUMMARY.txt");
        assert_eq!(
            tar_cmd,
            "tar -tzf '/tmp/diag.tar.gz' && tar -xOzf '/tmp/diag.tar.gz' 'diag-root/GRAB_SUMMARY.txt'"
        );

        let zip_cmd = ArchiveFormat::Zip.inspect_cmd(
            "/tmp/it's a bundle.zip",
            "root'dir",
            "GRAB_SUMMARY.txt",
        );
        assert_eq!(
            zip_cmd,
            "unzip -l '/tmp/it'\\''s a bundle.zip' && unzip -p '/tmp/it'\\''s a bundle.zip' 'root'\\''dir/GRAB_SUMMARY.txt'"
        );
    }

    #[test]
    fn deterministic_zip_is_order_independent_and_round_trips_unicode_and_empty_entries() {
        let entries_a = vec![
            (
                "diag/中文目录/测试-🚀.txt".to_string(),
                "你好，世界\n".as_bytes().to_vec(),
            ),
            ("diag/empty.txt".to_string(), Vec::new()),
            ("diag/one.bin".to_string(), vec![0x42]),
            (
                "diag/a/b/manifest.json".to_string(),
                b"{\"ok\":true}\n".to_vec(),
            ),
        ];
        let mut entries_b = entries_a.clone();
        entries_b.reverse();

        let zip_a = build_deterministic_zip(entries_a).expect("build zip_a");
        let zip_b = build_deterministic_zip(entries_b).expect("build zip_b");
        assert_eq!(zip_a, zip_b);
        assert_eq!(sha256_hex(&zip_a), sha256_hex(&zip_b));

        // Check compression methods in local headers: empty.txt uses Store (0), others Deflate (8).
        let extracted = verify_and_extract_zip(&zip_a).expect("verify zip");
        assert_eq!(
            extracted,
            vec![
                (
                    "diag/a/b/manifest.json".to_string(),
                    b"{\"ok\":true}\n".to_vec()
                ),
                ("diag/empty.txt".to_string(), Vec::new()),
                ("diag/one.bin".to_string(), vec![0x42]),
                (
                    "diag/中文目录/测试-🚀.txt".to_string(),
                    "你好，世界\n".as_bytes().to_vec()
                ),
            ]
        );

        // Locate empty.txt LFH after manifest.json LFH and confirm method == 0 (Stored).
        let manifest_comp_len = read_u32_le(&zip_a, 18).expect("manifest comp len") as usize;
        let manifest_name_len = read_u16_le(&zip_a, 26).expect("manifest name len") as usize;
        let empty_lfh = 30 + manifest_name_len + manifest_comp_len;
        assert_eq!(
            read_u16_le(&zip_a, empty_lfh + 8).expect("empty method"),
            ZIP_METHOD_STORE
        );
        assert_eq!(
            read_u32_le(&zip_a, empty_lfh + 18).expect("empty comp len"),
            0
        );
        assert_eq!(
            read_u16_le(&zip_a, 8).expect("manifest method"),
            ZIP_METHOD_DEFLATE
        );
        assert_eq!(read_u16_le(&zip_a, 6).expect("utf8 flag"), ZIP_FLAG_UTF8);
    }

    #[test]
    fn empty_zip_and_dual_format_dispatch_work() {
        let empty_zip = build_deterministic_zip(Vec::new()).expect("empty zip");
        assert_eq!(empty_zip.len(), 22);
        assert!(verify_and_extract_zip(&empty_zip)
            .expect("verify empty")
            .is_empty());

        let sample = vec![("root/a.txt".to_string(), b"payload\n".to_vec())];
        let tar_bytes = build_deterministic_archive(sample.clone(), ArchiveFormat::TarGz)
            .expect("dispatch tar.gz");
        assert!(tar_bytes.starts_with(&[0x1F, 0x8B]));

        let zip_bytes =
            build_deterministic_archive(sample, ArchiveFormat::Zip).expect("dispatch zip");
        assert!(zip_bytes.starts_with(&[0x50, 0x4B, 0x03, 0x04]));
        assert_eq!(
            verify_and_extract_zip(&zip_bytes).expect("verify dispatched zip"),
            vec![("root/a.txt".to_string(), b"payload\n".to_vec())]
        );
    }

    #[test]
    fn zip_rejects_unsafe_paths_and_duplicates() {
        let bad_paths = [
            "",
            "/abs/file.txt",
            "trailing/",
            "dir\\file.txt",
            "C:relative.txt",
            "d:/abs.txt",
            "../escape.txt",
            "a/../b.txt",
            "./dot.txt",
            "a/./b.txt",
            "a//b.txt",
            "bad\0name.txt",
            "bad\nname.txt",
            "bad\x7fname.txt",
        ];
        for p in bad_paths {
            assert!(
                build_deterministic_zip(vec![(p.to_string(), b"x".to_vec())]).is_err(),
                "expected rejection for path {p:?}"
            );
        }

        let dup = vec![
            ("root/same.txt".to_string(), b"1".to_vec()),
            ("root/same.txt".to_string(), b"2".to_vec()),
        ];
        let err = build_deterministic_zip(dup).expect_err("duplicate path must fail");
        assert!(err.contains("duplicate"), "unexpected error: {err}");
    }

    #[test]
    fn verify_and_extract_zip_rejects_corruption_and_trailing_garbage() {
        let zip = build_deterministic_zip(vec![(
            "root/data.txt".to_string(),
            b"deterministic content for crc test\n".to_vec(),
        )])
        .expect("build zip");

        // Flip a bit in LFH & CDH CRC-32 to trigger CRC mismatch after matching LFH/CDH check.
        let mut bad_crc = zip.clone();
        bad_crc[14] ^= 0x01;
        let cd_offset = read_u32_le(&bad_crc, bad_crc.len() - 6).expect("cd offset") as usize;
        bad_crc[cd_offset + 16] ^= 0x01;
        let err = verify_and_extract_zip(&bad_crc).expect_err("corrupted CRC must fail");
        assert!(err.contains("CRC-32 mismatch"), "unexpected error: {err}");

        // Append trailing garbage byte after EOCD.
        let mut trailing = zip.clone();
        trailing.push(0x00);
        assert!(verify_and_extract_zip(&trailing).is_err());

        // Truncate before EOCD.
        assert!(verify_and_extract_zip(&zip[..10]).is_err());
    }
}
