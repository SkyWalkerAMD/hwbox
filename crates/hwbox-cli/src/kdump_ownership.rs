//! Cross-boot `kdump_ownership.json` sidecar ledger (<= 16 KiB, max 32 entries LRU, atomic `0644`).

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use hwbox_os::fs_atomic::write_file_atomic_mode;
use hwbox_os::read_regular_file_bounded;
use serde::{Deserialize, Serialize};

pub const KDUMP_OWNERSHIP_FILENAME: &str = "kdump_ownership.json";
pub const MAX_KDUMP_OWNERSHIP_BYTES: usize = 16 * 1024;
pub const MAX_KDUMP_OWNERSHIP_ENTRIES: usize = 32;

const LEDGER_SCHEMA_VERSION: u32 = 1;

fn default_schema_version() -> u32 {
    LEDGER_SCHEMA_VERSION
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct KdumpOwnershipFile {
    #[serde(default = "default_schema_version")]
    schema_version: u32,
    #[serde(default)]
    owners: BTreeMap<String, String>,
    #[serde(default)]
    order: Vec<String>,
}

impl Default for KdumpOwnershipFile {
    fn default() -> Self {
        Self {
            schema_version: LEDGER_SCHEMA_VERSION,
            owners: BTreeMap::new(),
            order: Vec::new(),
        }
    }
}

/// Build the deterministic ownership ledger key `<entry_name>:<mtime_s_or_0>`.
pub fn kdump_entry_key(entry_name: &str, mtime_s: Option<i64>) -> String {
    format!("{}:{}", entry_name, mtime_s.unwrap_or(0))
}

fn load_ledger_file(path: &Path) -> Option<KdumpOwnershipFile> {
    let buf = read_regular_file_bounded(path, MAX_KDUMP_OWNERSHIP_BYTES)?;
    let mut parsed: KdumpOwnershipFile = serde_json::from_slice(&buf).ok()?;
    parsed
        .owners
        .retain(|k, v| !k.trim().is_empty() && !v.trim().is_empty());

    let mut clean_order: Vec<String> = Vec::with_capacity(parsed.owners.len());
    for k in parsed.order {
        if parsed.owners.contains_key(&k) && !clean_order.iter().any(|existing| existing == &k) {
            clean_order.push(k);
        }
    }
    for k in parsed.owners.keys() {
        if !clean_order.iter().any(|existing| existing == k) {
            clean_order.push(k.clone());
        }
    }
    parsed.order = clean_order;
    parsed.schema_version = LEDGER_SCHEMA_VERSION;
    Some(parsed)
}

fn serialize_bounded(file: &KdumpOwnershipFile) -> Result<Vec<u8>, String> {
    let mut pretty = serde_json::to_vec_pretty(file)
        .map_err(|e| format!("failed to serialize {KDUMP_OWNERSHIP_FILENAME}: {e}"))?;
    pretty.push(b'\n');
    if pretty.len() <= MAX_KDUMP_OWNERSHIP_BYTES {
        return Ok(pretty);
    }

    let mut compact = serde_json::to_vec(file)
        .map_err(|e| format!("failed to serialize compact {KDUMP_OWNERSHIP_FILENAME}: {e}"))?;
    compact.push(b'\n');
    Ok(compact)
}

/// Look up the owning `boot_id` for `(entry_name, mtime_s)` from `<state_dir>/kdump_ownership.json`.
///
/// Rejects symlinks, non-regular files, and files exceeding [`MAX_KDUMP_OWNERSHIP_BYTES`] (16 KiB),
/// returning `None` gracefully when missing or corrupt.
pub fn lookup_kdump_owner(
    state_dir: &Path,
    entry_name: &str,
    mtime_s: Option<i64>,
) -> Option<String> {
    let path = state_dir.join(KDUMP_OWNERSHIP_FILENAME);
    let file = load_ledger_file(&path)?;
    let key = kdump_entry_key(entry_name, mtime_s);
    file.owners.get(&key).cloned()
}

/// Record ownership of accepted `/var/crash` entries for `owner_boot_id` in
/// `<state_dir>/kdump_ownership.json`.
///
/// Preserves any existing ownership already claimed by a different boot, maintains LRU order
/// capped at [`MAX_KDUMP_OWNERSHIP_ENTRIES`] (32) entries and [`MAX_KDUMP_OWNERSHIP_BYTES`]
/// (16 KiB), rejects symlink or non-regular targets, and writes atomically (`0644` on Unix).
pub fn record_kdump_owners(
    state_dir: &Path,
    entries: &[(String, Option<i64>)],
    owner_boot_id: &str,
) -> Result<(), String> {
    let owner = owner_boot_id.trim();
    if entries.is_empty() || owner.is_empty() {
        return Ok(());
    }

    let path = state_dir.join(KDUMP_OWNERSHIP_FILENAME);
    if let Ok(existing_meta) = fs::symlink_metadata(&path) {
        if existing_meta.file_type().is_symlink() {
            return Err(format!(
                "refusing to write {}: target is a symlink",
                path.display()
            ));
        }
        if !existing_meta.file_type().is_file() {
            return Err(format!(
                "refusing to write {}: target is not a regular file",
                path.display()
            ));
        }
    }

    let mut file = load_ledger_file(&path).unwrap_or_default();
    let mut updated = false;

    for (entry_name, mtime_s) in entries {
        if entry_name.trim().is_empty() {
            continue;
        }
        let key = kdump_entry_key(entry_name, *mtime_s);
        if let Some(existing_owner) = file.owners.get(&key) {
            if existing_owner != owner {
                // Preserve ownership already claimed by an earlier boot.
                continue;
            }
        } else {
            file.owners.insert(key.clone(), owner.to_string());
        }
        file.order.retain(|existing| existing != &key);
        file.order.push(key);
        updated = true;

        while file.owners.len() > MAX_KDUMP_OWNERSHIP_ENTRIES {
            if file.order.is_empty() {
                break;
            }
            let victim = file.order.remove(0);
            file.owners.remove(&victim);
        }
    }

    if !updated {
        return Ok(());
    }

    let mut bytes = serialize_bounded(&file)?;
    while bytes.len() > MAX_KDUMP_OWNERSHIP_BYTES && file.owners.len() > 1 {
        if file.order.is_empty() {
            break;
        }
        let victim = file.order.remove(0);
        file.owners.remove(&victim);
        bytes = serialize_bounded(&file)?;
    }
    if bytes.len() > MAX_KDUMP_OWNERSHIP_BYTES {
        return Err(format!(
            "{KDUMP_OWNERSHIP_FILENAME} payload ({} bytes) exceeds {} byte limit",
            bytes.len(),
            MAX_KDUMP_OWNERSHIP_BYTES
        ));
    }

    write_file_atomic_mode(&path, &bytes, Some(0o644))
        .map_err(|e| format!("failed to write {}: {e}", path.display()))?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static KDUMP_OWN_TEST_SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_state_dir(tag: &str) -> PathBuf {
        let id = KDUMP_OWN_TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "hwbox-kdump-own-test-{}-{tag}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    #[test]
    fn roundtrip_preserves_existing_owner_and_separates_by_mtime() {
        let dir = temp_state_dir("roundtrip");
        assert_eq!(
            kdump_entry_key("192.0.2.10-2026-12-06", None),
            "192.0.2.10-2026-12-06:0"
        );
        assert_eq!(
            kdump_entry_key("192.0.2.10-2026-12-06", Some(1_700_000_500)),
            "192.0.2.10-2026-12-06:1700000500"
        );

        // Empty entries / empty boot_id are no-ops
        record_kdump_owners(&dir, &[], "boot-a").expect("empty entries noop");
        record_kdump_owners(
            &dir,
            &[("192.0.2.10-2026-12-06".to_string(), Some(100))],
            "  ",
        )
        .expect("empty boot_id noop");
        assert!(!dir.join(KDUMP_OWNERSHIP_FILENAME).exists());

        // Record entry for boot-a
        record_kdump_owners(
            &dir,
            &[("192.0.2.10-2026-12-06".to_string(), Some(1_700_000_500))],
            "boot-a",
        )
        .expect("record boot-a");
        assert_eq!(
            lookup_kdump_owner(&dir, "192.0.2.10-2026-12-06", Some(1_700_000_500)).as_deref(),
            Some("boot-a")
        );
        // Different mtime does not collide
        assert_eq!(
            lookup_kdump_owner(&dir, "192.0.2.10-2026-12-06", Some(1_700_000_999)),
            None
        );

        // Attempting to record same key for boot-b preserves boot-a ownership
        record_kdump_owners(
            &dir,
            &[("192.0.2.10-2026-12-06".to_string(), Some(1_700_000_500))],
            "boot-b",
        )
        .expect("preserve boot-a");
        assert_eq!(
            lookup_kdump_owner(&dir, "192.0.2.10-2026-12-06", Some(1_700_000_500)).as_deref(),
            Some("boot-a")
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::symlink_metadata(dir.join(KDUMP_OWNERSHIP_FILENAME))
                .expect("stat")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o644);
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn enforces_lru_32_entry_cap_and_16k_byte_cap() {
        let dir = temp_state_dir("lru-32");
        for i in 1..=36u64 {
            let name = format!("192.0.2.10-2026-12-{i:02}");
            record_kdump_owners(&dir, &[(name, Some(1_700_000_000 + i as i64))], "boot-1")
                .expect("record entry");
        }

        // Entries 1..=4 evicted; entries 5..=36 retained (32 entries)
        for i in 1..=4u64 {
            let name = format!("192.0.2.10-2026-12-{i:02}");
            assert_eq!(
                lookup_kdump_owner(&dir, &name, Some(1_700_000_000 + i as i64)),
                None
            );
        }
        for i in 5..=36u64 {
            let name = format!("192.0.2.10-2026-12-{i:02}");
            assert_eq!(
                lookup_kdump_owner(&dir, &name, Some(1_700_000_000 + i as i64)).as_deref(),
                Some("boot-1")
            );
        }

        // Refresh entry 5 (same boot) then add entry 37 -> entry 6 evicted while entry 5 survives
        record_kdump_owners(
            &dir,
            &[("192.0.2.10-2026-12-05".to_string(), Some(1_700_000_005))],
            "boot-1",
        )
        .expect("refresh entry 5");
        record_kdump_owners(
            &dir,
            &[("192.0.2.10-2026-12-37".to_string(), Some(1_700_000_037))],
            "boot-1",
        )
        .expect("record entry 37");
        assert_eq!(
            lookup_kdump_owner(&dir, "192.0.2.10-2026-12-05", Some(1_700_000_005)).as_deref(),
            Some("boot-1")
        );
        assert_eq!(
            lookup_kdump_owner(&dir, "192.0.2.10-2026-12-06", Some(1_700_000_006)),
            None
        );

        // Enforce 16 KiB byte bound even with very long entry names
        let dir2 = temp_state_dir("byte-cap");
        let long_prefix = "x".repeat(450);
        for i in 0..32u64 {
            let name = format!("{long_prefix}-{i:02}");
            record_kdump_owners(
                &dir2,
                &[(name, Some(1_700_001_000 + i as i64))],
                "boot-long",
            )
            .expect("record long entry");
            let sz = fs::metadata(dir2.join(KDUMP_OWNERSHIP_FILENAME))
                .expect("stat")
                .len() as usize;
            assert!(
                sz <= MAX_KDUMP_OWNERSHIP_BYTES,
                "size {sz} exceeded {MAX_KDUMP_OWNERSHIP_BYTES}"
            );
        }
        assert_eq!(
            lookup_kdump_owner(&dir2, &format!("{long_prefix}-31"), Some(1_700_001_031)).as_deref(),
            Some("boot-long")
        );

        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&dir2);
    }

    #[test]
    fn rejects_corrupt_oversized_non_regular_and_symlink_targets() {
        let dir = temp_state_dir("guards");
        let path = dir.join(KDUMP_OWNERSHIP_FILENAME);

        // Corrupt JSON -> lookup returns None, record recovers cleanly
        fs::write(&path, b"{not valid json").expect("write corrupt");
        assert_eq!(lookup_kdump_owner(&dir, "entry-1", Some(100)), None);
        record_kdump_owners(&dir, &[("entry-1".to_string(), Some(100))], "boot-a")
            .expect("recover corrupt");
        assert_eq!(
            lookup_kdump_owner(&dir, "entry-1", Some(100)).as_deref(),
            Some("boot-a")
        );

        // Oversized (> 16 KiB) -> lookup returns None, record starts fresh <= 16 KiB
        fs::write(&path, vec![b' '; MAX_KDUMP_OWNERSHIP_BYTES + 256]).expect("write oversized");
        assert_eq!(lookup_kdump_owner(&dir, "entry-1", Some(100)), None);
        record_kdump_owners(&dir, &[("entry-2".to_string(), Some(200))], "boot-b")
            .expect("recover oversized");
        assert!(fs::metadata(&path).expect("stat").len() as usize <= MAX_KDUMP_OWNERSHIP_BYTES);
        assert_eq!(
            lookup_kdump_owner(&dir, "entry-2", Some(200)).as_deref(),
            Some("boot-b")
        );

        // Non-regular directory at target -> rejected on lookup and record
        fs::remove_file(&path).expect("rm");
        fs::create_dir_all(&path).expect("mkdir");
        assert_eq!(lookup_kdump_owner(&dir, "entry-2", Some(200)), None);
        assert!(
            record_kdump_owners(&dir, &[("entry-3".to_string(), Some(300))], "boot-c").is_err()
        );
        fs::remove_dir_all(&path).expect("rmdir");

        #[cfg(unix)]
        {
            let outside = dir.join("outside.json");
            fs::write(&outside, b"{}").expect("write outside");
            std::os::unix::fs::symlink(&outside, &path).expect("symlink");
            assert_eq!(lookup_kdump_owner(&dir, "entry-2", Some(200)), None);
            assert!(
                record_kdump_owners(&dir, &[("entry-3".to_string(), Some(300))], "boot-c").is_err()
            );
        }

        let _ = fs::remove_dir_all(&dir);
    }
}
