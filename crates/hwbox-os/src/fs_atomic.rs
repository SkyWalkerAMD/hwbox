//! Atomic file write (`tmp + sync_all + rename`) and trusted executable validation.

use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::traits::OsError;

static ATOMIC_TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Atomically write `data` to `path` by writing to a unique sibling temporary file, flushing with
/// `sync_all()`, and renaming into place.
pub fn write_file_atomic(path: &Path, data: &[u8]) -> Result<(), OsError> {
    write_file_atomic_mode(path, data, None)
}

/// Atomically write `data` to `path`, applying an explicit Unix permission mode (e.g. `0o644`)
/// on the temporary file **before** renaming it into place so the destination never exposes an
/// intermediate umask-dependent mode window.
pub fn write_file_atomic_mode(
    path: &Path,
    data: &[u8],
    unix_mode: Option<u32>,
) -> Result<(), OsError> {
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };

    fs::create_dir_all(parent).map_err(|e| map_fs_err(parent, e))?;

    let base_name = path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "file".to_string());
    let pid = std::process::id();
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);

    let (tmp_path, mut tmp_file) = create_unique_temp(parent, &base_name, pid, stamp, unix_mode)?;

    let write_res = (|| -> std::io::Result<()> {
        tmp_file.write_all(data)?;
        #[cfg(unix)]
        if let Some(mode) = unix_mode {
            use std::os::unix::fs::PermissionsExt;
            tmp_file.set_permissions(fs::Permissions::from_mode(mode))?;
        }
        #[cfg(not(unix))]
        let _ = unix_mode;
        tmp_file.sync_all()?;
        Ok(())
    })();

    drop(tmp_file);

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(map_fs_err(&tmp_path, err));
    }

    if let Err(rename_err) = rename_replace(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(map_fs_err(path, rename_err));
    }

    #[cfg(unix)]
    if let Ok(dir) = File::open(parent) {
        let _ = dir.sync_all();
    }

    Ok(())
}

fn create_unique_temp(
    parent: &Path,
    base_name: &str,
    pid: u32,
    stamp: u128,
    unix_mode: Option<u32>,
) -> Result<(PathBuf, File), OsError> {
    #[cfg(not(unix))]
    let _ = unix_mode;

    for _ in 0..64 {
        let seq = ATOMIC_TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let tmp_name = format!(".{base_name}.hwbox-tmp-{pid}-{stamp}-{seq}");
        let tmp_path = parent.join(tmp_name);

        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(libc::O_CLOEXEC);
            if let Some(mode) = unix_mode {
                opts.mode(mode);
            }
        }

        match opts.open(&tmp_path) {
            Ok(file) => return Ok((tmp_path, file)),
            Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(map_fs_err(&tmp_path, e)),
        }
    }

    Err(OsError::Io(format!(
        "failed to allocate unique temporary file in {}",
        parent.display()
    )))
}

#[cfg(not(windows))]
fn rename_replace(tmp_path: &Path, dest: &Path) -> std::io::Result<()> {
    fs::rename(tmp_path, dest)
}

#[cfg(windows)]
fn rename_replace(tmp_path: &Path, dest: &Path) -> std::io::Result<()> {
    match fs::rename(tmp_path, dest) {
        Ok(()) => Ok(()),
        Err(_first_err) if dest.exists() => {
            let seq = ATOMIC_TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
            let backup_name = format!(
                ".{}.hwbox-bak-{}-{seq}",
                dest.file_name()
                    .map(|s| s.to_string_lossy().into_owned())
                    .unwrap_or_else(|| "file".to_string()),
                std::process::id()
            );
            let backup_path = dest
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."))
                .join(backup_name);

            fs::rename(dest, &backup_path)?;
            match fs::rename(tmp_path, dest) {
                Ok(()) => {
                    let _ = fs::remove_file(&backup_path);
                    Ok(())
                }
                Err(err) => {
                    let _ = fs::rename(&backup_path, dest);
                    Err(err)
                }
            }
        }
        Err(err) => Err(err),
    }
}

fn map_fs_err(path: &Path, err: std::io::Error) -> OsError {
    match err.kind() {
        ErrorKind::NotFound => OsError::NotFound(path.display().to_string()),
        ErrorKind::PermissionDenied => OsError::PermissionDenied(path.display().to_string()),
        _ => OsError::Io(format!("{}: {err}", path.display())),
    }
}

/// Pure policy validator for drop-in executable metadata.
pub fn validate_exec_metadata(
    is_abs: bool,
    is_symlink: bool,
    is_file: bool,
    uid: u32,
    mode: u32,
    require_root_owned: bool,
) -> Result<(), OsError> {
    if !is_abs {
        return Err(OsError::SecurityViolation(
            "executable path must be absolute".to_string(),
        ));
    }
    if is_symlink {
        return Err(OsError::SecurityViolation(
            "executable must not be a symlink".to_string(),
        ));
    }
    if !is_file {
        return Err(OsError::SecurityViolation(
            "executable must be a regular file".to_string(),
        ));
    }
    if require_root_owned {
        if uid != 0 {
            return Err(OsError::SecurityViolation(
                "executable must be owned by root (uid 0)".to_string(),
            ));
        }
        if (mode & 0o022) != 0 {
            return Err(OsError::SecurityViolation(
                "executable must not be group- or world-writable (mode & 0o022 != 0)".to_string(),
            ));
        }
    }
    Ok(())
}

/// Inspect `path` using `symlink_metadata` and enforce trusted-executable security invariants.
pub fn verify_trusted_executable(path: &Path, require_root_owned: bool) -> Result<(), OsError> {
    if !path.is_absolute() {
        return Err(OsError::SecurityViolation(
            "executable path must be absolute".to_string(),
        ));
    }

    let meta = fs::symlink_metadata(path).map_err(|e| map_fs_err(path, e))?;
    let file_type = meta.file_type();
    let is_symlink = file_type.is_symlink();
    let is_file = file_type.is_file();

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        validate_exec_metadata(
            true,
            is_symlink,
            is_file,
            meta.uid(),
            meta.mode(),
            require_root_owned,
        )
    }

    #[cfg(not(unix))]
    {
        validate_exec_metadata(true, is_symlink, is_file, 0, 0o755, false)?;
        if require_root_owned {
            return Err(OsError::SecurityViolation(
                "root ownership cannot be verified on non-Unix host".to_string(),
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn atomic_write_creates_and_overwrites() {
        let dir = std::env::temp_dir().join(format!("hwbox-atomic-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let file = dir.join("nested").join("state.json");

        write_file_atomic(&file, b"{\"v\":1}\n").unwrap();
        assert_eq!(fs::read(&file).unwrap(), b"{\"v\":1}\n");

        write_file_atomic(&file, b"{\"v\":2}\n").unwrap();
        assert_eq!(fs::read(&file).unwrap(), b"{\"v\":2}\n");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn atomic_write_mode_applies_0600_at_temp_open_time_and_final_file() {
        let dir =
            std::env::temp_dir().join(format!("hwbox-atomic-mode-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");

        // 1. Verify create_unique_temp applies 0o600 immediately at open() time (zero 0o644 race window).
        let (tmp_path, tmp_file) =
            create_unique_temp(&dir, "secret.tar.gz", std::process::id(), 1, Some(0o600))
                .expect("create_unique_temp 0600");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let open_mode = tmp_file
                .metadata()
                .expect("stat newly opened temp file")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(
                open_mode, 0o600,
                "temp file must be created atomically with mode 0o600 at open() time, got {open_mode:o}"
            );
        }
        drop(tmp_file);
        let _ = fs::remove_file(&tmp_path);

        // 2. Verify write_file_atomic_mode preserves content and 0o600 mode on final path.
        let final_file = dir.join("raw-id.tar.gz");
        write_file_atomic_mode(&final_file, b"sensitive-payload", Some(0o600))
            .expect("write_file_atomic_mode 0600");
        assert_eq!(fs::read(&final_file).unwrap(), b"sensitive-payload");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let final_mode = fs::metadata(&final_file)
                .expect("stat final file")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(final_mode, 0o600);
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn validate_exec_metadata_rules() {
        assert!(validate_exec_metadata(true, false, true, 0, 0o755, true).is_ok());
        assert!(validate_exec_metadata(true, false, true, 0, 0o500, true).is_ok());
        assert!(validate_exec_metadata(true, false, true, 1000, 0o777, false).is_ok());

        assert!(matches!(
            validate_exec_metadata(false, false, true, 0, 0o755, true),
            Err(OsError::SecurityViolation(_))
        ));
        assert!(matches!(
            validate_exec_metadata(true, true, false, 0, 0o755, true),
            Err(OsError::SecurityViolation(_))
        ));
        assert!(matches!(
            validate_exec_metadata(true, false, false, 0, 0o755, true),
            Err(OsError::SecurityViolation(_))
        ));
        assert!(matches!(
            validate_exec_metadata(true, false, true, 1000, 0o755, true),
            Err(OsError::SecurityViolation(_))
        ));
        assert!(matches!(
            validate_exec_metadata(true, false, true, 0, 0o775, true),
            Err(OsError::SecurityViolation(_))
        ));
        assert!(matches!(
            validate_exec_metadata(true, false, true, 0, 0o757, true),
            Err(OsError::SecurityViolation(_))
        ));
    }
}
