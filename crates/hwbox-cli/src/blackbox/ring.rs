//! Pre-allocated fixed-size CRC32 ring file with power-loss torn-slot recovery.

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use hwbox_os::read_regular_file_bounded;
use hwbox_proto::ingest::{IngestFrameV1, FRAME_SIZE};

const ZERO_CHUNK_BYTES: usize = 64 * 1024;

/// Hard upper bound (64 MiB) for safe read-only ring scans in [`RingBuffer::read_valid_frames`].
pub const MAX_RING_READ_BYTES: usize = 64 * 1024 * 1024;

/// Fixed-size pre-allocated ring buffer storing 256-byte `IngestFrameV1` slots.
#[derive(Debug)]
pub struct RingBuffer {
    file: File,
    path: PathBuf,
    total_slots: usize,
    #[allow(dead_code)]
    file_len: usize,
    next_seq: u64,
}

impl RingBuffer {
    /// Open or create a fixed-size ring file at `path`.
    ///
    /// File length is rounded down to a multiple of `FRAME_SIZE` (256 bytes),
    /// with a minimum of one slot (256 bytes). Existing valid frames are scanned
    /// to initialize `next_seq = max_seq + 1` (minimum 1).
    pub fn open_or_create(path: &Path, size_bytes: usize) -> Result<Self, String> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|e| {
                    format!("failed to create ring parent dir {}: {e}", parent.display())
                })?;
            }
        }

        let total_slots = (size_bytes / FRAME_SIZE).max(1);
        let target_len = total_slots
            .checked_mul(FRAME_SIZE)
            .ok_or_else(|| "ring size overflow".to_string())?;

        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path)
            .map_err(|e| format!("failed to open ring {}: {e}", path.display()))?;

        let existing_len = file
            .metadata()
            .map_err(|e| format!("failed to stat ring {}: {e}", path.display()))?
            .len();
        let target_len_u64 = target_len as u64;

        if existing_len < target_len_u64 {
            file.seek(SeekFrom::Start(existing_len))
                .map_err(|e| format!("failed to seek ring {}: {e}", path.display()))?;
            let zero_buf = vec![0u8; ZERO_CHUNK_BYTES];
            let mut remaining = target_len_u64 - existing_len;
            while remaining > 0 {
                let to_write = usize::try_from(remaining.min(ZERO_CHUNK_BYTES as u64))
                    .unwrap_or(ZERO_CHUNK_BYTES);
                file.write_all(&zero_buf[..to_write])
                    .map_err(|e| format!("failed to pre-allocate ring {}: {e}", path.display()))?;
                remaining -= to_write as u64;
            }
            file.sync_all().map_err(|e| {
                format!("failed to sync pre-allocated ring {}: {e}", path.display())
            })?;
        } else if existing_len > target_len_u64 {
            file.set_len(target_len_u64)
                .map_err(|e| format!("failed to resize ring {}: {e}", path.display()))?;
            file.sync_all()
                .map_err(|e| format!("failed to sync resized ring {}: {e}", path.display()))?;
        }

        let max_seq = scan_max_valid_seq(&mut file, target_len)?;
        let next_seq = max_seq.saturating_add(1).max(1);

        Ok(Self {
            file,
            path: path.to_path_buf(),
            total_slots,
            file_len: target_len,
            next_seq,
        })
    }

    /// Encode and write a single 256-byte frame into its deterministic ring slot
    /// without ever changing the file size.
    pub fn write_frame(&mut self, frame: &IngestFrameV1) -> Result<(), String> {
        let encoded = frame.encode();
        let slot_index = (frame.seq % (self.total_slots as u64)) as usize;
        let offset = (slot_index * FRAME_SIZE) as u64;

        self.file
            .seek(SeekFrom::Start(offset))
            .map_err(|e| format!("failed to seek ring slot in {}: {e}", self.path.display()))?;
        self.file
            .write_all(&encoded)
            .map_err(|e| format!("failed to write ring slot in {}: {e}", self.path.display()))?;
        self.file
            .flush()
            .map_err(|e| format!("failed to flush ring {}: {e}", self.path.display()))?;

        if frame.seq >= self.next_seq {
            self.next_seq = frame.seq.saturating_add(1);
        }
        Ok(())
    }

    /// Read all valid frames (`IngestFrameV1::decode` ok and `seq > 0`) from `path`,
    /// rejecting symlinks/non-regular files and capping reads at [`MAX_RING_READ_BYTES`] (64 MiB),
    /// safely skipping zero, torn, or CRC-corrupted slots, sorted ascending by `seq`.
    pub fn read_valid_frames(path: &Path) -> Result<Vec<IngestFrameV1>, String> {
        let meta = fs::symlink_metadata(path)
            .map_err(|e| format!("failed to stat ring {}: {e}", path.display()))?;
        if meta.file_type().is_symlink() {
            return Err(format!(
                "refusing to follow symlink ring {}",
                path.display()
            ));
        }
        if !meta.file_type().is_file() {
            return Err(format!("ring {} is not a regular file", path.display()));
        }
        if meta.len() > MAX_RING_READ_BYTES as u64 {
            return Err(format!(
                "ring {} exceeds 64 MiB read limit ({} bytes)",
                path.display(),
                meta.len()
            ));
        }
        let bytes = read_regular_file_bounded(path, MAX_RING_READ_BYTES).ok_or_else(|| {
            format!(
                "failed to safely read ring {} (bounded <= 64 MiB, O_NOFOLLOW)",
                path.display()
            )
        })?;

        let mut frames = Vec::new();
        for chunk in bytes.chunks_exact(FRAME_SIZE) {
            if let Ok(frame) = IngestFrameV1::decode(chunk) {
                if frame.seq > 0 {
                    frames.push(frame);
                }
            }
        }

        frames.sort_by_key(|f| f.seq);
        Ok(frames)
    }

    /// Allocate the next monotonic sequence number (`>= 1`).
    pub fn next_seq(&mut self) -> u64 {
        let seq = self.next_seq.max(1);
        self.next_seq = seq.saturating_add(1);
        seq
    }

    #[allow(dead_code)]
    pub fn total_slots(&self) -> usize {
        self.total_slots
    }

    #[allow(dead_code)]
    pub fn file_len(&self) -> usize {
        self.file_len
    }

    #[allow(dead_code)]
    pub fn path(&self) -> &Path {
        &self.path
    }
}

fn scan_max_valid_seq(file: &mut File, target_len: usize) -> Result<u64, String> {
    file.seek(SeekFrom::Start(0))
        .map_err(|e| format!("failed to seek ring for scan: {e}"))?;

    let mut max_seq = 0u64;
    let mut remaining = target_len;
    let mut buf = vec![0u8; FRAME_SIZE * 256];

    while remaining >= FRAME_SIZE {
        let to_read = remaining.min(buf.len());
        let aligned = (to_read / FRAME_SIZE) * FRAME_SIZE;
        let mut filled = 0usize;
        while filled < aligned {
            let n = file
                .read(&mut buf[filled..aligned])
                .map_err(|e| format!("failed to scan ring: {e}"))?;
            if n == 0 {
                break;
            }
            filled += n;
        }
        let valid_bytes = (filled / FRAME_SIZE) * FRAME_SIZE;
        for chunk in buf[..valid_bytes].chunks_exact(FRAME_SIZE) {
            if let Ok(frame) = IngestFrameV1::decode(chunk) {
                if frame.seq > max_seq {
                    max_seq = frame.seq;
                }
            }
        }
        if filled < aligned {
            break;
        }
        remaining -= aligned;
    }

    Ok(max_seq)
}

#[cfg(test)]
mod tests {
    use super::*;
    use hwbox_proto::ingest::PROVIDER_NATIVE;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_COUNTER: AtomicU64 = AtomicU64::new(1);

    fn temp_ring_path(tag: &str) -> (PathBuf, PathBuf) {
        let id = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "hwbox-ring-test-{}-{}-{}",
            std::process::id(),
            tag,
            id
        ));
        let _ = fs::remove_dir_all(&dir);
        (dir.clone(), dir.join("blackbox.ring"))
    }

    fn make_frame(seq: u64, temp_mc: i32) -> IngestFrameV1 {
        let mut f = IngestFrameV1::new_telemetry(
            seq,
            "11111111-2222-3333-4444-555555555555",
            seq * 1_000_000_000,
            1_700_000_000_000_000_000 + (seq as i64) * 1_000_000_000,
        );
        f.provider_kind = PROVIDER_NATIVE;
        f.set_cpu_temp_max_mc(Some(temp_mc));
        f
    }

    #[test]
    fn ring_fixed_size_wraparound_and_reopen_seq() {
        let (dir, path) = temp_ring_path("wrap");
        // Request 1100 bytes -> rounds down to 4 slots * 256 = 1024 bytes.
        let mut ring = RingBuffer::open_or_create(&path, 1100).expect("open ring");
        assert_eq!(ring.total_slots(), 4);
        assert_eq!(ring.file_len(), 1024);
        assert_eq!(fs::metadata(&path).unwrap().len(), 1024);

        // Write 10 frames across 4 slots -> slots retain seqs 7, 8, 9, 10.
        for i in 0..10 {
            let seq = ring.next_seq();
            assert_eq!(seq, i + 1);
            let f = make_frame(seq, 50_000 + (seq as i32) * 1_000);
            ring.write_frame(&f).expect("write frame");
            assert_eq!(fs::metadata(&path).unwrap().len(), 1024);
        }

        let frames = RingBuffer::read_valid_frames(&path).expect("read valid");
        let seqs: Vec<u64> = frames.iter().map(|f| f.seq).collect();
        assert_eq!(seqs, vec![7, 8, 9, 10]);
        assert_eq!(frames[3].cpu_temp_max_mc_opt(), Some(60_000));

        // Reopen existing ring -> next_seq continues at 11 without clobbering.
        drop(ring);
        let mut reopened = RingBuffer::open_or_create(&path, 1024).expect("reopen");
        assert_eq!(reopened.next_seq(), 11);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn ring_torn_slot_and_crc_corruption_recovery() {
        let (dir, path) = temp_ring_path("torn");
        let mut ring = RingBuffer::open_or_create(&path, FRAME_SIZE * 6).expect("open");
        for _ in 0..5 {
            let seq = ring.next_seq();
            ring.write_frame(&make_frame(seq, 65_000)).unwrap();
        }
        drop(ring);

        // Corrupt slot for seq 2 (1-bit CRC flip) and simulate torn half-written slot for seq 4.
        let mut raw = fs::read(&path).unwrap();
        let slot2 = 2 * FRAME_SIZE;
        raw[slot2 + 70] ^= 0x40;
        let slot4 = 4 * FRAME_SIZE;
        for b in &mut raw[slot4 + 128..slot4 + FRAME_SIZE] {
            *b = 0xAA;
        }
        fs::write(&path, &raw).unwrap();

        let recovered = RingBuffer::read_valid_frames(&path).expect("recover");
        let seqs: Vec<u64> = recovered.iter().map(|f| f.seq).collect();
        assert_eq!(seqs, vec![1, 3, 5]);

        // Reopen recovers max valid seq (5) -> next_seq starts at 6.
        let mut reopened = RingBuffer::open_or_create(&path, FRAME_SIZE * 6).expect("reopen");
        assert_eq!(reopened.next_seq(), 6);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn ring_minimum_size_is_one_slot() {
        let (dir, path) = temp_ring_path("min");
        let ring = RingBuffer::open_or_create(&path, 10).expect("open min");
        assert_eq!(ring.total_slots(), 1);
        assert_eq!(ring.file_len(), FRAME_SIZE);
        assert_eq!(fs::metadata(&path).unwrap().len(), FRAME_SIZE as u64);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn read_valid_frames_rejects_oversized_and_symlink_rings() {
        let (dir, path) = temp_ring_path("bounds");
        fs::create_dir_all(&dir).expect("mkdir");

        // > 64 MiB ring rejected without OOM
        let big = fs::File::create(&path).expect("create big ring");
        big.set_len((MAX_RING_READ_BYTES as u64) + 256)
            .expect("set_len > 64MiB");
        drop(big);
        let err = RingBuffer::read_valid_frames(&path).expect_err("oversized ring must fail");
        assert!(err.contains("64 MiB"), "unexpected err: {err}");

        #[cfg(unix)]
        {
            fs::remove_file(&path).unwrap();
            let target = dir.join("real.ring");
            let mut ring = RingBuffer::open_or_create(&target, FRAME_SIZE * 2).unwrap();
            let seq = ring.next_seq();
            ring.write_frame(&make_frame(seq, 50_000)).unwrap();
            drop(ring);
            std::os::unix::fs::symlink(&target, &path).unwrap();
            let sym_err = RingBuffer::read_valid_frames(&path).expect_err("symlink ring must fail");
            assert!(sym_err.contains("symlink"), "unexpected err: {sym_err}");
        }

        let _ = fs::remove_dir_all(&dir);
    }
}
