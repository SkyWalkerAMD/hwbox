//! Pure safe-Rust (`#![forbid(unsafe_code)]`) read-only SQLite 3 B-tree and WAL file reader.
//!
//! Designed specifically for zero-C-dependency, strictly read-only inspection of on-disk SQLite
//! databases (such as `/var/lib/rasdaemon/ras-mc_event.db` and its optional `-wal` sidecar)
//! without ever modifying the database or creating `-wal`/`-shm` files.

use std::collections::{HashMap, HashSet};
use std::fmt;

const SQLITE_HEADER_MAGIC: &[u8; 16] = b"SQLite format 3\0";
const SQLITE_HEADER_SIZE: usize = 100;
const MIN_PAGE_SIZE: usize = 512;
const MAX_PAGE_SIZE: usize = 65_536;
const MIN_USABLE_PAGE_SIZE: usize = 480;

const WAL_HEADER_SIZE: usize = 32;
const WAL_FRAME_HEADER_SIZE: usize = 24;
const WAL_MAGIC_LE_CHECKSUM: u32 = 0x377f_0682;
const WAL_MAGIC_BE_CHECKSUM: u32 = 0x377f_0683;
const WAL_FORMAT_VERSION: u32 = 3_007_000;

const PAGE_TYPE_TABLE_INTERIOR: u8 = 0x05;
const PAGE_TYPE_TABLE_LEAF: u8 = 0x0d;

/// Defensive traversal bounds against corrupt or adversarial database files.
const MAX_BTREE_DEPTH: usize = 64;
const MAX_BTREE_PAGES: usize = 100_000;
const MAX_OVERFLOW_PAGES: usize = 4_096;
const MAX_PAYLOAD_BYTES: usize = 16 * 1024 * 1024;
const MAX_RECORD_COLUMNS: usize = 4_096;
const MAX_WAL_FRAMES: usize = 65_536;
const MAX_SCHEMA_ROWS: usize = 4_096;

/// Errors returned while opening or scanning a read-only SQLite 3 database.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SqliteError {
    InvalidHeader(&'static str),
    CorruptPage(&'static str),
    Unsupported(&'static str),
    Io(String),
    LimitExceeded(&'static str),
}

impl fmt::Display for SqliteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidHeader(msg) => write!(f, "invalid SQLite header: {msg}"),
            Self::CorruptPage(msg) => write!(f, "corrupt SQLite page: {msg}"),
            Self::Unsupported(msg) => write!(f, "unsupported SQLite feature: {msg}"),
            Self::Io(msg) => write!(f, "SQLite I/O error: {msg}"),
            Self::LimitExceeded(msg) => write!(f, "SQLite safety limit exceeded: {msg}"),
        }
    }
}

impl std::error::Error for SqliteError {}

/// Random-access read-only byte source backing a SQLite 3 database file.
pub trait SqliteByteSource {
    fn len(&self) -> u64;

    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), SqliteError>;
}

impl SqliteByteSource for &[u8] {
    fn len(&self) -> u64 {
        (*self).len() as u64
    }

    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), SqliteError> {
        let start = usize::try_from(offset)
            .map_err(|_| SqliteError::Io("read offset overflow".to_string()))?;
        let end = start
            .checked_add(buf.len())
            .ok_or_else(|| SqliteError::Io("read range overflow".to_string()))?;
        if end > (*self).len() {
            return Err(SqliteError::Io(format!(
                "short read at offset {offset} (need {} bytes, len {})",
                buf.len(),
                (*self).len()
            )));
        }
        buf.copy_from_slice(&self[start..end]);
        Ok(())
    }
}

impl SqliteByteSource for Vec<u8> {
    fn len(&self) -> u64 {
        self.as_slice().len() as u64
    }

    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), SqliteError> {
        self.as_slice().read_exact_at(offset, buf)
    }
}

/// Decoded SQLite record column value.
#[derive(Debug, Clone, PartialEq)]
pub enum SqliteValue {
    Null,
    Integer(i64),
    Real(f64),
    Text(String),
    Blob(Vec<u8>),
}

impl SqliteValue {
    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Self::Integer(v) => Some(*v),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::Text(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub fn as_f64(&self) -> Option<f64> {
        match self {
            Self::Real(v) => Some(*v),
            Self::Integer(v) => Some(*v as f64),
            _ => None,
        }
    }

    pub fn as_blob(&self) -> Option<&[u8]> {
        match self {
            Self::Blob(b) => Some(b.as_slice()),
            _ => None,
        }
    }

    pub fn is_null(&self) -> bool {
        matches!(self, Self::Null)
    }
}

/// Single decoded row from a SQLite table B-tree leaf cell.
#[derive(Debug, Clone, PartialEq)]
pub struct SqliteRow {
    pub rowid: i64,
    pub values: Vec<SqliteValue>,
}

/// Schema metadata extracted from `sqlite_master` (`type = 'table'`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SqliteTableInfo {
    pub name: String,
    pub root_page: u32,
    pub columns: Vec<String>,
}

/// Pure safe-Rust read-only SQLite 3 database reader with optional atomic WAL overlay.
pub struct ReadOnlySqlite<'a> {
    db: &'a dyn SqliteByteSource,
    wal: Option<&'a [u8]>,
    page_size: usize,
    usable_size: usize,
    wal_pages: HashMap<u32, usize>,
    wal_committed_frames: usize,
    tables: Vec<SqliteTableInfo>,
}

impl<'a> ReadOnlySqlite<'a> {
    /// Open and validate a SQLite 3 database and optional WAL sidecar strictly read-only.
    pub fn open(db: &'a dyn SqliteByteSource, wal: Option<&'a [u8]>) -> Result<Self, SqliteError> {
        if db.len() < SQLITE_HEADER_SIZE as u64 {
            return Err(SqliteError::InvalidHeader(
                "database smaller than 100-byte SQLite header",
            ));
        }

        let mut hdr = [0u8; SQLITE_HEADER_SIZE];
        db.read_exact_at(0, &mut hdr)?;

        if &hdr[0..16] != SQLITE_HEADER_MAGIC {
            return Err(SqliteError::InvalidHeader("missing SQLite format 3 magic"));
        }

        let raw_page_size = u16::from_be_bytes([hdr[16], hdr[17]]);
        let page_size = decode_page_size(raw_page_size)?;

        let reserved = usize::from(hdr[20]);
        if reserved >= page_size || page_size - reserved < MIN_USABLE_PAGE_SIZE {
            return Err(SqliteError::InvalidHeader(
                "usable page size below SQLite minimum (480 bytes)",
            ));
        }
        let usable_size = page_size - reserved;

        // Embedded payload fractions are fixed in SQLite 3 (64, 32, 32).
        if hdr[21] != 64 || hdr[22] != 32 || hdr[23] != 32 {
            return Err(SqliteError::InvalidHeader(
                "unexpected SQLite payload fraction constants",
            ));
        }

        let text_encoding = u32::from_be_bytes([hdr[56], hdr[57], hdr[58], hdr[59]]);
        if text_encoding != 1 {
            return Err(SqliteError::Unsupported(
                "only UTF-8 SQLite text encoding (1) is supported",
            ));
        }

        let (wal_pages, wal_committed_frames) = match wal {
            Some(wal_bytes) => parse_wal_overlay(wal_bytes, page_size),
            None => (HashMap::new(), 0),
        };

        let mut reader = Self {
            db,
            wal,
            page_size,
            usable_size,
            wal_pages,
            wal_committed_frames,
            tables: Vec::new(),
        };

        // Ensure page 1 is actually readable (from WAL or main DB) before scanning sqlite_master.
        let mut page1 = vec![0u8; page_size];
        reader.read_page(1, &mut page1)?;

        // Parse sqlite_master rooted at page 1.
        let (schema_rows, _) = reader.scan_btree(1, MAX_SCHEMA_ROWS, false)?;
        let mut tables = Vec::new();
        for row in schema_rows {
            let obj_type = row.values.first().and_then(SqliteValue::as_str);
            if obj_type != Some("table") {
                continue;
            }
            let Some(name) = row.values.get(1).and_then(SqliteValue::as_str) else {
                continue;
            };
            let Some(root_i64) = row.values.get(3).and_then(SqliteValue::as_i64) else {
                continue;
            };
            let Ok(root_page) = u32::try_from(root_i64) else {
                continue;
            };
            if root_page == 0 {
                continue;
            }
            let columns = row
                .values
                .get(4)
                .and_then(SqliteValue::as_str)
                .map(parse_create_table_columns)
                .unwrap_or_default();

            tables.push(SqliteTableInfo {
                name: name.to_string(),
                root_page,
                columns,
            });
        }
        reader.tables = tables;

        Ok(reader)
    }

    /// Database page size in bytes (`512..=65536`).
    pub fn page_size(&self) -> usize {
        self.page_size
    }

    /// Number of committed WAL frames overlaid onto the main database.
    pub fn wal_committed_frames(&self) -> usize {
        self.wal_committed_frames
    }

    /// All tables discovered in `sqlite_master`.
    pub fn tables(&self) -> &[SqliteTableInfo] {
        &self.tables
    }

    /// Look up table metadata by name (case-insensitive, matching SQLite semantics).
    pub fn table(&self, table_name: &str) -> Option<&SqliteTableInfo> {
        self.tables
            .iter()
            .find(|t| t.name.eq_ignore_ascii_case(table_name))
    }

    /// Scan up to `max_rows` rows from `table_name` in ascending `rowid` B-tree order.
    pub fn scan_table(
        &self,
        table_name: &str,
        max_rows: usize,
    ) -> Result<Vec<SqliteRow>, SqliteError> {
        let Some(info) = self.table(table_name) else {
            return Ok(Vec::new());
        };
        if max_rows == 0 {
            return Ok(Vec::new());
        }
        let (rows, _) = self.scan_btree(info.root_page, max_rows, false)?;
        Ok(rows)
    }

    /// Scan up to the newest `max_rows` rows from `table_name` (walking the B-tree in reverse),
    /// returning `(rows_in_ascending_rowid_order, truncated)`.
    pub fn scan_table_latest(
        &self,
        table_name: &str,
        max_rows: usize,
    ) -> Result<(Vec<SqliteRow>, bool), SqliteError> {
        let Some(info) = self.table(table_name) else {
            return Ok((Vec::new(), false));
        };
        if max_rows == 0 {
            return Ok((Vec::new(), false));
        }
        let (mut rows, truncated) = self.scan_btree(info.root_page, max_rows, true)?;
        rows.reverse();
        Ok((rows, truncated))
    }

    fn read_page(&self, page_no: u32, buf: &mut [u8]) -> Result<(), SqliteError> {
        if page_no == 0 {
            return Err(SqliteError::CorruptPage("page number 0 is invalid"));
        }
        if buf.len() != self.page_size {
            return Err(SqliteError::CorruptPage("page buffer size mismatch"));
        }
        if let (Some(&wal_offset), Some(wal_bytes)) = (self.wal_pages.get(&page_no), self.wal) {
            let end = wal_offset
                .checked_add(self.page_size)
                .ok_or(SqliteError::CorruptPage("WAL payload offset overflow"))?;
            let slice = wal_bytes
                .get(wal_offset..end)
                .ok_or(SqliteError::CorruptPage("WAL payload slice out of bounds"))?;
            buf.copy_from_slice(slice);
            return Ok(());
        }

        let offset = u64::from(page_no - 1)
            .checked_mul(self.page_size as u64)
            .ok_or(SqliteError::CorruptPage("page byte offset overflow"))?;
        self.db.read_exact_at(offset, buf)
    }

    fn scan_btree(
        &self,
        root_page: u32,
        max_rows: usize,
        reverse: bool,
    ) -> Result<(Vec<SqliteRow>, bool), SqliteError> {
        let mut rows = Vec::new();
        let mut visited = HashSet::new();
        let mut pages_visited = 0usize;
        let mut truncated = false;

        self.walk_table_page(
            root_page,
            0,
            max_rows,
            reverse,
            &mut visited,
            &mut pages_visited,
            &mut rows,
            &mut truncated,
        )?;

        Ok((rows, truncated))
    }

    #[allow(clippy::too_many_arguments)]
    fn walk_table_page(
        &self,
        page_no: u32,
        depth: usize,
        max_rows: usize,
        reverse: bool,
        visited: &mut HashSet<u32>,
        pages_visited: &mut usize,
        rows: &mut Vec<SqliteRow>,
        truncated: &mut bool,
    ) -> Result<(), SqliteError> {
        if depth > MAX_BTREE_DEPTH {
            return Err(SqliteError::LimitExceeded("B-tree max depth exceeded"));
        }
        if !visited.insert(page_no) {
            return Err(SqliteError::CorruptPage("cycle detected in B-tree pages"));
        }
        *pages_visited += 1;
        if *pages_visited > MAX_BTREE_PAGES {
            return Err(SqliteError::LimitExceeded(
                "B-tree page visit limit exceeded",
            ));
        }

        let mut page = vec![0u8; self.page_size];
        self.read_page(page_no, &mut page)?;

        let hdr_off = if page_no == 1 { SQLITE_HEADER_SIZE } else { 0 };
        if hdr_off + 8 > self.usable_size {
            return Err(SqliteError::CorruptPage("B-tree page header out of bounds"));
        }

        let page_type = page[hdr_off];
        let cell_count = usize::from(u16::from_be_bytes([page[hdr_off + 3], page[hdr_off + 4]]));

        match page_type {
            PAGE_TYPE_TABLE_INTERIOR => {
                if hdr_off + 12 > self.usable_size {
                    return Err(SqliteError::CorruptPage(
                        "interior table page header out of bounds",
                    ));
                }
                let right_most = u32::from_be_bytes([
                    page[hdr_off + 8],
                    page[hdr_off + 9],
                    page[hdr_off + 10],
                    page[hdr_off + 11],
                ]);
                let ptr_start = hdr_off + 12;
                let ptr_bytes = cell_count
                    .checked_mul(2)
                    .ok_or(SqliteError::CorruptPage("cell pointer array overflow"))?;
                let ptr_end = ptr_start
                    .checked_add(ptr_bytes)
                    .ok_or(SqliteError::CorruptPage("cell pointer end overflow"))?;
                if ptr_end > self.usable_size {
                    return Err(SqliteError::CorruptPage(
                        "interior cell pointer array exceeds usable page size",
                    ));
                }

                let mut child_pages = Vec::with_capacity(cell_count + 1);
                for idx in 0..cell_count {
                    let p_off = ptr_start + idx * 2;
                    let cell_off = usize::from(u16::from_be_bytes([page[p_off], page[p_off + 1]]));
                    if cell_off < ptr_end || cell_off + 4 > self.usable_size {
                        return Err(SqliteError::CorruptPage(
                            "interior cell offset out of bounds",
                        ));
                    }
                    let left_child = u32::from_be_bytes([
                        page[cell_off],
                        page[cell_off + 1],
                        page[cell_off + 2],
                        page[cell_off + 3],
                    ]);
                    // Validate that the separator rowid varint is well-formed within usable page.
                    let _ = read_varint(&page[cell_off + 4..self.usable_size])?;
                    child_pages.push(left_child);
                }
                child_pages.push(right_most);

                if reverse {
                    child_pages.reverse();
                }

                // Drop `page` buffer before recursing to keep stack/heap footprint minimal.
                drop(page);

                for child in child_pages {
                    if *truncated {
                        break;
                    }
                    self.walk_table_page(
                        child,
                        depth + 1,
                        max_rows,
                        reverse,
                        visited,
                        pages_visited,
                        rows,
                        truncated,
                    )?;
                }
                Ok(())
            }
            PAGE_TYPE_TABLE_LEAF => {
                let ptr_start = hdr_off + 8;
                let ptr_bytes = cell_count
                    .checked_mul(2)
                    .ok_or(SqliteError::CorruptPage("cell pointer array overflow"))?;
                let ptr_end = ptr_start
                    .checked_add(ptr_bytes)
                    .ok_or(SqliteError::CorruptPage("cell pointer end overflow"))?;
                if ptr_end > self.usable_size {
                    return Err(SqliteError::CorruptPage(
                        "leaf cell pointer array exceeds usable page size",
                    ));
                }

                for step in 0..cell_count {
                    let idx = if reverse { cell_count - 1 - step } else { step };
                    if rows.len() >= max_rows {
                        *truncated = true;
                        break;
                    }
                    let p_off = ptr_start + idx * 2;
                    let cell_off = usize::from(u16::from_be_bytes([page[p_off], page[p_off + 1]]));
                    if cell_off < ptr_end || cell_off >= self.usable_size {
                        return Err(SqliteError::CorruptPage("leaf cell offset out of bounds"));
                    }
                    let row = self.decode_leaf_cell(&page[..self.usable_size], cell_off)?;
                    rows.push(row);
                }
                Ok(())
            }
            _ => Err(SqliteError::CorruptPage(
                "unexpected B-tree page type during table scan",
            )),
        }
    }

    fn decode_leaf_cell(
        &self,
        usable_page: &[u8],
        cell_off: usize,
    ) -> Result<SqliteRow, SqliteError> {
        let mut cursor = cell_off;
        let (payload_len_u64, n1) = read_varint(&usable_page[cursor..])?;
        cursor += n1;
        let (rowid_u64, n2) = read_varint(&usable_page[cursor..])?;
        cursor += n2;

        let payload_len = usize::try_from(payload_len_u64)
            .map_err(|_| SqliteError::LimitExceeded("cell payload size exceeds usize"))?;
        if payload_len > MAX_PAYLOAD_BYTES {
            return Err(SqliteError::LimitExceeded(
                "cell payload size exceeds maximum allowed payload",
            ));
        }

        let u = self.usable_size;
        let max_local = u - 35;
        let min_local = ((u - 12) * 32 / 255) - 23;

        let payload_owned: Vec<u8>;
        let payload_slice: &[u8] = if payload_len <= max_local {
            let end = cursor
                .checked_add(payload_len)
                .ok_or(SqliteError::CorruptPage("local payload end overflow"))?;
            usable_page
                .get(cursor..end)
                .ok_or(SqliteError::CorruptPage(
                    "local payload extends beyond usable page",
                ))?
        } else {
            let k = min_local + ((payload_len - min_local) % (u - 4));
            let local_len = if k <= max_local { k } else { min_local };
            let local_end = cursor
                .checked_add(local_len)
                .ok_or(SqliteError::CorruptPage("local overflow prefix overflow"))?;
            let ovf_ptr_end = local_end
                .checked_add(4)
                .ok_or(SqliteError::CorruptPage("overflow pointer overflow"))?;
            if ovf_ptr_end > usable_page.len() {
                return Err(SqliteError::CorruptPage(
                    "overflow cell extends beyond usable page",
                ));
            }
            let first_overflow = u32::from_be_bytes([
                usable_page[local_end],
                usable_page[local_end + 1],
                usable_page[local_end + 2],
                usable_page[local_end + 3],
            ]);

            payload_owned = self.assemble_overflow_payload(
                &usable_page[cursor..local_end],
                first_overflow,
                payload_len,
            )?;
            &payload_owned
        };

        let values = decode_record(payload_slice)?;
        Ok(SqliteRow {
            rowid: rowid_u64 as i64,
            values,
        })
    }

    fn assemble_overflow_payload(
        &self,
        local_prefix: &[u8],
        first_overflow_page: u32,
        total_len: usize,
    ) -> Result<Vec<u8>, SqliteError> {
        let mut out = Vec::with_capacity(total_len.min(64 * 1024));
        out.extend_from_slice(local_prefix);

        let chunk_cap = self.usable_size - 4;
        let mut next_page = first_overflow_page;
        let mut seen = HashSet::new();
        let mut page_buf = vec![0u8; self.page_size];

        while out.len() < total_len {
            if next_page == 0 {
                return Err(SqliteError::CorruptPage(
                    "overflow page chain terminated before payload complete",
                ));
            }
            if !seen.insert(next_page) {
                return Err(SqliteError::CorruptPage(
                    "cycle detected in overflow page chain",
                ));
            }
            if seen.len() > MAX_OVERFLOW_PAGES {
                return Err(SqliteError::LimitExceeded(
                    "overflow page chain length exceeded",
                ));
            }

            self.read_page(next_page, &mut page_buf)?;
            next_page = u32::from_be_bytes([page_buf[0], page_buf[1], page_buf[2], page_buf[3]]);
            let needed = total_len - out.len();
            let take = needed.min(chunk_cap);
            out.extend_from_slice(&page_buf[4..4 + take]);
        }

        Ok(out)
    }
}

fn decode_page_size(raw: u16) -> Result<usize, SqliteError> {
    if raw == 1 {
        return Ok(MAX_PAGE_SIZE);
    }
    let size = usize::from(raw);
    if (MIN_PAGE_SIZE..=32_768).contains(&size) && size.is_power_of_two() {
        Ok(size)
    } else {
        Err(SqliteError::InvalidHeader(
            "page size is not a valid SQLite power of two (512..=65536)",
        ))
    }
}

/// Compute SQLite WAL running checksum over an 8-byte-aligned slice.
fn wal_checksum(init: (u32, u32), data: &[u8], big_endian: bool) -> (u32, u32) {
    let (mut s0, mut s1) = init;
    for chunk in data.chunks_exact(8) {
        let (x0, x1) = if big_endian {
            (
                u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]),
                u32::from_be_bytes([chunk[4], chunk[5], chunk[6], chunk[7]]),
            )
        } else {
            (
                u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]),
                u32::from_le_bytes([chunk[4], chunk[5], chunk[6], chunk[7]]),
            )
        };
        s0 = s0.wrapping_add(x0).wrapping_add(s1);
        s1 = s1.wrapping_add(x1).wrapping_add(s0);
    }
    (s0, s1)
}

/// Parse an optional SQLite WAL sidecar into a committed `page_no -> wal_payload_offset` map.
///
/// Follows strict atomic SQLite WAL recovery semantics:
/// - Empty or invalid/reset WAL header yields an empty overlay (safe fallback to main DB).
/// - Walks frames sequentially verifying `salt1`, `salt2`, and cumulative running checksum.
/// - Stops at first EOF, salt mismatch, or checksum mismatch (normal end of WAL).
/// - Only frames up to and including the last valid frame with `db_size_after_commit > 0`
///   are committed into the returned page map; trailing uncommitted frames are discarded.
fn parse_wal_overlay(wal: &[u8], expected_page_size: usize) -> (HashMap<u32, usize>, usize) {
    if wal.len() < WAL_HEADER_SIZE {
        return (HashMap::new(), 0);
    }

    let magic = u32::from_be_bytes([wal[0], wal[1], wal[2], wal[3]]);
    let big_endian_cksum = match magic {
        WAL_MAGIC_LE_CHECKSUM => false,
        WAL_MAGIC_BE_CHECKSUM => true,
        _ => return (HashMap::new(), 0),
    };

    let format_version = u32::from_be_bytes([wal[4], wal[5], wal[6], wal[7]]);
    if format_version != WAL_FORMAT_VERSION {
        return (HashMap::new(), 0);
    }

    let wal_page_size = u32::from_be_bytes([wal[8], wal[9], wal[10], wal[11]]) as usize;
    if wal_page_size != expected_page_size || expected_page_size % 8 != 0 {
        return (HashMap::new(), 0);
    }

    let salt1 = &wal[16..20];
    let salt2 = &wal[20..24];
    let hdr_cksum1 = u32::from_be_bytes([wal[24], wal[25], wal[26], wal[27]]);
    let hdr_cksum2 = u32::from_be_bytes([wal[28], wal[29], wal[30], wal[31]]);

    let computed_hdr = wal_checksum((0, 0), &wal[0..24], big_endian_cksum);
    if computed_hdr != (hdr_cksum1, hdr_cksum2) {
        return (HashMap::new(), 0);
    }

    let frame_stride = match WAL_FRAME_HEADER_SIZE.checked_add(expected_page_size) {
        Some(v) => v,
        None => return (HashMap::new(), 0),
    };

    let mut running_cksum = computed_hdr;
    let mut committed_pages: HashMap<u32, usize> = HashMap::new();
    let mut pending_tx: Vec<(u32, usize)> = Vec::new();
    let mut committed_frames: usize = 0;
    let mut valid_frames_seen: usize = 0;
    let mut offset = WAL_HEADER_SIZE;

    while valid_frames_seen < MAX_WAL_FRAMES {
        let Some(frame_end) = offset.checked_add(frame_stride) else {
            break;
        };
        if frame_end > wal.len() {
            break;
        }
        let frame = &wal[offset..frame_end];

        // Check salts match WAL header generation.
        if &frame[8..12] != salt1 || &frame[12..16] != salt2 {
            break;
        }

        let page_no = u32::from_be_bytes([frame[0], frame[1], frame[2], frame[3]]);
        let db_size_after_commit = u32::from_be_bytes([frame[4], frame[5], frame[6], frame[7]]);
        let frame_cksum1 = u32::from_be_bytes([frame[16], frame[17], frame[18], frame[19]]);
        let frame_cksum2 = u32::from_be_bytes([frame[20], frame[21], frame[22], frame[23]]);

        let payload_offset = offset + WAL_FRAME_HEADER_SIZE;
        let payload = &frame[WAL_FRAME_HEADER_SIZE..];

        // Running checksum hashes frame header bytes 0..8 then page payload.
        let c1 = wal_checksum(running_cksum, &frame[0..8], big_endian_cksum);
        let c2 = wal_checksum(c1, payload, big_endian_cksum);
        if c2 != (frame_cksum1, frame_cksum2) {
            break;
        }
        if page_no == 0 {
            break;
        }

        running_cksum = c2;
        valid_frames_seen += 1;
        pending_tx.push((page_no, payload_offset));

        if db_size_after_commit > 0 {
            for (pg, pay_off) in pending_tx.drain(..) {
                committed_pages.insert(pg, pay_off);
            }
            committed_pages.retain(|&pg, _| pg <= db_size_after_commit);
            committed_frames = valid_frames_seen;
        }

        offset = frame_end;
    }

    (committed_pages, committed_frames)
}

/// Decode a SQLite 1..=9-byte Huffman-style big-endian varint.
fn read_varint(buf: &[u8]) -> Result<(u64, usize), SqliteError> {
    let mut value: u64 = 0;
    for i in 0..9 {
        let &b = buf
            .get(i)
            .ok_or(SqliteError::CorruptPage("truncated SQLite varint"))?;
        if i == 8 {
            value = (value << 8) | u64::from(b);
            return Ok((value, 9));
        }
        value = (value << 7) | u64::from(b & 0x7f);
        if (b & 0x80) == 0 {
            return Ok((value, i + 1));
        }
    }
    unreachable!("varint loop always terminates by byte 9")
}

/// Decode a SQLite binary record payload into column [`SqliteValue`]s.
fn decode_record(payload: &[u8]) -> Result<Vec<SqliteValue>, SqliteError> {
    if payload.is_empty() {
        return Err(SqliteError::CorruptPage("empty SQLite record payload"));
    }

    let (hdr_len_u64, mut hdr_pos) = read_varint(payload)?;
    let hdr_len = usize::try_from(hdr_len_u64)
        .map_err(|_| SqliteError::CorruptPage("record header length overflow"))?;
    if hdr_len < hdr_pos || hdr_len > payload.len() {
        return Err(SqliteError::CorruptPage(
            "record header length out of payload bounds",
        ));
    }

    let mut serial_types = Vec::new();
    while hdr_pos < hdr_len {
        if serial_types.len() >= MAX_RECORD_COLUMNS {
            return Err(SqliteError::LimitExceeded(
                "record column count exceeded safety limit",
            ));
        }
        let (st, n) = read_varint(&payload[hdr_pos..hdr_len])?;
        hdr_pos += n;
        serial_types.push(st);
    }

    let mut body_pos = hdr_len;
    let mut values = Vec::with_capacity(serial_types.len());

    for st in serial_types {
        match st {
            0 => values.push(SqliteValue::Null),
            1 => {
                let s = take_bytes(payload, &mut body_pos, 1)?;
                values.push(SqliteValue::Integer(i64::from(s[0] as i8)));
            }
            2 => {
                let s = take_bytes(payload, &mut body_pos, 2)?;
                values.push(SqliteValue::Integer(i64::from(i16::from_be_bytes([
                    s[0], s[1],
                ]))));
            }
            3 => {
                let s = take_bytes(payload, &mut body_pos, 3)?;
                let sign = if (s[0] & 0x80) != 0 { 0xff } else { 0x00 };
                let v = i32::from_be_bytes([sign, s[0], s[1], s[2]]);
                values.push(SqliteValue::Integer(i64::from(v)));
            }
            4 => {
                let s = take_bytes(payload, &mut body_pos, 4)?;
                values.push(SqliteValue::Integer(i64::from(i32::from_be_bytes([
                    s[0], s[1], s[2], s[3],
                ]))));
            }
            5 => {
                let s = take_bytes(payload, &mut body_pos, 6)?;
                let sign = if (s[0] & 0x80) != 0 { 0xff } else { 0x00 };
                let v = i64::from_be_bytes([sign, sign, s[0], s[1], s[2], s[3], s[4], s[5]]);
                values.push(SqliteValue::Integer(v));
            }
            6 => {
                let s = take_bytes(payload, &mut body_pos, 8)?;
                values.push(SqliteValue::Integer(i64::from_be_bytes([
                    s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
                ])));
            }
            7 => {
                let s = take_bytes(payload, &mut body_pos, 8)?;
                values.push(SqliteValue::Real(f64::from_be_bytes([
                    s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
                ])));
            }
            8 => values.push(SqliteValue::Integer(0)),
            9 => values.push(SqliteValue::Integer(1)),
            10 | 11 => {
                return Err(SqliteError::Unsupported(
                    "reserved SQLite serial type 10 or 11",
                ));
            }
            n if n >= 12 && n % 2 == 0 => {
                let len = usize::try_from((n - 12) / 2)
                    .map_err(|_| SqliteError::LimitExceeded("blob length overflow"))?;
                let s = take_bytes(payload, &mut body_pos, len)?;
                values.push(SqliteValue::Blob(s.to_vec()));
            }
            n => {
                // n >= 13 and odd
                let len = usize::try_from((n - 13) / 2)
                    .map_err(|_| SqliteError::LimitExceeded("text length overflow"))?;
                let s = take_bytes(payload, &mut body_pos, len)?;
                values.push(SqliteValue::Text(String::from_utf8_lossy(s).into_owned()));
            }
        }
    }

    Ok(values)
}

fn take_bytes<'a>(
    payload: &'a [u8],
    cursor: &mut usize,
    len: usize,
) -> Result<&'a [u8], SqliteError> {
    let end = cursor
        .checked_add(len)
        .ok_or(SqliteError::CorruptPage("record body offset overflow"))?;
    let slice = payload
        .get(*cursor..end)
        .ok_or(SqliteError::CorruptPage("truncated record column body"))?;
    *cursor = end;
    Ok(slice)
}

/// Extract ordered column names from a SQLite `CREATE TABLE ... (...)` DDL string.
///
/// Handles quoted identifiers (`"col"`, `` `col` ``, `[col]`), SQL comments (`--`, `/* */`),
/// nested parentheses (`VARCHAR(64)`, `DEFAULT (...)`), string literals containing commas,
/// and skips table-level constraints (`PRIMARY KEY`, `UNIQUE`, `CHECK`, `FOREIGN KEY`, `CONSTRAINT`).
pub(crate) fn parse_create_table_columns(sql: &str) -> Vec<String> {
    let stripped = strip_sql_comments(sql);
    let Some(body) = extract_outer_parens(&stripped) else {
        return Vec::new();
    };

    let mut cols = Vec::new();
    for segment in split_top_level_commas(body) {
        let trimmed = segment.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some((ident, was_quoted)) = extract_leading_identifier(trimmed) else {
            continue;
        };
        if !was_quoted && is_table_constraint_keyword(&ident) {
            continue;
        }
        cols.push(ident);
    }
    cols
}

fn strip_sql_comments(sql: &str) -> String {
    let bytes = sql.as_bytes();
    let mut out = String::with_capacity(sql.len());
    let mut i = 0;

    while i < bytes.len() {
        let b = bytes[i];
        // Preserve single/double/backtick/bracket quoted spans verbatim (UTF-8 safe).
        if b == b'\'' || b == b'"' || b == b'`' {
            let quote = b;
            let start = i;
            i += 1;
            while i < bytes.len() {
                let c = bytes[i];
                i += 1;
                if c == quote {
                    if i < bytes.len() && bytes[i] == quote {
                        i += 1;
                    } else {
                        break;
                    }
                }
            }
            out.push_str(&sql[start..i]);
            continue;
        }
        if b == b'[' {
            let start = i;
            i += 1;
            while i < bytes.len() {
                let c = bytes[i];
                i += 1;
                if c == b']' {
                    break;
                }
            }
            out.push_str(&sql[start..i]);
            continue;
        }
        // Line comment `-- ...`
        if b == b'-' && i + 1 < bytes.len() && bytes[i + 1] == b'-' {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            out.push(' ');
            continue;
        }
        // Block comment `/* ... */`
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            out.push(' ');
            continue;
        }

        // Advance one valid UTF-8 char.
        let ch = sql[i..].chars().next().unwrap_or(' ');
        out.push(ch);
        i += ch.len_utf8();
    }

    out
}

fn extract_outer_parens(sql: &str) -> Option<&str> {
    let bytes = sql.as_bytes();
    let mut i = 0;
    let mut start: Option<usize> = None;
    let mut depth: usize = 0;

    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\'' || b == b'"' || b == b'`' {
            let quote = b;
            i += 1;
            while i < bytes.len() {
                if bytes[i] == quote {
                    i += 1;
                    if i < bytes.len() && bytes[i] == quote {
                        i += 1;
                    } else {
                        break;
                    }
                } else {
                    i += 1;
                }
            }
            continue;
        }
        if b == b'[' {
            i += 1;
            while i < bytes.len() && bytes[i] != b']' {
                i += 1;
            }
            i = (i + 1).min(bytes.len());
            continue;
        }
        if b == b'(' {
            if depth == 0 {
                start = Some(i + 1);
            }
            depth += 1;
        } else if b == b')' && depth > 0 {
            depth -= 1;
            if depth == 0 {
                if let Some(s) = start {
                    return Some(&sql[s..i]);
                }
            }
        }
        i += 1;
    }
    None
}

fn split_top_level_commas(body: &str) -> Vec<&str> {
    let bytes = body.as_bytes();
    let mut parts = Vec::new();
    let mut seg_start = 0usize;
    let mut depth = 0usize;
    let mut i = 0usize;

    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\'' || b == b'"' || b == b'`' {
            let quote = b;
            i += 1;
            while i < bytes.len() {
                if bytes[i] == quote {
                    i += 1;
                    if i < bytes.len() && bytes[i] == quote {
                        i += 1;
                    } else {
                        break;
                    }
                } else {
                    i += 1;
                }
            }
            continue;
        }
        if b == b'[' {
            i += 1;
            while i < bytes.len() && bytes[i] != b']' {
                i += 1;
            }
            i = (i + 1).min(bytes.len());
            continue;
        }
        match b {
            b'(' => depth += 1,
            b')' => depth = depth.saturating_sub(1),
            b',' if depth == 0 => {
                parts.push(&body[seg_start..i]);
                seg_start = i + 1;
            }
            _ => {}
        }
        i += 1;
    }

    if seg_start <= body.len() {
        parts.push(&body[seg_start..]);
    }
    parts
}

fn extract_leading_identifier(segment: &str) -> Option<(String, bool)> {
    let trimmed = segment.trim_start();
    let first = trimmed.as_bytes().first().copied()?;

    match first {
        b'"' | b'`' => {
            let quote = first as char;
            let mut out = String::new();
            let mut chars = trimmed[1..].chars().peekable();
            while let Some(c) = chars.next() {
                if c == quote {
                    if chars.peek() == Some(&quote) {
                        chars.next();
                        out.push(quote);
                    } else {
                        return (!out.is_empty()).then_some((out, true));
                    }
                } else {
                    out.push(c);
                }
            }
            None
        }
        b'[' => {
            let end = trimmed.find(']')?;
            let name = trimmed[1..end].to_string();
            (!name.is_empty()).then_some((name, true))
        }
        _ => {
            let end = trimmed
                .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '$'))
                .unwrap_or(trimmed.len());
            let ident = &trimmed[..end];
            (!ident.is_empty()).then_some((ident.to_string(), false))
        }
    }
}

fn is_table_constraint_keyword(ident: &str) -> bool {
    ident.eq_ignore_ascii_case("PRIMARY")
        || ident.eq_ignore_ascii_case("UNIQUE")
        || ident.eq_ignore_ascii_case("CHECK")
        || ident.eq_ignore_ascii_case("FOREIGN")
        || ident.eq_ignore_ascii_case("CONSTRAINT")
}

/// Programmatic SQLite 3 + WAL binary fixture builder shared by unit tests in `sqlite_ro`
/// and `rasdaemon`.
#[cfg(test)]
pub(crate) mod test_builder {
    use super::*;

    pub(crate) fn encode_varint(mut v: u64) -> Vec<u8> {
        if v <= 0x7f {
            return vec![v as u8];
        }
        // Check if value requires 9 bytes (bit 56..63 non-zero).
        if (v >> 56) != 0 {
            let mut out = [0u8; 9];
            out[8] = (v & 0xff) as u8;
            v >>= 8;
            for i in (0..8).rev() {
                out[i] = ((v & 0x7f) as u8) | 0x80;
                v >>= 7;
            }
            return out.to_vec();
        }
        let mut rev = Vec::with_capacity(9);
        rev.push((v & 0x7f) as u8);
        v >>= 7;
        while v > 0 {
            rev.push(((v & 0x7f) as u8) | 0x80);
            v >>= 7;
        }
        rev.reverse();
        rev
    }

    pub(crate) fn encode_record(values: &[SqliteValue]) -> Vec<u8> {
        let mut st_bytes = Vec::new();
        let mut body = Vec::new();

        for val in values {
            match val {
                SqliteValue::Null => st_bytes.extend_from_slice(&encode_varint(0)),
                SqliteValue::Integer(0) => st_bytes.extend_from_slice(&encode_varint(8)),
                SqliteValue::Integer(1) => st_bytes.extend_from_slice(&encode_varint(9)),
                SqliteValue::Integer(v) if i8::try_from(*v).is_ok() => {
                    st_bytes.extend_from_slice(&encode_varint(1));
                    body.push(*v as i8 as u8);
                }
                SqliteValue::Integer(v) if i16::try_from(*v).is_ok() => {
                    st_bytes.extend_from_slice(&encode_varint(2));
                    body.extend_from_slice(&(*v as i16).to_be_bytes());
                }
                SqliteValue::Integer(v) if (-8_388_608..=8_388_607).contains(v) => {
                    st_bytes.extend_from_slice(&encode_varint(3));
                    let be = (*v as i32).to_be_bytes();
                    body.extend_from_slice(&be[1..4]);
                }
                SqliteValue::Integer(v) if i32::try_from(*v).is_ok() => {
                    st_bytes.extend_from_slice(&encode_varint(4));
                    body.extend_from_slice(&(*v as i32).to_be_bytes());
                }
                SqliteValue::Integer(v)
                    if (-140_737_488_355_328..=140_737_488_355_327).contains(v) =>
                {
                    st_bytes.extend_from_slice(&encode_varint(5));
                    let be = v.to_be_bytes();
                    body.extend_from_slice(&be[2..8]);
                }
                SqliteValue::Integer(v) => {
                    st_bytes.extend_from_slice(&encode_varint(6));
                    body.extend_from_slice(&v.to_be_bytes());
                }
                SqliteValue::Real(f) => {
                    st_bytes.extend_from_slice(&encode_varint(7));
                    body.extend_from_slice(&f.to_be_bytes());
                }
                SqliteValue::Blob(b) => {
                    st_bytes.extend_from_slice(&encode_varint(12 + (b.len() as u64) * 2));
                    body.extend_from_slice(b);
                }
                SqliteValue::Text(s) => {
                    let sb = s.as_bytes();
                    st_bytes.extend_from_slice(&encode_varint(13 + (sb.len() as u64) * 2));
                    body.extend_from_slice(sb);
                }
            }
        }

        // Compute header length including its own varint length.
        let mut hdr_len_varint = encode_varint((st_bytes.len() + 1) as u64);
        loop {
            let total = hdr_len_varint.len() + st_bytes.len();
            let next = encode_varint(total as u64);
            if next.len() == hdr_len_varint.len() {
                hdr_len_varint = next;
                break;
            }
            hdr_len_varint = next;
        }

        let mut rec = Vec::with_capacity(hdr_len_varint.len() + st_bytes.len() + body.len());
        rec.extend_from_slice(&hdr_len_varint);
        rec.extend_from_slice(&st_bytes);
        rec.extend_from_slice(&body);
        rec
    }

    pub(crate) struct SqliteFixtureBuilder {
        page_size: usize,
        pages: Vec<Vec<u8>>,
        schema_rows: Vec<(i64, Vec<SqliteValue>)>,
    }

    impl SqliteFixtureBuilder {
        pub(crate) fn new(page_size: usize) -> Self {
            // Page 1 is reserved for database header + sqlite_master.
            Self {
                page_size,
                pages: vec![vec![0u8; page_size]],
                schema_rows: Vec::new(),
            }
        }

        pub(crate) fn alloc_page(&mut self) -> u32 {
            self.pages.push(vec![0u8; self.page_size]);
            self.pages.len() as u32
        }

        pub(crate) fn write_leaf_page(
            &mut self,
            page_no: u32,
            is_page_one: bool,
            rows: &[(i64, Vec<SqliteValue>)],
        ) {
            let u = self.page_size;
            let max_local = u - 35;
            let min_local = ((u - 12) * 32 / 255) - 23;
            let hdr_off = if is_page_one { SQLITE_HEADER_SIZE } else { 0 };

            // First build every cell (potentially allocating overflow pages).
            let mut cells = Vec::with_capacity(rows.len());
            for (rowid, values) in rows {
                let payload = encode_record(values);
                let mut cell = Vec::new();
                cell.extend_from_slice(&encode_varint(payload.len() as u64));
                cell.extend_from_slice(&encode_varint(*rowid as u64));

                if payload.len() <= max_local {
                    cell.extend_from_slice(&payload);
                } else {
                    let k = min_local + ((payload.len() - min_local) % (u - 4));
                    let local_len = if k <= max_local { k } else { min_local };
                    cell.extend_from_slice(&payload[..local_len]);

                    // Allocate overflow pages for remaining bytes.
                    let mut rem = &payload[local_len..];
                    let chunk_cap = u - 4;
                    let mut ovf_pages = Vec::new();
                    while !rem.is_empty() {
                        let take = rem.len().min(chunk_cap);
                        let pno = self.alloc_page();
                        ovf_pages.push((pno, rem[..take].to_vec()));
                        rem = &rem[take..];
                    }
                    for i in 0..ovf_pages.len() {
                        let (pno, ref chunk) = ovf_pages[i];
                        let next_pno = if i + 1 < ovf_pages.len() {
                            ovf_pages[i + 1].0
                        } else {
                            0
                        };
                        let buf = &mut self.pages[(pno - 1) as usize];
                        buf[0..4].copy_from_slice(&next_pno.to_be_bytes());
                        buf[4..4 + chunk.len()].copy_from_slice(chunk);
                    }
                    let first_ovf = ovf_pages[0].0;
                    cell.extend_from_slice(&first_ovf.to_be_bytes());
                }
                cells.push(cell);
            }

            let page = &mut self.pages[(page_no - 1) as usize];
            page[hdr_off..].fill(0);
            page[hdr_off] = PAGE_TYPE_TABLE_LEAF;
            page[hdr_off + 3..hdr_off + 5].copy_from_slice(&(cells.len() as u16).to_be_bytes());

            let ptr_start = hdr_off + 8;
            let mut content_pos = u;
            for (idx, cell) in cells.iter().enumerate() {
                content_pos -= cell.len();
                assert!(
                    content_pos >= ptr_start + cells.len() * 2,
                    "test leaf page overflowed; split across interior B-tree"
                );
                page[content_pos..content_pos + cell.len()].copy_from_slice(cell);
                let p_off = ptr_start + idx * 2;
                page[p_off..p_off + 2].copy_from_slice(&(content_pos as u16).to_be_bytes());
            }
            let content_start_u16 = if content_pos == MAX_PAGE_SIZE {
                0u16
            } else {
                content_pos as u16
            };
            page[hdr_off + 5..hdr_off + 7].copy_from_slice(&content_start_u16.to_be_bytes());
        }

        pub(crate) fn write_interior_page(
            &mut self,
            page_no: u32,
            children: &[(u32, i64)],
            right_most: u32,
        ) {
            let page = &mut self.pages[(page_no - 1) as usize];
            page.fill(0);
            page[0] = PAGE_TYPE_TABLE_INTERIOR;
            page[3..5].copy_from_slice(&(children.len() as u16).to_be_bytes());
            page[8..12].copy_from_slice(&right_most.to_be_bytes());

            let ptr_start = 12usize;
            let mut content_pos = self.page_size;
            for (idx, &(left_child, sep_rowid)) in children.iter().enumerate() {
                let mut cell = Vec::with_capacity(13);
                cell.extend_from_slice(&left_child.to_be_bytes());
                cell.extend_from_slice(&encode_varint(sep_rowid as u64));
                content_pos -= cell.len();
                page[content_pos..content_pos + cell.len()].copy_from_slice(&cell);
                let p_off = ptr_start + idx * 2;
                page[p_off..p_off + 2].copy_from_slice(&(content_pos as u16).to_be_bytes());
            }
            let content_start_u16 = if content_pos == MAX_PAGE_SIZE {
                0u16
            } else {
                content_pos as u16
            };
            page[5..7].copy_from_slice(&content_start_u16.to_be_bytes());
        }

        pub(crate) fn add_table_leaf(
            &mut self,
            name: &str,
            create_sql: &str,
            rows: &[(i64, Vec<SqliteValue>)],
        ) -> u32 {
            let root = self.alloc_page();
            self.write_leaf_page(root, false, rows);
            self.register_schema_table(name, root, create_sql);
            root
        }

        pub(crate) fn add_table_multi_leaf(
            &mut self,
            name: &str,
            create_sql: &str,
            leaf_groups: &[&[(i64, Vec<SqliteValue>)]],
        ) -> u32 {
            assert!(leaf_groups.len() >= 2);
            let root = self.alloc_page();
            let mut leaf_pages = Vec::with_capacity(leaf_groups.len());
            for group in leaf_groups {
                let pno = self.alloc_page();
                self.write_leaf_page(pno, false, group);
                let max_rowid = group.last().map(|(r, _)| *r).unwrap_or(0);
                leaf_pages.push((pno, max_rowid));
            }
            let (right_most, _) = leaf_pages.pop().expect("non-empty leaves");
            self.write_interior_page(root, &leaf_pages, right_most);
            self.register_schema_table(name, root, create_sql);
            root
        }

        pub(crate) fn register_schema_table(
            &mut self,
            name: &str,
            root_page: u32,
            create_sql: &str,
        ) {
            let rowid = (self.schema_rows.len() as i64) + 1;
            self.schema_rows.push((
                rowid,
                vec![
                    SqliteValue::Text("table".to_string()),
                    SqliteValue::Text(name.to_string()),
                    SqliteValue::Text(name.to_string()),
                    SqliteValue::Integer(i64::from(root_page)),
                    SqliteValue::Text(create_sql.to_string()),
                ],
            ));
        }

        pub(crate) fn page_slice(&self, page_no: u32) -> &[u8] {
            &self.pages[(page_no - 1) as usize]
        }

        pub(crate) fn finish(mut self) -> Vec<u8> {
            let schema_rows = std::mem::take(&mut self.schema_rows);
            self.write_leaf_page(1, true, &schema_rows);

            let total_pages = self.pages.len() as u32;
            let page1 = &mut self.pages[0];
            page1[0..16].copy_from_slice(SQLITE_HEADER_MAGIC);
            let raw_ps = if self.page_size == MAX_PAGE_SIZE {
                1u16
            } else {
                self.page_size as u16
            };
            page1[16..18].copy_from_slice(&raw_ps.to_be_bytes());
            page1[18] = 2; // WAL-capable write version
            page1[19] = 2; // WAL-capable read version
            page1[20] = 0; // reserved bytes
            page1[21] = 64;
            page1[22] = 32;
            page1[23] = 32;
            page1[28..32].copy_from_slice(&total_pages.to_be_bytes());
            page1[56..60].copy_from_slice(&1u32.to_be_bytes()); // UTF-8

            let mut db = Vec::with_capacity(self.pages.len() * self.page_size);
            for p in self.pages {
                db.extend_from_slice(&p);
            }
            db
        }
    }

    pub(crate) fn build_wal(
        page_size: usize,
        big_endian_cksum: bool,
        salt1: u32,
        salt2: u32,
        frames: &[(u32, u32, Vec<u8>)],
    ) -> Vec<u8> {
        let mut wal = Vec::with_capacity(
            WAL_HEADER_SIZE + frames.len() * (WAL_FRAME_HEADER_SIZE + page_size),
        );
        let magic = if big_endian_cksum {
            WAL_MAGIC_BE_CHECKSUM
        } else {
            WAL_MAGIC_LE_CHECKSUM
        };
        let mut hdr = [0u8; WAL_HEADER_SIZE];
        hdr[0..4].copy_from_slice(&magic.to_be_bytes());
        hdr[4..8].copy_from_slice(&WAL_FORMAT_VERSION.to_be_bytes());
        hdr[8..12].copy_from_slice(&(page_size as u32).to_be_bytes());
        hdr[12..16].copy_from_slice(&1u32.to_be_bytes());
        hdr[16..20].copy_from_slice(&salt1.to_be_bytes());
        hdr[20..24].copy_from_slice(&salt2.to_be_bytes());
        let mut running = wal_checksum((0, 0), &hdr[0..24], big_endian_cksum);
        hdr[24..28].copy_from_slice(&running.0.to_be_bytes());
        hdr[28..32].copy_from_slice(&running.1.to_be_bytes());
        wal.extend_from_slice(&hdr);

        for (page_no, db_size_after_commit, payload) in frames {
            assert_eq!(payload.len(), page_size);
            let mut fhdr = [0u8; WAL_FRAME_HEADER_SIZE];
            fhdr[0..4].copy_from_slice(&page_no.to_be_bytes());
            fhdr[4..8].copy_from_slice(&db_size_after_commit.to_be_bytes());
            fhdr[8..12].copy_from_slice(&salt1.to_be_bytes());
            fhdr[12..16].copy_from_slice(&salt2.to_be_bytes());
            running = wal_checksum(running, &fhdr[0..8], big_endian_cksum);
            running = wal_checksum(running, payload, big_endian_cksum);
            fhdr[16..20].copy_from_slice(&running.0.to_be_bytes());
            fhdr[20..24].copy_from_slice(&running.1.to_be_bytes());
            wal.extend_from_slice(&fhdr);
            wal.extend_from_slice(payload);
        }

        wal
    }
}

#[cfg(test)]
mod tests {
    use super::test_builder::{build_wal, SqliteFixtureBuilder};
    use super::*;

    #[test]
    fn reads_all_serial_types_and_parses_create_table_columns() {
        let mut builder = SqliteFixtureBuilder::new(4096);
        let sql = "CREATE TABLE \"sample_types\" (
            id INTEGER PRIMARY KEY, -- inline comment
            tiny INT,
            small INT,
            med24 INT,
            word32 INT,
            wide48 INT,
            wide64 INT,
            zero_v INT DEFAULT (0),
            one_v INT,
            flt REAL,
            txt VARCHAR(64) DEFAULT 'a, b',
            raw BLOB,
            /* block comment */
            nul TEXT,
            CONSTRAINT pk_extra UNIQUE (tiny, small)
        )";
        builder.add_table_leaf(
            "sample_types",
            sql,
            &[(
                42,
                vec![
                    SqliteValue::Null,
                    SqliteValue::Integer(-120),
                    SqliteValue::Integer(-20_000),
                    SqliteValue::Integer(-4_000_000),
                    SqliteValue::Integer(-1_500_000_000),
                    SqliteValue::Integer(-100_000_000_000_000),
                    SqliteValue::Integer(i64::MIN + 7),
                    SqliteValue::Integer(0),
                    SqliteValue::Integer(1),
                    SqliteValue::Real(3.25),
                    SqliteValue::Text("hello-utf8-\u{2713}".to_string()),
                    SqliteValue::Blob(vec![0xde, 0xad, 0xbe, 0xef]),
                    SqliteValue::Null,
                ],
            )],
        );
        let db = builder.finish();

        let reader = ReadOnlySqlite::open(&db, None).expect("open clean DB");
        assert_eq!(reader.page_size(), 4096);
        assert_eq!(reader.tables().len(), 1);
        assert_eq!(reader.tables()[0].name, "sample_types");
        assert_eq!(
            reader.tables()[0].columns,
            vec![
                "id", "tiny", "small", "med24", "word32", "wide48", "wide64", "zero_v", "one_v",
                "flt", "txt", "raw", "nul"
            ]
        );

        let rows = reader
            .scan_table("SAMPLE_TYPES", 10)
            .expect("case-insensitive scan");
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].rowid, 42);
        assert_eq!(rows[0].values[0], SqliteValue::Null);
        assert_eq!(rows[0].values[1].as_i64(), Some(-120));
        assert_eq!(rows[0].values[2].as_i64(), Some(-20_000));
        assert_eq!(rows[0].values[3].as_i64(), Some(-4_000_000));
        assert_eq!(rows[0].values[4].as_i64(), Some(-1_500_000_000));
        assert_eq!(rows[0].values[5].as_i64(), Some(-100_000_000_000_000));
        assert_eq!(rows[0].values[6].as_i64(), Some(i64::MIN + 7));
        assert_eq!(rows[0].values[7].as_i64(), Some(0));
        assert_eq!(rows[0].values[8].as_i64(), Some(1));
        assert_eq!(rows[0].values[9].as_f64(), Some(3.25));
        assert_eq!(rows[0].values[10].as_str(), Some("hello-utf8-\u{2713}"));
        assert_eq!(
            rows[0].values[11].as_blob(),
            Some(&[0xde, 0xad, 0xbe, 0xef][..])
        );
        assert!(rows[0].values[12].is_null());
    }

    #[test]
    fn walks_multi_page_interior_btree_and_supports_latest_tail_scan() {
        let mut builder = SqliteFixtureBuilder::new(512);
        let g1 = vec![
            (1, vec![SqliteValue::Text("r1".to_string())]),
            (2, vec![SqliteValue::Text("r2".to_string())]),
        ];
        let g2 = vec![
            (3, vec![SqliteValue::Text("r3".to_string())]),
            (4, vec![SqliteValue::Text("r4".to_string())]),
        ];
        let g3 = vec![
            (5, vec![SqliteValue::Text("r5".to_string())]),
            (6, vec![SqliteValue::Text("r6".to_string())]),
        ];
        builder.add_table_multi_leaf("events", "CREATE TABLE events (msg TEXT)", &[&g1, &g2, &g3]);
        let db = builder.finish();

        let reader = ReadOnlySqlite::open(&db, None).expect("open multi-page DB");
        let all = reader.scan_table("events", 100).expect("scan all");
        let ids: Vec<i64> = all.iter().map(|r| r.rowid).collect();
        assert_eq!(ids, vec![1, 2, 3, 4, 5, 6]);

        let capped = reader.scan_table("events", 3).expect("scan capped");
        assert_eq!(
            capped.iter().map(|r| r.rowid).collect::<Vec<_>>(),
            vec![1, 2, 3]
        );

        let (latest, truncated) = reader
            .scan_table_latest("events", 3)
            .expect("scan latest 3");
        assert!(truncated);
        assert_eq!(
            latest.iter().map(|r| r.rowid).collect::<Vec<_>>(),
            vec![4, 5, 6]
        );
    }

    #[test]
    fn reassembles_multi_page_overflow_payload() {
        let mut builder = SqliteFixtureBuilder::new(512);
        // 512-byte page => max local payload is 477 bytes; 2200 bytes spans 4+ overflow pages.
        let big_text: String = (0..2200).map(|i| (b'a' + (i % 26) as u8) as char).collect();
        let big_blob: Vec<u8> = (0..600).map(|i| (i & 0xff) as u8).collect();
        builder.add_table_leaf(
            "large_payloads",
            "CREATE TABLE large_payloads (note TEXT, raw BLOB)",
            &[(
                7,
                vec![
                    SqliteValue::Text(big_text.clone()),
                    SqliteValue::Blob(big_blob.clone()),
                ],
            )],
        );
        let db = builder.finish();

        let reader = ReadOnlySqlite::open(&db, None).expect("open overflow DB");
        let rows = reader.scan_table("large_payloads", 10).expect("scan");
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].values[0].as_str(), Some(big_text.as_str()));
        assert_eq!(rows[0].values[1].as_blob(), Some(big_blob.as_slice()));
    }

    #[test]
    fn applies_committed_wal_and_ignores_uncommitted_or_corrupt_wal_frames() {
        let page_size = 4096;
        let mut base = SqliteFixtureBuilder::new(page_size);
        let root_page = base.add_table_leaf(
            "logs",
            "CREATE TABLE logs (msg TEXT)",
            &[(1, vec![SqliteValue::Text("main-db-only".to_string())])],
        );
        let db = base.finish();

        // Build replacement leaf page containing a second committed row.
        let mut wal_gen = SqliteFixtureBuilder::new(page_size);
        let _ = wal_gen.add_table_leaf(
            "logs",
            "CREATE TABLE logs (msg TEXT)",
            &[
                (1, vec![SqliteValue::Text("main-db-only".to_string())]),
                (2, vec![SqliteValue::Text("from-committed-wal".to_string())]),
            ],
        );
        let committed_leaf = wal_gen.page_slice(root_page).to_vec();

        // Build an uncommitted page containing a third row.
        let mut uncomm_gen = SqliteFixtureBuilder::new(page_size);
        let _ = uncomm_gen.add_table_leaf(
            "logs",
            "CREATE TABLE logs (msg TEXT)",
            &[
                (1, vec![SqliteValue::Text("main-db-only".to_string())]),
                (2, vec![SqliteValue::Text("from-committed-wal".to_string())]),
                (
                    3,
                    vec![SqliteValue::Text("uncommitted-never-seen".to_string())],
                ),
            ],
        );
        let uncommitted_leaf = uncomm_gen.page_slice(root_page).to_vec();

        // 1. Committed WAL (LE checksum) followed by trailing uncommitted frame.
        let wal_le = build_wal(
            page_size,
            false,
            0x1122_3344,
            0x5566_7788,
            &[
                (root_page, 2, committed_leaf.clone()),
                (root_page, 0, uncommitted_leaf.clone()),
            ],
        );
        let reader_le = ReadOnlySqlite::open(&db, Some(&wal_le)).expect("open with LE WAL");
        assert_eq!(reader_le.wal_committed_frames(), 1);
        let rows_le = reader_le.scan_table("logs", 10).expect("scan LE WAL");
        assert_eq!(rows_le.len(), 2);
        assert_eq!(rows_le[1].values[0].as_str(), Some("from-committed-wal"));

        // 2. Committed WAL (BE checksum magic 0x377f0683).
        let wal_be = build_wal(
            page_size,
            true,
            0xaaaa_bbbb,
            0xcccc_dddd,
            &[(root_page, 2, committed_leaf.clone())],
        );
        let reader_be = ReadOnlySqlite::open(&db, Some(&wal_be)).expect("open with BE WAL");
        assert_eq!(reader_be.wal_committed_frames(), 1);
        let rows_be = reader_be.scan_table("logs", 10).expect("scan BE WAL");
        assert_eq!(rows_be.len(), 2);

        // 3. Purely uncommitted WAL -> falls back to main DB.
        let wal_uncommitted = build_wal(
            page_size,
            false,
            0x0102_0304,
            0x0506_0708,
            &[(root_page, 0, committed_leaf.clone())],
        );
        let reader_uncomm =
            ReadOnlySqlite::open(&db, Some(&wal_uncommitted)).expect("open with uncommitted WAL");
        assert_eq!(reader_uncomm.wal_committed_frames(), 0);
        let rows_uncomm = reader_uncomm.scan_table("logs", 10).expect("scan");
        assert_eq!(rows_uncomm.len(), 1);
        assert_eq!(rows_uncomm[0].values[0].as_str(), Some("main-db-only"));

        // 4. Corrupt checksum inside WAL payload -> rejected cleanly, main DB intact.
        let mut wal_corrupt = build_wal(
            page_size,
            false,
            0x1122_3344,
            0x5566_7788,
            &[(root_page, 2, committed_leaf.clone())],
        );
        let last_idx = wal_corrupt.len() - 1;
        wal_corrupt[last_idx] ^= 0xff;
        let reader_corrupt =
            ReadOnlySqlite::open(&db, Some(&wal_corrupt)).expect("open with corrupt WAL");
        assert_eq!(reader_corrupt.wal_committed_frames(), 0);
        let rows_corrupt = reader_corrupt.scan_table("logs", 10).expect("scan");
        assert_eq!(rows_corrupt.len(), 1);

        // 5. Salt mismatch on frame 2 -> frame 1 remains committed, stale frame 2 ignored.
        let mut wal_salt = build_wal(
            page_size,
            false,
            0x1122_3344,
            0x5566_7788,
            &[
                (root_page, 2, committed_leaf),
                (root_page, 2, uncommitted_leaf),
            ],
        );
        // Flip salt1 in second frame header (offset = 32 + (24 + page_size) + 8).
        let frame2_salt1_off = WAL_HEADER_SIZE + WAL_FRAME_HEADER_SIZE + page_size + 8;
        wal_salt[frame2_salt1_off] ^= 0x01;
        let reader_salt =
            ReadOnlySqlite::open(&db, Some(&wal_salt)).expect("open with stale salt frame");
        assert_eq!(reader_salt.wal_committed_frames(), 1);
        let rows_salt = reader_salt.scan_table("logs", 10).expect("scan");
        assert_eq!(rows_salt.len(), 2);
        assert_eq!(rows_salt[1].values[0].as_str(), Some("from-committed-wal"));

        // 6. Empty WAL or invalid WAL magic -> clean fallback to main DB.
        let reader_empty_wal = ReadOnlySqlite::open(&db, Some(&[])).expect("empty WAL ok");
        assert_eq!(reader_empty_wal.wal_committed_frames(), 0);
        let reader_bad_magic =
            ReadOnlySqlite::open(&db, Some(&[0u8; 64])).expect("invalid WAL header ignored");
        assert_eq!(reader_bad_magic.wal_committed_frames(), 0);
    }

    #[test]
    fn detects_btree_and_overflow_cycles_and_never_panics_on_corrupt_inputs() {
        // 1. Self-referential interior B-tree page cycle.
        let mut builder = SqliteFixtureBuilder::new(512);
        let loop_page = builder.alloc_page();
        builder.write_interior_page(loop_page, &[(loop_page, 1)], loop_page);
        builder.register_schema_table("loop_tbl", loop_page, "CREATE TABLE loop_tbl (x INT)");
        let loop_db = builder.finish();
        let reader = ReadOnlySqlite::open(&loop_db, None).expect("open header ok");
        let err = reader.scan_table("loop_tbl", 10).unwrap_err();
        assert!(matches!(err, SqliteError::CorruptPage(_)));

        // 2. Overflow page self-cycle (1200 bytes > 477 local + 508 first overflow, forcing page 3 -> next).
        let mut ovf_builder = SqliteFixtureBuilder::new(512);
        let big = "Z".repeat(1200);
        ovf_builder.add_table_leaf(
            "ovf_loop",
            "CREATE TABLE ovf_loop (t TEXT)",
            &[(1, vec![SqliteValue::Text(big)])],
        );
        let mut ovf_db = ovf_builder.finish();
        // Page 3 is the first overflow page; point its next_page pointer to itself (3).
        let ovf_p3_off = 2 * 512;
        ovf_db[ovf_p3_off..ovf_p3_off + 4].copy_from_slice(&3u32.to_be_bytes());
        let ovf_reader = ReadOnlySqlite::open(&ovf_db, None).expect("open header ok");
        let ovf_err = ovf_reader.scan_table("ovf_loop", 10).unwrap_err();
        assert!(matches!(ovf_err, SqliteError::CorruptPage(_)));

        // 2b. Truncated overflow chain (next_page == 0 before payload complete).
        let mut trunc_ovf_db = ovf_db;
        trunc_ovf_db[ovf_p3_off..ovf_p3_off + 4].copy_from_slice(&0u32.to_be_bytes());
        let trunc_reader = ReadOnlySqlite::open(&trunc_ovf_db, None).expect("open header ok");
        let trunc_err = trunc_reader.scan_table("ovf_loop", 10).unwrap_err();
        assert!(matches!(trunc_err, SqliteError::CorruptPage(_)));

        // 2c. 65536-byte page size (`raw == 1` in SQLite header).
        let mut big_page_builder = SqliteFixtureBuilder::new(65_536);
        big_page_builder.add_table_leaf(
            "p64k",
            "CREATE TABLE p64k (v TEXT)",
            &[(1, vec![SqliteValue::Text("64k-page-ok".to_string())])],
        );
        let big_page_db = big_page_builder.finish();
        let big_page_reader = ReadOnlySqlite::open(&big_page_db, None).expect("open 64k page DB");
        assert_eq!(big_page_reader.page_size(), 65_536);
        let big_rows = big_page_reader.scan_table("p64k", 10).expect("scan 64k");
        assert_eq!(big_rows[0].values[0].as_str(), Some("64k-page-ok"));

        // 3. Truncated / bad-magic / non-UTF8 / fuzzed headers never panic.
        assert!(matches!(
            ReadOnlySqlite::open(&(&b""[..]), None),
            Err(SqliteError::InvalidHeader(_))
        ));
        assert!(matches!(
            ReadOnlySqlite::open(&(&b"not a sqlite file"[..]), None),
            Err(SqliteError::InvalidHeader(_))
        ));

        let mut bad_enc = vec![0u8; 512];
        bad_enc[0..16].copy_from_slice(SQLITE_HEADER_MAGIC);
        bad_enc[16..18].copy_from_slice(&512u16.to_be_bytes());
        bad_enc[21] = 64;
        bad_enc[22] = 32;
        bad_enc[23] = 32;
        bad_enc[56..60].copy_from_slice(&2u32.to_be_bytes()); // UTF-16le
        assert!(matches!(
            ReadOnlySqlite::open(&bad_enc, None),
            Err(SqliteError::Unsupported(_))
        ));

        // Deterministic byte-flip fuzz over a valid DB header/body must never panic.
        let mut fuzz_builder = SqliteFixtureBuilder::new(512);
        fuzz_builder.add_table_leaf(
            "t",
            "CREATE TABLE t (a TEXT)",
            &[(1, vec![SqliteValue::Text("ok".to_string())])],
        );
        let valid_db = fuzz_builder.finish();
        for pos in (0..valid_db.len()).step_by(17) {
            let mut mutated = valid_db.clone();
            mutated[pos] ^= 0xa5;
            if let Ok(r) = ReadOnlySqlite::open(&mutated, None) {
                for tbl in r.tables() {
                    let _ = r.scan_table(&tbl.name, 16);
                }
            }
        }
    }

    #[test]
    fn strip_sql_comments_preserves_multibyte_utf8_in_quoted_ddl() {
        let ddl = "CREATE TABLE t (\"列_a\" TEXT DEFAULT '日本語', [列_b] INTEGER -- comment\n)";
        let stripped = strip_sql_comments(ddl);
        assert!(stripped.contains("\"列_a\""));
        assert!(stripped.contains("'日本語'"));
        assert!(stripped.contains("[列_b]"));
        assert!(!stripped.contains("comment"));
    }
}
