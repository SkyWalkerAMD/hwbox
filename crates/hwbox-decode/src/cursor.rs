//! Bounds-checked binary cursor, structured `DecodeError`, and hex encoding helpers.
//! Wave 0 frozen public contract; Agent A implements full methods and unit tests.

use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecodeError {
    Truncated {
        context: &'static str,
        offset: usize,
        needed: usize,
        remaining: usize,
    },
    InvalidMagic {
        context: &'static str,
        expected: String,
        actual: String,
    },
    InvalidChecksum {
        context: &'static str,
    },
    InvalidFormat {
        context: &'static str,
        detail: String,
    },
    LimitExceeded {
        context: &'static str,
        limit: usize,
    },
    DecompressionLimitExceeded {
        limit: usize,
    },
    DecompressionFailed {
        detail: String,
    },
    LoopDetected {
        context: &'static str,
        id: u64,
    },
    OutOfBounds {
        context: &'static str,
        offset: usize,
        len: usize,
    },
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated {
                context,
                offset,
                needed,
                remaining,
            } => write!(
                f,
                "{context}: truncated at offset {offset} (needed {needed}, remaining {remaining})"
            ),
            Self::InvalidMagic {
                context,
                expected,
                actual,
            } => write!(
                f,
                "{context}: invalid magic (expected {expected}, got {actual})"
            ),
            Self::InvalidChecksum { context } => write!(f, "{context}: invalid checksum"),
            Self::InvalidFormat { context, detail } => write!(f, "{context}: {detail}"),
            Self::LimitExceeded { context, limit } => {
                write!(f, "{context}: limit exceeded (max {limit})")
            }
            Self::DecompressionLimitExceeded { limit } => {
                write!(f, "decompression size exceeded limit of {limit} bytes")
            }
            Self::DecompressionFailed { detail } => write!(f, "decompression failed: {detail}"),
            Self::LoopDetected { context, id } => {
                write!(f, "{context}: loop detected at id {id}")
            }
            Self::OutOfBounds {
                context,
                offset,
                len,
            } => write!(f, "{context}: out of bounds (offset {offset}, len {len})"),
        }
    }
}

impl std::error::Error for DecodeError {}

/// Bounds-checked cursor over an immutable byte slice (zero unsafe, zero panics).
#[derive(Debug, Clone)]
pub struct ByteCursor<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> ByteCursor<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    pub fn pos(&self) -> usize {
        self.pos
    }

    pub fn len(&self) -> usize {
        self.data.len()
    }

    pub fn is_empty(&self) -> bool {
        self.remaining() == 0
    }

    pub fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.pos)
    }

    pub fn as_slice(&self) -> &'a [u8] {
        self.data
    }

    pub fn remaining_slice(&self) -> &'a [u8] {
        self.data.get(self.pos..).unwrap_or(&[])
    }

    pub fn seek(&mut self, offset: usize, context: &'static str) -> Result<(), DecodeError> {
        if offset > self.data.len() {
            return Err(DecodeError::OutOfBounds {
                context,
                offset,
                len: self.data.len(),
            });
        }
        self.pos = offset;
        Ok(())
    }

    pub fn skip(&mut self, n: usize, context: &'static str) -> Result<(), DecodeError> {
        let end = self.pos.checked_add(n).ok_or(DecodeError::OutOfBounds {
            context,
            offset: self.pos,
            len: self.data.len(),
        })?;
        if end > self.data.len() {
            return Err(DecodeError::Truncated {
                context,
                offset: self.pos,
                needed: n,
                remaining: self.remaining(),
            });
        }
        self.pos = end;
        Ok(())
    }

    pub fn read_bytes(&mut self, n: usize, context: &'static str) -> Result<&'a [u8], DecodeError> {
        let end = self.pos.checked_add(n).ok_or(DecodeError::OutOfBounds {
            context,
            offset: self.pos,
            len: self.data.len(),
        })?;
        let slice = self.data.get(self.pos..end).ok_or(DecodeError::Truncated {
            context,
            offset: self.pos,
            needed: n,
            remaining: self.remaining(),
        })?;
        self.pos = end;
        Ok(slice)
    }

    pub fn read_array<const N: usize>(
        &mut self,
        context: &'static str,
    ) -> Result<[u8; N], DecodeError> {
        let s = self.read_bytes(N, context)?;
        let mut out = [0u8; N];
        out.copy_from_slice(s);
        Ok(out)
    }

    pub fn read_u8(&mut self, context: &'static str) -> Result<u8, DecodeError> {
        Ok(self.read_array::<1>(context)?[0])
    }

    pub fn read_u16_le(&mut self, context: &'static str) -> Result<u16, DecodeError> {
        Ok(u16::from_le_bytes(self.read_array::<2>(context)?))
    }

    pub fn read_i16_le(&mut self, context: &'static str) -> Result<i16, DecodeError> {
        Ok(i16::from_le_bytes(self.read_array::<2>(context)?))
    }

    pub fn read_u32_le(&mut self, context: &'static str) -> Result<u32, DecodeError> {
        Ok(u32::from_le_bytes(self.read_array::<4>(context)?))
    }

    pub fn read_i32_le(&mut self, context: &'static str) -> Result<i32, DecodeError> {
        Ok(i32::from_le_bytes(self.read_array::<4>(context)?))
    }

    pub fn read_u64_le(&mut self, context: &'static str) -> Result<u64, DecodeError> {
        Ok(u64::from_le_bytes(self.read_array::<8>(context)?))
    }

    pub fn read_u128_le(&mut self, context: &'static str) -> Result<u128, DecodeError> {
        Ok(u128::from_le_bytes(self.read_array::<16>(context)?))
    }

    pub fn slice_at(
        &self,
        offset: usize,
        len: usize,
        context: &'static str,
    ) -> Result<&'a [u8], DecodeError> {
        let end = offset.checked_add(len).ok_or(DecodeError::OutOfBounds {
            context,
            offset,
            len: self.data.len(),
        })?;
        self.data.get(offset..end).ok_or(DecodeError::Truncated {
            context,
            offset,
            needed: len,
            remaining: self.data.len().saturating_sub(offset),
        })
    }
}

pub fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub fn encode_hex_capped(bytes: &[u8], max_bytes: usize) -> String {
    encode_hex(&bytes[..bytes.len().min(max_bytes)])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sequential_reads_all_primitives() {
        let mut buf = Vec::new();
        buf.push(0xAB);
        buf.extend_from_slice(&0x1234u16.to_le_bytes());
        buf.extend_from_slice(&(-12345i16).to_le_bytes());
        buf.extend_from_slice(&0x89AB_CDEFu32.to_le_bytes());
        buf.extend_from_slice(&(-987_654_321i32).to_le_bytes());
        buf.extend_from_slice(&0x0102_0304_0506_0708u64.to_le_bytes());
        buf.extend_from_slice(&0x1122_3344_5566_7788_99AA_BBCC_DDEE_FF00u128.to_le_bytes());
        buf.extend_from_slice(b"HWB");

        let mut cur = ByteCursor::new(&buf);
        assert_eq!(cur.len(), buf.len());
        assert_eq!(cur.pos(), 0);
        assert_eq!(cur.remaining(), buf.len());
        assert!(!cur.is_empty());
        assert_eq!(cur.as_slice(), buf.as_slice());

        assert_eq!(cur.read_u8("u8").unwrap(), 0xAB);
        assert_eq!(cur.read_u16_le("u16").unwrap(), 0x1234);
        assert_eq!(cur.read_i16_le("i16").unwrap(), -12345);
        assert_eq!(cur.read_u32_le("u32").unwrap(), 0x89AB_CDEF);
        assert_eq!(cur.read_i32_le("i32").unwrap(), -987_654_321);
        assert_eq!(cur.read_u64_le("u64").unwrap(), 0x0102_0304_0506_0708);
        assert_eq!(
            cur.read_u128_le("u128").unwrap(),
            0x1122_3344_5566_7788_99AA_BBCC_DDEE_FF00
        );
        assert_eq!(cur.remaining_slice(), b"HWB");
        assert_eq!(cur.read_array::<3>("arr").unwrap(), *b"HWB");
        assert!(cur.is_empty());
        assert_eq!(cur.remaining(), 0);
        assert_eq!(cur.remaining_slice(), b"");
    }

    #[test]
    fn truncation_preserves_cursor_position() {
        let data = [0x01, 0x02, 0x03];
        let mut cur = ByteCursor::new(&data);
        assert_eq!(cur.read_u8("first").unwrap(), 0x01);
        assert_eq!(cur.pos(), 1);

        let err = cur.read_u32_le("u32").unwrap_err();
        assert_eq!(
            err,
            DecodeError::Truncated {
                context: "u32",
                offset: 1,
                needed: 4,
                remaining: 2,
            }
        );
        // Position must remain unchanged after failed read.
        assert_eq!(cur.pos(), 1);
        assert_eq!(cur.remaining(), 2);

        let err_skip = cur.skip(3, "skip").unwrap_err();
        assert_eq!(
            err_skip,
            DecodeError::Truncated {
                context: "skip",
                offset: 1,
                needed: 3,
                remaining: 2,
            }
        );
        assert_eq!(cur.pos(), 1);
    }

    #[test]
    fn overflow_returns_out_of_bounds() {
        let data = [0u8; 8];
        let mut cur = ByteCursor::new(&data);
        cur.seek(4, "seek").unwrap();

        assert_eq!(
            cur.skip(usize::MAX, "skip_ovf"),
            Err(DecodeError::OutOfBounds {
                context: "skip_ovf",
                offset: 4,
                len: 8,
            })
        );
        assert_eq!(
            cur.read_bytes(usize::MAX, "read_ovf"),
            Err(DecodeError::OutOfBounds {
                context: "read_ovf",
                offset: 4,
                len: 8,
            })
        );
        assert_eq!(
            cur.slice_at(4, usize::MAX, "slice_ovf"),
            Err(DecodeError::OutOfBounds {
                context: "slice_ovf",
                offset: 4,
                len: 8,
            })
        );
    }

    #[test]
    fn seek_skip_and_slice_at_boundaries() {
        let data = [10u8, 20, 30, 40, 50];
        let mut cur = ByteCursor::new(&data);

        cur.seek(5, "eof").unwrap();
        assert!(cur.is_empty());
        assert_eq!(
            cur.seek(6, "past_eof"),
            Err(DecodeError::OutOfBounds {
                context: "past_eof",
                offset: 6,
                len: 5,
            })
        );

        cur.seek(1, "rewind").unwrap();
        cur.skip(2, "advance").unwrap();
        assert_eq!(cur.pos(), 3);
        assert_eq!(cur.read_bytes(2, "tail").unwrap(), &[40, 50]);

        assert_eq!(cur.slice_at(1, 3, "mid").unwrap(), &[20, 30, 40]);
        assert_eq!(cur.slice_at(5, 0, "empty_eof").unwrap(), b"");
        assert_eq!(
            cur.slice_at(4, 2, "trunc"),
            Err(DecodeError::Truncated {
                context: "trunc",
                offset: 4,
                needed: 2,
                remaining: 1,
            })
        );
        assert_eq!(
            cur.slice_at(10, 1, "far_offset"),
            Err(DecodeError::Truncated {
                context: "far_offset",
                offset: 10,
                needed: 1,
                remaining: 0,
            })
        );
    }

    #[test]
    fn hex_encoding_and_capping() {
        assert_eq!(encode_hex(&[]), "");
        assert_eq!(encode_hex(&[0x00, 0x0a, 0x5f, 0xff]), "000a5fff");
        assert_eq!(encode_hex_capped(&[0xde, 0xad, 0xbe, 0xef], 0), "");
        assert_eq!(encode_hex_capped(&[0xde, 0xad, 0xbe, 0xef], 2), "dead");
        assert_eq!(encode_hex_capped(&[0xde, 0xad, 0xbe, 0xef], 4), "deadbeef");
        assert_eq!(encode_hex_capped(&[0xde, 0xad, 0xbe, 0xef], 99), "deadbeef");
    }

    #[test]
    fn decode_error_display_messages_are_non_empty() {
        let errs = [
            DecodeError::Truncated {
                context: "ctx",
                offset: 2,
                needed: 4,
                remaining: 1,
            },
            DecodeError::InvalidMagic {
                context: "ctx",
                expected: "BERT".to_string(),
                actual: "NOPE".to_string(),
            },
            DecodeError::InvalidChecksum { context: "ctx" },
            DecodeError::InvalidFormat {
                context: "ctx",
                detail: "bad".to_string(),
            },
            DecodeError::LimitExceeded {
                context: "ctx",
                limit: 64,
            },
            DecodeError::DecompressionLimitExceeded { limit: 4096 },
            DecodeError::DecompressionFailed {
                detail: "corrupt".to_string(),
            },
            DecodeError::LoopDetected {
                context: "ctx",
                id: 7,
            },
            DecodeError::OutOfBounds {
                context: "ctx",
                offset: 10,
                len: 4,
            },
        ];
        for err in errs {
            assert!(!err.to_string().is_empty());
        }
    }
}
