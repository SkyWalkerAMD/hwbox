//! Remote UDP blackbox mirroring wire protocol (`HwboxUdpPacketV1`, fixed 364 bytes LE)
//! plus pure Safe Rust HMAC-SHA256, constant-time equality, and remote hostname sanitization.

use std::fmt;

pub use crate::hash::{sha256, sha256_hex};
use crate::ingest::{FrameError, IngestFrameV1, FRAME_SIZE};

/// Fixed wire size of a `HwboxUdpPacketV1` datagram in bytes (well below 576B/1500B MTU).
pub const UDP_PACKET_SIZE: usize = 364;
/// 4-byte wire magic identifying `HwboxUdpPacketV1`.
pub const UDP_MAGIC: [u8; 4] = *b"HWBU";
/// Wire protocol version (`1`).
pub const UDP_VERSION: u16 = 1;
/// Flag bit 0: packet carries a valid 32-byte HMAC-SHA256 authentication tag.
pub const UDP_FLAG_HMAC_SHA256: u16 = 0x0001;
/// Maximum allowed length of a remote hostname field in bytes.
pub const UDP_MAX_HOSTNAME_LEN: usize = 64;
/// Minimum required pre-shared key (PSK) length in bytes for authenticated UDP mirroring.
pub const UDP_MIN_PSK_LEN: usize = 16;

/// Byte offsets of `HwboxUdpPacketV1` fields (must stay bit-for-bit aligned with `schemas/udp-v1.h`).
pub const UDP_OFF_MAGIC: usize = 0;
pub const UDP_OFF_VERSION: usize = 4;
pub const UDP_OFF_FLAGS: usize = 6;
pub const UDP_OFF_HOSTNAME_LEN: usize = 8;
pub const UDP_OFF_RESERVED: usize = 10;
pub const UDP_OFF_HOSTNAME: usize = 12;
pub const UDP_OFF_HMAC_SHA256: usize = 76;
pub const UDP_OFF_FRAME: usize = 108;

/// Errors returned while validating, encoding, or decoding `HwboxUdpPacketV1`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UdpPacketError {
    InvalidLength { got: usize },
    InvalidMagic([u8; 4]),
    UnsupportedVersion(u16),
    UnsupportedFlags(u16),
    NonZeroReserved(u16),
    InvalidHostname(String),
    NonZeroHostnamePadding,
    NonZeroUnsignedHmac,
    MissingHmacSignature,
    MissingPskForSignedPacket,
    InvalidHmac,
    InvalidInnerFrame(FrameError),
}

impl fmt::Display for UdpPacketError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength { got } => {
                write!(
                    f,
                    "invalid UDP packet length: got {got}, expected {UDP_PACKET_SIZE}"
                )
            }
            Self::InvalidMagic(m) => write!(f, "invalid UDP packet magic: {m:?}"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported UDP packet version: {v}"),
            Self::UnsupportedFlags(fl) => write!(f, "unsupported UDP packet flags: 0x{fl:04x}"),
            Self::NonZeroReserved(r) => write!(f, "non-zero reserved field: 0x{r:04x}"),
            Self::InvalidHostname(msg) => write!(f, "invalid remote hostname: {msg}"),
            Self::NonZeroHostnamePadding => write!(f, "non-zero trailing hostname padding bytes"),
            Self::NonZeroUnsignedHmac => write!(f, "unsigned packet has non-zero HMAC field"),
            Self::MissingHmacSignature => {
                write!(f, "HMAC-SHA256 authentication required but missing")
            }
            Self::MissingPskForSignedPacket => {
                write!(f, "signed packet received without configured PSK")
            }
            Self::InvalidHmac => write!(f, "HMAC-SHA256 authentication tag verification failed"),
            Self::InvalidInnerFrame(e) => write!(f, "invalid inner IngestFrameV1: {e}"),
        }
    }
}

impl std::error::Error for UdpPacketError {}

impl From<FrameError> for UdpPacketError {
    fn from(value: FrameError) -> Self {
        Self::InvalidInnerFrame(value)
    }
}

/// Pure Safe Rust RFC 2104 HMAC-SHA256 built over [`crate::hash::sha256`].
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    const BLOCK_LEN: usize = 64;

    let mut key_block = [0u8; BLOCK_LEN];
    if key.len() > BLOCK_LEN {
        let hashed = sha256(key);
        key_block[..32].copy_from_slice(&hashed);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }

    let mut inner = Vec::with_capacity(BLOCK_LEN + data.len());
    for &b in &key_block {
        inner.push(b ^ 0x36);
    }
    inner.extend_from_slice(data);
    let inner_digest = sha256(&inner);

    let mut outer = [0u8; BLOCK_LEN + 32];
    for (dst, &b) in outer[..BLOCK_LEN].iter_mut().zip(key_block.iter()) {
        *dst = b ^ 0x5c;
    }
    outer[BLOCK_LEN..].copy_from_slice(&inner_digest);
    sha256(&outer)
}

/// Constant-time byte-slice equality check without early return on byte mismatch.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    std::hint::black_box(diff) == 0
}

/// Strictly validate and normalize a remote hostname for protocol transport and directory safety.
///
/// Rules:
/// - Length `1..=64` ASCII bytes.
/// - Only `[A-Za-z0-9._-]` permitted.
/// - Rejects `.`, `..`, any leading `.`, path separators (`/`, `\`), NUL, and control characters.
pub fn sanitize_remote_hostname(raw: &str) -> Result<String, UdpPacketError> {
    if raw.is_empty() {
        return Err(UdpPacketError::InvalidHostname(
            "hostname is empty".to_string(),
        ));
    }
    if raw.len() > UDP_MAX_HOSTNAME_LEN {
        return Err(UdpPacketError::InvalidHostname(format!(
            "hostname length {} exceeds max {UDP_MAX_HOSTNAME_LEN}",
            raw.len()
        )));
    }
    if raw == "." || raw == ".." || raw.starts_with('.') {
        return Err(UdpPacketError::InvalidHostname(
            "hostname must not be '.' or '..' or start with '.'".to_string(),
        ));
    }
    if raw.contains("..") {
        return Err(UdpPacketError::InvalidHostname(
            "hostname must not contain '..'".to_string(),
        ));
    }
    for b in raw.bytes() {
        let ok = b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-');
        if !ok {
            return Err(UdpPacketError::InvalidHostname(format!(
                "disallowed byte 0x{b:02x} in hostname"
            )));
        }
    }
    Ok(raw.to_string())
}

/// Compute the `HwboxUdpPacketV1` HMAC-SHA256 over `packet[0..76] || packet[108..364]`.
pub fn compute_packet_hmac(psk: &[u8], packet: &[u8; UDP_PACKET_SIZE]) -> [u8; 32] {
    let mut msg = [0u8; UDP_OFF_HMAC_SHA256 + FRAME_SIZE];
    msg[..UDP_OFF_HMAC_SHA256].copy_from_slice(&packet[..UDP_OFF_HMAC_SHA256]);
    msg[UDP_OFF_HMAC_SHA256..].copy_from_slice(&packet[UDP_OFF_FRAME..UDP_PACKET_SIZE]);
    hmac_sha256(psk, &msg)
}

/// Decoded remote UDP blackbox mirroring datagram (`hwbox-udp-v1`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HwboxUdpPacketV1 {
    pub version: u16,
    pub flags: u16,
    pub hostname: String,
    pub frame: IngestFrameV1,
}

impl HwboxUdpPacketV1 {
    /// Construct a new packet with a validated hostname and `IngestFrameV1`.
    pub fn new(hostname: &str, frame: IngestFrameV1) -> Result<Self, UdpPacketError> {
        let clean = sanitize_remote_hostname(hostname)?;
        Ok(Self {
            version: UDP_VERSION,
            flags: 0,
            hostname: clean,
            frame,
        })
    }

    /// Return `true` if `UDP_FLAG_HMAC_SHA256` is set.
    pub fn is_authenticated(&self) -> bool {
        (self.flags & UDP_FLAG_HMAC_SHA256) != 0
    }

    /// Encode this packet into its canonical 364-byte little-endian wire representation.
    ///
    /// When `psk` is `Some`, sets `UDP_FLAG_HMAC_SHA256` and fills bytes `76..108` with
    /// `HMAC-SHA256(psk, packet[0..76] || packet[108..364])`.
    /// When `psk` is `None`, clears `UDP_FLAG_HMAC_SHA256` and zeroes bytes `76..108`.
    pub fn encode(&self, psk: Option<&[u8]>) -> Result<[u8; UDP_PACKET_SIZE], UdpPacketError> {
        let clean_host = sanitize_remote_hostname(&self.hostname)?;
        let host_bytes = clean_host.as_bytes();
        let host_len = host_bytes.len() as u16;
        let flags = if psk.is_some() {
            UDP_FLAG_HMAC_SHA256
        } else {
            0
        };

        let mut buf = [0u8; UDP_PACKET_SIZE];
        buf[UDP_OFF_MAGIC..UDP_OFF_MAGIC + 4].copy_from_slice(&UDP_MAGIC);
        buf[UDP_OFF_VERSION..UDP_OFF_VERSION + 2].copy_from_slice(&UDP_VERSION.to_le_bytes());
        buf[UDP_OFF_FLAGS..UDP_OFF_FLAGS + 2].copy_from_slice(&flags.to_le_bytes());
        buf[UDP_OFF_HOSTNAME_LEN..UDP_OFF_HOSTNAME_LEN + 2]
            .copy_from_slice(&host_len.to_le_bytes());
        buf[UDP_OFF_RESERVED..UDP_OFF_RESERVED + 2].copy_from_slice(&0u16.to_le_bytes());
        buf[UDP_OFF_HOSTNAME..UDP_OFF_HOSTNAME + host_bytes.len()].copy_from_slice(host_bytes);

        let frame_bytes = self.frame.encode();
        buf[UDP_OFF_FRAME..UDP_OFF_FRAME + FRAME_SIZE].copy_from_slice(&frame_bytes);

        if let Some(key) = psk {
            let tag = compute_packet_hmac(key, &buf);
            buf[UDP_OFF_HMAC_SHA256..UDP_OFF_HMAC_SHA256 + 32].copy_from_slice(&tag);
        }

        Ok(buf)
    }

    /// Strictly decode and verify a 364-byte `HwboxUdpPacketV1` datagram.
    ///
    /// Authentication policy:
    /// - If `require_auth` is `true` OR `psk` is `Some`, the packet MUST carry
    ///   `UDP_FLAG_HMAC_SHA256` and pass constant-time HMAC-SHA256 verification.
    /// - If `psk` is `None` and the packet carries `UDP_FLAG_HMAC_SHA256`, decoding fails with
    ///   [`UdpPacketError::MissingPskForSignedPacket`].
    /// - The inner 256-byte `IngestFrameV1` is always decoded with full `HWBX` magic + IEEE
    ///   CRC32 verification.
    pub fn decode(
        bytes: &[u8],
        psk: Option<&[u8]>,
        require_auth: bool,
    ) -> Result<Self, UdpPacketError> {
        if bytes.len() != UDP_PACKET_SIZE {
            return Err(UdpPacketError::InvalidLength { got: bytes.len() });
        }

        let packet: &[u8; UDP_PACKET_SIZE] = bytes
            .try_into()
            .map_err(|_| UdpPacketError::InvalidLength { got: bytes.len() })?;

        let magic = [packet[0], packet[1], packet[2], packet[3]];
        if magic != UDP_MAGIC {
            return Err(UdpPacketError::InvalidMagic(magic));
        }

        let version = u16::from_le_bytes([packet[UDP_OFF_VERSION], packet[UDP_OFF_VERSION + 1]]);
        if version != UDP_VERSION {
            return Err(UdpPacketError::UnsupportedVersion(version));
        }

        let flags = u16::from_le_bytes([packet[UDP_OFF_FLAGS], packet[UDP_OFF_FLAGS + 1]]);
        if (flags & !UDP_FLAG_HMAC_SHA256) != 0 {
            return Err(UdpPacketError::UnsupportedFlags(flags));
        }

        let reserved = u16::from_le_bytes([packet[UDP_OFF_RESERVED], packet[UDP_OFF_RESERVED + 1]]);
        if reserved != 0 {
            return Err(UdpPacketError::NonZeroReserved(reserved));
        }

        let host_len = usize::from(u16::from_le_bytes([
            packet[UDP_OFF_HOSTNAME_LEN],
            packet[UDP_OFF_HOSTNAME_LEN + 1],
        ]));
        if host_len == 0 || host_len > UDP_MAX_HOSTNAME_LEN {
            return Err(UdpPacketError::InvalidHostname(format!(
                "hostname_len {host_len} out of range 1..={UDP_MAX_HOSTNAME_LEN}"
            )));
        }
        let host_slot = &packet[UDP_OFF_HOSTNAME..UDP_OFF_HOSTNAME + UDP_MAX_HOSTNAME_LEN];
        if host_slot[host_len..].iter().any(|&b| b != 0) {
            return Err(UdpPacketError::NonZeroHostnamePadding);
        }
        let raw_host = std::str::from_utf8(&host_slot[..host_len])
            .map_err(|_| UdpPacketError::InvalidHostname("non-UTF-8 hostname bytes".to_string()))?;
        let hostname = sanitize_remote_hostname(raw_host)?;

        let has_hmac = (flags & UDP_FLAG_HMAC_SHA256) != 0;
        let wire_hmac = &packet[UDP_OFF_HMAC_SHA256..UDP_OFF_HMAC_SHA256 + 32];

        match (psk, require_auth, has_hmac) {
            (Some(key), _, true) => {
                let expected = compute_packet_hmac(key, packet);
                if !constant_time_eq(wire_hmac, &expected) {
                    return Err(UdpPacketError::InvalidHmac);
                }
            }
            (Some(_), _, false) => {
                return Err(UdpPacketError::MissingHmacSignature);
            }
            (None, true, false) => {
                return Err(UdpPacketError::MissingHmacSignature);
            }
            (None, _, true) => {
                return Err(UdpPacketError::MissingPskForSignedPacket);
            }
            (None, false, false) => {
                if !constant_time_eq(wire_hmac, &[0u8; 32]) {
                    return Err(UdpPacketError::NonZeroUnsignedHmac);
                }
            }
        }

        let frame = IngestFrameV1::decode(&packet[UDP_OFF_FRAME..UDP_OFF_FRAME + FRAME_SIZE])?;

        Ok(Self {
            version,
            flags,
            hostname,
            frame,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ingest::{PROVIDER_NATIVE, PROVIDER_STATE_OK};

    fn hex_lower(bytes: &[u8]) -> String {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut out = String::with_capacity(bytes.len() * 2);
        for &b in bytes {
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
        out
    }

    fn canonical_frame() -> IngestFrameV1 {
        let mut f = IngestFrameV1::new_telemetry(
            42,
            "11111111-2222-3333-4444-555555555555",
            1_000_000_000,
            1_700_000_000_000_000_000,
        );
        f.provider_kind = PROVIDER_NATIVE;
        f.provider_state = PROVIDER_STATE_OK;
        f.set_pkg_power_mw(Some(285_500));
        f.set_cpu_temp_max_mc(Some(84_250));
        f.set_tjmax_mc(Some(100_000));
        f.set_vcore_mv(Some(1_180));
        f
    }

    #[test]
    fn sha256_nist_fips_180_4_vectors() {
        let vectors: &[(&[u8], &str)] = &[
            (
                b"",
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            ),
            (
                b"abc",
                "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            ),
            (
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
                "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
            ),
            (
                b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu",
                "cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1",
            ),
        ];
        for &(input, expected) in vectors {
            assert_eq!(sha256_hex(input), expected);
            assert_eq!(hex_lower(&sha256(input)), expected);
        }
    }

    #[test]
    fn hmac_sha256_rfc4231_all_seven_test_cases() {
        // RFC 4231 Section 4.2 - Test Case 1
        assert_eq!(
            hex_lower(&hmac_sha256(&[0x0b; 20], b"Hi There")),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );

        // RFC 4231 Section 4.3 - Test Case 2
        assert_eq!(
            hex_lower(&hmac_sha256(b"Jefe", b"what do ya want for nothing?")),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );

        // RFC 4231 Section 4.4 - Test Case 3
        assert_eq!(
            hex_lower(&hmac_sha256(&[0xaa; 20], &[0xdd; 50])),
            "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe"
        );

        // RFC 4231 Section 4.5 - Test Case 4
        let tc4_key: Vec<u8> = (0x01u8..=0x19u8).collect();
        assert_eq!(
            hex_lower(&hmac_sha256(&tc4_key, &[0xcd; 50])),
            "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b"
        );

        // RFC 4231 Section 4.6 - Test Case 5 (128-bit truncated prefix + full 256-bit digest)
        let tc5 = hmac_sha256(&[0x0c; 20], b"Test With Truncation");
        assert_eq!(hex_lower(&tc5[..16]), "a3b6167473100ee06e0c796c2955552b");
        assert_eq!(
            hex_lower(&tc5),
            "a3b6167473100ee06e0c796c2955552bfa6f7c0a6a8aef8b93f860aab0cd20c5"
        );

        // RFC 4231 Section 4.7 - Test Case 6 (key > 64B block size)
        assert_eq!(
            hex_lower(&hmac_sha256(
                &[0xaa; 131],
                b"Test Using Larger Than Block-Size Key - Hash Key First",
            )),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
        );

        // RFC 4231 Section 4.8 - Test Case 7 (key > 64B block size + data > 64B block size)
        assert_eq!(
            hex_lower(&hmac_sha256(
                &[0xaa; 131],
                b"This is a test using a larger than block-size key and a larger than block-size data. The key needs to be hashed before being used by the HMAC algorithm.",
            )),
            "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2"
        );
    }

    #[test]
    fn constant_time_eq_positive_negative_length_and_bitflips() {
        assert!(constant_time_eq(&[], &[]));
        let base = sha256(b"node-sim-01");
        assert!(constant_time_eq(&base, &base));

        // Length mismatches
        assert!(!constant_time_eq(&base, &base[..31]));
        assert!(!constant_time_eq(&base[..16], &base));
        assert!(!constant_time_eq(&[], &[0u8]));

        // Every single 1-bit flip across all 32 bytes must return false
        for byte_idx in 0..base.len() {
            for bit in 0..8 {
                let mut flipped = base;
                flipped[byte_idx] ^= 1u8 << bit;
                assert!(!constant_time_eq(&base, &flipped));
            }
        }
    }

    #[test]
    fn sanitize_remote_hostname_valid_and_invalid() {
        let max_valid = "a".repeat(UDP_MAX_HOSTNAME_LEN);
        for valid in [
            "node-sim-01",
            "host_01.rack-a",
            "192.0.2.10",
            "A",
            max_valid.as_str(),
        ] {
            assert_eq!(sanitize_remote_hostname(valid).unwrap(), valid);
        }

        let too_long = "a".repeat(UDP_MAX_HOSTNAME_LEN + 1);
        for invalid in [
            "",
            too_long.as_str(),
            ".",
            "..",
            ".hidden",
            "a..b",
            "../evil",
            "a/b",
            "a\\b",
            "host\0x",
            "bad host",
            "host\n",
            "node-\u{65e5}\u{672c}",
        ] {
            assert!(
                matches!(
                    sanitize_remote_hostname(invalid),
                    Err(UdpPacketError::InvalidHostname(_))
                ),
                "expected InvalidHostname for {invalid:?}"
            );
        }
    }

    #[test]
    fn udp_packet_roundtrip_and_tamper_detection() {
        let psk = b"sim-psk-0123456789abcdef";
        let frame = canonical_frame();
        let pkt = HwboxUdpPacketV1::new("node-sim-01", frame.clone()).unwrap();
        assert!(!pkt.is_authenticated());

        // Unsigned roundtrip
        let unsigned_wire = pkt.encode(None).unwrap();
        assert_eq!(unsigned_wire.len(), UDP_PACKET_SIZE);
        let decoded_unsigned = HwboxUdpPacketV1::decode(&unsigned_wire, None, false).unwrap();
        assert_eq!(decoded_unsigned.version, UDP_VERSION);
        assert_eq!(decoded_unsigned.flags, 0);
        assert!(!decoded_unsigned.is_authenticated());
        assert_eq!(decoded_unsigned.hostname, "node-sim-01");
        assert_eq!(decoded_unsigned.frame.seq, 42);
        assert_eq!(decoded_unsigned.frame.crc32, 0x1446_ed07);

        // HMAC-signed roundtrip
        let signed_wire = pkt.encode(Some(psk)).unwrap();
        let decoded_signed = HwboxUdpPacketV1::decode(&signed_wire, Some(psk), true).unwrap();
        assert!(decoded_signed.is_authenticated());
        assert_eq!(decoded_signed.flags, UDP_FLAG_HMAC_SHA256);
        assert_eq!(decoded_signed.hostname, "node-sim-01");
        assert_eq!(decoded_signed.frame.crc32, 0x1446_ed07);
        // Also passes when psk is provided and require_auth is false
        assert!(HwboxUdpPacketV1::decode(&signed_wire, Some(psk), false).is_ok());

        // Wrong PSK -> InvalidHmac
        assert_eq!(
            HwboxUdpPacketV1::decode(&signed_wire, Some(b"wrong-psk-0123456789abcd"), true),
            Err(UdpPacketError::InvalidHmac)
        );

        // 1-bit flip in header (hostname_len 11 -> 10 with trailing byte zeroed so header stays valid) -> InvalidHmac
        let mut hdr_flip = signed_wire;
        hdr_flip[UDP_OFF_HOSTNAME_LEN..UDP_OFF_HOSTNAME_LEN + 2]
            .copy_from_slice(&10u16.to_le_bytes());
        hdr_flip[UDP_OFF_HOSTNAME + 10] = 0;
        assert_eq!(
            HwboxUdpPacketV1::decode(&hdr_flip, Some(psk), true),
            Err(UdpPacketError::InvalidHmac)
        );

        // 1-bit flip in hostname ('1' -> '0', valid ASCII hostname) -> InvalidHmac
        let mut host_flip = signed_wire;
        host_flip[UDP_OFF_HOSTNAME + 10] ^= 0x01;
        assert_eq!(
            HwboxUdpPacketV1::decode(&host_flip, Some(psk), true),
            Err(UdpPacketError::InvalidHmac)
        );

        // 1-bit flip in HMAC tag -> InvalidHmac
        let mut hmac_flip = signed_wire;
        hmac_flip[UDP_OFF_HMAC_SHA256] ^= 0x80;
        assert_eq!(
            HwboxUdpPacketV1::decode(&hmac_flip, Some(psk), true),
            Err(UdpPacketError::InvalidHmac)
        );

        // 1-bit flip in inner frame payload -> InvalidHmac
        let mut frame_flip = signed_wire;
        frame_flip[UDP_OFF_FRAME + 60] ^= 0x01;
        assert_eq!(
            HwboxUdpPacketV1::decode(&frame_flip, Some(psk), true),
            Err(UdpPacketError::InvalidHmac)
        );

        // Corrupt inner frame CRC32 AND recompute valid outer HMAC -> InvalidInnerFrame(CrcMismatch)
        let mut bad_inner = signed_wire;
        bad_inner[UDP_OFF_FRAME + 60] ^= 0x01;
        let recomputed_tag = compute_packet_hmac(psk, &bad_inner);
        bad_inner[UDP_OFF_HMAC_SHA256..UDP_OFF_HMAC_SHA256 + 32].copy_from_slice(&recomputed_tag);
        assert!(matches!(
            HwboxUdpPacketV1::decode(&bad_inner, Some(psk), true),
            Err(UdpPacketError::InvalidInnerFrame(
                FrameError::CrcMismatch { .. }
            ))
        ));
    }

    #[test]
    fn udp_packet_auth_policy_and_field_validation_errors() {
        let psk = b"sim-psk-0123456789abcdef";
        let pkt = HwboxUdpPacketV1::new("node-sim-01", canonical_frame()).unwrap();
        let unsigned_wire = pkt.encode(None).unwrap();
        let signed_wire = pkt.encode(Some(psk)).unwrap();

        // Auth policy matrix
        assert_eq!(
            HwboxUdpPacketV1::decode(&unsigned_wire, None, true),
            Err(UdpPacketError::MissingHmacSignature)
        );
        assert_eq!(
            HwboxUdpPacketV1::decode(&unsigned_wire, Some(psk), false),
            Err(UdpPacketError::MissingHmacSignature)
        );
        assert_eq!(
            HwboxUdpPacketV1::decode(&unsigned_wire, Some(psk), true),
            Err(UdpPacketError::MissingHmacSignature)
        );
        assert_eq!(
            HwboxUdpPacketV1::decode(&signed_wire, None, false),
            Err(UdpPacketError::MissingPskForSignedPacket)
        );
        assert_eq!(
            HwboxUdpPacketV1::decode(&signed_wire, None, true),
            Err(UdpPacketError::MissingPskForSignedPacket)
        );

        // Non-zero HMAC on unsigned packet
        let mut non_zero_hmac = unsigned_wire;
        non_zero_hmac[UDP_OFF_HMAC_SHA256 + 31] = 0x01;
        assert_eq!(
            HwboxUdpPacketV1::decode(&non_zero_hmac, None, false),
            Err(UdpPacketError::NonZeroUnsignedHmac)
        );

        // Non-zero reserved
        let mut bad_reserved = unsigned_wire;
        bad_reserved[UDP_OFF_RESERVED..UDP_OFF_RESERVED + 2].copy_from_slice(&1u16.to_le_bytes());
        assert_eq!(
            HwboxUdpPacketV1::decode(&bad_reserved, None, false),
            Err(UdpPacketError::NonZeroReserved(1))
        );

        // Non-zero hostname padding
        let mut bad_pad = unsigned_wire;
        bad_pad[UDP_OFF_HOSTNAME + UDP_MAX_HOSTNAME_LEN - 1] = b'X';
        assert_eq!(
            HwboxUdpPacketV1::decode(&bad_pad, None, false),
            Err(UdpPacketError::NonZeroHostnamePadding)
        );

        // Wrong length / magic / version / flags / hostname_len
        assert_eq!(
            HwboxUdpPacketV1::decode(&unsigned_wire[..UDP_PACKET_SIZE - 1], None, false),
            Err(UdpPacketError::InvalidLength {
                got: UDP_PACKET_SIZE - 1
            })
        );
        let mut bad_magic = unsigned_wire;
        bad_magic[0] = b'X';
        assert_eq!(
            HwboxUdpPacketV1::decode(&bad_magic, None, false),
            Err(UdpPacketError::InvalidMagic(*b"XWBU"))
        );
        let mut bad_ver = unsigned_wire;
        bad_ver[UDP_OFF_VERSION..UDP_OFF_VERSION + 2].copy_from_slice(&2u16.to_le_bytes());
        assert_eq!(
            HwboxUdpPacketV1::decode(&bad_ver, None, false),
            Err(UdpPacketError::UnsupportedVersion(2))
        );
        let mut bad_flags = unsigned_wire;
        bad_flags[UDP_OFF_FLAGS..UDP_OFF_FLAGS + 2].copy_from_slice(&0x0002u16.to_le_bytes());
        assert_eq!(
            HwboxUdpPacketV1::decode(&bad_flags, None, false),
            Err(UdpPacketError::UnsupportedFlags(0x0002))
        );
        let mut zero_host = unsigned_wire;
        zero_host[UDP_OFF_HOSTNAME_LEN..UDP_OFF_HOSTNAME_LEN + 2]
            .copy_from_slice(&0u16.to_le_bytes());
        assert!(matches!(
            HwboxUdpPacketV1::decode(&zero_host, None, false),
            Err(UdpPacketError::InvalidHostname(_))
        ));

        // Display impls non-empty for all error variants
        let errs = [
            UdpPacketError::InvalidLength { got: 10 },
            UdpPacketError::InvalidMagic(*b"NOPE"),
            UdpPacketError::UnsupportedVersion(9),
            UdpPacketError::UnsupportedFlags(0x8000),
            UdpPacketError::NonZeroReserved(1),
            UdpPacketError::InvalidHostname("bad".to_string()),
            UdpPacketError::NonZeroHostnamePadding,
            UdpPacketError::NonZeroUnsignedHmac,
            UdpPacketError::MissingHmacSignature,
            UdpPacketError::MissingPskForSignedPacket,
            UdpPacketError::InvalidHmac,
            UdpPacketError::InvalidInnerFrame(FrameError::UnsupportedVersion(9)),
        ];
        for err in errs {
            assert!(!err.to_string().is_empty());
        }
    }

    #[test]
    fn udp_c_header_layout_parity() {
        let header_path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../schemas/udp-v1.h");
        let header = std::fs::read_to_string(header_path)
            .unwrap_or_else(|e| panic!("failed to read {header_path}: {e}"));

        assert!(
            header.contains("_Static_assert(sizeof(hwbox_udp_packet_v1_t) == 364u,"),
            "udp-v1.h missing 364-byte sizeof _Static_assert"
        );

        let expected_fields: &[(&str, usize, usize)] = &[
            ("magic", UDP_OFF_MAGIC, 4),
            ("version", UDP_OFF_VERSION, 2),
            ("flags", UDP_OFF_FLAGS, 2),
            ("hostname_len", UDP_OFF_HOSTNAME_LEN, 2),
            ("reserved", UDP_OFF_RESERVED, 2),
            ("hostname", UDP_OFF_HOSTNAME, UDP_MAX_HOSTNAME_LEN),
            ("hmac_sha256", UDP_OFF_HMAC_SHA256, 32),
            ("frame", UDP_OFF_FRAME, FRAME_SIZE),
        ];

        // Check every _Static_assert(offsetof(...)) line matches exact expected offsets.
        for &(field, offset, _) in expected_fields {
            let needle =
                format!("_Static_assert(offsetof(hwbox_udp_packet_v1_t, {field}) == {offset}u,");
            assert!(
                header.contains(&needle),
                "udp-v1.h missing or mismatched static offset assertion: {needle}"
            );
        }

        // Parse C struct body to verify field order, zero implicit padding, and exact 364B total.
        let body_start = header
            .find("typedef struct hwbox_udp_packet_v1 {")
            .expect("udp-v1.h missing struct start");
        let body_end = header[body_start..]
            .find("} hwbox_udp_packet_v1_t;")
            .expect("udp-v1.h missing struct end")
            + body_start;
        let struct_body = &header[body_start..body_end];

        let mut computed_offset = 0usize;
        let mut parsed_fields: Vec<(String, usize, usize)> = Vec::new();
        for line in struct_body.lines().skip(1) {
            let trimmed = line.split("/*").next().unwrap_or("").trim();
            if trimmed.is_empty() {
                continue;
            }
            let stmt = trimmed.trim_end_matches(';').trim();
            let mut parts = stmt.split_whitespace();
            let ty = parts.next().expect("C field type");
            let name_spec = parts.next().expect("C field name");
            let (elem_size, align) = match ty {
                "uint8_t" => (1, 1),
                "uint16_t" => (2, 2),
                "uint32_t" | "int32_t" => (4, 4),
                "uint64_t" | "int64_t" => (8, 8),
                other => panic!("unexpected C type in udp-v1.h: {other}"),
            };
            let (fname, count) = if let Some(idx) = name_spec.find('[') {
                let n = &name_spec[..idx];
                let cnt: usize = name_spec[idx + 1..name_spec.len() - 1]
                    .parse()
                    .expect("C array length");
                (n.to_string(), cnt)
            } else {
                (name_spec.to_string(), 1)
            };
            assert_eq!(
                computed_offset % align,
                0,
                "implicit padding before C field {fname} at offset {computed_offset}"
            );
            let field_size = elem_size * count;
            parsed_fields.push((fname, computed_offset, field_size));
            computed_offset += field_size;
        }

        assert_eq!(computed_offset, UDP_PACKET_SIZE);
        assert_eq!(parsed_fields.len(), expected_fields.len());
        for ((pname, poff, psz), &(ename, eoff, esz)) in
            parsed_fields.iter().zip(expected_fields.iter())
        {
            assert_eq!(pname, ename, "field order mismatch in udp-v1.h");
            assert_eq!(*poff, eoff, "computed offset mismatch for {ename}");
            assert_eq!(*psz, esz, "computed size mismatch for {ename}");
        }

        // Verify key C #define macro constants match Rust protocol constants.
        let expected_macros: &[(&str, &str)] = &[
            ("HWBOX_UDP_PACKET_SIZE", "364u"),
            ("HWBOX_UDP_VERSION", "1u"),
            ("HWBOX_UDP_FLAG_HMAC_SHA256", "0x0001u"),
            ("HWBOX_UDP_MAX_HOSTNAME_LEN", "64u"),
            ("HWBOX_UDP_HMAC_LEN", "32u"),
            ("HWBOX_UDP_FRAME_LEN", "256u"),
        ];
        for &(macro_name, expected_val) in expected_macros {
            let found = header.lines().any(|line| {
                let parts: Vec<&str> = line.split_whitespace().collect();
                parts.len() >= 3
                    && parts[0] == "#define"
                    && parts[1] == macro_name
                    && parts[2] == expected_val
            });
            assert!(
                found,
                "udp-v1.h missing or mismatched #define {macro_name} {expected_val}"
            );
        }
    }
}
