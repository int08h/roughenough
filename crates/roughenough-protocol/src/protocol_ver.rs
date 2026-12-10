use std::fmt;
use std::fmt::Debug;
use std::mem::size_of;

use crate::cursor::ParseCursor;
use crate::error::Error;
use crate::error::Error::{InvalidVersion, WrongTagSize};
use crate::wire::{FromWire, ToWire};

/// A `ProtocolVersion` is a u32 version number identifying a specific Roughtime
/// protocol variant.
///
/// This implementation speaks exactly one version, [`Self::P384`]: the experimental
/// ECDSA P-384 variant specified in `doc/P384-SPEC-DELTA.md`. It lies in the RFC 12.2
/// experimental range and differs from RFC 10049 version 1 in its signature scheme, its
/// public key encoding, and its signature context strings.
///
/// Every other value is unknown, including [`Self::RFC`], which is named only so that
/// code and tests can refer to the version this implementation does not interoperate with.
#[repr(transparent)]
#[derive(Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ProtocolVersion(u32);

impl ProtocolVersion {
    /// Experimental ECDSA P-384 variant (`doc/P384-SPEC-DELTA.md` section 4)
    pub const P384: Self = Self(0x80000384);
    /// Roughtime version 1 (RFC 10049 12.2). Not supported: its signatures are Ed25519.
    pub const RFC: Self = Self(0x00000001);
    /// Internal sentinel for an unset version; never valid on the wire
    pub const INVALID: Self = Self(0xffffffff);

    /// Versions the server negotiates and advertises in VERS, in ascending
    /// wire order (required of VERS tag by RFC 5.2.5).
    pub const ADVERTISED: [ProtocolVersion; 1] = [Self::P384];

    // Spec delta 5.1. Naming the version keeps a signature made for RFC 10049 from
    // verifying here, and the reverse.
    const SREP_PREFIX: &'static [u8] = b"Roughtime 0x80000384 response signature\x00";
    const DELE_PREFIX: &'static [u8] = b"Roughtime 0x80000384 delegation signature\x00";

    pub const fn as_u32(&self) -> u32 {
        self.0
    }

    /// True when this implementation can parse and verify this version.
    pub const fn is_supported(&self) -> bool {
        self.0 == Self::P384.0
    }

    /// Map a wire value to a protocol version, or `None` if the value is not a
    /// version this implementation supports.
    pub fn from_u32(value: u32) -> Option<Self> {
        let version = Self(value);
        version.is_supported().then_some(version)
    }

    /// Choose the version for a response: the highest advertised version
    /// among those the client offered (RFC 5.2.5: the response version SHOULD
    /// be one supplied by the client). Returns `None` when there is no version
    /// in common.
    pub fn negotiate(offered: &[ProtocolVersion]) -> Option<ProtocolVersion> {
        Self::ADVERTISED
            .iter()
            .rev()
            .find(|version| offered.contains(version))
            .copied()
    }

    /// Context string for the long-term key's signature over DELE.
    pub const fn dele_prefix(&self) -> &'static [u8] {
        Self::DELE_PREFIX
    }

    /// Context string for the online key's signature over SREP.
    pub const fn srep_prefix(&self) -> &'static [u8] {
        Self::SREP_PREFIX
    }
}

impl Debug for ProtocolVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::P384 => write!(f, "P384"),
            Self::INVALID => write!(f, "Invalid"),
            Self(value) => write!(f, "Unknown(0x{value:08x})"),
        }
    }
}

impl ToWire for ProtocolVersion {
    fn wire_size(&self) -> usize {
        size_of::<Self>()
    }

    fn to_wire(&self, cursor: &mut ParseCursor) -> Result<(), Error> {
        cursor.put_u32_le(self.0);
        Ok(())
    }
}

impl FromWire for ProtocolVersion {
    fn from_wire_n(cursor: &mut ParseCursor, n: usize) -> Result<Self, Error> {
        if n != size_of::<Self>() {
            return Err(WrongTagSize(size_of::<Self>(), n));
        }
        let value = cursor.try_get_u32_le()?;
        Self::from_u32(value).ok_or(InvalidVersion(value))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn roundtrip(version: ProtocolVersion) {
        let mut buf = vec![0u8; version.wire_size()];
        {
            let mut cursor = ParseCursor::new(&mut buf);
            version.to_wire(&mut cursor).unwrap();
        }
        let mut cursor = ParseCursor::new(&mut buf);
        assert_eq!(ProtocolVersion::from_wire(&mut cursor).unwrap(), version);
    }

    #[test]
    fn google_version_is_not_recognized() {
        // The legacy google-roughtime protocol (0x00000000) is not supported;
        // RFC 12.2 reserves 0x0
        assert_eq!(ProtocolVersion::from_u32(0x00000000), None);

        let mut buf = 0x00000000u32.to_le_bytes().to_vec();
        let mut cursor = ParseCursor::new(&mut buf);
        match ProtocolVersion::from_wire(&mut cursor) {
            Err(InvalidVersion(0)) => (), // ok, expected
            other => panic!("expected InvalidVersion(0), got {other:?}"),
        }
    }

    #[test]
    fn p384_version_roundtrip() {
        let version = ProtocolVersion::P384;
        assert_eq!(version.as_u32(), 0x80000384);
        assert_eq!(ProtocolVersion::from_u32(0x80000384), Some(version));
        roundtrip(version);
    }

    #[test]
    fn p384_version_wire_bytes_and_decimal_form() {
        // Spec delta section 4: little-endian on the wire, decimal in server lists
        let mut buf = vec![0u8; 4];
        let mut cursor = ParseCursor::new(&mut buf);
        ProtocolVersion::P384.to_wire(&mut cursor).unwrap();
        assert_eq!(buf, [0x84, 0x03, 0x00, 0x80]);
        assert_eq!(ProtocolVersion::P384.as_u32(), 2147484548);
    }

    #[test]
    fn rfc_version_one_is_rejected() {
        assert!(!ProtocolVersion::RFC.is_supported());
        assert_eq!(ProtocolVersion::from_u32(0x00000001), None);

        let mut buf = 0x00000001u32.to_le_bytes().to_vec();
        let mut cursor = ParseCursor::new(&mut buf);
        match ProtocolVersion::from_wire(&mut cursor) {
            Err(InvalidVersion(1)) => (),
            other => panic!("expected InvalidVersion(1), got {other:?}"),
        }
    }

    #[test]
    fn other_experimental_versions_are_rejected() {
        // RFC 12.2: 0x80000000-0xbfffffff is reserved for experimental use.
        // Only 0x80000384 is recognized; 0x8000000c is the pre-RFC draft version.
        for value in [
            0x80000000u32,
            0x80000001,
            0x8000000c,
            0x80000383,
            0x80000385,
            0xbfffffff,
        ] {
            assert_eq!(ProtocolVersion::from_u32(value), None, "0x{value:08x}");
        }
    }

    #[test]
    fn private_use_versions_are_rejected() {
        // RFC 12.2: 0xc0000000-0xffffffff is private use
        for value in [0xc0000000u32, 0xc0000001u32, 0xfffffffeu32] {
            assert!(!ProtocolVersion(value).is_supported(), "0x{value:08x}");
            assert_eq!(ProtocolVersion::from_u32(value), None, "0x{value:08x}");
        }
    }

    #[test]
    fn unknown_versions_are_rejected() {
        for value in [0xffffffffu32, 0x7fffffffu32, 0x00000002u32, 0x00000000u32] {
            assert_eq!(ProtocolVersion::from_u32(value), None, "0x{value:08x}");
        }
        assert!(!ProtocolVersion::INVALID.is_supported());
    }

    #[test]
    fn context_strings_name_the_version() {
        // Spec delta 5.1: 39 and 41 ASCII characters, each followed by a zero byte
        let srep_prefix = ProtocolVersion::P384.srep_prefix();
        let dele_prefix = ProtocolVersion::P384.dele_prefix();

        assert_eq!(srep_prefix, b"Roughtime 0x80000384 response signature\x00");
        assert_eq!(
            dele_prefix,
            b"Roughtime 0x80000384 delegation signature\x00"
        );
        assert_eq!(srep_prefix.len(), 40);
        assert_eq!(dele_prefix.len(), 42);
    }

    #[test]
    fn context_strings_differ_from_rfc_10049() {
        assert_ne!(
            ProtocolVersion::P384.srep_prefix(),
            b"Roughtime v1 response signature\x00"
        );
        assert_ne!(
            ProtocolVersion::P384.dele_prefix(),
            b"Roughtime v1 delegation signature\x00"
        );
    }

    #[test]
    fn advertised_versions_are_ascending_wire_order() {
        let values: Vec<u32> = ProtocolVersion::ADVERTISED
            .iter()
            .map(|v| v.as_u32())
            .collect();
        let mut sorted = values.clone();
        sorted.sort_unstable();
        assert_eq!(values, sorted);
    }

    #[test]
    fn server_advertises_only_the_p384_version() {
        assert_eq!(ProtocolVersion::ADVERTISED, [ProtocolVersion::P384]);
    }

    #[test]
    fn negotiation_selects_only_advertised_versions() {
        const P384: ProtocolVersion = ProtocolVersion::P384;
        const RFC: ProtocolVersion = ProtocolVersion::RFC;

        // RFC 5.2.5: the response version SHOULD be one the client offered
        assert_eq!(ProtocolVersion::negotiate(&[P384]), Some(P384));
        assert_eq!(ProtocolVersion::negotiate(&[RFC, P384]), Some(P384));

        // RFC 5.1.1: with no common version the server MAY ignore the request;
        // this implementation signals that with None
        assert_eq!(ProtocolVersion::negotiate(&[RFC]), None);
        assert_eq!(ProtocolVersion::negotiate(&[]), None);
    }

    #[test]
    fn debug_formatting() {
        assert_eq!(format!("{:?}", ProtocolVersion::P384), "P384");
        assert_eq!(format!("{:?}", ProtocolVersion::INVALID), "Invalid");
        assert_eq!(format!("{:?}", ProtocolVersion::RFC), "Unknown(0x00000001)");
    }
}
