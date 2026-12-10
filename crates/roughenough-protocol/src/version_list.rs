use std::fmt::Debug;

use Error::{TooManyVersions, UnorderedVersion};

use crate::cursor::ParseCursor;
use crate::error::Error;
use crate::protocol_ver::ProtocolVersion;
use crate::wire::{FromWire, ToWire};

/// An ordered list of supported protocol versions. Used by clients in VER, and servers in VERS:
///
/// ```text
/// 5.1.1.  VER
/// In a request, the VER tag contains a list of uint32 version numbers.
/// The VER tag MUST include at least one Roughtime version supported by
/// the client and MUST NOT contain more than 32 version numbers.  The
/// version numbers and tags included in the request MUST be compatible
/// with each other and the packet contents.
///
/// The version numbers MUST NOT repeat and MUST be sorted in ascending
/// numerical order.
/// ```
///
/// ```text
/// 5.2.5.  SREP
/// ...
/// The VERS tag value contains a list of uint32 version numbers
/// supported by the server, sorted in ascending numerical order.  It
/// MUST contain the version number specified in the VER tag.  It MUST
/// NOT contain more than 32 version numbers.
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct VersionList {
    num_versions: usize,
    versions: [ProtocolVersion; VersionList::MAX_VERSIONS],
}

impl VersionList {
    /// Most version numbers a VER or VERS tag may carry (RFC 5.1.1, 5.2.5).
    pub const MAX_WIRE_VERSIONS: usize = 32;

    /// Capacity for versions this implementation recognizes. Unknown wire
    /// versions are skipped while parsing and never stored, so this bounds
    /// memory independently of [`Self::MAX_WIRE_VERSIONS`].
    pub const MAX_VERSIONS: usize = 8;
}

impl Default for VersionList {
    fn default() -> Self {
        Self {
            num_versions: 0,
            versions: [ProtocolVersion::INVALID; Self::MAX_VERSIONS],
        }
    }
}

impl Debug for VersionList {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VersionList")
            .field("num_versions", &self.num_versions)
            .field("versions", &self.versions())
            .finish()
    }
}

impl VersionList {
    pub fn new(versions: &[ProtocolVersion]) -> Self {
        let count = std::cmp::min(versions.len(), Self::MAX_VERSIONS);

        let mut vers = VersionList {
            num_versions: count,
            ..VersionList::default()
        };
        vers.versions[..count].copy_from_slice(&versions[..count]);

        vers
    }

    /// Pushes a version onto the end of the list. Panics if the list is full.
    pub fn push_back(&mut self, version: ProtocolVersion) {
        assert!(self.num_versions < Self::MAX_VERSIONS, "already full");

        self.versions[self.num_versions] = version;
        self.num_versions += 1;
    }

    pub fn versions(&self) -> &[ProtocolVersion] {
        &self.versions[..self.num_versions]
    }
}

impl ToWire for VersionList {
    fn wire_size(&self) -> usize {
        self.num_versions * size_of::<ProtocolVersion>()
    }

    fn to_wire(&self, cursor: &mut ParseCursor) -> Result<(), Error> {
        for version in &self.versions[..self.num_versions] {
            version.to_wire(cursor)?;
        }
        Ok(())
    }
}

impl FromWire for VersionList {
    fn from_wire_n(cursor: &mut ParseCursor, n: usize) -> Result<Self, Error> {
        let num_entries = n / size_of::<u32>();
        if num_entries > Self::MAX_WIRE_VERSIONS {
            return Err(TooManyVersions(num_entries));
        }

        let mut vers = VersionList::default();
        let mut prior_value: Option<u32> = None;

        for index in 0..num_entries {
            let value = cursor.try_get_u32_le()?;

            // Ordering is checked on the raw wire values so that unknown versions
            // participate. Strictly ascending also rules out repeats (RFC 5.1.1),
            // which is what keeps `push_back` in bounds: each recognized version
            // can be stored at most once.
            if prior_value.is_some_and(|prior| value <= prior) {
                return Err(UnorderedVersion(index as u32, value));
            }

            // RFC 5.1.1: "Servers MUST ignore any unknown version numbers in the
            // list supplied by the client."
            if let Some(version) = ProtocolVersion::from_u32(value) {
                vers.push_back(version);
            }

            prior_value = Some(value);
        }

        Ok(vers)
    }
}

impl From<&[ProtocolVersion]> for VersionList {
    fn from(versions: &[ProtocolVersion]) -> Self {
        VersionList::new(versions)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wire_roundtrip() {
        let versions = VersionList::new(&[ProtocolVersion::P384]);

        let wire_size = versions.wire_size();
        let mut buf = vec![0u8; wire_size];
        {
            let mut cursor = ParseCursor::new(&mut buf);
            versions.to_wire(&mut cursor).unwrap();
        }

        let mut cursor = ParseCursor::new(&mut buf);
        let versions2 = VersionList::from_wire(&mut cursor).unwrap();

        assert_eq!(versions, versions2);
        assert_eq!(cursor.remaining(), 0);
    }

    #[test]
    fn default() {
        let versions = VersionList::default();
        assert!(versions.versions().is_empty());
    }

    #[test]
    fn new() {
        let versions = VersionList::new(&[ProtocolVersion::P384]);
        assert_eq!(versions.versions(), &[ProtocolVersion::P384]);
        assert!(versions.versions().contains(&ProtocolVersion::P384));
    }

    #[test]
    fn zero_versions() {
        let versions = VersionList::new(&[]);
        assert!(versions.versions().is_empty());
        assert!(!versions.versions().contains(&ProtocolVersion::P384));
    }

    #[test]
    fn max_versions() {
        let tmp = (0..VersionList::MAX_VERSIONS * 2)
            .map(|_| ProtocolVersion::P384)
            .collect::<Vec<_>>();

        let versions = VersionList::new(&tmp);

        // overly long input list is truncated to MAX_VERSIONS
        assert_eq!(versions.versions().len(), VersionList::MAX_VERSIONS);
    }

    #[test]
    fn push_back_appends_in_order() {
        let mut versions = VersionList::default();

        // The list stores whatever it is given; RFC stands in for a second distinct value
        versions.push_back(ProtocolVersion::RFC);
        assert_eq!(versions.versions(), &[ProtocolVersion::RFC]);
        assert!(versions.versions().contains(&ProtocolVersion::RFC));
        assert!(!versions.versions().contains(&ProtocolVersion::P384));

        versions.push_back(ProtocolVersion::P384);
        assert_eq!(
            versions.versions(),
            &[ProtocolVersion::RFC, ProtocolVersion::P384]
        );
        assert!(versions.versions().contains(&ProtocolVersion::P384));
        assert_eq!(versions.wire_size(), 2 * size_of::<ProtocolVersion>());
    }

    #[test]
    fn push_back_matches_new() {
        let mut pushed = VersionList::new(&[ProtocolVersion::RFC]);
        pushed.push_back(ProtocolVersion::P384);

        let built = VersionList::new(&[ProtocolVersion::RFC, ProtocolVersion::P384]);
        assert_eq!(pushed, built);
    }

    #[test]
    #[should_panic(expected = "already full")]
    fn push_back_panics_when_full() {
        let tmp = [ProtocolVersion::P384; VersionList::MAX_VERSIONS];
        let mut versions = VersionList::new(&tmp);
        versions.push_back(ProtocolVersion::P384);
    }

    #[test]
    fn unknown_versions_are_ignored() {
        // RFC 5.1.1: "Servers MUST ignore any unknown version numbers in the list
        // supplied by the client."
        let mut buf = Vec::new();
        buf.extend_from_slice(&0x00000005u32.to_le_bytes());
        buf.extend_from_slice(&ProtocolVersion::P384.as_u32().to_le_bytes());

        let mut cursor = ParseCursor::new(&mut buf);
        let versions = VersionList::from_wire(&mut cursor).unwrap();

        assert_eq!(versions.versions(), &[ProtocolVersion::P384]);
        assert_eq!(cursor.remaining(), 0);
    }

    #[test]
    fn other_experimental_versions_are_ignored() {
        // Only 0x80000384 is recognized: not RFC version 1, not the pre-RFC draft
        // version 0x8000000c, and not its neighbors in the RFC 12.2 experimental range
        let mut buf = Vec::new();
        buf.extend_from_slice(&0x00000001u32.to_le_bytes());
        buf.extend_from_slice(&0x8000000cu32.to_le_bytes());
        buf.extend_from_slice(&0x80000383u32.to_le_bytes());
        buf.extend_from_slice(&0x80000384u32.to_le_bytes());
        buf.extend_from_slice(&0x80000385u32.to_le_bytes());

        let mut cursor = ParseCursor::new(&mut buf);
        let versions = VersionList::from_wire(&mut cursor).unwrap();

        let values: Vec<u32> = versions.versions().iter().map(|v| v.as_u32()).collect();
        assert_eq!(values, vec![0x80000384]);
        assert_eq!(cursor.remaining(), 0);
    }

    #[test]
    fn all_unknown_versions_yield_empty_list() {
        let mut buf = Vec::new();
        buf.extend_from_slice(&0x00000005u32.to_le_bytes());
        buf.extend_from_slice(&0x00000006u32.to_le_bytes());
        buf.extend_from_slice(&0x7fffffffu32.to_le_bytes());

        let mut cursor = ParseCursor::new(&mut buf);
        let versions = VersionList::from_wire(&mut cursor).unwrap();

        assert!(versions.versions().is_empty());
        assert_eq!(cursor.remaining(), 0);
    }

    #[test]
    fn unknown_versions_must_still_be_ordered() {
        // Ordering is enforced on the raw wire values, unknown or not
        let mut buf = Vec::new();
        buf.extend_from_slice(&ProtocolVersion::P384.as_u32().to_le_bytes());
        buf.extend_from_slice(&0x00000005u32.to_le_bytes());

        let mut cursor = ParseCursor::new(&mut buf);
        let result = VersionList::from_wire(&mut cursor);

        match result.unwrap_err() {
            UnorderedVersion(1, 0x00000005) => (), // ok, expected
            e => panic!("unexpected error: {e:?}"),
        }
    }

    fn wire_bytes(values: &[u32]) -> Vec<u8> {
        values.iter().flat_map(|v| v.to_le_bytes()).collect()
    }

    /// `count` ascending versions: version 1, then consecutive experimental versions
    /// ending at the one this implementation recognizes
    fn rfc_then_experimental(count: u32) -> Vec<u32> {
        let last = ProtocolVersion::P384.as_u32();
        let experimental = (0..count - 1).map(|i| last - (count - 2) + i);
        std::iter::once(1u32).chain(experimental).collect()
    }

    #[test]
    fn known_version_after_many_unknown_versions_is_kept() {
        // A peer listing version 1 and a run of experimental versions. The one this
        // implementation recognizes is the 13th entry.
        let values = rfc_then_experimental(13);
        assert_eq!(values.last(), Some(&ProtocolVersion::P384.as_u32()));
        let mut buf = wire_bytes(&values);

        let mut cursor = ParseCursor::new(&mut buf);
        let versions = VersionList::from_wire(&mut cursor).unwrap();

        assert_eq!(versions.versions(), &[ProtocolVersion::P384]);
        assert_eq!(cursor.remaining(), 0);
    }

    #[test]
    fn list_of_max_wire_versions_parses() {
        let values = rfc_then_experimental(VersionList::MAX_WIRE_VERSIONS as u32);
        let mut buf = wire_bytes(&values);

        let mut cursor = ParseCursor::new(&mut buf);
        let versions = VersionList::from_wire(&mut cursor).unwrap();

        assert_eq!(versions.versions(), &[ProtocolVersion::P384]);
        assert_eq!(cursor.remaining(), 0);
    }

    #[test]
    fn list_over_max_wire_versions_is_rejected() {
        // RFC 5.1.1, 5.2.5: MUST NOT contain more than 32 version numbers
        let values = rfc_then_experimental(VersionList::MAX_WIRE_VERSIONS as u32 + 1);
        let mut buf = wire_bytes(&values);

        let mut cursor = ParseCursor::new(&mut buf);
        let result = VersionList::from_wire(&mut cursor);

        match result.unwrap_err() {
            TooManyVersions(33) => (), // ok, expected
            e => panic!("unexpected error: {e:?}"),
        }
    }

    #[test]
    fn repeated_known_version_is_rejected() {
        // RFC 5.1.1: "The version numbers MUST NOT repeat"
        let mut buf = wire_bytes(&[0x80000384, 0x80000384]);

        let mut cursor = ParseCursor::new(&mut buf);
        let result = VersionList::from_wire(&mut cursor);

        match result.unwrap_err() {
            UnorderedVersion(1, 0x80000384) => (), // ok, expected
            e => panic!("unexpected error: {e:?}"),
        }
    }

    #[test]
    fn repeated_unknown_version_is_rejected() {
        let mut buf = wire_bytes(&[1, 5, 5, ProtocolVersion::P384.as_u32()]);

        let mut cursor = ParseCursor::new(&mut buf);
        let result = VersionList::from_wire(&mut cursor);

        match result.unwrap_err() {
            UnorderedVersion(2, 0x00000005) => (), // ok, expected
            e => panic!("unexpected error: {e:?}"),
        }
    }

    #[test]
    fn more_repeats_than_capacity_is_an_error_not_a_panic() {
        let values = vec![0x80000384u32; VersionList::MAX_VERSIONS + 1];
        let mut buf = wire_bytes(&values);

        let mut cursor = ParseCursor::new(&mut buf);
        let result = VersionList::from_wire(&mut cursor);

        assert!(matches!(result, Err(UnorderedVersion(1, 0x80000384))));
    }

    #[test]
    fn leading_zero_version_is_not_a_repeat() {
        // Zero is an unknown version like any other; it must not be mistaken
        // for a repeat of some initial "no prior value" state
        let mut buf = wire_bytes(&[0, 0x80000384]);

        let mut cursor = ParseCursor::new(&mut buf);
        let versions = VersionList::from_wire(&mut cursor).unwrap();

        assert_eq!(versions.versions(), &[ProtocolVersion::P384]);
    }

    #[test]
    fn versions_out_of_order() {
        // Wire values in descending order: 0x80000384 followed by 0x00000000
        let mut buf = Vec::new();
        buf.extend_from_slice(&ProtocolVersion::P384.as_u32().to_le_bytes());
        buf.extend_from_slice(&0x00000000u32.to_le_bytes());

        // Attempt to deserialize - should fail because versions are not in ascending order
        let mut cursor = ParseCursor::new(&mut buf);
        let result = VersionList::from_wire(&mut cursor);
        assert!(result.is_err(), "out-of-order versions should be rejected");

        match result.unwrap_err() {
            UnorderedVersion(1, _) => (), // ok, expected at index 1
            e => panic!("unexpected error: {e:?}"),
        }
    }
}
