// Roughtime requests are fairly simple. There's a limited number of ways to make them invalid.
// We try anyway. These tests generate pathological requests and ensure they are rejected
// with the specific error for the check each one targets.

use roughenough_protocol::cursor::ParseCursor;
use roughenough_protocol::error::Error;
use roughenough_protocol::request::{REQUEST_SIZE, Request};
use roughenough_protocol::tags::Nonce;
use roughenough_protocol::wire::{FRAME_MAGIC, FromFrame, ToFrame};

/// A valid 1024-byte framed request (4 tags: VER, NONC, TYPE, ZZZZ). Layout:
/// bytes 12..16 num_tags, 16..28 the three offsets [4, 36, 40], 28..44 tags,
/// 44.. values.
fn valid_frame() -> Vec<u8> {
    Request::new(&Nonce::from([0x42; 32]))
        .as_frame_bytes()
        .unwrap()
}

fn set_u32(buf: &mut [u8], at: usize, value: u32) {
    buf[at..at + 4].copy_from_slice(&value.to_le_bytes());
}

fn parse(mut buf: Vec<u8>) -> Result<Request, Error> {
    let mut cursor = ParseCursor::new(&mut buf);
    Request::from_frame(&mut cursor)
}

// The mutation tests below patch fixed byte positions; fail loudly if the layout moves
#[test]
fn valid_frame_layout() {
    let b = valid_frame();
    assert_eq!(b.len(), REQUEST_SIZE);
    assert_eq!(&b[12..16], &4u32.to_le_bytes());
    assert_eq!(&b[16..20], &4u32.to_le_bytes());
    assert_eq!(&b[20..24], &36u32.to_le_bytes());
    assert_eq!(&b[24..28], &40u32.to_le_bytes());
    assert_eq!(&b[28..44], b"VER\x00NONCTYPEZZZZ");
    let result = parse(b);
    assert!(result.is_ok(), "got {result:?}");
}

// Create a request with valid magic but length (u32::MAX) that would cause overflow
#[test]
fn overflow_attack_on_frame_length() {
    let mut malicious = vec![0u8; 1024];

    // Valid magic
    malicious[0..8].copy_from_slice(&FRAME_MAGIC.to_be_bytes());

    // Malicious length: u32::MAX would cause buffer allocation issues
    malicious[8..12].copy_from_slice(&u32::MAX.to_le_bytes());

    let mut cursor = ParseCursor::new(&mut malicious);
    let result = Request::from_frame(&mut cursor);

    // Should fail with BufferTooSmall error
    match result {
        Err(Error::BufferTooSmall(needed, _found)) => assert_eq!(needed, u32::MAX as usize),
        Err(e) => panic!("Expected BufferTooSmall error: got {e}"),
        _ => panic!("Expected BufferTooSmall error"),
    }
}

// Request smaller than minimum possible size.
#[test]
fn undersized_buffer_attack() {
    let mut tiny = vec![0u8; 15]; // Less than header size

    // Valid magic
    tiny[0..8].copy_from_slice(&FRAME_MAGIC.to_be_bytes());

    let mut cursor = ParseCursor::new(&mut tiny);
    let result = Request::from_frame(&mut cursor);

    // Should be rejected
    assert!(result.is_err());
    match result {
        Err(Error::UnexpectedFraming(found)) => assert_eq!(found, 0),
        _ => panic!(
            "Expected UnexpectedFraming(0) error: got {:?}",
            result.unwrap_err()
        ),
    }
}

// The Request frame length value is 1 byte too large
#[test]
fn one_byte_oversized_request_rejection() {
    let mut oversized = vec![0u8; REQUEST_SIZE];

    // Valid magic and length
    oversized[0..8].copy_from_slice(&FRAME_MAGIC.to_be_bytes());
    // One byte too many: 1012 + 1
    oversized[8..12].copy_from_slice(&1013u32.to_le_bytes());

    let mut cursor = ParseCursor::new(&mut oversized);
    let result = Request::from_frame(&mut cursor);

    match result {
        Err(Error::BufferTooSmall(needed, _found)) => assert_eq!(needed, 1013),
        Err(e) => panic!("Expected BufferTooSmall error: got {e}"),
        _ => panic!("Expected BufferTooSmall error for oversized request"),
    }
}

// A declared length larger than 1012 is valid when the buffer actually
// contains that many message bytes (companion to the rejection above)
#[test]
fn oversized_request_with_valid_declared_length_parses() {
    use roughenough_protocol::util::test_utils::{build_msg, frame};

    // 1013-byte message in a 1025-byte frame
    let entries: Vec<([u8; 4], Vec<u8>)> = vec![
        (*b"VER\x00", 0x8000000cu32.to_le_bytes().to_vec()),
        (*b"NONC", vec![0x42; 32]),
        (*b"TYPE", 0u32.to_le_bytes().to_vec()),
        (*b"ZZZZ", vec![0; 941]),
    ];
    let mut oversized = frame(&build_msg(&entries));
    assert_eq!(oversized.len(), REQUEST_SIZE + 1);

    let mut cursor = ParseCursor::new(&mut oversized);
    let result = Request::from_frame(&mut cursor);
    assert!(result.is_ok(), "expected parse success: {result:?}");
}

// Create Request with tag count (u32::MAX) that would overflow offset calculations
#[test]
fn tag_count_overflow() {
    let mut malicious = vec![0u8; REQUEST_SIZE];

    // Valid frame
    malicious[0..8].copy_from_slice(&FRAME_MAGIC.to_be_bytes());
    malicious[8..12].copy_from_slice(&1012u32.to_le_bytes());

    // Malicious tag count that is an overflow when calculating offsets
    let overflow_tags = u32::MAX;
    malicious[12..16].copy_from_slice(&overflow_tags.to_le_bytes());

    let mut cursor = ParseCursor::new(&mut malicious);
    let result = Request::from_frame(&mut cursor);

    // Should fail with BadNumTags
    assert!(matches!(result, Err(Error::BadNumTags(_))));
}

// The last offset points past the end of the message
#[test]
fn offset_out_of_bounds() {
    let mut b = valid_frame();
    set_u32(&mut b, 24, 1100);

    let result = parse(b);
    assert!(
        matches!(result, Err(Error::OutOfBoundsOffset(2, 1100))),
        "got {result:?}"
    );
}

// Offsets must be multiples of 4
#[test]
fn unaligned_offset() {
    let mut b = valid_frame();
    set_u32(&mut b, 16, 5);

    let result = parse(b);
    assert!(
        matches!(result, Err(Error::UnalignedOffset(0, 5))),
        "got {result:?}"
    );
}

// Offsets must not decrease
#[test]
fn non_monotonic_offsets() {
    let mut b = valid_frame();
    set_u32(&mut b, 16, 100);

    let result = parse(b);
    assert!(
        matches!(result, Err(Error::UnorderedOffset(1, 36))),
        "got {result:?}"
    );
}

// Moving the first offset grows VER to 8 bytes and shrinks NONC to 28
#[test]
fn tag_value_size_mismatch() {
    let mut b = valid_frame();
    set_u32(&mut b, 16, 8);
    // The first four NONC bytes now read as a second version; make that value sort above
    // the first so the version list itself stays well formed
    set_u32(&mut b, 48, u32::MAX);

    let result = parse(b);
    assert!(
        matches!(result, Err(Error::WrongTagSize(32, 28))),
        "got {result:?}"
    );
}

// Common corruption is rejected by the earliest check that applies
#[test]
fn validation_performance_dos() {
    let mut wrong_magic = vec![0u8; REQUEST_SIZE];
    wrong_magic[0..8].copy_from_slice(&0xDEADBEEFu64.to_be_bytes());
    let result = parse(wrong_magic);
    assert!(
        matches!(result, Err(Error::UnexpectedMagic(0xDEADBEEF))),
        "got {result:?}"
    );

    let mut wrong_len = vec![0u8; REQUEST_SIZE];
    wrong_len[0..8].copy_from_slice(&FRAME_MAGIC.to_be_bytes());
    set_u32(&mut wrong_len, 8, 999);
    let result = parse(wrong_len);
    assert!(
        matches!(result, Err(Error::BadRequestSize(999))),
        "got {result:?}"
    );

    // Ten all-zero tags: the second is not greater than the first
    let mut wrong_tags = vec![0u8; REQUEST_SIZE];
    wrong_tags[0..8].copy_from_slice(&FRAME_MAGIC.to_be_bytes());
    set_u32(&mut wrong_tags, 8, 1012);
    set_u32(&mut wrong_tags, 12, 10);
    let result = parse(wrong_tags);
    assert!(
        matches!(result, Err(Error::UnorderedTag(1, 0))),
        "got {result:?}"
    );
}

// Frame's length field is zero
#[test]
fn zero_length_frame() {
    let mut malicious = vec![0u8; 1024];

    // Valid magic but zero length
    malicious[0..8].copy_from_slice(&FRAME_MAGIC.to_be_bytes());
    malicious[8..12].copy_from_slice(&0u32.to_le_bytes());

    let mut cursor = ParseCursor::new(&mut malicious);
    let result = Request::from_frame(&mut cursor);

    match result {
        Err(Error::UnexpectedFraming(found)) => assert_eq!(found, 0),
        Err(e) => panic!("Expected UnexpectedFraming(0) error: got {e}"),
        _ => panic!("Expected UnexpectedFraming(0) error"),
    }
}

/// A 1024-byte framed request whose VER value is the given wire versions
fn frame_with_versions(versions: &[u32]) -> Vec<u8> {
    use roughenough_protocol::util::test_utils::{build_msg, frame};

    let ver: Vec<u8> = versions.iter().flat_map(|v| v.to_le_bytes()).collect();
    // 12 framing + 32 header leave 980 bytes of values in a 1024-byte request
    let padding = 980 - ver.len() - 32 - 4;
    let entries: Vec<([u8; 4], Vec<u8>)> = vec![
        (*b"VER\x00", ver),
        (*b"NONC", vec![0x42; 32]),
        (*b"TYPE", 0u32.to_le_bytes().to_vec()),
        (*b"ZZZZ", vec![0; padding]),
    ];

    let framed = frame(&build_msg(&entries));
    assert_eq!(framed.len(), REQUEST_SIZE);
    framed
}

/// `count` ascending versions: version 1, then consecutive experimental versions ending
/// at the one this implementation recognizes
fn rfc_then_experimental(count: u32) -> Vec<u32> {
    use roughenough_protocol::tags::ProtocolVersion;

    let last = ProtocolVersion::P384.as_u32();
    let experimental = (0..count - 1).map(|i| last - (count - 2) + i);
    std::iter::once(1u32).chain(experimental).collect()
}

// RFC 5.1.1 permits up to 32 versions; the two this implementation
// recognizes are found wherever they sit in the list
#[test]
fn request_offering_32_versions_parses() {
    use roughenough_protocol::tags::ProtocolVersion;

    let request = parse(frame_with_versions(&rfc_then_experimental(32))).unwrap();

    assert_eq!(request.ver().versions(), &[ProtocolVersion::P384]);
}

// RFC 5.1.1: VER "MUST NOT contain more than 32 version numbers"
#[test]
fn request_offering_33_versions_is_rejected() {
    let result = parse(frame_with_versions(&rfc_then_experimental(33)));

    assert!(
        matches!(result, Err(Error::TooManyVersions(33))),
        "VER of 33 versions must be rejected: {result:?}"
    );
}

// RFC 5.1.1: "The version numbers MUST NOT repeat". More repeats of a
// recognized version than the list can store must be an error, not a panic.
#[test]
fn request_repeating_a_version_is_rejected() {
    let result = parse(frame_with_versions(&[1; 32]));

    assert!(
        matches!(result, Err(Error::UnorderedVersion(1, 1))),
        "repeated versions must be rejected: {result:?}"
    );
}
