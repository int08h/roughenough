use std::fmt::Debug;

use crate::cursor::ParseCursor;
use crate::error::Error;
use crate::error::Error::BufferTooSmall;
use crate::header::{Header, Header7, RawHeader};
use crate::tag::Tag;
use crate::tags::srep::SignedResponse;
use crate::tags::{Certificate, MerklePath, MessageType, Nonce, Signature};
use crate::wire::{FromFrame, FromWire, ToFrame, ToWire};

#[repr(C)]
#[derive(Debug, PartialEq, Eq, Clone)]
pub struct Response {
    header: Header7,
    signature: Signature,
    nonce: Nonce,
    msg_type: MessageType,
    path: MerklePath,
    srep: SignedResponse,
    cert: Certificate,
    index: u32,
}

impl Response {
    /// RFC 5.2: A response MUST contain the tags SIG, NONC, TYPE, PATH, SREP, CERT,
    /// and INDX.
    /// Encoded length of the smallest response: an empty PATH and a single-version VERS
    pub const MIN_WIRE_SIZE: usize = size_of::<Header7>()
        + Signature::SIZE
        + Nonce::SIZE
        + size_of::<MessageType>()
        + SignedResponse::MIN_WIRE_SIZE
        + Certificate::WIRE_SIZE
        + size_of::<u32>();

    const TAGS: [Tag; 7] = [
        Tag::SIG,
        Tag::NONC,
        Tag::TYPE,
        Tag::PATH,
        Tag::SREP,
        Tag::CERT,
        Tag::INDX,
    ];

    pub fn header(&self) -> &impl Header {
        &self.header
    }

    pub fn sig(&self) -> &Signature {
        &self.signature
    }

    pub fn nonc(&self) -> &Nonce {
        &self.nonce
    }

    pub fn msg_type(&self) -> MessageType {
        self.msg_type
    }

    pub fn path(&self) -> &MerklePath {
        &self.path
    }

    pub fn srep(&self) -> &SignedResponse {
        &self.srep
    }

    pub fn cert(&self) -> &Certificate {
        &self.cert
    }

    pub fn indx(&self) -> u32 {
        self.index
    }

    pub fn set_sig(&mut self, sig: Signature) {
        self.signature = sig;
    }

    pub fn set_nonc(&mut self, nonce: Nonce) {
        self.nonce = nonce;
    }

    /// Overwrite this Response's MerklePath with the provided one
    pub fn set_path(&mut self, path: MerklePath) {
        self.path = path;
        self.update_offsets();
    }

    /// Copy the contents of another MerklePath into this one, overwriting any existing data.
    pub fn copy_path(&mut self, path: &MerklePath) {
        self.path.copy_from(path);
        self.update_offsets();
    }

    pub fn set_srep(&mut self, srep: SignedResponse) {
        self.srep = srep;
        self.update_offsets()
    }

    pub fn set_cert(&mut self, cert: Certificate) {
        self.cert = cert;
    }

    pub fn set_indx(&mut self, index: u32) {
        self.index = index;
    }

    /// Refresh offsets based on the current values of the fields
    fn update_offsets(&mut self) {
        self.header.offsets[0] = self.signature.wire_size() as u32;
        self.header.offsets[1] = self.header.offsets[0] + self.nonce.wire_size() as u32;
        self.header.offsets[2] = self.header.offsets[1] + self.msg_type.wire_size() as u32;
        self.header.offsets[3] = self.header.offsets[2] + self.path.wire_size() as u32;
        self.header.offsets[4] = self.header.offsets[3] + self.srep.wire_size() as u32;
        self.header.offsets[5] = self.header.offsets[4] + self.cert.wire_size() as u32;
    }
}

impl Default for Response {
    fn default() -> Self {
        let mut response = Self {
            header: Header7::default(),
            signature: Signature::default(),
            nonce: Nonce::default(),
            msg_type: MessageType::Response,
            path: MerklePath::default(),
            srep: SignedResponse::default(),
            cert: Certificate::default(),
            index: 0,
        };

        response.header.tags = Self::TAGS;
        // offsets are calculated in set_path() and set_srep()

        response
    }
}

impl FromWire for Response {
    fn from_wire_n(cursor: &mut ParseCursor, n: usize) -> Result<Self, Error> {
        const RAW_SIG: u32 = Tag::SIG as u32;
        const RAW_NONC: u32 = Tag::NONC as u32;
        const RAW_TYPE: u32 = Tag::TYPE as u32;
        const RAW_PATH: u32 = Tag::PATH as u32;
        const RAW_SREP: u32 = Tag::SREP as u32;
        const RAW_CERT: u32 = Tag::CERT as u32;
        const RAW_INDX: u32 = Tag::INDX as u32;

        let header = RawHeader::from_wire_n(cursor, n)?;

        let mut signature: Option<Signature> = None;
        let mut nonce: Option<Nonce> = None;
        let mut msg_type: Option<MessageType> = None;
        let mut path: Option<MerklePath> = None;
        let mut srep: Option<SignedResponse> = None;
        let mut cert: Option<Certificate> = None;
        let mut index: Option<u32> = None;

        for (raw_tag, value_len) in header.entries() {
            let value_start = cursor.position();

            match raw_tag {
                RAW_SIG => signature = Some(Signature::from_wire_n(cursor, value_len)?),
                RAW_NONC => nonce = Some(Nonce::from_wire_n(cursor, value_len)?),
                RAW_TYPE => msg_type = Some(MessageType::from_wire_n(cursor, value_len)?),
                RAW_PATH => path = Some(MerklePath::from_wire_n(cursor, value_len)?),
                RAW_SREP => srep = Some(SignedResponse::from_wire_n(cursor, value_len)?),
                RAW_CERT => cert = Some(Certificate::from_wire_n(cursor, value_len)?),
                RAW_INDX => {
                    if value_len != size_of::<u32>() {
                        return Err(Error::WrongTagSize(size_of::<u32>(), value_len));
                    }
                    index = Some(cursor.try_get_u32_le()?);
                }
                // RFC 7: "Clients MUST properly ignore undefined tags"
                _ => {}
            }

            cursor.set_position(value_start + value_len);
        }

        // RFC 5.2: a response contains the tags SIG, NONC, TYPE, PATH, SREP,
        // CERT, and INDX
        let Some(msg_type) = msg_type else {
            return Err(Error::MissingTag("TYPE"));
        };

        // RFC 5.2.3: responses with a TYPE other than 1 MUST be ignored
        if msg_type != MessageType::Response {
            return Err(Error::InvalidMessageType(msg_type as u32));
        }

        let mut response = Response::default();
        response.set_sig(signature.ok_or(Error::MissingTag("SIG"))?);
        response.set_nonc(nonce.ok_or(Error::MissingTag("NONC"))?);
        response.set_path(path.ok_or(Error::MissingTag("PATH"))?);
        response.set_srep(srep.ok_or(Error::MissingTag("SREP"))?);
        response.set_cert(cert.ok_or(Error::MissingTag("CERT"))?);
        response.set_indx(index.ok_or(Error::MissingTag("INDX"))?);

        Ok(response)
    }
}

impl FromFrame for Response {}

impl ToWire for Response {
    fn wire_size(&self) -> usize {
        self.header.wire_size()
            + self.signature.wire_size()
            + self.nonce.wire_size()
            + self.msg_type.wire_size()
            + self.path.wire_size()
            + self.srep.wire_size()
            + self.cert.wire_size()
            + size_of::<u32>()
    }

    fn to_wire(&self, cursor: &mut ParseCursor) -> Result<(), Error> {
        if cursor.remaining() < self.wire_size() {
            return Err(BufferTooSmall(self.wire_size(), cursor.remaining()));
        }

        self.header.to_wire(cursor)?;
        self.signature.to_wire(cursor)?;
        self.nonce.to_wire(cursor)?;
        self.msg_type.to_wire(cursor)?;
        self.path.to_wire(cursor)?;
        self.srep.to_wire(cursor)?;
        self.cert.to_wire(cursor)?;
        cursor.put_u32_le(self.index);

        Ok(())
    }
}

impl ToFrame for Response {}

#[cfg(test)]
mod tests {
    use crate::cursor::ParseCursor;
    use crate::header::Header;
    use crate::response::Response;
    use crate::tag::Tag;
    use crate::tags::{
        MerklePath, MessageType, ProtocolVersion, SignedResponse, SupportedVersions,
    };
    use crate::util::test_utils::{frame, insert_tag, replace_value, value_range};
    use crate::wire::FromFrame;

    #[test]
    fn recorded_response_is_parsed() {
        let raw = include_bytes!("../testdata/p384-response.104172a3");
        let response = Response::from_frame_bytes(raw).unwrap();

        assert_eq!(response.msg_type(), MessageType::Response);
        assert_eq!(response.indx(), 0);
        assert_eq!(response.nonc().as_ref()[..4], [0x10, 0x41, 0x72, 0xa3]);
        assert_eq!(*response.srep().ver(), ProtocolVersion::P384);
        assert_eq!(response.srep().vers().versions(), &[ProtocolVersion::P384]);
        assert_eq!(response.srep().midp(), 1_791_158_400);
    }

    #[test]
    fn response_with_unknown_tag_is_parsed() {
        // RFC 7: "Clients MUST properly ignore undefined tags"
        let raw = include_bytes!("../testdata/p384-response.path6.index2.4c16c619");
        let msg = &raw[12..];

        // GREZ sorts after INDX at the top level
        let greased = insert_tag(msg, *b"GREZ", &[0xaa; 4]);
        let mut framed = frame(&greased);

        let mut cursor = ParseCursor::new(&mut framed);
        let response = Response::from_frame(&mut cursor).unwrap();

        assert_eq!(response.indx(), 2);
        assert_eq!(response.msg_type(), MessageType::Response);
        assert_eq!(
            response.nonc().as_ref()[..8],
            [0x4c, 0x16, 0xc6, 0x19, 0xd7, 0x71, 0x6f, 0xae]
        );
        assert_eq!(*response.srep().ver(), ProtocolVersion::P384);
    }

    #[test]
    fn srep_with_unknown_tag_is_parsed() {
        // RFC 9.2: new tags SHOULD be added to the SREP tag whenever possible,
        // so clients must tolerate unknown tags inside SREP
        let raw = include_bytes!("../testdata/p384-response.path6.index2.4c16c619");
        let msg = &raw[12..];

        let srep_range = value_range(msg, *b"SREP");
        let new_srep = insert_tag(&msg[srep_range.clone()], *b"GREZ", &[0xbb; 8]);

        // Rebuild the top-level message with the larger SREP value so the
        // top-level offsets stay correct
        let rebuilt = replace_value(msg, *b"SREP", &new_srep);
        let mut framed = frame(&rebuilt);

        let mut cursor = ParseCursor::new(&mut framed);
        let response = Response::from_frame(&mut cursor).unwrap();

        assert_eq!(*response.srep().ver(), ProtocolVersion::P384);
        assert_eq!(response.srep().radi(), 5);
        assert_eq!(response.srep().midp(), 1_791_158_400);
    }

    #[test]
    fn from_wire_on_known_bytes() {
        let raw = include_bytes!("../testdata/p384-response.path6.index2.4c16c619");
        let response = Response::from_frame_bytes(raw).unwrap();

        // A 6-element PATH at INDX 2, from a batch of 64. Field sizes: SIG 96, NONC 32,
        // TYPE 4, PATH 192, SREP 92, CERT 204 (SIG 96 and a 92-byte DELE holding the
        // 52-byte PUBK), INDX 4. The signature, key, and root literals below are this
        // recording's; they change when the fixture is regenerated.
        assert_eq!(response.header().offsets(), [96, 128, 132, 324, 416, 620]);
        assert_eq!(
            response.header().tags(),
            [
                Tag::SIG,
                Tag::NONC,
                Tag::TYPE,
                Tag::PATH,
                Tag::SREP,
                Tag::CERT,
                Tag::INDX
            ]
        );
        assert_eq!(response.msg_type(), MessageType::Response);
        assert_eq!(response.path().as_ref().len(), 192);
        assert_eq!(response.indx(), 2);

        assert_eq!(
            response.sig().as_ref()[..8],
            [0x0d, 0xcd, 0x9e, 0x59, 0xf3, 0x1a, 0x42, 0xd9]
        );
        assert_eq!(
            response.nonc().as_ref()[..8],
            [0x4c, 0x16, 0xc6, 0x19, 0xd7, 0x71, 0x6f, 0xae]
        );
        assert_eq!(
            response.path().as_ref()[..8],
            [0xd3, 0x16, 0xb1, 0x95, 0xc5, 0x2e, 0xd0, 0x95]
        );

        let srep = response.srep();
        assert_eq!(srep.header().offsets(), [4, 8, 16, 20]);
        assert_eq!(
            srep.header().tags(),
            [Tag::VER, Tag::RADI, Tag::MIDP, Tag::VERS, Tag::ROOT]
        );
        assert_eq!(*srep.ver(), ProtocolVersion::P384);
        assert_eq!(srep.radi(), 5);
        assert_eq!(srep.midp(), 1_791_158_400);
        assert_eq!(srep.vers().versions(), &[ProtocolVersion::P384]);
        assert_eq!(srep.root().as_ref().len(), 32);
        assert_eq!(
            srep.root().as_ref()[..8],
            [0xc7, 0x07, 0xf3, 0xcb, 0x91, 0xd5, 0xec, 0xdd]
        );

        let cert = response.cert();
        assert_eq!(cert.header().offsets(), [96]);
        assert_eq!(cert.header().tags(), [Tag::SIG, Tag::DELE]);
        assert_eq!(cert.sig().as_ref().len(), 96);
        assert_eq!(
            cert.sig().as_ref()[..8],
            [0x01, 0xe4, 0xc3, 0x4e, 0x72, 0x1a, 0xe2, 0x18]
        );

        let dele = cert.dele();
        assert_eq!(dele.header().offsets(), [52, 60]);
        assert_eq!(dele.header().tags(), [Tag::PUBK, Tag::MINT, Tag::MAXT]);
        assert_eq!(dele.pubk().as_ref().len(), crate::tags::PublicKey::SIZE);
        assert_eq!(
            dele.pubk().as_ref()[..8],
            [0x03, 0x52, 0x02, 0xe3, 0x8c, 0x97, 0xb6, 0xcf]
        );
        assert_eq!(dele.pubk().as_ref()[49..], [0, 0, 0]);
        assert_eq!(dele.mint(), 1_791_158_400);
        assert_eq!(dele.maxt(), 1_799_158_400);
    }

    /// Deterministic response with every field patterned, used by the golden
    /// byte-identity test below.
    fn build_golden_response() -> Response {
        use crate::tags::{Certificate, Delegation, MerkleRoot, Nonce, PublicKey, Signature};

        let path_bytes: Vec<u8> = (0..2 * 32).map(|i| i as u8).collect();
        let path = MerklePath::try_from(path_bytes.as_slice()).unwrap();

        let mut srep = SignedResponse::default();
        srep.set_ver(ProtocolVersion::P384);
        srep.set_radi(5);
        srep.set_midp(0x1122334455667788);
        srep.set_vers(&SupportedVersions::new(&[
            ProtocolVersion::RFC,
            ProtocolVersion::P384,
        ]));
        srep.set_root(&MerkleRoot::from([0xcd; 32]));

        let mut dele = Delegation::default();
        dele.set_pubk(PublicKey::from([0x11; PublicKey::SIZE]));
        dele.set_mint(0x0102030405060708);
        dele.set_maxt(0x1112131415161718);
        let cert = Certificate::new(Signature::from([0x22; Signature::SIZE]), dele);

        let mut response = Response::default();
        response.set_sig(Signature::from([0x33; Signature::SIZE]));
        response.set_nonc(Nonce::from([0x44; 32]));
        response.set_path(path);
        response.set_srep(srep);
        response.set_cert(cert);
        response.set_indx(7);
        response
    }

    #[test]
    fn golden_response_wire_bytes() {
        // Byte-identity gate for response serialization refactors. The fixture was
        // encoded independently of this crate, from the RFC 10049 message layout.
        use crate::wire::ToFrame;

        let expected: &[u8] = include_bytes!("../testdata/golden-response.p384");
        let framed = build_golden_response().as_frame_bytes().unwrap();
        assert_eq!(framed, expected, "response wire bytes changed");
    }

    #[test]
    fn max_path_response_fits_in_max_response_size() {
        // RFC 5.2.4 allows up to 32 PATH elements; the client's receive buffer
        // (MAX_RESPONSE_SIZE) must hold a full frame carrying all of them
        use crate::request::MAX_RESPONSE_SIZE;
        use crate::tags::MerkleRoot;
        use crate::wire::ToFrame;

        let path_bytes = [0xab_u8; MerklePath::MAX_PATHS * MerklePath::ELEMENT_SIZE];
        let path = MerklePath::try_from(path_bytes.as_slice()).unwrap();

        let mut srep = SignedResponse::default();
        srep.set_ver(ProtocolVersion::P384);
        srep.set_radi(5);
        srep.set_midp(1_791_158_400);
        srep.set_vers(&SupportedVersions::new(&[ProtocolVersion::P384]));
        srep.set_root(&MerkleRoot::from([0xcd_u8; 32]));

        let mut response = Response::default();
        response.set_path(path);
        response.set_srep(srep);
        response.set_indx(31);

        let mut framed = response.as_frame_bytes().unwrap();
        assert_eq!(framed.len(), response.frame_size());
        assert!(
            framed.len() <= MAX_RESPONSE_SIZE,
            "frame is {} bytes, exceeds MAX_RESPONSE_SIZE {}",
            framed.len(),
            MAX_RESPONSE_SIZE
        );

        let mut cursor = ParseCursor::new(&mut framed);
        let decoded = Response::from_frame(&mut cursor).unwrap();
        assert_eq!(decoded, response);
    }

    /// Response whose wire size is controlled by PATH element and VERS entry
    /// counts; other fields keep their fixed default sizes.
    fn build_sized_response(path_elements: usize, vers_entries: usize) -> Response {
        let path_bytes = vec![0xab_u8; path_elements * 32];
        let path = MerklePath::try_from(path_bytes.as_slice()).unwrap();

        let versions = vec![ProtocolVersion::P384; vers_entries];
        let mut srep = SignedResponse::default();
        srep.set_vers(&SupportedVersions::new(&versions));

        let mut response = Response::default();
        response.set_path(path);
        response.set_srep(srep);
        response
    }

    #[test]
    fn to_frame_near_buffer_end_errors_instead_of_panicking() {
        use crate::error::Error;
        use crate::wire::{FRAME_OVERHEAD, ToFrame, ToWire};

        // The message fits the buffer but the message plus its 12 bytes of framing
        // does not. A whole-buffer capacity guard passes here; the inner writes must
        // not then run out of bounds.
        let response = build_sized_response(16, 2);
        assert_eq!(response.wire_size(), 1004);

        let mut buf = [0u8; 1008];
        let mut cursor = ParseCursor::new(&mut buf);
        let result = response.to_frame(&mut cursor);
        assert!(matches!(result, Err(Error::BufferTooSmall(_, _))));

        // Sweep the boundary: every buffer from wire_size up to one byte short
        // of frame_size must return an error, never panic
        let wire_size = response.wire_size();
        for buf_len in wire_size..wire_size + FRAME_OVERHEAD {
            let mut buf = vec![0u8; buf_len];
            let mut cursor = ParseCursor::new(&mut buf);
            assert!(
                response.to_frame(&mut cursor).is_err(),
                "buffer of {buf_len} bytes must be too small"
            );
        }

        // Exactly frame_size succeeds
        let mut buf = vec![0u8; wire_size + FRAME_OVERHEAD];
        let mut cursor = ParseCursor::new(&mut buf);
        response.to_frame(&mut cursor).unwrap();
    }

    #[test]
    fn offsets_are_calculated_correctly() {
        let mut response = Response::default();
        assert_eq!(response.header.offsets, [0, 0, 0, 0, 0, 0]);

        let path = MerklePath::try_from([0x4e; 192].as_slice()).unwrap();
        response.set_path(path);
        assert_eq!(response.header.offsets, [96, 128, 132, 324, 412, 616]);

        // Only the VERS wire size matters here; duplicate the entry to test the
        // two-version offsets
        let mut srep = SignedResponse::default();
        srep.set_vers(&SupportedVersions::new(&[
            ProtocolVersion::P384,
            ProtocolVersion::P384,
        ]));
        response.set_srep(srep);
        assert_eq!(response.header.offsets, [96, 128, 132, 324, 420, 624]);

        let mut srep = SignedResponse::default();
        srep.set_vers(&SupportedVersions::new(&[ProtocolVersion::P384]));
        response.set_srep(srep);
        assert_eq!(response.header.offsets, [96, 128, 132, 324, 416, 620]);
    }
}
