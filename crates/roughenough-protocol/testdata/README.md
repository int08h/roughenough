Roughtime ECDSA P-384 variant, version 0x80000384 (see doc/P384-SPEC-DELTA.md)

Recorded exchanges

The p384-* files are framed requests and responses produced by this implementation's
server. Regenerate them with:

    cargo test -p roughenough-server --test fixture_generation -- --ignored --nocapture

ECDSA signatures are randomized and the delegated key is generated fresh, so a
regenerated response differs from the committed one in its signatures, its delegated
key, and (for the batch) its Merkle root, while remaining valid. Tests that pin those
bytes (response.rs `from_wire_on_known_bytes`) need their literals updated to match.

All use seed [42u8; 32] for the long-term key and MIDP 2026-10-05T00:00:00Z (1791158400).
Long-term public key, base64 of the 52-byte encoding:

    A0kXoI4o8sWRn2DG/7+cQSxgLQ6M1Codt1Cr5ERx0SqlcN6meCCyFthCjiquQMD8ygAAAA==

p384-request.104172a3
    Single request offering version 0x80000384, no SRV tag. Nonce
    104172a3d405366798c9fa2b5c8dbeef205182b3e4154677a8d90a3b6c9dceff.
p384-response.104172a3
    Response to that request: empty PATH, INDX 0. 500 bytes, the smallest framed response.
p384-request.SRV.417aa962
    Request with an SRV tag committing to the long-term key above. Nonce
    417aa962cd46e1e5073e84b907ead5773b0cf191438fc013ea0c538bc689ceca. No recorded response.
p384-request.path6.index2.4c16c619
    The third request of a 64-request batch. Nonce
    4c16c619d7716fae49552b3393fd07cff4c6f16a1ab5a2f7ce5240f94a6d1f29.
p384-response.path6.index2.4c16c619
    Response to that request: 6-element PATH, INDX 2. 692 bytes framed.

Layout of p384-response.104172a3

Response = RtMessage|7|{
  SIG(96)   = r || s, each 48 bytes big-endian, s <= n/2
  NONC(32)  = 104172a3d405366798c9fa2b5c8dbeef205182b3e4154677a8d90a3b6c9dceff
  TYPE(4)   = 01000000
  PATH(0)   =
  SREP(92)  = RtMessage|5|{
    VER(4)   = 84030080
    RADI(4)  = 05000000
    MIDP(8)  = 80e8c26a00000000 (1791158400)
    VERS(4)  = 84030080
    ROOT(32)
  }
  CERT(204) = RtMessage|2|{
    SIG(96)
    DELE(92) = RtMessage|3|{
      PUBK(52) = 49-byte SEC1 compressed point || 000000
      MINT(8)
      MAXT(8)
    }
  }
  INDX(4)   = 00000000
}

Golden response

golden-response.p384 is not a recording. It is a framed response with patterned field
values (signatures and key are filler, not valid), encoded independently of this crate
from the RFC 10049 message layout. response.rs `golden_response_wire_bytes` requires the
serializer to reproduce it byte for byte.
