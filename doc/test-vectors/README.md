# Test vectors for the ECDSA P-384 variant

`p384-vectors.json` holds test vectors for the experimental Roughtime variant described in
[P384-SPEC-DELTA.md](../P384-SPEC-DELTA.md), version `0x80000384`. They are meant for
someone writing another implementation of the variant.

**Every key and seed in the file is published test material. Never use any of them for
anything else.**

## How they were made and checked

- The signatures and the two complete exchanges were produced by this implementation's
  server and are copies of the recorded fixtures in `crates/roughenough-protocol/testdata`.
- Keys, SRV values, and the negative vectors were computed by `make_vectors.py` with the
  Python `cryptography` package.
- `check_vectors.py` verifies every vector with the Python `cryptography` package (OpenSSL
  underneath), using nothing from this implementation. It parses the two exchanges and
  validates them from the wire bytes: both signatures, the nonce, the version, the
  delegation window, and the Merkle path.
- This implementation's test suite verifies the same file:
  `crates/roughenough-client/tests/published_vectors.rs` and the `published_*` tests in
  `crates/roughenough-keys/src/online/keypair.rs`.

```text
$ python3 doc/test-vectors/check_vectors.py
ok: 20 vectors checked
```

ECDSA signing here uses a random nonce, so a signer cannot be expected to reproduce the
signatures. They are fixed outputs for a verifier to accept.

General-purpose ECDSA libraries accept high-s signatures and know nothing about the padded
key encoding. A verifier must apply those rules itself, as `strict_verify()` in
`check_vectors.py` does. The script also confirms that the library alone accepts the
high-s and padded-key negative vectors, which is the reason the rules have to be explicit.

For the ECDSA primitive itself, use the NIST CAVP known-answer vectors for P-384 with
SHA-384 (FIPS 186-4 ECDSA test vectors, `SigGen.txt` and `SigVer.rsp`). The P-384 SHA-384
sections are copied in `crates/roughenough-common/testdata` and run by this
implementation's tests.

## Format

One JSON object. Byte strings are lowercase hexadecimal. Integers are JSON numbers.

| Field | Meaning |
|---|---|
| `version` | The protocol version, 2147484548 (`0x80000384`) |
| `delegation_context` | The bytes prepended to DELE before signing, including the trailing zero byte |
| `response_context` | The bytes prepended to SREP before signing, including the trailing zero byte |
| `key_encoding` | Private scalar to public key encoding |
| `srv` | SRV commitment for a public key |
| `delegation_signature` | Signatures by a long-term key over a DELE |
| `response_signature` | Signatures by a delegated key over an SREP |
| `exchanges` | Complete framed requests and responses |
| `negative` | Inputs a verifier must reject |
| `seed_derivation` | Seed to private scalar; specific to this implementation |

### `key_encoding`

| Field | Meaning |
|---|---|
| `name` | Description |
| `private_scalar` | 48 bytes, big-endian, in [1, n - 1] |
| `public_key` | 52 bytes: the 49-byte SEC1 compressed point, then three zero bytes |

Both prefixes appear: `0x03` (odd y) and `0x02` (even y).

### `srv`

| Field | Meaning |
|---|---|
| `public_key` | The 52-byte long-term key |
| `srv` | 32 bytes: the first 32 bytes of SHA-512(`0xff` \|\| `public_key`), padding included |

### `delegation_signature` and `response_signature`

| Field | Meaning |
|---|---|
| `name` | Description |
| `public_key` | The 52-byte key that verifies the signature |
| `context` | The context string for this kind of signature |
| `message` | The DELE or SREP message bytes exactly as they appear in the response |
| `signed_bytes` | `context` \|\| `message`: the input to ECDSA with SHA-384 |
| `signature` | 96 bytes: r \|\| s, each 48 bytes big-endian, with s at most floor(n / 2) |

### `exchanges`

| Field | Meaning |
|---|---|
| `name` | Description |
| `long_term_public_key` | The 52-byte key the client is configured with |
| `request` | The framed request packet. Its hash is the Merkle leaf. |
| `response` | The framed response packet |
| `midpoint` | MIDP in the response, seconds since the Unix epoch |
| `radius` | RADI in the response, seconds |
| `index` | INDX in the response |
| `path_elements` | Number of 32-byte elements in PATH |

A validator must accept each response for its request under `long_term_public_key`. The
second exchange has a six-element Merkle path.

### `negative`

| Field | Meaning |
|---|---|
| `name` | Description |
| `reason` | Why it must be rejected: `high-s`, `key-padding`, `key-prefix`, or `key-not-on-curve` |
| `public_key`, `signed_bytes`, `signature` | As for the signature vectors |

Each is a valid delegation signature vector with one thing changed. The `high-s` and
`key-padding` vectors are accepted by a verifier that omits the variant's rules.

### `seed_derivation`

Not part of the wire specification. This implementation stores a 32-byte seed and derives
the P-384 private scalar from it; another implementation is free to do something else. The
derivation is provisional and may change.

| Field | Meaning |
|---|---|
| `hkdf`, `info` | HKDF-SHA-384 with an empty salt and `info` as the info string, 72 bytes of output |
| `vectors[].seed` | 32 bytes |
| `vectors[].hkdf_output` | The 72 bytes of HKDF output |
| `vectors[].private_scalar` | (`hkdf_output` as a big-endian integer mod (n - 1)) + 1, as 48 bytes |
| `vectors[].public_key` | The 52-byte public key for that scalar |

## Regenerating

```text
$ python3 doc/test-vectors/make_vectors.py
$ python3 doc/test-vectors/check_vectors.py
```

Run from the repository root. The output changes only when the recorded fixtures change.
