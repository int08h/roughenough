# Roughtime with ECDSA P-384: Differences from RFC 10049

Status: experimental. This document is not an IETF product and has had no external review.

Revision: 1

## 1. Scope

This document defines an experimental version of the Roughtime protocol that replaces Ed25519 with ECDSA over the NIST P-384 curve. It is written as a delta: it lists differences from RFC 10049, and all behavior not mentioned here is exactly as RFC 10049 specifies. Section numbers in parentheses refer to RFC 10049.

The key words "MUST", "MUST NOT", "SHOULD", "SHOULD NOT", and "MAY" are to be interpreted as described in BCP 14 (RFC 2119 and RFC 8174) when, and only when, they appear in all capitals.

## 2. Motivation

In December 2026 there are public reports of an undisclosed classical attack on the elliptic-curve discrete logarithm problem, speculated to have cube-root cost. If such an attack exists and is generic, 256-bit curves such as Curve25519 would offer roughly 2^86 security and P-384 roughly 2^128. An advisory from the NSA dated 2026-12-02 is reported to flag EdDSA and all curves other than P-384 and P-521, and to accept ECDSA P-384 with SHA-384 as an interim choice.

## 3. Summary of Changes

| Item | RFC 10049 | This version |
|---|---|---|
| Version number | 0x00000001 | 0x80000384 |
| Signature scheme | Ed25519 | ECDSA, NIST P-384, SHA-384 |
| SIG value | 64 bytes | 96 bytes |
| PUBK value | 32 bytes | 52 bytes |
| Long-term public key | 32 bytes | 52 bytes |
| Response context string | "Roughtime v1 response signature" | "Roughtime 0x80000384 response signature" |
| Delegation context string | "Roughtime v1 delegation signature" | "Roughtime 0x80000384 delegation signature" |
| Server list "publicKeyType" | "ed25519" | "ecdsa-p384" |
| Server list "version" | 1 | 2147484548 |
| Smallest response message | 404 bytes | 488 bytes |

Unchanged: the message format and header (4), framing, the request format and its minimum size (5.1), the NONC, TYPE, PATH, SREP, and INDX tags, the hash function H (SHA-512 truncated to the first 32 bytes), the Merkle tree (5.3), the response validity rules (5.4) other than signature verification, grease (7), the measurement sequence (8.2), and the transport and port.

## 4. Version Number

The version number is 0x80000384, from the range RFC 10049 reserves for experimental use (12.2). As a uint32 it is encoded as the bytes 84 03 00 80.

Version negotiation is unchanged. A client that wants this version includes 0x80000384 in VER. A server that selects it places 0x80000384 in the VER tag of SREP and lists it in VERS.

An implementation MAY support only this version. This document does not define how a server offers both this version and version 1. Because the long-term keys are of different types, such a server would hold one long-term key per scheme.

## 5. Signature Scheme

All signatures are ECDSA as specified in FIPS 186-5, over the curve NIST P-384 (also called secp384r1), with SHA-384 as the hash function. In this section `n` is the order of the P-384 base point:

```
n = FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF
    C7634D81 F4372DDF 581A0DB2 48B0A77A ECEC196A CCC52973
```

### 5.1. Signed Data

As in RFC 10049 (5.2.1), a signature is computed over the concatenation of a context string and the entire value of a tag. The context string, including its terminating zero byte, and the tag value are concatenated, and the result is the message input to ECDSA. SHA-384 is applied to that whole concatenation.

The context strings are ASCII, each followed by a single zero byte:

- Response signature (SIG in the root of a response, over the SREP value): "Roughtime 0x80000384 response signature", 40 bytes including the zero byte.
- Delegation signature (SIG in CERT, over the DELE value): "Roughtime 0x80000384 delegation signature", 42 bytes including the zero byte.

The hexadecimal digits in the context strings are lowercase.

### 5.2. Signature Encoding (replaces the encoding in 5.2.1)

A SIG tag value is 96 bytes: the integer `r` as a 48-byte big-endian unsigned integer, followed by the integer `s` as a 48-byte big-endian unsigned integer. Values shorter than 48 bytes are padded on the left with zero bytes. This is the same fixed-width encoding JWS uses for ES384 (RFC 7518, Section 3.4). ASN.1 DER encoding MUST NOT be used.

### 5.3. Low-s Rule

For any valid ECDSA signature (`r`, `s`), the pair (`r`, `n` - `s`) is also valid. To give each signature a single valid encoding:

- A signer MUST produce signatures with `s` <= floor(`n` / 2). A signer that obtains `s` > floor(`n` / 2) MUST replace `s` with `n` - `s` before encoding.
- A verifier MUST reject a signature with `s` > floor(`n` / 2).

```
floor(n / 2) = 7FFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF
               E3B1A6C0 FA1B96EF AC0D06D9 245853BD 76760CB5 666294B9
```

Replacing `s` with `n` - `s` needs no private key, so a server MAY apply it to signatures produced by a device it does not control, such as a hardware token.

### 5.4. Verification

A verifier MUST reject a signature if any of the following holds:

- The SIG value is not exactly 96 bytes.
- `r` is zero or `r` >= `n`.
- `s` is zero or `s` > floor(`n` / 2).
- The public key is not validly encoded as described in Section 6.
- ECDSA verification fails.

General-purpose ECDSA libraries typically do not enforce the low-s rule or the public key padding rule. Implementations MUST check both explicitly.

### 5.5. Nonce Generation

ECDSA requires a secret per-signature value k. A repeated or biased k reveals the private key. A signer MUST generate k by one of the following methods:

- Deterministically, as specified in RFC 6979.
- From a cryptographically secure random number generator whose output is additionally bound to the private key and the message, so that a failure of the random source alone does not produce a repeated or predictable k (a "hedged" construction).

A signer MUST NOT derive k from a random number generator alone.

The method is not visible on the wire and cannot be checked by a verifier. When signing is delegated to a hardware token or a signing agent, the operator is responsible for the device meeting this requirement.

## 6. Public Key Encoding

A public key is encoded as 52 bytes:

- Bytes 0 through 48: the compressed point encoding of SEC 1, Section 2.3.3. Byte 0 is 0x02 if the y-coordinate is even and 0x03 if it is odd. Bytes 1 through 48 are the x-coordinate as a 48-byte big-endian unsigned integer.
- Bytes 49 through 51: zero. The padding makes the value a multiple of four bytes, as the message format requires.

A verifier MUST reject a public key if any of the following holds:

- It is not exactly 52 bytes.
- Byte 0 is neither 0x02 nor 0x03.
- Any of bytes 49 through 51 is nonzero.
- The x-coordinate is not less than the field prime.
- The decoded point is not on the curve.

This 52-byte encoding is used everywhere a public key appears or is hashed:

- The PUBK tag (5.2.6) contains the delegated public key in this encoding.
- The long-term public key is represented in this encoding.
- The SRV tag value (5.1.4) is H(0xff || public_key), where public_key is the 52-byte encoding of the long-term public key, including the three padding bytes. H is unchanged.

## 7. Server Lists and Malfeasance Reports

In a server list (8.3):

- "publicKeyType" is "ecdsa-p384".
- "publicKey" is the base64 encoding of the 52-byte long-term public key, which is 72 characters including padding.
- "version" is 2147484548, the decimal form of 0x80000384.

In a malfeasance report (8.4.1), "publicKey" is the base64 encoding of the 52-byte long-term public key. The report format is otherwise unchanged.

## 8. Message Sizes

Every response is exactly 84 bytes larger than the RFC 10049 response with the same PATH and VERS contents: 32 bytes for each of the two signatures and 20 bytes for PUBK.

- The smallest response message, with an empty PATH and a single entry in VERS, is 488 bytes, or 500 bytes with framing.
- Each PATH element adds 32 bytes and each further VERS entry adds 4 bytes, as before.

The rule that a server MUST NOT send a response larger than the request (5.1 and 9.7) is unchanged. For a 1024-byte request and a single VERS entry, the largest PATH that fits is 16 elements, compared with 19 under RFC 10049.

## 9. Security Considerations

The security considerations of RFC 10049 apply, with the following changes.

### 9.1. Generating Private Keys (replaces 9.3)

A private key is an integer `d` with 1 <= `d` <= `n` - 1. Private keys MUST be generated so that `d` is indistinguishable from uniform over that range, for example by one of the methods in FIPS 186-5, Appendix A.2. How an implementation stores or derives private keys is outside the scope of this document.

### 9.2. Nonce Failure

Unlike Ed25519, ECDSA does not mandate how the per-signature value is derived. Section 5.5 exists because this is the most common way ECDSA deployments have lost private keys.

### 9.3. Signature Uniqueness

Without the low-s rule, anyone could turn a valid response into a different valid response without the private key. Chained nonces are computed over the response as received (8.2), and malfeasance reports are evidence about specific responses, so a second valid encoding of the same signature is undesirable. With the low-s rule and the strict public key encoding, each signature and each key has exactly one accepted encoding. Signatures over the same message made at different times will still differ unless the signer uses RFC 6979.

### 9.4. Strength of the Hash

The hash H is unchanged, so Merkle tree nodes, ROOT, NONC, and SRV remain 32 bytes. That gives about 128 bits of collision resistance and about 256 bits of second-preimage resistance. If P-384 offers about 192 bits, the hash is the weaker component against collision-based attacks. If the attack described in Section 2 is real and generic, P-384 offers about 128 bits and the two are balanced.

### 9.5. Quantum Resistance (replaces 9.5)

ECDSA P-384 is not quantum resistant. This version offers no protection against a quantum attacker beyond that of the RFC version.

### 9.6. Interoperability

This version does not interoperate with version 1 intentionally. A version 1 client cannot verify these responses, and a client of this version cannot verify version 1 responses. The different version number, context strings, and key type string are intended to make such a mismatch fail cleanly.

## 10. Test Vectors

Test vectors for this version are published with the reference implementation in `doc/test-vectors`: public key encodings, SRV values, delegation and response signatures with the exact bytes signed, two complete exchanges, and inputs a verifier must reject. This section is informative.

## 11. References

- RFC 10049: Roughtime: A Protocol for Rough Time Synchronization.
- FIPS 186-5: Digital Signature Standard (DSS).
- SEC 1: Elliptic Curve Cryptography, Version 2.0, Standards for Efficient Cryptography Group.
- RFC 6979: Deterministic Usage of the Digital Signature Algorithm (DSA) and Elliptic Curve Digital Signature Algorithm (ECDSA).
- RFC 7518: JSON Web Algorithms (JWA), Section 3.4.
- RFC 2119 and RFC 8174: Key words for use in RFCs to Indicate Requirement Levels.
