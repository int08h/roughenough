#!/usr/bin/env python3
"""Checks p384-vectors.json with the Python `cryptography` package (OpenSSL underneath),
independently of the Rust implementation and of make_vectors.py.

    python3 doc/test-vectors/check_vectors.py [path/to/p384-vectors.json]

General-purpose ECDSA libraries accept high-s signatures and know nothing about the padded
key encoding, so strict_verify() applies those rules itself before calling the library.
Exits nonzero on the first failure.
"""

import hashlib
import json
import os
import struct
import sys

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

ORDER = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973
HALF_ORDER = ORDER // 2
VERSION = 0x80000384


class Rejected(Exception):
    """A strict rule failed; the argument is the reason code used by the negative vectors."""


def strict_public_key(public_key):
    if len(public_key) != 52:
        raise Rejected("key-length")
    if public_key[49:] != b"\x00\x00\x00":
        raise Rejected("key-padding")
    if public_key[0] not in (0x02, 0x03):
        raise Rejected("key-prefix")
    try:
        return ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP384R1(), public_key[:49])
    except ValueError:
        raise Rejected("key-not-on-curve")


def library_verify(key, signed_bytes, signature):
    """Plain ECDSA P-384 with SHA-384, with none of the variant's extra rules."""
    r = int.from_bytes(signature[:48], "big")
    s = int.from_bytes(signature[48:], "big")
    try:
        key.verify(encode_dss_signature(r, s), signed_bytes, ec.ECDSA(hashes.SHA384()))
    except InvalidSignature:
        return False
    return True


def strict_verify(public_key, signed_bytes, signature):
    if len(signature) != 96:
        raise Rejected("signature-length")
    if int.from_bytes(signature[48:], "big") > HALF_ORDER:
        raise Rejected("high-s")
    key = strict_public_key(public_key)
    if not library_verify(key, signed_bytes, signature):
        raise Rejected("bad-signature")


def encode_public_key(scalar):
    private_key = ec.derive_private_key(scalar, ec.SECP384R1())
    compressed = private_key.public_key().public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.CompressedPoint
    )
    return compressed + b"\x00\x00\x00"


def h(data):
    return hashlib.sha512(data).digest()[:32]


def parse_message(data):
    count = struct.unpack_from("<I", data, 0)[0]
    offsets = [0] + list(struct.unpack_from(f"<{count - 1}I", data, 4))
    tags_at = 4 * count
    values_at = tags_at + 4 * count
    offsets.append(len(data) - values_at)
    fields = {}
    for index in range(count):
        tag = data[tags_at + 4 * index : tags_at + 4 * index + 4]
        fields[tag] = data[values_at + offsets[index] : values_at + offsets[index + 1]]
    return fields


def unframe(packet):
    assert packet[:8] == b"ROUGHTIM", "frame magic"
    length = struct.unpack_from("<I", packet, 8)[0]
    assert len(packet) == 12 + length, "frame length"
    return packet[12:]


def check_exchange(vectors, exchange):
    request_packet = bytes.fromhex(exchange["request"])
    response_packet = bytes.fromhex(exchange["response"])
    long_term_key = bytes.fromhex(exchange["long_term_public_key"])

    request = parse_message(unframe(request_packet))
    response = parse_message(unframe(response_packet))
    cert = parse_message(response[b"CERT"])
    dele = parse_message(cert[b"DELE"])
    srep = parse_message(response[b"SREP"])

    assert response[b"NONC"] == request[b"NONC"], "nonce"
    assert struct.unpack("<I", response[b"TYPE"])[0] == 1, "TYPE"

    delegation_context = bytes.fromhex(vectors["delegation_context"])
    response_context = bytes.fromhex(vectors["response_context"])
    strict_verify(long_term_key, delegation_context + cert[b"DELE"], cert[b"SIG\x00"])
    strict_verify(dele[b"PUBK"], response_context + response[b"SREP"], response[b"SIG\x00"])

    version = struct.unpack("<I", srep[b"VER\x00"])[0]
    supported = struct.unpack(f"<{len(srep[b'VERS']) // 4}I", srep[b"VERS"])
    assert version == VERSION, "VER"
    assert version in supported, "VER in VERS"

    midpoint = struct.unpack("<Q", srep[b"MIDP"])[0]
    earliest = struct.unpack("<Q", dele[b"MINT"])[0]
    latest = struct.unpack("<Q", dele[b"MAXT"])[0]
    assert earliest <= midpoint <= latest, "MIDP within the delegation"
    assert midpoint == exchange["midpoint"], "midpoint field"
    assert struct.unpack("<I", srep[b"RADI"])[0] == exchange["radius"], "radius field"

    index = struct.unpack("<I", response[b"INDX"])[0]
    path = response[b"PATH"]
    assert index == exchange["index"], "index field"
    assert len(path) == 32 * exchange["path_elements"], "path_elements field"

    node = h(b"\x00" + request_packet)
    remaining = index
    for offset in range(0, len(path), 32):
        sibling = path[offset : offset + 32]
        if remaining & 1 == 0:
            node = h(b"\x01" + node + sibling)
        else:
            node = h(b"\x01" + sibling + node)
        remaining >>= 1
    assert remaining == 0, "INDX has bits beyond the PATH"
    assert node == srep[b"ROOT"], "Merkle root"


def main():
    default_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "p384-vectors.json")
    path = sys.argv[1] if len(sys.argv) > 1 else default_path
    with open(path) as source:
        vectors = json.load(source)
    checked = 0

    assert vectors["version"] == VERSION

    for vector in vectors["key_encoding"]:
        scalar = int(vector["private_scalar"], 16)
        public_key = bytes.fromhex(vector["public_key"])
        assert 1 <= scalar < ORDER, vector["name"]
        assert encode_public_key(scalar) == public_key, vector["name"]
        strict_public_key(public_key)
        checked += 1
    prefixes = {vector["public_key"][:2] for vector in vectors["key_encoding"]}
    assert prefixes == {"02", "03"}, "both prefixes must appear"

    for vector in vectors["srv"]:
        public_key = bytes.fromhex(vector["public_key"])
        strict_public_key(public_key)
        assert h(b"\xff" + public_key).hex() == vector["srv"]
        checked += 1

    for kind, context_name in [
        ("delegation_signature", "delegation_context"),
        ("response_signature", "response_context"),
    ]:
        for vector in vectors[kind]:
            context = bytes.fromhex(vector["context"])
            message = bytes.fromhex(vector["message"])
            signed_bytes = bytes.fromhex(vector["signed_bytes"])
            assert context.hex() == vectors[context_name], vector["name"]
            assert context + message == signed_bytes, vector["name"]
            strict_verify(
                bytes.fromhex(vector["public_key"]), signed_bytes, bytes.fromhex(vector["signature"])
            )
            checked += 1

    for exchange in vectors["exchanges"]:
        check_exchange(vectors, exchange)
        checked += 1

    for vector in vectors["negative"]:
        public_key = bytes.fromhex(vector["public_key"])
        signed_bytes = bytes.fromhex(vector["signed_bytes"])
        signature = bytes.fromhex(vector["signature"])
        try:
            strict_verify(public_key, signed_bytes, signature)
        except Rejected as rejected:
            assert rejected.args[0] == vector["reason"], (vector["name"], rejected.args[0])
        else:
            raise AssertionError(f"accepted a negative vector: {vector['name']}")

        # Without the extra rules the library accepts these two, which is why a verifier
        # has to apply the rules itself.
        if vector["reason"] in ("high-s", "key-padding"):
            lax_key = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP384R1(), public_key[:49])
            assert library_verify(lax_key, signed_bytes, signature), vector["name"]
        checked += 1

    derivation = vectors["seed_derivation"]
    for vector in derivation["vectors"]:
        seed = bytes.fromhex(vector["seed"])
        hkdf = HKDF(
            algorithm=hashes.SHA384(), length=72, salt=None, info=derivation["info"].encode("ascii")
        )
        output = hkdf.derive(seed)
        scalar = (int.from_bytes(output, "big") % (ORDER - 1)) + 1
        assert output.hex() == vector["hkdf_output"], vector["name"]
        assert scalar.to_bytes(48, "big").hex() == vector["private_scalar"], vector["name"]
        assert encode_public_key(scalar).hex() == vector["public_key"], vector["name"]
        checked += 1

    print(f"ok: {checked} vectors checked")


if __name__ == "__main__":
    main()
