#!/usr/bin/env python3
"""Assembles p384-vectors.json.

Signatures and exchanges are taken from the recorded fixtures in
crates/roughenough-protocol/testdata, which this implementation's server produced. Keys,
the SRV value, and the negative vectors are computed here with the Python `cryptography`
package. Run from the repository root:

    python3 doc/test-vectors/make_vectors.py

The output is deterministic for a given set of fixtures. check_vectors.py verifies the
result without using anything from this script.
"""

import hashlib
import json
import struct

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

FIXTURES = "crates/roughenough-protocol/testdata"
OUTPUT = "doc/test-vectors/p384-vectors.json"

ORDER = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973
PRIME = 2**384 - 2**128 - 2**96 + 2**32 - 1
CURVE_B = 0xB3312FA7E23EE7E4988E056BE3F82D19181D9C6EFE8141120314088F5013875AC656398D8A2ED19D2A85C8EDD3EC2AEF

VERSION = 0x80000384
DELEGATION_CONTEXT = b"Roughtime 0x80000384 delegation signature\x00"
RESPONSE_CONTEXT = b"Roughtime 0x80000384 response signature\x00"
SEED_INFO = b"roughenough p384 seed to scalar v1"


def encode_public_key(scalar):
    private_key = ec.derive_private_key(scalar, ec.SECP384R1())
    compressed = private_key.public_key().public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.CompressedPoint
    )
    return compressed + b"\x00\x00\x00"


def hkdf_output(seed):
    hkdf = HKDF(algorithm=hashes.SHA384(), length=72, salt=None, info=SEED_INFO)
    return hkdf.derive(seed)


def scalar_from_seed(seed):
    wide = int.from_bytes(hkdf_output(seed), "big")
    return (wide % (ORDER - 1)) + 1


def scalar_hex(scalar):
    return scalar.to_bytes(48, "big").hex()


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
    assert packet[:8] == b"ROUGHTIM"
    length = struct.unpack_from("<I", packet, 8)[0]
    assert len(packet) == 12 + length
    return packet[12:]


def read_fixture(name):
    with open(f"{FIXTURES}/{name}", "rb") as fixture:
        return fixture.read()


def has_point(x):
    rhs = (pow(x, 3, PRIME) - 3 * x + CURVE_B) % PRIME
    return pow(rhs, (PRIME - 1) // 2, PRIME) in (0, 1)


def main():
    seeds = {
        "all-zero seed": bytes(32),
        "seed of 32 bytes 0x2a, the long-term key of the recorded exchanges": b"\x2a" * 32,
        "seed 00 01 02 ... 1f": bytes(range(32)),
    }
    seed_vectors = []
    for name, seed in seeds.items():
        scalar = scalar_from_seed(seed)
        seed_vectors.append(
            {
                "name": name,
                "seed": seed.hex(),
                "hkdf_output": hkdf_output(seed).hex(),
                "private_scalar": scalar_hex(scalar),
                "public_key": encode_public_key(scalar).hex(),
            }
        )
    long_term_key = bytes.fromhex(seed_vectors[1]["public_key"])

    key_scalars = {
        "scalar 1: the base point, odd y, prefix 0x03": 1,
        "scalar n - 1: the negated base point, even y, prefix 0x02": ORDER - 1,
        "scalar 2": 2,
        "scalar derived from the all-zero seed": scalar_from_seed(bytes(32)),
        "scalar derived from the seed of 32 bytes 0x2a": scalar_from_seed(b"\x2a" * 32),
    }
    key_vectors = []
    for name, scalar in key_scalars.items():
        key_vectors.append(
            {
                "name": name,
                "private_scalar": scalar_hex(scalar),
                "public_key": encode_public_key(scalar).hex(),
            }
        )
    prefixes = {vector["public_key"][:2] for vector in key_vectors}
    assert prefixes == {"02", "03"}, prefixes

    srv_vectors = []
    for key_hex in [long_term_key.hex(), key_vectors[1]["public_key"]]:
        key = bytes.fromhex(key_hex)
        srv = hashlib.sha512(b"\xff" + key).digest()[:32]
        srv_vectors.append({"public_key": key_hex, "srv": srv.hex()})

    srv_request = parse_message(unframe(read_fixture("p384-request.SRV.417aa962")))
    assert srv_request[b"SRV\x00"].hex() == srv_vectors[0]["srv"]

    exchanges = []
    delegation_vectors = []
    response_vectors = []
    recorded = [
        ("single request, empty PATH", "104172a3"),
        ("third request of a batch of 64, PATH of 6", "path6.index2.4c16c619"),
    ]
    for name, suffix in recorded:
        request = read_fixture(f"p384-request.{suffix}")
        response = read_fixture(f"p384-response.{suffix}")
        fields = parse_message(unframe(response))
        cert = parse_message(fields[b"CERT"])
        dele = parse_message(cert[b"DELE"])
        srep = parse_message(fields[b"SREP"])

        exchanges.append(
            {
                "name": name,
                "long_term_public_key": long_term_key.hex(),
                "request": request.hex(),
                "response": response.hex(),
                "midpoint": struct.unpack("<Q", srep[b"MIDP"])[0],
                "radius": struct.unpack("<I", srep[b"RADI"])[0],
                "index": struct.unpack("<I", fields[b"INDX"])[0],
                "path_elements": len(fields[b"PATH"]) // 32,
            }
        )
        delegation_vectors.append(
            {
                "name": f"CERT of the exchange: {name}",
                "public_key": long_term_key.hex(),
                "context": DELEGATION_CONTEXT.hex(),
                "message": cert[b"DELE"].hex(),
                "signed_bytes": (DELEGATION_CONTEXT + cert[b"DELE"]).hex(),
                "signature": cert[b"SIG\x00"].hex(),
            }
        )
        response_vectors.append(
            {
                "name": f"SREP of the exchange: {name}",
                "public_key": dele[b"PUBK"].hex(),
                "context": RESPONSE_CONTEXT.hex(),
                "message": fields[b"SREP"].hex(),
                "signed_bytes": (RESPONSE_CONTEXT + fields[b"SREP"]).hex(),
                "signature": fields[b"SIG\x00"].hex(),
            }
        )

    base = delegation_vectors[0]
    signature = bytes.fromhex(base["signature"])
    r = signature[:48]
    s = int.from_bytes(signature[48:], "big")
    high_s = r + (ORDER - s).to_bytes(48, "big")

    padded = bytearray(long_term_key)
    padded[51] = 0x01

    bad_prefix = bytearray(long_term_key)
    bad_prefix[0] = 0x04

    x = int.from_bytes(long_term_key[1:49], "big") + 1
    while has_point(x):
        x += 1
    off_curve = b"\x02" + x.to_bytes(48, "big") + b"\x00\x00\x00"

    # 2^384 - 1 is above the field prime, so it is not a valid coordinate at all
    oversized_x = b"\x02" + b"\xff" * 48 + b"\x00\x00\x00"

    negative = [
        {
            "name": "high-s: s replaced by n - s",
            "reason": "high-s",
            "public_key": base["public_key"],
            "signed_bytes": base["signed_bytes"],
            "signature": high_s.hex(),
        },
        {
            "name": "last padding byte of the key is 0x01",
            "reason": "key-padding",
            "public_key": bytes(padded).hex(),
            "signed_bytes": base["signed_bytes"],
            "signature": base["signature"],
        },
        {
            "name": "key prefix is 0x04",
            "reason": "key-prefix",
            "public_key": bytes(bad_prefix).hex(),
            "signed_bytes": base["signed_bytes"],
            "signature": base["signature"],
        },
        {
            "name": "x coordinate with no point on the curve",
            "reason": "key-not-on-curve",
            "public_key": off_curve.hex(),
            "signed_bytes": base["signed_bytes"],
            "signature": base["signature"],
        },
        {
            "name": "x coordinate not less than the field prime",
            "reason": "key-not-on-curve",
            "public_key": oversized_x.hex(),
            "signed_bytes": base["signed_bytes"],
            "signature": base["signature"],
        },
    ]

    vectors = {
        "description": "Test vectors for the Roughtime ECDSA P-384 variant, version 0x80000384. See README.md in this directory.",
        "warning": "Every key and seed here is published test material. Never use any of them for anything else.",
        "version": VERSION,
        "delegation_context": DELEGATION_CONTEXT.hex(),
        "response_context": RESPONSE_CONTEXT.hex(),
        "key_encoding": key_vectors,
        "srv": srv_vectors,
        "delegation_signature": delegation_vectors,
        "response_signature": response_vectors,
        "exchanges": exchanges,
        "negative": negative,
        "seed_derivation": {
            "note": "Specific to this implementation. Not part of the wire specification, and provisional.",
            "hkdf": "HKDF-SHA-384, empty salt, 72 bytes of output",
            "info": SEED_INFO.decode("ascii"),
            "vectors": seed_vectors,
        },
    }
    with open(OUTPUT, "w") as output:
        json.dump(vectors, output, indent=2)
        output.write("\n")
    print(f"wrote {OUTPUT}")


if __name__ == "__main__":
    main()
