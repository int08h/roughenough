# EXPERIMENTAL AND NON-CONFORMANT

**This branch is experimental and does not implement RFC 10049.** 

## Rationale 

This is an experiment to see what it takes to replace Ed25519 with ECDSA P-384. This branch
speaks only VER `0x80000384` (in the RFC experimental range). See [P384-SPEC-DELTA.md](doc/P384-SPEC-DELTA.md) for a list of
differences from the RFC. The client cannot query RFC 10049 servers and its server does not answer RFC 10049 requests.

## Code status

Functional, operating. Lightly reviewed by a human. This branch was heavily created with AI assistance, and some 'Claudisms' persist.  

# Roughtime

[![Build Status](https://github.com/int08h/roughenough/actions/workflows/rust.yml/badge.svg)](https://github.com/int08h/roughenough/actions/workflows/rust.yml)
[![License](https://img.shields.io/badge/license-Apache%202.0%20OR%20MIT-blue.svg)](LICENSE-APACHE)

Roughenough is an implementation of the [Roughtime (RFC 10049)](https://www.rfc-editor.org/info/rfc10049) 
secure time synchronization protocol. Roughenough provides both server and client components for cryptographically 
verifiable time synchronization.

## Features

- Roughtime as specified by RFC 10049, with the signature scheme changed to ECDSA P-384
  ([doc/P384-SPEC-DELTA.md](doc/P384-SPEC-DELTA.md))
- Command-line client with multiple output formats and server validation
- Performance oriented batching UDP server 
- Clients can (optionally) report malfeasance to a remote server for analysis
- Multiple backends for secure key and identity protection (KMS, Secret Manager, Linux KRS, 
  SSH agent, PKCS#11)

## Quick Start

### System Requirements

- MSRV 1.94.1 (set by the AWS SDK crates), Rust 2024 edition
- Linux, MacOS, or other Unix-like operating system
- Optional: cloud provider credentials for backend key storage

### Installation

Build all components:

```bash
cargo build --release
```

Build the server and client with every optional feature a release ships:

```bash
cargo build --release -p roughenough-server --features release
cargo build --release -p roughenough-client --features reporting
```

### Running the Server

The server requires a long-term identity seed file to start. Pass its path
with `--seed-file` (or the `ROUGHENOUGH_SEED_FILE` environment variable). For testing
you can use `--insecure-zero-seed` to run with an all-zero seed.

On Unix-like systems the seed file needs to be a regular file (no symlinks) with
`0400` or `0600` file permissions.

The seed file holds text in one of these forms:
* a hex or base64 encoded 32-byte seed, optionally prefixed with `seed://`
* an AWS or GCP KMS envelope (`aws-kms://` or `gcp-kms://`)
* an AWS or GCP Secret Manager reference (`aws-secret://` or `gcp-secret://`)

The `roughenough_keys` tool creates the protected forms: `generate` creates a new
random seed and protects it, `protect` protects the seed in an existing seed file,
and `recover` prints the plain seed that a seed file refers to. Build the tool and
the server with the `longterm-aws` or `longterm-gcp` feature; see
[doc/PROTECTION.md](doc/PROTECTION.md).

```bash
# Generate a new mode-0600 plain seed file
(umask 077 && openssl rand -hex 32 > seed.txt)

# Encrypt it with AWS KMS; the output is a seed file the server loads
roughenough_keys protect -i seed.txt --resource aws-kms://arn:aws:kms:... -o roughenough.seed

# Or generate a new seed and store it in GCP Secret Manager
roughenough_keys generate --resource gcp-secret://projects/P/secrets/S -o roughenough.seed

# Print the plain seed that a seed file refers to
roughenough_keys recover -i roughenough.seed
```

```bash
# Debug build, testing-only zero seed
cargo run --bin roughenough_server -- --insecure-zero-seed

# Generate a new mode-0600 plain seed file
(umask 077 && openssl rand -hex 32 > roughenough.seed)

# Release build with optimizations and a real seed file
cargo run --release --bin roughenough_server -- --seed-file roughenough.seed

# Run the server binary directly (a read-only file is sufficient)
target/release/roughenough_server --seed-file /run/secrets/roughenough.seed
```

The server will start listening for UDP requests on the default port (5319, assigned to Roughtime by IANA).

### Running the Client

Basic usage:

```bash
# Query a Roughtime server
cargo run --bin roughenough_client -- roughtime.int08h.com 5319

# Verify server public key
cargo run --bin roughenough_client -- roughtime.int08h.com 5319 -k <base64-or-hex-key>

# Multiple requests
cargo run --bin roughenough_client -- roughtime.int08h.com 5319 -n 10

# Verbose output
cargo run --bin roughenough_client -- roughtime.int08h.com 5319 -v

# Different time formats
cargo run --bin roughenough_client -- roughtime.int08h.com 5319 --epoch  # Unix timestamp
cargo run --bin roughenough_client -- roughtime.int08h.com 5319 --zulu   # ISO 8601 UTC
```

Query multiple servers from an RFC compliant JSON list:

```bash
cargo run --bin roughenough_client -- -l servers.json
```

With `-s`, list mode sets the system clock from the last measurement only when
no causality violation is found; otherwise it exits with status 1.

### Protocol Versions

The server answers only version `0x80000384`, the experimental ECDSA P-384
variant, and ignores requests that do not offer it, including RFC 10049
version 1 requests. The client offers only that version. Signatures use the
context strings `"Roughtime 0x80000384 response signature"` and
`"Roughtime 0x80000384 delegation signature"`.

In a server list, `publicKeyType` is `"ecdsa-p384"` and `publicKey` is the
base64 of the 52-byte key. Lists with any other key type are rejected.

## Optional Features

### Server Features

The server forwards the keys backends as `online-pkcs11`, `online-ssh-agent`,
`longterm-aws`, and `longterm-gcp`; `release` enables all of them.

### Client Features

- **reporting** - Enables clients to report malfeasance to a remote server
  ```bash
  cargo build -p roughenough-client --features reporting
  cargo run -p roughenough-client --features reporting --bin roughenough_client -- -l servers.json --report
  ```
- **test-utils** - Test-only: exposes shared fixtures (`roughenough_client::test_utils`)
  for other crates' tests; pulls in `roughenough-server`. Never enable it in builds you ship

### Keys Crate Features

See [doc/PROTECTION.md](doc/PROTECTION.md) for detailed information on seed protection strategies.

#### Runtime Protection (Online Key Backends)

- `online-linux-krs` (default): Store seed in Linux Kernel Keyring for runtime protection
- `online-ssh-agent` Hold the long-term P-384 key in an SSH agent, which does the signing
- `online-pkcs11` PKCS#11 hardware security module integration (Yubikey, HSM, etc)

#### Long-term Protection (Seed Storage)

- `longterm-aws` AWS KMS envelope encryption and AWS Secrets Manager
- `longterm-gcp` GCP Cloud KMS envelope encryption and GCP Secret Manager

## Contributing

Contributions are welcome! See [CONTRIBUTING.md](CONTRIBUTING.md) for guidelines, the project layout, and
development commands.

Thank you to all past and present contributors:

* Stuart Stock (stuart {at} int08h.com)
* Aaron Hill (aa1ronham {at} gmail.com)
* Peter Todd (pete {at} petertodd.org)
* Muncan90 (github.com/muncan90)
* Zicklag (github.com/zicklag)
* Greg at Unrelenting Tech (github.com/unrelentingtech)
* Eric Swanson (github.com/lachesis)
* Marcus Dansarie (github.com/dansarie)
* Marco Davids (github.com/mdavids)
* Tanner Ryan (github.com/tannerryan)

## License

Copyright (c) 2025-2026 the Roughenough Project Contributors.

Roughenough is licensed under either of

* [Apache License, Version 2.0](LICENSE-APACHE) (http://www.apache.org/licenses/LICENSE-2.0)
* [MIT License](LICENSE-MIT) (http://opensource.org/licenses/MIT)

at your option.

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in this project by you, 
as defined in the Apache-2.0 license, shall be dual licensed as above, without any additional terms or conditions.
