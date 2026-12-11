# Roughenough Threat Model

This document states what roughenough defends against, what it leaves to the operator, and what the Roughtime protocol itself cannot prevent. 

This document has two readers:

* Reporters - deciding whether a finding is a vulnerability. Report privately as described in
  [SECURITY.md](../SECURITY.md).
* Operators - deciding what they must handle when running the server, the client, or the reporting server.

Each threat is assigned a "responsible entity" (e.g. who has to handle it):

* **roughenough**: the code defends against it. A way around the named mechanism is a vulnerability.
* **operator**: the deployment must handle it. See [Operator Responsibilities](#operator-responsibilities).
* **protocol limit**: Roughtime can't prevent it due to how the Roughtime protocol works. The RFC section is cited.

Section numbers refer to RFC 10049 (`doc/RFC-10049.txt`).

## Security Role

Roughenough implements Roughtime: a server signs timestamps, and a client verifies them and can prove when servers
disagree. The workspace ships three network-facing programs and the libraries beneath them.

* `roughenough_server` answers UDP requests from anyone on the network and holds the server's signing keys.
* `roughenough_client` sends requests, validates the responses, and can set the system clock from the result.
* `roughenough_keys` creates and recovers protected server seed/key files. It runs locally, as a CLI tool.
* `roughenough_reporting_server` accepts malfeasance reports over HTTP. It is optional and not built by default.

The typical attacker is remote and unauthenticated: anyone who can send a datagram to the server, or anyone on the
network path between a client and a server. Roughtime has no client authentication, so there is no authenticated
attacker class.

## Assets and Goals

Assets, in order of the damage their loss causes:

1. **The long-term seed.** 32 bytes from which the server's long-term identity key is derived. It never expires and
   cannot be rotated without redistributing the public key. Whoever holds it can impersonate the server indefinitely.
2. **Online (delegated) private keys.** Each server worker (thread) generates its own, signed by the long-term key and valid
   for the rotation interval (24 hours by default). Whoever holds one can sign false times within its validity window.
3. **The client's sense of time.** A client that accepts a wrong time may accept expired certificates, reject valid
   ones, or mis-order events.
4. **Server availability.** The capacity to answer legitimate requests.

Goals, in rough order:

Server:
* The seed and private keys never reach storage, logs, or error output in the clear through roughenough's own code.
* No input from the network causes memory unsafety, a panic, a hang, or unbounded resource use in any roughenough
  program.
* Server answers are always smaller than requests (no amplification).

Client:
* A client accepts a response only if it is signed by the expected long-term key through a valid delegation, and
  includes the client's own request nonce.
* When servers queried in sequence contradict each other, the client detects it, refuses to set the clock, and can
  produce a verifiable report.

## Trust Boundaries

**Network to server.** Every byte of every datagram is untrusted. The parser (`roughenough-protocol`) is shared by the
server, the client, and the reporting server, so a defect there affects all three and deserves the most attention.

**Network to client.** Responses are untrusted until validated, including responses from a server whose key the client
trusts: such a server can still send malformed or contradictory messages. Nothing outside the signed `SREP` value is
authenticated (9.2).

**Server list to client.** The list supplies server addresses and public keys, so it is trusted configuration. Its
contents decide which servers the client trusts.

**Seed file and key backend to server.** The seed file and the `memory`, `krs`, `ssh-agent`, and `pkcs11` backends are
trusted, as are the AWS and GCP services used to unwrap a protected seed at startup. The boundary roughenough enforces
is between the seed and everything else on the host that is not the roughenough server.

**Network to reporting server.** HTTP request bodies are untrusted. A report is verified cryptographically before it
is stored, but the submitter is anonymous.

**Local host.** Other processes running as the server's user (same uid), and the superuser (root), are inside the trust boundary.

## Protocol Threats

These follow from the protocol design. 

* **Forged or modified responses** (5.4, 9.2). An on-path attacker alters a response or invents one.
  Handled by **roughenough**: the client verifies the delegation signature against the long-term key, the response
  signature against the delegated key, and that the midpoint lies within the delegation's validity window.
* **Replayed responses** (5.3). An attacker returns an old, validly signed response.
  Handled by **roughenough**: each request carries a fresh 32-byte random nonce, and the client checks the Merkle
  proof that ties the signed root to its own request.
* **A dishonest or compromised server** (8.2, 9.4). A server holding a valid key signs a false time.
  Handled by **roughenough** when the client queries several servers: nonces are chained across the measurement
  sequence, causal ordering is checked for every pair of responses, and any violation stops the client from setting
  the clock. For a client that queries one server, this is a **protocol limit**.
* **Compromise of the long-term key** (9.4). Handled by the **operator** through seed protection; beyond that, a
  **protocol limit**. Roughtime has no revocation, so recovery means distributing a new public key.
* **Compromise of an online key** (9.4). Its holder can sign times within the delegation window, even after the
  window has passed. Handled by the **operator** through host security and the rotation interval; otherwise a
  **protocol limit**.
* **Amplification** (9.7). A spoofed source address turns the server into a traffic reflector.
  Handled by **roughenough**: requests shorter than 1024 bytes are dropped, and the largest possible response is smaller than that.
* **Eavesdropping** (9.1). Requests and responses are sent in the clear. **Protocol limit.**
* **Client tracking** (10). Predictable nonces could identify a client across networks.
  Handled by **roughenough**: nonces come from a cryptographically secure random number generator, or from the chaining construction in 8.2.
* **Untrustworthy server lists** (8.3, 9.6). A list that names hostile or colluding servers defeats multi-server
  checking. Handled by the **operator**: the RFC leaves list curation and the adjudication of reports out of scope.
* **Classical or Quantum attacks on Ed25519** (9.5). **Protocol limit.**

## Implementation Threats

A finding in one of these classes is in scope. 

### Memory Safety and Parsing

* Memory unsafety reachable from a datagram, an HTTP request, a server list, or a seed file.
* A panic, abort, or infinite loop caused by any of those inputs.
* Parser disagreement: a message one roughenough component accepts and another interprets differently in a way that
  defeats a check.

Handled by **roughenough**: the protocol, Merkle, common, client library, and reporting server crates forbid `unsafe`.
The server and keys crates deny it by default and allow it only at explicit marked FFI and system-call sites. Parsing is bounded
by fixed limits on message size, tag count, version list length, and Merkle path length. Fuzz targets cover request
parsing, response parsing, and encode-decode round trips.

### Response Validation

* The client accepting a response that fails a signature, delegation, Merkle proof, version, or midpoint check.
* The client setting the system clock after any check failed, or after a causality violation was found.
* The client producing, or the reporting server storing, a malfeasance report that does not prove a violation.

Handled by **roughenough**: validation in `roughenough-client`, and report verification before storage in the
reporting server.

### Asymmetric Denial of Service

* A response larger than its request.
* One packet, or a bounded number of packets, causing a crash, a persistent stall, or memory or CPU use that keeps
  growing.
* The same for the reporting server: storage growth without bound, or stored reports displaced by a flood.

Handled by **roughenough**: datagrams outside 1024 to 1472 bytes are dropped (on Linux, also by a kernel socket filter
before they reach the process; see [BPF-FILTER.md](BPF-FILTER.md)). Batch sizes are fixed, and the steady-state
request path performs no heap allocation. The reporting server caps body size, stored reports, and submissions per
source address, and rejects rather than evicts when full.

### Secret Material Handling

* The seed or a private key written to disk, logs, standard output, or an error message by roughenough's own code,
  other than by the `recover` command whose purpose is to deliberately expose it.
* A way around the seed-file checks: the server and the keys tool refuse a seed file that is a symlink, is not a
  regular file, or is readable by group or others.
* A protected seed file from which the seed can be recovered without access to the KMS key or secret store.
* Key generation that departs from RFC 8032 (9.3), or signing output that reveals key material.

Handled by **roughenough**: seed and key types are zeroized on drop and redacted in debug output, and files written
by the keys tool are created with mode 0600 and never overwrite an existing file. See [PROTECTION.md](PROTECTION.md).

### Timing Side Channels

* A timing difference, _observable over the network_, in roughenough's own code that reveals seed or private key bits. A report needs a demonstration.

Handled by **roughenough**: all signing and hashing is delegated to aws-lc-rs.

### Dependencies and Releases

A flaw in a dependency is in scope when roughenough's use of it creates the vulnerability, or when roughenough
could avoid it and does not. Otherwise, report it upstream. `cargo deny` runs in CI against the RustSec database; the
advisories it ignores are listed with reasons in `deny.toml`, and an argument that one of those reasons is wrong is in
scope.

Release archives are built by GitHub Actions. Each carries a GitHub build provenance attestation that ties it to this
repository, the release workflow, and the tagged commit, so an archive that was swapped or built elsewhere fails
verification. The attestation says nothing about whether the workflow, a dependency, or GitHub itself was compromised,
and no key held outside GitHub signs a release.

## Out Of Scope

These are not vulnerabilities in roughenough, though several are operator responsibilities.

* Volumetric floods, and any resource exhaustion that needs traffic in proportion to the harm done. The server does no rate limiting.
* An attacker who is root on the host, or who runs as the server's user. This includes reading process memory, swap,
  and core dumps.
* Power, electromagnetic, fault injection, and cache or other microarchitectural attacks from co-located code.
* Constant-time flaws inside dependencies, and cryptanalysis of Ed25519 or SHA-512.
* Key material that remains in memory after use, without a demonstrated way to read it from outside the trust
  boundary.
* A server with a valid key lying to a client that queries only that server (9.4).
* Running the client without a public key (`-k`). The client warns that responses are not authenticated, and proceeds.
* The contents of a server list, and tampering with a list file on the client's host.
* The absence of authentication, TLS, and durable storage in the reporting server.
* Running the server with `--insecure-zero-seed`, which exists for testing.
* Compromise of the cloud account, KMS key, secret manager, `ssh-agent`, or PKCS#11 token that guards the seed.
* The experimental P-384 variant in [P384-SPEC-DELTA.md](P384-SPEC-DELTA.md), the integration and load-generation
  harness, and the fuzz targets themselves.
* Wrong time caused by a wrong system clock on the server. The server signs whatever time its host reports.

## Operator Responsibilities

**Server**

* Keep the host's clock correct. 
* Protect the seed at rest with a KMS envelope or a secret manager, and keep plain seed files off persistent storage.
* Choose a runtime backend deliberately. The default, `memory`, keeps the long-term key in the server's memory for the life of the process. Use `krs`, `ssh-agent`, and `pkcs11` backends to keep it outside the server's address space.
* Disable core dumps and encrypt or disable swap, particularly with the `memory` backend.
* Run as an unprivileged user that nothing else shares.
* Handle floods upstream of the server: network rate limiting, filtering, or provider-level protection.
* Choose a rotation interval that bounds the damage of an online key compromise to a window you accept.
* Treat a suspected seed compromise as permanent: generate a new seed and distribute the new public key.

**Client**

* Always supply the server's public key, or a server list.
* Before setting a clock from the result, query at least three servers run by independent operators (8.2).
* Obtain the server list from a source you trust, over an authenticated channel, and protect the file.
* Setting the clock requires privilege. Grant only what that needs.

**Reporting server**

* Put it behind a reverse proxy that terminates TLS, and restrict who can read stored reports. Stored reports include
  the submitter's IP address.
* Behind a proxy, the per-source limit sees the proxy's address; rate limit at the proxy as well.
* Expect stored reports to be lost on restart.

**Releases**

* Build from source at a tagged commit, or verify a downloaded archive with
  `gh attestation verify <archive> --repo int08h/roughenough`. Archives from releases that predate attestation have
  none and cannot be checked this way.
