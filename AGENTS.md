# AGENTS.md

Roughenough implements the Roughtime protocol (RFC 10049) in Rust: a client, a server, and supporting crates. See
[Project Structure](CONTRIBUTING.md#project-structure) for the crate map and
[Development Commands](CONTRIBUTING.md#development-commands) for build, test, integration, bench, fuzz, and coverage
commands.

## Hazards

- **ssh-agent tests wipe keys.** Any test or coverage run that enables `online-ssh-agent`, including `--all-features`,
  removes every identity from the agent at `SSH_AUTH_SOCK`. Start a throwaway agent first: `eval "$(ssh-agent)"`.
- `cargo build` and `cargo test` skip `roughenough-reporting-server`. Add `--workspace` to include it. `fuzz/` is
  outside the workspace and needs nightly.
- `cargo run --bin roughenough_integration_test` builds only the harness. Run `cargo build` with the same profile
  first; the harness runs the server and client binaries beside it.

## Before Committing

```sh
cargo +nightly fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
```

- These two are the pre-commit hooks. CI also runs `cargo deny check` and `cargo doc` with `-D warnings`.
- After a dependency change, run `cargo deny check` and commit `Cargo.lock`. The check fails when `aws-lc-sys` drifts
  from the version `aws-lc-rs` requires. Take updates even when they need a newer Rust, then raise the MSRV as
  [Dependencies](CONTRIBUTING.md#dependencies) describes.
- Fix a failing test or the code under test. Never ignore or disable a test to make it pass.
- Write commit messages without AI attribution.

## Protocol

- Only requests and responses are framed: 8-byte `ROUGHTIM` magic, 4-byte little-endian length, then the message.
- A message is a pair count, offsets, tags, then values (RFC Section 4.2). All integers are little-endian. Tags sort
  ascending by their `uint32` value.
- Response size varies with the Merkle `PATH` length.
- The golden tests (`golden_response_wire_bytes`, `golden_wire_bytes_are_reproduced`) and the
  [interoperability fixtures](crates/roughenough-protocol/testdata/README.md) pin the wire format. Change them only
  for an intentional protocol change.

## Performance

- The server's steady-state request path is allocation-free.
  [alloc_tests.rs](crates/roughenough-server/tests/alloc_tests.rs) enforces this.
- Treat a performance change as an experiment that fails until benchmarks show otherwise. Measure the baseline, then
  the change, under the same conditions. Reject a change that shows no improvement.
- Report every measurement as medians, percentiles, and distributions. Never use averages.
- Run `cargo bench -p roughenough-merkle` for Merkle changes, `cargo bench -p roughenough-server` for server changes,
  and `cargo bench -p roughenough-protocol` for wire-format changes.

## Comments

Comments explain why: intent, assumptions, workarounds, external context, and edge cases. Delete a stale comment with
the code it describes.

## Where to Look

- Protocol question: [RFC 10049](doc/RFC-10049.txt).
- Server request path or batching: [Request Flow](doc/REQUEST-FLOW.md).
- Key or seed handling: [Seed Protection](doc/PROTECTION.md).
- Judging whether a finding is a security vulnerability: [Threat Model](doc/THREAT-MODEL.md).
- Linux socket filter changes and how to test them: [BPF Filter](doc/BPF-FILTER.md).
- Adding or reviewing `unsafe`: [Unsafe Code Policy](CONTRIBUTING.md#unsafe-code-policy).
- Preparing a release: [Release Checklist](doc/RELEASE-CHECKLIST.md).

## Communication

- Be direct and precise. Skip affirmations and marketing language.
- Challenge flawed ideas. Ask when a request is ambiguous.
- Use ASCII only in communication, comments, strings, docs, and commits. No emoji or unicode.
