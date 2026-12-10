# Request/Response Flow

End-to-end flow of a single Roughtime exchange. Function names
reference the code; see `doc/RFC-10049.txt` for the wire format and the
spec.

## Overview

- The server runs N worker threads, each owning its own UDP socket via
  `SO_REUSEPORT`; we lean on the kernel to load-balance datagrams across them. 
  No shared state and no steady-state allocations on the hot path (see
  `crates/roughenough-server/tests/alloc_tests.rs`).
- On Linux, a classic BPF filter on each socket drops runts, oversized
  datagrams, and datagrams without the ROUGHTIM magic before they are
  queued (see `doc/BPF-FILTER.md`).
- Per READABLE wakeup, a worker processes up to `MAX_BATCHES_PER_WAKEUP`
  batches. Each batch drains up to `batch_size` requests, commits them all to
  a single Merkle tree, then builds responses in one loop over the pending
  requests: a response template (and one signature) is created lazily per
  distinct protocol version present in the batch, and each response differs
  only in PATH, NONC, INDX. The server negotiates only version 0x80000384
  (the ECDSA P-384 variant, `doc/P384-SPEC-DELTA.md`), so a batch has one
  template; requests that do not offer that version are dropped.
- The one signature per batch is ECDSA P-384 over SHA-384, made by calling
  AWS-LC directly (`crates/roughenough-keys/src/online/keypair.rs`). That
  path makes no Rust-heap allocation; AWS-LC allocates and frees a few small
  objects on the C heap per signature. The signature dominates a small
  batch: about 52 us for a batch of 1 and about 112 us for a batch of 64.
- A response is 500 bytes framed with an empty PATH and grows by 32 bytes
  per PATH element. The server never sends a response larger than the
  request, so a 1024-byte request can carry at most 16 PATH elements. A
  batch holds at most 64 requests (the default), so PATH has at most 6
  elements and the largest response is 692 bytes.
- The client reconstructs the Merkle root from its own request and walks the 
  signature chain back to the server's long-term key, which it knows
  out-of-band.

## Sequence Diagram

```mermaid
sequenceDiagram
    autonumber
    participant C as Client
    participant Sock as UDP Socket
    box Server worker thread
        participant W as Worker::run
        participant N as NetworkHandler
        participant RV as RequestValidator
        participant RS as ResponseHandler
        participant K as OnlineKey
        participant M as MerkleTree
    end

    Note over C: ClientBuilder::build -> create_request
    C->>Sock: send framed Request<br/>(ROUGHTIM | len | VER NONC TYPE [SRV] ZZZZ)

    loop event loop (mio poll, 350ms)
        Sock-->>W: READABLE event
        loop up to MAX_BATCHES_PER_WAKEUP batches per wakeup
            loop drain up to batch_size datagrams
                W->>N: collect_requests(sock)
                N->>Sock: recv_from
                Sock-->>N: datagram bytes
                N->>W: callback(bytes, src_addr)
                W->>RV: validate(bytes)
                Note over RV: size gate (>=1024)<br/>Request::from_frame parse<br/>SRV check (RFC 5.2)<br/>version negotiate (RFC 5.1.1)
                RV-->>W: Some((request, version))
                W->>RS: add_request(bytes, request, version, addr)
                RS->>M: push_leaf(request_bytes)
            end

            W->>RS: process_responses(callback)
            RS->>M: compute_root()
            M-->>RS: root_hash (one per batch)
            loop per pending request (single loop)
                Note over RS,K: on first sight of a version in this batch,<br/>lazily build its template: make_srep(version, root),<br/>SREP = {VER, RADI, MIDP, VERS, ROOT},<br/>sign(srep_prefix || SREP) -> (SREP, SIG) + CERT
                RS->>M: get_paths_to(index)
                M-->>RS: Merkle path (siblings)
                Note over RS: clone version template<br/>set PATH, NONC, INDX<br/>Response::to_frame
                RS->>N: callback -> queue_response(response_bytes, addr)
            end
            RS->>M: clear() (batch done)
            W->>N: flush_responses(sock)
            N->>Sock: sendmmsg (Linux) or send_to per response
            Sock-->>C: framed Response
        end
    end

    Note over C: ResponseValidator::validate (RFC 5.4)
    C->>C: check_dele_signature<br/>(long-term key signed DELE)
    C->>C: check_midpoint<br/>(MINT <= MIDP <= MAXT)
    C->>C: check_merkle_proof<br/>(root_from_paths(INDX, my_request, PATH) == ROOT)
    C->>C: check_srep_signature<br/>(DELE.PUBK signed SREP)
    Note over C: returns the Response parsed from<br/>the signed bytes -> Measurement
```

## Trust chain verified by the client

```
long-term key --signs--> DELE (online key + [MINT,MAXT])
    DELE.PUBK --signs--> SREP (ROOT, MIDP, RADI)
         ROOT --commits--> Merkle tree --contains--> client's request (nonce)
```

## Code references

| Stage | Location |
|-------|----------|
| Worker event loop | `crates/roughenough-server/src/worker.rs` (`Worker::run`) |
| Datagram read | `crates/roughenough-server/src/network.rs` (`collect_requests`) |
| Parse + validate + negotiate | `crates/roughenough-server/src/requests.rs` (`RequestValidator::validate`) |
| Frame/TLV decode | `crates/roughenough-protocol/src/{wire,request,header}.rs` |
| Batch staging | `crates/roughenough-server/src/responses.rs` (`add_request`) |
| Build responses | `crates/roughenough-server/src/responses.rs` (`process_responses`) |
| Sign SREP | `crates/roughenough-keys/src/online/onlinekey.rs` (`make_srep`) |
| Merkle root / path | `crates/roughenough-merkle/src/lib.rs` (`compute_root`, `get_paths_to`) |
| Client validation | `crates/roughenough-client/src/validation.rs` (`ResponseValidator::validate`) |
| Root reconstruction | `crates/roughenough-merkle/src/lib.rs` (`root_from_paths`) |
