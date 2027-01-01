# tiny_http 0.12.0, patched for IT-AI

Upstream 0.12.0 as published, with eight changes, each marked `IT-AI patch` in the source:

1. `src/util/equal_reader.rs`: dropping an unread body allocated a buffer the size of the
   declared remainder (`vec![0; remaining]`). One request claiming a huge `Content-Length`
   aborted the process ("memory allocation of N bytes failed"), from any route, before any
   authentication. It now drains through a fixed 64 KiB buffer, at most 1 MiB.
2. Past that 1 MiB, or for a chunked body left unread (`src/request.rs`), the connection is
   poisoned and `src/client.rs` closes it. Upstream parsed the rest of an unread chunked body
   as the next request (request smuggling: the bytes never passed the proxy as a request).
3. `src/test.rs` passes the new `new_request` argument.
4. `ssl-rustls` (`src/ssl/rustls.rs`, `Cargo.toml`) moves from rustls 0.20 (ring 0.16;
   RUSTSEC-2024-0336, no fixed 0.20 release) to rustls 0.23 with the aws-lc-rs provider and
   `prefer-post-quantum`: the listener negotiates the hybrid X25519MLKEM768 key exchange with a
   client that offers it, and X25519 with one that does not. The provider is passed explicitly
   (`builder_with_provider`), so the process default does not matter. `rustls-pemfile` is
   dropped; PEM is parsed with rustls-pki-types, so the key may be PKCS#8, PKCS#1 or SEC1
   (upstream: PKCS#8 or PKCS#1, and it panicked on a malformed key instead of returning an
   error). Same public API (`Server::https`, `SslConfig`). The provider comes from the workspace
   crate `it-ai-crypto` (`it_ai_crypto::tls::provider()`, an optional path dependency enabled by
   `ssl-rustls`): the FIPS provider in a FIPS build, where the config is also asserted `fips()`.
5. `src/util/task_pool.rs`: `spawn` queued a task whenever any worker was waiting, but a worker
   woken for an already queued task still counts as waiting until it takes it. Two connections
   accepted back to back with one idle worker were both queued behind that one worker, and the
   second waited until a worker came free, i.e. until some keep-alive connection closed (seen on the
   hub: ~30 s with 7 workers in `read_next_line`). It now queues only while waiting workers
   outnumber the tasks already queued, and starts a thread otherwise.
6. `ssl-rustls` second chain (`src/lib.rs` `Server::https_pq`, `src/ssl/rustls.rs` `PqResolver`):
   an optional ML-DSA-65 chain beside the classical one, chosen per ClientHello by a rustls
   `ResolvesServerCert`: the ML-DSA-65 chain only when the client's ALPN list contains `itai-pq/1`
   and it offers ML-DSA-65 among its signature schemes, else the classical chain
   (docs/PQ-SIGNATURES.md part 3, the agent's repo). The server's own ALPN list is `http/1.1`
   (upstream set none), so a client offering `itai-pq/1` + `http/1.1` settles on http/1.1. A second
   chain whose key is not ML-DSA-65 is refused when the server is built. `Server::https` and
   `from_listener` are unchanged (no second chain); `SslConfig` is unchanged. The ALPN id is
   `it_ai_crypto::tls::PQ_CHAIN_ALPN`, so this needs it-ai-crypto 3.24.0+.

Tests: `tests/itai-unread-body.rs` and two unit tests in `equal_reader.rs`; each was seen
failing on the unpatched crate (or with its patch line disabled). Patch 4 is tested from the
agent, `crates/agent/tests/pq_tls.rs` (`lan_listener_*`): a client offering only
X25519MLKEM768 fails the handshake against the unpatched crate and succeeds patched; a client
offering only X25519 succeeds on both. Patch 5: `tests/itai-task-pool.rs` (16 keep-alive connections at once; 7 idle keep-alive
connections plus 2 new ones, 20 rounds each) and `task_pool.rs` `itai_tests` (8 tasks spawned at
once into a pool with 4 idle workers must all start): on the unpatched pool the unit test fails in
round 0 ("only 4 of 8 tasks started") and the server test fails within 2 rounds ("no answer after
5.0s"). Patch 6 is tested from the agent (`crates/agent/tests/pq_tls.rs`, the `LAN certificates`
tests) and from the controller (`crates/direct`). The `rustc-serialize`
dev-dependency was dropped (it no longer compiles). `tests/promptness.rs` `expect_continue`
and `content_length_http10` fail on macOS on the unpatched crate too.

7. `src/test.rs` `synthetic_request` (exported from `src/lib.rs`): a `Request` built in memory
   with any remote address, body and response writer, as HTTP/1.0. E2E1 (`crates/agent/src/e2edev.rs`)
   opens a sealed request and passes it to the same `handle()` a LAN request reaches, then seals
   what was written. The same function is the hub's patch 6.

8. `TCP_NODELAY` on every accepted connection (`src/connection.rs` `Listener::accept`). An answer over
   about 870 bytes leaves in more than one write, and with Nagle on the last waited some 40 ms for the
   client's delayed acknowledgement. Measured on `itai screen` over a local hub: 64 ms a frame before,
   27 ms after.
