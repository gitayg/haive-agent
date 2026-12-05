# tiny_http 0.12.0, patched for IT-AI

Upstream 0.12.0 as published, with four changes, each marked `IT-AI patch` in the source:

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

Tests: `tests/itai-unread-body.rs` and two unit tests in `equal_reader.rs`; each was seen
failing on the unpatched crate (or with its patch line disabled). Patch 4 is tested from the
agent, `crates/agent/tests/pq_tls.rs` (`lan_listener_*`): a client offering only
X25519MLKEM768 fails the handshake against the unpatched crate and succeeds patched; a client
offering only X25519 succeeds on both. The `rustc-serialize`
dev-dependency was dropped (it no longer compiles). `tests/promptness.rs` `expect_continue`
and `content_length_http10` fail on macOS on the unpatched crate too.
