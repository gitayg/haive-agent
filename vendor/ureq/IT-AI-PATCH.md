# ureq 2.12.1, patched for IT-AI

Upstream 2.12.1 as published, with one change, marked `IT-AI patch` in the source:

`src/rtls.rs` `default_tls_config` and the `rustls` dependency in `Cargo.toml`: upstream builds
every connection's TLS config with `rustls::crypto::ring::default_provider()`, hardcoded, and
enables rustls's `ring` feature. ring has no ML-KEM, so every agent connection (relay, file
pulls, updates) used a classical key exchange, and ureq 2 has no feature or hook to choose
another provider short of passing a `tls_config` on every `AgentBuilder` (the free functions
`ureq::get`/`post`/`request` cannot take one). Patched, the default config uses
`rustls::crypto::aws_lc_rs::default_provider()` with rustls's `aws_lc_rs` and
`prefer-post-quantum` features: X25519MLKEM768 is offered first, and a classical server still
gets X25519. Roots, protocol versions and everything else are unchanged.

The provider comes from the workspace crate `it-ai-crypto` (`it_ai_crypto::tls::provider()`, an
optional path dependency enabled by the `tls` feature): aws-lc-rs's default provider in the default
build, the FIPS provider in a FIPS build (`--features fips`, docs/FIPS-MODE.md), where the config is
also asserted `fips()`.

Test: `crates/agent/tests/pq_tls.rs` `ureq_default_client_negotiates_x25519mlkem768` (a server
offering only X25519MLKEM768). With this patch reverted it fails with `HandshakeFailure`.
`Cargo.toml.orig` is upstream's and unused; upstream's `Cargo.lock` was dropped (the workspace lock is the one that applies).
