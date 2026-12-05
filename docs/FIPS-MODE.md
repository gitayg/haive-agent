# FIPS mode (agent/MCP/CLI 3.23.0, hub 3.40.0)

A separate build of each IT-AI binary in which every cryptographic operation is done by the
FIPS 140-3 validated AWS-LC module, through `aws-lc-rs` built with its `fips` feature, and only
with algorithms that module approves. The default build is unchanged.

This makes the claim "IT-AI's FIPS build uses a FIPS 140-3 validated cryptographic module
(AWS-LC, CMVP certificate #<n>)", and nothing more: IT-AI itself is not validated, and the
validation applies only to the operating environments listed on that certificate. Never write
"IT-AI is FIPS certified / FIPS compliant / FIPS validated".

## Build switch

- Cargo feature `fips` on every crate that does cryptography (agent, cap, direct, mcp, cli in
  haive-agent; hub in RemoteScreen). `--features fips` turns on `rustls/fips` and
  `aws-lc-rs/fips` and switches every crypto call site listed below.
- The default build must not change behaviour (same tests green, same wire format).
- Release assets of the FIPS build carry a `-fips` suffix (e.g. `it-ai-linux-fips`,
  `it-ai-windows-fips.exe`, `it-ai-mcp-macos-fips`). They are signed and checksummed exactly
  like the default assets.

## Startup gate

A FIPS build calls `aws_lc_rs::try_fips_mode()` before doing anything else and exits with a
clear error if it fails (the module's power-on self-test failed or the module is not the FIPS
one). It reports `"fips": true` where it reports its version (agent: relay hello sysinfo field
`fips`; hub: `/api/health` field `fips`; MCP/CLI: `--version` output line).

## TLS (clients and servers)

- Provider: `rustls::crypto::default_fips_provider()` (rustls 0.23 `fips` feature).
- Key exchange groups, in this order: `SECP256R1MLKEM768` (hybrid post-quantum: P-256 +
  ML-KEM-768, approved under SP 800-56C rev 2), then `SECP256R1`, then `SECP384R1`.
  `X25519MLKEM768` only if rustls reports that group's `fips()` as true in FIPS mode; plain
  `X25519` never.
- Cipher suites: AES-GCM only (`TLS13_AES_256_GCM_SHA384`, `TLS13_AES_128_GCM_SHA256`, and the
  TLS 1.2 ECDHE AES-GCM suites if TLS 1.2 stays enabled). No ChaCha20-Poly1305.
- Every `ClientConfig` / `ServerConfig` built in a FIPS build must satisfy `config.fips() ==
  true`; assert it where the config is built, and test it.
- The far end decides what is negotiated: a peer without `SecP256r1MLKEM768` (e.g. a Go/Caddy
  server that only offers `X25519MLKEM768`) gets classical ECDHE P-256 — still FIPS, not
  post-quantum. Measure against the live hub and report what it negotiates.

## Signatures, hashes, randomness

All through `aws-lc-rs` in a FIPS build (one small facade module per repo, e.g. `crypto.rs`, so
call sites don't branch):
- Ed25519 verify (capability tokens, update signatures) and sign (hub capability minting):
  `aws_lc_rs::signature::ED25519` / `Ed25519KeyPair` (FIPS 186-5).
- ECDSA P-256 certificate keys (hub CA, agent self-signed fallback): rcgen with its
  `aws_lc_rs` backend instead of ring.
- SHA-256 and HMAC-SHA-256 wherever they protect something (capability argument hash,
  device-secret hashes, direct token, file-part and whole-file integrity, VPN-relay HELLO MAC):
  `aws_lc_rs::digest` / `aws_lc_rs::hmac`.
- Random secrets (tokens, keys, nonces, device secrets): `aws_lc_rs::rand::SystemRandom`.
- Not cryptography, unchanged: zstd, base64, the sha256 used only as a cache key or
  non-security identifier (say which ones you leave and why).

## What a FIPS build turns off

- **VPN exit:** WireGuard uses Curve25519, ChaCha20-Poly1305 and BLAKE2s, none FIPS-approved.
  A FIPS agent refuses to start the exit with "VPN exit is unavailable in a FIPS build
  (WireGuard's algorithms are not FIPS-approved)", and reports it in `/vpn/status`.
- Anything else that would need a non-approved algorithm: list it in the README rather than
  silently keeping it.

## Out of IT-AI's control

The hub's public TLS is terminated by AppCrane's Caddy (Go). Whether that leg is FIPS depends on
how Caddy is built (Go's `GOFIPS140`), not on IT-AI. Browser ↔ hub likewise. A self-hoster who
needs FIPS end to end must put a FIPS-mode TLS terminator in front of the hub.

## Facts confirmed (2026-12-05)

- Module built: `aws-lc-fips-sys` 0.14.4 (via `aws-lc-rs` 1.19.0, required by `rustls` 0.23.48),
  which reports `AWS-LC FIPS 4.2.0`. Published 0.14.0/0.14.1 carry 4.1.0, 0.14.2–0.14.4 carry 4.2.0;
  none carries 4.0.0.
- CMVP #5596, "AWS-LC 4 Cryptographic Module (static)", validated 2026-11-19 (atsec), covers
  `AWS-LC FIPS 4.0.0` (Security Policy v1.6, §2.2); tested OEs are Amazon Linux 2023 on EC2
  c6i.metal (Intel), c7a.metal (AMD) and r8g.metal-24xl (Graviton4), no vendor-affirmed OEs.
  ML-KEM-512/768/1024 (FIPS 203) and EdDSA Ed25519 (FIPS 186-5) are approved algorithms on it.
  #5595 is the dynamic counterpart.
- So the certificate number in the claim above is **to be confirmed**: #5596 names 4.0.0, the build
  is 4.2.0.
- AWS-LC builds the FIPS module as a static library only on Linux; macOS/Windows get a shared
  library, so the `-fips` release assets are Linux (x86_64, aarch64) only.
- rustls 0.23.48 reports `X25519MLKEM768` `fips() == true` in FIPS mode (ML-KEM first), so it is in
  the group list. The live hub (Caddy) negotiates it with a FIPS client after a HelloRetryRequest.
