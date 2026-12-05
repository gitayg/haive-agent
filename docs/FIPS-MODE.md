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

## Facts confirmed (2026-12-05, release build, 3.24.1)

- The Linux FIPS assets are built natively inside AlmaLinux 8 (`quay.io/pypa/manylinux_2_28_x86_64`
  and `_aarch64`, tag `2026.12.05-4`, pinned by digest in `build.yml`): glibc 2.28, GCC 14.2.1
  (gcc-toolset-14) compiles and assembles the module, Go 1.26 (AppStream) runs delocate, Rust is the
  runner's own version. CMake records `CMAKE_C_COMPILER_ID "GNU"` for the module.
- Why not `cargo-zigbuild` like the default build: the first CI run of the cross-built FIPS step
  (v3.24.0, run 47542698914) failed on both runners. x86_64 (ubuntu-24.04): the module, compiled by
  clang against the runner's glibc 2.39 headers, then linked by zig against glibc 2.31, left
  `ld.lld: error: undefined symbol: __isoc23_sscanf` and `__isoc23_strtol` when linking `itai` and
  `it-ai-mcp`. aarch64 (ubuntu-24.04-arm): clang's assembler rejected the delocated module,
  `bcm-delocated-*.s: error: fixup value out of range` (on `adr` instructions), in
  `bcm_hashunset.dir/bcm-delocated.S.o`. Built natively with GCC, both architectures build and
  pass the checks below.
- AlmaLinux 8 ships PipeWire 0.3.6. `libspa-sys` 0.9.2 does not compile against it (`type-info.c`:
  `spa_type_param_latency`, `spa_type_param_process_latency`, `spa_type_bluetooth_audio_codec` and
  eight more undeclared), so the full agent builds against PipeWire 1.0.5, the version Ubuntu 24.04
  ships and the default build compiles against: Ubuntu's `pipewire_1.0.5.orig.tar.bz2` (SHA-256
  `d5e5f3d0…a56`, the same as noble's `.dsc`), built with every optional feature off, used for its
  headers and to link `libpipewire-0.3.so.0`. At run time the agent loads the system's PipeWire,
  as the default build does. `itai`, `it-ai-mcp` and the headless agent do not link PipeWire.
- The 3.24.1 FIPS binaries needed libraries the default build does not (compared with the v3.24.1
  default assets): `libgcc_s.so.1` on both architectures, and on aarch64 also `libEGL.so.1`,
  `libwayland-server.so.0` and `librt.so.1` (full agent) and `librt.so.1` and `libm.so.6`
  (headless agent), so `it-ai-linux-arm64-fips` did not start on a box without `libegl1`.
  Root cause, measured in the pinned aarch64 image (3.24.2): the link differs, not the code.
  rustc links `x86_64-unknown-linux-gnu` with its bundled rust-lld but `aarch64-unknown-linux-gnu`
  with the system `cc` and GNU ld 2.41 (`readelf -p .comment`: v3.24.1's `it-ai-linux-fips` says
  `Linker: LLD 23.1.5`, `it-ai-linux-arm64-fips` names no linker; the default assets say
  `Linker: LLD 18.1.6`, zig's). The `-l` flags are the same on both (`cargo rustc -- --print
  link-args`: `-lEGL` from `khronos-egl`, which xcap's `libwayshot-xcap` uses with its `static`
  feature; `-lwayland-server` from `wayland-sys`'s `server` feature, which the `gbm` crate turns on;
  `-lrt` and `-lm` from std), all after `-Wl,--as-needed`. The binary binds no symbol from
  `libEGL`, `libwayland-server` or `librt` (`nm -D --undefined-only` shares none with their
  exports; `LD_DEBUG=bindings` binds nothing to them), so they come from code that `--gc-sections`
  later removes, which GNU ld still counts as a use for `--as-needed` and lld does not (GNU ld's
  `-Wl,-y,eglGetDisplay`: referenced by the `libwayshot-xcap` rlib, defined by `libEGL.so`; the
  linked binary imports no `egl*` symbol). Fix: the
  FIPS build links with rust-lld on both architectures (`RUSTFLAGS="-C link-arg=-fuse-ld=lld
  -C link-arg=-B<sysroot>/lib/rustlib/<host>/bin/gcc-ld"`, what rustc does by default on x86_64);
  then the aarch64 full agent needs exactly the default build's libraries plus `libgcc_s.so.1`, and
  still prints `fips: true`.
- `libgcc_s.so.1` stays, on both architectures: Rust's std unwinds through it on `*-linux-gnu`
  (the binary binds `_Unwind_Resume`, `_Unwind_Backtrace` and twelve more `_Unwind_*` symbols to
  it), while the default build gets an unwinder from zig, linked in. It is in `libgcc-s1`, which
  Debian/Ubuntu's `libc6` depends on, so every glibc system has it. Removing it would need a
  statically linked unwinder (`-Z` flags, nightly only).
- Checked on every release (`build.yml`, "Check the FIPS binaries need no library the default
  build does not"): each `<asset>-fips` is compared with `<asset>` built in the same job, and any
  `NEEDED` entry of the FIPS binary that the default one lacks, other than `libgcc_s.so.1`, fails
  the build. On the v3.24.1 assets it fails `it-ai-linux-arm64-fips` (`libEGL.so.1 librt.so.1
  libwayland-server.so.0`) and `it-ai-linux-arm64-headless-fips` (`libm.so.6 librt.so.1`).
- From 3.24.2 the FIPS full agent also ships as a `.deb`: `it-ai-linux-fips.deb` and
  `it-ai-linux-arm64-fips.deb`, package `it-ai-fips`, signed (`.sig`, `.mldsa65.sig`), attested and
  in `SHA256SUMS` like the default `.deb` (neither `.deb` has an SBOM; the binary inside has one,
  `it-ai-linux[-arm64]-fips.cdx.json`). Its `Depends` come from the binary's `NEEDED` list
  (`libc6, libgbm1, libgcc-s1, libpipewire-0.3-0, libwayland-client0, libxcb1`), so
  `apt install ./it-ai-linux-arm64-fips.deb` pulls in the capture libraries. It installs
  `/usr/bin/it-ai`, like the default package, and so `Conflicts`/`Replaces`/`Provides` `it-ai`:
  apt removes one package when the other is installed. There is no headless `.deb`.
- Measured on CI (ubuntu:20.04, glibc 2.31): `it-ai-linux[-arm64]-headless-fips`, `itai-*-fips` and
  `it-ai-mcp-*-fips` start and print `fips: true`. The full agent cannot start on Ubuntu 20.04,
  FIPS or not: 20.04 has no `libpipewire-0.3` (only 0.2); on ubuntu:22.04 with its capture
  libraries installed it prints `fips: true`.
- Checked on every release (`build.yml`, "Check the FIPS binaries start in FIPS mode"): each binary
  prints `fips: true` from `--version`, has no `NEEDED` AWS-LC library, and its newest `GLIBC_`
  symbol is at most 2.31 (measured: 2.28 on both architectures).
- A release is published only after every build, signature, SBOM and checksum job succeeded; until
  then it is a draft. v3.24.0, published by the old per-job uploads without Linux assets, is marked
  pre-release and has no FIPS binaries.
