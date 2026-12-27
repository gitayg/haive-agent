# SBOM + VEX

Every release publishes, for each binary, a **CycloneDX 1.5 SBOM** (`<asset>.cdx.json`)
listing exactly the crates that binary resolves — one per target × feature set (default,
`-headless`, `-fips`, `-headless-fips`). This supports EU CRA / NIST SSDF supply-chain
requirements and ENISA's "maintain SBOMs and VEX" guidance for AI-threat defence.

## VEX — which advisories actually matter

A SBOM lists components; a **VEX** (Vulnerability Exploitability eXchange) document says,
for a known advisory against one of those components, whether the shipped product is
actually exploitable. We carry a VEX statement for every advisory we cannot currently
fix — the same set recorded in [`deny.toml`](../deny.toml), but as structured,
machine-readable, **signed** `analysis` the downstream consumer can act on.

- Source of truth: [`security/vex.json`](../security/vex.json). Each statement has an
  advisory `id`, the affected component + versions, a CycloneDX `state`
  (`not_affected`), a `justification` (e.g. `code_not_present`, `requires_environment`),
  a `response`, and a human `detail`.
- `scripts/merge_vex.py out/*.cdx.json` merges each statement into every SBOM **that
  actually contains the affected component and version** — so a `-headless` SBOM without
  `xcap`/`quick-xml` carries no quick-xml statement, and a *fixed* version of a crate is
  never flagged.
- CI (`scripts/merge_vex.py --check`, run in the `deny` job alongside `cargo deny`)
  fails the build if `security/vex.json` and `deny.toml` disagree, so the signed SBOM's
  exploitability claims can never drift from the dependency policy. `--selftest` exercises
  the merge logic.

To add or drop an advisory: change `deny.toml` **and** `security/vex.json` together; CI
enforces that they match.

## Signatures

SBOMs are signed exactly like the binaries: a detached **ed25519** signature
(`<asset>.cdx.json.sig`) and a detached **ML-DSA-65 / FIPS 204** signature
(`<asset>.cdx.json.mldsa65.sig`), against the keys pinned in
`crates/agent/src/updatesig.rs`. `SHA256SUMS` also covers every SBOM and signature.

Verify a downloaded SBOM:

```sh
# ed25519 (classical)
openssl pkeyutl -verify -pubin -inkey update_pub.pem -rawin \
  -in it-ai-linux.cdx.json -sigfile it-ai-linux.cdx.json.sig

# ML-DSA-65 (post-quantum; needs OpenSSL 3.5+)
openssl pkeyutl -verify -pubin -inkey update_pub_mldsa65.pem -rawin \
  -in it-ai-linux.cdx.json -sigfile it-ai-linux.cdx.json.mldsa65.sig
```

The public keys are the ones in `updatesig.rs` (`UPDATE_KEYS`); see
[`PQ-SIGNATURES.md`](PQ-SIGNATURES.md) for the signing pipeline and key rotation.
