# Post-quantum channels: hub channel and end-to-end (contract, draft 2026-12-06)

Decided by the owner on 2026-12-06:

1. **Hub legs:** agent → hub, MCP → hub and `itai` → hub get post-quantum *authentication*, not only
   a post-quantum key exchange, through an inner channel to the hub process ("HC1"), because the
   hub's public certificate is classical (Let's Encrypt, terminated by AppCrane's Caddy) and no
   public CA issues ML-DSA certificates.
2. **Controller ↔ device:** end-to-end ("E2E1"). The hub routes but cannot read.
3. **Governance under end-to-end is a per-org policy.** `hub-readable` (the default): the hub reads
   commands and governs, audits and files approvals as today, over HC1. `strict`: everything is
   end-to-end; the device enforces the hub-signed policy, approvals are reviewed with a FIPS-built
   client, and audit records are sealed to the org's audit key.
4. **FIPS-ready and SOC 2-ready.** Every algorithm below is FIPS-approved and comes from the AWS-LC
   FIPS module in the FIPS build (docs/FIPS-MODE.md). SOC 2 is an attestation of an organisation's
   controls, not a property of software: what IT-AI provides is the controls and the evidence
   (section 9).

Parts 1–3 of docs/PQ-SIGNATURES.md (ML-DSA-65 update signatures, capability tokens, LAN
certificates) are unchanged and are used here.

## 1. Algorithms

| Purpose | Default build | FIPS build |
|---|---|---|
| Key encapsulation | ML-KEM-768 (FIPS 203) | ML-KEM-768 |
| Hybrid ECDH beside it | X25519 | P-256 (SP 800-56A) |
| Combiner / KDF | HKDF-SHA-384, ML-KEM secret first (SP 800-56C rev 2) | same |
| Signatures | ML-DSA-65 (FIPS 204), pure, empty context | same |
| AEAD | AES-256-GCM (SP 800-38D), 96-bit nonce | same |
| Hash | SHA-384 for transcripts, SHA-256 for content digests | same |
| Randomness | `aws_lc_rs::rand::SystemRandom` | same (module DRBG) |

Suite ids: `hc1-x25519mlkem768-aes256gcm-sha384` (default), `hc1-p256mlkem768-aes256gcm-sha384`
(FIPS). A FIPS client offers only the P-256 suite; the hub (default or FIPS build) accepts both, and a
FIPS hub accepts only the P-256 suite. No ChaCha20, no X25519 alone in FIPS. The hybrid means
a break of either ML-KEM or the ECDH alone does not expose the session.

Key schedule (both channels):

```
ikm      = ss_mlkem || ss_ecdh                        (ML-KEM first)
th       = SHA-384(transcript)                         (all handshake fields, canonical CBOR)
prk      = HKDF-Extract(salt = th, ikm)
k_c2s    = HKDF-Expand(prk, "itai/<chan>/c2s key", 32)
k_s2c    = HKDF-Expand(prk, "itai/<chan>/s2c key", 32)
iv_c2s   = HKDF-Expand(prk, "itai/<chan>/c2s iv", 12)    nonce = iv XOR counter (big-endian, 64-bit)
iv_s2c   = HKDF-Expand(prk, "itai/<chan>/s2c iv", 12)
```

`<chan>` is `hc1`, `e2e1` or `apr1`/`audit1` (sealing to a static key).

AES-256-GCM is driven through AWS-LC's TLS 1.3 record construction (`TlsRecordSealingKey` /
`TlsRecordOpeningKey`, `TlsProtocolId::TLS13`): the module itself enforces nonce = IV XOR a strictly
increasing counter. Measured 2026-12-06 in the FIPS build: GCM with caller-supplied nonces
(`LessSafeKey`) does **not** move the module's service indicator (not an approved service under
SP 800-38D 8.2); the TLS 1.3 construction does, for seal and open. So counters start at 0 and
increase by one per message in each direction, with no gaps. Counters start at 0 per direction and never repeat; a message whose
counter is not the next expected one is refused (replay, reorder). A session rekeys (new handshake)
after 2^24 messages or 24 h, whichever comes first, far below the AES-GCM limits. The AEAD
associated data is `chan || session_id || direction || counter || header` (section 3 header).

## 2. Keys

| Key | Holder | Created | Published as |
|---|---|---|---|
| Hub identity, ML-DSA-65 | hub data dir (0600) | exists (capability key, PQ-SIGNATURES part 2) | `/m/pq` and `/relay/pq`: public key + fingerprint |
| Device identity, ML-DSA-65 | agent, `~/.it-ai` (0600; DPAPI on Windows as the relay credential is) | at enrollment, or first start after updating | sent at `/relay/hello`; the hub stores it and returns a hub-signed binding `{relay_id, key, created}` |
| Controller identity, ML-DSA-65 | `it-ai-mcp`, `itai` (`~/.it-ai/controller.key`) | first run | registered against the MCP token (`/m/pq/register`) |
| Org audit key, ML-KEM-768 | org's auditors, offline (strict only) | `itai audit keygen` | public half in the signed policy |
| Approver keys, ML-DSA-65 + ML-KEM-768 | each approver's `itai` | `itai approver init` | public halves in the signed policy, added by an admin |

Fingerprint = first 16 bytes of SHA-256 of the raw public key, hex, grouped by 4.

**Pinning.** A client trusts the hub key it pins, never one a TLS connection hands it:
- agent: the enrollment one-liner carries the hub fingerprint (`HIVE_HUB_KEY=…`); an agent enrolled
  before this change pins the key it fetches on its first HC1 handshake after updating (TOFU, logged
  and shown in the dashboard's device view so an admin can compare).
- MCP / `itai`: `HIVE_HUB_KEY` / `--hub-key`, shown beside every MCP token in the dashboard; TOFU
  with a warning when unset; a changed key is refused (`hub key changed: was …, now …`).
- devices, by the controller: first use (TOFU) per device into `~/.it-ai/known_devices`, checked
  against the hub-signed binding; a changed key is refused until `itai device trust <name>`. In
  `strict` this matters: it is what stops a malicious hub from substituting a device key.

**Rotation and revocation.** Hub key: the new key is announced signed by the old one for 30 days
before use. Device key: re-enrollment or `itai device rotate`; the hub keeps a signed history.
Controller key: revoking its MCP token revokes it. Lost org audit key: records sealed to it are
unrecoverable by design — the key ceremony (section 9) requires two offline copies.

## 3. HC1 — client ↔ hub

Carried inside the existing TLS (which still gives the hybrid key exchange on the outer hop), so it
needs no change to AppCrane or Caddy, and it also covers the Caddy → hub hop inside the host.
Shipped in agent 3.27.1 and hub 3.45.0 (`crates/hc1` here, `crates/hub/src/hc1.rs` in the hub).

Handshake, `POST /m/pq/v1/hello` (unauthenticated; 240 a minute per caller, then 429). JSON, binary
fields in hex:

```
client → hub: {v:1, suite, kem_pk, ecdh_pk, nonce(32), kind}          kind: agent | mcp | cli
hub → client: {sid(16), kem_ct, ecdh_pk, nonce(32), hub_key, sig}
transcript  = len-prefixed("itai/hc1/v1", suite, kem_pk, ecdh_pk_c, nonce_c, kind,
                           sid, kem_ct, ecdh_pk_h, nonce_h, hub_key)
sig         = ML-DSA-65(hub, "itai/hc1/hello" || SHA-384(transcript))
```

The hub's key is its capability ML-DSA-65 key (`HUB_DATA/cap-mldsa.key`), also served at `GET
/m/pq` and `/relay/pq`. The client checks the key's fingerprint against its pin **before** it
trusts anything else, then the signature, then derives keys (section 1). The hub keeps each
session in memory (at most 20 000, 24 h each, oldest evicted); a lost session gives `401
pq-session` and the client re-handshakes once (the request had not run).

Every later request is `POST /m/pq/v1/call`, header `X-IT-AI-PQ: <sid>`, body `u64 counter (BE) ||
sealed`. The plaintext is `u32 meta length || meta JSON || body`, meta `{method, path, headers}`
on the way in and `{status, headers}` on the way out; AAD `req` / `resp`. One request at a time
per session; a client keeps a pool of up to 16. The hub opens it and replays it, in memory, into
the same handler the plaintext request reaches, with the outer caller's address and the proxy's
`X-Forwarded-For`, so auth, the gate, tiers and the audit see exactly what they saw before. Only
`/m/`, `/relay/`, `/xfer/` and `/files/` are reachable this way; `X-Forwarded-*`, `X-Real-IP`,
`X-AppCrane-*` and `Cookie` headers inside the channel are dropped. Requests up to 110 MiB,
responses up to 128 MiB. The URL, the `mtok` query parameter, the relay credential and every
body are inside the channel: Caddy and its logs see only `/m/pq/v1/call` and sizes.

Clients put a loopback forwarder (`127.0.0.1:<random port>/hc1-<random>`) in front of the hub
and use its URL where they used the hub's, so no caller changed. The agent moves its relay
credential's base onto it (every `/relay/*` call, the long-poll included) and moves part-pull URLs
(`/relay/xfer/…`) onto it too. Agent update downloads (`/bin`) stay outside HC1: they are public,
and the binary is checked against its ML-DSA-65 update signatures before it is installed.

**Pinning.** `HIVE_HUB_KEY=<fingerprint>` fixes the key; otherwise the first key seen is pinned
in `hub-keys.json` (`~/.it-ai/` for the MCP and `itai`, the agent's own `.it-ai/` for the
agent). A different key is refused (`hub key changed`).

**Enforcement.** `HIVE_PQ` per client: `prefer` (the default: HC1 when the hub has it, plain
HTTPS only for a hub whose hello answer is not HC1 (401, 403, 404, 405, a redirect, a page that is
not JSON) and that has **no** pin, so a pinned hub that "loses" HC1 is refused as a downgrade),
`require` (refuse plain), `off`. 429 and 5xx are transient, never a reason to fall back. JSON that
fails the hello's checks is refused outright. A hub that cannot be
reached at startup still gets the forwarder, so a network blip is never a downgrade. The MCP and
`itai` exit on a refusal; the agent stays up, refuses every call, and logs why until it is fixed.
Still to come: the hub's policy `"hc1": "require"`, refusing plaintext `/m` and `/relay` calls
from clients new enough to speak HC1, with a dashboard list of devices still on old agents.

## 4. E2E1 — controller ↔ device

Authorised by the hub, readable only by the two ends. Shipped in agent 3.28.0 and hub 3.47.0
(protocol: `crates/hc1/src/e2e.rs`; device: `crates/agent/src/e2edev.rs`; controller:
`crates/direct/src/e2e.rs`; hub: `crates/hub/src/hc1/e2e.rs`).

**Keys.** The device makes an ML-DSA-65 key on first start (`.it-ai/device-mldsa.key`, 0600) and
announces it in every hello (`e2e_key`). The hub lists it in `/m/agents` with `e2e_binding` =
ML-DSA(hub, `"itai/e2e1/binding"` || len-prefixed(relay_id, key)). A controller checks the binding
against the hub key (`/m/pq`, inside HC1) and pins the device key on first use in
`~/.it-ai/known-devices.json`; a changed key is refused until its line is removed. The controller's
own key is `~/.it-ai/controller-mldsa.key` (0600), made on first use.

Open, `POST /m/e2e/open?target=relay://…` (inside HC1 on the controller's leg):

```
controller: {v:1, suite, relay_id, ctl_key, kem_pk, ecdh_pk, nonce,
             sig_c = ML-DSA(controller, "itai/e2e1/open" || SHA-384(T1))}
            T1 = len-prefixed("itai/e2e1/v1", suite, relay_id, ctl_key, kem_pk, ecdh_pk_c, nonce_c)
hub:        the /m preamble's token, owner and tier checks, then adds
            cap = {v:1, relay_id, ctl_fp, kem_pk_sha256, exp: +10 min, mode},
            cap_sig = ML-DSA(hub, "itai/e2e1/cap" || cap); relays it to the device's /e2e/v1/open
device:     checks cap_sig against the hub key it holds, every cap field, and sig_c; answers
            {sid, kem_ct, ecdh_pk, nonce, cap, cap_sig,
             sig_d = ML-DSA(device, "itai/e2e1/accept" || SHA-384(T1 fields, cap, cap_sig, sid,
                                                              kem_ct, ecdh_pk_d, nonce_d, device_key))}
controller: checks sig_d against the pinned device key; keys per section 1 with chan "e2e1".
```

Each operation is then `POST /m/e2e/call?target=…&sid=…` with HC1's framing (counter || sealed
`{m, p, h} + body`), relayed by the hub to the device's `/e2e/v1/call` as an opaque blob. The
device keeps a session an hour (at most 256); an unknown or failed one answers `401 e2e-session`
and the controller opens a new one once.

**What is inside.** Exactly LAN-direct's request: the agent's own path, query and body, with the
hub's per-operation capability (`/m/capability`) in its header. The device runs it through the
same handler as a LAN request, from a non-loopback address (TEST-NET-1), so the capability gate
applies; the session stands in for the LAN token. Only the agent's privileged endpoints are
reachable, and not the endless streams (`/stream`, `/camstream`) or the channel itself. So in
`hub-readable` the hub still decides what runs (it sees the operation and its argument when it
mints the capability: the command line, the path) but never the output, file bytes or screens.
An operation the hub will not grant a capability for (one that needs a human's approval) goes
through the relay, where the approval is filed, as on the LAN.

**Routing.** A controller uses LAN-direct when it can, else E2E1 for a device that has it, else
the relay. `HIVE_E2E`: `prefer` (default), `require` (no relay fallback: an operation with no
end-to-end form, or a device without E2E1, is an error), `off`.

The interactive shell (agent 3.31.0) is ordinary E2E1 requests: `/shell/open`, then long-polled
`/shell/read?sid=…&from=N` (`X-Shell-Ended: 1` once the shell exited and was read out), `/shell/input`,
`/shell/resize`, `/shell/close`. `itai shell` marks them private: LAN-direct or E2E1, never the relay.

`itai camera` and, on an agent before 3.76.0, `itai screen` (agent 3.32.0) are the same: the device's
JPEG snapshots (`/frame`, `/camera`) one request each, shown in a page `itai` serves on 127.0.0.1, so
the hub carries every frame sealed. On a strict device the first frame is an audit record and the rest
are summed up every 30 s (outcome `viewed`).

`itai screen` with agent 3.76.0 and hub 4.0.0 is the live screen: `/screen`, `/input`, `/sas` and
`/clipboard` inside E2E1, under a lease the hub signs for (docs/SCREEN-PROTOCOL.md, "End to end, from
itai"). The hub sees that there is a live screen, when, and how much is sent; not the screen, nor what
is typed or pasted.

Still to come: the same sealed messages straight to the LAN listener, and the controller-key
registration against MCP tokens.

## 5. Governance: `hub-readable` (default)

As today: the controller sends commands to the hub over HC1, the hub classifies, enforces,
audits and files approvals in the web dashboard. E2E1 is **not** used for commands. (A later option,
out of scope here, could seal only content such as file bytes and screen frames.)

## 6. Governance: `strict` (agent 3.29.0, hub 3.48.0)

Code: `crates/gov` (shared rules: signed policy, classifier, approvals, audit), `crates/agent/src/gov.rs`
(the device), `crates/direct/src/gov.rs` and `crates/cli/src/gov.rs` (controllers, `itai`), hub
`crates/hub/src/gov.rs`.

**Turning it on.** An approver runs `itai approvals keygen --name <name>` (ML-DSA-65 + ML-KEM-768 keys
in `~/.it-ai`, 0600) and the org's audit custodian `itai audit keygen` (ML-KEM-768). An admin sets
them on the hub: `POST /x/policy {"e2e":"strict","approvers":[…],"audit_key":"…"}` (or the
dashboard's Policy tab). Strict needs at least one approver.

**The signed policy.** The hub builds it from policy.json and signs the exact bytes of its body:

```
body: {v:1, org, version, e2e: "strict"|"hub-readable", tiers, safe_commands, deny_actions,
       deny_patterns, approvers: [{name, sig_key, kem_key}], audit_key, issued}
sig    = ML-DSA(hub, "itai/gov1/policy" || body)
cosigs = [{approver, ML-DSA(approver, "itai/gov1/policy-cosign" || body)}]
```

The version goes up whenever any field changes. Devices fetch it (`GET /relay/gov/policy`, over HC1
when the relay uses it) at start, every five minutes, and when an E2E1 session's capability says
`mode: strict`; they keep the newest accepted one in `.it-ai/gov-policy.json` and never take a lower
version. **Once a device holds a strict policy, a new version must also be countersigned by an
approver the held policy names** (`itai policy show`, `itai policy sign`): the hub alone, or anyone
holding its key, cannot lower a tier, swap an approver or the audit key, or leave strict mode. The
first strict policy a device sees is taken on the hub's signature (trust on first use, like the
hub's key itself). From hub 3.49.0 / agent 3.30.0 the per-token tier overrides (`token_tiers`)
are in the body too, and the session capability names the MCP token it was opened for (`token`),
so a device applies that token's tier before the global one, as the hub does. Device-token modes
(`devicetok.rs`) are not: the hub still applies them before it grants anything.
Hub 3.48.1 adds a pilot: `strict_devices` (relay ids) limits strict governance to those devices;
the others get 404 from `/relay/gov/policy` and E2E1 sessions to them open as `hub-readable`.

**On the device (a strict policy held).**
- Every privileged endpoint answers **only end to end**: through the hub relay or LAN-direct it is
  refused with 403 (and audited), so neither the hub nor a hub-minted capability alone runs
  anything. This includes the dashboard's own actions, the live screen and camera streams and the
  interactive shell: browsers have no end-to-end form (no FIPS-validated ML-KEM there), and
  controllers (`itai`, the MCP) use none of those. Controllers' screenshots, camera snapshots, file
  operations, commands and (from agent 3.30.0 / hub 3.49.0) background jobs (`job_start`,
  `job_logs`, `job_list`, `job_stop`, with their own capabilities `job_start`, `logs`, `job_stop`)
  all have one, and (agent 3.31.0 / hub 3.50.0) so does `itai shell`: its `/shell/open` is a
  privileged request an approver approves once; the shell's other requests run, with no further
  approval, only for the controller key that opened it (else 403, audited `refused-not-owner`);
  each line typed is an audit record (`shell-input`, the line in the sealed half), and its close
  one (`shell-closed`). Reads and resizes are not recorded.
- Each E2E1 request is classified on the device from the policy, in the hub's order: the deny-list,
  the policy's override for the action, the safe-command allowlist for a free-form command, the
  action's default. `conformance.json` (in `crates/gov` and in the hub) holds cases both sides'
  test suites run, so the two classifiers cannot drift apart unnoticed.
- `read` / `change` run. `blocked` is refused. `privileged` answers **428** with an approval request:
  the metadata `{v, id, device, actor, ctl_fp, op, created, expires (1 h), policy_version,
  request_hash}` signed by the device ("itai/gov1/apr-request"), and the detail `{method, path,
  detail, body_sha256, reason}` sealed (section 1, channel `apr1`, AAD = the metadata) to each
  approver's ML-KEM key. `request_hash` (SHA-384) binds the id, device, controller key, action, method,
  path with query and SHA-256 of the body.
- The controller files it (`POST /m/gov/approvals`), remembers it in `~/.it-ai/gov-pending.json`
  under the exact request, and waits up to `--wait`. An approver runs `itai approvals list | show
  <id> | approve <id> | deny <id>`: `show` checks the device's signature against the device key the
  controller pins (section 4) and opens the sealed detail; `approve` signs `{v, id, request_hash,
  decision, approver, time}` ("itai/gov1/decision"). Running the same command again sends it with
  `X-IT-AI-Approval` (the device-signed metadata plus the decision): the device checks its own
  signature, recomputes the hash from the request in hand, checks the approver against the policy it
  holds, and runs it **once** (used ids are kept until they expire).
- The hub cannot open a request or make a decision a device takes. The web dashboard shows the
  metadata and the `itai` command to run (no FIPS-validated ML-KEM in browsers).
- **The hub is not sent the command at all.** For a device that says it enforces strict mode
  (`gov_strict` in its hello), the controller asks for the per-operation capability with
  `arg_sha256` only (the capability binds the argument's SHA-256 anyway, and the device applies the
  deny-list), and never falls back to the relay for an operation with an end-to-end form. The hub's
  own approval step is skipped for such a device: the device decides.

**Audit records.** For every E2E1 request under a strict policy, and every plaintext request it
refused:

```
plain  (hub-visible): {v, seq, prev_hash, ts, device, actor, ctl_fp, op, tier, outcome,
                       approval_id, policy_version, sealed_hash}
sealed (to the audit key, channel aud1, AAD = device || seq):
                      {method, path, detail, status, exit_code, output_sha256, bytes_in, bytes_out}
sig = ML-DSA(device, "itai/gov1/audit" || plain)        sealed_hash = SHA-384(sealed)
prev_hash = SHA-384(the previous record's plain)          (the first: "genesis")
```

Outcomes: `ran`, `blocked`, `approval-required`, `approval-refused`, `approval-reused`,
`refused-the hub relay`, `refused-LAN-direct`. The device keeps them in `.it-ai/gov-audit.jsonl` and
sends them (`POST /relay/gov/audit`); the hub checks every signature against the device's key, the
numbering and the chain, stores them append-only (`gov-audit/<relay id>.jsonl`), and alerts on a bad
record, a gap or a restarted chain (a reinstall: the old chain is kept beside the new one).
`itai audit export <device> [--decrypt] [--key FILE]` checks the whole chain against the device key
the controller pins, and with the audit key opens the sealed halves.

**Not done yet.** A metadata alert per `change` operation (the records carry them; the hub does not
raise an alert for each), end-to-end live streams and shell for browsers, key rotation (section 2),
and the policy version in the capability (devices refresh on a strict session instead).

**Fixed in hub 3.49.0.** A controller on HC1 (the default) asks the hub for its key at `/m/pq`
through its channel, to check device bindings; before 3.49.0 the hub answered that only outside the
channel, so such a controller never used E2E1 and took the relay. Device tokens may read and list
the strict approvals on their own device (`/m/gov/approvals[/get]`), so a controller holding one can
wait for a decision. After an agent restart, the hub hands requests only to the device's newest
long-poll (3.48.1), so the first one no longer waits out the dead process's poll.

## 7. What the hub can and cannot see

| | hub-readable | strict |
|---|---|---|
| Who, which device, when, op class, outcome, sizes | yes | yes |
| Command lines, file names, arguments | yes | no: only their SHA-256 (capability) and sealed detail |
| File contents, screen, camera, output | over E2E1: no; relay: yes | no |
| Approve in the web dashboard | yes | no (metadata only; approve with `itai`) |
| Change what a device enforces | yes | only with an approver's countersignature |

## 8. FIPS

Section 1 is the whole algorithm list; in the FIPS build every operation is in the AWS-LC FIPS module
(the service-indicator tests in `crates/crypto` cover ML-KEM-768 encap/decap, P-256 ECDH, HKDF,
AES-256-GCM and ML-DSA-65, as they do for ML-DSA-65 verify today). Unchanged gaps, listed in the
README: WireGuard (VPN exit) is not FIPS; browsers are outside the module. In `strict`, nothing a
browser does is cryptographically trusted.

## 9. SOC 2: controls IT-AI provides (Trust Services Criteria)

- **CC6.1 logical access:** scoped, expiring MCP tokens; ML-DSA capabilities per operation; device,
  controller and approver keys; revocation.
- **CC6.6 / CC6.7 transmission:** TLS 1.3 with hybrid PQ key exchange outside, HC1 and E2E1 inside.
- **CC7.2 monitoring:** metadata audit for every operation in both modes, alerts on `change`, on chain
  gaps and on bad signatures.
- **CC8.1 change management:** privileged ops need a recorded, signed human approval.
- **Integrity of evidence:** signed, hash-chained device audit records; signed policy versions.
- **Key management:** documented generation, storage, rotation, revocation (section 2); org audit
  key ceremony: generated offline with `itai audit keygen`, two offline copies, custodian log.

What the customer still owns: their SOC 2 scope, policies, access reviews, the hosting of the hub
(AppCrane/Caddy and the host), and evidence collection. `docs/SOC2-CONTROLS.md` maps each
criterion to the setting and the evidence export.

## Facts confirmed (2026-12-06, phase 1, `crates/crypto/src/pq.rs`)

- aws-lc-rs 1.19.0 has ML-KEM-768 (`kem::ML_KEM_768`), ML-DSA-65 signing
  (`PqdsaKeyPair`, `to_pkcs8v1`) and the TLS 1.3 AEAD in its stable API: no `unstable` feature.
- A `DecapsulationKey` loaded from raw bytes cannot produce its encapsulation key, so a stored
  ML-KEM key keeps both halves (decapsulation key, then the 1184-byte public key) and is checked
  on load by an encapsulate/decapsulate round trip.
- FIPS build (`--features fips`, AWS-LC FIPS 4.2.0): the service indicator moves for ML-KEM-768 +
  P-256 key generation, encapsulation, decapsulation + ECDH, HKDF-SHA-384, AES-256-GCM (TLS 1.3
  construction) seal and open, and ML-DSA-65 sign (test `the_fips_module_approves_each_channel_operation`).

## Facts confirmed (2026-12-06, phase 2, HC1)

- End to end on loopback (hub 3.45.0 and agent 3.27.1 builds, a logging TCP tap between them
  and the hub): enrollment, the relay long-poll, `itai list`/`exec`/`put`/`get` (3 MB and 30 MB,
  sha256 equal) and the MCP's `push_file` of 30 MB "via hub" (the device pulling every part)
  put only `POST /m/pq/v1/hello` and `POST /m/pq/v1/call` on the wire.
- The endpoints live under `/m/` because AppCrane's proxy passes only known prefixes to the hub:
  on the sandbox, `POST /pq/v1/hello` got AppCrane's own `401 {"error":{"code":"INVALID_TOKEN"…}}`
  while `/m/…` and `/relay/…` reached the hub. Agent 3.27.0 used `/pq/v1/…` and treated that 401 as
  "unreachable"; do not use 3.27.0.
- Live, 2026-12-06: sandbox hub 3.45.0 serves `GET /m/pq` (fingerprint `bbe0:98f6:…:0857`); barak's
  agent auto-updated to 3.27.1 within two minutes, pinned that same fingerprint, and its relay runs
  through the forwarder. Exec and a 24 MB `push_file` (the device pulling each part over HC1)
  worked, sha256 equal.
- Credentials must travel inside the channel. A token that a proxy adds to the outer request
  (`Authorization: Bearer`) is not seen by the inner request, so a controller that relies on one
  gets 401s through HC1; such a setup must run with `HIVE_PQ=off` (or carry the token itself).
- E2E1 on loopback (hub 3.47.0, agent 3.28.0 builds, HC1 off on every leg so a tap could read
  the hub's traffic byte for byte, LAN listener off): `itai exec` of `cat secret.txt`, `itai put`
  and `itai get` of 1.8 MB went through `/m/e2e/open` and `/m/e2e/call`; the command's output and
  the file's bytes never appeared on the wire, the command line only in `/m/capability`. A
  changed device key was refused; `HIVE_E2E=off` used the relay.
- An agent whose pinned key differs from the hub's refuses (`hub key changed`) and never
  reaches the relay; an older hub (hello answers 404) falls back to plain only with no pin.
- `cargo check -p it-ai-agent --features fips` builds the channel on the FIPS module.

## Facts confirmed (2026-12-07, phase 4, strict)

- Locally (hub 3.48.0, agent 3.29.0, `itai`, relay only): `uname -s` (change) ran end to end;
  `mkdir …` (privileged) was held with a sealed request that `itai approvals show` opened, ran once
  after `approve`, asked again on the next run, and stopped at `deny`; a plain `/m/exec` through the
  relay was refused by the device; `rm -rf …` was blocked by the device's own deny-list.
- The hub's capability log shows `sha256:…` for every strict operation; no command text in
  `gov-approvals.json`, `gov-state.json` or `gov-audit/`.
- A policy change (version 2) was refused by a device holding version 1 until `itai policy sign`.
- `itai audit export --decrypt` verified 11 records and opened them with the audit key; with one
  record removed and another altered on the hub, it reports the break.
- Both classifiers pass the same `conformance.json` (29 command lines, 6 deny cases, the defaults).

## 10. Phases

1. **Primitives** — agent repo done 2026-12-06 (`crates/crypto/src/pq.rs`); hub repo next, with
   cross-repo test vectors (`crates/crypto` in both repos): hybrid KEM (both suites), key
   schedule, sealed messages with counters, ML-DSA-65 sign, `apr1` sealing to a KEM key; FIPS
   service-indicator tests for each.
2. **HC1** in the hub, agent relay, `crates/direct` (MCP, `itai`): `prefer` done 2026-12-06
   (agent 3.27.1, hub 3.45.0); the hub-side `require` policy next.
3. **Device identity keys + E2E1** for request/response ops: done 2026-12-06 (agent 3.28.0, hub
   3.47.0); the hub-side `require` policy for HC1 shipped in hub 3.46.0.
4. **strict:** signed policy, shared classifier with conformance vectors, sealed approvals with
   `itai approvals`, sealed hash-chained audit with `itai audit export`: done 2026-12-07 (agent
   3.29.0, hub 3.48.0), with `docs/SOC2-CONTROLS.md` and the dashboard's governance panel.
5. **Streams** (screen, camera) as sealed frames over E2E1 (the shell, job logs and snapshot
   viewers are done: agent 3.31.0 / 3.30.0 / 3.32.0), key rotation, a per-`change` alert.

Each phase ships as its own release pair (agent + hub), compatible both ways with the previous one.
