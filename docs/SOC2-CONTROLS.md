# SOC 2 controls: what IT-AI provides and the evidence for each

This maps the AICPA Trust Services Criteria that IT-AI helps with to the setting that turns the
control on and the evidence a customer exports for an auditor. It does not make anyone SOC 2
compliant: the customer owns the scope, their policies, access reviews, the hosting of the hub and
evidence collection. Design detail is in [PQ-CHANNEL.md](PQ-CHANNEL.md) sections 6, 7 and 9.

| Criterion | Control in IT-AI | Setting | Evidence |
|---|---|---|---|
| CC6.1 logical access | Per-person MCP tokens, scoped to tiers and devices, expiring; one ML-DSA-65 capability per operation, bound to device, action and the argument's SHA-256 | Hub dashboard → Tokens; policy.json `tiers`, `token_tiers` | Token list (`GET /x/tokens`), capability log on the hub |
| CC6.1 privileged access | Privileged operations need a named approver's signed decision, checked on the device (strict) | `e2e: "strict"`, `approvers` | `gov-approvals.json` on the hub (metadata), device audit records with `approval_id` |
| CC6.2 / CC6.3 provisioning and removal | Device enrollment codes, controller and approver keys; revocation of tokens and devices; approvers set in the signed policy | Dashboard → Devices, Tokens, Policy | Signed policy versions (`GET /m/gov/policy`), token and device lists |
| CC6.6 / CC6.7 transmission | TLS 1.3 with hybrid post-quantum key exchange; HC1 to the hub; E2E1 controller ↔ device (ML-KEM-768 + P-256, AES-256-GCM) | `require: "hc1"` / `e2e: "strict"` | Device hello (`e2e_key`, `gov_strict`), hub refusal logs for plaintext calls |
| CC6.8 malicious software | Device-side deny-list and safe-command allowlist; signed agent releases (ML-DSA-65 + Ed25519) | `deny_patterns`, `deny_actions`, `safe_commands` | Policy body, `conformance.json` test results, release signatures |
| CC7.2 monitoring | Signed, hash-chained device audit for every operation and every refused plaintext request; hub alerts on a bad signature, a gap or a restarted chain | `audit_key` (strict) | `itai audit export <device> --decrypt`, hub alerts |
| CC7.3 / CC7.4 incident response | Records are sealed to the org audit key, so an investigation reads command, status and output hash without trusting the hub | `itai audit keygen` (custodian) | Decrypted export |
| CC8.1 change management | Privileged changes need a recorded, signed human approval; a policy change on a strict device needs an approver's countersignature | `approvers`; `itai policy sign` | Policy versions with `cosigs`, approval records |
| Integrity of evidence | ML-DSA-65 signatures on policy, approval requests, decisions and audit records; SHA-384 chain | Strict mode | `itai audit export` verification output |
| Key management | Keys generated locally (`itai approvals keygen`, `itai audit keygen`), files 0600; hub key pinned by devices; FIPS build uses the AWS-LC FIPS module | — | Key ceremony log (customer), [FIPS-MODE.md](FIPS-MODE.md) |

## Audit key ceremony (recommended)

1. On an offline machine, `itai audit keygen` writes `~/.it-ai/audit-mlkem.key` (0600) and prints the
   public key.
2. Make two offline copies of the key file (for example, two encrypted USB drives in separate
   safes). Record who holds each in the custodian log.
3. Set the public key on the hub: dashboard → Policy → Audit key, or
   `POST /x/policy {"audit_key": "…"}`.
4. Devices start sealing records to it with the next policy version. Records sealed earlier stay
   readable only with the key they were sealed to.

## Approvers

Each approver runs `itai approvals keygen --name <name>` on their own machine and gives the admin the
two public keys it prints. Keep at least two approvers, so that a policy change can still be
countersigned if one is unavailable. Removing an approver is itself a policy change and needs a
countersignature from an approver the devices already trust.

## Not covered

- What the hub can see in the default `hub-readable` mode: everything (PQ-CHANNEL.md section 7).
- The dashboard's live screen, camera and shell have no end-to-end form (browsers); on a strict
  device they are refused. Controllers' screenshots, files, commands, background jobs and
  `itai shell` (approved once per shell, each typed line audited) and `itai screen` /
  `itai camera` (snapshots; summed up in the audit every 30 s) are end to end.
- Hosting (AppCrane, Caddy, the host OS), backups and the customer's own access reviews.
