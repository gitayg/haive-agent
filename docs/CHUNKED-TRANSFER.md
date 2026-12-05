# Chunked file transfer (agent/MCP 3.21.0, hub 3.38.0)

`push_file` sends a file to a device in parts. The hub passes each part on as it
arrives and keeps only a small window of parts, so:

- a transfer takes about as long as the slower of the two legs, not their sum;
- no single request is larger than one part, so there is no file size limit;
- the hub never holds the whole file (each part is deleted once the device has it);
- a dropped connection resends only the parts the device has not confirmed;
- on the same LAN the parts go straight to the device and never touch the hub.

Older agents and hubs keep working: the MCP falls back to the stage-and-pull path.

## LAN-direct token (fixed in 3.21.0 / 3.38.0)

LAN-direct had never worked for a device enrolled from the dashboard. The hub derived the
per-device token it hands controllers (`/m/direct`) from its global `RELAY_TOKEN`; the agent
derives it from the credential it started with (a personal `htok_` enrollment token or its
device secret). The two matched only for a device enrolled with the shared token, so every
direct call got 401 and quietly fell back to the relay. Agents from 3.21.0 send
`"direct": {"token": "<64 hex>", "port": N}` in their authenticated relay hello; the hub keeps it
out of the device row (listings never show it) and `/m/direct` answers with it and that port.
Older agents get the old derived token on port 8765.

## Numbers

| name | value |
|---|---|
| part size (MCP default) | 16 MiB |
| part size (max accepted) | 32 MiB |
| part body limit (hub and agent) | part_size + 1 MiB (zstd worst case) |
| hub window per transfer | 8 parts held on disk |
| hub disk cap, all transfers | 1 GiB |
| hub idle expiry | 1 hour without a part, ack or status call |
| hub upload back-pressure | wait up to 25 s for window space, then 429 |
| agent long-poll on a missing part | hub holds 20 s, then 204 |
| MCP upload concurrency | 6 via hub, 4 via LAN |
| agent pull concurrency | 4 |
| no-progress timeout (MCP, agent) | 3 min (MCP), 10 min (agent) |

## Identifiers

- `xfer`: `xf_` + 32 lowercase hex. Minted by the hub on `open`, or by the MCP for a
  LAN transfer. The same id is used for every leg and for resume.
- `k`: the pull key, 32 lowercase hex, minted by the hub, given only to the agent.
  It authorizes the agent's GET and ack calls on `/relay/xfer/...`. Compare in
  constant time.
- Part `i` is 0-based. Part `i` covers bytes `[i*part_size, min(size,(i+1)*part_size))`.
  `parts = ceil(size / part_size)`; a 0-byte file has `parts = 0` and completes at
  `xfer-start`.
- `sha256`: lowercase hex. The whole-file sha256 is the integrity check. Each part
  also carries the sha256 of its **decoded** bytes.
- Encoding: `identity` or `zstd` (one zstd frame of the whole part). Pure-Rust
  `ruzstd` 0.9.1 on both ends (`ruzstd::encoding::compress_to_vec(.., CompressionLevel::Fastest)`,
  `ruzstd::decoding::StreamingDecoder`). The hub never decodes.

## Agent endpoints (haive-agent `crates/agent`)

All three are privileged paths, exactly like `/fetch-file`: the same token gate on a
relayed call, and on the LAN a hub-signed capability. `crates/cap` `op_for` maps
`xfer-start` and `xfer-part` to op `upload` (arg `""`) and `xfer-status` to op
`download` (arg `""`).

### `POST /xfer-start`

```json
{"xfer":"xf_…","name":"a.zip","dir":"","size":123,"part_size":16777216,"parts":1,
 "sha256":"…","pull":{"base":"https://hub/relay/xfer/xf_…","key":"…","parallel":4}}
```

`pull` is present on the hub route and absent on the LAN route.

- Destination: resolved exactly as `/fetch-file` resolves it (the same sandbox
  `resolve_path`, `dest_dir_ready`, basename-only filename).
- Writes into `<dest>.itai-part` (set to `size`) with a state file
  `<dest>.itai-xfer` (JSON: xfer, size, part_size, parts, sha256, have bitmap),
  written atomically (temp + rename) after every part.
- Idempotent and resumable: if the state file exists for the same `xfer` and
  `sha256`, keep its `have` set. A `pull` on a later call (LAN transfer switching
  to the hub) starts pullers without losing parts already written.
- Answer: `{"ok":true,"xfer":"…","dest":"…","have":[0,3,…]}`.
- With `pull`: start `parallel` puller threads. Each takes the next index not had
  and not in flight, `GET {base}/{i}?k={key}`:
  - `200`: headers `X-Part-Sha256`, `X-Part-Encoding`; decode, check the decoded
    length equals the part's expected length and the sha256 matches, write at
    offset `i*part_size`, mark had, persist state, then `POST {base}/{i}/ack?k={key}`.
  - `204`: not uploaded yet; retry at once (the hub already waited).
  - `410` / `404`: transfer cancelled or expired; stop and record the error.
  - network error: retry with backoff (1 s doubling to 15 s).
  - Give up after 10 minutes without any part landing.

### `PUT /xfer-part?xfer=&i=&sha256=&enc=identity|zstd`

The LAN route's part upload: the raw body is the (possibly zstd) part. Same checks
and write as a pulled part. Body limit `part_size + 1 MiB`. Unknown `xfer` → 404.
Already had → `{"ok":true,"dup":true}`. Answer `{"ok":true,"have_count":N}`.

### `GET /xfer-status?xfer=`

`{"ok":true,"done":bool,"success":bool,"bytes":N,"parts":N,"have_count":N,
  "missing":[first ≤64 indices],"path":"…","error":""}`; `bytes` = sum of had parts'
lengths. Unknown xfer → `{"ok":false,"error":"unknown transfer"}`.

### Completion

When every part is had: stream-hash `<dest>.itai-part`. Match → rename over `dest`
(as `/fetch-file` replaces an existing file), delete the state file,
`done:true, success:true`. Mismatch → delete both files, `done:true,
success:false, error:"sha256 mismatch"`.

### Windows firewall rule (`persistence.rs`)

`--install` (elevated) adds, idempotently (delete by name, then add):

```
netsh advfirewall firewall add rule name="IT-AI LAN direct" dir=in action=allow
  protocol=TCP localport=<agent port> remoteip=localsubnet profile=domain,private
```

Port-scoped, not program-scoped: the installed exe name changes on every update.
`profile=domain,private` keeps it off public Wi-Fi. Uninstall deletes the rule. If
the agent is not elevated, log one line and carry on (the hub route still works).

## Hub endpoints (RemoteScreen `crates/hub`)

`/m/…` (MCP) and `/x/…` (dashboard), behind the same owner/`may_control`/autonomy
gate as `push-file` (autonomy kind `upload`, Tier::Change, with the same receipt
binding as the `push_file` tool).

### `POST /m/xfer/open?target=&name=&dir=&size=&parts=&part_size=&sha256=[&xfer=]`

- With `xfer=` naming a live transfer of this owner and sha256: resume, answer
  as below with the current state (no new device call unless the device
  reports it lost the transfer).
- Otherwise validate (`part_size` ≤ 32 MiB, `parts == ceil(size/part_size)`), mint
  `xfer` (or adopt the caller's `xfer=` if not live: the LAN-to-hub switch) and `k`,
  and call the device `POST /xfer-start` with
  `pull.base = <HUB_PUBLIC_URL or http://ip:port>/relay/xfer/<xfer>`.
- Device answers 404 (agent too old) → `{"ok":false,"legacy":true,"error":"device agent too old for chunked transfer"}`.
- Answer `{"ok":true,"xfer":"…","window":8,"part_size":N,"have":[…device…],"held":[…hub…]}`.

### `PUT /m/xfer/<xfer>/part/<i>?sha256=&enc=`

Stream the body to `data/xfer/<xfer>/<i>` (64 KB buffer, never a whole-body Vec).
Content-Length above the limit → reject before reading. Part already acked → `200
{"ok":true,"dup":true}` without storing. Window full or disk cap reached → wait up
to 25 s for an ack, then `429 {"ok":false,"retry":true}`. Answer `{"ok":true}`.

### `GET /relay/xfer/<xfer>/<i>?k=` (agent; the key is the only auth)

Held → stream the file with `Content-Length`, `X-Part-Sha256`, `X-Part-Encoding`.
Not uploaded yet → long-poll 20 s, then `204`. Unknown, cancelled or expired → `410`.

### `POST /relay/xfer/<xfer>/<i>/ack?k=`

Delete the part file, record it acked, wake any upload waiting on the window.

### `GET /m/xfer/<xfer>/status`

`{"ok":true,"parts":N,"held":[…],"acked_count":N,"device":{…agent /xfer-status…}}`.

Hub 3.38.1 moved the device's part pulls from `/files/xfer/` to `/relay/xfer/`, so the SSO bypass
every relay hub already has for `/relay` covers them; they are still authenticated only by the pull
key, never by the device token. The agent pulls from whatever `pull.base` the hub sends.

### `POST /m/xfer/<xfer>/cancel`

Delete the transfer's directory; later agent calls get `410`.

## MCP (`push_file`, haive-agent `crates/mcp`, `crates/direct`)

1. Stat the file, hash it in one streaming pass, never read it whole into memory
   (RAM ≤ concurrency × part_size × 2).
2. LAN first: if the device's route is direct, mint `xfer` locally, `xfer-start`
   without `pull` and `xfer-part` each part, direct only (no relay fallback for
   parts). Any direct failure switches to step 3 with the same `xfer`.
3. Hub: `open` (with `xfer=` when switching or resuming); `legacy:true` or a 404
   from an older hub → the existing stage-and-pull path. Upload the parts the
   device does not have and the hub does not hold; `429` → retry; a network error
   → back off, re-`open` with `xfer=` to learn the current state, continue.
4. `compress` arg `auto` (default) | `off`: compress a part with zstd only if it
   shrinks by ≥10%; if the first part does not, stop trying.
5. Wait for the device's `xfer-status` `done`. No fixed overall timeout; fail after
   3 minutes without progress.
6. Report bytes, saved path, route (`lan` or `hub`), duration, MB/s, and compression
   ratio when used.
