# IT-AI — endpoint agent

Endpoint client for **IT-AI** — a self-hosted, LAN-first + reverse-tunnel
remote-administration hub. This repo holds the three pieces that run **on your machines** (the
hub itself is separate and private):

| Binary | Crate | What it is |
|---|---|---|
| `IT-AI` (`it-ai`) | `crates/agent` | the endpoint agent — connects out to a hub over an HTTPS relay tunnel, serves screen/input/shell/camera/telemetry |
| `it-ai-mcp` | `crates/mcp` | an MCP server your coding agent (Claude Code, etc.) talks to, to drive the fleet |
| `itai` | `crates/cli` | a small command-line client for the hub |

The source here is **published for audit under the MoorAI Source Review License** (review-only — not open source), and built in public CI. Nothing phones home to a hardcoded host:
the hub URL and any token are runtime parameters (`--relay <url>` with `--relay-token htok_…`
or `HIVE_RELAY_TOKEN` for the agent, `HAIVE_HUB` for the MCP and CLI) — there are no embedded
endpoints or secrets.

## Why this is public

So you (and your tools) don't have to trust an opaque binary. A coding agent *should* refuse to
download and run an unknown executable — here the source is auditable, and every released binary
carries **signed build provenance** (see below) tying it to the exact commit + workflow that
produced it.

## Install

Downloads are anonymous from the GitHub Release. Pick the asset for your OS/arch:
`it-ai-linux` · `it-ai-linux-arm64` · `it-ai-macos` · `it-ai-windows.exe`
(same suffixes for `it-ai-mcp-*` and `itai-*`). For a Linux server with no display, the agent also
comes as `it-ai-linux-headless` · `it-ai-linux-arm64-headless` (see
[Headless Linux servers](#headless-linux-servers-3190)). The FIPS build has its own `-fips` assets,
including `it-ai-linux-fips.deb` · `it-ai-linux-arm64-fips.deb` (see [FIPS build](#fips-build)).

**macOS (Apple Silicon):**
```sh
curl -fsSL -o ~/.it-ai/it-ai-mcp https://github.com/gitayg/haive-agent/releases/latest/download/it-ai-mcp-macos && chmod +x ~/.it-ai/it-ai-mcp
```
**Linux x86-64 / arm64:** swap the asset name (`it-ai-mcp-linux` or `it-ai-mcp-linux-arm64`).

Register the MCP with Claude Code (fill in your own hub + token + owner):
```sh
claude mcp add-json itai '{
  "command": "'"$HOME"'/.it-ai/it-ai-mcp",
  "env": {
    "HAIVE_HUB": "https://your-hub.example.com",
    "HIVE_MCP_TOKEN": "<your-mcp-token>",
    "HIVE_OWNER": "<your-owner-id>"
  }
}'
```
`/mcp` → approve once. The agent then calls the tools and downloads nothing at runtime.

**`itai` CLI on macOS / Linux, one command** (from a checkout of this repo):
```sh
export HAIVE_HUB=https://your-hub.example.com
export HIVE_MCP_TOKEN=...          # from your secret manager; the script never prompts for it
sh scripts/setup-itai.sh
```
`scripts/setup-itai.sh` fails before downloading anything if `HAIVE_HUB` or `HIVE_MCP_TOKEN` is
unset, and warns when `HAIVE_HUB` is not `https://` (localhost excepted). It picks the asset for
the machine (`itai-linux`, `itai-linux-arm64`, or `itai-macos` on Apple Silicon, including a shell
under Rosetta; Intel macOS and Windows are refused), downloads it with the release `SHA256SUMS`,
and refuses to install on a missing, malformed or mismatched checksum. It installs `itai` into
`$INSTALL_DIR`, notes when that directory is not on `PATH`, then runs `itai list` as a read-only
connectivity check with any `mtok=` value in its output replaced by `REDACTED`. The token is read
from the environment only: never put on a command line, printed, or written to disk.

| Variable | Default | |
|---|---|---|
| `HAIVE_HUB` | *(required)* | hub URL |
| `HIVE_MCP_TOKEN` | *(required)* | token for the hub's `/m` API |
| `HIVE_OWNER` | *(unset)* | owner id, when the hub serves several users |
| `ITAI_VERSION` | latest | release tag to install, with or without the leading `v` |
| `INSTALL_DIR` | `$HOME/.local/bin` | install directory |
| `ITAI_BASE_URL` | `https://github.com/gitayg/haive-agent/releases` | releases base URL |

## Enroll a device

The hub dashboard's *Register a device* panel shows the exact command. Its shape:
```sh
HIVE_RELAY_TOKEN=htok_… ./it-ai --relay https://your-hub.example.com --name <device> --persist
```
`--relay-token htok_…` works too, but the environment variable keeps the token off the command
line. `--persist` adds a per-user autostart entry; `--install` (run as root/admin) installs a boot
service instead (on Windows from 3.50.0; before, a task that ran at sign-in).

**Run with nothing to enroll with, the agent asks (3.25.0).** Downloaded from the dashboard's
*Download the agent* link and double-clicked (or started with `--relay <url>` and no token, and
no credential saved for that hub), the agent asks for the hub address and the enrollment token
instead of printing usage: in the terminal (on Windows, the console a double-click opens), or in
a dialog for the macOS app opened from Finder. Pasting the whole install command into either
prompt works too: the agent takes the `--relay` address and the `htok_…` out of it. It then runs
itself again with the token in `HIVE_RELAY_TOKEN` (never argv) and, when no mode was given,
`--persist --background`, the dashboard's recommended install. A start with no terminal and no
dialog (a service, a pipe) still fails as before, and an enrolled device, a LAN start, a
self-update restart and the detached child never ask (`crates/agent/src/enrollprompt.rs`).

**LAN mode** (`./it-ai <hub-ip>:<port> --id <hub-id>`, what the hub's `/install.sh` starts) registers
over the LAN instead of through the relay. From hub 3.24.0 that registration needs a token too:
agent 3.13.1+ sends `--relay-token` / `HIVE_RELAY_TOKEN` as `/register?tok=`, and the device is
listed for that token's owner. Without one the hub answers 401 and the agent logs
`hub refused /register`. Unlike relay mode, LAN mode gets no device secret: the token stays in use,
so prefer `HIVE_RELAY_TOKEN` over the flag (a `--persist` entry keeps its arguments).

**A standalone agent needs a password on the LAN.** An agent started without `--relay` (LAN mode,
or no hub at all) used to answer every LAN request when no password was set. Now, started without
`--relay` and without a password (`--password`, the positional password, or `SCREEN_PW`; an empty
value counts as none), it generates one on its first start: 192 bits from the agent's random number
generator, 32 URL-safe characters. It saves it in `~/.it-ai/lan-password`
(`%USERPROFILE%\.it-ai\lan-password` on Windows), mode 0600 in a 0700 directory on macOS and Linux
and with the profile's ACL on Windows, as `relay.cred`. It prints it once, on that first start:
```
   lan password: <32 characters>
   (generated once and saved in /home/me/.it-ai/lan-password — LAN clients send it as the HTTP Basic password, …)
```
Later starts reuse it and print nothing; read the file to see it again, or delete it to get a new
one at the next start. With `--background` it is printed in the terminal that started the agent.
Otherwise it goes to the agent's stdout, which for a launchd or autostart start is
`~/.it-ai/agent.log` (0600). `SCREEN_PW` still overrides it. LAN clients send it as HTTP Basic auth
with any user name: a browser on the viewer page asks for it, or `curl -u admin:<password>`.
(`itai --password` sends it only on its LAN-direct leg, which it uses for relay-enrolled devices;
it reaches a standalone agent through the hub.) Requests from 127.0.0.1 to a standalone agent
still need no password, as before. **The hub does not send it:** it dials a LAN-mode device at
`http(s)://<ip>:<port>` with no credentials, so every hub-proxied call to a standalone agent
(MCP tools, `itai`, the dashboard) now gets 401. Enroll hub-managed devices with `--relay`.
A relay-enrolled agent is not affected: it generates no password, and its LAN listener still
needs its per-device token (or `SCREEN_PW` when one is set).

**Without `SCREEN_SHARE`, a standalone agent's files stop at home.** `/download`, `/list`, `/stat`,
`/hash`, `/upload`, `/fetch-file` and `/xfer-start` reach only the user's home folder (the agent's
home, where its `.it-ai` is). A relative or `~/` path is taken from home. An absolute path is
accepted only if it resolves inside home, links followed (a link out of home is refused). `..` is
refused. Outside home, `/list`, `/stat` and `/hash` answer 403, `/download` 404 `not a file`,
`/upload` 400 `target dir not found`, and `/fetch-file` / `/xfer-start` 400 `bad destination`. With
`SCREEN_SHARE` set, nothing changed: the share is the root and absolute paths are refused. A
relay-enrolled agent without `SCREEN_SHARE` also keeps the old behaviour: any path except `..`.
This limits the file endpoints only: `/exec` (on unless `SCREEN_EXEC=0`) still runs commands as
the agent's user.

From agent 3.7.0, with hub 3.16.0 or later:
- **The enrollment token is used only to enroll.** On its first hello the agent asks the hub for
  its own credential, a device secret (`hdev_…`), logs `relay: device credential issued`, and
  uses that secret for every relay call from then on. The enrollment token is dropped.
- **Where it lives:** `~/.it-ai/relay.cred` (`%USERPROFILE%\.it-ai\relay.cred` on Windows), mode
  0600 in a 0700 directory; on Windows it inherits the profile's ACL. It is tied to the hub URL,
  and a file written for another hub is ignored. For `--install` on macOS and Linux the file goes
  in the home directory of the service user from the passwd entry (`/var/root`, `/root`), not the
  `HOME` of the `sudo` that ran it, and that `HOME` is pinned in the LaunchDaemon plist / systemd
  unit.
- **The token is not kept on any command line.** Autostart and service entries written by
  `--persist`, `--install` or `POST /persist` no longer contain `--relay-token`. Until the device
  has its own secret, the enrollment token is saved in `relay.cred` instead, so the entry still
  enrolls after a reboot. `--background` and the restart after a self-update pass the token to the
  new process in `HIVE_RELAY_TOKEN`, not in its arguments.
- **At startup** the agent uses the device secret in `relay.cred` if there is one for this hub;
  otherwise `--relay-token`, then `HIVE_RELAY_TOKEN`, then an enrollment token saved in
  `relay.cred`. With none of these it exits with `relay mode requires an enrollment token`.
- **Existing installs keep working.** An entry written by an older agent still carries
  `--relay-token`; the agent enrolls with it and gets its own secret on the first hello. Against a
  hub older than 3.16.0 the agent simply stays on the enrollment token.
- **Existing installs clean themselves up (agent 3.8.2+).** At every start, once the agent holds a
  device secret for this hub, it removes `--relay-token` from its own old entry: the `.desktop`
  autostart and the `it-ai.service` unit on Linux, the `com.itai.agent` LaunchAgent and LaunchDaemon
  on macOS, the `IT-AI` Run value and the `IT-AI` scheduled task on Windows. So the first start on
  3.8.2, which is usually the restart after the self-update, takes the token off the command line.
  - **It rewrites an entry only if the rewritten entry will find the same `relay.cred`.** The
    agent works out the HOME the entry runs with from the entry itself and compares that
    `relay.cred` with the file it loaded its secret from. An old systemd unit has no HOME, so it
    looks in `/.it-ai`. When the secret is elsewhere, the agent pins `Environment=HOME=` in the
    unit, or `EnvironmentVariables/HOME` in a plist, but only for a root service when the agent
    is root, and only to a directory that root (or the agent's own user) alone can change, checked
    from `/` down, symlinks included. That is the service account's passwd home when the
    secret is there, otherwise the directory that holds it. A root service is never pointed at a
    directory a user could plant a credential, certificate or job in. No credential is ever moved
    or copied. A `.desktop` entry, a Run value and a scheduled task cannot pin HOME, so they are
    rewritten only when they already find the file. A task is changed only when it runs as this
    user with no stored password (`InteractiveToken`). Every other case is left as it is, with a
    log line saying why.
  - **It only rewrites a file nobody else can change.** It never follows a symlink: the entry's
    directory is opened once, and the entry is read, checked and replaced through that
    directory with `O_NOFOLLOW`, `O_EXCL` and `renameat`. The file and its directory must belong to
    the agent's own user, every directory above them to that user or root, and none of them may
    be writable by others, as with ssh's `StrictModes`. So a root agent never rewrites a
    file in a directory a user can change. An entry that fails these checks is left as it is,
    with a log line.
  - **Group-write is allowed only in the user's private group (agent 3.8.3+).** Debian and Ubuntu
    give each user a group of their own and umask 002, so a desktop user's `~/.config/autostart`
    is 0775 and `it-ai.desktop` 0664, both `user:user`. 3.8.2 refused any group-writable file or
    directory, so on most Ubuntu desktops the clean-up never ran and the token stayed in the file.
    Group-write on a path owned by the agent's user now counts as safe only when every one of
    these is proven, and the log line names the first that is not:
    - the path's gid is the user's primary gid, and the group's name is the user's name;
    - the group lists no supplementary members. No other passwd entry has that gid as its
      primary group or among its groups at login (`getgrouplist`, which is how login computes
      them). Since 3.9.1 this also catches a group that only an nss-systemd membership
      (`/etc/userdb/<user>:<group>.membership`) or an `initgroups:` source grants. Measured on
      Debian 12: there `getent group` shows no member, but `id` shows the group;
    - `/etc/nsswitch.conf` provably takes users and groups only from this machine, where all of
      them can be listed, so "no other user has this group" can be checked. The file must exist
      and be readable. **Since 3.9.1 it is read the way glibc reads it, or refused.** That covers
      both glibc 2.33+ and the 2.31/2.32 parser, each case measured on glibc 2.31 and 2.36:
      - The file must be ASCII with no NUL, and must end in a newline (glibc 2.33+ skips a last
        line without one).
      - A `#` after `passwd:`, `group:`, `initgroups:` or `gshadow:` is refused. glibc 2.33+ has
        no comments: it reads `passwd: files # ldap` as the sources `files`, `#` and `ldap`.
        3.9.0 dropped the `# ldap`.
      - Database names are case-sensitive to glibc, so `PASSWD:` is not a `passwd:` line.
        3.9.0 took it for one, and a case variant of these names is now refused.
      - The name must be followed directly by `:`, and there may be no `[...]` action item.
      - It needs exactly one `passwd:` and one `group:` line, and at most one `initgroups:` and
        `gshadow:` line (3.9.0 ignored those two).
      - Their sources may only be `files` and `systemd`. `passwd:` and `group:` may also use
        `compat` when there is no `passwd_compat:`/`group_compat:` line and `/etc/passwd`
        (`/etc/group`) has no `+`/`-` NIS entry.

      Any other source (`sss`, `ldap`, `winbind`, `nis`, `cache`, an unknown or differently-cased
      name), a missing or duplicated line, or an unreadable file means the group is not proven
      private, and the entry is left alone. So does an existing nscd socket
      (`/var/run/nscd/socket`), since glibc then asks nscd's cache first. With `systemd` listed
      (Ubuntu's and Debian's default), two more conditions apply. The gid must be 1–60000,
      because nss-systemd's users that `getpwent` does not list (synthesized root/nobody,
      foreign-range users) have ids outside that range. And no `SYSTEMD_NSS_*`,
      `SYSTEMD_BYPASS_USERDB` or `SYSTEMD_ONLY_USERDB` variable may be set in the agent's
      environment. A vendor file such as openSUSE's `/usr/etc/nsswitch.conf` is not read:
      without `/etc/nsswitch.conf` the rule never applies, and neither does it on macOS, which
      has none.

    This is the rule Debian patches into OpenSSH's `StrictModes`
    (`debian/patches/user-group-modes.patch`, "Allow harmless group-writability", Debian bug
    #314347), made stricter. Debian also accepts the owner listed as the group's only member, and
    it trusts NSS enumeration from any source. World-writable is always refused, so is group-write
    in any shared group, and root-owned paths never get the exception (no group-write at all). The
    same rule applies to the HOME a root service would be pinned to, which must still be root's own.
  - **It never starts, stops or loads anything.** Files are replaced atomically and keep their
    mode and owner. A unit is followed by `systemctl daemon-reload` only. A plist takes effect at
    its next load. The task is changed in place with `schtasks /Change /TN IT-AI /TR …` and no `/RU`, `/RP` or
    `/RL`, so its principal and run level are not part of the change.
  - It logs one `autostart:` line per entry it rewrites or leaves, and nothing once the entries
    are clean. Each hello reports `autostart_token: true|false`: whether any of the agent's own
    entries still carries the token. A hub that does not know the field ignores it.
  - `scripts/entryclean-e2e.sh` checks this in Docker against old `.desktop` and unit entries,
    and starts each rewritten entry to confirm it finds the device secret. It also checks that a
    root agent leaves a user-owned entry and a symlinked unit alone, and never pins a unit's HOME
    to a user-owned directory. Since 3.8.3 it also strips a 0664 entry in a 0775 directory of a
    user whose private group has no members, and leaves the same entry alone in a shared group
    (another member, or another user's primary group), when the group is not named for the user,
    when nsswitch.conf takes users from `sss`, has a `PASSWD:` line or a `# ldap` after `passwd:`,
    when an nss-systemd membership drop-in gives another user the group at login (in an image
    with libnss-systemd), and when it is world-writable. It also checks that a
    root agent never follows an `agent.log` or `~/.it-ai` symlink another user planted.
- **After a revoke.** When the hub refuses the device secret, the agent logs
  `relay: device credential rejected — re-enroll this device` and retries every 60 s; it never
  exits. If an enrollment token was passed on this start (flag or `HIVE_RELAY_TOKEN`), it
  re-enrolls with it at once. Otherwise re-run the enrollment command (`--persist` or
  `--install` with a current `--relay-token`): a token given on the command line replaces the
  stored credential, and the next hello issues a fresh secret. A self-update restart and
  `POST /persist` never do this — they keep a working secret even though they carry the
  original start's arguments.

From agent 3.12.0, **a hub that answers with a redirect is not a hub that answered.** Before
3.12.0 a hello answered with `307`/`308` counted as connected, so when the hub's address moved
the agent kept logging `relay: connected` while no check-in or reply reached the hub. Now, on
every `/relay/*` call (hello, poll, body, reply, config, cap-key, hub cert, analysis, AI relay):
- **A `307`/`308` is followed only to `https` on the same host or a subdomain of it**, on the
  same port or 443, at most 3 hops, re-sending the same method and body. For example
  `https://crane.glick.run/x` → `https://haivecontrol-sandbox.crane.glick.run/x` is followed;
  `evil.com`, `crane.glick.run.evil.com`, `notcrane.glick.run`, another port and any `http://`
  target are not. The relay token is in the query string and the redirect keeps it, which is
  why the target must be inside the host the token was given to. The agent logs
  `relay: hub moved — 308 from … to …; following it for this run, update --relay to the new
  address`, and after the first call that lands it sends every later call straight to the new
  address. It does **not** rewrite `relay.cred` or the autostart entry: both keep the `--relay`
  address, so the device secret is still found on the next start. Update `--relay` (re-run the
  enrollment command with the new URL) to make the move permanent.
- **Any other redirect is a failure.** A `301`/`302`/`303` on a POST, a target outside the
  host, a reply body that was streamed and cannot be re-sent, or a fourth hop: the call fails,
  the agent never logs `connected`, and it logs
  `relay: hub answered 308 redirect for POST https://host/path to https://other/path — check-ins
  are NOT reaching the hub (not followed: …); update --relay to the new address`. URLs in these
  lines never include the query string (it carries the token). The line is logged on the first
  occurrence and on any change, then at most once every 10 minutes while it persists.

From agent 3.15.0, **large request bodies are fetched, not inlined.** The agent's hello carries
`"relay_body": 1`. For such an agent the hub (3.29.0+) sends a request body over 1 MiB (an
`upload_file` chunk, for example) as `"bf":1,"bl":<length>` in the poll response instead of
base64 in `b`. The agent then calls `GET /relay/body?id=…&tok=…&req=<request id>` (through the same
redirect rules as every other `/relay/*` call) and streams the bytes straight into the endpoint
the request is for, with `Content-Length: <length>` and the request's `Content-Type`; it never
holds the whole body in memory. If that fetch fails, the hub answers other than `200`, its
`Content-Length` differs from `bl`, or the stream ends early, the request is answered `502`
`relay body fetch failed: <reason>` (for example `hub answered 404` or
`short body: got 70000 of 200000 bytes`). A body cut off mid-stream never completes the call, and
`/upload` refuses a body shorter than its `Content-Length` (`upload body truncated: got … of …
bytes`) instead of saving a truncated file. Requests without `bf`, and every request from an
older agent or to an older hub, still carry the body inline as before.

From agent 3.20.0, **one poll can carry several requests, and replies reuse one connection.**
- The agent polls `GET /relay/poll?id=…&tok=…&batch=1`. A hub that batches answers a JSON array of
  every request it has queued, oldest first (never an empty array; `204` still means nothing). The
  agent handles each element exactly like a single request: its own thread, its own
  `POST /relay/reply`. A hub that does not batch ignores `batch=1` and answers one JSON object, which
  works as before. Before 3.20.0 each poll carried one request, so k requests queued at once took
  about k round trips to the hub before the last one started.
- Before 3.20.0 every `POST /relay/reply` opened a new TCP+TLS connection: ureq keeps one idle
  connection per host, and the long-poll's connection, returned to the pool each time a poll ended,
  evicted the one the previous reply had used. Each reply paid two extra round trips. The agent now
  keeps two idle connections per hub host: the poll's, and one that replies and the 10 s hello
  share. Consecutive replies use that one connection; a burst of concurrent replies still opens a
  connection for each reply beyond the first.
- On a local test hub with a 65 ms round trip, 20 sequential `/exec echo` requests took a median
  243 ms each and opened 20 connections with 3.19.0, and 88 ms over one connection with 3.20.0.
  Six requests queued at once took a median 512 ms with 3.19.0, and 248 ms with 3.20.0 against a
  hub that batches (489 ms against one that does not).

From agent 3.15.0, when the agent cannot reach its own loopback endpoint for a relayed request,
the `502` reply says only why (`relay self-call failed: Connection Failed: …`). Before 3.15.0 it
carried the full loopback URL, including `dtok=`, the agent's direct token, to the hub.

## Verify what you downloaded

**Complete releases only (3.24.1).** A tag's release stays a draft while CI builds, signs and
checksums it, and is published (and made latest) only after every one of those jobs has succeeded,
so `releases/latest/download/...` never points at a release missing a platform, its signatures or
`SHA256SUMS`. Before 3.24.1 each job published as it finished: v3.24.0 went out without its Linux
binaries, signatures and `SHA256SUMS` and is marked pre-release. IT-AI.app (`IT-AI.dmg`,
`IT-AI-macos.zip`) is still built on Codemagic after the release is published and arrives some
minutes later.

**Integrity** — every release ships a `SHA256SUMS`:
```sh
curl -fsSL -O https://github.com/gitayg/haive-agent/releases/latest/download/SHA256SUMS
shasum -a 256 it-ai-mcp-macos    # compare against the matching line
```
**Provenance** — each binary has a Sigstore-signed attestation:
```sh
gh attestation verify it-ai-mcp-macos --repo gitayg/haive-agent
```
**SBOM** — each binary has a CycloneDX 1.5 SBOM, `<asset>.cdx.json` (e.g. `it-ai-linux.cdx.json`,
`it-ai-linux-fips.cdx.json`), generated by `cargo-cyclonedx` 0.5.10 from the lockfile for that
asset's target and features. It lists every crate the build resolves, including ones not linked
into that binary (the FIPS SBOMs list `aws-lc-sys`, which rustls's `aws_lc_rs` feature always pulls
in, beside `aws-lc-fips-sys`, which is the one linked).

## Updates

An enrolled agent keeps itself on the build its hub serves. Every two minutes it fetches the hub's
small `/bin/SHA256SUMS` and compares the published hash for its platform with its own executable;
only when they differ does it download the binary, check its signatures against the pinned keys
(ed25519, and from 3.24.0 also ML-DSA-65: see Signature algorithms), and replace itself. A hub that publishes no checksum file gets the older behaviour (download
and compare bytes). A hub can also push an update (`POST /update`); if the pushed binary is
byte-identical to the one running, the agent answers "already running this build" instead of
reinstalling and restarting. The checksum file is not signed — a hub lying about it can only
delay an update, never install one, because every installed binary must carry a valid signature.

From agent 3.7.1 only one update runs at a time. A pushed `POST /update` that arrives while the
two-minute check is installing (or the other way round) answers `409 an update is already in
progress` and the check skips that cycle. Each update writes its own temp file, and the agent
refuses to install a 0-byte binary or one whose size on disk does not match what it downloaded.
It stays on the current version instead. Before 3.7.1 the two updaters shared one temp file and
could install an empty binary, which left the device dead until it was reinstalled by hand.

On macOS, an agent started by launchd (`--persist` LaunchAgent or `--install` LaunchDaemon) now
writes stdout and stderr to `~/.it-ai/agent.log`. For the LaunchDaemon that is the service account's
home, `/var/root/.it-ai/agent.log`. A `--background` agent already logged there. The installer
creates the file as 0600 in a 0700 directory. At startup the agent empties it in place if it has passed 1 MB.
Re-run `--persist` or `--install` to add logging to an existing install.

On Windows, from agent 3.8.2, the agent that a self-update starts appends its stdout and stderr to
the same `%USERPROFILE%\.it-ai\agent.log` as a `--background` start, with the same 0600 file and
1 MB cap. Before 3.8.2 that output went nowhere, so after an update the log stopped at the old
version. On macOS and Linux an update `exec`s the new binary, which keeps the old process's stdout
and stderr. A test checks this.

On Linux and macOS, from agent 3.8.3, an agent started without a terminal points its own stdout and
stderr at `~/.it-ai/agent.log` (0600, appending, the same 1 MB cap) at startup. This is the Linux
desktop autostart: the `.desktop` entry's `Exec=` has no `--background`, so the agent used to write
wherever the session sent its output, and `agent.log` stopped at the last `--background` start
(measured on Ubuntu 26.04 GNOME: the log stopped at 3.3.1 while the agent ran 3.8.2). It applies
when stdout is a pipe, a socket, `/dev/null` or closed. It does not apply when stdout is a terminal,
or a regular file: launchd's `StandardOutPath` is already `agent.log`, so a launchd agent is not
redirected a second time, and neither is a `--background` child or a `> file`. A systemd service
keeps logging to the journal (`journalctl -u it-ai`): the agent stays on it when `$JOURNAL_STREAM`
names the device and inode of its own stdout or stderr, as systemd.exec(5) says to check, and
`$SYSTEMD_EXEC_PID`, when set, is the agent's own pid. A variable merely inherited from a service
further up the tree (a desktop session started by systemd) does not count. A Linux autostart agent
therefore logs to `~/.it-ai/agent.log` of the user it runs as. The unix restart after an update
`exec`s with the same descriptors, so it keeps logging there too.

On Linux and macOS the agent never opens its log through a link (3.8.3). `~/.it-ai` is opened
`O_DIRECTORY|O_NOFOLLOW` and must be a directory of the agent's own user. `agent.log` is opened
relative to it with `O_NOFOLLOW` and must be a regular file of that user with one link. A mode an
older agent left loose is tightened through those descriptors (0700 and 0600), and the 1 MB trim
truncates that descriptor, never a path. Otherwise the agent does not log there and says why on
stderr. This covers the `--background` relaunch, the trim at every start and the redirect above. So
a root agent whose `~/.it-ai/agent.log`, or `~/.it-ai`, another user turned into a link never
appends to, chmods or truncates the file it points at. Windows opens the path as before.

### The macOS app (IT-AI.app)

Installed from `IT-AI.dmg`, the agent runs as `/Applications/IT-AI.app`, signed with a Developer ID and
notarized, so macOS keeps its Screen Recording and Accessibility permissions across updates. Its binary
is never replaced on its own: that would install the unsigned release binary over the signed one,
break the app's signature and lose those permissions. So inside the app the two-minute check does
nothing, and a hub-pushed `POST /update` installs `IT-AI-macos.zip`, published beside the binary it
names, instead. The zip is accepted only if `codesign` says it is `com.itai.agent` signed with a
Developer ID certificate of team DA4PX65QXV (an Apple Development build of the same team fails), and
only if its version is newer than the running one. The whole app is swapped, and put back if the new
one does not start. A standard (non-admin) user can own `/Applications/IT-AI.app` yet cannot create
anything in `/Applications` (`root:admin 775`), so the swap cannot even stage there. From 3.17.0 the app
then updates in place: it stages in `~/.it-ai` (a new owner-only folder for each attempt), downloads and
checks the zip the same way, backs up the current app, and replaces the bundle's contents where it
stands. Each file is written beside its target and renamed over it, so the running executable is never
overwritten, and files the new app does not have are removed. The installed app must pass the same
`codesign` requirement; if it does not, or any step fails, the backup is put back and the current app is
kept. Leftover staging folders are removed when the agent next starts. Only a permission error takes
this path; any other error fails the update as before. The hub pushes `/update` when an agent's version differs from the one it
advertises, so an app is kept current the same way.

From 3.14.1 a Mac agent installed as a bare binary moves into the app on its next update: it fetches
`IT-AI-macos.zip` with the same `codesign` check, puts IT-AI.app in /Applications, points the launchd
entry that runs it (the LaunchAgent or the LaunchDaemon) at the app and restarts as the app. Only an
agent that a launchd entry runs moves, so a `--ttl` support session or a one-off run installs nothing,
and only one that can write /Applications (an administrator, or the root service). Otherwise, or if
any step fails (each is undone), it updates the binary as before. macOS then asks once more for
Screen Recording and Accessibility, for "IT-AI", and keeps them across later updates.

From 3.14.2 installing an autostart on macOS (`--persist`, `--install`, `POST /persist`, and the move
into the app) reloads launchd's `com.itai.agent` job (`launchctl bootout`, then `bootstrap`) instead of
only loading it. `launchctl load` keeps a job that is already loaded, with its old program, so a second
install or the move into the app left launchd restarting the previous binary every 10 s. `--persist` on
macOS then exits, as `--install` does, and launchd runs the agent. Every agent also holds
`~/.it-ai/agent.lock` while it runs: one started by hand replaces the agent already running for that
user, and one started by launchd or systemd while another runs exits at once. Agents change to `/` at
startup, so deleting the folder an install command ran in no longer leaves an agent without a working
directory.

From 3.18.0 an agent that restarts itself in place (a self-update or app relaunch on macOS or Linux,
same pid) releases `agent.lock` just before the exec, and a restarted agent that still finds the lock
held under its own pid waits up to 30 s for its pre-restart image to let go (on macOS an agent running
mDNS discovery is torn down ~10 s after the exec). The LAN listener likewise retries a port that is
still in use, every 250 ms for 30 s and then every 30 s, and logs when it binds; this also covers
Windows, where the updated agent starts while the old process is still exiting. Before, the restarted
agent ran without the lock and without its LAN listener until its next restart.

**Where the agent keeps its data.** Everything it stores (`relay.cred`, its TLS cert/key, the lock,
`agent.log`, jobs, workspaces, schedules, update staging) lives in `<home>/.it-ai`, always an absolute
path (3.18.0). `<home>` is `HOME` (`USERPROFILE` on Windows). An agent started without one (e.g. a
systemd unit with no `User=` or `Environment=HOME=`) uses `/` if `/.it-ai` already exists as its own
directory and holds the relay credential (or no other credential exists) — where earlier agents kept
their data in that case, so such devices keep their identity and nothing is moved — otherwise the
user's home from the OS (`/root` for root; the profile folder on Windows), and only if that lookup
fails `/` (Windows: `%SystemRoot%\System32\config\systemprofile`). To move a legacy device to
`/root/.it-ai`: stop the agent, `mv /.it-ai /root/.it-ai`, add `Environment=HOME=/root` to the unit,
and start it again. A device that first enrolls under 3.18.0 with no HOME keeps its data in
`/root/.it-ai`, which an agent older than 3.18.0 would not find.

## Live screen

From agent 3.13.0 the live view is delta-encoded (`GET /screen`; wire format in
[docs/SCREEN-PROTOCOL.md](docs/SCREEN-PROTOCOL.md)). `/frame` and the MJPEG `/stream` are
unchanged, so older hubs keep working.

- **Only what changed travels.** The screen is diffed in 64-pixel tiles; changed tiles are merged
  into rectangles and sent as JPEGs. An idle desktop sends a few KB per update instead of a full
  frame, and the agent long-polls (up to 1 s) instead of re-sending an unchanged screen.
- **H.264 where the OS has an encoder.** macOS (VideoToolbox) and Windows (Media Foundation's
  software encoder) encode Constrained Baseline H.264 that the browser decodes with WebCodecs.
  No codec is bundled. Linux, or any encoder failure, falls back to tiles for that session.
- **The viewer sets quality.** Each request carries `q` (JPEG quality) and `w` (maximum width);
  the hub's viewer adjusts them from measured round-trip time. The agent reports `enc_ms` and
  `wait_ms` so network time can be told apart from capture time.
- **The pointer is visible.** `/screen` reports the pointer position for the viewer to draw;
  `/frame` (what the `screenshot` tool returns) has a small arrow drawn at the pointer.
- **Windows secure desktop.** When the agent runs as a LocalSystem service in session 0, it starts
  one helper process as SYSTEM inside the console session. The helper follows the input desktop,
  so UAC prompts, the lock screen and the Ctrl+Alt+Del screen can be seen and clicked. Every
  request to the helper is authenticated with a per-launch key (HMAC, replay-checked) — loopback
  alone is never trusted — and the helper exits when the service does or after 10 idle minutes.
  If the helper can't start, screenshots fall back to the one-shot user-session capture.
- **Ctrl+Alt+Del (`POST /sas`).** Windows service only. Windows blocks software-generated
  Ctrl+Alt+Del by default; the agent never changes that policy. An admin can allow it with
  `reg add HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System /v SoftwareSASGeneration /t REG_DWORD /d 1 /f`
  (or Group Policy: *Disable or enable software Secure Attention Sequence* → Services). Until
  then `/sas` answers 409 with that instruction.

## LAN-direct

When a controller and an agent share a network, traffic goes **straight over the LAN** instead of
round-tripping through the cloud hub — screen frames, file transfer, shell, input and exec all ride
the same shortcut, because it is chosen once at the transport layer rather than per feature.

It is automatic. The agent listens on `0.0.0.0:8765` serving the hub-signed leaf cert whose SANs are
its own LAN IPs, so the controller validates it against the hub CA — no self-signed exception. The
controller probes that address and **the probe succeeding is the detection**; any failure (no LAN
route, refused, TLS, timeout) falls back to the relay, so nothing breaks off-LAN.

**LAN certificates are post-quantum between a 3.24.0+ controller, a 3.24.0+ agent and a 3.43.0+ hub.**
The agent asks the hub for a second leaf, ML-DSA-65, signed by the hub's ML-DSA-65 CA
(`POST /relay/cert` with `"alg": "ml-dsa-65"`), and keeps it only if the key that comes back is
ML-DSA-65 (an older hub ignores `alg` and returns ECDSA: the agent then holds the ECDSA chain only).
The controller fetches that CA (`/m/ca-mldsa`), trusts it beside `/m/ca`, and then, and only then,
offers the ALPN id `itai-pq/1` (before `http/1.1`). The agent's listener serves the ML-DSA-65 chain to
a client that lists `itai-pq/1` and offers ML-DSA-65 in its signature algorithms, and the ECDSA chain
to everyone else; its own ALPN list is `http/1.1`, so that is what the connection settles on. The
signal is explicit because 3.22/3.23 controllers already offer ML-DSA-65 while trusting only the ECDSA
CA: they keep getting ECDSA. The LAN client trusts exactly the hub's CAs (before 3.24.0 it also
trusted the public web roots reqwest bundles).

**A direct call is still governed.** Reaching an agent over the LAN does not bypass the hub: before
each direct call the controller mints a short-lived (60 s) **capability** from the hub (ed25519, or
ML-DSA-65 between a 3.24.0+ agent and a 3.43.0+ hub: see Signature algorithms), and
the hub issues it only after running the same authorization, command deny-list and audit it runs on
the relay path. The agent verifies the capability — bound to the device, the operation, and a hash of
the arguments — in addition to its own token gate, and refuses the call without one. So the audit
trail and policy apply wherever the command came from. The cost is one hub round-trip per operation,
which is why the win here is bandwidth (screen, files) rather than latency on tiny commands.

Set `HIVE_LAN=0` on the agent to opt out and bind loopback only.

On Windows, `--install` (from 3.21.0) also opens the agent's port in the firewall for the local
network: it replaces any rule named `IT-AI LAN direct` with
`netsh advfirewall firewall add rule name="IT-AI LAN direct" dir=in action=allow protocol=TCP localport=<port> remoteip=localsubnet profile=domain,private`,
where `<port>` is the port the agent listens on (`SCREEN_PORT`, default 8765). The rule is scoped to
the port, not the program (the installed exe name changes on every update), and to the domain and
private profiles, so it stays closed on public Wi-Fi. Uninstalling (or dissolving) the agent deletes
it. Without elevation netsh refuses; the agent logs one line and carries on, and the hub route still
works. Linux and macOS get no firewall change.

A **privileged** action (see below) is never sent LAN-direct: the hub answers the capability
request with `cap: null`, because a 60 s grant would expire long before a human approves, and the
controller sends the call over the relay, where the hub files the approval request.

From 3.20.0, `it-ai-mcp` keeps the device list it matches names against (`GET /m/agents`, the
whole fleet) for 30 s instead of downloading it on every tool call. A name the kept list does
not match exactly one device in is always looked up in a fresh list, so a device that just enrolled
or was renamed is found at once; a device removed in the last 30 s can still resolve, and the hub
then refuses the call.

`itai` talks to the hub's `/m/*` API, so it needs a token: `--mtok` / `HIVE_MCP_TOKEN`, plus
`--owner` / `HIVE_OWNER` when a hub serves several users.

The token travels as `?mtok=` in the request URL, and transport errors quote that URL. `itai`
and `it-ai-mcp` mask the value (`mtok=***`) in every error they print or return.

## Signature algorithms (post-quantum: ML-DSA-65)

Two things the agent trusts are signed: **capability tokens** (LAN-direct, above) and **self-update
binaries** (see Updates). From 3.24.0 both carry **ML-DSA-65** (NIST FIPS 204), the contract in
[`docs/PQ-SIGNATURES.md`](docs/PQ-SIGNATURES.md): pure ML-DSA with an empty context string, as
`openssl pkeyutl -sign -rawin` makes it (OpenSSL 3.5 or later), verified by aws-lc-rs
(`it_ai_crypto::mldsa65_verify`). Public keys are the raw 1952-byte FIPS 204 encoding (hex where text
is needed); a signature is 3309 bytes. aws-lc-rs 1.19 has ML-DSA in its stable `signature` module, so
no `unstable` feature is enabled. Both checks go through one table of algorithms each.

**Update signatures** (`crates/agent/src/updatesig.rs`). `UPDATE_KEYS` lists every release key as
(algorithm, public key, signature suffix): ed25519 at `<asset>.sig` and ML-DSA-65 at
`<asset>.mldsa65.sig`. An update is installed only if the signature for **every** entry verifies,
so the second algorithm is a requirement, not an alternative: a release is only as forgeable as the
stronger key. Every path that installs a binary goes through `updatesig::verify_update`, which
fetches `<asset><suffix>` for each entry: the hub-pushed `/update` and both auto-update loops
(`discovery.rs`, LAN and relay). The macOS app is checked by its code signature instead (Developer
ID + notarization), unchanged.

- 3.24.0 is the first release signed with both keys and the first agent that requires both. Agents up
  to 3.23 ignore `.mldsa65.sig`. A release without it is refused by 3.24.0+ agents, so every release
  from then on carries both (`.github/workflows/build.yml` fails without either secret).
- The hub's `/bin/` must serve `<asset>.mldsa65.sig` beside `<asset>.sig` (hub `Dockerfile`).
- CI: the `sign-mldsa` job signs every file of every build artifact (what the ed25519 step signs)
  with the `UPDATE_SIGNING_KEY_MLDSA65` secret (PKCS#8 PEM), inside `alpine:3.22` pinned by digest,
  because ML-DSA needs OpenSSL 3.5 or later and the build runners have 3.0. It checks each signature
  with `openssl pkeyutl -verify` before publishing, and `SHA256SUMS` covers the `.mldsa65.sig` files.
- The key: `scripts/gen-mldsa-update-key.sh <out.pem>` (OpenSSL 3.5+) writes the private key (0600)
  and prints only the public key, as the block that replaces the `MLDSA65_PUBKEY` placeholder in
  `updatesig.rs`. Until it is replaced, `updatesig::tests::the_mldsa65_release_key_is_pinned` fails
  and no update can verify, so a build with the placeholder cannot ship by accident.
- Interop, checked into the tests: a signature made by OpenSSL 4.1.0 verifies with aws-lc-rs, one
  made by aws-lc-rs verified with OpenSSL 4.1.0 (`crates/crypto/src/testdata/mldsa65`), and a
  signature made by the workflow's own signing script (OpenSSL 3.5.10) with a key from the script
  verifies through `UPDATE_KEYS`' ML-DSA entry, in both builds.

**Capability tokens** (`crates/cap`). A token's payload is version 1, `{"v":1,"dev",…}`, which
always means ed25519, or version 2, `{"v":2,"alg":…,"dev",…}`, which names its algorithm inside the
signed bytes: `ed25519` or `ml-dsa-65`. The agent reads `alg`, then checks the signature with exactly
that algorithm and the key it holds for it. It never tries the algorithms it knows one after another,
so a token cannot be accepted under an algorithm other than the one it declares. An `alg` the agent
does not support, or holds no key for, is refused with `capability signature algorithm not supported`.

- At startup the agent fetches the hub's ed25519 key (`/relay/cap-key`, unchanged) and, from hub
  3.43.0, its ML-DSA-65 key (`/relay/cap-key-mldsa`, 3904 hex characters). Holding the ML-DSA key it
  says `"cap_algs": ["ed25519", "ml-dsa-65"]` in its relay hello, the hub mints it v2
  `alg:"ml-dsa-65"` tokens, and the agent **accepts only those**: ed25519 tokens, v1 or v2, are
  refused, so a forged ed25519 token is no way back in (no downgrade). Without the ML-DSA key (an
  older hub, or the fetch failed) it accepts ed25519 as before and says nothing, so the hub keeps
  minting v1 for it.
- An ML-DSA-65 token is about 4.7 KB in the `X-IT-AI-Capability` header. The agent's HTTP server
  (vendored tiny_http) reads header lines with no length limit, and the controllers' reqwest sends
  one that long; both are tested end to end with a real token.
- Agents up to 3.21.0 accept only version 1; the hub's `MINT_V2` switch for the ed25519 v2 form is
  unchanged.

**LAN certificates** (`vendor/tiny_http` `Server::https_pq`, `crates/direct` `lan_client_builder`).
See LAN-direct: an ML-DSA-65 chain from the hub's second CA, served only to a controller that asks
for it with the ALPN id `itai-pq/1`. Both builds: in the FIPS build the handshake signature is made by
the AWS-LC FIPS module (its service indicator moves for it) and the listener's config is still
asserted `fips()`.

**What is post-quantum signed, and what is not.** Post-quantum signed: update binaries (in addition
to ed25519) and, between a 3.24.0+ agent and a 3.43.0+ hub, capability tokens; between a 3.24.0+
controller, a 3.24.0+ agent and a 3.43.0+ hub, the LAN-direct certificate chain. Still classical:

- the LAN-direct chain whenever one side is older (ECDSA hub CA and leaf, as before);
- the hub's public web certificate (Let's Encrypt through AppCrane's Caddy) and the browser leg: no
  public CA issues ML-DSA certificates and browsers do not accept them yet. So the TLS that carries
  the hub's ML-DSA public key to the agent is authenticated classically (its key exchange is hybrid
  post-quantum), as the ed25519 key's is;
- the macOS app's code signature (Apple), and Authenticode on Windows.

### Looking at other devices on the network

The hub can ask an agent to map a network (`POST /discover`) and to identify one address (`POST /identify`,
`POST /fingerprint`). Both are for the privileged path only, and the networks and the mode come from the hub's admin:
`passive` sends nothing, `map` opens connections to a few ports, `fingerprint` also asks each device for its model and
firmware. An unknown mode counts as passive, and of two entries that cover an address the more careful one counts.
**Extended sweep (3.74.0).** A network sent with `"extended": true` is swept whole with ARP, up to a /15 (131,072 addresses),
which also finds a device on the same wire whose address is outside this computer's own subnet. Linux only, as root or with
`CAP_NET_RAW`; private ranges only; never a passive network, and OT networks inside the range are left out of an IT sweep. It sends
nothing unless this computer has an address in one of the networks listed. ARP is a broadcast, so the rate is held to 500 a second,
200 on OT. What is outside the own subnet is listed with an address and a hardware maker only (`off_subnet`). `"background": true` answers at
once; `GET /discover/status` says how far it is and then holds the result, `POST /discover/stop` stops it, and one sweep runs at a
time. `scripts/test-extended-sweep.sh` runs it against real interfaces.
From 3.75.0 it also looks out of the computer's cables that have no address, or only one it gave itself (169.254), as one into a lab
where nothing hands out addresses; the notes say which connections it looked out of, and which cables it left out as their network is
not listed. Every address is asked twice, the second time as an ARP probe (from 0.0.0.0), which devices that ignore other
subnets answer too. So a /16 takes about 5 minutes per connection, 11 on OT.

**Asking a device of another subnet (3.77.0).** `/identify` and `/fingerprint` also work on a device that is on the same wire but
has an address of another subnet. Linux only, as root or with `CAP_NET_RAW` and `CAP_NET_ADMIN`; private addresses only, and only
with the device's hardware address (`mac`), which has to answer for that address on one of the computer's connections. The agent
looks for an address in the device's /24 that nobody has (three ARP probes each, from .250 down), takes it as a /32 with a route to
that one device, asks, and gives it back. No other traffic goes that way, no other program sends from it, and if the agent dies the
kernel drops both after 5 minutes. Two limits: a device whose own subnet is smaller than a /24 may not answer, and a computer that
is off cannot say that the address is its own. `scripts/test-beside.sh` runs it against real interfaces.

**Operator panels (3.79.0).** A device with Weintek's hardware address is also tried on FTP, VNC, 8000 and 20248, one connection at a
time. Nothing is loaded or changed. VNC is asked which sign-in it wants and left there: one that wants none is reported as a weak
setting. Port 2000 (pass-through) is not tried, as a connection there can disturb the panel's line to its controller. `/fingerprint`
answers with the open ports it found (`open`). The model is not among what these ports say.

**Waking a computer (3.78.0).** `GET /wol?mac=` sends a Wake-on-LAN packet out of every connection of the computer, to the whole
wire and to the subnet, and answers on which ones (`sent`, `failed`). Before 3.78.0 it left only by the connection with the default
route, so a computer behind a second cable never got it. Nothing answers such a packet: whether it worked shows when the computer is
back. `scripts/test-wol.sh` runs it against real interfaces.

From 3.66.0 each discovered host carries two exposure flags, computed from the LAN only (never an external scan): `public_ip`
when its address is globally routable (reachable from the internet directly), and `internet_path` when this agent itself reaches
the internet and the host shares its subnet (a path out — not air-gapped). The hub turns these into a device badge.
`fingerprint.rs` only reads: SNMP v1, v2c and v3 (GET, GETNEXT, GETBULK), IPP, ONVIF and device information pages, Siemens S7
identification (SZL), Modbus 43/14 and EtherNet/IP ListIdentity. It guesses no password beyond the SNMP community
`public`; logins the hub passes are tried once each, and web passwords only against a digest challenge. The FIPS
build has no MD5, so it answers no MD5 digest challenge. Tested against simulated devices, not yet against real ones.

From 3.62.0: `GET /identify/status?ip=` says what is being asked of that address right now. With the `mac` the hub means,
`/identify` and `/fingerprint` refuse when another device has the address on this network. A Linksys router gives its model
and firmware without a login (JNAP `GetDeviceInfo`), a cable modem in its SNMP description (DOCSIS).

From 3.63.0 a check-in also has the computer's maker, model and BIOS version (`machine`) and the exact version of its
system (`os_build`). Its serial number is not read. From 3.64.0 the title of an
error or login page ("404 Not Found") is not taken for a device's model.

SNMPv3 (3.60.0, `snmp.rs`, `crates/crypto/src/usm.rs`): a user with MD5, SHA-1 or SHA-2 authentication, and no
encryption, AES-128 or AES-256 (both ways makers lengthen a short key for it). DES is not supported, nor MD5 and SHA-1 in
the FIPS build. An answer counts only if it is signed with the user's key, and encrypted if the login is. When a device
refuses, `problems` in the answer says why. Tested against net-snmp 5.9.4 with every combination.

A device that answers SNMP is also asked what is connected to it (3.60.0, `fingerprint/switch.rs`): LLDP and CDP
neighbors, with model and firmware where they say so, the port each hardware address is behind (on Cisco also per
VLAN), and the ARP table. At most 2,000 entries a table and about 25 seconds a device. Nothing is sent to the devices in
those tables, and the hub keeps only what is in the networks its admin named. LLDP was tested against lldpd; CDP and the
port tables only against simulated switches.

## Approvals, tiers and dry runs

From hub 3.18.0 the hub sorts every `/m` action into a tier before anything reaches a device, and
`itai` / `it-ai-mcp` 3.10.0 understand its answers:

For a worked example, a cloud coding agent installing and benchmarking a release on a remote
device through these approvals, see [`docs/USE-CASE-AGENT-ON-REMOTE-DEVICE.md`](docs/USE-CASE-AGENT-ON-REMOTE-DEVICE.md).

| Tier | Hub answer | `it-ai-mcp` | `itai` |
|---|---|---|---|
| read, change | runs (change also notifies the owner) | the result | the result |
| privileged | `202 {pending_approval, approval_id, poll}`; nothing runs until a human approves it in the dashboard | waits up to 60 s, polling `GET /m/approval?id=` every 2 s; returns the result if approved, else `Waiting for approval in the IT-AI dashboard (approval id apr_…)` and how to check with `approval_status` | says `Waiting for approval …` on stderr, waits `--wait SECS` (default 60); the result if approved, else the id and exit **75** |
| blocked | `403` | `Blocked by the hub's policy: …` (tool error) | the same on stderr, exit 1 |

A denied or expired approval is reported as such (MCP tool error; `itai` exit 1). Check one later
with the `approval_status(id)` tool or `itai approval <id>` (which waits only with `--wait`). An
approval runs the one stored request, once; re-sending the action files a new request.

- **Fleet runs** (`fleet_run`, `run_script_fleet`) take `max` and `canary`, passed to the hub,
  which refuses a fleet bigger than `max` (capped at its `fleet_max_devices`) and runs `canary`
  devices first. A canary failure is shown as `STOPPED: …` with the devices that were skipped; a
  refusal is shown as an error, not as "no devices".
- **Dry run**: every MCP tool that changes something takes `dry_run: true`, and `itai` takes
  `--dry-run` on `exec`, `put`, `job start` and `job stop`. The request goes to the hub relay with
  `dry_run=1` (never LAN-direct, and `put` sends no file), and the hub's plan is printed: tier,
  whether it needs approval, devices, and what it would do.
- **Attribution**: both binaries send `X-IT-AI-Client: cli` or `mcp` on every hub request, so a
  call made with the shared `MCP_TOKEN` is recorded as a CLI or an AI agent. A scoped token
  carries its own kind.
- **MCP tool annotations**: every tool carries `readOnlyHint` / `destructiveHint` from the hub's
  default tier for the action it performs (`crates/mcp/src/policy.rs`, mirroring the hub's
  `/m/policy`): read = read-only, privileged = destructive. An admin can change tiers on the hub;
  the hub's answer at call time decides.
- **MoorAI approval receipts** (`it-ai-mcp` 3.11.0): any tool input may carry
  `_moorai: {"receipt": "<receipt>"}`, which MoorAI adds through Claude Code. `it-ai-mcp` removes
  the key before the tool runs, so the tool never sees it, and adds three headers to every hub
  request that tool call makes (lookups, LAN-direct capability mints, relay calls, fleet calls,
  approval polls):

  | Header | Value |
  |---|---|
  | `X-MoorAI-Receipt` | the receipt, verbatim |
  | `X-MoorAI-Tool` | the tool name, e.g. `run_command` |
  | `X-MoorAI-Args` | base64url, no padding, of the tool input as received with only `_moorai` removed: no defaults from the typed arguments are added. Keys come out in sorted order (rmcp hands the server a sorted map), and numbers are re-rendered by serde_json |

  No headers are sent for a dry run, when the encoded args exceed 16384 bytes, or when
  `_moorai` is not an object with a string `receipt`; the call then runs exactly as it does
  without one. The headers go to the hub only, never to a device on the LAN-direct leg. A
  receipt-carrying call uses its own hub client, so it probes the LAN-direct route afresh rather
  than reusing the cached one. `it-ai-mcp` never logs the receipt or the args; the hub decides
  what a receipt is worth.
- **Listing approvals** (`it-ai-mcp` 3.16.0, needs hub 3.30.0): `list_approvals(status?, device?)`
  reads `GET /m/approvals` and shows your approval requests, one per line: those still waiting for
  a human (with who asked and when the request expires) and the recently decided ones (with who
  decided them, and the exit code once run). `status` is `pending`, `recent` or `all` (default);
  `device` keeps one device's. A read; `approval_status(id)` still gives one request's result.
- **Per-session tokens** (`it-ai-mcp` 3.16.0, needs hub 3.30.0): on its first tool call
  `it-ai-mcp` trades `HIVE_MCP_TOKEN` for a session token (`POST /m/session-token`) named
  `<client> · <host> · pid <pid>`, where `<client>` is the MCP client's `clientInfo.name` from
  `initialize` (`it-ai-mcp` when it sent none), and uses it for every later hub request. The hub's
  audit log and approval list then name that one session, and each session can be revoked on its
  own in the dashboard. The session token has the configured token's scope and owner and lasts at
  most 24 h.
  - If the mint answers anything but 200 with a token (a hub older than 3.30.0, an open hub, a
    refusal), `it-ai-mcp` keeps using `HIVE_MCP_TOKEN` and says so once on stderr. With no
    `HIVE_MCP_TOKEN` set it does not try.
  - A 401 for a session token that has worked before: it mints a new one, once. A 401 for a
    session token that never worked, or a re-mint that fails: it falls back to `HIVE_MCP_TOKEN`
    for the rest of the process.
  - A tool call whose first hub request got the 401 is run again with the new token, because
    nothing it sent had run. A call that got a 401 part-way through (say, in the middle of
    `type_text`) is not repeated; the next call uses the new token.
  - No token is ever printed: not on stderr, and not in an error (`mtok=***`).

## Read files without a shell

`list_dir(device, path?)`, `file_info(device, path)` and `file_hash(device, path)` (`it-ai-mcp` 3.17.0,
need hub 3.31.0 and agent 3.17.0) read a device's filesystem with no shell, so no command line is parsed
and, at the default policy, no approval is needed (they are the `download` tier, as reading a file is).
They work the same on Windows, macOS and Linux; prefer them over `run_command` with `dir`, `ls`,
`test-path`, `get-filehash` or `sha256sum` (PowerShell cmdlets don't run through `run_command` on
Windows at all: it runs `cmd /S /C`).

- `list_dir` prints one line per entry: `d`/`f`/`l`, size in bytes, modified time as
  `YYYY-MM-DD HH:MM UTC`, and the name, plus a note when the listing was capped at 2000 entries. With no
  path it lists the agent's share folder, else the user's home.
- `file_info` prints exists, kind (file/dir/symlink/other), size, modified time and read-only. A missing
  path is `exists: no`, not an error.
- `file_hash` prints `<sha256>  <path> (<size> bytes)`, computed on the device.

The agent serves them as authenticated endpoints confined by the same share rules as `/download`:
`GET /list?path=` (entries with `name`, `dir`, `size`, `mtime`, `link`; at most 2000, `truncated: true`
when some were left out), `GET /stat?path=` (`exists`, `kind`, `size`, `mtime`, `readonly`) and
`GET /hash?path=` (`sha256`, `size`; read in 64 KiB chunks, so memory stays flat for multi-GB files; a
folder or missing path is 404 `not a file`). An empty path is 400, a path outside the share 403. Over
LAN-direct they use the `download` capability, like `/list`. An agent older than 3.17.0 gets
`[error] the device's agent is older than 3.17.0 …`; an older hub `[error] the hub has no /m/… ; <tool>
needs hub 3.31.0`.

On macOS the agent's free-RAM metric (`free_gb`) is total RAM × `kern.memorystatus_level`, the free
percentage macOS itself uses for memory pressure (3.17.0): sysinfo reported 0 GB available on macOS 27,
which tripped the hub's low-memory alert. Linux and Windows are unchanged.

## Headless Linux servers (3.19.0)

The Linux agent (`it-ai-linux`, `it-ai-linux-arm64`) links the screen-capture stack: `libgbm`,
`libwayland-client`, `libpipewire-0.3` and `libxcb`. A server without a desktop usually has none of
them, and the agent then fails before it starts:
`error while loading shared libraries: libgbm.so.1: cannot open shared object file`.
The `.deb` (`apt install ./it-ai-linux.deb`) pulls those libraries in; the headless agent needs none.

`it-ai-linux-headless` (x86-64) and `it-ai-linux-arm64-headless` are the same agent built without
screen capture (`cargo build -p it-ai-agent --no-default-features`). They link only glibc, with the
same glibc 2.31 floor, so they run on a bare Ubuntu 20.04+ server or container. Enroll and run them
exactly like `it-ai`; everything except screen capture is the same code.

- **No screenshot or live view.** `/frame`, `/screen` and `/stream` answer 500 with
  `screen capture is not in this build: this is the headless agent (it-ai-linux-headless), for machines with no display`.
  Click and type have no screen to act on either. Use `it-ai-linux` on a machine with a desktop.
- **The hub can tell.** The hello's `screen` object carries `"headless_build": true` (false in every
  other build).
- **Updates stay headless.** A headless agent asks for `it-ai-linux-headless` (or
  `it-ai-linux-arm64-headless`) in the hub's `/bin/SHA256SUMS` and `/bin/`, signed with the same
  pinned key, so it never updates itself into the full build. There is no headless `.deb`.

CI fails the release if the headless binary's ELF `NEEDED` list contains `libgbm`, `libwayland`,
`libpipewire` or `libxcb`. Check a download yourself with `readelf -d it-ai-linux-headless | grep NEEDED`.

## Windows Update compliance check (3.18.0)

`it-ai:os-updates/check` answers from the last Windows Update Agent search while it is under 6 h old
("Checked N min ago."), refreshes it in the background after 1 h, and otherwise waits up to 45 s, then
says `Windows Update check in progress`. One search runs at a time; one stuck for 30 min is abandoned
and a new one started (at most one abandoned), and a search still running when updates finish
installing is discarded and re-run. A row is a security update — `[security: <MSRC severity>|unrated]`
— when it has an MSRC severity or the "Security Updates" classification (matched by its GUID
`0FA1201D-4330-4FA8-8AE9-B877473B6441`, not its localized name); "Critical Updates" are by Microsoft's
definition non-security fixes. Every row carries `[class: <classification>]`. An update whose severity
or classification can't be read is unreadable, which fails compliance. On Windows the 5-minute
analysis snapshot's `updates` section is this answer (never waited for); `winget upgrade` moved to
`app_updates`. The text is a pure function (`winupdate/format.rs`) pinned by
`winupdate/format/fixtures.txt`, which the hub keeps a byte-identical copy of; regenerate it with
`IT_AI_WUA_FIXTURES=$PWD/crates/agent/src/winupdate/format/fixtures.txt cargo test -p it-ai-agent fixture`.

## Windows: BitLocker without admin, and winget without prompts (3.17.1)

The BitLocker WMI namespace (`ROOT\CIMV2\Security\MicrosoftVolumeEncryption`) admits administrators
only, so an agent that runs as the logged-in user (install mode `autostart`) is refused. The encryption
probe now says why (`access denied, 0x80041003: needs an elevated agent`) and reads each fixed drive's
state the way Explorer's padlock does, from the shell property `System.Volume.BitLockerProtection`
(`{2D15A9A1-A556-4189-91AD-027458F11A07}`, pid 1717; Windows' own value list: 1 On, 2 Off, 3 Encrypting,
4 Decrypting, 5 Suspended, 6 Locked, 7 Not encryptable, 8 Waiting for activation), e.g.
`C:  Protection On (from Explorer; run the agent elevated for method and progress)`. That source gives
the state but not the method or percentage; run the agent elevated (`--install`) for those. Only On and
Locked pass the hub's disk-encryption check; Encrypting reports Unknown until it finishes.

The agent has no console input, so on Windows it adds `--accept-source-agreements` and
`--disable-interactivity` to every `winget` command it runs (reports, analysis, `run_command`, jobs)
when the subcommand supports them and they are missing; winget otherwise stops at the Microsoft Store
source's terms with `0x8a150042 Error reading input in prompt`. `install`, `import` and `repair` also get
`--accept-package-agreements`, and so does `upgrade` but only when it is already upgrading (`--all`,
`--id`, `--silent`, …): on a bare `winget upgrade` that flag turns the listing into an upgrade of
everything matching an empty query. Accepting the Store source's terms sends the device's 2-letter region
to Microsoft. Approvals and the hub's command-safety check still see the original command line; winget
nested inside `cmd /c`, `powershell -Command` or a script is not rewritten.

## LAN-direct token and port (3.21.0)

Before 3.21.0 a LAN-direct call to a device enrolled with a personal token (`htok_…`) or holding a
device secret was always refused with 401, because the hub derived the device's direct token from
its own `RELAY_TOKEN` while the agent derived it from its own credential; controllers then used the
relay without saying so. The agent now reports its token and listening port in its authenticated
relay hello (`"direct": {"token", "port"}`), and the hub's `/m/direct` returns them. Proven in a
Linux container: a 300 MB `push_file` went `via lan`, sha256 matched, nothing staged on the hub.

## Patched tiny_http (3.21.0)

The agent's HTTP server is tiny_http 0.12.0 with IT-AI patches, vendored at
`vendor/tiny_http` (see `vendor/tiny_http/IT-AI-PATCH.md`). Upstream allocated a buffer the size of
an unread body's declared `Content-Length` when dropping it, so one request claiming a huge length
aborted the agent ("memory allocation of N bytes failed") from anywhere that can reach its port. It
now drains at most 1 MiB through a fixed buffer, and closes the connection rather than read the rest
of an unread body (or an unread chunked body) as the next request. Its TLS backend now runs on
rustls 0.23 instead of 0.20.9 (see Post-quantum TLS).

From 3.24.0 it also serves a second (ML-DSA-65) certificate chain on request (see LAN-direct), and its
connection thread pool no longer strands a new connection: upstream queued a connection for an idle
worker that had already been woken for the previous one, so when two connections arrived together
the second waited until some keep-alive connection closed. Measured on the unpatched pool: of 8
tasks spawned at once with 4 idle workers, 4 started; 16 simultaneous keep-alive connections left
some unanswered after 5 s. Each is now served at once.

## Post-quantum TLS

**Hybrid now.** Every TLS connection the agent, `itai` and `it-ai-mcp` open (relay, file pulls,
updates, the hub API, LAN-direct) uses rustls 0.23 with the aws-lc-rs provider. It offers the hybrid
post-quantum key exchange X25519MLKEM768 first, with an X25519 share beside it: a server that
supports the hybrid (the hub's public endpoint does) negotiates it, and a classical server gets
X25519. The agent's LAN listener negotiates X25519MLKEM768 with a client that offers it and X25519
with one that does not.

- Agent: ureq 2.12.1 hardcodes the ring provider, which has no ML-KEM, and has no option to change
  it. It is vendored at `vendor/ureq` with that one line patched (`vendor/ureq/IT-AI-PATCH.md`). The
  LAN listener is the patched tiny_http above, on rustls 0.23 (0.20.9, with its unfixed
  RUSTSEC-2024-0336, is gone from the build).
- `itai`, `it-ai-mcp`: reqwest is built without a provider of its own
  (`rustls-tls-webpki-roots-no-provider`), and `it_ai_direct::install_crypto_provider()` makes
  aws-lc-rs the process default before the first client is built. A client built before that panics
  ("No provider set") instead of quietly using ring.
- ring stays in the build only for WireGuard (boringtun) and certificate generation (rcgen), not TLS.
- Tests: `crates/agent/tests/pq_tls.rs` and `crates/direct/tests/pq_tls.rs` connect each client, and
  the LAN listener, to a peer that offers only X25519MLKEM768 (and the listener also to a peer that
  offers only X25519).

**Not post-quantum.** Only the key exchange is. The certificates are classical: the agents' ECDSA
leaf certificates and the hub CA, and the hub's public certificate. This protects recorded traffic
against later decryption, not against a forged certificate. Update signatures and capability tokens
are signed with ML-DSA-65 from 3.24.0 (see Signature algorithms), outside TLS. A TLS 1.2-only server, or an agent or controller
older than this change, still gets a classical exchange. The hub (3.39.0) makes the same change to
its own outbound clients and its copy of tiny_http.

**VPN exit.** WireGuard's handshake is Curve25519, which a quantum computer could break. Every VPN pass
also carries a random 32-byte pre-shared key that WireGuard mixes into the session keys, and the agent
refuses a peer without one (`vpn::validate`, both the kernel and the userspace backend apply it). The
key reaches the device over the relay and the phone through the dashboard, both TLS links that now
negotiate X25519MLKEM768, so a recorded VPN session cannot be decrypted later without that key.

## FIPS build

A separate build of the agent, `it-ai-mcp` and `itai` in which every cryptographic operation is done
by the AWS-LC FIPS module (`aws-lc-rs` with its `fips` feature, which builds `aws-lc-fips-sys`),
with algorithms that module approves. The contract is `docs/FIPS-MODE.md`; the default build is
unchanged.

**The claim, and its status.** The wording this build is meant to support is: "IT-AI's FIPS build
uses a FIPS 140-3 validated cryptographic module (AWS-LC, CMVP certificate to be confirmed)", and
nothing more. IT-AI itself is not validated, and a validation applies only to the operating
environments listed on the certificate. The certificate is **to be confirmed** because the module
version does not match yet:

- The build links `aws-lc-fips-sys` 0.14.4 (through `aws-lc-rs` 1.19.0, which `rustls` 0.23.48
  requires), whose module reports itself as `AWS-LC FIPS 4.2.0` (`AWSLC_VERSION_NUMBER_STRING` in
  its `include/openssl/base.h`). No published `aws-lc-fips-sys` carries 4.0.0: 0.14.0 and 0.14.1
  are 4.1.0, 0.14.2 to 0.14.4 are 4.2.0.
- CMVP certificate #5596, "AWS-LC 4 Cryptographic Module (static)", validated 2026-11-19, covers
  `AWS-LC FIPS 4.0.0` (its Security Policy, document version 1.6, section 2.2). Its tested
  operational environments are Amazon Linux 2023 on Amazon EC2 c6i.metal (Intel Xeon Platinum
  8375C), c7a.metal (AMD EPYC 4th generation) and r8g.metal-24xl (Graviton4); it lists no
  vendor-affirmed environments. Its approved algorithms include ML-KEM-512/768/1024 (FIPS 203,
  key generation and encapsulation/decapsulation), EdDSA Ed25519 (FIPS 186-5), ECDSA and
  KAS-ECC-SSC on P-256/P-384, HMAC-SHA2-256, SHA2-256 and the SP 800-90A Counter DRBG.
- Until AWS or NIST confirms which certificate covers 4.2.0, quote no certificate number.

Never describe IT-AI as "FIPS certified", "FIPS compliant" or "FIPS validated".

**Build it** (Linux x86_64 or aarch64; needs Go and CMake for `aws-lc-fips-sys`):

```sh
cargo build --release --workspace --features fips          # it-ai, itai, it-ai-mcp
cargo build --release -p it-ai-agent --no-default-features --features fips   # headless agent
cargo test --workspace --features fips
```

Each binary's first act is `aws_lc_rs::try_fips_mode()`; if the module is not the FIPS one or its
power-on self-tests failed, it exits with `FIPS build: the AWS-LC FIPS module is not in FIPS mode
(…); refusing to start`. A FIPS build says so: `--version` prints a `fips: true` line (agent,
`itai`, `it-ai-mcp`), and the agent's relay hello carries `"fips": true` in its sysinfo. The default
build adds neither.

**How the release assets are built (3.24.1).** Natively, inside AlmaLinux 8 (the
`manylinux_2_28` image, glibc 2.28, GCC 14, pinned by digest), not cross-linked with
`cargo-zigbuild` like the default build: AWS-LC compiles its FIPS module to assembly and delocates
it, and cross-building that (added in 3.23.0, which was never tagged) failed on both architectures
in v3.24.0's release run (x86_64: the module, compiled against the runner's glibc 2.39 headers,
could not link against glibc 2.31, `undefined symbol: __isoc23_sscanf`; aarch64: clang's assembler
rejected the delocated module, `fixup value out of range`). So v3.24.0 has no Linux FIPS
binaries; 3.24.1 is the first release with them. Every FIPS binary needs no glibc newer than 2.28,
and CI checks each prints `fips: true` and loads no AWS-LC shared library. The full agent is built against PipeWire 1.0.5
(Ubuntu 24.04's, the one the default build uses), because AlmaLinux 8's 0.3.6 is too old for the
screen-capture crates; it loads the system's `libpipewire-0.3.so.0` at run time like the default
build. Details: `docs/FIPS-MODE.md`.

**Release assets** (signed, attested and listed in `SHA256SUMS` like the others):
`it-ai-linux-fips`, `it-ai-linux-arm64-fips`, `it-ai-linux-headless-fips`,
`it-ai-linux-arm64-headless-fips`, `itai-linux-fips`, `itai-linux-arm64-fips`,
`it-ai-mcp-linux-fips`, `it-ai-mcp-linux-arm64-fips`, and from 3.24.2 the FIPS full agent as a
`.deb`, `it-ai-linux-fips.deb` and `it-ai-linux-arm64-fips.deb`. A FIPS agent updates itself only
to its own `-fips` asset, refuses a hub-pushed `/update` whose file is not a `-fips` asset (a hub that does
not know the agent is FIPS would otherwise install the default build), and on macOS never moves
into IT-AI.app, which is the default build.

**A FIPS `.deb`, and no libraries the default build does not need (3.24.2).** The full FIPS agent
links the same screen-capture libraries as the default one, so on a box without them it does not
start; install it from its `.deb` and apt pulls them in:

```sh
curl -fsSLO https://github.com/gitayg/haive-agent/releases/latest/download/it-ai-linux-arm64-fips.deb
sudo apt install ./it-ai-linux-arm64-fips.deb      # x86-64: it-ai-linux-fips.deb
it-ai --version                                    # ends with "fips: true"
```

The package is `it-ai-fips`. It installs `/usr/bin/it-ai`, as the default `it-ai` package does, so
it `Conflicts`/`Replaces`/`Provides` `it-ai`: installing either `.deb` removes the other. Its
`Depends` come from the binary's ELF `NEEDED` list: `libc6, libgbm1, libgcc-s1, libpipewire-0.3-0,
libwayland-client0, libxcb1`. In 3.24.1 `it-ai-linux-arm64-fips` also needed `libEGL.so.1`,
`libwayland-server.so.0` and `librt.so.1` without using them (its headless build `librt.so.1` and
`libm.so.6`), because aarch64 was linked by GNU ld instead of rust-lld (`docs/FIPS-MODE.md`), and
it would not start without `libegl1`. From 3.24.2 CI fails the release if any FIPS binary needs a library its default
counterpart does not, except `libgcc_s.so.1` (Rust's unwinder, in `libgcc-s1`, which every glibc
system has).

**Platforms: Linux only.** AWS-LC builds its FIPS module as a static library only on Linux (on
macOS its CMake stops with "Static FIPS build of AWS-LC is supported only on Linux"); on macOS and
Windows `aws-lc-fips-sys` builds a shared library (`libaws_lc_fips_0_14_4_crypto.dylib`/`.dll`) that
the binary loads at run time. The release assets are single files, signed and self-updated as one
file, so there are no macOS or Windows FIPS assets. A macOS FIPS build works for development with
`DYLD_LIBRARY_PATH` pointing at that dylib.

**What goes through the module** (`crates/crypto`, `it-ai-crypto`: one facade, so call sites do not
branch on the build):

- TLS, every client and server: `rustls::crypto::default_fips_provider()` (AES-GCM suites only:
  `TLS13_AES_256_GCM_SHA384`, `TLS13_AES_128_GCM_SHA256` and the TLS 1.2 ECDHE AES-GCM suites, with
  extended master secret required), key exchange groups `SECP256R1MLKEM768`, `X25519MLKEM768`,
  `SECP256R1`, `SECP384R1`, never `X25519`. `X25519MLKEM768` is kept because rustls reports it
  `fips()` in FIPS mode (ML-KEM-768 is its first share, the one SP 800-56C rev 2 lets control
  approval), and only while it does: every group is kept only if its `fips()` is true. The agent's
  ureq client (`vendor/ureq`), its LAN listener (`vendor/tiny_http`) and the controllers' reqwest
  clients all take this provider, and each built config is asserted `fips()` (reqwest builds its
  own from the process default, so `install_crypto_provider` asserts a config built the same way).
- ML-DSA-65 verification of update signatures and capability tokens (`aws_lc_rs::signature::ML_DSA_65`,
  in the default build too). The module's own service indicator reports it as an approved service
  (`crates/crypto` test `the_fips_module_approves_ml_dsa_65_verify`). Whether CMVP #5596 lists ML-DSA
  (FIPS 204) among its approved algorithms is not confirmed here; check before claiming it.
- Ed25519 verification of capability tokens and update signatures (`aws_lc_rs::signature::ED25519`).
  AWS-LC's verify accepts a small-order public key (the identity point verifies `R` = identity,
  `s` = 0 for every message), which ed25519-dalek's `verify_strict` refuses, so the key and `R` are
  first checked against the small-order encodings; both builds give the same answer.
- SHA-256: capability argument hash, the LAN-direct token, `fetch_url`/`push_file` part and whole-file
  integrity, `/hash`, the update `SHA256SUMS` comparison, the Windows screen helper's request hash.
- HMAC-SHA-256: the Windows screen helper's request/response tags, the VPN relay HELLO.
- Random bytes (`aws_lc_rs::rand`): the Windows screen helper's key and nonces.
- The agent's self-signed P-256 certificate (`tls.rs`): rcgen with its `aws_lc_rs` backend.

**What a FIPS build turns off or leaves out:**

- **VPN exit.** WireGuard is Curve25519, ChaCha20-Poly1305 and BLAKE2s. `/vpn/apply` answers 400
  "VPN exit is unavailable in a FIPS build (WireGuard's algorithms are not FIPS-approved)",
  `/vpn/status` reports `supported: false` with that message as `error`, and a saved exit is not
  resumed at startup. The WireGuard code (boringtun, the exit's X25519 key from `/dev/urandom`) is
  still compiled into the Linux agent, unreachable.
- **macOS and Windows FIPS binaries** (above), and with them IT-AI.app and the Windows screen
  helper in a FIPS build.
- Not cryptography, unchanged: zstd, base64. Release signing (`openssl pkeyutl` in CI) is outside
  the binaries.

**Out of IT-AI's control.** The hub's public TLS is terminated by AppCrane's Caddy (Go). Measured on
2026-12-05 through a logging CONNECT proxy: a FIPS `itai` offers `SecP256r1MLKEM768`,
`X25519MLKEM768`, `secp256r1`, `secp384r1` with key shares for `SecP256r1MLKEM768` and `secp256r1`;
`haivecontrol-sandbox.crane.glick.run` answers with a HelloRetryRequest selecting
`X25519MLKEM768`, cipher `0x1301` (`TLS_AES_128_GCM_SHA256`). The default `itai` gets
`X25519MLKEM768` in one round trip. Whether the hub's side of that leg is FIPS depends on how Caddy
is built (Go's `GOFIPS140`), not on IT-AI; a self-hoster who needs FIPS end to end must put a
FIPS-mode TLS terminator in front of the hub.

## Strict governance: signed policy, sealed approvals, sealed audit (3.29.0)

With hub 3.48.0 an organization can set `e2e: "strict"`. Then a device holds a policy the hub
signed (and, for every change after the first, an approver countersigned), decides itself what
needs approval, and answers privileged requests only end to end:

- Through the hub relay or LAN-direct, privileged requests are refused; the hub is sent only the
  SHA-256 of a command, never the command.
- A privileged operation waits for an approver: `itai approvals list`, `show <id>` (opens the sealed
  request), `approve <id>` or `deny <id>`. The approved request runs once.
- Every operation leaves a signed, hash-chained record sealed to the org's audit key:
  `itai audit export <device> --decrypt`.
- Keys: `itai approvals keygen --name <you>`, `itai audit keygen`. Policy: `itai policy show`,
  `itai policy sign`.

3.30.0 (with hub 3.49.0): background jobs (`job_start`, `job_logs`, `job_list`, `job_stop`) go end
to end for a strict device; per-token tiers are in the signed policy and applied by the device; and
controllers on the post-quantum hub channel (the default) now actually use E2E1 (before hub 3.49.0
they could not fetch the hub key through it and silently took the relay). A pilot list
(`strict_devices`, hub 3.48.1) limits strict mode to named devices.

3.31.0 (with hub 3.50.0): `itai shell <device>` — an interactive shell, LAN-direct or end to end,
never through the hub relay (Ctrl-] ends it). On a strict device the shell's open waits for an
approver like any privileged request; after that only the controller that opened it may use it,
and each line typed is its own sealed audit record (outcome `shell-input`). A shell left untouched
for 30 minutes is closed.

3.32.0: `itai screen <device>` and `itai camera <device> [--index N]` — watch a device end to end
(never through the hub relay) in a page `itai` serves on 127.0.0.1 under a random path; `--fps`
(default 4), `--no-open`, `--save FILE` (one frame, then exit). Frames are the device's JPEG
snapshots fetched one after another, so expect a few per second through the hub. On a strict device
a viewer is audited as a first record plus a summary every 30 s (outcome `viewed`: how many frames,
how many bytes).
2.9.0 (agent 3.76.0, hub 4.0.0): `itai screen <device>` is a live screen with the mouse, the keyboard,
the clipboard and files, still end to end; `--view-only` only looks. On a strict device an approver is
asked once for each live screen, and the keys and frames are summed up in the audit every 30 s. With an
older agent or hub it shows snapshots as before. `itai login <hub>` keeps the hub's address and the
token in `~/.it-ai/itai.json` (readable by you only) and makes `itai://` links open this program, which
is what **Open in itai** on the dashboard's device page uses; a link names a device and nothing else.
`itai logout` removes both.

When the hub refuses `itai shell` on a device that is not strict, its message
(hub 3.51.0) says that an admin can lower the shell tier or turn on strict governance.

3.33.0: an actor label that is not plain ASCII (an MCP session is named like
`claude-code · host · pid 1`) no longer breaks relayed calls with `502 relay self-call failed: Bad
Header`. `X-IT-AI-Actor` travels percent-encoded (`it_ai_cap::actor_encode`), from the hub (3.53.0)
and from controllers, and the device decodes it for its monitor and audit.
3.33.1: serde_json 1.0.157 (RUSTSEC-2026-0649, RUSTSEC-2026-0650: a `RawValue` read from a map
skipped validation, and crafted input could overflow the stack while parsing).
3.34.0: monitor mode keeps the screen on and unlocked while its window is in front, and leaving
the window locks the device (see Monitor mode).
3.35.0: the monitor's side panel shows every core's use, every network card's status, each disk's
use and I/O, and the temperatures, and scrolls when it does not fit; base64 commands show decoded;
prompts and dialogs show above the monitor and do not lock the device.
3.35.1: a browser whose launcher hands the window to another process and exits (Ubuntu's snap
Firefox) no longer counts as the monitor window closing: that locked the device as soon as someone
clicked the window, and a second `monitor` call opened another window. The window counts as closed
only when the page also stops polling.
3.35.2: it-ai-mcp says when the hub serves a newer it-ai-mcp (hub 3.55.4's `/bin/versions.json`):
the first tool result carries a one-time note with both versions and the download link, so an AI
using an old copy knows it may lack newer tools. Silent with an older hub.
3.35.3: monitor mode ends only when a person ends it. When its window closes, hangs or loses the
front and nobody has touched the keyboard or pointer (idle time from Windows, macOS, GNOME's idle
monitor on Wayland, or xprintidle), the window opens again (at most 5 times in 10 minutes) or the
mode waits for it to come back, instead of turning off and locking: an update notice or a portal
dialog on Ubuntu closed it that way. Unknown idle time keeps the old behaviour. Monitor mode now
survives an agent restart or reboot (~/.it-ai/monitor.on), agent.log gives each monitor line a UTC
time and the reason it ended, and the device report says when monitor mode is on, a reboot is
pending, or update pop-ups (update-notifier, GNOME Software) are enabled.
3.35.4: the monitor page shows "Update agent to X" when the hub (3.55.4+, /bin/versions.json,
checked every 10 minutes over https) serves a newer agent. The person at the device clicks it, the
agent installs the hub's signed build as the hub's own update would and restarts, and monitor mode
comes back on the new version. The update is written to the monitor and to agent.log.
3.35.5: approvals on the device. While monitor mode is on, the monitor asks the hub (3.55.6+)
every 3 s which approvals wait for this device and shows each as a card with every detail (action,
the command, decoded when base64, who asked and through which token, why it was held, when it was
asked and when it expires) and Allow and Block buttons. The hub takes the decision only for this
device's own approvals and records it as made by "the person at <device> (on the device)"; the
monitor and agent.log record it too. One tap, no second factor: anything running as the signed-in
user could press it, so strict governance never takes a decision from the device, and the hub
setting `device_approvals=off` turns it off.
3.35.6: the Linux installed-software list is complete. Live analysis used to send the first 60
lines of `apt list --installed`; it now sends every package as tab-separated rows (name, version,
arch, installed by a person or as a dependency, source) from dpkg, rpm, pacman or apk, plus snap
and flatpak apps. Hub 3.55.9 shows it as a filterable table.
3.36.0: the dashboard shell goes straight over the LAN. When the browser and the device are on one
network, the dashboard offers the device a WebRTC data channel; the hub carries only the offer and
the answer (addresses and DTLS fingerprints), and keys and output then go between them over UDP,
DTLS-encrypted end to end, with "LAN direct" shown on the terminal. The device offers only its
private IPv4 addresses (ICE-lite, on UDP at its LAN port; on Windows the rule "IT-AI LAN direct
(WebRTC)" allows that port from the local subnet only, added at the first such shell). A browser
on another network, a channel that does not open within 15 s, or one that drops, keeps or goes
back to the hub route from where the terminal is. The shell is still opened through the hub (its
checks and audit unchanged), and the hub keeps reading the output for the session recording.
Under strict governance the device refuses the channel. Needs hub 3.56.0.
3.37.0: an agent can take back its own approval request. When it changes its mind, the MCP tool
`withdraw_approval(id, reason)` (or `itai withdraw <id> [reason]`) withdraws a request that is
still pending, so nobody has to deny it: it never runs, and the dashboard's Approvals shows it as
withdrawn, by whom and why. Only the token that asked may (the same agent after its MCP restarts
too, not another agent of the same owner), and only before anyone decides. Needs hub 3.57.0.
3.38.0: the monitor shows whether the device can reach the hub, and a clock. A pill at the top
reads "Live · hub connected" (green, pulsing), "Reconnecting… hub last reached N s ago" (amber, after
12 s without an answer) or "Not connected" (red, after a minute), and "Agent not responding" when
the agent itself stops answering the page; beside it the device's time ticks with seconds, so a
frozen screen is plain to see. While the monitor is up the hub is checked every 3 s.
3.39.0: the controllers say why a device is not reached LAN-direct. `push_file` names its route and,
when it took the hub, the reason ("LAN-direct not used (192.168.1.20:8765: no route to host)…").
The new MCP tool `lan_check(device)` (and `itai lan <device>`) probes afresh and lists each LAN
address the hub knows, the local address this computer would use to reach it, the error, and a
hint: macOS Local Network permission for "no route to host", a VPN or zero-trust client, Wi-Fi
client isolation or a firewall for timeouts. The probe now allows 0.8 s to connect and 3 s in all.
3.40.0: files move between IT-AI instances (two hubs: another team, the sandbox, a customer).
`share_file(device, path)` (`itai share <device> <path>`) on hub A answers a share bundle,
`itai-share:…`, a secret good for 60 minutes and 3 downloads by default (privileged: a human may
approve it); `fetch_share(device, bundle)` (`itai fetch-share <device> <bundle>`) on hub B has its
device pull the file. When the two devices share a network the pull is LAN-direct: device B calls
device A's new `/share` endpoint with a capability hub A signed for that one path (single use, kept
spent on disk across restarts, refused under strict governance), trusting only hub A's CA. Otherwise
it takes hub A's link, `/m/s/<id>/<name>`, with the secret in a header; hub A streams the file from
the device in 8 MiB ranges (`/download?offset=&len=`). Either way the file is kept only if its
sha256 matches, and the result says which way it came. `list_shares` / `itai shares` and
`revoke_share` / `itai unshare <id>` manage them. Also `itai monitor <device> on|off`.
3.41.0: `net_check(device)` (`itai net <device>`, hub 3.63.0) says whether a device itself is on the
internet, and if not, where it stops. The agent's new `GET /net-check` runs every check from the
device at once, in about 4 s: default gateway and whether it answers ping, TCP to 1.1.1.1 and 8.8.8.8
(no DNS), DNS for www.google.com and github.com, HTTPS to a captive-portal probe (expects 204) and to
Cloudflare's trace (public IP and country), proxy settings (environment, and the system's on macOS and
Windows, passwords removed) and VPN/tunnel interfaces that are up. A one-line verdict names the stop:
captive portal, TLS inspection (an untrusted certificate issuer), DNS not working, outbound blocked,
no internet beyond the LAN, or offline. Read-only; `itai net` exits 1 when the device is not online.
3.42.0: clipboard and files in the live view (hub 3.65.0). `GET /clipboard` reads the desktop's
clipboard (text, or the files copied in Explorer / Finder / a file manager), `POST /clipboard` writes
text or a file list, and `POST /clipboard/file?name=` saves a file in the signed-in user's Downloads
(never overwriting: `name (2).ext`) and puts it on the clipboard, ready to paste into a folder or a
chat. A Windows service hands the clipboard to its SYSTEM helper in the console session. The hello's
`screen` capability gains `"clipboard": true`. Details: [docs/SCREEN-PROTOCOL.md](docs/SCREEN-PROTOCOL.md).
3.43.0: MCP tools `clipboard_read(device)` and `clipboard_write(device, text | files, paste)` (hub
3.66.0, agent 3.42.0). `paste` presses the paste keystroke in the focused window afterwards: faster and
safer than `type_text` for long, multi-line or non-ASCII text. Both are `input` tier, the read too,
since a clipboard often holds a password. No change to the agent itself.
3.44.0: move to another hub (hub 3.67.0). `POST /move {hub, token}` (relay only; refused under strict
governance) checks the new hub from the device first: it is an IT-AI hub serving agent 3.44.0 or
later, not the current one under another name, it takes the enrollment token, and it accepts the
credential it issues. Nothing changes until all of that holds. The agent then restarts on the new hub.
Its first answered poll makes the move final: the old hub's schedules and VPN exit are dropped
(schedules are kept in `~/.it-ai/schedules.moved.json`) and the old hub is told to remove the device.
With no answer in 5 minutes, or after 5 starts, the agent goes back to the old hub with its old
credential and reports why. The autostart entry keeps its first `--relay`: `~/.it-ai/hub-move.json`
(0600) says which hub that address stands for. Running an install command with a token overrides it.

3.45.0: browse through a device (hub 3.68.0). `itai socks <device> [--port 1080] [--minutes 480]` serves a
SOCKS5 proxy on 127.0.0.1 of the computer it runs on; its connections, and its name lookups, come out of
the device's network. Nothing to install (one file) and no router port to open. The hub authorizes it once
(action `socks`, privileged: approved in the dashboard) for the SHA-256 of a secret `itai` makes, and the
traffic then goes end to end (E2E1), so the hub sees only how much and when. It never falls back to the
plain relay. TCP only (no UDP, so no QUIC). The device's own loopback and link-local addresses, cloud
metadata included, are refused; the rest of its LAN is reachable. It ends on Ctrl-C, at its time limit, when
the token is revoked, when the device restarts, or 2 minutes after `itai` disappears. Refused where
commands are off (`SCREEN_EXEC=0`) and under strict governance. For everyday or phone use, the VPN exit is
faster.

    itai socks orin
    curl --socks5-hostname 127.0.0.1:1080 https://ifconfig.me

3.46.0: `itai socks` goes straight to the device when it can (hub 3.70.0): over the LAN, or over the internet
through both routers (WebRTC: ICE, DTLS, SCTP over UDP; crate `it-ai-p2p`). The offer and answer cross end to
end sealed, so the hub cannot put itself in between. It says which way it took; where the networks block it
(two strict NATs, UDP blocked) the hub carries the traffic as before, and it changes over either way without
losing a connection. `itai` still checks in through the hub every 30 s, so revoking its token ends a direct
proxy too; so does the hub being away for 2 minutes. `--relay` never goes direct. Each end sees the other's
IP address, and the hub's UDP port sees both.
3.59.0: reads the model, firmware and weak settings of other devices on the network, IT and OT, when the hub's admin
turns that on for the network ("Looking at other devices on the network"). A sweep tries one port per address first and
the rest only where something is there. A KVM appliance reports itself to the hub.

3.58.0: Remote control goes straight over the LAN. When the browser and the device are on one network,
the live screen, mouse and keyboard use a WebRTC data channel (as the dashboard shell does since
3.36.0) and no longer pass through the hub, with "LAN direct" in the viewer's status line. The hub
still decides: it says whether the viewer may use the mouse and keyboard, and the device closes a
channel the hub has not renewed for 30 s. No LAN path, or a channel that drops: the hub route, in the
same session. On Windows the firewall rule for it needs an elevated agent (the Windows service).
Refused under strict governance. Protocol: docs/SCREEN-PROTOCOL.md. Needs hub 3.87.0.

Design: [docs/PQ-CHANNEL.md](docs/PQ-CHANNEL.md) section 6. SOC 2 mapping:
[docs/SOC2-CONTROLS.md](docs/SOC2-CONTROLS.md).

## Developer tools, SSH keys and startup items (3.47.0)

The five-minute analysis has a `devtools` section: what a software inventory misses on a developer's machine.

| Kind | What |
|---|---|
| `extension` | VS Code, Cursor, Windsurf, VSCodium, Antigravity and Trae extensions, remote ones too |
| `tool` | nvm and its Node versions, uv and its tools, global npm and bun packages, pipx, cargo |
| `ssh-key` | keys in `authorized_keys`: type, SHA256 fingerprint, comment, options |
| `startup` | launchd agents and daemons, systemd services, desktop autostart, Run keys, Startup folders, sign-in tasks |
| `job` | cron, systemd timers, timed launchd jobs, scheduled tasks |
| `note` | what could not be read, such as other people's files when the agent is not root |

Tab-separated after a `#dev` header: kind, name, version (or when it runs), user, source, path, detail, flag.
The flag is a hint to look, not a verdict: Apple's name outside `/System`, a program in a temporary folder,
a command that downloads and runs code or hides itself.

It only reads files, and runs nothing it finds in a home folder. Keys are sent as fingerprints; in commands,
what looks like a secret becomes `***`. Hiding goes by names and shapes, so keep secrets out of command lines
anyway. Distribution units in `/usr/lib/systemd` and Windows' own tasks under `\Microsoft` are left out.
Not covered: browser extensions, JetBrains plugins, WSL.

A Mac's `packages` are now its applications with their versions as well as Homebrew's. It was one or the other.

Agents read it with `system_report`, kind `devtools` (hub 3.72.0).

## The assistant for the person at the computer (macOS and Linux: 3.61.0)

An icon in the tray (Windows), the menu bar (macOS) or the panel (Linux) with **Ask AI…**, which looks into a problem and
offers a fix to apply, and **Request Admin…**. It needs an enrolled agent: the hub answers.

- macOS and Linux run it as a second process of the agent, in the session of the person signed in at the screen and as
  that person, also when the agent is a root service. It follows who is signed in, comes back when it ends, and ends with
  the agent (`crates/agent/src/assist.rs`).
- macOS shows the pages in a window of its own. Linux opens them in a browser: an app window with Chrome, Chromium, Edge or
  Brave, otherwise the default browser.
- Linux desktops that show no such icons (GNOME without the AppIndicator extension) have it in the app menu, as
  **IT Assistant**. The headless build has no icon.
- The pages act only with a key that is new at each start and that only the icon gives out, so neither a website nor
  another account on the computer can use them through the loopback port. After an agent restart, open the window again.
- There is no Quit on macOS and Linux: the icon belongs to an agent that IT manages.
- Not there: Windows with the agent as a service (below), and Remote Desktop or SSH sessions.

## Windows service (3.50.0)

On Windows `--install` made a scheduled task that ran at sign-in, so a restarted computer stayed offline until
someone signed in. It now makes a real service, `IT-AI`: it runs as SYSTEM, starts with Windows, and Windows starts it
again after a crash or an update.

    it-ai.exe --install

From an administrator's prompt, SSH included. With nothing else it takes over from the agent already installed for that
account: same hub, name and device. With `--relay` and a token (the dashboard's install command) it enrolls. The hub
(3.78.0) has it as **Start before sign-in…**; there, an agent that is not an administrator makes Windows ask on the
device's screen (`POST /boot-service`).

- The program goes to `C:\Program Files\IT-AI`, the identity to SYSTEM's profile: only administrators can change either.
- The old agent stays until the hub has heard from the service. After 2 minutes without that everything is put back and
  setup exits with code 12. Afterwards its autostart, its process and its copy of the credential are removed.
- Commands run as SYSTEM. Live screen and the clipboard go through a helper in the console session, which also sees the
  sign-in screen. Monitor mode and the tray icon need the signed-in user's own agent and do not work. `winget` sees the
  apps installed for all users.
- The service refuses an update to an agent older than this one, which could not run as a service.
- `--uninstall` as administrator, or **Dissolve**, removes it. Tasks made by older agents keep working as they did.
- Tested on Windows by `.github/workflows/windows-service.yml`.

## Commands as a regular user (3.52.0)

`/exec` and `/jobs/start` take `"as_user": true`, which the hub (3.80.0) sets for a token whose
commands may only run as a regular user. The agent never falls back to its own account when that
is an administrator: it answers with the reason instead. The answer names the account (`ran_as`).

| The agent runs as | The command runs as |
|---|---|
| a regular user | that user |
| root, Linux | the person signed in at the screen; with nobody there, `it-ai-user`, a limited account with no password that the agent makes when it is first needed |
| root, macOS | the person signed in at the screen; with nobody there it is refused |
| Windows service, or an administrator | the signed-in person, without their administrator rights; with nobody signed in it is refused |

On Linux `sudo`, `su` and other set-user-id programs give such a command nothing. When the agent is
root, membership of groups such as `docker` does not count either, and none of the agent's
environment is passed on. A background job started this way sees and ends only jobs of its kind.

What it is not: a separation from the person whose account it is. The command can read and change
that person's files and start programs in their session, so where that person can become an
administrator without being asked (`sudo` without a password, for example), a determined program
can use that. An account without such rights, or a server where `it-ai-user` is used, is stricter.

## Restarting the agent (3.51.0)

`POST /restart` restarts the agent, not the computer. The hub (3.79.0) has it as **Restart agent…** in the Control tab.
The agent starts its own replacement, so it comes back however it was installed. It first runs its program with
`--version`; when that fails it refuses, says why, and keeps running.

`GET /restart`, and `start` in the hello, say what would start it again: `after_boot` is `boot`, `signin` (someone has
to sign in first) or `never`; `watched` is whether a service manager starts it again when it ends. The hub warns from
these before it restarts the agent or the computer. Linux is asked through systemd (`is-enabled`, the unit's main
process), so an agent run by a unit of another name counts. A container's own restart policy cannot be seen from inside.

Also fixed: on a Windows account with no `Run` registry key yet, `--persist` wrote no autostart entry and did not say so.

## An update that never ended (3.49.1)

A relay agent compares its own binary with the hub's every two minutes and updates itself, with no approval. That
download had no time limit, so one cut off silently (a computer going to sleep, a network change) held the "one update
at a time" slot for good: the agent stopped updating and answered the hub's **Update** with "an update is already in
progress". It now gives up after 60 seconds without data and tries again. An older agent in that state needs its
service, or the computer, restarted once.

Failed policy fetches no longer write the relay URL, which carries the device's credential, to `agent.log`; copies
already there are overwritten at the next start.

## Which network a device is on (3.49.0)

The five-minute analysis' `network` section now starts with a `#net` line: the router, the interface the default
route uses, and the Wi-Fi name if that interface is on Wi-Fi. The table under it has the router's hardware address,
which is how a hub (3.77.0+) tells apart two networks that both use 192.168.1.x.

The name comes from `iwgetid`, `iw` or `nmcli` on Linux, `netsh wlan` on Windows (matched to the default route by
hardware address, so it is right through a Hyper-V switch too) and `ipconfig getsummary` on a Mac. It is empty on a
cable, and where the system keeps it from a service: recent macOS does, and Windows may with location turned off.
Nothing is sent to other devices.

## Run as root from the dashboard (3.48.0, Linux)

An agent that runs as an ordinary user can be made the root service without anyone at the device: an admin
types an account (root, or one that can use sudo) and its password in the dashboard (hub 3.76.0).

- The device's own `sudo` or `su` checks the password, with its own rules, lockout and log. One try per
  request, and after three wrong ones the agent refuses for 15 minutes so the account is not locked.
- The page seals the password to a one-time key of the device (P-256, HKDF-SHA256, AES-256-GCM). It is given to
  `sudo` or `su` on a private terminal: never a command line, environment, file or log. This does not protect
  against a hub that serves a changed page.
- `--root-setup` (internal) then copies the agent to `/usr/local/bin/it-ai-agent`, unless its file is already one
  only root can change, moves its identity to root's `.it-ai`, and starts `it-ai.service`. The user's agent stays
  until the hub has answered the new one; after 2 minutes without that, everything is undone.
- Afterwards commands on the device run as root. Live screen, clipboard and the like need the signed-in desktop
  and may stop working.
- It needs systemd, and is refused under strict governance. On macOS and Windows use `--install` from an
  administrator's terminal: Windows asks for consent on the device's own screen, and this does not get around it.

## End-to-end channel to devices (3.28.0)

With a hub 3.47.0 or newer, the MCP and `itai` reach a device that is not on their LAN through
E2E1: the request is sealed end to end to the device (ML-KEM-768 + X25519, P-256 in FIPS builds,
AES-256-GCM, both ends proving themselves with ML-DSA-65) and the hub relays it without being able
to read it. The hub still authorizes every operation (it grants a per-operation capability after
its tiers, deny-list and approvals, and the device enforces it), so it still sees what runs, but
not the output, the files or the screens. Design: [docs/PQ-CHANNEL.md](docs/PQ-CHANNEL.md) section 4.

- Each device makes its key on first start (`.it-ai/device-mldsa.key`) and the hub vouches for it.
  A controller pins each device's key on first use in `~/.it-ai/known-devices.json` and refuses a
  device whose key changes; remove its line after a reinstall or re-enrollment.
- `HIVE_E2E`: `prefer` (default), `require` (never fall back to the hub in the clear), `off`.
- Operations that wait for a human's approval, and the dashboard's live screen and shell, still go
  through the hub as before. `itai shell` (3.31.0) is end to end.

## Post-quantum channel to the hub (3.27.1)

The agent, the MCP and `itai` now talk to a hub 3.45.0 or newer through HC1 (3.27.0 used a path
the hub's proxy does not pass on; use 3.27.1), a channel inside
TLS that uses only post-quantum or hybrid cryptography: ML-KEM-768 + X25519 key exchange (P-256
in the FIPS build), HKDF-SHA-384, AES-256-GCM, and the hub's ML-DSA-65 key to prove it is the
hub. Relay polls, replies, file transfers, approvals and every `/m` call ride in it; the proxy
in front of the hub sees only `/m/pq/v1/call` and sizes. Design and wire format:
[docs/PQ-CHANNEL.md](docs/PQ-CHANNEL.md).

- **Hub key pinning.** The hub's key is pinned the first time it is seen, in `hub-keys.json`
  under `~/.it-ai/` (the agent's own `.it-ai/` for the agent), or fixed with
  `HIVE_HUB_KEY=<fingerprint>` (shown at `GET /m/pq`). A hub offering a different key is
  refused. If a hub is re-keyed on purpose, delete its line or set `HIVE_HUB_KEY`.
- **`HIVE_PQ`**: `prefer` (default) uses HC1 when the hub has it and plain HTTPS for an older
  hub, but only while that hub has no pin: a pinned hub that stops offering HC1 is refused as a
  downgrade. `require` refuses plain HTTPS; `off` turns HC1 off.
- On a refusal the MCP and `itai` exit with the reason. The agent keeps running but does not
  contact the hub, and logs why, until the pin or the hub is fixed.
- Agent updates are still downloaded over HTTPS: they are public and are checked against their
  ML-DSA-65 signatures before they are installed.

## MCP: hub token as a Bearer header (3.26.5)

With `HIVE_MCP_TOKEN` unset, `it-ai-mcp` no longer puts an empty `mtok=` in its hub URLs, so a
token sent as `Authorization: Bearer` (hub 3.43.2+), for example one a proxy adds, is used.
Before, the hub saw the empty `mtok` and ignored the header.

## Monitor window on Linux uses Firefox first (3.26.4)

On Linux the monitor opens in Firefox, which the common desktops ship, so it never needs a
browser installed. Chrome, Chromium, Edge or Brave are used only where there is no Firefox
(`IT_AI_MONITOR_BROWSER` still wins over both). The monitor's own Firefox profile is preset to
open straight to the page: no welcome or privacy tab, default-browser question or
crash-restore prompt. It runs beside the person's own Firefox without touching their profile.

## Monitor window: Firefox on Ubuntu, white window, and status (3.26.3)

- **Firefox snap.** With no Chromium browser installed, the monitor falls back to Firefox. On
  Ubuntu that is a snap, which may not read a profile under `~/.it-ai`; its profile now lives
  in `~/snap/firefox/common/it-ai-monitor`.
- **A browser that cannot open is skipped.** One that exits with an error within ~3 s is
  passed over for the next candidate, instead of the agent reporting a window nobody sees.
- **No GPU on Linux.** Kiosk Chromium starts with `--disable-gpu`: on Ubuntu 24.04 (Wayland)
  it opened as a blank white window.
- **Is the window up?** Turning monitor mode on again while it is on answers whether the page
  is showing, has stopped refreshing, or never loaded. The browser's output is in
  `~/.it-ai/monitor-browser.log`.

## Monitor window on Linux: no keyring prompt (3.26.2)

A Chromium browser (Chrome, Chromium, Edge, Brave) opened for monitor mode now starts with
`--password-store=basic`. Its monitor profile is new, and on Ubuntu GNOME it otherwise asked to
unlock the login keyring, a prompt that sat in front of the full-screen window.

## Windows: no Visual C++ Redistributable needed (3.26.1)

The Windows binaries (`it-ai.exe`, `itai.exe`, `it-ai-mcp.exe`) link the C runtime statically
(`.cargo/config.toml`), so they start on a fresh Windows 10/11 with nothing installed first.
Up to 3.26.0 they needed `VCRUNTIME140.dll`, and a clean machine stopped with "The code
execution cannot proceed because VCRUNTIME140.dll was not found". The release build checks
that no Windows binary imports a VCRUNTIME/MSVCP DLL.

## Extra screen: this computer's monitor for a Mac (3.65.0, Windows 3.66.0)

A Mac running RubberMAC uses this computer's monitor as one more screen (hub 3.96.0). The Mac makes the
picture and sends it straight to the agent over the local network; the agent shows it full screen
and puts the monitor back at the end. No SSH server, no new login, and nothing of the picture goes through
the hub.

- **Turned on by the owner**, per device, in the dashboard. On Linux a root agent then installs mpv from
  the system's own packages and opens its port (TCP 8768) in ufw or firewalld when one is on. On Windows there is
  nothing to install; an agent with administrator rights adds one firewall rule for this program and the local
  subnet, and removes it when it is turned off. The dashboard says "ready", or
  what is missing.
- **A read-only device token can use it**, for up to 365 days, when it was made with "Can use it as an extra
  screen". The token gives no shell, files, input or view of this computer's screen through it.
- **Esc ends it** at the device, and it stays ended until the Mac's user connects again.
- **Linux with GNOME on Wayland, or X11, and Windows 10 and 11.** macOS answers "not supported yet".

The requests, the ticket and the stream: [docs/EXTRA-SCREEN.md](docs/EXTRA-SCREEN.md). MCP tool: `extra_screen`.

## Monitor mode: show a person at the device what AI agents are doing (3.26.0)

The MCP tool `monitor` (`on: true`) turns the device's own display into a full-screen log of
everything AI agents do to it, for whoever is standing at the machine. A test run on a shared
lab machine, a demo, a supervised fix: the person watching sees each action as it arrives.

- **Left:** every command with its output and exit code (a failed one in red), file reads, writes
  and transfers, screen views, mouse and keyboard input, the interactive shell, agent updates, and
  the notes agents post with `monitor_note` ("Running the backend suite for PR 673, about 5
  minutes. CPU will be high."). Repeating actions (screen polls, typing) show once a minute or so.
- **Who did it:** each line names the agent that sent it, so several agents working on one device
  stay apart, each in its own colour, with a legend of who was active in the last 10 minutes. The
  name is the MCP's session token label (client, host, process), or the token's name; an approved
  action says who approved it. It is a label for the display and authorizes nothing.
- **How each agent got here:** every line, and the legend, says whether that agent came through
  the hub relay or LAN-direct (with its address); a local program shows as "this machine".
- **Which hub:** the top bar names the hub and whether the device is connected to it (heard from it
  in the last 30 s) or when it last was.
- **Right:** CPU, RAM and network, every 2 seconds: from agent 3.35.0 each core's use (red at 85% and
  over, yellow at 60%) and each network card one by one (up or down, its addresses, MAC, MTU, link
  speed on Linux, current rate and totals; loopback left out, cards that are up and busiest first).
  Also from 3.35.0: each disk (one row per device, system drive first; snap images, overlays and
  memory file systems left out) with how full it is and its read and write rate, and every
  temperature sensor the agent can read, hottest first (often none on Windows, where reading the
  sensors needs admin rights). The panel scrolls when it does not fit the screen.
- **Commands sent base64-encoded show decoded (3.35.0):** PowerShell's `-EncodedCommand` (any of
  its spellings) and payloads a command decodes itself (`echo … | base64 -d | sh`,
  `[Convert]::FromBase64String`), marked "decoded from …". Display only: what runs is the command
  as sent.
- **Prompts and dialogs stay visible (3.35.0):** switching from the monitor to an elevation or
  password prompt, or to a dialog, does not lock the device; the top bar says a prompt is waiting.
  That is the Windows secure desktop (UAC, Ctrl+Alt+Del), consent.exe, the credential prompt or
  any dialog window; on macOS SecurityAgent and the other authentication prompts; on Linux a polkit
  password prompt, or on X11 a dialog window. On Windows a dialog that opens while the monitor is
  up is made topmost so it shows above it, and put back when the monitor closes (a dialog of an
  elevated program cannot be moved by the agent).
- **The person at the device can close it:** the Close button or Esc. That turns monitor mode off;
  an agent's next `monitor_note` gets "the person at this device closed the monitor", and an agent
  can turn it on again with `monitor`.

`monitor` is a `change` (it takes over the display); `monitor_note` is a `read`, and is dropped
while monitor mode is off. `on: false` closes the window; a second agent turning it on while it is
already on is noted, not reopened. The window is a kiosk browser the agent starts and closes (Edge
on Windows; Chrome, Edge, Chromium or Brave on macOS; Chromium, Chrome, Edge, Brave or Firefox on
Linux), or `IT_AI_MONITOR_BROWSER`. With none of them, the default browser in a normal window,
which turning the mode off cannot close (the page then says it is off). It needs a signed-in
desktop: a Windows agent installed as the boot service (`--install`, session 0) refuses; use
`--persist`. The page is served on the agent's loopback port behind a random key made each time
the mode is turned on, so another local user cannot read the log. Needs hub 3.44.0: the hub sends
the actor with each relayed request (`a`), and the MCP sends `X-IT-AI-Actor` on LAN-direct calls.
Older agents answer the hub's `/m/monitor` with a clear "update the agent" error.

**A screen saver that locks (agent 3.34.0).** Once the monitor window has been in front (focused
and visible), the display stays on and the session does not lock on idle for as long as it stays
in front: the page takes a browser screen wake lock, and the agent holds its own (Windows
`SetThreadExecutionState`, macOS `caffeinate`, Linux `gnome-session-inhibit` or `systemd-inhibit`).
Leaving it in any way locks the device with the OS's own lock screen, so getting back to the
desktop takes the user's login password (or whatever that lock screen accepts: PIN, Touch ID, a
smart card); the agent never sees a password. What locks it: Esc or the Close button; switching
to another window or desktop for more than 1.5 s; the browser closing, crashing or hanging (no
poll for 8 s); and an agent turning the mode off. Locking uses `LockWorkStation` on Windows, the
login framework's `SACLockScreenImmediate` on macOS (then Ctrl+Cmd+Q, then display sleep), and
`loginctl lock-session` on Linux (then the GNOME or freedesktop screen saver, `xdg-screensaver`,
`dm-tool`); each lock, or a failure to lock, is a line on the record. Until someone has brought
the window to the front (a browser started in the background may open behind other windows),
nothing is held and nothing locks, and `monitor` says so. The top bar shows "Closing or leaving
this screen locks the device" while it applies; the hub's answer to `monitor` says whether this
device can lock at all.

## Push a local file onto a device

`push_file(device, local_path, remote_dir?, compress?)` sends a file of any size, in parts
(`it-ai-mcp` 3.21.0 with hub 3.38.0 and agent 3.21.0; the wire contract is
[`docs/CHUNKED-TRANSFER.md`](docs/CHUNKED-TRANSFER.md)).

- The file is hashed in one streaming pass and then read one 16 MiB part at a time as each is
  sent, so memory stays at a few parts whatever the file size. Each part carries the sha256 of
  its bytes, and the device replaces the destination only when the whole file's sha256 matches.
- On the same LAN (the device's route is LAN-direct, see above) the parts go straight to the
  agent, 4 at a time, each with its own hub-signed capability: `POST /xfer-start`, then
  `PUT /xfer-part?xfer=&i=&sha256=&enc=`, then `GET /xfer-status` until it is done. The bytes
  never touch the hub. If any LAN call fails, the transfer carries on through the hub under the
  same transfer id, and the device keeps the parts it already has.
- Otherwise the parts go through the hub, 6 at a time: `POST /m/xfer/open`, then
  `PUT /m/xfer/<id>/part/<i>`, then `GET /m/xfer/<id>/status`. The hub hands each part on to the
  device as it arrives and keeps only a small window of them. A `429` is retried; after a network
  error the tool opens the transfer again with its id and sends only the parts neither the
  device nor the hub has.
- `compress`: `auto` (default) sends a part as zstd when that makes it at least 10% smaller, and
  stops trying for the rest of the file when the first part does not shrink; `off` sends the
  bytes as they are.
- There is no overall time limit: the tool fails only after 3 minutes in which no part landed
  and the device made no progress. The answer gives the bytes, the saved path, the route (`lan`
  or `hub`), the duration, MB/s, and how much zstd saved when it was used.
- A hub or agent too old for chunked transfer (`/m/xfer/open` answers 404 or `legacy: true`)
  gets the old stage-and-pull path, which reads the whole file into memory and waits up to
  10 minutes. `dry_run: true` asks the hub about `push-file` and sends nothing.
- The hub tiers it as `upload` (change); an approval, when policy asks for one, is waited for
  the same way as for every other tool.

## Fetch a published file onto a device

`fetch_url(device, url, sha256, dir?, name?)` (`it-ai-mcp` 3.16.0, needs hub 3.30.0) has the
device download a file from a public https URL itself, and keep it only if its sha256 matches.
Prefer it over `upload_file` and `push_file` for anything already published, such as release
assets and CI artifacts: the bytes go from the source straight to the device, not through your
machine or the hub.

- The tool calls `POST /m/fetch-url?target=&url=&sha256=[&dir=][&name=]`, then polls
  `GET /m/file-status?target=&job=` (the status `push_file` polls) until the device is done, and
  returns `fetched <bytes> bytes to <path> (sha256 verified)` or the error. It waits up to
  16 minutes; the agent gives up on a download after 15.
- `url` must be https, name a host by its DNS name (no IP address, `localhost`, `.local`,
  `.internal` or `.localhost`), and carry no credentials, query string or fragment. The hub
  refuses anything else with a message naming the rule.
- `sha256` is required, 64 hex characters. `name` defaults to the last segment of the URL;
  `dir` defaults to the agent's share folder, else the user's home, inside the same sandbox as
  `upload_file`.
- The hub tiers it as `upload` (change), like `push_file`.
- On the device (agent 3.16.0), `/fetch-file` — the endpoint both `fetch_url` and `push_file`
  use — requires a 64-hex `sha256` (400 `need sha256: 64 hex characters`; before 3.16.0 an
  empty one skipped the check). It follows redirects itself, at most 5, and only https → https,
  so a GitHub release asset (which redirects to a signed storage URL) works and a downgrade to
  http is refused. The file is written to `<name>.part` and renamed only when the hash matches;
  the `.part` is deleted on any error. Error messages never show a URL's query string, and a
  mismatch reports only `sha256 mismatch`, never the hash the agent computed.
- A `fetch_url` request carries `"public": true`, and the agent then holds the download to the
  public internet itself, since the hub checks only the first URL and only its name. The hub's
  host rule (https, a DNS name, no IP address, `localhost`, `.localhost`, `.local`, `.internal`
  or single-label name, no username or password) is applied to the URL and to every redirect
  target, so a public server cannot redirect the device to `https://192.168.1.1/` or
  `https://router.local/`. Names are resolved through a resolver that keeps only public
  addresses: loopback, private (10/8, 172.16/12, 192.168/16), link-local (169.254/16,
  fe80::/10), CGNAT 100.64/10, 0.0.0.0/8, 198.18/15, multicast, broadcast, unique-local
  fc00::/7, and IPv4-mapped, IPv4-compatible and NAT64 (64:ff9b::/96) forms of those are
  dropped at connect time. A name with nothing left fails with `the host resolves only to
  non-public addresses`, which also covers a public name that resolves to, or rebinds to, a LAN
  address. `push_file` does not set the flag: it pulls from the hub's own URL, which is
  `http://<hub LAN address>:<port>` when `HUB_PUBLIC_URL` is unset.

## Chunked file receive (agent 3.21.0)

From 3.21.0 the agent receives a pushed file in parts, so there is no file size limit, a dropped
connection costs only the parts not yet confirmed, and on the same LAN the parts never touch the
hub. The wire contract is [`docs/CHUNKED-TRANSFER.md`](docs/CHUNKED-TRANSFER.md). On the device:

- `POST /xfer-start` names the transfer (`xfer`), file (`name`, `dir`, `size`, `sha256`) and its
  parts (`part_size` up to 32 MiB, `parts`). The destination is resolved exactly as for
  `/fetch-file`: the same sandbox, the folder must exist, the name is reduced to its basename
  (`../x` lands as `x` in the folder; a `dir` outside the share is refused). Parts are written at
  their offsets into `<name>.itai-part`, and `<name>.itai-xfer` records which parts are in, rewritten
  after every part. Starting the same `xfer` and `sha256` again, even after an agent restart, keeps
  the parts already written; the answer lists them in `have`.
- With `pull` (the hub route) the agent pulls the parts from the hub itself, 4 at a time by
  default: a `204` is asked again at once, a network error backs off from 1 s to 15 s, a `404`/`410`
  (cancelled or expired) stops the transfer, and it gives up after 10 minutes without a new part.
  Each part is acknowledged to the hub only after it is written to disk.
- `PUT /xfer-part?xfer=&i=&sha256=&enc=identity|zstd` (the LAN route) carries one part as the raw
  body, at most `part_size` + 1 MiB. An unknown `xfer` is 404, a part already received answers
  `{"ok":true,"dup":true}`.
- Every part, pulled or pushed, is decoded (zstd if marked) into one part-sized buffer and must
  have exactly its expected length and sha256 before anything is written; a part that fails is
  refused and the file is untouched.
- When every part is in, the agent hashes the whole file: a match renames it over the destination
  (an existing file is replaced, as with `/fetch-file`), a mismatch deletes both files and reports
  `sha256 mismatch`.
- `GET /xfer-status?xfer=` reports `done`, `success`, `bytes`, `parts`, `have_count`, the first 64
  `missing` parts, `path` and `error`.
- All three are privileged endpoints like `/fetch-file`; over the LAN they need a hub-signed
  capability (`upload` for start and part, `download` for status).

## Background jobs

A job is a long-running command on a device (a dev server, a build) that outlives the ~65 s
limit of a single exec. Start it, read its output as it grows, stop it; each is a separate short
call. The wire contract is [`docs/JOBS-API.md`](docs/JOBS-API.md).

```sh
itai job start <device> [--cwd DIR] -- <command…>   # prints the job id
itai job logs  <device> <id> [--offset N] [--follow]
itai job stop  <device> <id>
itai job list  <device>
```
- The words after `--` are joined with spaces and run by the device's shell, so inner quoting
  is lost: `-- sh -c 'a; b'` does not work. Pass a compound command as one quoted argument:
  `itai job start dev -- 'for i in 1 2 3; do echo $i; sleep 1; done'`. (`itai exec` behaves the same.)
- `job logs` prints the output from `--offset` (default 0), then `[next offset N · running]` or
  `[next offset N · exited <code>]` on stderr; pass that offset back to read only what is new.
- `--follow` keeps reading from the returned offset, waiting 2 s whenever it has caught up,
  until the job has exited and all output is read, then prints `exit code: <n>`.
- `job stop` ends the job **and its child processes**.

MCP tools, same operations:

| Tool | Returns |
|---|---|
| `job_start(device, command, cwd?, workspace?, dry_run?)` | job id, pid and log path (a command off the hub's allowlist waits for approval first); with `workspace: true`, also the scratch folder |
| `job_logs(device, id, offset?)` | a JSON line with the next `offset`, `running`, `exit_code`, `eof`, `size`, then the output text |
| `job_stop(device, id)` | whether it was running, and the exit code |
| `job_list(device)` | id, running or exit code, pid, start time (unix secs), command |

`job_start` with `workspace: true` runs the job in a scratch folder that is deleted when the job
ends (its path is also in the job's `IT_AI_WORKSPACE`); it needs agent 3.16.0, and with an older
agent the tool says the job ran without one. If the folder can't be deleted when the job ends (on
Windows, a background process the job left running still has it open or as its working directory),
the agent keeps retrying in the background from 3.18.0: 30 s after the job ended, then backing off to
every 10 minutes, until it goes or the agent exits; until then the job's status and `/jobs/list` row
carry `"workspace_pending_removal": true` (`job_list` / `job_logs` show it). The agent also removes
anything in `workspaces/` older than 24 h at start and every hour, never the workspace of a job that is
still running, and never through a `workspaces` folder that is a link.

On the agent:

- Four endpoints, `POST /jobs/start` (body `{"cmd","cwd"?}`), `GET /jobs/logs?id=&offset=&max=`,
  `POST /jobs/stop?id=`, `GET /jobs/list`. All are privileged like `/exec`, and `/jobs/start`
  answers 403 `remote exec disabled` when the agent runs with `SCREEN_EXEC=0`.
- The command runs through the same shell as `/exec` (`sh -c` / `cmd /S /C`) in its own process
  group, stdin closed, stdout and stderr appended to one file, `~/.it-ai/jobs/<id>.log`.
- Ids are `j` + unix milliseconds + 4 hex chars; anything outside `[a-z0-9]` gets 400, an unknown
  id 404 `unknown job`.
- A logs read returns at most `max` bytes (default 64 KiB, capped at 1 MiB). `eof` is true only
  once the job has exited and the read reached the end of the log.
- Stop: unix sends SIGTERM to the process group and SIGKILL after 5 s; Windows runs
  `taskkill /T /F /PID`.
- The job list is in memory. It keeps the 50 most recent jobs, dropping the oldest finished ones
  (running jobs are never dropped); an agent restart forgets it. Log files stay on disk.

The hub authorizes, deny-list-checks (as a `launch`) and audits `job/start` exactly like an exec;
a read-only MCP token cannot start or stop a job. Jobs are **relay-only** in this version: the CLI
and MCP call the hub's `/m/job/*` routes, not the LAN-direct path. A device needs agent 3.6.0 or
later; for an older one the hub returns `the agent does not support jobs — update it`.

## VPN exit

A device can act as a WireGuard exit, so pass holders browse with its public IP even when it sits
behind CGNAT: the agent dials out to the hub's UDP relay, and the relay only carries WireGuard
ciphertext. It is enabled per device from the hub dashboard, which drives the privileged
`/vpn/status`, `/vpn/apply` and `/vpn/disable` endpoints.

- **Linux only.** Other platforms answer `/vpn/apply` with 400.
- **Requirements: root, `/dev/net/tun`, and iptables, which the agent installs.** No WireGuard
  package is needed. Root means the service install (`--install`); the agent checks for uid 0, so
  `CAP_NET_ADMIN` alone is not enough. When `iptables` is missing it installs it with `apt-get`,
  `dnf`, `pacman` or `apk`, whichever is present. If it cannot, or no WireGuard interface can be
  created, `/vpn/apply` fails with the reason, and the hub dashboard shows it.
- WireGuard is the kernel module when the kernel has it and `wg` (wireguard-tools) is already
  installed. Otherwise it is the agent's built-in userspace WireGuard (Cloudflare's
  [boringtun](https://github.com/cloudflare/boringtun), BSD-3-Clause), which needs only
  `/dev/net/tun`. That covers kernels without the module, such as Jetson (Tegra) and some WSL2 and
  container kernels. `HIVE_VPN_USERSPACE=1` forces the built-in one. `/vpn/status` reports which
  one is running as `backend` (`kernel` or `userspace`).
- **No IPv6 needed.** The built-in WireGuard listens on IPv4 and IPv6. On a kernel booted with
  `ipv6.disable=1`, which refuses IPv6 sockets, boringtun 0.7.1 failed to start at all; the agent
  builds it from `vendor/boringtun` with a patch that listens on IPv4 alone then. IPv6 turned off
  by sysctl (`net.ipv6.conf.all.disable_ipv6=1`) never broke it.
- **The built-in WireGuard is watched and rebuilt when it dies.** boringtun runs on one worker
  thread inside the agent. If that thread panics, only the thread dies, and the exit would
  otherwise stop forwarding while everything else still looks fine. Every 10 seconds, and right
  after every apply, a watchdog checks three things: that the worker thread is still running, that
  a UAPI `get=1` answers with `errno=0` within 2 seconds, and that `itai-wg` still exists. If any
  check fails, the agent tears the device down, releasing every fd it held, and rebuilds it with
  the same key, port and passes, then checks it again. Clients reconnect on their own; nothing is
  re-sent from the hub. Rebuilds back off at 1s, 2s, 4s and so on, up to 60s. After 5 failures
  within 10 minutes the watchdog stops: the device stays down, `health` is `failed`, and `error`
  carries the reason until the next apply from the hub. A disable or a newer apply ends a recovery
  that is still running, so a disabled exit is never brought back. The kernel backend is not
  watched, since the agent runs no threads for it.
  - A worker that is stuck, not dead, cannot be killed. Its TUN queue and UDP sockets are released
    (their fd numbers are kept on `/dev/null`) so that the new device can take the interface and
    port. The thread itself stays parked until the agent restarts.
  - `/vpn/status` reports `health` (`ok`, `recovering` or `failed`), `restarts` (rebuilds since the
    exit was enabled), and `last_failure` (`{at, reason}`, where `at` is in Unix seconds). For a
    panic, `reason` includes boringtun's panic message and location. A panic hook records it only
    for boringtun's worker threads, and passes every panic on to the previous hook.
- **`/vpn/apply` fails instead of answering 200 over a broken exit.** It fails when the interface
  cannot be created, when a pass cannot be added, changed or removed, or when the built-in device
  is unhealthy right after the apply. In those cases the applied state is still saved, and the
  watchdog rebuilds the device with it. The hub dashboard shows the device's `error` in the exit's
  status line. It does not show `health`, `restarts` or `last_failure` yet, although they reach the
  browser unchanged.
- It creates the `itai-wg` interface (`10.77.0.1/24`), turns on IPv4 forwarding, and adds iptables
  NAT and filter rules tagged `it-ai-vpn`. Those rules block the device itself, private and CGNAT
  ranges, and peer-to-peer traffic, and drop any other forwarded traffic to or from `itai-wg`.
  Every apply, and every uplink change (Wi-Fi to Ethernet), first deletes all tagged rules whatever
  interface they named, then inserts the full set at fixed positions at the top of each chain, so the
  peer-to-peer and private-range drops always sit above the accepts. Disabling removes the interface
  and every tagged rule, and stops the built-in WireGuard's threads.
- **MSS clamping is optional.** The two `mangle` rules that clamp TCP MSS to the path MTU need the
  kernel's TCPMSS target, which some kernels lack (a Jetson Orin's Tegra 5.15 build has
  `# CONFIG_NETFILTER_XT_TARGET_TCPMSS is not set`). There the agent logs `no MSS clamping` and
  brings the exit up without them; before, the apply failed. Every other rule must still go in.
- **IPv4 forwarding is put back.** Before turning it on, the agent records the previous
  `ip_forward` value in `~/.it-ai/vpn/ip_forward.before`. If it was `0`, the agent is the reason
  forwarding is on: a tagged rule then drops every forwarded packet that does not involve
  `itai-wg`, and disabling sets `ip_forward` back to `0`. If it was already `1` (a Docker host, a
  router), the agent adds no such rule and leaves it on when disabled. The FORWARD chain policy is
  never changed.
- The agent only receives each pass's public key and preshared key; it never sees a client's
  private key. Pass expiry is enforced on the device too, and the applied state is restored after
  a reboot.
- Apply, disable, the boot resume and the expiry ticker run one at a time. A disable stops a resume
  that is still retrying, and the ticker cannot write back a pass list that a disable or a newer
  apply replaced.
- `scripts/vpn-e2e.sh [userspace|kernel|noipv6]` runs the exit in Docker against a stock WireGuard client
  and checks the handshake, traffic through the NAT, and a clean disable. On the userspace backend
  it also kills boringtun's worker (with the real 0.7.1 panic) and later holds it stuck. Each time it
  checks that `/vpn/status` goes `recovering` and then `ok`, that the client's traffic flows again
  with no apply in between, and what is left after disable: nothing after the panic, and only the
  parked thread after the hang. `noipv6` is the userspace run on a box without IPv6:
  `scripts/seccomp-no-ipv6.json` makes every IPv6 `socket()` fail, as `ipv6.disable=1` does. The
  hub relay is not part of that test.

## Operator skill

[`skills/it-ai/SKILL.md`](skills/it-ai/SKILL.md) is a Claude Code skill for operating a fleet
through `it-ai-mcp` or `itai`: which tool fits which task (short command vs job, `upload_file` vs
`push_file`), how to treat hub refusals (report them, never route around the deny-list), which
actions to confirm first, reading `update_agent` replies, and keeping the token out of command
lines and output. Install it by copying `skills/it-ai` into `~/.claude/skills/`.

## Build from source

```sh
cargo build --release            # produces target/release/{IT-AI,it-ai-mcp,itai}
```
Linux release binaries are cross-linked against glibc 2.31 via `cargo-zigbuild` (see
`.github/workflows/build.yml`) so one binary runs on Debian 12, Ubuntu 22.04+, and ARM SBCs. The
FIPS binaries are the exception: built natively in AlmaLinux 8 (glibc 2.28), see
[FIPS build](#fips-build).
`cargo build --release -p it-ai-agent --no-default-features` builds the headless agent (no
screen capture; see [Headless Linux servers](#headless-linux-servers-3190)). `--features fips`
builds the FIPS variant (Linux; see [FIPS build](#fips-build)).

### macOS app and DMG

`macos/dmg.sh` builds the version in `Cargo.toml` into `IT-AI.app` (`macos/Info.plist`,
`macos/it-ai.entitlements`, `macos/icon/`), signs it with the hardened runtime, notarizes and staples
it, and writes `macos/dist/IT-AI.dmg` (the app and a link to Applications, signed, notarized and
stapled too) and `macos/dist/IT-AI-macos.zip` (the app, for updates). It runs on a Mac and publishes
nothing. The release build runs on Codemagic (`codemagic.yaml`): the `macos-app` job of `build.yml`
starts it for each `v*` tag, and it uploads both files to that release. The Developer ID key and the
Apple and GitHub credentials live in Codemagic, never in this repository; `codemagic.yaml` lists
them. To build on your own Mac instead, as RubberMAC does: `xcrun notarytool store-credentials itai`
once, put your Developer ID certificate's name in `macos/.signing-identity`, then run `macos/dmg.sh`.

## License

**MoorAI Source Review License 1.0** — the source is published for audit only: read and verify every line, but no copying, modifying, building, running, redistribution or resale. You run the official signed build. See `LICENSE`.
