# Extra screen (agent 3.65.0, hub 3.96.0; on Windows agent 3.66.0, hub 3.97.0)

A computer that makes its own picture (RubberMAC on a Mac) shows it on the monitor of an enrolled Linux
or Windows device. The hub only arranges it; the picture goes straight to the agent over the local network.

## 1. Ask the hub

`POST /m/extra-screen`, with the token as `Authorization: Bearer <token>` or `?mtok=`:

```json
{"target": "relay://hc-…", "op": "status", "mode": "<mode id>", "reconnect": false}
```

| op | does | `mode` |
|---|---|---|
| `status` | says what there is | – |
| `open` | gives a ticket; an earlier one stops working | optional: the mode to use |
| `rate` | changes the monitor's mode, now or for the next connection | required |
| `close` | ends the picture and puts the monitor back | – |

`reconnect: true` on `open` means "nobody pressed Connect": it is refused (409, `ended_at_device: true`) while
the picture was ended at the device. Any other field is refused.

`status` and `open` answer:

| field | |
|---|---|
| `ok` | true, or false with `error` |
| `name` | the device's name in the hub |
| `ready` | true, or false with the reasons in `missing` (a list of sentences) |
| `addresses` | `[{address, wifi, port}]`: wired first, IPv4 then IPv6. An IPv6 link-local address (`fe80::…`) comes without a zone: add your own interface (`%en0`). It stays the same after a restart |
| `modes` | `[{id, width, height, hertz}]` of the main monitor, every refresh rate it has |
| `current_mode` | the id of the one that is on |
| `scale` | the main monitor's scaling, 1.5 for 150% (from agent 3.66.0). Null when no desktop answers. The picture itself is not scaled: one of its pixels is one of the monitor's |
| `locked` | the lock screen is on. A picture can be opened then, and shows once someone unlocks |
| `showing` | a picture is up |
| `ended_at_device` | someone at the device ended the last one |
| `supported` | false on macOS (`error`: "not supported yet") |

`open` also has:

| field | |
|---|---|
| `fingerprint` | SHA-256 of the agent's TLS certificate (DER), lowercase hex. It stays the same |
| `ticket` | 64 characters, for this picture only |
| `ticket_expires` | Unix seconds: 24 hours, or the token's own end when that is sooner. The hub renews it while the token is good, so a picture can run longer; without the hub it lasts until then |

Errors are JSON with `ok: false` and `error`: 403 the token may not, 409 not ready or not turned on (with
`missing`), 501 not supported yet, 502 the device can't be reached.

## 2. Connect to the device

1. TCP to one of `addresses`, then TLS 1.2 or 1.3. The certificate is self-signed: accept it only when its
   SHA-256 equals `fingerprint`.
2. Send the ticket and a newline.
3. The agent answers one line: `{"ok":true}`, or `{"ok":false,"reason":…,"error":…}` and closes. `reason`:
   `ticket` (not good, or replaced: open again), `expired` (open again), `device` (ended at the device: only a
   person's Connect opens it again), `not_ready` (nobody is signed in, for example: try later).
4. Send raw H.264: Annex B, High profile, no B-frames, up to 60 fps, a keyframe (with SPS and PPS) first and
   then at least every 600 frames.

**Send an access unit delimiter after each frame** (`00 00 00 01 09 F0`). A frame is only known to be complete
when something follows it, so without one each frame waits for the next: about 27 ms instead of 11 ms at 60 fps.

While the picture runs the agent sends lines of JSON on the same connection:

- `{"event":"keyframe"}`: frames were dropped, send a keyframe soon. It comes again every half second until one
  arrives.
- `{"event":"ended","reason":…}`: the picture is over and the monitor is back; the connection closes. `reason`:
  `device` (Esc: do not reconnect by yourself), `replaced`, `revoked`, `expired`, `disabled`, `owner`, `mac` (a
  `close`), `player` or `stream` (with `error`).

Close the TLS connection properly to end the picture at once; the ticket stays good. When the connection is just
lost (a pulled cable, noticed after about 6 seconds) the last frame stays for 10 seconds more: connect again with
the same ticket. That also works after the agent or the device restarts, once someone is signed in.

## What the device does

- Shows it full screen on the main monitor, as the person signed in: with mpv on Linux, in a window of the
  agent's own on Windows. A frame that comes while an earlier one still waits for the monitor replaces it. When the decoder can't keep up, everything older than
  0.3 seconds is dropped until the next keyframe.
- Changes the mode temporarily (GNOME: `ApplyMonitorsConfig` method 1; X11: `xrandr`; Windows: `CDS_FULLSCREEN`) and puts the earlier one
  back at the end, also when the agent was killed in between, unless someone changed it since.
- Keeps the desktop from going idle while the picture is up. It never touches the lock screen.
- Accepts connections only from its own local network, and listens only while the owner has the feature on.

Everything is in `~/.it-ai/extra-screen.json` and `extra-screen.key`, which only the agent's own account can
read. The ticket is kept as a hash.

## Windows

- **Nothing to install.** Windows' own H.264 decoder (Media Foundation) decodes, on the graphics card when that
  works, and Direct3D shows it. Windows N, and Windows Server until it is added, have no such decoder: `missing`
  then gives the command that adds it.
- **A service shows it too.** The window belongs to the person at the computer's own screen and has no
  administrator rights. Someone signed in over Remote Desktop only does not count: `missing` says that nobody is
  signed in at the screen.
- **Esc** works whichever program has the keyboard when there is one monitor. With several, the person may be
  working on another one: then it works after a click on the picture.
- **The lock screen and a UAC prompt** cover the picture and do not end it.
- **The mode** belongs to a helper of the agent in the person's session. Windows takes it back when that helper
  ends, and it ends with the agent. Windows has no "changed for a moment" for the scaling, so that stays as it is.
  Windows gives refresh rates as whole numbers: an id says `@59`, and `hertz` 59.94.
- **The firewall:** turning it on adds one inbound rule, "IT-AI extra screen": this program, TCP 8768 to 8777
  (the agent takes the next port when another program has 8768), the local subnet only. Turning it off removes
  the rule. An agent without administrator rights can't add it: `missing` then has the command for an
  administrator.
- **Addresses:** network cards, and Hyper-V switches that lead out through one ("vEthernet (…)" with the card's
  hardware address or with a gateway). Hyper-V's own Default Switch is left out.
