# HaiveKVM — Orange Pi 5 Plus KVM-over-IP appliance

A dedicated, flashable image that turns an **Orange Pi 5 Plus (RK3588)** into a
network KVM: capture a target computer's HDMI, act as its USB keyboard/mouse,
map virtual media / transfer files, all from a browser — and register with
HaiveControl as an **out-of-band "KVM connector"** that works at BIOS, boot
menu, login screen, or on machines with no agent.

> **Status: v0 scaffold.** All code is real and the image builder runs, but it
> has **not been brought up on hardware yet**. The two things to validate first
> on a real board are (1) the HDMI-RX capture node and (2) putting the USB-C
> port in peripheral/OTG mode (see *Bring-up TODO*). Treat this as the starting
> point we iterate on with the device in hand.

## How it works

```
 target PC ──HDMI──▶ Orange Pi HDMI-RX ─▶ ustreamer (MJPEG) ─┐
 target PC ◀─USB-C── composite gadget:                        ├─▶ gateway :8080 ─▶ browser / HaiveControl hub
            hidg0 keyboard, hidg1 abs mouse, hidg2 rel mouse  │      (web UI, WS HID, virtual media)
            mass_storage (virtual media), ncm (file share) ───┘
```

- **Video** — `ustreamer` captures the HDMI-RX V4L2 node and serves MJPEG; the
  gateway reverse-proxies it at `/stream`. Low-latency **H.264/WebRTC via
  Rockchip MPP** (`mpph264enc`) is scaffolded in `gateway/kvmgw/video.py` as the
  bring-up upgrade (`KVM_VIDEO_MODE=h264`).
- **Keyboard/mouse** — `system/usb-gadget.sh` builds a composite USB gadget; the
  browser sends events over a WebSocket and `kvmgw/hid.py` writes real HID
  reports to `/dev/hidg*`. Absolute pointer by default (cursor maps 1:1),
  relative for games/locked cursor. Works pre-boot (it's a real USB device).
- **Virtual media / "map as USB drive"** — `kvmgw/media.py` drives the
  mass-storage LUN: attach an ISO (boot installers/recovery) or a writable FAT
  image built from uploaded files with `mtools` (no privileged mounts).
- **Live file share** — the USB-ethernet (NCM) gadget gives the target a
  host-only network link + DHCP; drop files bidirectionally without the
  mass-storage single-writer limit.
- **Hub**: the image carries the released agent, checked against its release signature. Once enrolled, the board is
  a device in the inventory with a KVM badge and an **Open KVM console** button. The console itself is served by the
  board, so you need to be on its network or VPN, and it asks for its own token.

## Layout

```
system/      usb-gadget.sh, usb-net.sh, wait-capture.sh, kvm-enroll.sh, *.service
gateway/     Python aiohttp gateway (kvmgw/: hid, media, video, server)
web/         browser UI (index.html, app.js, style.css)
image/       build.sh + customize-rootfs.sh + packages.txt + overlay/  (produces the .img)
```

## Build the image

CI (recommended): run the **kvm-image** GitHub Actions workflow
(`workflow_dispatch`) → download the `haive-kvm-orangepi5plus` artifact
(`.img.xz` + `SHA256SUMS`). Or locally on an x86_64 Linux host with root:

```bash
cd kvm-appliance/image
sudo bash build.sh          # override BASE_URL=... to pin a base release
# -> build/haive-kvm-orangepi5plus.img.xz
```

The builder customizes the Ubuntu-Rockchip `orangepi-5-plus` base image (chosen
because it already carries a working HDMI-RX + `rkmpp` kernel), grows the
rootfs, installs the appliance, and recompresses.

## Flash & wire

```bash
xzcat haive-kvm-orangepi5plus.img.xz | sudo dd of=/dev/sdX bs=4M status=progress conv=fsync
```

- **HDMI**: target's HDMI output → Orange Pi **HDMI-IN** port.
- **USB-C**: Orange Pi USB-C (OTG/DRD) → a USB port on the target. This carries
  keyboard, mouse, virtual drive and the file-share NIC.
- **Power**: power the Pi from its *other* USB-C/barrel input (the OTG port is
  now a device, not a power source).
- Open `http://<pi-ip>:8080`. The first start makes an access token, in `/etc/kvm/gateway.env`; pass it as `?token=`
  once. Without a token the console refuses everybody (`KVM_AUTH_OPEN=1` opens it, for a bench only).

## Enroll with the hub

In the dashboard, **Register a device** makes an enrollment token (`htok_…`). On the board:

```bash
sudo kvm-enroll https://hub.example.com front-desk-kvm     # asks for the token
```

Or before the first start, set `KVM_HUB_URL`, `KVM_ENROLL_TOKEN` and optionally `KVM_CONNECTOR_NAME` in
`/etc/kvm/gateway.env` on the card; the token is removed from the file once it is used.

Network discovery through the board is for the hub's admins. That is a rule of the hub: whoever can run commands on the
board can still reach the networks it is in, so give the board an owner accordingly.

## Configure

`/etc/kvm/gateway.env` (video mode/res/fps, token, hub URL) and
`/etc/kvm/gadget.env` (USB IDs, NCM share, UDC pin). Restart with
`systemctl restart kvm-gadget kvm-gateway`.

## Bring-up TODO (on real hardware)

1. **USB-C peripheral/OTG** — set the RK3588 USB3 DRD port `dr_mode` so a UDC
   appears under `/sys/class/udc` (device-tree/overlay under
   `/boot/firmware/`). Without this the gadget can't bind.
2. **HDMI-RX node** — confirm the capture device name (`wait-capture.sh` probes
   for `hdmirx`/`cif`); set `KVM_CAPTURE_DEV` if auto-detect misses it. HDCP
   sources won't capture.
3. **H.264/WebRTC** — switch `KVM_VIDEO_MODE=h264` and finish the `webrtcbin`
   signaling for sub-100ms latency using the hardware encoder.
4. **ATX power control** (optional) — opto/relay on GPIO for power/reset + LED
   sense.
