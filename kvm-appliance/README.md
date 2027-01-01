# MoorAI KVM: a KVM-over-IP appliance on an RK3588 board

An image that turns a small board into a network KVM: it takes a computer's HDMI picture, is that computer's USB keyboard,
mouse and virtual drive, and shows it all in a browser. It works in the BIOS, at the sign-in screen and on machines with no
agent. The board enrolls with the hub like any device.

| Board | Picture comes from |
|---|---|
| Orange Pi 5 **Plus** | its HDMI IN port |
| Radxa ROCK 5T | its HDMI IN port |
| Orange Pi 5 | a USB HDMI capture stick: this board has no HDMI input |

> **Not yet tried on hardware.** Every image is checked when it is built (`image/check-image.sh`: HDMI input on, USB-C as a
> device, services enabled, locked, no shared passwords or keys) and its system is started once in a container
> (`image/boot-test.sh`), but the first start on each board is still to be confirmed.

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
system/      usb-gadget.sh, usb-net.sh, wait-capture.sh, kvm-enroll.sh, kvm-lock.sh, kvm-ssh.sh, *.service
gateway/     Python aiohttp gateway (kvmgw/: hid, media, video, server)
web/         browser UI (index.html, app.js, style.css)
image/       boards/, build.sh, customize-rootfs.sh, check-image.sh, boot-test.sh, packages.txt, overlay/
```

## Set up a board

The hub has the image and the guide: **Add device**, then **Set up a KVM board**. In short:

1. Download the image for the board from the hub and write it to a microSD card (16 GB or more) with balenaEtcher or
   Raspberry Pi Imager. Both take the `.img.xz` as it is.
2. Take the card out and put it back in. A small drive named `CIDATA` (Orange Pi) or `config` (ROCK 5T) shows up. Copy the
   settings file from the hub, `moorai-kvm.txt`, onto it.
3. Wire it. HDMI: from the computer's output to the board's **HDMI IN** (Orange Pi 5: to the capture stick). USB: from the
   board's USB-C data port to the computer, for keyboard, mouse and virtual drive. Network: a cable. Power: the board's own
   supply (ROCK 5T: a 9 to 20 V adapter on the DC socket; it is not powered over USB-C).
4. Start it. Within a few minutes it is in the inventory with a KVM badge and **Open KVM console**.

The settings file is read once and deleted, as it holds an enrollment token. Its access code opens the console and nothing
else. Without a settings file the board makes a code itself and writes it to that drive as `kvm-access.txt`; enroll it later
with the file.

## The board is locked (1.1.0)

It is an appliance, managed from the hub. Someone standing at it can do nothing with a screen and a keyboard: there is no
sign-in on the screen or a serial port, no rescue entry in the boot menu, no shell when a start fails (the board restarts),
and Ctrl-Alt-Del and the power key do nothing. A connected screen says so. The board has no user accounts and no passwords,
and SSH is off.

- **SSH for a while**: in the hub's terminal on the board, `kvm-ssh on 'ssh-ed25519 AAAA… me'`, then `ssh root@<board>`. Only
  that key gets in. It ends with `kvm-ssh off`, after 8 hours, or when the board restarts.
- **The board cannot reach its hub** (new hub address, lost enrollment): put the card in a computer and copy a new
  `moorai-kvm.txt` onto its small drive, as at set-up. If that does not help, write the image again.
- **What it does not stop**: someone who takes the card out can read and change it, or start the board from a card of their
  own; and the boot loader, before the system starts, answers a serial cable on the debug pins. Whether it also answers a USB
  keyboard is to be tried on each board. Lock the board away where that matters.
- **Boards made from 1.0.0** have an account `moorai` whose password is the console's access code, with `sudo`, on SSH and on
  a connected keyboard, and their console does not start. Write the new image. Until then, lock them from the hub's
  terminal:

  ```bash
  curl -fsSL https://raw.githubusercontent.com/gitayg/haive-agent/kvm-v1.1.0/kvm-appliance/system/kvm-lock.sh | sudo bash
  ```

  This does not take the rescue entry out of the boot menu, and there is no `kvm-ssh` on them.

Network discovery through the board is for the hub's admins. That is a rule of the hub: whoever can run commands on the
board can still reach the networks it is in, so give the board an owner accordingly.

## Build the images

The **kvm-image** workflow (`workflow_dispatch`) builds all three; with `publish` it makes the release `kvm-v<VERSION>`.
Afterwards put the version, sizes and SHA-256 in haivecontrol's `crates/hub/src/kvmimage.rs`: the hub serves exactly those.
Locally, on Linux with root (arm64, or x86_64 with qemu-user-static):

```bash
cd kvm-appliance/image && sudo BOARD=rock5t bash build.sh
```

`image/boards/<board>.sh` names the base image and the boot overlays. The ROCK 5T base is Radxa's desktop image, the only one
it publishes for the board; the desktop is removed.

## Configure

`/etc/kvm/gateway.env` (video mode/res/fps, token, hub URL) and
`/etc/kvm/gadget.env` (USB IDs, NCM share, UDC pin). Restart with
`systemctl restart kvm-gadget kvm-gateway`.

## To confirm on real hardware

1. The first start: settings taken over, enrolled, console reachable.
2. HDMI capture. The driver is on; the gateway asks it for BGR24, which computers send. A source that sends YCbCr (players,
   some TVs' boxes) needs another format, and HDCP-protected sources cannot be captured.
3. USB: that the target sees a keyboard and mouse. `ls /sys/class/udc` on the board must not be empty.
4. Later: H.264 over WebRTC with the hardware encoder, and ATX power control over GPIO.
