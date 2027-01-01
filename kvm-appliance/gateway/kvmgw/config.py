# Central config, all overridable via /etc/kvm/gateway.env (systemd EnvironmentFile).
import os

def _b(name, default):
    return os.environ.get(name, "1" if default else "0") not in ("0", "false", "False", "")

GADGET          = os.environ.get("KVM_GADGET", "/sys/kernel/config/usb_gadget/kvm")
MSD_FUNC        = GADGET + "/functions/mass_storage.usb0/lun.0"
MEDIA_DIR       = os.environ.get("KVM_MEDIA_DIR", "/var/lib/kvm/media")
SHARE_DIR       = os.environ.get("KVM_SHARE_DIR", "/var/lib/kvm/share")

HTTP_HOST       = os.environ.get("KVM_HTTP_HOST", "0.0.0.0")
HTTP_PORT       = int(os.environ.get("KVM_HTTP_PORT", "8080"))

# TLS: serve the console over HTTPS when a cert+key are present (firstboot generates a
# self-signed pair). Without them the server still starts but logs a loud warning and refuses
# to place the token in a Secure cookie — because the access token plus full HID/virtual-media
# control would otherwise cross the LAN in cleartext. To shrink exposure further, KVM_HTTP_HOST
# can be set to the usb0 address or 127.0.0.1 so the console is reachable only over the USB link
# or the hub relay rather than every interface.
TLS_CERT        = os.environ.get("KVM_TLS_CERT", "/var/lib/kvm/tls/cert.pem")
TLS_KEY         = os.environ.get("KVM_TLS_KEY", "/var/lib/kvm/tls/key.pem")

# Cap on total bytes kept under MEDIA_DIR; uploads that would exceed it are refused (disk DoS).
MEDIA_MAX       = int(os.environ.get("KVM_MEDIA_MAX", str(16 << 30)))

# ustreamer (video) — runs on loopback, reverse-proxied by the gateway at /stream.
USTREAMER_BIN   = os.environ.get("KVM_USTREAMER", "/usr/bin/ustreamer")
USTREAMER_PORT  = int(os.environ.get("KVM_USTREAMER_PORT", "8081"))
CAPTURE_DEV     = os.environ.get("KVM_CAPTURE_DEV", "")   # filled by wait-capture.sh -> /run/kvm/capture.env
CAPTURE_FORMAT  = os.environ.get("KVM_CAPTURE_FORMAT", "MJPEG")
CAPTURE_ENV     = os.environ.get("KVM_CAPTURE_ENV", "/run/kvm/capture.env")
VIDEO_RES       = os.environ.get("KVM_VIDEO_RES", "1920x1080")
VIDEO_FPS       = int(os.environ.get("KVM_VIDEO_FPS", "30"))
VIDEO_QUALITY   = int(os.environ.get("KVM_VIDEO_QUALITY", "70"))
# "mjpeg" (ustreamer, robust) or "h264" (rkmpp -> WebRTC, low-latency; see video.py).
VIDEO_MODE      = os.environ.get("KVM_VIDEO_MODE", "mjpeg")

# Auth: a shared token checked on every control call (kvm-firstboot.service makes one). With none
# the console refuses everybody, unless KVM_AUTH_OPEN=1 says it is meant to be open.
AUTH_TOKEN      = os.environ.get("KVM_AUTH_TOKEN", "")
AUTH_OPEN       = _b("KVM_AUTH_OPEN", False)


def read_capture_env():
    """Load what wait-capture.sh found at the start: the device, and the format to ask it for."""
    global CAPTURE_DEV, CAPTURE_FORMAT
    if CAPTURE_DEV:
        return CAPTURE_DEV
    try:
        with open(CAPTURE_ENV) as f:
            for line in f:
                if line.startswith("KVM_CAPTURE_DEV="):
                    CAPTURE_DEV = line.split("=", 1)[1].strip()
                elif line.startswith("KVM_CAPTURE_FORMAT="):
                    CAPTURE_FORMAT = line.split("=", 1)[1].strip()
    except OSError:
        pass
    return CAPTURE_DEV
