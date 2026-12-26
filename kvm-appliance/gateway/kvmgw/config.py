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

# ustreamer (video) — runs on loopback, reverse-proxied by the gateway at /stream.
USTREAMER_BIN   = os.environ.get("KVM_USTREAMER", "/usr/bin/ustreamer")
USTREAMER_PORT  = int(os.environ.get("KVM_USTREAMER_PORT", "8081"))
CAPTURE_DEV     = os.environ.get("KVM_CAPTURE_DEV", "")   # filled by wait-capture.sh -> /run/kvm/capture.env
CAPTURE_ENV     = os.environ.get("KVM_CAPTURE_ENV", "/run/kvm/capture.env")
VIDEO_RES       = os.environ.get("KVM_VIDEO_RES", "1920x1080")
VIDEO_FPS       = int(os.environ.get("KVM_VIDEO_FPS", "30"))
VIDEO_QUALITY   = int(os.environ.get("KVM_VIDEO_QUALITY", "70"))
# "mjpeg" (ustreamer, robust) or "h264" (rkmpp -> WebRTC, low-latency; see video.py).
VIDEO_MODE      = os.environ.get("KVM_VIDEO_MODE", "mjpeg")

# Auth: a shared token checked on every control call. Empty = disabled (LAN only;
# set one, or front it with the HaiveControl relay which already authenticates).
AUTH_TOKEN      = os.environ.get("KVM_AUTH_TOKEN", "")

# HaiveControl integration — the appliance's own agent is the management plane.
HUB_URL         = os.environ.get("KVM_HUB_URL", "")
CONNECTOR_NAME  = os.environ.get("KVM_CONNECTOR_NAME", "")


def read_capture_env():
    """Load KVM_CAPTURE_DEV written at boot by wait-capture.sh, if present."""
    global CAPTURE_DEV
    if CAPTURE_DEV:
        return CAPTURE_DEV
    try:
        with open(CAPTURE_ENV) as f:
            for line in f:
                if line.startswith("KVM_CAPTURE_DEV="):
                    CAPTURE_DEV = line.split("=", 1)[1].strip()
    except OSError:
        pass
    return CAPTURE_DEV
