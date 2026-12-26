# Video supervisor. Default path is ustreamer (MJPEG) which is robust across
# HDMI-RX (RK3588 native input) and UVC dongles. The low-latency path is
# hardware H.264 via Rockchip MPP fed into WebRTC — kept here as a documented
# GStreamer pipeline you enable during hardware bring-up (KVM_VIDEO_MODE=h264).
from __future__ import annotations
import shlex
import subprocess
import threading
import time

from . import config


class Video:
    def __init__(self):
        self._proc: subprocess.Popen | None = None
        self._lock = threading.Lock()
        self.last_error = ""

    def _ustreamer_cmd(self, dev: str) -> list[str]:
        w, h = config.VIDEO_RES.split("x")
        # --dv-timings lets ustreamer follow the source resolution of an HDMI-RX
        # input as it changes (e.g., target switches mode). Harmless on UVC.
        return [
            config.USTREAMER_BIN,
            "--device", dev,
            "--resolution", f"{w}x{h}",
            "--desired-fps", str(config.VIDEO_FPS),
            "--quality", str(config.VIDEO_QUALITY),
            "--format", "MJPEG" if config.VIDEO_MODE == "mjpeg" else "UYVY",
            "--dv-timings",
            "--drop-same-frames", "30",
            "--host", "127.0.0.1",
            "--port", str(config.USTREAMER_PORT),
        ]

    # Reference only: the hardware H.264 pipeline for the WebRTC upgrade.
    # gst-launch-1.0 v4l2src device=$DEV ! video/x-raw ! mpph264enc ! \
    #   rtph264pay ! webrtcbin  (signaled via the gateway WS)
    def h264_pipeline(self, dev: str) -> str:
        return (f"v4l2src device={shlex.quote(dev)} io-mode=dmabuf ! "
                f"video/x-raw,framerate={config.VIDEO_FPS}/1 ! "
                f"mpph264enc rc-mode=vbr bps=8000000 ! "
                f"h264parse ! rtph264pay config-interval=-1 ! webrtcbin name=sendrecv")

    def start(self) -> None:
        with self._lock:
            dev = config.read_capture_env()
            if not dev:
                self.last_error = "no capture device (HDMI-RX driver / dongle?)"
                return
            if self._proc and self._proc.poll() is None:
                return
            try:
                self._proc = subprocess.Popen(
                    self._ustreamer_cmd(dev),
                    stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
                self.last_error = ""
            except OSError as e:
                self.last_error = str(e)

    def stop(self) -> None:
        with self._lock:
            if self._proc and self._proc.poll() is None:
                self._proc.terminate()
                try:
                    self._proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    self._proc.kill()
            self._proc = None

    def supervise(self) -> None:
        """Keep ustreamer alive; pick up a capture device that appears late."""
        while True:
            if not self._proc or self._proc.poll() is not None:
                self.start()
            time.sleep(2)

    def info(self) -> dict:
        running = bool(self._proc and self._proc.poll() is None)
        return {
            "running": running,
            "mode": config.VIDEO_MODE,
            "device": config.read_capture_env(),
            "resolution": config.VIDEO_RES,
            "fps": config.VIDEO_FPS,
            "error": self.last_error,
            "stream": "/stream",
        }
