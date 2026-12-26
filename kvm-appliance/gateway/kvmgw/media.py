# Virtual media ("map as USB drive"): control the mass-storage gadget LUN and
# build writable FAT images from uploaded files using mtools (no loop mount, so
# no privileged mount races).
#
# Modes:
#   attach_iso(path)       -> present a read-only CD/disk (boot installers, recovery)
#   attach_writable(name)  -> present a writable FAT image the target can read/write
#   drop_files([paths])    -> (re)build a writable FAT image from uploads, then attach
#   eject()                -> detach media (empty LUN)
#
# Single-writer rule: while media is attached to the target we do NOT mutate the
# backing image. drop_files ejects, rebuilds, then re-attaches.
from __future__ import annotations
import os
import shutil
import subprocess

from . import config


def _write(path: str, value: str) -> None:
    with open(path, "w") as f:
        f.write(value)


def status() -> dict:
    lun = config.MSD_FUNC
    try:
        with open(lun + "/file") as f:
            backing = f.read().strip()
    except OSError:
        backing = ""
    try:
        with open(lun + "/ro") as f:
            ro = f.read().strip() == "1"
    except OSError:
        ro = False
    return {"attached": bool(backing), "file": os.path.basename(backing), "readonly": ro}


def eject() -> dict:
    # Empty string ejects the medium (gadget keeps enumerating as an empty drive).
    try:
        _write(config.MSD_FUNC + "/forced_eject", "1")
    except OSError:
        pass
    _write(config.MSD_FUNC + "/file", "")
    return status()


def _attach(path: str, readonly: bool, cdrom: bool) -> dict:
    if not os.path.isfile(path):
        raise FileNotFoundError(path)
    eject()
    _write(config.MSD_FUNC + "/ro", "1" if readonly else "0")
    _write(config.MSD_FUNC + "/cdrom", "1" if cdrom else "0")
    _write(config.MSD_FUNC + "/file", path)
    return status()


def attach_iso(name: str) -> dict:
    path = os.path.join(config.MEDIA_DIR, os.path.basename(name))
    return _attach(path, readonly=True, cdrom=name.lower().endswith(".iso"))


def attach_writable(name: str) -> dict:
    path = os.path.join(config.MEDIA_DIR, os.path.basename(name))
    return _attach(path, readonly=False, cdrom=False)


def list_media() -> list[dict]:
    out = []
    os.makedirs(config.MEDIA_DIR, exist_ok=True)
    for n in sorted(os.listdir(config.MEDIA_DIR)):
        p = os.path.join(config.MEDIA_DIR, n)
        if os.path.isfile(p):
            out.append({"name": n, "size": os.path.getsize(p)})
    return out


def make_fat(name: str, size_mb: int) -> str:
    """Create a blank FAT image usable as a writable virtual drive."""
    os.makedirs(config.MEDIA_DIR, exist_ok=True)
    path = os.path.join(config.MEDIA_DIR, os.path.basename(name))
    subprocess.run(["dd", "if=/dev/zero", f"of={path}", "bs=1M",
                    f"count={int(size_mb)}", "status=none"], check=True)
    # mformat makes a FAT filesystem in the image without mounting it.
    subprocess.run(["mformat", "-i", path, "-F", "::"], check=True)
    return path


def drop_files(image_name: str, src_paths: list[str], size_mb: int = 512) -> dict:
    """Rebuild a writable FAT image from the given files and attach it."""
    eject()
    path = make_fat(image_name, size_mb)
    for src in src_paths:
        subprocess.run(["mcopy", "-i", path, "-o", src, "::"], check=True)
    return attach_writable(os.path.basename(path))


def import_upload(tmp_path: str, name: str) -> dict:
    """Move an uploaded ISO/image into the media library (does not attach)."""
    os.makedirs(config.MEDIA_DIR, exist_ok=True)
    dst = os.path.join(config.MEDIA_DIR, os.path.basename(name))
    shutil.move(tmp_path, dst)
    return {"name": os.path.basename(dst), "size": os.path.getsize(dst)}
