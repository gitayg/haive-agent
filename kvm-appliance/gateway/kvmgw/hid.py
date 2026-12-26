# HID report writers for the USB gadget endpoints.
#   /dev/hidg0 = boot keyboard (8-byte reports)
#   /dev/hidg1 = absolute mouse (buttons, X/Y 0..32767, wheel)
#   /dev/hidg2 = relative mouse (buttons, dx, dy, wheel)
# The browser sends KeyboardEvent.code / pointer data; we translate to HID.
from __future__ import annotations
import os
import struct
import threading

# JS KeyboardEvent.code -> USB HID Keyboard/Keypad usage id (Usage Page 0x07)
KEYCODES = {
    "KeyA": 0x04, "KeyB": 0x05, "KeyC": 0x06, "KeyD": 0x07, "KeyE": 0x08,
    "KeyF": 0x09, "KeyG": 0x0A, "KeyH": 0x0B, "KeyI": 0x0C, "KeyJ": 0x0D,
    "KeyK": 0x0E, "KeyL": 0x0F, "KeyM": 0x10, "KeyN": 0x11, "KeyO": 0x12,
    "KeyP": 0x13, "KeyQ": 0x14, "KeyR": 0x15, "KeyS": 0x16, "KeyT": 0x17,
    "KeyU": 0x18, "KeyV": 0x19, "KeyW": 0x1A, "KeyX": 0x1B, "KeyY": 0x1C,
    "KeyZ": 0x1D,
    "Digit1": 0x1E, "Digit2": 0x1F, "Digit3": 0x20, "Digit4": 0x21,
    "Digit5": 0x22, "Digit6": 0x23, "Digit7": 0x24, "Digit8": 0x25,
    "Digit9": 0x26, "Digit0": 0x27,
    "Enter": 0x28, "Escape": 0x29, "Backspace": 0x2A, "Tab": 0x2B,
    "Space": 0x2C, "Minus": 0x2D, "Equal": 0x2E, "BracketLeft": 0x2F,
    "BracketRight": 0x30, "Backslash": 0x31, "Semicolon": 0x33,
    "Quote": 0x34, "Backquote": 0x35, "Comma": 0x36, "Period": 0x37,
    "Slash": 0x38, "CapsLock": 0x39,
    "F1": 0x3A, "F2": 0x3B, "F3": 0x3C, "F4": 0x3D, "F5": 0x3E, "F6": 0x3F,
    "F7": 0x40, "F8": 0x41, "F9": 0x42, "F10": 0x43, "F11": 0x44, "F12": 0x45,
    "PrintScreen": 0x46, "ScrollLock": 0x47, "Pause": 0x48, "Insert": 0x49,
    "Home": 0x4A, "PageUp": 0x4B, "Delete": 0x4C, "End": 0x4D,
    "PageDown": 0x4E, "ArrowRight": 0x4F, "ArrowLeft": 0x50,
    "ArrowDown": 0x51, "ArrowUp": 0x52, "NumLock": 0x53,
    "NumpadDivide": 0x54, "NumpadMultiply": 0x55, "NumpadSubtract": 0x56,
    "NumpadAdd": 0x57, "NumpadEnter": 0x58,
    "Numpad1": 0x59, "Numpad2": 0x5A, "Numpad3": 0x5B, "Numpad4": 0x5C,
    "Numpad5": 0x5D, "Numpad6": 0x5E, "Numpad7": 0x5F, "Numpad8": 0x60,
    "Numpad9": 0x61, "Numpad0": 0x62, "NumpadDecimal": 0x63,
    "ContextMenu": 0x65, "IntlBackslash": 0x64,
}

# Modifier codes -> bit in the report's first byte.
MODIFIERS = {
    "ControlLeft": 0x01, "ShiftLeft": 0x02, "AltLeft": 0x04, "MetaLeft": 0x08,
    "ControlRight": 0x10, "ShiftRight": 0x20, "AltRight": 0x40, "MetaRight": 0x80,
}


def _clamp(v, lo, hi):
    return max(lo, min(hi, v))


class _Dev:
    """A gadget HID endpoint; writes are serialized and tolerate a missing node."""
    def __init__(self, path: str):
        self.path = path
        self._lock = threading.Lock()

    def write(self, data: bytes) -> bool:
        with self._lock:
            try:
                with open(self.path, "wb") as f:
                    f.write(data)
                    f.flush()
                return True
            except OSError:
                return False


class Keyboard:
    def __init__(self, path="/dev/hidg0"):
        self._dev = _Dev(path)
        self._mods = 0
        self._keys: list[int] = []  # up to 6 non-modifier keys held

    def _report(self) -> bool:
        keys = (self._keys + [0, 0, 0, 0, 0, 0])[:6]
        return self._dev.write(bytes([self._mods, 0] + keys))

    def key(self, code: str, down: bool) -> bool:
        if code in MODIFIERS:
            bit = MODIFIERS[code]
            self._mods = (self._mods | bit) if down else (self._mods & ~bit)
            return self._report()
        usage = KEYCODES.get(code)
        if usage is None:
            return False
        if down:
            if usage not in self._keys:
                if len(self._keys) >= 6:
                    self._keys.pop(0)
                self._keys.append(usage)
        else:
            if usage in self._keys:
                self._keys.remove(usage)
        return self._report()

    def release_all(self) -> bool:
        self._mods = 0
        self._keys = []
        return self._report()


class MouseAbs:
    """Absolute pointer — x,y are normalized 0..1 of the captured frame."""
    def __init__(self, path="/dev/hidg1"):
        self._dev = _Dev(path)

    def event(self, x: float, y: float, buttons: int, wheel: int = 0) -> bool:
        ax = int(_clamp(x, 0.0, 1.0) * 32767)
        ay = int(_clamp(y, 0.0, 1.0) * 32767)
        w = _clamp(int(wheel), -127, 127) & 0xFF
        return self._dev.write(struct.pack("<BHHb", buttons & 0x07, ax, ay, w if w < 128 else w - 256))


class MouseRel:
    """Relative pointer — dx,dy are deltas (for pointer-lock / games / RDP)."""
    def __init__(self, path="/dev/hidg2"):
        self._dev = _Dev(path)

    def event(self, dx: int, dy: int, buttons: int, wheel: int = 0) -> bool:
        return self._dev.write(struct.pack(
            "<Bbbb",
            buttons & 0x07,
            _clamp(int(dx), -127, 127),
            _clamp(int(dy), -127, 127),
            _clamp(int(wheel), -127, 127),
        ))


class HID:
    """Facade the server uses; absolute by default, relative on demand."""
    def __init__(self):
        self.kbd = Keyboard()
        self.abs = MouseAbs()
        self.rel = MouseRel()

    def handle(self, msg: dict) -> bool:
        t = msg.get("t")
        if t == "k":
            return self.kbd.key(str(msg.get("code", "")), bool(msg.get("down")))
        if t == "ma":
            return self.abs.event(
                float(msg.get("x", 0)), float(msg.get("y", 0)),
                int(msg.get("b", 0)), int(msg.get("w", 0)))
        if t == "mr":
            return self.rel.event(
                int(msg.get("dx", 0)), int(msg.get("dy", 0)),
                int(msg.get("b", 0)), int(msg.get("w", 0)))
        if t == "reset":
            return self.kbd.release_all()
        return False
