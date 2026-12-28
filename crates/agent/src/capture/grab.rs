// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

// The screen-capture build: xcap (X11, wlroots-Wayland, macOS, DXGI on Windows),
// the portal ScreenCast fallback on GNOME/KDE, and GDI as the last resort on Windows.
use super::Grabber;
#[cfg(windows)]
use super::{no_display, LOCKED, NO_DISPLAY};
use xcap::Monitor;

/// Last-resort Windows capture: a plain GDI BitBlt of the screen DC.
///
/// xcap uses DXGI Desktop Duplication, which refuses to produce frames in cases
/// GDI still copes with (drivers that drop duplication when the panel powers off,
/// some RDP/virtual-display setups). It's slower and misses hardware overlays, so
/// it runs ONLY after the fast path fails — it can add a working screenshot, never
/// downgrade one. An all-black result is treated as failure: on a truly screenless
/// box GDI returns a black rectangle, and a clear "no display" message beats
/// silently showing the operator a black screen that looks like a working capture.
#[cfg(windows)]
fn gdi_grab() -> Option<image::RgbImage> {
    use std::ffi::c_void;
    use windows_sys::Win32::Graphics::Gdi::{
        BitBlt, CreateCompatibleBitmap, CreateCompatibleDC, DeleteDC, DeleteObject, GetDC,
        GetDIBits, GetDeviceCaps, ReleaseDC, SelectObject, BITMAPINFO, BITMAPINFOHEADER, BI_RGB,
        DIB_RGB_COLORS, HORZRES, SRCCOPY, VERTRES,
    };
    unsafe {
        let screen = GetDC(std::ptr::null_mut());
        if screen.is_null() {
            return None;
        }
        let (w, h) = (GetDeviceCaps(screen, HORZRES as i32), GetDeviceCaps(screen, VERTRES as i32));
        let mut out = None;
        if w > 0 && h > 0 {
            let mem = CreateCompatibleDC(screen);
            let bmp = CreateCompatibleBitmap(screen, w, h);
            if !mem.is_null() && !bmp.is_null() {
                let old = SelectObject(mem, bmp as _);
                if BitBlt(mem, 0, 0, w, h, screen, 0, 0, SRCCOPY) != 0 {
                    let mut bi: BITMAPINFO = std::mem::zeroed();
                    bi.bmiHeader.biSize = std::mem::size_of::<BITMAPINFOHEADER>() as u32;
                    bi.bmiHeader.biWidth = w;
                    bi.bmiHeader.biHeight = -h; // negative = top-down rows
                    bi.bmiHeader.biPlanes = 1;
                    bi.bmiHeader.biBitCount = 32;
                    bi.bmiHeader.biCompression = BI_RGB;
                    let mut buf = vec![0u8; (w as usize) * (h as usize) * 4];
                    if GetDIBits(mem, bmp, 0, h as u32, buf.as_mut_ptr() as *mut c_void, &mut bi, DIB_RGB_COLORS) != 0
                        && buf.iter().any(|&b| b != 0)
                    {
                        // GDI hands back BGRA; drop alpha and reorder to RGB.
                        let mut rgb = Vec::with_capacity((w as usize) * (h as usize) * 3);
                        for px in buf.chunks_exact(4) {
                            rgb.extend_from_slice(&[px[2], px[1], px[0]]);
                        }
                        out = image::RgbImage::from_raw(w as u32, h as u32, rgb);
                    }
                }
                SelectObject(mem, old);
            }
            if !bmp.is_null() {
                DeleteObject(bmp as _);
            }
            if !mem.is_null() {
                DeleteDC(mem);
            }
        }
        ReleaseDC(std::ptr::null_mut(), screen);
        out
    }
}

/// Run a capture-stack call, turning a PANIC into None.
///
/// xcap's Wayland backend (libwayshot) panics instead of returning Err on
/// compositors it doesn't support — WSLg panics with `UnsupportedVersion`. Our
/// callers already handle `Err` (`Monitor::all().ok()?`), but a Result can't catch
/// a panic, so it unwound into `thread 'main'` (geometry() runs at startup) and
/// killed the whole agent before it could register. Screen capture is optional;
/// the relay is not — so contain it here, at the one choke point every capture
/// path goes through.
fn no_panic<T>(f: impl FnOnce() -> Option<T>) -> Option<T> {
    // catch_unwind CONTAINS the panic but does not silence it: the default hook
    // still prints the full "thread 'main' panicked …" block, which reads exactly
    // like a crash even though we recovered — the first thing you see in
    // agent.log is a scary trace for a device that is actually fine. Swap in a
    // quiet hook for the duration and report one honest line instead.
    //
    // The hook is process-global, so a panic on another thread during this short
    // window would also lose its message. Capture calls are brief and rare
    // (startup geometry + per screenshot), and the panic itself still propagates
    // normally there — only the printout is affected.
    let prev = std::panic::take_hook();
    std::panic::set_hook(Box::new(|_| {}));
    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(f));
    std::panic::set_hook(prev);
    match r {
        Ok(v) => v,
        Err(_) => {
            eprintln!("capture unavailable: the screen-capture backend panicked (unsupported compositor — e.g. WSLg). Continuing without screen capture; relay and exec are unaffected.");
            None
        }
    }
}

impl Grabber {
    fn monitor(&self) -> Option<Monitor> {
        no_panic(|| {
            Monitor::all()
                .ok()?
                .into_iter()
                .nth(self.index)
                .or_else(|| Monitor::all().ok().and_then(|m| m.into_iter().next()))
        })
    }

    pub(super) fn grab_full(&self) -> Result<image::RgbImage, String> {
        if let Some(img) = no_panic(|| self.monitor().and_then(|m| m.capture_image().ok())) {
            return Ok(image::DynamicImage::ImageRgba8(img).to_rgb8());
        }
        #[cfg(target_os = "linux")]
        if crate::wayland::is_wayland() {
            return match crate::wayland::capture_rgb() {
                Ok((w, h, rgb)) => image::RgbImage::from_raw(w, h, rgb).ok_or_else(|| "malformed Wayland frame".to_string()),
                Err(e) => Err(e.message()),
            };
        }
        // Windows: DXGI (via xcap) just failed — try the older GDI path, which
        // still works on some setups DXGI gives up on.
        #[cfg(windows)]
        if let Some(img) = no_panic(gdi_grab) {
            return Ok(img);
        }
        #[cfg(windows)]
        if no_display() {
            return Err(NO_DISPLAY.to_string());
        }
        // A panel is attached but DXGI and GDI both failed. In a live (non-session-0)
        // session the usual cause is the lock / sign-in screen: LogonUI owns the
        // secure desktop and a user-session process can't copy it. Name it instead of
        // a bare "capture failed" — the same check winsession::capture_once makes on
        // the service path.
        #[cfg(windows)]
        if crate::winsession::workstation_locked() {
            return Err(LOCKED.to_string());
        }
        Err("capture failed".to_string())
    }

    /// (origin_x, origin_y, width, height) — origin assumed 0,0.
    pub fn geometry(&self) -> (i32, i32, u32, u32) {
        match no_panic(|| self.monitor().and_then(|m| m.capture_image().ok())) {
            Some(img) => (0, 0, img.width(), img.height()),
            None => (0, 0, 1920, 1080),
        }
    }
}

/// The attached monitors, for "choose the screen" (#47): one
/// `(index, name, width, height, is_primary)` per display, in `Monitor::all` order
/// (the same order `Grabber { index }` uses). Empty when none can be enumerated.
pub fn list() -> Vec<(usize, String, u32, u32, bool)> {
    no_panic(|| {
        Monitor::all().ok().map(|ms| {
            ms.into_iter()
                .enumerate()
                .map(|(i, m)| {
                    (
                        i,
                        m.name().unwrap_or_else(|_| format!("Display {}", i + 1)),
                        m.width().unwrap_or(0),
                        m.height().unwrap_or(0),
                        m.is_primary().unwrap_or(false),
                    )
                })
                .collect()
        })
    })
    .unwrap_or_default()
}

/// Geometry of the monitor `Grabber { index }` captures (falling back to the first,
/// as `Grabber::monitor` does): (x, y, width, height, scale_factor), in the
/// platform's desktop coordinates — points on macOS, pixels on Windows and X11.
pub fn monitor_geometry(index: usize) -> Option<(i32, i32, u32, u32, f32)> {
    let m = Grabber { index }.monitor()?;
    no_panic(|| Some((m.x().ok()?, m.y().ok()?, m.width().ok()?, m.height().ok()?, m.scale_factor().unwrap_or(1.0))))
}

#[cfg(test)]
mod capture_panic_tests {
    use super::no_panic;

    /// The WSLg case: the capture backend panics (libwayshot → UnsupportedVersion)
    /// instead of returning Err. It must degrade to None, not unwind into the
    /// caller — geometry() runs on thread 'main' at startup, so an escaping panic
    /// killed the agent before it could register.
    #[test]
    fn panicking_backend_degrades_to_none() {
        let got: Option<u32> = no_panic(|| panic!("UnsupportedVersion"));
        assert!(got.is_none(), "panic must be contained, not propagated");
    }

    #[test]
    fn working_backend_still_returns_its_value() {
        assert_eq!(no_panic(|| Some(42u32)), Some(42));
        assert_eq!(no_panic(|| None::<u32>), None);
    }
}
