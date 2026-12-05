// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

// The default build's random bytes, as the agent read them before: /dev/urandom on unix, and
// on Windows ProcessPrng (the RNG Rust's std itself uses), falling back to RtlGenRandom. Both
// are resolved from System32 only, never the DLL search path, because the agent runs as SYSTEM.

#[cfg(unix)]
pub fn fill(buf: &mut [u8]) -> Result<(), String> {
    use std::io::Read;
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(buf))
        .map_err(|e| format!("/dev/urandom: {e}"))
}

#[cfg(windows)]
pub fn fill(buf: &mut [u8]) -> Result<(), String> {
    use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_SYSTEM32};
    let wide = |s: &str| s.encode_utf16().chain(std::iter::once(0)).collect::<Vec<u16>>();
    unsafe {
        let lib = LoadLibraryExW(wide("bcryptprimitives.dll").as_ptr(), std::ptr::null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32);
        if !lib.is_null() {
            if let Some(f) = GetProcAddress(lib, c"ProcessPrng".as_ptr().cast()) {
                let prng: unsafe extern "system" fn(*mut u8, usize) -> i32 = std::mem::transmute(f);
                if prng(buf.as_mut_ptr(), buf.len()) != 0 {
                    return Ok(());
                }
            }
        }
        let lib = LoadLibraryExW(wide("advapi32.dll").as_ptr(), std::ptr::null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32);
        if !lib.is_null() {
            if let Some(f) = GetProcAddress(lib, c"SystemFunction036".as_ptr().cast()) {
                let gen: unsafe extern "system" fn(*mut u8, u32) -> u8 = std::mem::transmute(f);
                if gen(buf.as_mut_ptr(), buf.len() as u32) != 0 {
                    return Ok(());
                }
            }
        }
    }
    Err("no OS random number generator available".into())
}
