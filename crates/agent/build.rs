// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

//! Windows N and a small Windows Server have no Media Foundation: the agent has to start there all
//! the same, so its DLLs are loaded at their first use, not with the program.
fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    let is = |k: &str, v: &str| std::env::var(k).is_ok_and(|x| x == v);
    if is("CARGO_CFG_TARGET_OS", "windows") && is("CARGO_CFG_TARGET_ENV", "msvc") {
        println!("cargo:rustc-link-lib=delayimp");
        for d in ["mfplat", "d3d11", "dxgi", "d3dcompiler_47"] {
            println!("cargo:rustc-link-arg=/DELAYLOAD:{d}.dll");
        }
        // One of them may not be in use by a test program.
        println!("cargo:rustc-link-arg=/IGNORE:4199");
    }
}
