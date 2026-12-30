// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

//! The tray icon, drawn: a speech bubble with three dots.

/// `n`×`n` RGBA. `template`: black with see-through dots, which macOS colors for its menu bar.
pub(crate) fn rgba(n: u32, template: bool) -> Vec<u8> {
    const SUB: u32 = 4;
    let mut v = Vec::with_capacity((n * n * 4) as usize);
    for y in 0..n {
        for x in 0..n {
            let (mut body, mut dot) = (0u32, 0u32);
            for sy in 0..SUB {
                for sx in 0..SUB {
                    let at = |p: u32, s: u32| (p as f32 + (s as f32 + 0.5) / SUB as f32) / n as f32;
                    let (u, w) = (at(x, sx), at(y, sy));
                    if bubble(u, w) {
                        body += 1;
                        dot += u32::from([0.30f32, 0.50, 0.70].iter().any(|c| (u - c).hypot(w - 0.42) < 0.065));
                    }
                }
            }
            let all = SUB * SUB;
            if template {
                v.extend_from_slice(&[0, 0, 0, ((body - dot) * 255 / all) as u8]);
            } else {
                let mix = |blue: u32| if body == 0 { blue as u8 } else { ((blue * (body - dot) + 255 * dot) / body) as u8 };
                v.extend_from_slice(&[mix(91), mix(157), mix(255), (body * 255 / all) as u8]);
            }
        }
    }
    v
}

fn bubble(u: f32, w: f32) -> bool {
    let (l, t, r, b, c) = (0.06f32, 0.10f32, 0.94f32, 0.74f32, 0.18f32);
    let (dx, dy) = ((l + c - u).max(u - (r - c)).max(0.0), (t + c - w).max(w - (b - c)).max(0.0));
    let tail = w >= b - 0.01 && w <= 0.93 && u >= 0.24 && u <= 0.24 + (0.93 - w) * 1.3;
    dx.hypot(dy) <= c || tail
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_bubble_with_dots() {
        let n = 32u32;
        let at = |v: &[u8], x: u32, y: u32| { let i = ((y * n + x) * 4) as usize; v[i..i + 4].to_vec() };
        let c = super::rgba(n, false);
        assert_eq!(c.len(), 4096);
        assert_eq!(at(&c, 0, 0)[3], 0, "the corner is clear");
        assert_eq!(at(&c, 16, 5), [91, 157, 255, 255]);
        assert_eq!(at(&c, 16, 13), [255, 255, 255, 255], "a dot");
        let t = super::rgba(n, true);
        assert_eq!(at(&t, 16, 5), [0, 0, 0, 255]);
        assert_eq!(at(&t, 16, 13)[3], 0, "a dot is see-through");
    }
}
