// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

//! Puts decoded pictures in the window with Direct3D: the newest at once, none waiting in a line.
use super::decode::{At, Shape};
use windows::core::{s, Interface, PCSTR};
use windows::Win32::Foundation::{HMODULE, HWND};
use windows::Win32::Graphics::Direct3D::Fxc::D3DCompile;
use windows::Win32::Graphics::Direct3D::*;
use windows::Win32::Graphics::Direct3D11::*;
use windows::Win32::Graphics::Dxgi::Common::*;
use windows::Win32::Graphics::Dxgi::*;
use windows::Win32::Media::MediaFoundation::{IMFDXGIDeviceManager, MFCreateDXGIDeviceManager};

const SHADERS: &str = "
cbuffer C : register(b0) { float4 place; float4 off; float4 r; float4 g; float4 b; };
Texture2D luma : register(t0);
Texture2D chroma : register(t1);
SamplerState point_ : register(s0);
SamplerState smooth_ : register(s1);
struct V { float4 at : SV_Position; float2 uv : TEXCOORD0; };
V vs(uint i : SV_VertexID) {
    V v;
    float2 t = float2((i << 1) & 2, i & 2);
    v.at = float4(t * float2(2, -2) + float2(-1, 1), 0, 1);
    v.uv = place.xy + t * place.zw;
    return v;
}
float4 ps(V v) : SV_Target {
    float y = r.w > 0 ? luma.Sample(point_, v.uv).r : luma.Sample(smooth_, v.uv).r;
    float2 c = chroma.Sample(smooth_, v.uv + float2(off.w, 0)).rg;
    float3 p = float3(y, c) - off.xyz;
    return float4(dot(r.xyz, p), dot(g.xyz, p), dot(b.xyz, p), 1);
}
";

fn e(what: &str) -> impl Fn(windows::core::Error) -> String + '_ {
    move |err| format!("{what}: {err}")
}

/// Y'CbCr to RGB: a row for each of red, green and blue, and what to take off first.
pub(super) fn colors(s: &Shape) -> ([[f32; 3]; 3], [f32; 3]) {
    let (kr, kb) = if s.bt601 { (0.299, 0.114) } else { (0.2126, 0.0722) };
    let kg = 1.0 - kr - kb;
    let (y, c, black) = if s.full_range { (1.0, 1.0, 0.0) } else { (255.0 / 219.0, 255.0 / 224.0, 16.0 / 255.0) };
    let half = 128.0 / 255.0;
    ([[y, 0.0, 2.0 * (1.0 - kr) * c], [y, -2.0 * kb * (1.0 - kb) / kg * c, -2.0 * kr * (1.0 - kr) / kg * c], [y, 2.0 * (1.0 - kb) * c, 0.0]], [black, half, half])
}

/// The largest place for a picture of `p` in a window of `w`, in the middle: left, top, width, height.
pub(super) fn fit(p: (u32, u32), w: (u32, u32)) -> (f32, f32, f32, f32) {
    let f = (w.0 as f32 / p.0 as f32).min(w.1 as f32 / p.1 as f32);
    let (a, b) = ((p.0 as f32 * f).round(), (p.1 as f32 * f).round());
    (((w.0 as f32 - a) / 2.0).floor(), ((w.1 as f32 - b) / 2.0).floor(), a, b)
}

/// The picture that is up, kept for when the window has to be drawn again.
struct Kept {
    shape: Shape,
    card: bool,
    size: (u32, u32),
    textures: Vec<ID3D11Texture2D>,
    views: [Option<ID3D11ShaderResourceView>; 2],
}

pub struct Draw {
    dev: ID3D11Device,
    ctx: ID3D11DeviceContext,
    swap: IDXGISwapChain1,
    size: (u32, u32),
    target: Option<ID3D11RenderTargetView>,
    vs: ID3D11VertexShader,
    ps: ID3D11PixelShader,
    samplers: [Option<ID3D11SamplerState>; 2],
    kept: Option<Kept>,
    /// A real graphics card, not Windows' stand-in for one.
    pub card: bool,
}

unsafe fn device() -> Result<(ID3D11Device, ID3D11DeviceContext, bool), String> {
    let video = D3D11_CREATE_DEVICE_BGRA_SUPPORT | D3D11_CREATE_DEVICE_VIDEO_SUPPORT;
    let mut last = String::new();
    for (kind, flags, card) in [(D3D_DRIVER_TYPE_HARDWARE, video, true), (D3D_DRIVER_TYPE_HARDWARE, D3D11_CREATE_DEVICE_BGRA_SUPPORT, false), (D3D_DRIVER_TYPE_WARP, D3D11_CREATE_DEVICE_BGRA_SUPPORT, false)] {
        let (mut d, mut c) = (None, None);
        let levels = [D3D_FEATURE_LEVEL_11_0, D3D_FEATURE_LEVEL_10_1, D3D_FEATURE_LEVEL_10_0];
        match D3D11CreateDevice(None, kind, HMODULE::default(), flags, Some(&levels), D3D11_SDK_VERSION, Some(&mut d), None, Some(&mut c)) {
            Ok(()) => return Ok((d.ok_or("no device")?, c.ok_or("no device")?, card)),
            Err(x) => last = x.to_string(),
        }
    }
    Err(format!("Direct3D: {last}"))
}

unsafe fn compile(entry: PCSTR, target: PCSTR) -> Result<Vec<u8>, String> {
    let (mut code, mut err): (Option<ID3DBlob>, Option<ID3DBlob>) = (None, None);
    let bytes = |b: &ID3DBlob| std::slice::from_raw_parts(b.GetBufferPointer() as *const u8, b.GetBufferSize()).to_vec();
    let r = D3DCompile(SHADERS.as_ptr().cast(), SHADERS.len(), PCSTR::null(), None, None, entry, target, 0, 0, &mut code, Some(&mut err));
    match (r, code) {
        (Ok(()), Some(c)) => Ok(bytes(&c)),
        (r, _) => Err(format!("the shaders: {} {}", r.err().map(|x| x.to_string()).unwrap_or_default(), err.map(|b| String::from_utf8_lossy(&bytes(&b)).into_owned()).unwrap_or_default())),
    }
}

impl Draw {
    pub fn new(window: isize) -> Result<Draw, String> {
        unsafe {
            let window = HWND(window as *mut _);
            let (dev, ctx, card) = device()?;
            // The decoder works on the same device from threads of its own.
            if let Ok(m) = ctx.cast::<ID3D11Multithread>() {
                let _ = m.SetMultithreadProtected(true);
            }
            let dxgi: IDXGIDevice1 = dev.cast().map_err(e("IDXGIDevice1"))?;
            let _ = dxgi.SetMaximumFrameLatency(1);
            let factory: IDXGIFactory2 = dxgi.GetAdapter().and_then(|a| a.GetParent()).map_err(e("IDXGIFactory2"))?;
            let desc = DXGI_SWAP_CHAIN_DESC1 {
                Format: DXGI_FORMAT_B8G8R8A8_UNORM,
                SampleDesc: DXGI_SAMPLE_DESC { Count: 1, Quality: 0 },
                BufferUsage: DXGI_USAGE_RENDER_TARGET_OUTPUT,
                BufferCount: 3,
                Scaling: DXGI_SCALING_STRETCH,
                // A picture that still waits for the monitor is thrown away for a newer one.
                SwapEffect: DXGI_SWAP_EFFECT_FLIP_DISCARD,
                AlphaMode: DXGI_ALPHA_MODE_IGNORE,
                ..Default::default()
            };
            let swap = factory.CreateSwapChainForHwnd(&dev, window, &desc, None, None).map_err(e("the window's pictures"))?;
            let _ = factory.MakeWindowAssociation(window, DXGI_MWA_NO_WINDOW_CHANGES | DXGI_MWA_NO_ALT_ENTER);
            let (mut vs, mut ps) = (None, None);
            dev.CreateVertexShader(&compile(s!("vs"), s!("vs_4_0"))?, None, Some(&mut vs)).map_err(e("CreateVertexShader"))?;
            dev.CreatePixelShader(&compile(s!("ps"), s!("ps_4_0"))?, None, Some(&mut ps)).map_err(e("CreatePixelShader"))?;
            let mut samplers = [None, None];
            for (i, f) in [D3D11_FILTER_MIN_MAG_MIP_POINT, D3D11_FILTER_MIN_MAG_MIP_LINEAR].into_iter().enumerate() {
                let c = D3D11_TEXTURE_ADDRESS_CLAMP;
                let d = D3D11_SAMPLER_DESC { Filter: f, AddressU: c, AddressV: c, AddressW: c, ComparisonFunc: D3D11_COMPARISON_NEVER, MaxLOD: f32::MAX, ..Default::default() };
                dev.CreateSamplerState(&d, Some(&mut samplers[i])).map_err(e("CreateSamplerState"))?;
            }
            Ok(Draw { dev, ctx, swap, size: (0, 0), target: None, vs: vs.ok_or("no shader")?, ps: ps.ok_or("no shader")?, samplers, kept: None, card })
        }
    }

    /// For the decoder, so it works on this graphics card.
    pub fn manager(&self) -> Result<IMFDXGIDeviceManager, String> {
        unsafe {
            let (mut token, mut m) = (0, None);
            MFCreateDXGIDeviceManager(&mut token, &mut m).map_err(e("MFCreateDXGIDeviceManager"))?;
            let m = m.ok_or("no device manager")?;
            m.ResetDevice(&self.dev, token).map_err(e("ResetDevice"))?;
            Ok(m)
        }
    }

    unsafe fn texture(&self, format: DXGI_FORMAT, w: u32, h: u32) -> Result<ID3D11Texture2D, String> {
        let d = D3D11_TEXTURE2D_DESC { Width: w, Height: h, MipLevels: 1, ArraySize: 1, Format: format, SampleDesc: DXGI_SAMPLE_DESC { Count: 1, Quality: 0 }, Usage: D3D11_USAGE_DEFAULT, BindFlags: D3D11_BIND_SHADER_RESOURCE.0 as u32, ..Default::default() };
        let mut t = None;
        self.dev.CreateTexture2D(&d, None, Some(&mut t)).map_err(e("CreateTexture2D"))?;
        t.ok_or("no texture".into())
    }

    unsafe fn view(&self, t: &ID3D11Texture2D, format: DXGI_FORMAT) -> Result<Option<ID3D11ShaderResourceView>, String> {
        let d = D3D11_SHADER_RESOURCE_VIEW_DESC { Format: format, ViewDimension: D3D_SRV_DIMENSION_TEXTURE2D, Anonymous: D3D11_SHADER_RESOURCE_VIEW_DESC_0 { Texture2D: D3D11_TEX2D_SRV { MostDetailedMip: 0, MipLevels: 1 } } };
        let mut v = None;
        self.dev.CreateShaderResourceView(t, Some(&d), Some(&mut v)).map_err(e("CreateShaderResourceView"))?;
        Ok(v)
    }

    /// Takes over a decoded picture. It is on the screen after `show`.
    pub fn take(&mut self, at: At, shape: &Shape) -> Result<(), String> {
        unsafe {
            let (card, size) = match &at {
                At::Card(t, _) => {
                    let mut d = D3D11_TEXTURE2D_DESC::default();
                    t.GetDesc(&mut d);
                    (true, (d.Width, d.Height))
                }
                At::Memory(_) => (false, shape.coded),
            };
            if self.kept.as_ref().is_none_or(|k| k.card != card || k.size != size) {
                let (y, uv) = (DXGI_FORMAT_R8_UNORM, DXGI_FORMAT_R8G8_UNORM);
                let (textures, views) = if card {
                    let t = self.texture(DXGI_FORMAT_NV12, size.0, size.1)?;
                    let v = [self.view(&t, y)?, self.view(&t, uv)?];
                    (vec![t], v)
                } else {
                    let (a, b) = (self.texture(y, size.0, size.1)?, self.texture(uv, size.0 / 2, size.1 / 2)?);
                    let v = [self.view(&a, y)?, self.view(&b, uv)?];
                    (vec![a, b], v)
                };
                self.kept = Some(Kept { shape: *shape, card, size, textures, views });
            }
            let k = self.kept.as_mut().unwrap();
            k.shape = *shape;
            match at {
                At::Card(t, i) => self.ctx.CopySubresourceRegion(&k.textures[0], 0, 0, 0, 0, &t, i, None),
                At::Memory(b) => {
                    self.ctx.UpdateSubresource(&k.textures[0], 0, None, b.as_ptr().cast(), shape.stride, 0);
                    self.ctx.UpdateSubresource(&k.textures[1], 0, None, b[(shape.stride * shape.coded.1) as usize..].as_ptr().cast(), shape.stride, 0);
                }
            }
            Ok(())
        }
    }

    /// The picture taken last, on the screen. `window`: its size now.
    pub fn show(&mut self, window: (u32, u32)) -> Result<(), String> {
        let Some(k) = &self.kept else { return Ok(()) };
        if window.0 == 0 || window.1 == 0 {
            return Ok(());
        }
        unsafe {
            if self.size != window || self.target.is_none() {
                self.target = None;
                self.ctx.OMSetRenderTargets(None, None);
                self.swap.ResizeBuffers(0, window.0, window.1, DXGI_FORMAT_UNKNOWN, DXGI_SWAP_CHAIN_FLAG(0)).map_err(e("ResizeBuffers"))?;
                let b: ID3D11Texture2D = self.swap.GetBuffer(0).map_err(e("GetBuffer"))?;
                self.dev.CreateRenderTargetView(&b, None, Some(&mut self.target)).map_err(e("CreateRenderTargetView"))?;
                self.size = window;
            }
            let s = &k.shape;
            let (tw, th) = (k.size.0 as f32, k.size.1 as f32);
            let (x, y, w, h) = fit((s.part.2, s.part.3), window);
            let (m, off) = colors(s);
            let exact = if (s.part.2, s.part.3) == (w as u32, h as u32) { 1.0 } else { 0.0 };
            // The color of two columns is that of the left one.
            let c: [[f32; 4]; 5] = [[s.part.0 as f32 / tw, s.part.1 as f32 / th, s.part.2 as f32 / tw, s.part.3 as f32 / th], [off[0], off[1], off[2], 0.5 / tw], [m[0][0], m[0][1], m[0][2], exact], [m[1][0], m[1][1], m[1][2], 0.0], [m[2][0], m[2][1], m[2][2], 0.0]];
            let d = D3D11_BUFFER_DESC { ByteWidth: std::mem::size_of_val(&c) as u32, Usage: D3D11_USAGE_IMMUTABLE, BindFlags: D3D11_BIND_CONSTANT_BUFFER.0 as u32, ..Default::default() };
            let mut cb = None;
            self.dev.CreateBuffer(&d, Some(&D3D11_SUBRESOURCE_DATA { pSysMem: c.as_ptr().cast(), ..Default::default() }), Some(&mut cb)).map_err(e("CreateBuffer"))?;
            let t = &self.ctx;
            t.ClearRenderTargetView(self.target.as_ref(), &[0.0, 0.0, 0.0, 1.0]);
            t.OMSetRenderTargets(Some(&[self.target.clone()]), None);
            t.RSSetViewports(Some(&[D3D11_VIEWPORT { TopLeftX: x, TopLeftY: y, Width: w, Height: h, MinDepth: 0.0, MaxDepth: 1.0 }]));
            t.IASetPrimitiveTopology(D3D_PRIMITIVE_TOPOLOGY_TRIANGLELIST);
            t.VSSetShader(&self.vs, None);
            t.VSSetConstantBuffers(0, Some(&[cb.clone()]));
            t.PSSetShader(&self.ps, None);
            t.PSSetConstantBuffers(0, Some(&[cb]));
            t.PSSetShaderResources(0, Some(&k.views));
            t.PSSetSamplers(0, Some(&self.samplers));
            t.Draw(3, 0);
            // Taken off again: the next picture is copied into them.
            t.PSSetShaderResources(0, Some(&[None, None]));
            // Behind the lock screen this says "nobody sees it", which is no error.
            self.swap.Present(0, DXGI_PRESENT(0)).ok().map_err(e("Present"))
        }
    }

}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn white_black_and_red() {
        let near = |s: &Shape, p: [f32; 3], want: [f32; 3]| {
            let (m, off) = colors(s);
            for i in 0..3 {
                let v: f32 = (0..3).map(|j| m[i][j] * (p[j] / 255.0 - off[j])).sum();
                assert!((v - want[i]).abs() < 0.01, "{s:?} {p:?}: {v} at {i}");
            }
        };
        let tv = Shape::default();
        near(&tv, [235.0, 128.0, 128.0], [1.0; 3]);
        near(&tv, [16.0, 128.0, 128.0], [0.0; 3]);
        near(&tv, [63.0, 102.0, 240.0], [1.0, 0.0, 0.0]);
        near(&Shape { bt601: true, ..tv }, [81.0, 90.0, 240.0], [1.0, 0.0, 0.0]);
        near(&Shape { full_range: true, ..tv }, [255.0, 128.0, 128.0], [1.0; 3]);
    }

    #[test]
    fn a_picture_fits_and_one_of_the_same_size_stays_as_it_is() {
        assert_eq!(fit((1920, 1080), (1920, 1080)), (0.0, 0.0, 1920.0, 1080.0));
        assert_eq!(fit((1920, 1080), (1920, 1200)), (0.0, 60.0, 1920.0, 1080.0));
        assert_eq!(fit((1280, 720), (2560, 1600)), (0.0, 80.0, 2560.0, 1440.0));
    }
}
