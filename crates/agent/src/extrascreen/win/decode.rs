// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

//! Windows' own H.264 decoder (Media Foundation), one picture out for each frame in. On the
//! graphics card when it is given one, else on the processor.
use std::mem::ManuallyDrop;
use windows::core::Interface;
use windows::Win32::Graphics::Direct3D11::ID3D11Texture2D;
use windows::Win32::Media::MediaFoundation::*;
use windows::Win32::System::Com::{CoCreateInstance, CLSCTX_INPROC_SERVER};
use windows::Win32::System::Variant::VARIANT;

/// Where a decoded picture is, as NV12.
pub enum At<'a> {
    Card(ID3D11Texture2D, u32),
    Memory(&'a [u8]),
}

/// How a picture is laid out and what its colors mean.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Shape {
    /// With the decoder's padding (1080 lines come as 1088).
    pub coded: (u32, u32),
    /// The part to show: left, top, width, height.
    pub part: (u32, u32, u32, u32),
    pub stride: u32,
    pub bt601: bool,
    pub full_range: bool,
}

pub struct Decoder {
    mft: IMFTransform,
    shape: Shape,
    /// The size of a buffer for it to write to; None when it brings its own.
    size: Option<u32>,
    time: i64,
}

fn e(what: &str) -> impl Fn(windows::core::Error) -> String + '_ {
    move |err| format!("{what}: {err}")
}

fn halves(v: u64) -> (u32, u32) {
    ((v >> 32) as u32, v as u32)
}

impl Decoder {
    pub fn new(card: Option<&IMFDXGIDeviceManager>) -> Result<Decoder, String> {
        crate::h264::media_foundation()?;
        unsafe {
            let mft: IMFTransform = CoCreateInstance(&CMSH264DecoderMFT, None, CLSCTX_INPROC_SERVER).map_err(e("the H.264 decoder"))?;
            if let Ok(a) = mft.GetAttributes() {
                let _ = a.SetUINT32(&MF_LOW_LATENCY, 1);
                if card.is_some() && a.GetUINT32(&MF_SA_D3D11_AWARE).unwrap_or(0) == 0 {
                    return Err("the decoder does not use the graphics card".into());
                }
            }
            if let Ok(c) = mft.cast::<ICodecAPI>() {
                // Each picture as soon as it is decoded.
                let _ = c.SetValue(&CODECAPI_AVLowLatencyMode, &VARIANT::from(1u32));
            }
            if let Some(m) = card {
                mft.ProcessMessage(MFT_MESSAGE_SET_D3D_MANAGER, m.as_raw() as usize).map_err(e("the decoder on the graphics card"))?;
            }
            let t = MFCreateMediaType().map_err(e("MFCreateMediaType"))?;
            t.SetGUID(&MF_MT_MAJOR_TYPE, &MFMediaType_Video).map_err(e("major type"))?;
            t.SetGUID(&MF_MT_SUBTYPE, &MFVideoFormat_H264).map_err(e("subtype"))?;
            t.SetUINT32(&MF_MT_INTERLACE_MODE, MFVideoInterlace_MixedInterlaceOrProgressive.0 as u32).map_err(e("interlace"))?;
            mft.SetInputType(0, &t, 0).map_err(e("SetInputType(H.264)"))?;
            let mut d = Decoder { mft, shape: Shape::default(), size: None, time: 0 };
            d.output_type()?;
            d.mft.ProcessMessage(MFT_MESSAGE_NOTIFY_BEGIN_STREAMING, 0).map_err(e("begin"))?;
            d.mft.ProcessMessage(MFT_MESSAGE_NOTIFY_START_OF_STREAM, 0).map_err(e("start"))?;
            Ok(d)
        }
    }

    /// NV12, in the size and with the colors the stream has.
    unsafe fn output_type(&mut self) -> Result<(), String> {
        let t = (0..)
            .map_while(|i| self.mft.GetOutputAvailableType(0, i).ok())
            .find(|t| t.GetGUID(&MF_MT_SUBTYPE).is_ok_and(|g| g == MFVideoFormat_NV12))
            .ok_or("the decoder has no NV12 output")?;
        self.mft.SetOutputType(0, &t, 0).map_err(e("SetOutputType(NV12)"))?;
        let (w, h) = halves(t.GetUINT64(&MF_MT_FRAME_SIZE).unwrap_or(0));
        let mut area = MFVideoArea::default();
        let b = std::slice::from_raw_parts_mut((&raw mut area).cast::<u8>(), std::mem::size_of::<MFVideoArea>());
        let mut part = (0, 0, w, h);
        if t.GetBlob(&MF_MT_MINIMUM_DISPLAY_APERTURE, b, None).is_ok() {
            let (x, y, aw, ah) = (area.OffsetX.value.max(0) as u32, area.OffsetY.value.max(0) as u32, area.Area.cx.max(0) as u32, area.Area.cy.max(0) as u32);
            if aw > 0 && ah > 0 && x + aw <= w && y + ah <= h {
                part = (x, y, aw, ah);
            }
        }
        let bt601 = match t.GetUINT32(&MF_MT_YUV_MATRIX).map(|v| v as i32) {
            Ok(v) if v == MFVideoTransferMatrix_BT601.0 => true,
            Ok(v) if v == MFVideoTransferMatrix_BT709.0 => false,
            // Not said: what players take for a small picture.
            _ => part.3 < 720,
        };
        let full_range = t.GetUINT32(&MF_MT_VIDEO_NOMINAL_RANGE).is_ok_and(|v| v as i32 == MFNominalRange_0_255.0);
        let stride = t.GetUINT32(&MF_MT_DEFAULT_STRIDE).map(|s| s as i32).ok().filter(|s| *s > 0).map(|s| s as u32).unwrap_or(w);
        self.shape = Shape { coded: (w, h), part, stride, bt601, full_range };
        let i = self.mft.GetOutputStreamInfo(0).map_err(e("GetOutputStreamInfo"))?;
        let own = i.dwFlags & (MFT_OUTPUT_STREAM_PROVIDES_SAMPLES.0 | MFT_OUTPUT_STREAM_CAN_PROVIDE_SAMPLES.0) as u32 != 0;
        self.size = (!own).then(|| i.cbSize.max(stride * h * 3 / 2));
        Ok(())
    }

    /// `frame` in, and every picture that is ready to `show`. How many there were.
    pub fn decode(&mut self, frame: &[u8], show: &mut dyn FnMut(At, &Shape) -> Result<(), String>) -> Result<usize, String> {
        unsafe {
            let b = MFCreateMemoryBuffer(frame.len() as u32).map_err(e("MFCreateMemoryBuffer"))?;
            let mut p = std::ptr::null_mut();
            b.Lock(&mut p, None, None).map_err(e("Lock"))?;
            std::ptr::copy_nonoverlapping(frame.as_ptr(), p, frame.len());
            b.Unlock().map_err(e("Unlock"))?;
            b.SetCurrentLength(frame.len() as u32).map_err(e("SetCurrentLength"))?;
            let s = MFCreateSample().map_err(e("MFCreateSample"))?;
            s.AddBuffer(&b).map_err(e("AddBuffer"))?;
            self.time += 1;
            s.SetSampleTime(self.time * 166_667).map_err(e("SetSampleTime"))?;
            let mut n = 0;
            if let Err(err) = self.mft.ProcessInput(0, &s, 0) {
                if err.code() != MF_E_NOTACCEPTING {
                    return Err(format!("ProcessInput: {err}"));
                }
                n += self.pull(show)?;
                self.mft.ProcessInput(0, &s, 0).map_err(e("ProcessInput"))?;
            }
            Ok(n + self.pull(show)?)
        }
    }

    unsafe fn pull(&mut self, show: &mut dyn FnMut(At, &Shape) -> Result<(), String>) -> Result<usize, String> {
        let mut n = 0;
        loop {
            let mine = match self.size {
                None => None,
                Some(size) => {
                    let s = MFCreateSample().map_err(e("MFCreateSample"))?;
                    s.AddBuffer(&MFCreateMemoryBuffer(size).map_err(e("MFCreateMemoryBuffer"))?).map_err(e("AddBuffer"))?;
                    Some(s)
                }
            };
            let mut o = [MFT_OUTPUT_DATA_BUFFER { dwStreamID: 0, pSample: ManuallyDrop::new(mine), dwStatus: 0, pEvents: ManuallyDrop::new(None) }];
            let mut status = 0;
            let r = self.mft.ProcessOutput(0, &mut o, &mut status);
            let sample = ManuallyDrop::take(&mut o[0].pSample);
            drop(ManuallyDrop::take(&mut o[0].pEvents));
            match r {
                Ok(()) => {
                    let Some(s) = sample else { continue };
                    n += 1;
                    self.one(&s, show)?;
                }
                Err(err) if err.code() == MF_E_TRANSFORM_NEED_MORE_INPUT => return Ok(n),
                Err(err) if err.code() == MF_E_TRANSFORM_STREAM_CHANGE => self.output_type()?,
                Err(err) => return Err(format!("ProcessOutput: {err}")),
            }
        }
    }

    unsafe fn one(&self, s: &IMFSample, show: &mut dyn FnMut(At, &Shape) -> Result<(), String>) -> Result<(), String> {
        let b = s.GetBufferByIndex(0).map_err(e("GetBufferByIndex"))?;
        if let Ok(d) = b.cast::<IMFDXGIBuffer>() {
            let mut t: Option<ID3D11Texture2D> = None;
            d.GetResource(&ID3D11Texture2D::IID, (&raw mut t).cast()).map_err(e("GetResource"))?;
            let i = d.GetSubresourceIndex().map_err(e("GetSubresourceIndex"))?;
            return show(At::Card(t.ok_or("no texture")?, i), &self.shape);
        }
        let b = s.ConvertToContiguousBuffer().map_err(e("ConvertToContiguousBuffer"))?;
        let (mut p, mut n) = (std::ptr::null_mut(), 0u32);
        b.Lock(&mut p, None, Some(&mut n)).map_err(e("Lock"))?;
        let r = if n >= self.shape.stride * self.shape.coded.1 * 3 / 2 { show(At::Memory(std::slice::from_raw_parts(p, n as usize)), &self.shape) } else { Err("the decoder gave half a picture".into()) };
        b.Unlock().map_err(e("Unlock"))?;
        r
    }
}
