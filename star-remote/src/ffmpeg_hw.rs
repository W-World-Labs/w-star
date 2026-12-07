//! Hardware encoder detection, ultra-low-latency FFmpeg argument builders
//! (VideoToolbox / NVENC / QSV / AMF / VAAPI), and Annex-B H.264 NAL-unit splitter.

use std::time::Duration;

use tokio::process::Command;

use bytes::{Bytes, BytesMut};
use star_tunnel::media::MAX_VIDEO_FRAME_BYTES;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HwEncoderKind {
    VideoToolboxH264,
    VideoToolboxHevc,
    NvencH264,
    NvencHevc,
    QsvH264,
    AmfH264,
    VaapiH264,
    SoftwareX264,
}

impl HwEncoderKind {
    pub fn ffmpeg_name(self) -> &'static str {
        match self {
            Self::VideoToolboxH264 => "h264_videotoolbox",
            Self::VideoToolboxHevc => "hevc_videotoolbox",
            Self::NvencH264 => "h264_nvenc",
            Self::NvencHevc => "hevc_nvenc",
            Self::QsvH264 => "h264_qsv",
            Self::AmfH264 => "h264_amf",
            Self::VaapiH264 => "h264_vaapi",
            Self::SoftwareX264 => "libx264",
        }
    }

    pub fn is_hardware(self) -> bool {
        !matches!(self, Self::SoftwareX264)
    }
}

#[derive(Debug, Clone)]
pub struct HardwareCapabilities {
    pub os: &'static str,
    pub ffmpeg_available: bool,
    pub capture_backend: &'static str,
    /// Encoders listed by this FFmpeg build; GPU and capture access are not tested.
    pub available_encoders: Vec<HwEncoderKind>,
    pub recommended_encoder: Option<HwEncoderKind>,
}

impl HardwareCapabilities {
    pub async fn detect() -> anyhow::Result<Self> {
        let os = std::env::consts::OS;
        let capture_backend = match os {
            "macos" => "avfoundation",
            "windows" => "gdigrab",
            "linux" => "x11grab (X11)",
            _ => "unsupported",
        };
        let unavailable = Self {
            os,
            ffmpeg_available: false,
            capture_backend,
            available_encoders: Vec::new(),
            recommended_encoder: None,
        };
        let mut command = Command::new("ffmpeg");
        command
            .args(["-hide_banner", "-encoders"])
            .kill_on_drop(true);
        let output = tokio::select! {
            output = tokio::time::timeout(Duration::from_secs(3), command.output()) => output,
            signal = tokio::signal::ctrl_c() => {
                signal?;
                anyhow::bail!("FFmpeg capability probe cancelled");
            }
        };
        let out = match output {
            Ok(Ok(out)) if out.status.success() => out,
            Ok(Ok(out)) => {
                eprintln!("FFmpeg encoder listing failed: {}", out.status);
                return Ok(unavailable);
            }
            Ok(Err(error)) => {
                eprintln!("FFmpeg encoder listing unavailable: {error}");
                return Ok(unavailable);
            }
            Err(_) => {
                eprintln!("FFmpeg encoder listing timed out after 3 seconds");
                return Ok(unavailable);
            }
        };

        let stdout = String::from_utf8_lossy(&out.stdout);
        let probe_order = match os {
            "macos" => &[
                HwEncoderKind::VideoToolboxH264,
                HwEncoderKind::VideoToolboxHevc,
                HwEncoderKind::SoftwareX264,
            ][..],
            "windows" => &[
                HwEncoderKind::NvencH264,
                HwEncoderKind::NvencHevc,
                HwEncoderKind::QsvH264,
                HwEncoderKind::AmfH264,
                HwEncoderKind::SoftwareX264,
            ][..],
            _ => &[
                HwEncoderKind::NvencH264,
                HwEncoderKind::VaapiH264,
                HwEncoderKind::QsvH264,
                HwEncoderKind::SoftwareX264,
            ][..],
        };

        let available_encoders: Vec<HwEncoderKind> = probe_order
            .iter()
            .copied()
            .filter(|enc| {
                stdout.lines().any(|line| {
                    let mut fields = line.split_whitespace();
                    fields.next().is_some_and(|flags| flags.starts_with('V'))
                        && fields.next() == Some(enc.ffmpeg_name())
                })
            })
            .collect();
        let recommended_encoder = available_encoders.first().copied();

        Ok(Self {
            os,
            ffmpeg_available: true,
            capture_backend,
            available_encoders,
            recommended_encoder,
        })
    }
}

/// Build ultra-low-latency zero-B-frame FFmpeg capture+encode arguments outputting
/// raw Annex-B H.264/HEVC to stdout for direct slicing into Star QUIC Datagrams.
pub fn build_capture_encode_args(
    encoder: HwEncoderKind,
    fps: u32,
    bitrate_bps: u64,
    input_spec: Option<&str>,
) -> Vec<String> {
    let bitrate_k = (bitrate_bps / 1000).max(500);
    let fps = fps.max(1);
    let gop = fps.saturating_mul(2).max(30); // 2s GOP; keyframes also triggered on demand
    let mut args: Vec<String> = vec![
        "-hide_banner".into(),
        "-loglevel".into(),
        "error".into(),
        "-fflags".into(),
        "nobuffer".into(),
        "-flags".into(),
        "low_delay".into(),
    ];

    match std::env::consts::OS {
        "macos" => {
            args.extend([
                "-f".into(),
                "avfoundation".into(),
                "-framerate".into(),
                fps.to_string(),
                "-capture_cursor".into(),
                "0".into(), // client-side cursor hides RTT
                "-i".into(),
                input_spec.unwrap_or("Capture screen 0:none").into(),
            ]);
        }
        "windows" => {
            args.extend([
                "-f".into(),
                "gdigrab".into(),
                "-framerate".into(),
                fps.to_string(),
                "-draw_mouse".into(),
                "0".into(),
                "-i".into(),
                input_spec.unwrap_or("desktop").into(),
            ]);
        }
        _ => {
            args.extend([
                "-f".into(),
                "x11grab".into(),
                "-framerate".into(),
                fps.to_string(),
                "-draw_mouse".into(),
                "0".into(),
                "-i".into(),
                input_spec.unwrap_or(":0.0").into(),
            ]);
        }
    }

    args.extend([
        "-c:v".into(),
        encoder.ffmpeg_name().into(),
        "-bf".into(),
        "0".into(),
        "-g".into(),
        gop.to_string(),
        "-b:v".into(),
        format!("{bitrate_k}k"),
        "-maxrate".into(),
        format!("{bitrate_k}k"),
        "-bufsize".into(),
        format!("{}k", (bitrate_k / 4).max(250)),
    ]);

    match encoder {
        HwEncoderKind::VideoToolboxH264 | HwEncoderKind::VideoToolboxHevc => {
            args.extend([
                "-realtime".into(),
                "true".into(),
                "-prio_speed".into(),
                "true".into(),
            ]);
        }
        HwEncoderKind::NvencH264 | HwEncoderKind::NvencHevc => {
            args.extend([
                "-preset".into(),
                "p1".into(),
                "-tune".into(),
                "ull".into(),
                "-rc".into(),
                "cbr".into(),
                "-zerolatency".into(),
                "1".into(),
            ]);
        }
        HwEncoderKind::SoftwareX264 => {
            args.extend([
                "-preset".into(),
                "ultrafast".into(),
                "-tune".into(),
                "zerolatency".into(),
            ]);
        }
        _ => {}
    }

    args.extend([
        "-f".into(),
        if matches!(
            encoder,
            HwEncoderKind::VideoToolboxHevc | HwEncoderKind::NvencHevc
        ) {
            "hevc".into()
        } else {
            "h264".into()
        },
        "pipe:1".into(),
    ]);
    args
}

/// Incremental Annex-B H.264 splitter supporting three- and four-byte start codes.
/// Emits NAL units (not complete video frames) and flags IDR slices (`nal_type == 5`).
/// A NAL including its start code must fit within `MAX_VIDEO_FRAME_BYTES`.
#[derive(Debug, Default)]
pub struct AnnexBNalSplitter {
    buf: BytesMut,
    start_code_len: usize,
    scan_from: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NalUnit {
    pub nal_type: u8,
    pub is_keyframe: bool,
    pub data: Bytes,
}

impl AnnexBNalSplitter {
    /// Discards leading bytes without a start code. An oversized NAL resets the
    /// splitter and returns an error, discarding any units parsed during that call.
    pub fn push(&mut self, chunk: &[u8]) -> anyhow::Result<Vec<NalUnit>> {
        let mut out = Vec::new();
        // Bound temporary allocation even when the caller supplies a large chunk.
        for chunk in chunk.chunks(64 * 1024) {
            self.buf.extend_from_slice(chunk);
            if self.start_code_len == 0 {
                if let Some((first, prefix_len)) = find_start_code(&self.buf, 0) {
                    let _ = self.buf.split_to(first);
                    self.start_code_len = prefix_len;
                    self.scan_from = prefix_len;
                } else {
                    // Keep only enough bytes for a start code split across chunks.
                    let discard = self.buf.len().saturating_sub(3);
                    let _ = self.buf.split_to(discard);
                    continue;
                }
            }
            while let Some((next, prefix_len)) = find_start_code(&self.buf, self.scan_from) {
                if let Some(nal) = self.take_nal(next)? {
                    out.push(nal);
                }
                self.start_code_len = prefix_len;
                self.scan_from = prefix_len;
            }
            // Three trailing bytes may belong to the next start code.
            if self.buf.len() > MAX_VIDEO_FRAME_BYTES + 3 {
                *self = Self::default();
                anyhow::bail!("H.264 NAL exceeds {MAX_VIDEO_FRAME_BYTES} bytes");
            }
            self.scan_from = self.start_code_len.max(self.buf.len().saturating_sub(3));
        }
        Ok(out)
    }

    pub fn flush(&mut self) -> anyhow::Result<Option<NalUnit>> {
        let nal = if self.start_code_len == 0 {
            Ok(None)
        } else {
            self.take_nal(self.buf.len())
        };
        *self = Self::default();
        nal
    }

    fn take_nal(&mut self, len: usize) -> anyhow::Result<Option<NalUnit>> {
        if len > MAX_VIDEO_FRAME_BYTES {
            *self = Self::default();
            anyhow::bail!("H.264 NAL exceeds {MAX_VIDEO_FRAME_BYTES} bytes");
        }
        let raw = self.buf.split_to(len).freeze();
        let Some(header) = raw.get(self.start_code_len) else {
            return Ok(None);
        };
        let nal_type = header & 0x1f;
        Ok(Some(NalUnit {
            nal_type,
            is_keyframe: nal_type == 5,
            data: raw,
        }))
    }
}

fn find_start_code(buf: &[u8], from: usize) -> Option<(usize, usize)> {
    for pos in from..buf.len().saturating_sub(2) {
        if buf[pos..].starts_with(&[0, 0, 0, 1]) {
            return Some((pos, 4));
        }
        if buf[pos..].starts_with(&[0, 0, 1]) {
            return Some((pos, 3));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn annexb_splitter_separates_sps_idr_and_p_slices() {
        let mut splitter = AnnexBNalSplitter::default();
        let stream = [
            0, 0, 0, 1, 0x67, 0x42, 0x00, 0x1f, // SPS (type 7)
            0, 0, 1, 0x65, 0x88, 0x84, 0x21, // IDR (type 5), three-byte start code
            0, 0, 0, 1, 0x41, 0x9a, 0x01, 0x02, // P-slice (type 1)
        ];
        let mut units = splitter.push(&stream[..10]).unwrap();
        units.extend(splitter.push(&stream[10..]).unwrap());
        if let Some(last) = splitter.flush().unwrap() {
            units.push(last);
        }
        assert_eq!(units.len(), 3);
        assert_eq!(units[0].nal_type, 7);
        assert!(!units[0].is_keyframe);
        assert_eq!(units[1].nal_type, 5);
        assert!(units[1].is_keyframe);
        assert_eq!(units[2].nal_type, 1);
        assert!(!units[2].is_keyframe);
    }

    #[test]
    fn builds_zero_latency_args_for_hw_encoders() {
        let vt = build_capture_encode_args(HwEncoderKind::VideoToolboxH264, 60, 20_000_000, None);
        assert!(vt.iter().any(|a| a == "h264_videotoolbox"));
        assert!(vt.iter().any(|a| a == "-realtime"));
        assert!(vt.windows(2).any(|w| w == ["-bf", "0"]));

        let nv = build_capture_encode_args(HwEncoderKind::NvencH264, 120, 30_000_000, None);
        assert!(nv.iter().any(|a| a == "h264_nvenc"));
        assert!(nv.windows(2).any(|w| w == ["-tune", "ull"]));
    }
}
