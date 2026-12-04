//! `ciao/peer-shell/1` (Spec 035 §3): one program per bidirectional stream, from a source host
//! whose grant has full access. Frames keep the terminal stream's layout: a type byte, a
//! big-endian `u32` length, then the payload.

use std::collections::VecDeque;

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::host_protocol::{Dimensions, HostProtocolError, MAX_DATA_PAYLOAD};

pub const ALPN: &[u8] = b"ciao/peer-shell/1";
pub const VERSION: u8 = 1;
/// The open frame, which carries the argv.
pub const MAX_OPEN_PAYLOAD: usize = 64 * 1024;
pub const MAX_ARGV: usize = 256;
pub const MAX_CWD_BYTES: usize = 4096;
/// Program input a destination holds for one stream before it stops reading it (D4).
pub const MAX_BUFFERED_INPUT: usize = 256 * 1024;
const MAX_GRANT_ID_BYTES: usize = 128;
const MAX_CONTROL_PAYLOAD: usize = 256;
const MAX_SIGNAL_NAME: usize = 16;
const HEADER: usize = 5;
const READ_CHUNK: usize = 16 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    /// Pipes and no terminal, like `ssh host program`.
    Exec,
    /// A terminal: the account's login shell, or the program, like `ssh -t`.
    Shell,
}

impl Kind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Exec => "exec",
            Self::Shell => "shell",
        }
    }
}

/// A terminal size as the open frame carries it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PtySize {
    pub cols: u16,
    pub rows: u16,
}

impl PtySize {
    pub const fn dimensions(self) -> Dimensions {
        Dimensions {
            cols: self.cols,
            rows: self.rows,
            pixel_width: 0,
            pixel_height: 0,
        }
    }
}

/// What a source's CLI asks for. Its daemon adds the version and the grant ID, which the CLI
/// never sees.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub kind: Kind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub argv: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pty: Option<PtySize>,
}

impl Request {
    pub fn validate(&self) -> Result<(), HostProtocolError> {
        let argv_valid = |argv: &[String]| {
            (1..=MAX_ARGV).contains(&argv.len())
                && !argv[0].is_empty()
                && argv.iter().all(|argument| !argument.contains('\0'))
        };
        let valid = self.cwd.as_deref().is_none_or(|cwd| {
            cwd.starts_with('/') && cwd.len() <= MAX_CWD_BYTES && !cwd.contains('\0')
        }) && self.argv.as_deref().is_none_or(argv_valid)
            && match self.kind {
                Kind::Exec => self.argv.is_some() && self.pty.is_none(),
                Kind::Shell => self
                    .pty
                    .is_some_and(|size| size.dimensions().validate().is_ok()),
            };
        if valid {
            Ok(())
        } else {
            Err(HostProtocolError::InvalidParams)
        }
    }

    pub fn open(self, grant_id: String) -> Open {
        Open {
            v: VERSION,
            grant_id,
            kind: self.kind,
            argv: self.argv,
            cwd: self.cwd,
            pty: self.pty,
        }
    }
}

/// The first frame on every stream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Open {
    pub v: u8,
    pub grant_id: String,
    pub kind: Kind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub argv: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pty: Option<PtySize>,
}

impl Open {
    pub fn validate(&self) -> Result<(), HostProtocolError> {
        if self.v != VERSION || self.grant_id.is_empty() || self.grant_id.len() > MAX_GRANT_ID_BYTES
        {
            return Err(HostProtocolError::InvalidParams);
        }
        Request {
            kind: self.kind,
            argv: self.argv.clone(),
            cwd: self.cwd.clone(),
            pty: self.pty,
        }
        .validate()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Opened {
    pub v: u8,
}

/// How the program ended: `{"code":0}` or `{"signal":"TERM"}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Exit {
    Code(i32),
    Signal(String),
}

impl Exit {
    fn validate(&self) -> Result<(), HostProtocolError> {
        match self {
            Self::Code(_) => Ok(()),
            Self::Signal(name)
                if (1..=MAX_SIGNAL_NAME).contains(&name.len())
                    && name
                        .bytes()
                        .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit()) =>
            {
                Ok(())
            }
            Self::Signal(_) => Err(HostProtocolError::InvalidParams),
        }
    }

    /// The status a shell reports for it: the code, or 128 + the signal's number. 255 for
    /// anything a shell could not report.
    pub fn status(&self) -> i32 {
        match self {
            Self::Code(code) if (0..=255).contains(code) => *code,
            Self::Code(_) => 255,
            Self::Signal(name) => format!("SIG{name}")
                .parse::<nix::sys::signal::Signal>()
                .map_or(255, |signal| 128 + signal as i32),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    AccessDenied,
    StreamLimit,
    InvalidRequest,
    CwdUnavailable,
    ShellUnavailable,
    SpawnFailed,
    HostShuttingDown,
}

impl ErrorCode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AccessDenied => "access_denied",
            Self::StreamLimit => "stream_limit",
            Self::InvalidRequest => "invalid_request",
            Self::CwdUnavailable => "cwd_unavailable",
            Self::ShellUnavailable => "shell_unavailable",
            Self::SpawnFailed => "spawn_failed",
            Self::HostShuttingDown => "host_shutting_down",
        }
    }
}

/// Why the destination would not run the program. It ends the stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Refusal {
    pub code: ErrorCode,
}

/// A signal the source may send to the program's process group.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Signal {
    Int,
    Term,
    Hup,
    Kill,
}

impl Signal {
    pub const fn to_nix(self) -> nix::sys::signal::Signal {
        match self {
            Self::Int => nix::sys::signal::Signal::SIGINT,
            Self::Term => nix::sys::signal::Signal::SIGTERM,
            Self::Hup => nix::sys::signal::Signal::SIGHUP,
            Self::Kill => nix::sys::signal::Signal::SIGKILL,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SignalPayload {
    signal: Signal,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Frame {
    /// source → destination, first.
    Open(Open),
    /// destination → source: the program is running.
    Opened(Opened),
    /// source → destination: stdin, or terminal input.
    Input(Vec<u8>),
    /// destination → source: stdout, or terminal output.
    Output(Vec<u8>),
    /// source → destination: `shell` only.
    Resize(Dimensions),
    /// source → destination: hang up (§5.2).
    Close,
    /// destination → source, after all output.
    Exit(Exit),
    /// destination → source: refused; the stream ends.
    Error(Refusal),
    /// destination → source: `exec` only.
    Stderr(Vec<u8>),
    /// source → destination: closes the program's stdin; `exec` only.
    InputEnd,
    /// source → destination: to the program's process group.
    Signal(Signal),
}

impl Frame {
    pub const fn frame_type(&self) -> u8 {
        match self {
            Self::Open(_) => 0x01,
            Self::Opened(_) => 0x02,
            Self::Input(_) => 0x03,
            Self::Output(_) => 0x04,
            Self::Resize(_) => 0x05,
            Self::Close => 0x06,
            Self::Exit(_) => 0x07,
            Self::Error(_) => 0x08,
            Self::Stderr(_) => 0x09,
            Self::InputEnd => 0x0A,
            Self::Signal(_) => 0x0B,
        }
    }
}

/// The largest payload each type may carry, and the smallest.
fn payload_bounds(frame_type: u8) -> Result<(usize, usize), HostProtocolError> {
    match frame_type {
        0x01 => Ok((2, MAX_OPEN_PAYLOAD)),
        0x02 | 0x07 | 0x08 | 0x0B => Ok((2, MAX_CONTROL_PAYLOAD)),
        0x03 | 0x04 | 0x09 => Ok((1, MAX_DATA_PAYLOAD)),
        0x05 => Ok((8, 8)),
        0x06 | 0x0A => Ok((0, 0)),
        _ => Err(HostProtocolError::UnknownFrameType),
    }
}

fn check_length(frame_type: u8, length: usize) -> Result<(), HostProtocolError> {
    let (least, most) = payload_bounds(frame_type)?;
    if length > most {
        return Err(HostProtocolError::FrameTooLarge);
    }
    if length < least {
        return Err(HostProtocolError::ZeroLength);
    }
    Ok(())
}

fn json<T: Serialize>(value: &T) -> Result<Vec<u8>, HostProtocolError> {
    serde_json::to_vec(value).map_err(|_| HostProtocolError::MalformedJson)
}

fn strict<T: for<'de> Deserialize<'de>>(payload: &[u8]) -> Result<T, HostProtocolError> {
    serde_json::from_slice(payload).map_err(|_| HostProtocolError::MalformedJson)
}

pub fn encode(frame: &Frame) -> Result<Vec<u8>, HostProtocolError> {
    let payload = match frame {
        Frame::Open(open) => {
            open.validate()?;
            json(open)?
        }
        Frame::Opened(opened) => json(opened)?,
        Frame::Input(bytes) | Frame::Output(bytes) | Frame::Stderr(bytes) => bytes.clone(),
        Frame::Resize(dimensions) => dimensions.encode_resize()?.to_vec(),
        Frame::Close | Frame::InputEnd => Vec::new(),
        Frame::Exit(exit) => {
            exit.validate()?;
            json(exit)?
        }
        Frame::Error(refusal) => json(refusal)?,
        Frame::Signal(signal) => json(&SignalPayload { signal: *signal })?,
    };
    check_length(frame.frame_type(), payload.len())?;
    let mut encoded = Vec::with_capacity(HEADER + payload.len());
    encoded.push(frame.frame_type());
    encoded.extend_from_slice(
        &u32::try_from(payload.len())
            .map_err(|_| HostProtocolError::FrameTooLarge)?
            .to_be_bytes(),
    );
    encoded.extend_from_slice(&payload);
    Ok(encoded)
}

pub fn decode(frame_type: u8, payload: &[u8]) -> Result<Frame, HostProtocolError> {
    check_length(frame_type, payload.len())?;
    Ok(match frame_type {
        0x01 => {
            let open: Open = strict(payload)?;
            open.validate()?;
            Frame::Open(open)
        }
        0x02 => Frame::Opened(strict(payload)?),
        0x03 => Frame::Input(payload.to_vec()),
        0x04 => Frame::Output(payload.to_vec()),
        0x05 => Frame::Resize(Dimensions::decode_resize(payload)?),
        0x06 => Frame::Close,
        0x07 => {
            let exit: Exit = strict(payload)?;
            exit.validate()?;
            Frame::Exit(exit)
        }
        0x08 => Frame::Error(strict(payload)?),
        0x09 => Frame::Stderr(payload.to_vec()),
        0x0A => Frame::InputEnd,
        0x0B => Frame::Signal(strict::<SignalPayload>(payload)?.signal),
        _ => return Err(HostProtocolError::UnknownFrameType),
    })
}

pub async fn write<W: AsyncWrite + Unpin>(
    writer: &mut W,
    frame: &Frame,
) -> Result<(), HostProtocolError> {
    writer.write_all(&encode(frame)?).await?;
    Ok(())
}

/// Reads exactly one frame and nothing after it, so the bytes behind it stay in the stream.
/// Not cancellation-safe: for a handshake whose failure abandons the stream.
pub async fn read_one<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Frame, HostProtocolError> {
    let mut header = [0_u8; HEADER];
    reader
        .read_exact(&mut header)
        .await
        .map_err(|_| HostProtocolError::Truncated)?;
    let length = u32::from_be_bytes([header[1], header[2], header[3], header[4]]) as usize;
    check_length(header[0], length)?;
    let mut payload = vec![0_u8; length];
    reader
        .read_exact(&mut payload)
        .await
        .map_err(|_| HostProtocolError::Truncated)?;
    decode(header[0], &payload)
}

/// A frame reader that is safe to drop mid-read (the `TerminalFrameReader` pattern): bytes are
/// taken only by completed reads and kept here until they make a whole frame.
#[derive(Debug, Default)]
pub struct FrameReader {
    buffer: Vec<u8>,
    queue: VecDeque<Frame>,
}

impl FrameReader {
    /// The next frame, or `None` when the stream ended cleanly between frames.
    pub async fn next<R: AsyncRead + Unpin>(
        &mut self,
        reader: &mut R,
    ) -> Result<Option<Frame>, HostProtocolError> {
        let mut chunk = [0_u8; READ_CHUNK];
        loop {
            if let Some(frame) = self.queue.pop_front() {
                return Ok(Some(frame));
            }
            let count = reader.read(&mut chunk).await?;
            if count == 0 {
                return if self.buffer.is_empty() {
                    Ok(None)
                } else {
                    Err(HostProtocolError::Truncated)
                };
            }
            self.buffer.extend_from_slice(&chunk[..count]);
            self.split()?;
        }
    }

    /// Move every whole frame in the buffer to the queue. What stays behind is less than one
    /// frame, so the buffer never holds more than the largest frame plus one read.
    fn split(&mut self) -> Result<(), HostProtocolError> {
        let mut start = 0;
        while self.buffer.len() - start >= HEADER {
            let header = &self.buffer[start..start + HEADER];
            let length = u32::from_be_bytes([header[1], header[2], header[3], header[4]]) as usize;
            check_length(header[0], length)?;
            if self.buffer.len() - start < HEADER + length {
                break;
            }
            let payload = &self.buffer[start + HEADER..start + HEADER + length];
            self.queue.push_back(decode(header[0], payload)?);
            start += HEADER + length;
        }
        self.buffer.drain(..start);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn exec(argv: &[&str]) -> Request {
        Request {
            kind: Kind::Exec,
            argv: Some(argv.iter().map(|a| (*a).to_owned()).collect()),
            cwd: None,
            pty: None,
        }
    }

    #[test]
    fn peer_shell_frames_round_trip_including_the_three_new_types() {
        let frames = [
            Frame::Open(exec(&["git", "status"]).open("grant".into())),
            Frame::Opened(Opened { v: VERSION }),
            Frame::Input(b"in".to_vec()),
            Frame::Output(vec![0, 255, 10]),
            Frame::Resize(PtySize { cols: 80, rows: 24 }.dimensions()),
            Frame::Close,
            Frame::Exit(Exit::Code(3)),
            Frame::Exit(Exit::Signal("TERM".into())),
            Frame::Error(Refusal {
                code: ErrorCode::CwdUnavailable,
            }),
            Frame::Stderr(b"err".to_vec()),
            Frame::InputEnd,
            Frame::Signal(Signal::Int),
        ];
        let mut stream = Vec::new();
        for frame in &frames {
            stream.extend(encode(frame).unwrap());
        }
        let mut reader = FrameReader::default();
        let mut decoded = Vec::new();
        // Fed one byte at a time: framing never depends on how reads split the stream.
        for byte in stream {
            reader.buffer.push(byte);
            reader.split().unwrap();
        }
        decoded.extend(reader.queue.drain(..));
        assert_eq!(decoded, frames);
        assert_eq!(
            encode(&Frame::Signal(Signal::Term)).unwrap()[5..],
            *br#"{"signal":"TERM"}"#
        );
        assert_eq!(
            encode(&Frame::Exit(Exit::Code(0))).unwrap()[5..],
            *br#"{"code":0}"#
        );
    }

    #[test]
    fn peer_shell_open_is_bounded_and_needs_what_its_kind_needs() {
        let valid = exec(&["printf", ""]);
        valid.validate().unwrap();
        let many: Vec<String> = (0..=MAX_ARGV).map(|n| n.to_string()).collect();
        let shell = |pty| Request {
            kind: Kind::Shell,
            argv: None,
            cwd: None,
            pty,
        };
        for invalid in [
            exec(&[]),
            exec(&[""]),
            exec(&["a\0b"]),
            Request {
                argv: Some(many),
                ..valid.clone()
            },
            Request {
                cwd: Some("relative".into()),
                ..valid.clone()
            },
            Request {
                cwd: Some(format!("/{}", "a".repeat(MAX_CWD_BYTES))),
                ..valid.clone()
            },
            Request {
                pty: Some(PtySize { cols: 80, rows: 24 }),
                ..valid.clone()
            },
            Request {
                argv: None,
                ..valid.clone()
            },
            shell(None),
            shell(Some(PtySize { cols: 0, rows: 24 })),
        ] {
            assert!(invalid.validate().is_err(), "{invalid:?}");
        }
        shell(Some(PtySize { cols: 80, rows: 24 }))
            .validate()
            .unwrap();
        let mut open = valid.open("grant".into());
        open.validate().unwrap();
        open.v = 2;
        assert!(encode(&Frame::Open(open)).is_err());
        // The peer chooses no environment, terminal type or shell.
        for field in ["env", "term", "shell"] {
            let payload =
                format!(r#"{{"v":1,"grant_id":"g","kind":"exec","argv":["true"],"{field}":"x"}}"#);
            assert!(decode(0x01, payload.as_bytes()).is_err(), "{field}");
        }
        // An open frame may carry up to 64 KiB, unlike the terminal stream's 4 KiB.
        let long = exec(&["printf", &"x".repeat(60 * 1024)]).open("g".into());
        assert!(encode(&Frame::Open(long)).is_ok());
        assert!(matches!(
            check_length(0x03, MAX_DATA_PAYLOAD + 1),
            Err(HostProtocolError::FrameTooLarge)
        ));
        assert!(decode(0x0C, &[]).is_err());
        assert!(decode(0x0B, br#"{"signal":"STOP"}"#).is_err());
        assert!(decode(0x07, br#"{"code":0,"signal":"TERM"}"#).is_err());
    }

    #[test]
    fn peer_shell_exit_status_is_what_a_shell_reports() {
        assert_eq!(Exit::Code(0).status(), 0);
        assert_eq!(Exit::Code(127).status(), 127);
        assert_eq!(Exit::Code(-1).status(), 255);
        assert_eq!(Exit::Signal("INT".into()).status(), 130);
        assert_eq!(Exit::Signal("TERM".into()).status(), 143);
        assert_eq!(Exit::Signal("KILL".into()).status(), 137);
        assert_eq!(Exit::Signal("NOPE".into()).status(), 255);
    }
}
