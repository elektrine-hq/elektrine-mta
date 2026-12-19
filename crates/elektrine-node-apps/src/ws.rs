//! Minimal RFC 6455 WebSocket framing & upgrade helper for `arblarg_node`
//! (`/_arblarg/session` with `arblarg.session.v1` subprotocol and live client
//! room streaming).

use data_encoding::BASE64;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const MAX_WS_FRAME_BYTES: usize = 256 * 1024;
const MAX_WS_FRAGMENT_BYTES: usize = 512 * 1024;

/// Computes RFC 6455 `Sec-WebSocket-Accept = BASE64(SHA-1(key || GUID))`.
pub fn websocket_accept_key(client_key: &str) -> String {
    let mut input = Vec::with_capacity(client_key.len() + WS_GUID.len());
    input.extend_from_slice(client_key.trim().as_bytes());
    input.extend_from_slice(WS_GUID.as_bytes());
    let digest = sha1_digest(&input);
    BASE64.encode(&digest)
}

/// Sends the HTTP 101 Switching Protocols response on `stream`.
pub async fn send_upgrade_response(
    stream: &mut TcpStream,
    client_key: &str,
    subprotocol: Option<&str>,
) -> Result<(), String> {
    let accept = websocket_accept_key(client_key);
    let mut resp = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n"
    );
    if let Some(proto) = subprotocol {
        resp.push_str(&format!("Sec-WebSocket-Protocol: {proto}\r\n"));
    }
    resp.push_str("\r\n");
    stream
        .write_all(resp.as_bytes())
        .await
        .map_err(|e| format!("ws upgrade write failed: {e}"))?;
    stream
        .flush()
        .await
        .map_err(|e| format!("ws upgrade flush failed: {e}"))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WsMessage {
    Text(String),
    Binary(Vec<u8>),
    Ping(Vec<u8>),
    Pong(Vec<u8>),
    Close,
}

/// Cancel-safe buffered RFC 6455 WebSocket frame reader with continuation/fragment
/// reassembly. Safe to drive inside `tokio::select!` because every await reads into
/// the persistent internal buffer without discarding partial frames on cancellation.
pub struct WsReader<R> {
    reader: R,
    buf: Vec<u8>,
    frag_opcode: Option<u8>,
    frag_buf: Vec<u8>,
}

impl<R: AsyncRead + Unpin> WsReader<R> {
    pub fn new(reader: R) -> Self {
        Self {
            reader,
            buf: Vec::with_capacity(4096),
            frag_opcode: None,
            frag_buf: Vec::new(),
        }
    }

    /// Reads the next complete RFC 6455 message (handling interleaved control frames
    /// and fragmented Text/Binary continuation frames). Cancel-safe in `tokio::select!`.
    pub async fn read_message(&mut self) -> Result<WsMessage, String> {
        let mut tmp = [0u8; 4096];
        loop {
            if let Some(msg) = self.try_parse_next_frame()? {
                return Ok(msg);
            }
            let n = self
                .reader
                .read(&mut tmp)
                .await
                .map_err(|e| format!("ws read: {e}"))?;
            if n == 0 {
                return Err("ws eof".to_string());
            }
            self.buf.extend_from_slice(&tmp[..n]);
            if self.buf.len() > MAX_WS_FRAME_BYTES + 64 {
                return Err("ws frame exceeds max bytes".to_string());
            }
        }
    }

    fn try_parse_next_frame(&mut self) -> Result<Option<WsMessage>, String> {
        loop {
            if self.buf.len() < 2 {
                return Ok(None);
            }
            let fin = (self.buf[0] & 0x80) != 0;
            let opcode = self.buf[0] & 0x0f;
            let masked = (self.buf[1] & 0x80) != 0;
            let len_code = (self.buf[1] & 0x7f) as u64;

            let mut offset = 2usize;
            let payload_len = match len_code {
                0..=125 => len_code as usize,
                126 => {
                    if self.buf.len() < 4 {
                        return Ok(None);
                    }
                    offset = 4;
                    u16::from_be_bytes([self.buf[2], self.buf[3]]) as usize
                }
                127 => {
                    if self.buf.len() < 10 {
                        return Ok(None);
                    }
                    offset = 10;
                    let raw_len = u64::from_be_bytes([
                        self.buf[2],
                        self.buf[3],
                        self.buf[4],
                        self.buf[5],
                        self.buf[6],
                        self.buf[7],
                        self.buf[8],
                        self.buf[9],
                    ]);
                    usize::try_from(raw_len)
                        .map_err(|_| "ws frame length overflow".to_string())?
                }
                _ => unreachable!(),
            };

            if payload_len > MAX_WS_FRAME_BYTES {
                return Err("ws frame exceeds max bytes".to_string());
            }
            let mask_len = if masked { 4 } else { 0 };
            let total_len = offset
                .checked_add(mask_len)
                .and_then(|v| v.checked_add(payload_len))
                .ok_or_else(|| "ws frame length overflow".to_string())?;
            if self.buf.len() < total_len {
                return Ok(None);
            }

            let mask_key = if masked {
                let m = [
                    self.buf[offset],
                    self.buf[offset + 1],
                    self.buf[offset + 2],
                    self.buf[offset + 3],
                ];
                offset += 4;
                Some(m)
            } else {
                None
            };

            let mut payload = self.buf[offset..total_len].to_vec();
            self.buf.drain(..total_len);
            if let Some(mask) = mask_key {
                for (i, b) in payload.iter_mut().enumerate() {
                    *b ^= mask[i & 3];
                }
            }

            // Control frames (0x8..=0xF) may be interleaved between fragments and MUST have FIN=1.
            if opcode >= 0x8 {
                if !fin || payload.len() > 125 {
                    return Err("invalid ws control frame".to_string());
                }
                return match opcode {
                    0x8 => Ok(Some(WsMessage::Close)),
                    0x9 => Ok(Some(WsMessage::Ping(payload))),
                    0xA => Ok(Some(WsMessage::Pong(payload))),
                    _ => Err(format!("unsupported ws control opcode {opcode}")),
                };
            }

            match opcode {
                0x1 | 0x2 => {
                    if self.frag_opcode.is_some() {
                        return Err("unexpected new data frame before continuation finished".to_string());
                    }
                    if fin {
                        return Self::finish_data_frame(opcode, payload).map(Some);
                    }
                    if payload.len() > MAX_WS_FRAGMENT_BYTES {
                        return Err("ws fragmented message exceeds max bytes".to_string());
                    }
                    self.frag_opcode = Some(opcode);
                    self.frag_buf = payload;
                }
                0x0 => {
                    let Some(orig_op) = self.frag_opcode else {
                        return Err("unexpected ws continuation frame".to_string());
                    };
                    if self.frag_buf.len().saturating_add(payload.len()) > MAX_WS_FRAGMENT_BYTES {
                        return Err("ws fragmented message exceeds max bytes".to_string());
                    }
                    self.frag_buf.extend_from_slice(&payload);
                    if fin {
                        self.frag_opcode = None;
                        let full = std::mem::take(&mut self.frag_buf);
                        return Self::finish_data_frame(orig_op, full).map(Some);
                    }
                }
                _ => return Err(format!("unsupported ws data opcode {opcode}")),
            }
        }
    }

    fn finish_data_frame(opcode: u8, payload: Vec<u8>) -> Result<WsMessage, String> {
        match opcode {
            0x1 => Ok(WsMessage::Text(
                String::from_utf8(payload).map_err(|_| "invalid utf8 ws frame".to_string())?,
            )),
            0x2 => Ok(WsMessage::Binary(payload)),
            _ => Err(format!("unsupported ws data opcode {opcode}")),
        }
    }
}

pub async fn read_ws_frame(stream: &mut TcpStream) -> Result<WsMessage, String> {
    let mut reader = WsReader::new(stream);
    reader.read_message().await
}

pub async fn write_ws_frame_to<W: AsyncWrite + Unpin>(
    writer: &mut W,
    opcode: u8,
    payload: &[u8],
) -> Result<(), String> {
    let mut head = Vec::with_capacity(10);
    head.push(0x80 | (opcode & 0x0f));
    let len = payload.len();
    if len < 126 {
        head.push(len as u8);
    } else if len <= u16::MAX as usize {
        head.push(126);
        head.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        head.push(127);
        head.extend_from_slice(&(len as u64).to_be_bytes());
    }
    writer
        .write_all(&head)
        .await
        .map_err(|e| format!("ws write head: {e}"))?;
    if !payload.is_empty() {
        writer
            .write_all(payload)
            .await
            .map_err(|e| format!("ws write payload: {e}"))?;
    }
    writer
        .flush()
        .await
        .map_err(|e| format!("ws flush: {e}"))
}

pub async fn write_ws_frame(stream: &mut TcpStream, opcode: u8, payload: &[u8]) -> Result<(), String> {
    write_ws_frame_to(stream, opcode, payload).await
}

pub async fn write_ws_text_to<W: AsyncWrite + Unpin>(writer: &mut W, text: &str) -> Result<(), String> {
    write_ws_frame_to(writer, 0x1, text.as_bytes()).await
}

pub async fn write_ws_text(stream: &mut TcpStream, text: &str) -> Result<(), String> {
    write_ws_frame_to(stream, 0x1, text.as_bytes()).await
}

pub async fn write_ws_binary_to<W: AsyncWrite + Unpin>(
    writer: &mut W,
    payload: &[u8],
) -> Result<(), String> {
    write_ws_frame_to(writer, 0x2, payload).await
}

pub async fn write_ws_ping_to<W: AsyncWrite + Unpin>(
    writer: &mut W,
    payload: &[u8],
) -> Result<(), String> {
    write_ws_frame_to(writer, 0x9, payload).await
}

pub async fn write_ws_pong_to<W: AsyncWrite + Unpin>(
    writer: &mut W,
    payload: &[u8],
) -> Result<(), String> {
    write_ws_frame_to(writer, 0xA, payload).await
}

pub async fn write_ws_close_to<W: AsyncWrite + Unpin>(writer: &mut W) -> Result<(), String> {
    write_ws_frame_to(writer, 0x8, &[]).await
}

/// Pure FIPS 180-4 SHA-1 used exclusively for RFC 6455 `Sec-WebSocket-Accept`.
fn sha1_digest(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];
    let bit_len = (data.len() as u64) * 8;
    let mut msg = data.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.as_chunks::<64>().0 {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = h;
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A827999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDCu32),
                _ => (b ^ c ^ d, 0xCA62C1D6u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }

    let mut out = [0u8; 20];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc6455_test_vector_accept_key_matches_spec() {
        // Normative RFC 6455 Section 1.3 vector
        assert_eq!(
            websocket_accept_key("dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
    }

    #[tokio::test]
    async fn ws_reader_reassembles_fragmented_frames_with_interleaved_pong_and_binary() {
        let mut wire = Vec::new();
        // Fragment 1: FIN=0, opcode=0x1 (Text), payload "hel"
        wire.extend_from_slice(&[0x01, 0x03, b'h', b'e', b'l']);
        // Interleaved control frame: FIN=1, opcode=0xA (Pong), payload "ok"
        wire.extend_from_slice(&[0x8A, 0x02, b'o', b'k']);
        // Fragment 2: FIN=1, opcode=0x0 (Continuation), payload "lo"
        wire.extend_from_slice(&[0x80, 0x02, b'l', b'o']);
        // Binary frame: FIN=1, opcode=0x2, payload [1, 2, 3]
        wire.extend_from_slice(&[0x82, 0x03, 1, 2, 3]);

        let mut reader = WsReader::new(std::io::Cursor::new(wire));
        assert_eq!(reader.read_message().await.unwrap(), WsMessage::Pong(b"ok".to_vec()));
        assert_eq!(reader.read_message().await.unwrap(), WsMessage::Text("hello".to_string()));
        assert_eq!(reader.read_message().await.unwrap(), WsMessage::Binary(vec![1, 2, 3]));
    }
}
