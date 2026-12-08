//! Chunked stream codec for carrying length-prefixed harness frames inside
//! toolhost protocol v3 `Harness { data_b64: Chunk }` relay envelopes.
//!
//! A single harness frame can be up to [`MAX_FRAME_BYTES`] (8 MiB), whereas
//! each toolhost relay `Chunk` carries at most [`MAX_CHUNK_BYTES`] (64 KiB).
//! [`encode_harness_frame_chunks`] encodes `[u32 BE length][UTF-8 JSON]` with
//! [`encode_frame`] and slices the resulting byte stream into `<= 64 KiB`
//! [`Chunk`]s. [`HarnessFrameDecoder`] reassembles incoming [`Chunk`]s across
//! arbitrary boundaries, enforcing zero-length and [`MAX_FRAME_BYTES`] limits
//! BEFORE allocating past the cap and poisoning itself fail-closed on any
//! protocol error.

use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::{
    Chunk, FRAME_HEADER_BYTES, FrameError, MAX_CHUNK_BYTES, body_len, decode_frame, encode_frame,
};

/// Encode `frame` as `[u32 BE len][UTF-8 JSON]` (enforcing [`crate::MAX_FRAME_BYTES`])
/// and slice it into `<= MAX_CHUNK_BYTES` [`Chunk`]s suitable for toolhost
/// `Harness` relay frames.
pub fn encode_harness_frame_chunks<T: Serialize>(frame: &T) -> Result<Vec<Chunk>, FrameError> {
    let encoded = encode_frame(frame)?;
    let mut chunks = Vec::with_capacity(encoded.len().div_ceil(MAX_CHUNK_BYTES));
    for slice in encoded.chunks(MAX_CHUNK_BYTES) {
        let chunk = Chunk::new(slice.to_vec())
            .expect("each slice is bounded by MAX_CHUNK_BYTES and fits a Chunk");
        chunks.push(chunk);
    }
    Ok(chunks)
}

#[derive(Debug)]
enum DecoderState {
    Header {
        buf: [u8; FRAME_HEADER_BYTES],
        filled: usize,
    },
    Body {
        expected: usize,
        buf: Vec<u8>,
    },
    Poisoned,
}

/// Incremental reassembler for length-prefixed JSON harness frames delivered
/// across arbitrary [`Chunk`] boundaries.
///
/// Enforces zero-length and [`crate::MAX_FRAME_BYTES`] limits immediately when
/// a 4-byte header completes, BEFORE allocating for an oversize body. Any
/// error permanently poisons the decoder so subsequent chunks cannot silently
/// resynchronize on misaligned bytes.
#[derive(Debug)]
pub struct HarnessFrameDecoder {
    state: DecoderState,
}

impl Default for HarnessFrameDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl HarnessFrameDecoder {
    /// Create a fresh decoder aligned at the start of a frame header.
    pub const fn new() -> Self {
        Self {
            state: DecoderState::Header {
                buf: [0_u8; FRAME_HEADER_BYTES],
                filled: 0,
            },
        }
    }

    /// True if bytes are currently buffered for an incomplete frame header or
    /// body.
    pub const fn has_partial(&self) -> bool {
        match &self.state {
            DecoderState::Header { filled, .. } => *filled > 0,
            DecoderState::Body { .. } => true,
            DecoderState::Poisoned => false,
        }
    }

    /// True if a prior protocol error permanently poisoned this decoder.
    pub const fn is_poisoned(&self) -> bool {
        matches!(self.state, DecoderState::Poisoned)
    }

    /// Verify clean end-of-stream: refuses if poisoned or if bytes remain from
    /// a truncated frame header or body.
    pub fn finish(&self) -> Result<(), FrameError> {
        match &self.state {
            DecoderState::Header { filled: 0, .. } => Ok(()),
            DecoderState::Header { filled, .. } => Err(FrameError::Malformed(format!(
                "harness stream ended inside a frame header ({filled}/{FRAME_HEADER_BYTES} bytes)"
            ))),
            DecoderState::Body { expected, buf } => Err(FrameError::Malformed(format!(
                "harness stream ended inside a frame body ({}/{expected} bytes)",
                buf.len()
            ))),
            DecoderState::Poisoned => Err(FrameError::Malformed(
                "harness stream decoder is poisoned after a prior protocol error".to_owned(),
            )),
        }
    }

    /// Feed one toolhost relay [`Chunk`] and decode every complete frame it
    /// finishes, in arrival order.
    pub fn push_chunk<T: DeserializeOwned>(&mut self, chunk: &Chunk) -> Result<Vec<T>, FrameError> {
        self.push_bytes(chunk.as_bytes())
    }

    /// Feed raw stream bytes and decode every complete frame they finish, in
    /// arrival order.
    pub fn push_bytes<T: DeserializeOwned>(&mut self, bytes: &[u8]) -> Result<Vec<T>, FrameError> {
        if matches!(self.state, DecoderState::Poisoned) {
            return Err(FrameError::Malformed(
                "harness stream decoder is poisoned after a prior protocol error".to_owned(),
            ));
        }

        let mut frames = Vec::new();
        let mut offset = 0;
        while offset < bytes.len() {
            match &mut self.state {
                DecoderState::Header { buf, filled } => {
                    let take = (FRAME_HEADER_BYTES - *filled).min(bytes.len() - offset);
                    buf[*filled..*filled + take].copy_from_slice(&bytes[offset..offset + take]);
                    *filled += take;
                    offset += take;
                    if *filled == FRAME_HEADER_BYTES {
                        let header = *buf;
                        match body_len(header) {
                            Ok(expected) => {
                                // Cap initial pre-allocation to one chunk so a
                                // peer declaring an 8 MiB frame without sending
                                // body bytes cannot spike memory on header alone;
                                // total buffered bytes never exceed `expected <= MAX_FRAME_BYTES`.
                                self.state = DecoderState::Body {
                                    expected,
                                    buf: Vec::with_capacity(expected.min(MAX_CHUNK_BYTES)),
                                };
                            }
                            Err(error) => {
                                self.state = DecoderState::Poisoned;
                                return Err(error);
                            }
                        }
                    }
                }
                DecoderState::Body { expected, buf } => {
                    let remaining = *expected - buf.len();
                    let take = remaining.min(bytes.len() - offset);
                    buf.extend_from_slice(&bytes[offset..offset + take]);
                    offset += take;
                    if buf.len() == *expected {
                        let body = std::mem::take(buf);
                        self.state = DecoderState::Header {
                            buf: [0_u8; FRAME_HEADER_BYTES],
                            filled: 0,
                        };
                        match decode_frame::<T>(&body) {
                            Ok(frame) => frames.push(frame),
                            Err(error) => {
                                self.state = DecoderState::Poisoned;
                                return Err(error);
                            }
                        }
                    }
                }
                DecoderState::Poisoned => unreachable!("checked before entering loop"),
            }
        }
        Ok(frames)
    }
}
