//! JIS X 6319-4:2026 frame format (Section 6.3: leading `LEN` byte and CRC-16/XMODEM).

use crate::error::CoreError;

/// Maximum data field (message) length in bytes (Section 6.3.3: `n <= 254`).
pub const MAX_MESSAGE_LEN: usize = 254;

/// Maximum information field (`LEN` 1B + message up to 254B) length in bytes.
pub const MAX_INFO_FIELD_LEN: usize = 255;

/// Prepends the leading `LEN` byte (`message.len() + 1`) for PC/SC transparent payloads.
///
/// Returns the total number of bytes written (`message.len() + 1`).
///
/// # Errors
/// Returns [`CoreError::FrameTooLarge`] if `message.len() > 254`, or
/// [`CoreError::BufferTooSmall`] if `out` is too short.
pub fn encode_len_frame(message: &[u8], out: &mut [u8]) -> Result<usize, CoreError> {
    if message.len() > MAX_MESSAGE_LEN {
        return Err(CoreError::FrameTooLarge { len: message.len() });
    }
    let total = message.len() + 1;
    if out.len() < total {
        return Err(CoreError::BufferTooSmall {
            needed: total,
            available: out.len(),
        });
    }
    out[0] = total as u8;
    out[1..total].copy_from_slice(message);
    Ok(total)
}

/// Validates a `LEN`-prefixed information field and returns the message payload slice.
///
/// # Errors
/// Returns [`CoreError::InvalidFrameLength`] if `frame` is empty, `LEN == 0`, or truncated.
pub fn decode_len_frame(frame: &[u8]) -> Result<&[u8], CoreError> {
    if frame.is_empty() {
        return Err(CoreError::InvalidFrameLength {
            expected: 1,
            actual: 0,
        });
    }
    let declared = frame[0] as usize;
    if declared == 0 || frame.len() < declared {
        return Err(CoreError::InvalidFrameLength {
            expected: declared.max(1),
            actual: frame.len(),
        });
    }
    Ok(&frame[1..declared])
}

/// Computes JIS X 6319-4:2026 Section 6.3.4 CRC-16 (`X^16 + X^12 + X^5 + 1`, init `0x0000`).
///
/// Computed over the entire information field (`LEN` + message bytes).
pub fn crc16_jis6319(info_field: &[u8]) -> u16 {
    let mut crc: u16 = 0x0000;
    for &byte in info_field {
        crc ^= (byte as u16) << 8;
        for _ in 0..8 {
            if (crc & 0x8000) != 0 {
                crc = (crc << 1) ^ 0x1021;
            } else {
                crc <<= 1;
            }
        }
    }
    crc
}

/// Validates a `LEN`-prefixed information field followed by a 2-byte big-endian CRC-16.
///
/// # Errors
/// Returns [`CoreError::InvalidFrameLength`] if truncated, or [`CoreError::CrcMismatch`]
/// if the checksum does not match.
pub fn decode_len_frame_with_crc(raw: &[u8]) -> Result<&[u8], CoreError> {
    if raw.len() < 3 {
        return Err(CoreError::InvalidFrameLength {
            expected: 3,
            actual: raw.len(),
        });
    }
    let declared = raw[0] as usize;
    if declared == 0 || raw.len() < declared + 2 {
        return Err(CoreError::InvalidFrameLength {
            expected: declared + 2,
            actual: raw.len(),
        });
    }
    let info = &raw[..declared];
    let expected_crc = u16::from_be_bytes([raw[declared], raw[declared + 1]]);
    let actual_crc = crc16_jis6319(info);
    if expected_crc != actual_crc {
        return Err(CoreError::CrcMismatch {
            expected: expected_crc,
            actual: actual_crc,
        });
    }
    Ok(&raw[1..declared])
}
