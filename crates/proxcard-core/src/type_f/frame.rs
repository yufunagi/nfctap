//! JIS X 6319-4:2026 フレーム形式（6.3: LEN フィールドおよび CRC-16/XMODEM）。

use crate::error::CoreError;

/// データフィールド（メッセージ部）の最大バイト数（6.3.3: `n <= 254`）。
pub const MAX_MESSAGE_LEN: usize = 254;

/// 情報フィールド（LEN 1B + メッセージ最大 254B）の最大バイト数。
pub const MAX_INFO_FIELD_LEN: usize = 255;

/// PC/SC 透過ペイロード向けにメッセージ先頭へ `LEN` (`n + 1`) を自動付与して書き込む。
///
/// 戻り値は書き込んだ総バイト数（`message.len() + 1`）。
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

/// 先頭 `LEN` 付き情報フィールドを検証し、データフィールド（メッセージ部）のスライスを返す。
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

/// JIS X 6319-4:2026 6.3.4 準拠の CRC-16（$X^{16} + X^{12} + X^5 + 1$, 初期値 `0x0000`）。
///
/// 情報フィールド（`LEN` + データフィールド）の全バイトから算出する。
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

/// 情報フィールド + 2 バイト CRC（ビッグエンディアン）の検証を行い、メッセージ部を返す。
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
