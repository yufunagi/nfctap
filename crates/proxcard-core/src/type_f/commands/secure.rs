//! Mutual authentication and encrypted read/write command codecs.

use crate::error::{CoreError, StatusFlagError};

use super::super::frame::{MAX_MESSAGE_LEN, decode_len_frame};
use super::super::types::{BlockElement, PiccId};
use super::{check_single_rsp_code, read_picc_id, verify_picc_id};

/// Encodes `Authentication1` (`0x10`) or `NewAuthentication1` (`0x40` + descriptor).
///
/// # Errors
/// Returns [`CoreError::FrameTooLarge`] or [`CoreError::BufferTooSmall`].
pub fn encode_authentication1(
    cmd_code: u8,
    picc_id: PiccId,
    auth_descriptor: Option<u8>,
    params: &[u8],
    out: &mut [u8],
) -> Result<usize, CoreError> {
    let desc_len = usize::from(auth_descriptor.is_some());
    let msg_len = 1 + 8 + desc_len + params.len();
    if msg_len > MAX_MESSAGE_LEN {
        return Err(CoreError::FrameTooLarge { len: msg_len });
    }
    let total = msg_len + 1;
    if out.len() < total {
        return Err(CoreError::BufferTooSmall {
            needed: total,
            available: out.len(),
        });
    }
    out[0] = total as u8;
    out[1] = cmd_code;
    out[2..10].copy_from_slice(picc_id.as_bytes());
    let mut pos = 10;
    if let Some(desc) = auth_descriptor {
        out[pos] = desc;
        pos += 1;
    }
    out[pos..total].copy_from_slice(params);
    Ok(total)
}

/// Decodes an `Authentication1` (`0x11`) or `NewAuthentication1` (`0x41`) response.
///
/// # Errors
/// Returns [`CoreError::InvalidFrameLength`], [`CoreError::UnexpectedResponseCode`], or
/// [`CoreError::PiccIdMismatch`].
pub fn decode_authentication1_response(
    frame: &[u8],
    expected_rsp_code: u8,
    expected_picc_id: Option<PiccId>,
) -> Result<&[u8], CoreError> {
    let msg = decode_len_frame(frame)?;
    check_single_rsp_code(msg, expected_rsp_code)?;
    if msg.len() < 9 {
        return Err(CoreError::InvalidFrameLength {
            expected: 9,
            actual: msg.len(),
        });
    }
    let picc_id = read_picc_id(&msg[1..9])?;
    verify_picc_id(picc_id, expected_picc_id)?;
    Ok(&msg[9..])
}

/// Encodes `Authentication2` (`0x12`) or `NewAuthentication2` (`0x42`).
///
/// # Errors
/// Returns [`CoreError::FrameTooLarge`] or [`CoreError::BufferTooSmall`].
pub fn encode_authentication2(
    cmd_code: u8,
    picc_id: PiccId,
    params: &[u8],
    out: &mut [u8],
) -> Result<usize, CoreError> {
    let msg_len = 1 + 8 + params.len();
    if msg_len > MAX_MESSAGE_LEN {
        return Err(CoreError::FrameTooLarge { len: msg_len });
    }
    let total = msg_len + 1;
    if out.len() < total {
        return Err(CoreError::BufferTooSmall {
            needed: total,
            available: out.len(),
        });
    }
    out[0] = total as u8;
    out[1] = cmd_code;
    out[2..10].copy_from_slice(picc_id.as_bytes());
    out[10..total].copy_from_slice(params);
    Ok(total)
}

/// Decodes an `Authentication2` (`0x13`) or `NewAuthentication2` (`0x43`) response,
/// returning the encrypted parameter payload (no PICC identifier per Section 10.7/10.13).
///
/// # Errors
/// Returns [`CoreError::InvalidFrameLength`] or [`CoreError::UnexpectedResponseCode`].
pub fn decode_authentication2_response(
    frame: &[u8],
    expected_rsp_code: u8,
) -> Result<&[u8], CoreError> {
    let msg = decode_len_frame(frame)?;
    check_single_rsp_code(msg, expected_rsp_code)?;
    Ok(&msg[1..])
}

/// Encodes plaintext parameters (`block_count || block_list`) for `SecureRead` / `NewSecureRead`.
///
/// Per Sections 10.8 / 10.14, neither PICC identifier nor service code list is included.
///
/// # Errors
/// Returns [`CoreError::InvalidParameter`] or [`CoreError::BufferTooSmall`].
pub fn encode_secure_read_plaintext(
    blocks: &[BlockElement],
    out: &mut [u8],
) -> Result<usize, CoreError> {
    if blocks.is_empty() || blocks.len() > 255 {
        return Err(CoreError::InvalidParameter(
            "SecureRead requires 1..=255 block elements",
        ));
    }
    let blist_len: usize = blocks.iter().map(|b| b.encoded_len()).sum();
    let needed = 1 + blist_len;
    if out.len() < needed {
        return Err(CoreError::BufferTooSmall {
            needed,
            available: out.len(),
        });
    }
    out[0] = blocks.len() as u8;
    let mut pos = 1;
    for &elem in blocks {
        pos += elem.encode(&mut out[pos..])?;
    }
    Ok(pos)
}

/// Decodes decrypted `SecureRead` / `NewSecureRead` response parameters
/// (`SF1 || SF2 || block_count || block_data...`) into `out_blocks`.
///
/// # Errors
/// Returns [`CoreError::StatusFlag`], [`CoreError::InvalidFrameLength`], or [`CoreError::BufferTooSmall`].
pub fn decode_secure_read_plaintext(
    plaintext: &[u8],
    out_blocks: &mut [[u8; 16]],
) -> Result<usize, CoreError> {
    if plaintext.len() < 2 {
        return Err(CoreError::InvalidFrameLength {
            expected: 2,
            actual: plaintext.len(),
        });
    }
    if let Some(err) = StatusFlagError::from_flags(plaintext[0], plaintext[1]) {
        return Err(CoreError::StatusFlag(err));
    }
    if plaintext.len() < 3 {
        return Err(CoreError::InvalidFrameLength {
            expected: 3,
            actual: plaintext.len(),
        });
    }
    let count = plaintext[2] as usize;
    let expected_len = 3 + count * 16;
    if plaintext.len() != expected_len {
        return Err(CoreError::InvalidFrameLength {
            expected: expected_len,
            actual: plaintext.len(),
        });
    }
    if out_blocks.len() < count {
        return Err(CoreError::BufferTooSmall {
            needed: count,
            available: out_blocks.len(),
        });
    }
    for (i, dst) in out_blocks.iter_mut().take(count).enumerate() {
        let off = 3 + i * 16;
        dst.copy_from_slice(&plaintext[off..off + 16]);
    }
    Ok(count)
}

/// Encodes plaintext parameters (`block_count || block_list || block_data...`) for
/// `SecureWrite` / `NewSecureWrite`.
///
/// Per Sections 10.9 / 10.15, neither PICC identifier nor service code list is included.
///
/// # Errors
/// Returns [`CoreError::InvalidParameter`] or [`CoreError::BufferTooSmall`].
pub fn encode_secure_write_plaintext(
    blocks: &[BlockElement],
    data: &[[u8; 16]],
    out: &mut [u8],
) -> Result<usize, CoreError> {
    if blocks.is_empty() || blocks.len() > 255 || blocks.len() != data.len() {
        return Err(CoreError::InvalidParameter(
            "SecureWrite requires 1..=255 blocks matching data length",
        ));
    }
    let blist_len: usize = blocks.iter().map(|b| b.encoded_len()).sum();
    let needed = 1 + blist_len + data.len() * 16;
    if out.len() < needed {
        return Err(CoreError::BufferTooSmall {
            needed,
            available: out.len(),
        });
    }
    out[0] = blocks.len() as u8;
    let mut pos = 1;
    for &elem in blocks {
        pos += elem.encode(&mut out[pos..])?;
    }
    for block in data {
        out[pos..pos + 16].copy_from_slice(block);
        pos += 16;
    }
    Ok(pos)
}

/// Decodes decrypted `SecureWrite` / `NewSecureWrite` response parameters (`SF1 || SF2`).
///
/// # Errors
/// Returns [`CoreError::InvalidFrameLength`] or [`CoreError::StatusFlag`].
pub fn decode_secure_write_plaintext(plaintext: &[u8]) -> Result<(), CoreError> {
    if plaintext.len() < 2 {
        return Err(CoreError::InvalidFrameLength {
            expected: 2,
            actual: plaintext.len(),
        });
    }
    if let Some(err) = StatusFlagError::from_flags(plaintext[0], plaintext[1]) {
        return Err(CoreError::StatusFlag(err));
    }
    Ok(())
}

/// Encodes a secure command frame (`LEN || cmd_code || encrypted_params`).
///
/// # Errors
/// Returns [`CoreError::FrameTooLarge`] or [`CoreError::BufferTooSmall`].
pub fn encode_secure_command_frame(
    cmd_code: u8,
    encrypted_params: &[u8],
    out: &mut [u8],
) -> Result<usize, CoreError> {
    let msg_len = 1 + encrypted_params.len();
    if msg_len > MAX_MESSAGE_LEN {
        return Err(CoreError::FrameTooLarge { len: msg_len });
    }
    let total = msg_len + 1;
    if out.len() < total {
        return Err(CoreError::BufferTooSmall {
            needed: total,
            available: out.len(),
        });
    }
    out[0] = total as u8;
    out[1] = cmd_code;
    out[2..total].copy_from_slice(encrypted_params);
    Ok(total)
}

/// Decodes a secure response frame (`0x15`/`0x17`/`0x45`/`0x47`), returning the ciphertext slice.
///
/// # Errors
/// Returns [`CoreError::InvalidFrameLength`] or [`CoreError::UnexpectedResponseCode`].
pub fn decode_secure_response_frame(
    frame: &[u8],
    expected_rsp_code: u8,
) -> Result<&[u8], CoreError> {
    let msg = decode_len_frame(frame)?;
    check_single_rsp_code(msg, expected_rsp_code)?;
    Ok(&msg[1..])
}
