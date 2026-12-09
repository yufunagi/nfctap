//! Plaintext service/system discovery and read/write command codecs.

use crate::error::{CoreError, StatusFlagError};

use super::super::frame::{MAX_MESSAGE_LEN, decode_len_frame, encode_len_frame};
use super::super::types::{
    BlockElement, FileId, PiccId, PiccMode, SearchServiceEntry, ServiceCode, SystemCode,
};
use super::{
    CMD_READ, CMD_REQUEST_RESPONSE, CMD_REQUEST_SERVICE, CMD_REQUEST_SYSTEM_CODE,
    CMD_SEARCH_SERVICE_CODE, CMD_WRITE, RSP_READ, RSP_REQUEST_RESPONSE, RSP_REQUEST_SERVICE,
    RSP_REQUEST_SYSTEM_CODE, RSP_SEARCH_SERVICE_CODE, RSP_WRITE, check_single_rsp_code,
    read_picc_id, verify_picc_id,
};

/// Encodes a `RequestService` command (`0x02`) with little-endian file identifiers.
///
/// # Errors
/// Returns [`CoreError::InvalidParameter`], [`CoreError::FrameTooLarge`], or [`CoreError::BufferTooSmall`].
pub fn encode_request_service(
    picc_id: PiccId,
    files: &[FileId],
    out: &mut [u8],
) -> Result<usize, CoreError> {
    if files.is_empty() || files.len() > 32 {
        return Err(CoreError::InvalidParameter(
            "RequestService requires 1..=32 file identifiers",
        ));
    }
    let msg_len = 1 + 8 + 1 + files.len() * 2;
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
    out[1] = CMD_REQUEST_SERVICE;
    out[2..10].copy_from_slice(picc_id.as_bytes());
    out[10] = files.len() as u8;
    let mut pos = 11;
    for &fid in files {
        let le = fid.to_le_bytes();
        out[pos] = le[0];
        out[pos + 1] = le[1];
        pos += 2;
    }
    Ok(total)
}

/// Decodes a `RequestService` response (`0x03`) into `out_versions`.
///
/// Key versions are decoded as little-endian `u16`; `0xFFFF` (absent) maps to `None`.
///
/// # Errors
/// Returns [`CoreError::InvalidFrameLength`], [`CoreError::UnexpectedResponseCode`],
/// [`CoreError::PiccIdMismatch`], or [`CoreError::BufferTooSmall`].
pub fn decode_request_service_response(
    frame: &[u8],
    expected_picc_id: Option<PiccId>,
    out_versions: &mut [Option<u16>],
) -> Result<usize, CoreError> {
    let msg = decode_len_frame(frame)?;
    check_single_rsp_code(msg, RSP_REQUEST_SERVICE)?;
    if msg.len() < 10 {
        return Err(CoreError::InvalidFrameLength {
            expected: 10,
            actual: msg.len(),
        });
    }
    let picc_id = read_picc_id(&msg[1..9])?;
    verify_picc_id(picc_id, expected_picc_id)?;
    let count = msg[9] as usize;
    let expected_len = 10 + count * 2;
    if msg.len() != expected_len {
        return Err(CoreError::InvalidFrameLength {
            expected: expected_len,
            actual: msg.len(),
        });
    }
    if out_versions.len() < count {
        return Err(CoreError::BufferTooSmall {
            needed: count,
            available: out_versions.len(),
        });
    }
    for (i, slot) in out_versions.iter_mut().take(count).enumerate() {
        let off = 10 + i * 2;
        let ver = u16::from_le_bytes([msg[off], msg[off + 1]]);
        *slot = if ver == 0xFFFF { None } else { Some(ver) };
    }
    Ok(count)
}

/// Encodes a `RequestResponse` command (`0x04`, 10 bytes including leading `LEN`).
///
/// # Errors
/// Returns [`CoreError::BufferTooSmall`] if `out.len() < 10`.
pub fn encode_request_response(picc_id: PiccId, out: &mut [u8]) -> Result<usize, CoreError> {
    let mut msg = [0u8; 9];
    msg[0] = CMD_REQUEST_RESPONSE;
    msg[1..9].copy_from_slice(picc_id.as_bytes());
    encode_len_frame(&msg, out)
}

/// Decodes a `RequestResponse` response (`0x05`) and returns the current [`PiccMode`].
///
/// # Errors
/// Returns [`CoreError::InvalidFrameLength`], [`CoreError::UnexpectedResponseCode`], or
/// [`CoreError::PiccIdMismatch`].
pub fn decode_request_response(
    frame: &[u8],
    expected_picc_id: Option<PiccId>,
) -> Result<PiccMode, CoreError> {
    let msg = decode_len_frame(frame)?;
    check_single_rsp_code(msg, RSP_REQUEST_RESPONSE)?;
    if msg.len() != 10 {
        return Err(CoreError::InvalidFrameLength {
            expected: 10,
            actual: msg.len(),
        });
    }
    let picc_id = read_picc_id(&msg[1..9])?;
    verify_picc_id(picc_id, expected_picc_id)?;
    Ok(PiccMode::from_byte(msg[9]))
}

/// Encodes a plaintext `Read` command (`0x06`).
///
/// # Errors
/// Returns [`CoreError::InvalidParameter`], [`CoreError::FrameTooLarge`], or [`CoreError::BufferTooSmall`].
pub fn encode_read(
    picc_id: PiccId,
    services: &[ServiceCode],
    blocks: &[BlockElement],
    out: &mut [u8],
) -> Result<usize, CoreError> {
    if services.is_empty() || services.len() > 16 {
        return Err(CoreError::InvalidParameter(
            "Read requires 1..=16 service identifiers",
        ));
    }
    if blocks.is_empty() || blocks.len() > 255 {
        return Err(CoreError::InvalidParameter(
            "Read requires 1..=255 block elements",
        ));
    }
    let blist_len: usize = blocks.iter().map(|b| b.encoded_len()).sum();
    let msg_len = 1 + 8 + 1 + services.len() * 2 + 1 + blist_len;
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
    out[1] = CMD_READ;
    out[2..10].copy_from_slice(picc_id.as_bytes());
    out[10] = services.len() as u8;
    let mut pos = 11;
    for &svc in services {
        let le = svc.to_le_bytes();
        out[pos] = le[0];
        out[pos + 1] = le[1];
        pos += 2;
    }
    out[pos] = blocks.len() as u8;
    pos += 1;
    for &elem in blocks {
        if (elem.service_index as usize) >= services.len() {
            return Err(CoreError::InvalidParameter(
                "block element service_index out of range",
            ));
        }
        pos += elem.encode(&mut out[pos..])?;
    }
    Ok(total)
}

/// Decodes a plaintext `Read` response (`0x07`) into `out_blocks`.
///
/// # Errors
/// Returns [`CoreError::StatusFlag`] if the PICC reported an error, or frame/buffer errors.
pub fn decode_read_response(
    frame: &[u8],
    expected_picc_id: Option<PiccId>,
    out_blocks: &mut [[u8; 16]],
) -> Result<usize, CoreError> {
    let msg = decode_len_frame(frame)?;
    check_single_rsp_code(msg, RSP_READ)?;
    if msg.len() < 11 {
        return Err(CoreError::InvalidFrameLength {
            expected: 11,
            actual: msg.len(),
        });
    }
    let picc_id = read_picc_id(&msg[1..9])?;
    verify_picc_id(picc_id, expected_picc_id)?;
    let sf1 = msg[9];
    let sf2 = msg[10];
    if let Some(err) = StatusFlagError::from_flags(sf1, sf2) {
        return Err(CoreError::StatusFlag(err));
    }
    if msg.len() < 12 {
        return Err(CoreError::InvalidFrameLength {
            expected: 12,
            actual: msg.len(),
        });
    }
    let count = msg[11] as usize;
    let expected_len = 12 + count * 16;
    if msg.len() != expected_len {
        return Err(CoreError::InvalidFrameLength {
            expected: expected_len,
            actual: msg.len(),
        });
    }
    if out_blocks.len() < count {
        return Err(CoreError::BufferTooSmall {
            needed: count,
            available: out_blocks.len(),
        });
    }
    for (i, dst) in out_blocks.iter_mut().take(count).enumerate() {
        let off = 12 + i * 16;
        dst.copy_from_slice(&msg[off..off + 16]);
    }
    Ok(count)
}

/// Encodes a plaintext `Write` command (`0x08`).
///
/// # Errors
/// Returns [`CoreError::InvalidParameter`], [`CoreError::FrameTooLarge`], or [`CoreError::BufferTooSmall`].
pub fn encode_write(
    picc_id: PiccId,
    services: &[ServiceCode],
    blocks: &[BlockElement],
    data: &[[u8; 16]],
    out: &mut [u8],
) -> Result<usize, CoreError> {
    if services.is_empty() || services.len() > 16 {
        return Err(CoreError::InvalidParameter(
            "Write requires 1..=16 service identifiers",
        ));
    }
    if blocks.is_empty() || blocks.len() != data.len() {
        return Err(CoreError::InvalidParameter(
            "Write requires non-empty blocks matching data length",
        ));
    }
    let blist_len: usize = blocks.iter().map(|b| b.encoded_len()).sum();
    let msg_len = 1 + 8 + 1 + services.len() * 2 + 1 + blist_len + data.len() * 16;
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
    out[1] = CMD_WRITE;
    out[2..10].copy_from_slice(picc_id.as_bytes());
    out[10] = services.len() as u8;
    let mut pos = 11;
    for &svc in services {
        let le = svc.to_le_bytes();
        out[pos] = le[0];
        out[pos + 1] = le[1];
        pos += 2;
    }
    out[pos] = blocks.len() as u8;
    pos += 1;
    for &elem in blocks {
        if (elem.service_index as usize) >= services.len() {
            return Err(CoreError::InvalidParameter(
                "block element service_index out of range",
            ));
        }
        pos += elem.encode(&mut out[pos..])?;
    }
    for block in data {
        out[pos..pos + 16].copy_from_slice(block);
        pos += 16;
    }
    Ok(total)
}

/// Decodes a plaintext `Write` response (`0x09`).
///
/// # Errors
/// Returns [`CoreError::StatusFlag`] if the PICC reported an error, or frame errors.
pub fn decode_write_response(
    frame: &[u8],
    expected_picc_id: Option<PiccId>,
) -> Result<(), CoreError> {
    let msg = decode_len_frame(frame)?;
    check_single_rsp_code(msg, RSP_WRITE)?;
    if msg.len() != 11 {
        return Err(CoreError::InvalidFrameLength {
            expected: 11,
            actual: msg.len(),
        });
    }
    let picc_id = read_picc_id(&msg[1..9])?;
    verify_picc_id(picc_id, expected_picc_id)?;
    if let Some(err) = StatusFlagError::from_flags(msg[9], msg[10]) {
        return Err(CoreError::StatusFlag(err));
    }
    Ok(())
}

/// Encodes a `Search Service Code` command (`0x0A`, 12 bytes including leading `LEN`).
///
/// # Errors
/// Returns [`CoreError::BufferTooSmall`] if `out.len() < 12`.
pub fn encode_search_service_code(
    picc_id: PiccId,
    index: u16,
    out: &mut [u8],
) -> Result<usize, CoreError> {
    let mut msg = [0u8; 11];
    msg[0] = CMD_SEARCH_SERVICE_CODE;
    msg[1..9].copy_from_slice(picc_id.as_bytes());
    msg[9..11].copy_from_slice(&index.to_le_bytes());
    encode_len_frame(&msg, out)
}

/// Decodes a `Search Service Code` response (`0x0B`).
///
/// Returns `Ok(None)` on end-of-table (`0xFFFF`), `Ok(Some(SearchServiceEntry::Service(_)))`
/// for a 2-byte service entry, or `Ok(Some(SearchServiceEntry::Area { .. }))` for a 4-byte area.
///
/// # Errors
/// Returns [`CoreError::InvalidFrameLength`], [`CoreError::UnexpectedResponseCode`], or
/// [`CoreError::PiccIdMismatch`].
pub fn decode_search_service_code_response(
    frame: &[u8],
    expected_picc_id: Option<PiccId>,
) -> Result<Option<SearchServiceEntry>, CoreError> {
    let msg = decode_len_frame(frame)?;
    check_single_rsp_code(msg, RSP_SEARCH_SERVICE_CODE)?;
    if msg.len() != 11 && msg.len() != 13 {
        return Err(CoreError::InvalidFrameLength {
            expected: 11,
            actual: msg.len(),
        });
    }
    let actual_id = read_picc_id(&msg[1..9])?;
    verify_picc_id(actual_id, expected_picc_id)?;
    if msg.len() == 11 {
        let code = u16::from_le_bytes([msg[9], msg[10]]);
        if code == 0xFFFF {
            Ok(None)
        } else {
            Ok(Some(SearchServiceEntry::Service(ServiceCode(code))))
        }
    } else {
        let area_code = u16::from_le_bytes([msg[9], msg[10]]);
        let end_service_code = u16::from_le_bytes([msg[11], msg[12]]);
        Ok(Some(SearchServiceEntry::Area {
            area_code,
            end_service_code,
        }))
    }
}

/// Encodes a `Request System Code` command (`0x0C`, 10 bytes including leading `LEN`).
///
/// # Errors
/// Returns [`CoreError::BufferTooSmall`] if `out.len() < 10`.
pub fn encode_request_system_code(picc_id: PiccId, out: &mut [u8]) -> Result<usize, CoreError> {
    let mut msg = [0u8; 9];
    msg[0] = CMD_REQUEST_SYSTEM_CODE;
    msg[1..9].copy_from_slice(picc_id.as_bytes());
    encode_len_frame(&msg, out)
}

/// Decodes a `Request System Code` response (`0x0D`) into `out` (big-endian system codes).
///
/// # Errors
/// Returns [`CoreError::InvalidFrameLength`], [`CoreError::UnexpectedResponseCode`],
/// [`CoreError::PiccIdMismatch`], or [`CoreError::BufferTooSmall`].
pub fn decode_request_system_code_response(
    frame: &[u8],
    expected_picc_id: Option<PiccId>,
    out: &mut [SystemCode],
) -> Result<usize, CoreError> {
    let msg = decode_len_frame(frame)?;
    check_single_rsp_code(msg, RSP_REQUEST_SYSTEM_CODE)?;
    if msg.len() < 10 {
        return Err(CoreError::InvalidFrameLength {
            expected: 10,
            actual: msg.len(),
        });
    }
    let actual_id = read_picc_id(&msg[1..9])?;
    verify_picc_id(actual_id, expected_picc_id)?;
    let count = usize::from(msg[9]);
    let expected_len = 10 + count * 2;
    if msg.len() != expected_len {
        return Err(CoreError::InvalidFrameLength {
            expected: expected_len,
            actual: msg.len(),
        });
    }
    if out.len() < count {
        return Err(CoreError::BufferTooSmall {
            needed: count,
            available: out.len(),
        });
    }
    for (i, slot) in out.iter_mut().take(count).enumerate() {
        let base = 10 + i * 2;
        *slot = SystemCode::from_be_bytes([msg[base], msg[base + 1]]);
    }
    Ok(count)
}
