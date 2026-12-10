//! Annex G TNE (Timed Nonce Exchange) proximity verification command codecs.

use crate::error::{CoreError, StatusFlagError};

use super::super::frame::{decode_len_frame, encode_len_frame};
use super::super::types::{PiccId, TneActivation, TneCapability};
use super::{
    CMD_EXTENDED_PREFIX, RSP_EXTENDED_PREFIX, SUB_TNE_ACTIVATION, SUB_TNE_CAPABILITY,
    SUB_TNE_NONCE_EXCHANGE, SUB_TNE_TIMING_EXCHANGE, check_two_byte_rsp_code, read_picc_id,
    verify_picc_id,
};

/// Encodes a `TNE_Capability` command (`0xD610`).
///
/// # Errors
/// Returns [`CoreError::BufferTooSmall`] if `out.len() < 11`.
pub fn encode_tne_capability(picc_id: PiccId, out: &mut [u8]) -> Result<usize, CoreError> {
    let mut msg = [0u8; 10];
    msg[0] = CMD_EXTENDED_PREFIX;
    msg[1] = SUB_TNE_CAPABILITY;
    msg[2..10].copy_from_slice(picc_id.as_bytes());
    encode_len_frame(&msg, out)
}

/// Decodes a `TNE_Capability` response (`0xD711`).
///
/// # Errors
/// Returns [`CoreError::InvalidFrameLength`], [`CoreError::UnexpectedResponseCode`],
/// [`CoreError::PiccIdMismatch`], or [`CoreError::StatusFlag`].
pub fn decode_tne_capability_response(
    frame: &[u8],
    expected_picc_id: Option<PiccId>,
) -> Result<TneCapability, CoreError> {
    let msg = decode_len_frame(frame)?;
    check_two_byte_rsp_code(msg, [RSP_EXTENDED_PREFIX, SUB_TNE_CAPABILITY + 1])?;
    if msg.len() < 12 {
        return Err(CoreError::InvalidFrameLength {
            expected: 12,
            actual: msg.len(),
        });
    }
    let picc_id = read_picc_id(&msg[2..10])?;
    verify_picc_id(picc_id, expected_picc_id)?;
    if let Some(err) = StatusFlagError::from_flags(msg[10], msg[11]) {
        return Err(CoreError::StatusFlag(err));
    }
    if msg.len() != 13 {
        return Err(CoreError::InvalidFrameLength {
            expected: 13,
            actual: msg.len(),
        });
    }
    Ok(TneCapability::from_byte(msg[12]))
}

/// Encodes a `TNE_Activation` command (`0xD612`).
///
/// # Errors
/// Returns [`CoreError::BufferTooSmall`] if `out.len() < 11`.
pub fn encode_tne_activation(picc_id: PiccId, out: &mut [u8]) -> Result<usize, CoreError> {
    let mut msg = [0u8; 10];
    msg[0] = CMD_EXTENDED_PREFIX;
    msg[1] = SUB_TNE_ACTIVATION;
    msg[2..10].copy_from_slice(picc_id.as_bytes());
    encode_len_frame(&msg, out)
}

/// Decodes a `TNE_Activation` response (`0xD713`).
///
/// # Errors
/// Returns [`CoreError::InvalidFrameLength`], [`CoreError::UnexpectedResponseCode`],
/// [`CoreError::PiccIdMismatch`], or [`CoreError::StatusFlag`].
pub fn decode_tne_activation_response(
    frame: &[u8],
    expected_picc_id: Option<PiccId>,
) -> Result<TneActivation, CoreError> {
    let msg = decode_len_frame(frame)?;
    check_two_byte_rsp_code(msg, [RSP_EXTENDED_PREFIX, SUB_TNE_ACTIVATION + 1])?;
    if msg.len() < 12 {
        return Err(CoreError::InvalidFrameLength {
            expected: 12,
            actual: msg.len(),
        });
    }
    let picc_id = read_picc_id(&msg[2..10])?;
    verify_picc_id(picc_id, expected_picc_id)?;
    if let Some(err) = StatusFlagError::from_flags(msg[10], msg[11]) {
        return Err(CoreError::StatusFlag(err));
    }
    if msg.len() != 13 {
        return Err(CoreError::InvalidFrameLength {
            expected: 13,
            actual: msg.len(),
        });
    }
    Ok(TneActivation::from_byte(msg[12]))
}

/// Encodes a `TNE_NonceExchange` command (`0xD614`).
///
/// # Errors
/// Returns [`CoreError::BufferTooSmall`] if `out.len() < 15`.
pub fn encode_tne_nonce_exchange(
    picc_id: PiccId,
    pcd_nonce: [u8; 4],
    out: &mut [u8],
) -> Result<usize, CoreError> {
    let mut msg = [0u8; 14];
    msg[0] = CMD_EXTENDED_PREFIX;
    msg[1] = SUB_TNE_NONCE_EXCHANGE;
    msg[2..10].copy_from_slice(picc_id.as_bytes());
    msg[10..14].copy_from_slice(&pcd_nonce);
    encode_len_frame(&msg, out)
}

/// Decodes a `TNE_NonceExchange` response (`0xD715`), returning the 4-byte PICC nonce.
///
/// # Errors
/// Returns [`CoreError::InvalidFrameLength`], [`CoreError::UnexpectedResponseCode`],
/// [`CoreError::PiccIdMismatch`], or [`CoreError::StatusFlag`].
pub fn decode_tne_nonce_exchange_response(
    frame: &[u8],
    expected_picc_id: Option<PiccId>,
) -> Result<[u8; 4], CoreError> {
    let msg = decode_len_frame(frame)?;
    check_two_byte_rsp_code(msg, [RSP_EXTENDED_PREFIX, SUB_TNE_NONCE_EXCHANGE + 1])?;
    if msg.len() < 12 {
        return Err(CoreError::InvalidFrameLength {
            expected: 12,
            actual: msg.len(),
        });
    }
    let picc_id = read_picc_id(&msg[2..10])?;
    verify_picc_id(picc_id, expected_picc_id)?;
    if let Some(err) = StatusFlagError::from_flags(msg[10], msg[11]) {
        return Err(CoreError::StatusFlag(err));
    }
    if msg.len() != 16 {
        return Err(CoreError::InvalidFrameLength {
            expected: 16,
            actual: msg.len(),
        });
    }
    Ok([msg[12], msg[13], msg[14], msg[15]])
}

/// Encodes a `TNE_TimingExchange` command (`0xD616`, PCD response time in µs little-endian).
///
/// # Errors
/// Returns [`CoreError::BufferTooSmall`] if `out.len() < 13`.
pub fn encode_tne_timing_exchange(
    picc_id: PiccId,
    pcd_response_time_us: u16,
    out: &mut [u8],
) -> Result<usize, CoreError> {
    let le = pcd_response_time_us.to_le_bytes();
    let mut msg = [0u8; 12];
    msg[0] = CMD_EXTENDED_PREFIX;
    msg[1] = SUB_TNE_TIMING_EXCHANGE;
    msg[2..10].copy_from_slice(picc_id.as_bytes());
    msg[10] = le[0];
    msg[11] = le[1];
    encode_len_frame(&msg, out)
}

/// Decodes a `TNE_TimingExchange` response (`0xD717`), returning the PICC response time (µs LE).
///
/// # Errors
/// Returns [`CoreError::InvalidFrameLength`], [`CoreError::UnexpectedResponseCode`],
/// [`CoreError::PiccIdMismatch`], or [`CoreError::StatusFlag`].
pub fn decode_tne_timing_exchange_response(
    frame: &[u8],
    expected_picc_id: Option<PiccId>,
) -> Result<u16, CoreError> {
    let msg = decode_len_frame(frame)?;
    check_two_byte_rsp_code(msg, [RSP_EXTENDED_PREFIX, SUB_TNE_TIMING_EXCHANGE + 1])?;
    if msg.len() < 12 {
        return Err(CoreError::InvalidFrameLength {
            expected: 12,
            actual: msg.len(),
        });
    }
    let picc_id = read_picc_id(&msg[2..10])?;
    verify_picc_id(picc_id, expected_picc_id)?;
    if let Some(err) = StatusFlagError::from_flags(msg[10], msg[11]) {
        return Err(CoreError::StatusFlag(err));
    }
    if msg.len() != 14 {
        return Err(CoreError::InvalidFrameLength {
            expected: 14,
            actual: msg.len(),
        });
    }
    Ok(u16::from_le_bytes([msg[12], msg[13]]))
}
