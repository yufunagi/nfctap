//! `#![no_std]` slice-based encoders and decoders for all JIS X 6319-4:2026 commands.
//!
//! All encoders prepend the leading `LEN` byte (`message_len + 1`) for PC/SC transparent
//! payloads, and all decoders validate `LEN`, response code, and optional PICC identifier.

pub mod poll;
pub mod read_write;
pub mod secure;
pub mod tne;

pub use poll::{
    decode_attr_response, decode_hlt_response, decode_req_response, decode_wup_response,
    encode_attr, encode_hlt, encode_req, encode_wup,
};
pub use read_write::{
    decode_read_response, decode_request_response, decode_request_service_response,
    decode_request_system_code_response, decode_search_service_code_response,
    decode_write_response, encode_read, encode_request_response, encode_request_service,
    encode_request_system_code, encode_search_service_code, encode_write,
};
pub use secure::{
    decode_authentication1_response, decode_authentication2_response, decode_secure_read_plaintext,
    decode_secure_response_frame, decode_secure_write_plaintext, encode_authentication1,
    encode_authentication2, encode_secure_command_frame, encode_secure_read_plaintext,
    encode_secure_write_plaintext,
};
pub use tne::{
    decode_tne_activation_response, decode_tne_capability_response,
    decode_tne_nonce_exchange_response, decode_tne_timing_exchange_response, encode_tne_activation,
    encode_tne_capability, encode_tne_nonce_exchange, encode_tne_timing_exchange,
};

use crate::error::CoreError;

use super::frame::{MAX_MESSAGE_LEN, decode_len_frame};
use super::types::PiccId;

// Command / response code constants (JIS X 6319-4:2026 Table 10)
pub const CMD_REQ: u8 = 0x00;
pub const RSP_REQ: u8 = 0x01;
pub const CMD_REQUEST_SERVICE: u8 = 0x02;
pub const RSP_REQUEST_SERVICE: u8 = 0x03;
pub const CMD_REQUEST_RESPONSE: u8 = 0x04;
pub const RSP_REQUEST_RESPONSE: u8 = 0x05;
pub const CMD_READ: u8 = 0x06;
pub const RSP_READ: u8 = 0x07;
pub const CMD_WRITE: u8 = 0x08;
pub const RSP_WRITE: u8 = 0x09;
pub const CMD_SEARCH_SERVICE_CODE: u8 = 0x0A;
pub const RSP_SEARCH_SERVICE_CODE: u8 = 0x0B;
pub const CMD_REQUEST_SYSTEM_CODE: u8 = 0x0C;
pub const RSP_REQUEST_SYSTEM_CODE: u8 = 0x0D;
pub const CMD_AUTHENTICATION1: u8 = 0x10;
pub const RSP_AUTHENTICATION1: u8 = 0x11;
pub const CMD_AUTHENTICATION2: u8 = 0x12;
pub const RSP_AUTHENTICATION2: u8 = 0x13;
pub const CMD_SECURE_READ: u8 = 0x14;
pub const RSP_SECURE_READ: u8 = 0x15;
pub const CMD_SECURE_WRITE: u8 = 0x16;
pub const RSP_SECURE_WRITE: u8 = 0x17;

pub const CMD_NEW_AUTHENTICATION1: u8 = 0x40;
pub const RSP_NEW_AUTHENTICATION1: u8 = 0x41;
pub const CMD_NEW_AUTHENTICATION2: u8 = 0x42;
pub const RSP_NEW_AUTHENTICATION2: u8 = 0x43;
pub const CMD_NEW_SECURE_READ: u8 = 0x44;
pub const RSP_NEW_SECURE_READ: u8 = 0x45;
pub const CMD_NEW_SECURE_WRITE: u8 = 0x46;
pub const RSP_NEW_SECURE_WRITE: u8 = 0x47;

pub const CMD_VENDOR_PREFIX: u8 = 0xCA;
pub const RSP_VENDOR_PREFIX: u8 = 0xCB;
pub const CMD_EXTENDED_PREFIX: u8 = 0xD6;
pub const RSP_EXTENDED_PREFIX: u8 = 0xD7;

pub const SUB_ATTR: u8 = 0x00;
pub const SUB_HLT: u8 = 0x02;
pub const SUB_WUP: u8 = 0x04;
pub const SUB_TNE_CAPABILITY: u8 = 0x10;
pub const SUB_TNE_ACTIVATION: u8 = 0x12;
pub const SUB_TNE_NONCE_EXCHANGE: u8 = 0x14;
pub const SUB_TNE_TIMING_EXCHANGE: u8 = 0x16;

pub(super) fn check_single_rsp_code(msg: &[u8], expected: u8) -> Result<(), CoreError> {
    if msg.is_empty() {
        return Err(CoreError::InvalidFrameLength {
            expected: 1,
            actual: 0,
        });
    }
    if msg[0] != expected {
        return Err(CoreError::UnexpectedResponseCode {
            expected: [expected, 0],
            actual: [msg[0], 0],
        });
    }
    Ok(())
}

pub(super) fn check_two_byte_rsp_code(msg: &[u8], expected: [u8; 2]) -> Result<(), CoreError> {
    if msg.len() < 2 {
        return Err(CoreError::InvalidFrameLength {
            expected: 2,
            actual: msg.len(),
        });
    }
    if msg[0] != expected[0] || msg[1] != expected[1] {
        return Err(CoreError::UnexpectedResponseCode {
            expected,
            actual: [msg[0], msg[1]],
        });
    }
    Ok(())
}

pub(super) fn read_picc_id(slice: &[u8]) -> Result<PiccId, CoreError> {
    if slice.len() < 8 {
        return Err(CoreError::InvalidFrameLength {
            expected: 8,
            actual: slice.len(),
        });
    }
    let mut id = [0u8; 8];
    id.copy_from_slice(&slice[..8]);
    Ok(PiccId(id))
}

pub(super) fn verify_picc_id(actual: PiccId, expected: Option<PiccId>) -> Result<(), CoreError> {
    if let Some(exp) = expected {
        if actual != exp {
            return Err(CoreError::PiccIdMismatch);
        }
    }
    Ok(())
}

// ============================================================================
// Vendor-specific (0xCA XX) and Extended (0xD6 XX) raw command codecs
// ============================================================================

/// Encodes a vendor-specific command (`0xCA XX`, where `sub_cmd` must be even).
///
/// # Errors
/// Returns [`CoreError::InvalidParameter`], [`CoreError::FrameTooLarge`], or [`CoreError::BufferTooSmall`].
pub fn encode_vendor_command(
    sub_cmd: u8,
    params: &[u8],
    out: &mut [u8],
) -> Result<usize, CoreError> {
    encode_two_byte_prefixed(CMD_VENDOR_PREFIX, sub_cmd, params, out)
}

/// Decodes a vendor-specific response (`0xCB XX+1`) and returns its parameter slice.
///
/// # Errors
/// Returns [`CoreError::InvalidParameter`], [`CoreError::InvalidFrameLength`], or
/// [`CoreError::UnexpectedResponseCode`].
pub fn decode_vendor_response(frame: &[u8], sub_cmd: u8) -> Result<&[u8], CoreError> {
    decode_two_byte_prefixed(frame, RSP_VENDOR_PREFIX, sub_cmd)
}

/// Encodes an extended command (`0xD6 XX`, where `sub_cmd` must be even).
///
/// # Errors
/// Returns [`CoreError::InvalidParameter`], [`CoreError::FrameTooLarge`], or [`CoreError::BufferTooSmall`].
pub fn encode_extended_command(
    sub_cmd: u8,
    params: &[u8],
    out: &mut [u8],
) -> Result<usize, CoreError> {
    encode_two_byte_prefixed(CMD_EXTENDED_PREFIX, sub_cmd, params, out)
}

/// Decodes an extended response (`0xD7 XX+1`) and returns its parameter slice.
///
/// # Errors
/// Returns [`CoreError::InvalidParameter`], [`CoreError::InvalidFrameLength`], or
/// [`CoreError::UnexpectedResponseCode`].
pub fn decode_extended_response(frame: &[u8], sub_cmd: u8) -> Result<&[u8], CoreError> {
    decode_two_byte_prefixed(frame, RSP_EXTENDED_PREFIX, sub_cmd)
}

fn encode_two_byte_prefixed(
    prefix: u8,
    sub_cmd: u8,
    params: &[u8],
    out: &mut [u8],
) -> Result<usize, CoreError> {
    if (sub_cmd & 0x01) != 0 {
        return Err(CoreError::InvalidParameter(
            "vendor/extended sub-command code must be even",
        ));
    }
    let msg_len = 2 + params.len();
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
    out[1] = prefix;
    out[2] = sub_cmd;
    out[3..total].copy_from_slice(params);
    Ok(total)
}

fn decode_two_byte_prefixed(frame: &[u8], rsp_prefix: u8, sub_cmd: u8) -> Result<&[u8], CoreError> {
    if (sub_cmd & 0x01) != 0 {
        return Err(CoreError::InvalidParameter(
            "vendor/extended sub-command code must be even",
        ));
    }
    let msg = decode_len_frame(frame)?;
    check_two_byte_rsp_code(msg, [rsp_prefix, sub_cmd.wrapping_add(1)])?;
    Ok(&msg[2..])
}
