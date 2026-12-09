//! Polling and link-control command codecs (`REQ`, `WUP`, `HLT`, `ATTR`).

use crate::error::CoreError;

use super::super::frame::{MAX_MESSAGE_LEN, decode_len_frame, encode_len_frame};
use super::super::types::{
    AttrParams, AttrResponseHeader, FrameSizeCode, PiccId, PollResponse, ProtocolCapability,
    RequestCode, RequestData, ResponseTimeDescriptor, SystemCode, TimeSlot, WakeupResponse,
};
use super::{
    CMD_EXTENDED_PREFIX, CMD_REQ, RSP_EXTENDED_PREFIX, RSP_REQ, SUB_ATTR, SUB_HLT, SUB_WUP,
    check_single_rsp_code, check_two_byte_rsp_code, read_picc_id, verify_picc_id,
};

/// Encodes a `REQ` command (`0x00`, 6 bytes including leading `LEN`).
///
/// # Errors
/// Returns [`CoreError::BufferTooSmall`] if `out.len() < 6`.
pub fn encode_req(
    system_code: SystemCode,
    request_code: RequestCode,
    time_slot: TimeSlot,
    out: &mut [u8],
) -> Result<usize, CoreError> {
    let sc = system_code.to_be_bytes();
    let msg = [
        CMD_REQ,
        sc[0],
        sc[1],
        request_code.as_byte(),
        time_slot.as_byte(),
    ];
    encode_len_frame(&msg, out)
}

/// Decodes a `REQ` response (`0x01`).
///
/// # Errors
/// Returns [`CoreError::InvalidFrameLength`] or [`CoreError::UnexpectedResponseCode`].
pub fn decode_req_response(
    frame: &[u8],
    request_code: RequestCode,
) -> Result<PollResponse, CoreError> {
    let msg = decode_len_frame(frame)?;
    check_single_rsp_code(msg, RSP_REQ)?;
    if msg.len() != 17 && msg.len() != 19 {
        return Err(CoreError::InvalidFrameLength {
            expected: 17,
            actual: msg.len(),
        });
    }
    let picc_id = read_picc_id(&msg[1..9])?;
    let mut rtd = [0u8; 8];
    rtd.copy_from_slice(&msg[9..17]);
    let request_data = if msg.len() == 19 {
        let raw = [msg[17], msg[18]];
        Some(match request_code {
            RequestCode::SystemCode => RequestData::SystemCode(SystemCode::from_be_bytes(raw)),
            RequestCode::ProtocolCapability => {
                RequestData::ProtocolCapability(ProtocolCapability::from_bytes(raw))
            }
            RequestCode::None => RequestData::Raw(raw),
        })
    } else {
        None
    };
    Ok(PollResponse {
        picc_id,
        response_time: ResponseTimeDescriptor(rtd),
        request_data,
    })
}

/// Encodes a `WUP` command (`0xD604`, 7 bytes including leading `LEN`).
///
/// # Errors
/// Returns [`CoreError::BufferTooSmall`] if `out.len() < 7`.
pub fn encode_wup(
    system_code: SystemCode,
    time_slot: TimeSlot,
    out: &mut [u8],
) -> Result<usize, CoreError> {
    let sc = system_code.to_be_bytes();
    let msg = [
        CMD_EXTENDED_PREFIX,
        SUB_WUP,
        sc[0],
        sc[1],
        0x00, // Fixed request code 0x00 (Section 8.7)
        time_slot.as_byte(),
    ];
    encode_len_frame(&msg, out)
}

/// Decodes a `WUP` response (`0xD705`).
///
/// # Errors
/// Returns [`CoreError::InvalidFrameLength`] or [`CoreError::UnexpectedResponseCode`].
pub fn decode_wup_response(frame: &[u8]) -> Result<WakeupResponse, CoreError> {
    let msg = decode_len_frame(frame)?;
    check_two_byte_rsp_code(msg, [RSP_EXTENDED_PREFIX, SUB_WUP + 1])?;
    if msg.len() != 18 {
        return Err(CoreError::InvalidFrameLength {
            expected: 18,
            actual: msg.len(),
        });
    }
    let picc_id = read_picc_id(&msg[2..10])?;
    let mut rtd = [0u8; 8];
    rtd.copy_from_slice(&msg[10..18]);
    Ok(WakeupResponse {
        picc_id,
        response_time: ResponseTimeDescriptor(rtd),
    })
}

/// Encodes an `HLT` command (`0xD602`, 11 bytes including leading `LEN`).
///
/// # Errors
/// Returns [`CoreError::BufferTooSmall`] if `out.len() < 11`.
pub fn encode_hlt(picc_id: PiccId, out: &mut [u8]) -> Result<usize, CoreError> {
    let mut msg = [0u8; 10];
    msg[0] = CMD_EXTENDED_PREFIX;
    msg[1] = SUB_HLT;
    msg[2..10].copy_from_slice(picc_id.as_bytes());
    encode_len_frame(&msg, out)
}

/// Decodes an `HLT` response (`0xD703`).
///
/// # Errors
/// Returns [`CoreError::InvalidFrameLength`], [`CoreError::UnexpectedResponseCode`], or
/// [`CoreError::PiccIdMismatch`].
pub fn decode_hlt_response(
    frame: &[u8],
    expected_picc_id: Option<PiccId>,
) -> Result<PiccId, CoreError> {
    let msg = decode_len_frame(frame)?;
    check_two_byte_rsp_code(msg, [RSP_EXTENDED_PREFIX, SUB_HLT + 1])?;
    if msg.len() != 10 {
        return Err(CoreError::InvalidFrameLength {
            expected: 10,
            actual: msg.len(),
        });
    }
    let picc_id = read_picc_id(&msg[2..10])?;
    verify_picc_id(picc_id, expected_picc_id)?;
    Ok(picc_id)
}

/// Encodes an `ATTR` command (`0xD600`) for ISO/IEC 14443-4 activation.
///
/// # Errors
/// Returns [`CoreError::InvalidParameter`], [`CoreError::FrameTooLarge`], or [`CoreError::BufferTooSmall`].
pub fn encode_attr(
    picc_id: PiccId,
    params: &AttrParams<'_>,
    out: &mut [u8],
) -> Result<usize, CoreError> {
    let cp1 = params.cp1();
    let cp2 = params.cp2();
    let cp3 = params.cp3()?;
    let msg_len = 13 + params.infc.len();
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
    out[1] = CMD_EXTENDED_PREFIX;
    out[2] = SUB_ATTR;
    out[3..11].copy_from_slice(picc_id.as_bytes());
    out[11] = cp1;
    out[12] = cp2;
    out[13] = cp3;
    out[14..total].copy_from_slice(params.infc);
    Ok(total)
}

/// Decodes an `ATTR` response (`0xD701`), returning the header and `INFR` byte slice.
///
/// # Errors
/// Returns [`CoreError::InvalidFrameLength`] or [`CoreError::UnexpectedResponseCode`].
pub fn decode_attr_response(frame: &[u8]) -> Result<(AttrResponseHeader, &[u8]), CoreError> {
    let msg = decode_len_frame(frame)?;
    check_two_byte_rsp_code(msg, [RSP_EXTENDED_PREFIX, SUB_ATTR + 1])?;
    if msg.len() < 6 {
        return Err(CoreError::InvalidFrameLength {
            expected: 6,
            actual: msg.len(),
        });
    }
    let mbli_cid = msg[2];
    let rp1 = msg[3];
    let rp2 = msg[4];
    let rp3 = msg[5];
    let header = AttrResponseHeader {
        mbli: (mbli_cid >> 4) & 0x0F,
        cid: mbli_cid & 0x0F,
        fwi: (rp1 >> 4) & 0x0F,
        nad_supported: (rp1 & 0x02) != 0,
        cid_supported: (rp1 & 0x01) != 0,
        fsci: FrameSizeCode::from_nibble(rp2 & 0x0F),
        rp3,
    };
    Ok((header, &msg[6..]))
}
