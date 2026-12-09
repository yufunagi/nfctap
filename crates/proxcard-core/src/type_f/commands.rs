//! JIS X 6319-4:2026 全コマンドの `#![no_std]` スライスベースエンコーダ／デコーダ。
//!
//! すべてのエンコーダは PC/SC 透過ペイロード先頭の `LEN`（メッセージ長 + 1）を自動付与し、
//! すべてのデコーダは `LEN` 検証・レスポンスコード検証・PICC 識別子一致検証を行います。

use crate::error::{CoreError, StatusFlagError};

use super::frame::{MAX_MESSAGE_LEN, decode_len_frame, encode_len_frame};
use super::types::{
    AttrParams, AttrResponseHeader, BlockElement, FileId, PiccId, PiccMode, PollResponse,
    ProtocolCapability, RequestCode, RequestData, ResponseTimeDescriptor, SearchServiceEntry,
    ServiceCode, SystemCode, TimeSlot, TneActivation, TneCapability, WakeupResponse,
};

// コマンド／レスポンスコード定数（表 10）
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

fn check_single_rsp_code(msg: &[u8], expected: u8) -> Result<(), CoreError> {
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

fn check_two_byte_rsp_code(msg: &[u8], expected: [u8; 2]) -> Result<(), CoreError> {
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

fn read_picc_id(slice: &[u8]) -> Result<PiccId, CoreError> {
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

fn verify_picc_id(actual: PiccId, expected: Option<PiccId>) -> Result<(), CoreError> {
    if let Some(exp) = expected {
        if actual != exp {
            return Err(CoreError::PiccIdMismatch);
        }
    }
    Ok(())
}

// ============================================================================
// 8.5 / 8.6 REQ コマンド・レスポンス
// ============================================================================

/// `REQ` コマンド（`0x00`）をエンコードする（LEN 含む 6 バイト）。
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

/// `REQ` レスポンス（`0x01`）をデコードする。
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

// ============================================================================
// 8.7 / 8.8 WUP コマンド・レスポンス
// ============================================================================

/// `WUP` コマンド（`0xD604`）をエンコードする（LEN 含む 7 バイト）。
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
        0x00, // リクエストコード固定 "00" (図 21)
        time_slot.as_byte(),
    ];
    encode_len_frame(&msg, out)
}

/// `WUP` レスポンス（`0xD705`）をデコードする。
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

// ============================================================================
// 8.9 / 8.10 HLT コマンド・レスポンス
// ============================================================================

/// `HLT` コマンド（`0xD602`）をエンコードする（LEN 含む 11 バイト）。
pub fn encode_hlt(picc_id: PiccId, out: &mut [u8]) -> Result<usize, CoreError> {
    let mut msg = [0u8; 10];
    msg[0] = CMD_EXTENDED_PREFIX;
    msg[1] = SUB_HLT;
    msg[2..10].copy_from_slice(picc_id.as_bytes());
    encode_len_frame(&msg, out)
}

/// `HLT` レスポンス（`0xD703`）をデコードする。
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

// ============================================================================
// 8.11 / 8.12 ATTR コマンド・レスポンス
// ============================================================================

/// `ATTR` コマンド（`0xD600`）をエンコードする。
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

/// `ATTR` レスポンス（`0xD701`）をデコードし、ヘッダと `INFR` スライスを返す。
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
        fsci: super::types::FrameSizeCode::from_nibble(rp2 & 0x0F),
        rp3,
    };
    Ok((header, &msg[6..]))
}

// ============================================================================
// 10.3 RequestService コマンド・レスポンス
// ============================================================================

/// `RequestService` コマンド（`0x02`）をエンコードする（ファイル識別子はリトルエンディアン）。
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

/// `RequestService` レスポンス（`0x03`）をデコードし、`out_versions` に鍵バージョンを書き込む。
///
/// 鍵バージョンはリトルエンディアンでデコードされ、`0xFFFF`（ファイル不在）は `None` になる。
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

// ============================================================================
// 10.4 RequestResponse コマンド・レスポンス
// ============================================================================

/// `RequestResponse` コマンド（`0x04`）をエンコードする（LEN 含む 10 バイト）。
pub fn encode_request_response(picc_id: PiccId, out: &mut [u8]) -> Result<usize, CoreError> {
    let mut msg = [0u8; 9];
    msg[0] = CMD_REQUEST_RESPONSE;
    msg[1..9].copy_from_slice(picc_id.as_bytes());
    encode_len_frame(&msg, out)
}

/// `RequestResponse` レスポンス（`0x05`）をデコードし、現在のモードを返す。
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

// ============================================================================
// 10.5 Read コマンド・レスポンス（非暗号）
// ============================================================================

/// `Read` コマンド（`0x06`）をエンコードする。
///
/// サービスファイル識別子はリトルエンディアン、ブロックエレメントは 2B/3B 自動選択。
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
            "Read requires at least 1 block element",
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

/// `Read` レスポンス（`0x07`）をデコードし、`out_blocks` に 16 バイトブロック群を書き込む。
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

// ============================================================================
// 10.6 Write コマンド・レスポンス（非暗号）
// ============================================================================

/// `Write` コマンド（`0x08`）をエンコードする。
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

/// `Write` レスポンス（`0x09`）をデコードする。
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

// ============================================================================
// 10.7 / 10.12 / 10.13 Authentication1/2 & NewAuthentication1/2
// ============================================================================

/// `Authentication1` (`0x10`) または `NewAuthentication1` (`0x40` + 認証記述子) をエンコードする。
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

/// `Authentication1` (`0x11`) または `NewAuthentication1` (`0x41`) レスポンスをデコードし、パラメタ部を返す。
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

/// `Authentication2` (`0x12`) または `NewAuthentication2` (`0x42`) をエンコードする。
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

/// `Authentication2` (`0x13`) または `NewAuthentication2` (`0x43`) レスポンスをデコードし、暗号化パラメタ部を返す。
///
/// 図 59 / 図 71 のとおり、レスポンスコード直後から暗号化対象パラメタ（PICC 識別子を含まない）。
pub fn decode_authentication2_response(
    frame: &[u8],
    expected_rsp_code: u8,
) -> Result<&[u8], CoreError> {
    let msg = decode_len_frame(frame)?;
    check_single_rsp_code(msg, expected_rsp_code)?;
    Ok(&msg[1..])
}

// ============================================================================
// 10.8 / 10.9 / 10.14 / 10.15 SecureRead / SecureWrite / NewSecureRead / NewSecureWrite
// ============================================================================

/// `SecureRead` / `NewSecureRead` の暗号化前平文パラメタ（ブロック数 + ブロックリスト）をエンコードする。
///
/// 規格 10.8 / 10.14 のとおり、PICC 識別子およびサービスファイル識別子リストは含まない。
pub fn encode_secure_read_plaintext(
    blocks: &[BlockElement],
    out: &mut [u8],
) -> Result<usize, CoreError> {
    if blocks.is_empty() || blocks.len() > 255 {
        return Err(CoreError::InvalidParameter(
            "SecureRead requires at least 1 block element",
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

/// `SecureRead` / `NewSecureRead` の復号後平文レスポンス（SF1 + SF2 + ブロック数 + ブロックデータ）をデコードする。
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

/// `SecureWrite` / `NewSecureWrite` の暗号化前平文パラメタ（ブロック数 + ブロックリスト + ブロックデータ）をエンコードする。
///
/// 規格 10.9 / 10.15 のとおり、PICC 識別子およびサービスファイル識別子リストは含まない。
pub fn encode_secure_write_plaintext(
    blocks: &[BlockElement],
    data: &[[u8; 16]],
    out: &mut [u8],
) -> Result<usize, CoreError> {
    if blocks.is_empty() || blocks.len() != data.len() {
        return Err(CoreError::InvalidParameter(
            "SecureWrite requires non-empty blocks matching data length",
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

/// `SecureWrite` / `NewSecureWrite` の復号後平文レスポンス（SF1 + SF2）をデコードする。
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

/// 暗号通信コマンド（`0x14`/`0x16`/`0x44`/`0x46`）フレームをエンコードする（`LEN + cmd_code + ciphertext`）。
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

/// 暗号通信レスポンス（`0x15`/`0x17`/`0x45`/`0x47`）フレームを検証し、暗号化パラメタ部を返す。
pub fn decode_secure_response_frame(
    frame: &[u8],
    expected_rsp_code: u8,
) -> Result<&[u8], CoreError> {
    let msg = decode_len_frame(frame)?;
    check_single_rsp_code(msg, expected_rsp_code)?;
    Ok(&msg[1..])
}

// ============================================================================
// 附属書 G: TNE（時間制限付きノンス交換法）コマンド・レスポンス
// ============================================================================

/// `TNE_Capability` コマンド（`0xD610`）をエンコードする。
pub fn encode_tne_capability(picc_id: PiccId, out: &mut [u8]) -> Result<usize, CoreError> {
    let mut msg = [0u8; 10];
    msg[0] = CMD_EXTENDED_PREFIX;
    msg[1] = SUB_TNE_CAPABILITY;
    msg[2..10].copy_from_slice(picc_id.as_bytes());
    encode_len_frame(&msg, out)
}

/// `TNE_Capability` レスポンス（`0xD711`）をデコードする。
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

/// `TNE_Activation` コマンド（`0xD612`）をエンコードする。
pub fn encode_tne_activation(picc_id: PiccId, out: &mut [u8]) -> Result<usize, CoreError> {
    let mut msg = [0u8; 10];
    msg[0] = CMD_EXTENDED_PREFIX;
    msg[1] = SUB_TNE_ACTIVATION;
    msg[2..10].copy_from_slice(picc_id.as_bytes());
    encode_len_frame(&msg, out)
}

/// `TNE_Activation` レスポンス（`0xD713`）をデコードする。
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

/// `TNE_NonceExchange` コマンド（`0xD614`）をエンコードする。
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

/// `TNE_NonceExchange` レスポンス（`0xD715`）をデコードし、4 バイトの PICC ノンスを返す。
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

/// `TNE_TimingExchange` コマンド（`0xD616`）をエンコードする（PCD 応答時間は µs リトルエンディアン）。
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

/// `TNE_TimingExchange` レスポンス（`0xD717`）をデコードし、PICC 応答時間（µs、リトルエンディアン）を返す。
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

// ============================================================================
// 10.10 / 10.11 独自コマンド (`0xCA XX`)・拡張コマンド (`0xD6 XX`)
// ============================================================================

/// 独自コマンド（`0xCA XX`）をエンコードする（`sub_cmd` は偶数必須）。
pub fn encode_vendor_command(
    sub_cmd: u8,
    params: &[u8],
    out: &mut [u8],
) -> Result<usize, CoreError> {
    encode_two_byte_prefixed(CMD_VENDOR_PREFIX, sub_cmd, params, out)
}

/// 独自コマンドレスポンス（`0xCB XX+1`）をデコードし、パラメタ部を返す。
pub fn decode_vendor_response(frame: &[u8], sub_cmd: u8) -> Result<&[u8], CoreError> {
    decode_two_byte_prefixed(frame, RSP_VENDOR_PREFIX, sub_cmd)
}

/// 拡張コマンド（`0xD6 XX`）をエンコードする（`sub_cmd` は偶数必須）。
pub fn encode_extended_command(
    sub_cmd: u8,
    params: &[u8],
    out: &mut [u8],
) -> Result<usize, CoreError> {
    encode_two_byte_prefixed(CMD_EXTENDED_PREFIX, sub_cmd, params, out)
}

/// 拡張コマンドレスポンス（`0xD7 XX+1`）をデコードし、パラメタ部を返す。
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

// ============================================================================
// Search Service Code (0x0A / 0x0B)
// ============================================================================

/// `Search Service Code` コマンド（`0x0A`）をエンコードする。
///
/// フレーム構成: `[LEN=0x0C, 0x0A, IDm(8B), Index(2B LE)]`。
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

/// `Search Service Code` レスポンス（`0x0B`）をデコードする。
///
/// - 終端（`0xFFFF`）の場合は `Ok(None)`
/// - 2 バイト応答の場合は `Ok(Some(SearchServiceEntry::Service(_)))`
/// - 4 バイト応答の場合は `Ok(Some(SearchServiceEntry::Area { .. }))`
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

// ============================================================================
// Request System Code (0x0C / 0x0D)
// ============================================================================

/// `Request System Code` コマンド（`0x0C`）をエンコードする。
///
/// フレーム構成: `[LEN=0x0A, 0x0C, IDm(8B)]`。
pub fn encode_request_system_code(picc_id: PiccId, out: &mut [u8]) -> Result<usize, CoreError> {
    let mut msg = [0u8; 9];
    msg[0] = CMD_REQUEST_SYSTEM_CODE;
    msg[1..9].copy_from_slice(picc_id.as_bytes());
    encode_len_frame(&msg, out)
}

/// `Request System Code` レスポンス（`0x0D`）をデコードし、`out` へシステムコード一覧（ビッグエンディアン）を書き込む。
///
/// 戻り値は書き込んだシステムコード数。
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
    if msg.len() < expected_len {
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
