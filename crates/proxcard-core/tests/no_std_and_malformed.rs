//! `#![no_std]` (no-`alloc`) codec tests and malformed/truncated input hardening tests.
//!
//! Runs under both `cargo test -p proxcard-core --no-default-features` and `--all-features`.

use proxcard_core::atr::{CardKind, parse_atr};
use proxcard_core::error::CoreError;
use proxcard_core::iso7816::{CommandApdu, ResponseApduRef};
use proxcard_core::type_f::commands::{
    decode_read_response, decode_req_response, decode_request_system_code_response,
    decode_tne_activation_response, decode_tne_capability_response,
    decode_tne_nonce_exchange_response, decode_tne_timing_exchange_response, decode_write_response,
    encode_req, encode_request_system_code, encode_secure_write_plaintext, encode_tne_capability,
};
use proxcard_core::type_f::{
    AnnexBCipherAdapter, AnnexBCipherCore, BlockElement, CipherProvider, FileId, PiccId,
    RequestCode, SystemCode, TimeSlot, crc16_jis6319, decode_len_frame, decode_len_frame_with_crc,
    encode_len_frame, max_response_time_us,
};

#[test]
fn no_std_slice_codecs_roundtrip() {
    // REQ encode + decode without alloc
    let mut tx = [0u8; 16];
    let n = encode_req(
        SystemCode::WILDCARD,
        RequestCode::SystemCode,
        TimeSlot::Slots1,
        &mut tx,
    )
    .unwrap();
    assert_eq!(&tx[..n], &[0x06, 0x00, 0xFF, 0xFF, 0x01, 0x00]);

    let req_rsp = [
        20, 0x01, // LEN=20, RSP_REQ
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, // PICC ID
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, // RTD
        0x00, 0x03, // System code 0x0003
    ];
    let poll = decode_req_response(&req_rsp, RequestCode::SystemCode).unwrap();
    assert_eq!(
        poll.picc_id,
        PiccId([0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08])
    );

    // CRC-16 frame roundtrip
    let mut info = [0u8; 8];
    let len = encode_len_frame(&[0x00, 0xFF, 0xFF, 0x00, 0x00], &mut info).unwrap();
    let crc = crc16_jis6319(&info[..len]).to_be_bytes();
    info[len] = crc[0];
    info[len + 1] = crc[1];
    let msg = decode_len_frame_with_crc(&info[..len + 2]).unwrap();
    assert_eq!(msg, &[0x00, 0xFF, 0xFF, 0x00, 0x00]);

    // ISO 7816 APDU encode + parse without alloc
    let mut apdu_buf = [0u8; 16];
    let apdu_len = CommandApdu::new(0x00, 0xB0, 0x00, 0x00)
        .with_le(16)
        .encode(&mut apdu_buf)
        .unwrap();
    assert_eq!(&apdu_buf[..apdu_len], &[0x00, 0xB0, 0x00, 0x00, 0x10]);
    let rsp = ResponseApduRef::parse(&[0xDE, 0xAD, 0x90, 0x00]).unwrap();
    assert_eq!(rsp.into_result().unwrap(), &[0xDE, 0xAD]);

    // ATR parser without alloc
    assert_eq!(parse_atr(&[]).kind, CardKind::Iso7816);

    // TNE & Request System Code stack encode
    let id = PiccId([0x11; 8]);
    let mut tne_buf = [0u8; 16];
    assert_eq!(encode_tne_capability(id, &mut tne_buf).unwrap(), 11);
    assert_eq!(encode_request_system_code(id, &mut tne_buf).unwrap(), 10);
}

#[test]
fn malformed_and_truncated_frames_never_panic() {
    // Empty, zero LEN, truncated LEN
    assert!(matches!(
        decode_len_frame(&[]),
        Err(CoreError::InvalidFrameLength { .. })
    ));
    assert!(matches!(
        decode_len_frame(&[0x00]),
        Err(CoreError::InvalidFrameLength { .. })
    ));
    assert!(matches!(
        decode_len_frame(&[0x05, 0x01, 0x02]),
        Err(CoreError::InvalidFrameLength { .. })
    ));

    // Truncated & corrupted CRC frames
    assert!(matches!(
        decode_len_frame_with_crc(&[0x02, 0x00]),
        Err(CoreError::InvalidFrameLength { .. })
    ));
    assert!(matches!(
        decode_len_frame_with_crc(&[0x03, 0x00, 0x01, 0xDE, 0xAD]),
        Err(CoreError::CrcMismatch { .. })
    ));

    // Truncated REQ response (16 bytes instead of 17/19)
    let bad_req = [17, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    assert!(matches!(
        decode_req_response(&bad_req, RequestCode::None),
        Err(CoreError::InvalidFrameLength { .. })
    ));

    // Truncated Read response (declares 2 blocks but provides only 1)
    let mut bad_read = [0u8; 30];
    bad_read[0] = 29;
    bad_read[1] = 0x07;
    bad_read[12] = 2; // count = 2, requires 12 + 32 = 44 bytes in msg
    let mut blocks = [[0u8; 16]; 2];
    assert!(matches!(
        decode_read_response(&bad_read[..29], None, &mut blocks),
        Err(CoreError::InvalidFrameLength { .. })
    ));

    // Truncated Write response
    let bad_write = [10, 0x09, 1, 2, 3, 4, 5, 6, 7, 8];
    assert!(matches!(
        decode_write_response(&bad_write, None),
        Err(CoreError::InvalidFrameLength { .. })
    ));

    // Request System Code with trailing garbage bytes must be rejected
    let bad_sys_code = [
        14, 0x0D, // LEN=14 -> msg.len()=13, but count=1 expects 12
        1, 2, 3, 4, 5, 6, 7, 8, // IDm
        1, // count = 1
        0x00, 0x03, // system code
        0xFF, // trailing garbage
    ];
    let mut systems = [SystemCode(0); 4];
    assert!(matches!(
        decode_request_system_code_response(&bad_sys_code, None, &mut systems),
        Err(CoreError::InvalidFrameLength {
            expected: 12,
            actual: 13
        })
    ));

    // Truncated TNE responses
    let short_tne = [13, 0xD7, 0x11, 1, 2, 3, 4, 5, 6, 7, 8, 0, 0];
    assert!(matches!(
        decode_tne_capability_response(&short_tne, None),
        Err(CoreError::InvalidFrameLength { .. })
    ));
    let short_act = [13, 0xD7, 0x13, 1, 2, 3, 4, 5, 6, 7, 8, 0, 0];
    assert!(matches!(
        decode_tne_activation_response(&short_act, None),
        Err(CoreError::InvalidFrameLength { .. })
    ));
    let short_nonce = [15, 0xD7, 0x15, 1, 2, 3, 4, 5, 6, 7, 8, 0, 0, 0xAA, 0xBB];
    assert!(matches!(
        decode_tne_nonce_exchange_response(&short_nonce, None),
        Err(CoreError::InvalidFrameLength { .. })
    ));
    let short_timing = [14, 0xD7, 0x17, 1, 2, 3, 4, 5, 6, 7, 8, 0, 0, 0x10];
    assert!(matches!(
        decode_tne_timing_exchange_response(&short_timing, None),
        Err(CoreError::InvalidFrameLength { .. })
    ));

    // ResponseApduRef shorter than 2 bytes
    assert!(matches!(
        ResponseApduRef::parse(&[]),
        Err(CoreError::Iso7816ResponseTooShort { len: 0 })
    ));
    assert!(matches!(
        ResponseApduRef::parse(&[0x90]),
        Err(CoreError::Iso7816ResponseTooShort { len: 1 })
    ));
}

#[test]
fn saturating_timeout_and_secure_write_block_cap() {
    // Must saturate without overflowing/panicking even for usize::MAX
    let saturated = max_response_time_us(0xFF, usize::MAX);
    assert!(saturated > 0);

    // Passing 256 blocks to encode_secure_write_plaintext must error instead of truncating to 0
    let blocks = [BlockElement::new(0, 0); 256];
    let data = [[0u8; 16]; 256];
    let mut out = [0u8; 5000];
    assert!(matches!(
        encode_secure_write_plaintext(&blocks, &data, &mut out),
        Err(CoreError::InvalidParameter(_))
    ));
}

#[test]
fn annex_b_cipher_adapter_guards_malicious_provider_lengths() {
    struct BuggyCore {
        returned_len: usize,
        comm_id_len: usize,
    }

    impl AnnexBCipherCore for BuggyCore {
        fn generate_challenge_1a(
            &mut self,
            _picc_id: PiccId,
            _files: &[FileId],
            _out: &mut [u8],
        ) -> Result<usize, CoreError> {
            Ok(0)
        }

        fn verify_1b_and_build_2b(
            &mut self,
            _picc_id: PiccId,
            _auth1_response_params: &[u8],
            _out: &mut [u8],
        ) -> Result<usize, CoreError> {
            Ok(0)
        }

        fn comm_id(&self) -> &[u8] {
            static ZEROES: [u8; 300] = [0u8; 300];
            &ZEROES[..self.comm_id_len]
        }

        fn encrypt_channel(
            &mut self,
            _plaintext: &[u8],
            _out: &mut [u8],
        ) -> Result<usize, CoreError> {
            Ok(0)
        }

        fn decrypt_channel(
            &mut self,
            _ciphertext: &[u8],
            _out: &mut [u8],
        ) -> Result<usize, CoreError> {
            Ok(self.returned_len)
        }
    }

    // Buggy decrypt_channel returning length > 254 must return Err, not panic
    let mut adapter = AnnexBCipherAdapter::new(BuggyCore {
        returned_len: 999,
        comm_id_len: 8,
    });
    assert!(matches!(
        adapter.verify_auth2(PiccId([0; 8]), &[0; 16]),
        Err(CoreError::Crypto(_))
    ));
    let mut out = [0u8; 64];
    assert!(matches!(
        adapter.decrypt_response_params(&[0; 16], &mut out),
        Err(CoreError::Crypto(_))
    ));

    // Oversized comm_id (> 254) must return Err, not panic
    let mut adapter2 = AnnexBCipherAdapter::new(BuggyCore {
        returned_len: 32,
        comm_id_len: 260,
    });
    assert!(matches!(
        adapter2.verify_auth2(PiccId([0; 8]), &[0; 16]),
        Err(CoreError::Crypto(_))
    ));
    assert!(matches!(
        adapter2.encrypt_command_params(&[1, 2, 3], &mut out),
        Err(CoreError::FrameTooLarge { .. })
    ));

    // > 255 files in build_auth1_params must error cleanly
    let files = [FileId(0x0009); 256];
    let mut auth1_out = [0u8; 600];
    assert!(matches!(
        adapter.build_auth1_params(PiccId([0; 8]), &files, &mut auth1_out),
        Err(CoreError::InvalidParameter(_))
    ));
}
