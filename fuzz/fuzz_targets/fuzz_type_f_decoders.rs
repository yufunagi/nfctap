#![no_main]

use libfuzzer_sys::fuzz_target;
use nfctap_core::type_f::commands::{
    RSP_AUTHENTICATION1, RSP_AUTHENTICATION2, RSP_NEW_AUTHENTICATION1, RSP_NEW_AUTHENTICATION2,
    RSP_NEW_SECURE_READ, RSP_SECURE_READ, decode_attr_response, decode_authentication1_response,
    decode_authentication2_response, decode_extended_response, decode_hlt_response,
    decode_read_response, decode_req_response, decode_request_response,
    decode_request_service_response, decode_request_system_code_response,
    decode_search_service_code_response, decode_secure_read_plaintext,
    decode_secure_response_frame, decode_secure_write_plaintext, decode_tne_activation_response,
    decode_tne_capability_response, decode_tne_nonce_exchange_response,
    decode_tne_timing_exchange_response, decode_vendor_response, decode_write_response,
    decode_wup_response,
};
use nfctap_core::type_f::frame::{crc16_jis6319, decode_len_frame, decode_len_frame_with_crc};
use nfctap_core::type_f::{CommandTiming, PiccId, RequestCode, ResponseTimeDescriptor, SystemCode};

fuzz_target!(|data: &[u8]| {
    let _ = crc16_jis6319(data);
    let _ = decode_len_frame(data);
    let _ = decode_len_frame_with_crc(data);

    let _ = decode_req_response(data, RequestCode::None);
    let _ = decode_req_response(data, RequestCode::SystemCode);
    let _ = decode_req_response(data, RequestCode::ProtocolCapability);
    let _ = decode_wup_response(data);
    let _ = decode_hlt_response(data, None);
    let _ = decode_attr_response(data);

    let mut versions = [None; 32];
    let _ = decode_request_service_response(data, None, &mut versions);
    let _ = decode_request_response(data, None);

    let mut blocks = [[0u8; 16]; 16];
    let _ = decode_read_response(data, None, &mut blocks);
    let _ = decode_write_response(data, None);
    let _ = decode_search_service_code_response(data, None);

    let mut sys_codes = [SystemCode(0); 32];
    let _ = decode_request_system_code_response(data, None, &mut sys_codes);

    let _ = decode_authentication1_response(data, RSP_AUTHENTICATION1, None);
    let _ = decode_authentication1_response(data, RSP_NEW_AUTHENTICATION1, None);
    let _ = decode_authentication2_response(data, RSP_AUTHENTICATION2);
    let _ = decode_authentication2_response(data, RSP_NEW_AUTHENTICATION2);
    let _ = decode_secure_read_plaintext(data, &mut blocks);
    let _ = decode_secure_write_plaintext(data);
    let _ = decode_secure_response_frame(data, RSP_SECURE_READ);
    let _ = decode_secure_response_frame(data, RSP_NEW_SECURE_READ);

    let _ = decode_tne_capability_response(data, None);
    let _ = decode_tne_activation_response(data, None);
    let _ = decode_tne_nonce_exchange_response(data, None);
    let _ = decode_tne_timing_exchange_response(data, None);

    if let Some(&first) = data.first() {
        let even_sub = first & !1;
        let _ = decode_vendor_response(data, even_sub);
        let _ = decode_extended_response(data, even_sub);
    }

    if data.len() >= 8 {
        let mut rtd_bytes = [0u8; 8];
        rtd_bytes.copy_from_slice(&data[..8]);
        let rtd = ResponseTimeDescriptor(rtd_bytes);
        let _ = rtd.timeout_us(CommandTiming::Read { block_count: 16 });
        let _ = rtd.timeout_us(CommandTiming::Write { block_count: 16 });
        let _ = rtd.timeout_us(CommandTiming::RequestService { file_count: 32 });
        let _ = decode_hlt_response(data, Some(PiccId(rtd_bytes)));
    }
});
