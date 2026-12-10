#![no_main]

use libfuzzer_sys::fuzz_target;
use nfctap_pcsc::transparent::{
    build_acs_pn532_apdu, build_sony_pasori_apdu, build_transparent_exchange_apdu,
    infer_fallback_strategy, parse_acs_pn532_response, parse_ccid_escape_ioctl,
    parse_sony_pasori_response, parse_transparent_exchange_response,
};

fuzz_target!(|data: &[u8]| {
    let _ = parse_transparent_exchange_response(data);
    let _ = parse_ccid_escape_ioctl(data);
    let _ = parse_acs_pn532_response(data);
    let _ = parse_sony_pasori_response(data);

    let _ = build_transparent_exchange_apdu(data, 65_535);
    let _ = build_acs_pn532_apdu(data);
    let _ = build_sony_pasori_apdu(data);

    let reader_name = String::from_utf8_lossy(data);
    let _ = infer_fallback_strategy(&reader_name);
});
