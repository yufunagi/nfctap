//! `proxcard-pcsc` の透過セッション TLV・方言フォールバック単体テスト（実機リーダー不要）。

use proxcard_pcsc::transparent::{
    APDU_END_TRANSPARENT_SESSION, APDU_START_TRANSPARENT_SESSION, ActiveTypeFStrategy, CardOptions,
    FEATURE_CCID_ESC_COMMAND, ShareMode, TypeFTransportMode, build_acs_pn532_apdu,
    build_sony_pasori_apdu, build_transparent_exchange_apdu, infer_fallback_strategy,
    parse_acs_pn532_response, parse_ccid_escape_ioctl, parse_sony_pasori_response,
    parse_transparent_exchange_response,
};

#[test]
fn pcsc_201_transparent_exchange_tlv_roundtrip() {
    assert_eq!(
        APDU_START_TRANSPARENT_SESSION,
        [0xFF, 0xC2, 0x00, 0x00, 0x02, 0x81, 0x00]
    );
    assert_eq!(
        APDU_END_TRANSPARENT_SESSION,
        [0xFF, 0xC2, 0x00, 0x00, 0x02, 0x82, 0x00]
    );

    // REQ コマンド (06 00 AA FF 01 03), タイムアウト 65_535 µs (0x0000FFFF LE = FF FF 00 00)
    let payload = [0x06, 0x00, 0xAA, 0xFF, 0x01, 0x03];
    let apdu = build_transparent_exchange_apdu(&payload, 65_535).unwrap();
    assert_eq!(
        apdu,
        vec![
            0xFF, 0xC2, 0x00, 0x01, // CLA INS P1 P2
            0x0F, // Lc = 7 (5F 46 04 + 4B) + 8 (95 06 + 6B)
            0x5F, 0x46, 0x04, 0xFF, 0xFF, 0x00, 0x00, // Timer TLV = 65535 µs LE
            0x95, 0x06, 0x06, 0x00, 0xAA, 0xFF, 0x01, 0x03, // Transceive TLV
            0x00, // Le
        ]
    );

    // リーダーからの BER-TLV 応答（C0 03 00 90 00 + 97 04 04 01 AA BB + SW=90 00）
    let rsp = [
        0xC0, 0x03, 0x00, 0x90, 0x00, // Status OK
        0x97, 0x04, 0x04, 0x01, 0xAA, 0xBB, // Response Data
        0x90, 0x00, // SW1 SW2
    ];
    let extracted = parse_transparent_exchange_response(&rsp).unwrap();
    assert_eq!(extracted, vec![0x04, 0x01, 0xAA, 0xBB]);
}

#[test]
fn pcsc_201_transparent_exchange_reports_c0_error() {
    let err_rsp = [
        0xC0, 0x03, 0x01, 0x64, 0x01, // Timeout / no card response
        0x90, 0x00,
    ];
    let err = parse_transparent_exchange_response(&err_rsp).unwrap_err();
    assert!(err.to_string().contains("6401"));
}

#[test]
fn acs_pn532_and_sony_pasori_dialects_and_fallback() {
    let payload = [0x06, 0x00, 0xFF, 0xFF, 0x00, 0x00];

    let acs_apdu = build_acs_pn532_apdu(&payload).unwrap();
    assert_eq!(
        acs_apdu,
        vec![
            0xFF, 0x00, 0x00, 0x00, 0x08, 0xD4, 0x42, 0x06, 0x00, 0xFF, 0xFF, 0x00, 0x00
        ]
    );
    let acs_rx = [0xD5, 0x43, 0x00, 0x12, 0x01, 0xAA, 0x90, 0x00];
    assert_eq!(
        parse_acs_pn532_response(&acs_rx).unwrap(),
        vec![0x12, 0x01, 0xAA]
    );

    let sony_apdu = build_sony_pasori_apdu(&payload).unwrap();
    assert_eq!(
        sony_apdu,
        vec![
            0xFF, 0xFE, 0x00, 0x00, 0x06, 0x06, 0x00, 0xFF, 0xFF, 0x00, 0x00
        ]
    );
    let sony_rx = [0x12, 0x01, 0xBB, 0x90, 0x00];
    assert_eq!(
        parse_sony_pasori_response(&sony_rx).unwrap(),
        vec![0x12, 0x01, 0xBB]
    );

    assert_eq!(
        infer_fallback_strategy("ACS ACR122U PICC Interface 0"),
        ActiveTypeFStrategy::AcsPn532
    );
    assert_eq!(
        infer_fallback_strategy("Sony FeliCa Port/PaSoRi 3.0 0"),
        ActiveTypeFStrategy::SonyPasori
    );

    let opts = CardOptions::new()
        .with_share_mode(ShareMode::Exclusive)
        .with_type_f_transport(TypeFTransportMode::TransparentSession);
    assert_eq!(opts.share_mode, ShareMode::Exclusive);
    assert_eq!(
        opts.type_f_transport,
        TypeFTransportMode::TransparentSession
    );
}

#[test]
fn parse_ccid_escape_ioctl_handles_valid_and_malformed_tlvs() {
    assert_eq!(FEATURE_CCID_ESC_COMMAND, 0x13);

    // 複数タグ（0x12 GET_TLV_PROPERTIES + 0x13 CCID_ESC_COMMAND）から 0x13 を抽出
    let tlv = [
        0x12, 0x04, 0x42, 0x33, 0x00, 0x12, // Tag 0x12
        0x13, 0x04, 0x42, 0x33, 0x00, 0x13, // Tag 0x13 -> 0x42330013
    ];
    assert_eq!(parse_ccid_escape_ioctl(&tlv), Some(0x4233_0013));

    // 0x13 が存在しない場合（libccid デフォルト ifdDriverOptions=0x0000 等）
    let no_esc = [0x12, 0x04, 0x42, 0x33, 0x00, 0x12];
    assert_eq!(parse_ccid_escape_ioctl(&no_esc), None);

    // 空・1 バイト・切り詰められた TLV でもパニックせず None を返す
    assert_eq!(parse_ccid_escape_ioctl(&[]), None);
    assert_eq!(parse_ccid_escape_ioctl(&[0x13]), None);
    assert_eq!(parse_ccid_escape_ioctl(&[0x13, 0x04, 0x42, 0x33]), None);

    // 長さ不正（len != 4）の 0x13 は無視する
    let bad_len = [0x13, 0x02, 0x42, 0x33, 0x13, 0x04, 0x42, 0x00, 0x00, 0x01];
    assert_eq!(parse_ccid_escape_ioctl(&bad_len), Some(0x4200_0001));
}

#[test]
fn transparent_exchange_handles_3byte_ber_tlv_tags_and_malformed_inputs() {
    // 3-byte BER-TLV tag (5F 81 01, length 2, value AA BB) followed by Tag 97 response
    let rsp_with_3byte_tag = [
        0x5F, 0x81, 0x01, 0x02, 0xAA, 0xBB, // 3-byte tag skipped cleanly
        0x97, 0x03, 0x03, 0x01, 0xCC, // Tag 0x97 payload
        0x90, 0x00, // SW=9000
    ];
    let extracted = parse_transparent_exchange_response(&rsp_with_3byte_tag).unwrap();
    assert_eq!(extracted, vec![0x03, 0x01, 0xCC]);

    // Truncated multi-byte tag (continuation bit set on last byte)
    let trunc_tag = [0x5F, 0x81, 0x90, 0x00];
    assert!(parse_transparent_exchange_response(&trunc_tag).is_err());

    // Invalid BER length (0x83 = 3-byte length, unsupported)
    let bad_ber_len = [0x97, 0x83, 0x00, 0x00, 0x01, 0xAA, 0x90, 0x00];
    assert!(parse_transparent_exchange_response(&bad_ber_len).is_err());

    // Out-of-bounds TLV value length
    let oob_value = [0x97, 0x10, 0xAA, 0xBB, 0x90, 0x00];
    assert!(parse_transparent_exchange_response(&oob_value).is_err());

    // Missing tag 0x97 (only OK status 0xC0)
    let missing_97 = [0xC0, 0x03, 0x00, 0x90, 0x00, 0x90, 0x00];
    assert!(parse_transparent_exchange_response(&missing_97).is_err());
}
