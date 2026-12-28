//! JIS X 6319-4:2026 附属書 B・D・G テストベクタおよびプロトコル検証テスト。

#![cfg(feature = "alloc")]

use std::collections::VecDeque;

use nfctap_core::atr::{CardKind, StorageCardType, parse_atr};
use nfctap_core::error::{
    CoreError, ErrorBlockLocation, Iso7816StatusError, StatusCodeKind, StatusFlagError,
};
use nfctap_core::iso7816::{ApduTransport, CommandApdu, Iso7816Card};
use nfctap_core::type_a::{MifareKeyType, TypeAMemoryCard};
use nfctap_core::type_f::{
    AnnexBCipherAdapter, AnnexBCipherCore, AttrParams, BlockElement, CommandTiming, EdcMode,
    FileId, FrameSizeCode, PiccId, PiccMode, PurseBlock, RequestCode, RequestData,
    ResponseTimeDescriptor, SearchServiceEntry, ServiceCode, SystemCode,
    TNE_NONCE_EXCHANGE_TIMEOUT_US, TimeSlot, TneOptions, TypeFCard, TypeFError, TypeFTransport,
    commands, crc16_jis6319, max_response_time_us,
};

/// 期待される送信フレーム（先頭 LEN 含む）とタイムアウトを検証し、事前登録済みレスポンスを返すモック。
struct MockTypeFTransport {
    exchanges: VecDeque<(Vec<u8>, Option<u64>, Vec<u8>)>,
}

impl MockTypeFTransport {
    fn new() -> Self {
        Self {
            exchanges: VecDeque::new(),
        }
    }

    fn expect(&mut self, expected_tx: &[u8], response_rx: &[u8]) {
        self.exchanges
            .push_back((expected_tx.to_vec(), None, response_rx.to_vec()));
    }

    fn expect_with_timeout(
        &mut self,
        expected_tx: &[u8],
        expected_timeout_us: u64,
        response_rx: &[u8],
    ) {
        self.exchanges.push_back((
            expected_tx.to_vec(),
            Some(expected_timeout_us),
            response_rx.to_vec(),
        ));
    }

    fn assert_drained(&self) {
        assert!(
            self.exchanges.is_empty(),
            "unconsumed mock exchanges remaining: {}",
            self.exchanges.len()
        );
    }
}

impl TypeFTransport for MockTypeFTransport {
    type Error = &'static str;

    fn transceive(&mut self, frame: &[u8], timeout_us: u64) -> Result<Vec<u8>, Self::Error> {
        let (expected_tx, expected_to, rx) = self
            .exchanges
            .pop_front()
            .expect("unexpected transceive call");
        assert_eq!(frame, expected_tx.as_slice(), "TX frame mismatch");
        if let Some(to) = expected_to {
            assert_eq!(timeout_us, to, "timeout_us mismatch");
        }
        Ok(rx)
    }
}

fn with_len(msg: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(msg.len() + 1);
    out.push((msg.len() + 1) as u8);
    out.extend_from_slice(msg);
    out
}

// ============================================================================
// 附属書 B.2（図 B.3〜B.12）: 相互認証不要ファイルへの一連のアクセスシーケンス
// ============================================================================

#[test]
fn annex_b2_full_sequence_poll_request_service_read_write_decrement() {
    let mut transport = MockTypeFTransport::new();

    // 図 B.3 / B.4: REQ("AAFF", RC=01, TSN=03) -> PICC ID "02FE001122334455", RTD "FFFF1020304050FF", SC "AA21"
    transport.expect(
        &with_len(&[0x00, 0xAA, 0xFF, 0x01, 0x03]),
        &with_len(&[
            0x01, // RSP_REQ
            0x02, 0xFE, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, // PICC ID
            0xFF, 0xFF, 0x10, 0x20, 0x30, 0x40, 0x50, 0xFF, // Response Time Descriptor
            0xAA, 0x21, // Request Data (System Code)
        ]),
    );

    // 図 B.5 / B.6: RequestService (0000, 1000, 1009, 100D, 1015) -> リトルエンディアン検証
    transport.expect(
        &with_len(&[
            0x02, 0x02, 0xFE, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x05, 0x00, 0x00, 0x00, 0x10,
            0x09, 0x10, 0x0D, 0x10, 0x15, 0x10,
        ]),
        &with_len(&[
            0x03, 0x02, 0xFE, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x05, 0x01, 0x00, 0x01, 0x00,
            0x01, 0x00, 0x01, 0x00, 0x01, 0x00,
        ]),
    );

    // 図 B.7 / B.8: Read (1009, 100D, 1015 のブロック 0)
    transport.expect(
        &with_len(&[
            0x06, 0x02, 0xFE, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x03, 0x09, 0x10, 0x0D, 0x10,
            0x15, 0x10, 0x03, 0x80, 0x00, 0x81, 0x00, 0x82, 0x00,
        ]),
        &with_len(&[
            0x07, 0x02, 0xFE, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x00, 0x00, 0x03,
            // block 0 (1009)
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD,
            0xEE, 0xFF, // block 0 (100D)
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, // block 0 (1015): 4096 (0x00001000 LE), exec_id = 01 00
            0x00, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
            0x01, 0x00,
        ]),
    );

    // 図 B.9 / B.10: Write (1009 宣言 + 100D 書込み + 1015 減算 100, exec_id=02 00)
    transport.expect(
        &with_len(&[
            0x08, 0x02, 0xFE, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x03, 0x09, 0x10, 0x0D, 0x10,
            0x15, 0x10, 0x02, 0x81, 0x00, 0x82, 0x00, // 100D block data
            0x09, 0x04, 0x13, 0x12, 0x00, 0x00, 0x00, 0x00, 0x64, 0x00, 0x00, 0x00, 0x01, 0x01,
            0x02, 0x02, // 1015 decrement 100 (0x64 LE), exec_id = 02 00
            0x64, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x02, 0x00,
        ]),
        &with_len(&[
            0x09, 0x02, 0xFE, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x00, 0x00,
        ]),
    );

    // 図 B.11 / B.12: 再 Read -> 1015 の残高が 4096 - 100 = 3996 (0x0F9C -> 9C 0F 00 00)
    transport.expect(
        &with_len(&[
            0x06, 0x02, 0xFE, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x03, 0x09, 0x10, 0x0D, 0x10,
            0x15, 0x10, 0x03, 0x80, 0x00, 0x81, 0x00, 0x82, 0x00,
        ]),
        &with_len(&[
            0x07, 0x02, 0xFE, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x00, 0x00, 0x03, 0x00, 0x11,
            0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF,
            0x09, 0x04, 0x13, 0x12, 0x00, 0x00, 0x00, 0x00, 0x64, 0x00, 0x00, 0x00, 0x01, 0x01,
            0x02, 0x02, 0x9C, 0x0F, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF,
            0xFF, 0xFF, 0x02, 0x00,
        ]),
    );

    let mut card = TypeFCard::new(transport);

    let poll = card
        .poll(
            SystemCode::COMMON_AA,
            RequestCode::SystemCode,
            TimeSlot::Slots4,
        )
        .unwrap();
    assert_eq!(
        poll.picc_id,
        PiccId([0x02, 0xFE, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55])
    );
    assert!(poll.picc_id.is_jis2026_prefix());
    assert_eq!(
        poll.request_data,
        Some(RequestData::SystemCode(SystemCode(0xAA21)))
    );

    let versions = card
        .exists_services(&[0x0000, 0x1000, 0x1009, 0x100D, 0x1015])
        .unwrap();
    assert_eq!(versions, vec![Some(1), Some(1), Some(1), Some(1), Some(1)]);

    let before = card
        .read_batch()
        .service(0x1009, &[0])
        .unwrap()
        .service(0x100D, &[0])
        .unwrap()
        .service(0x1015, &[0])
        .unwrap()
        .execute()
        .unwrap();
    let purse_before = PurseBlock::from_bytes(before[2]);
    assert_eq!(purse_before.value, 4096);
    assert_eq!(purse_before.exec_id, [0x01, 0x00]);

    card.write_batch()
        .declare_service(0x1009)
        .unwrap()
        .write(
            0x100D,
            0,
            [
                0x09, 0x04, 0x13, 0x12, 0x00, 0x00, 0x00, 0x00, 0x64, 0x00, 0x00, 0x00, 0x01, 0x01,
                0x02, 0x02,
            ],
        )
        .unwrap()
        .decrement(0x1015, 0, 100, [0x02, 0x00])
        .unwrap()
        .execute()
        .unwrap();

    let after = card
        .read_batch()
        .service(0x1009, &[0])
        .unwrap()
        .service(0x100D, &[0])
        .unwrap()
        .service(0x1015, &[0])
        .unwrap()
        .execute()
        .unwrap();
    let purse_after = PurseBlock::from_bytes(after[2]);
    assert_eq!(purse_after.value, 3996);
    assert_eq!(purse_after.exec_id, [0x02, 0x00]);

    card.into_inner().assert_drained();
}

// ============================================================================
// 附属書 B.3（図 B.15〜B.30）: 相互認証 + SecureWrite / SecureRead
// ============================================================================

/// テスト用の透過 XOR 暗号コア（附属書 B.3 構造検証用）。
struct DummyAnnexBCipher {
    comm_id: [u8; 2],
    xor_key: u8,
}

impl AnnexBCipherCore for DummyAnnexBCipher {
    fn generate_challenge_1a(
        &mut self,
        _picc_id: PiccId,
        _files: &[FileId],
        out: &mut [u8],
    ) -> Result<usize, CoreError> {
        let ch1a = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77];
        out[..8].copy_from_slice(&ch1a);
        Ok(8)
    }

    fn verify_1b_and_build_2b(
        &mut self,
        _picc_id: PiccId,
        auth1_response_params: &[u8],
        out: &mut [u8],
    ) -> Result<usize, CoreError> {
        // 図 B.22: 1B + 2A = 16 バイト
        assert_eq!(
            auth1_response_params,
            &[
                0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11, 0x00, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD,
                0xEE, 0xFF
            ]
        );
        // 図 B.23: チャレンジ 2B
        out[..8].copy_from_slice(&[0xFF, 0xEE, 0xDD, 0xCC, 0xBB, 0xAA, 0x99, 0x88]);
        Ok(8)
    }

    fn comm_id(&self) -> &[u8] {
        &self.comm_id
    }

    fn encrypt_channel(&mut self, plaintext: &[u8], out: &mut [u8]) -> Result<usize, CoreError> {
        for (dst, &src) in out.iter_mut().zip(plaintext.iter()) {
            *dst = src ^ self.xor_key;
        }
        Ok(plaintext.len())
    }

    fn decrypt_channel(&mut self, ciphertext: &[u8], out: &mut [u8]) -> Result<usize, CoreError> {
        self.encrypt_channel(ciphertext, out)
    }
}

fn xor_bytes(data: &[u8], key: u8) -> Vec<u8> {
    data.iter().map(|b| b ^ key).collect()
}

#[test]
fn annex_b3_mutual_auth_and_secure_read_write_without_picc_id_or_service_list() {
    let key = 0x5A;
    let comm_id = [0xAB, 0xCD];
    let picc_id = PiccId([0x02, 0xFE, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
    let rtd = ResponseTimeDescriptor([0xFF, 0xFF, 0x10, 0x20, 0x30, 0x40, 0x50, 0xFF]);

    let mut transport = MockTypeFTransport::new();

    // 図 B.21 / B.22: Authentication1 (services: 1008, 100C, 1014 -> idx 0, 1, 2)
    transport.expect(
        &with_len(&[
            0x10, 0x02, 0xFE, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x03, // file count
            0x08, 0x10, 0x0C, 0x10, 0x14, 0x10, // LE service list
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, // Challenge 1A
        ]),
        &with_len(&[
            0x11, 0x02, 0xFE, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x77, 0x66, 0x55, 0x44, 0x33,
            0x22, 0x11, 0x00, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF,
        ]),
    );

    // 図 B.23 / B.24: Authentication2 -> 暗号化レスポンス [comm_id(2B) || IDi(8B) || PMi(8B)]
    let mut auth2_plain = Vec::new();
    auth2_plain.extend_from_slice(&comm_id);
    auth2_plain.extend_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]); // IDi
    auth2_plain.extend_from_slice(&[9, 10, 11, 12, 13, 14, 15, 16]); // PMi
    let mut auth2_rsp_msg = vec![0x13];
    auth2_rsp_msg.extend_from_slice(&xor_bytes(&auth2_plain, key));
    transport.expect(
        &with_len(&[
            0x12, 0x02, 0xFE, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0xFF, 0xEE, 0xDD, 0xCC, 0xBB,
            0xAA, 0x99, 0x88,
        ]),
        &with_len(&auth2_rsp_msg),
    );

    // 図 B.25 / B.26: RequestResponse -> Mode 2
    transport.expect(
        &with_len(&[0x04, 0x02, 0xFE, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55]),
        &with_len(&[0x05, 0x02, 0xFE, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x02]),
    );

    // 図 B.27 / B.28: SecureWrite (100C = idx 1, 1014 = idx 2 -> ブロックリスト 8100 8200、PICC ID・サービスリストなし!)
    let mut sw_plain = Vec::new();
    sw_plain.extend_from_slice(&comm_id);
    sw_plain.extend_from_slice(&[
        0x02, // ブロック数
        0x81, 0x00, // 100C (index 1) block 0
        0x82, 0x00, // 1014 (index 2) block 0
        0x09, 0x04, 0x13, 0x12, 0x00, 0x00, 0x00, 0x00, 0x64, 0x00, 0x00, 0x00, 0x01, 0x01, 0x02,
        0x02, 0x64, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x02, 0x00,
    ]);
    let mut sw_cmd = vec![0x16];
    sw_cmd.extend_from_slice(&xor_bytes(&sw_plain, key));
    let mut sw_rsp_plain = Vec::new();
    sw_rsp_plain.extend_from_slice(&comm_id);
    sw_rsp_plain.extend_from_slice(&[0x00, 0x00]);
    let mut sw_rsp = vec![0x17];
    sw_rsp.extend_from_slice(&xor_bytes(&sw_rsp_plain, key));
    transport.expect(&with_len(&sw_cmd), &with_len(&sw_rsp));

    // 図 B.29 / B.30: SecureRead (1008 = idx 0, 100C = idx 1, 1014 = idx 2 -> 8000 8100 8200)
    let mut sr_plain = Vec::new();
    sr_plain.extend_from_slice(&comm_id);
    sr_plain.extend_from_slice(&[0x03, 0x80, 0x00, 0x81, 0x00, 0x82, 0x00]);
    let mut sr_cmd = vec![0x14];
    sr_cmd.extend_from_slice(&xor_bytes(&sr_plain, key));
    let mut sr_rsp_plain = Vec::new();
    sr_rsp_plain.extend_from_slice(&comm_id);
    sr_rsp_plain.extend_from_slice(&[
        0x00, 0x00, 0x03, // SF1, SF2, block count
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE,
        0xFF, 0x09, 0x04, 0x13, 0x12, 0x00, 0x00, 0x00, 0x00, 0x64, 0x00, 0x00, 0x00, 0x01, 0x01,
        0x02, 0x02, 0x9C, 0x0F, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xFF, 0x02, 0x00,
    ]);
    let mut sr_rsp = vec![0x15];
    sr_rsp.extend_from_slice(&xor_bytes(&sr_rsp_plain, key));
    transport.expect(&with_len(&sr_cmd), &with_len(&sr_rsp));

    let mut card = TypeFCard::with_identity(transport, picc_id, rtd);
    let mut cipher = AnnexBCipherAdapter::new(DummyAnnexBCipher {
        comm_id,
        xor_key: key,
    });

    let mut secure = card
        .authenticate(&[0x1008, 0x100C, 0x1014], &mut cipher)
        .unwrap();
    assert_eq!(secure.auth2_info().issue_id, Some([1, 2, 3, 4, 5, 6, 7, 8]));
    assert_eq!(secure.current_mode().unwrap(), PiccMode::Mode2);

    // 未認証サービス指定時は UnauthenticatedService エラー
    let err = secure.secure_read(0x2008, &[0]).unwrap_err();
    assert!(matches!(
        err,
        TypeFError::Core(CoreError::UnauthenticatedService { service: 0x2008 })
    ));

    secure
        .secure_write_batch()
        .write(
            0x100C,
            0,
            [
                0x09, 0x04, 0x13, 0x12, 0x00, 0x00, 0x00, 0x00, 0x64, 0x00, 0x00, 0x00, 0x01, 0x01,
                0x02, 0x02,
            ],
        )
        .unwrap()
        .decrement(0x1014, 0, 100, [0x02, 0x00])
        .unwrap()
        .execute()
        .unwrap();

    let blocks = secure
        .secure_read_batch()
        .service(0x1008, &[0])
        .unwrap()
        .service(0x100C, &[0])
        .unwrap()
        .service(0x1014, &[0])
        .unwrap()
        .execute()
        .unwrap();
    assert_eq!(PurseBlock::from_bytes(blocks[2]).value, 3996);

    drop(secure);
    card.into_inner().assert_drained();
}

// ============================================================================
// 附属書 B.5（図 B.35〜B.36）: ATTR コマンド・レスポンス
// ============================================================================

#[test]
fn annex_b5_attr_command_and_response() {
    let picc_id = PiccId([0x02, 0xFE, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
    let mut transport = MockTypeFTransport::new();
    // 図 B.35: D600 + PICC ID + CP1=08 (FSD=256), CP2=00, CP3=00
    // 図 B.36: D701 + MBLI/CID=10, RP1=83, RP2=08, RP3=00
    transport.expect(
        &with_len(&[
            0xD6, 0x00, 0x02, 0xFE, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x08, 0x00, 0x00,
        ]),
        &with_len(&[0xD7, 0x01, 0x10, 0x83, 0x08, 0x00]),
    );

    let mut card =
        TypeFCard::with_identity(transport, picc_id, ResponseTimeDescriptor::DEFAULT_SAFE);
    let rsp = card.activate_iso14443_4(&AttrParams::default()).unwrap();
    assert_eq!(rsp.header.mbli, 1);
    assert_eq!(rsp.header.cid, 0);
    assert_eq!(rsp.header.fwi, 8);
    assert!(rsp.header.nad_supported);
    assert!(rsp.header.cid_supported);
    assert_eq!(rsp.header.fsci, Some(FrameSizeCode::Bytes256));
    assert_eq!(rsp.header.max_buffer_length(), Some(256));
    assert!(rsp.infr.is_empty());
}

// ============================================================================
// 附属書 D（表 D.36 / D.38）: 戻入れアクセス (0x90 00)・ステータスフラグビットマスク
// ============================================================================

#[test]
fn annex_d_cashback_and_status_flag_bitmask() {
    let picc_id = PiccId([0x02, 0xFE, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
    let mut transport = MockTypeFTransport::new();

    // 表 D.36 手順 3: サービス 2013 への戻入れアクセス (ブロックエレメント = 90 00, amount = 0x00000100 LE)
    transport.expect(
        &with_len(&[
            0x08, 0x02, 0xFE, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x01, 0x13, 0x20, 0x01, 0x90,
            0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x01, 0x02,
        ]),
        &with_len(&[
            0x09, 0x02, 0xFE, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x00, 0x00,
        ]),
    );

    // 表 D.38: 減算エラー -> SF1 = 0x01 (b1 = 8n+0), SF2 = 0x01 (加減算誤り)
    transport.expect(
        &with_len(&[
            0x08, 0x02, 0xFE, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x01, 0x15, 0x10, 0x01, 0x80,
            0x00, 0x00, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x01, 0x01,
        ]),
        &with_len(&[
            0x09, 0x02, 0xFE, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x01, 0x01,
        ]),
    );

    let mut card =
        TypeFCard::with_identity(transport, picc_id, ResponseTimeDescriptor::DEFAULT_SAFE);
    card.cashback(0x2013, 0, 0x0100, [0x01, 0x02]).unwrap();

    let err = card
        .decrement(0x1015, 0, 0x0020_0000, [0x01, 0x01])
        .unwrap_err();
    match err {
        TypeFError::Core(CoreError::StatusFlag(sf)) => {
            assert_eq!(sf.flag1, 0x01);
            assert_eq!(sf.flag2, 0x01);
            assert_eq!(sf.location, ErrorBlockLocation::BlockMask(0x01));
            assert!(sf.location.matches_block_index(0));
            assert!(sf.location.matches_block_index(8));
            assert!(!sf.location.matches_block_index(1));
            assert_eq!(sf.kind, StatusCodeKind::PurseArithmeticError);
        }
        other => panic!("unexpected error: {other:?}"),
    }

    // 図 53: 複数ビットが立ったビットマスクの解析（b2 = 8n+1, b8 = 8n+7 -> 0x82）
    let sf = StatusFlagError::from_flags(0x82, 0x70).unwrap();
    let positions: Vec<u8> = sf.location.positions_mod8().collect();
    assert_eq!(positions, vec![1, 7]);
    assert!(sf.location.matches_block_index(1));
    assert!(sf.location.matches_block_index(9));
    assert!(sf.location.matches_block_index(7));
    assert_eq!(sf.kind, StatusCodeKind::MemoryError);

    // 0xFF はブロック非依存エラー
    let sf_ff = StatusFlagError::from_flags(0xFF, 0x71).unwrap();
    assert_eq!(sf_ff.location, ErrorBlockLocation::NonBlockSpecific);
    assert_eq!(sf_ff.kind, StatusCodeKind::WriteCountExceeded);
}

// ============================================================================
// 附属書 G & 正誤票: TNE 4 コマンドと固定 65,535 µs タイムアウト
// ============================================================================

#[test]
fn annex_g_tne_sequence_and_errata_timeout() {
    let picc_id = PiccId([0x02, 0xFE, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
    let mut transport = MockTypeFTransport::new();

    // 1. TNE_Capability (D610) -> D711 + SF(00 00) + cap(01)
    transport.expect(
        &with_len(&[0xD6, 0x10, 0x02, 0xFE, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55]),
        &with_len(&[
            0xD7, 0x11, 0x02, 0xFE, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x00, 0x00, 0x01,
        ]),
    );
    // 2. TNE_Activation (D612) -> D713 + SF(00 00) + act(03 = supported & activated)
    transport.expect(
        &with_len(&[0xD6, 0x12, 0x02, 0xFE, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55]),
        &with_len(&[
            0xD7, 0x13, 0x02, 0xFE, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x00, 0x00, 0x03,
        ]),
    );
    // 3. TNE_NonceExchange (D614) -> 正誤票によりタイムアウト固定 65_535 µs!
    transport.expect_with_timeout(
        &with_len(&[
            0xD6, 0x14, 0x02, 0xFE, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0xDE, 0xAD, 0xBE, 0xEF,
        ]),
        TNE_NONCE_EXCHANGE_TIMEOUT_US,
        &with_len(&[
            0xD7, 0x15, 0x02, 0xFE, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x00, 0x00, 0xCA, 0xFE,
            0xBA, 0xBE,
        ]),
    );
    // 4. TNE_TimingExchange (D616): PCD 応答時間 450 µs (0x01C2 -> LE C2 01) -> PICC 応答時間 420 µs (0x01A4 -> LE A4 01)
    transport.expect(
        &with_len(&[
            0xD6, 0x16, 0x02, 0xFE, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0xC2, 0x01,
        ]),
        &with_len(&[
            0xD7, 0x17, 0x02, 0xFE, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x00, 0x00, 0xA4, 0x01,
        ]),
    );

    let mut card =
        TypeFCard::with_identity(transport, picc_id, ResponseTimeDescriptor::DEFAULT_SAFE);
    let res = card
        .verify_proximity_with(
            [0xDE, 0xAD, 0xBE, 0xEF],
            TneOptions::default(),
            |c, nonce| (450, c.tne_nonce_exchange(nonce)),
        )
        .unwrap();

    assert_eq!(res.pcd_nonce, [0xDE, 0xAD, 0xBE, 0xEF]);
    assert_eq!(res.picc_nonce, [0xCA, 0xFE, 0xBA, 0xBE]);
    assert_eq!(res.pcd_response_time_us, 450);
    assert_eq!(res.picc_response_time_us, 420);
    card.into_inner().assert_drained();
}

// ============================================================================
// ブロックリスト自動選択（2B vs 3B LE）、動的タイムアウト、CRC、事前バリデーション
// ============================================================================

#[test]
fn block_element_auto_2byte_and_3byte_le() {
    let mut buf = [0u8; 4];

    // ブロック 255 -> 2 バイト型 (b8 = 1)
    let len2 = BlockElement::new(2, 255).encode(&mut buf).unwrap();
    assert_eq!(len2, 2);
    assert_eq!(&buf[..2], &[0x82, 0xFF]);

    // ブロック 256 (0x0100) -> 3 バイト型 (b8 = 0, LE = 00 01)
    let len3 = BlockElement::new(2, 0x0100).encode(&mut buf).unwrap();
    assert_eq!(len3, 3);
    assert_eq!(&buf[..3], &[0x02, 0x00, 0x01]);

    // ブロック 0x1234 -> 3 バイト型 LE = 34 12
    let len3b = BlockElement::new(0, 0x1234).encode(&mut buf).unwrap();
    assert_eq!(len3b, 3);
    assert_eq!(&buf[..3], &[0x00, 0x34, 0x12]);
}

#[test]
fn dynamic_timeout_calculation_and_protocol_capability() {
    // RTD = FFFF 10 20 30 40 50 FF (図 B.4 / 表 B.1)
    let rtd = ResponseTimeDescriptor([0xFF, 0xFF, 0x10, 0x20, 0x30, 0x40, 0x50, 0xFF]);

    // B3 = 0x10 (E=0, B=2, A=0), n=5 -> T * (3*5 + 1) = T * 16 ≈ 4833.04 µs -> ceil = 4834 µs
    assert_eq!(
        rtd.timeout_us(CommandTiming::RequestService { file_count: 5 }),
        4834
    );
    // B6 = 0x40 (E=1, B=0, A=0), n=3 -> T * (3 + 1) * 4 = T * 16 ≈ 4833.04 µs -> ceil = 4834 µs
    assert_eq!(rtd.timeout_us(CommandTiming::Read { block_count: 3 }), 4834);
    // TNE_NonceExchange -> 固定 65,535 µs
    assert_eq!(rtd.timeout_us(CommandTiming::TneNonceExchange), 65_535);
    // 拡張コマンドデフォルト (0xFF, n=0) -> T * 8 * 64 = T * 512 ≈ 154657.2 µs -> ceil = 154658 µs
    assert_eq!(max_response_time_us(0xFF, 0), 154_658);

    // 図 B.16: リクエストデータ "0083" -> 伝送プロトコル能力
    let req_rsp = with_len(&[
        0x01, 0x02, 0xFE, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0xFF, 0xFF, 0x10, 0x20, 0x30, 0x40,
        0x50, 0xFF, 0x00, 0x83,
    ]);
    let parsed = commands::decode_req_response(&req_rsp, RequestCode::ProtocolCapability).unwrap();
    match parsed.request_data {
        Some(RequestData::ProtocolCapability(cap)) => {
            assert_eq!(cap.edc_mode, EdcMode::Jis2010Only);
            assert!(cap.auto_bitrate_detect);
            assert!(cap.supports_fc32);
            assert!(cap.supports_fc64);
        }
        other => panic!("unexpected request_data: {other:?}"),
    }

    // CRC-16/XMODEM 標準チェック値 ("123456789" -> 0x31C3)
    assert_eq!(crc16_jis6319(b"123456789"), 0x31C3);
}

#[test]
fn pre_transmission_access_control_validation() {
    // 認証必須サービス (0x1008) に対する平文 Read は送信前エラー
    assert!(ServiceCode(0x1008).validate_plain_read().is_err());
    // リードオンリサービス (0x100B) に対する平文 Write は送信前エラー
    assert!(ServiceCode(0x100B).validate_plain_write(0).is_err());
    // 循環サービス (0x100D) に対するブロック番号 != 0 の書込みは送信前エラー
    assert!(ServiceCode(0x100D).validate_plain_write(1).is_err());
    assert!(ServiceCode(0x100D).validate_plain_write(0).is_ok());
    // 減算専用サービス (0x1015) に対する戻入れはエラー、減算は OK
    assert!(ServiceCode(0x1015).validate_decrement(false).is_ok());
    assert!(ServiceCode(0x1015).validate_cashback(false).is_err());
}

// ============================================================================
// ISO/IEC 7816-4（6C XX / 61 XX 自動ハンドリング）、Type A Memory、ATR パーサ
// ============================================================================

struct MockApduTransport {
    exchanges: VecDeque<(Vec<u8>, Vec<u8>)>,
}

impl ApduTransport for MockApduTransport {
    type Error = &'static str;

    fn transmit_apdu(&mut self, apdu: &[u8]) -> Result<Vec<u8>, Self::Error> {
        let (exp, rsp) = self.exchanges.pop_front().expect("unexpected APDU");
        assert_eq!(apdu, exp.as_slice());
        Ok(rsp)
    }
}

#[test]
fn iso7816_auto_handles_6c_and_61_chaining() {
    let mut mock = MockApduTransport {
        exchanges: VecDeque::new(),
    };
    // 初回 GET DATA (Le=00) -> 6C 04 (正しい Le=4 で再送)
    mock.exchanges
        .push_back((vec![0x00, 0xCA, 0x00, 0x45, 0x00], vec![0x6C, 0x04]));
    // 再送 (Le=04) -> 先頭 2B + 61 02 (残り 2B を GET RESPONSE で取得)
    mock.exchanges.push_back((
        vec![0x00, 0xCA, 0x00, 0x45, 0x04],
        vec![0xAA, 0xBB, 0x61, 0x02],
    ));
    // GET RESPONSE (00 C0 00 00 02) -> 残り 2B + 90 00
    mock.exchanges.push_back((
        vec![0x00, 0xC0, 0x00, 0x00, 0x02],
        vec![0xCC, 0xDD, 0x90, 0x00],
    ));
    // VERIFY PIN 失敗 -> 63 C2 (残り 2 回)
    mock.exchanges.push_back((
        vec![0x00, 0x20, 0x00, 0x80, 0x04, b'1', b'2', b'3', b'4'],
        vec![0x63, 0xC2],
    ));

    let mut card = Iso7816Card::new(mock);
    let data = card.get_data(0x00, 0x45).unwrap();
    assert_eq!(data, vec![0xAA, 0xBB, 0xCC, 0xDD]);

    let pin_err = card.verify_pin(0x80, b"1234").unwrap_err();
    assert!(matches!(
        pin_err,
        nfctap_core::iso7816::ApduError::Core(CoreError::Iso7816Status(
            Iso7816StatusError::VerificationFailed { retries_left: 2 }
        ))
    ));
}

#[test]
fn iso7816_pin_status_and_chaining_limit() {
    use nfctap_core::iso7816::{ApduError, PinStatus};

    let mut mock = MockApduTransport {
        exchanges: VecDeque::new(),
    };
    // Empty VERIFY -> 90 00 (already verified)
    mock.exchanges
        .push_back((vec![0x00, 0x20, 0x00, 0x80], vec![0x90, 0x00]));
    // Empty VERIFY -> 63 C2 (2 retries remaining)
    mock.exchanges
        .push_back((vec![0x00, 0x20, 0x00, 0x80], vec![0x63, 0xC2]));

    let mut card = Iso7816Card::new(mock);
    assert_eq!(card.pin_retries_left(0x80).unwrap(), PinStatus::Verified);
    assert_eq!(
        card.pin_retries_left(0x80).unwrap(),
        PinStatus::RetriesLeft(2)
    );

    // 61 XX chaining beyond the 64-round safety limit must return ResponseChainingExceeded
    let mut loop_mock = MockApduTransport {
        exchanges: VecDeque::new(),
    };
    loop_mock
        .exchanges
        .push_back((vec![0x00, 0xCA, 0x00, 0x45, 0x00], vec![0x01, 0x61, 0x01]));
    for _ in 0..64 {
        loop_mock
            .exchanges
            .push_back((vec![0x00, 0xC0, 0x00, 0x00, 0x01], vec![0x02, 0x61, 0x01]));
    }
    let mut loop_card = Iso7816Card::new(loop_mock);
    let err = loop_card.get_data(0x00, 0x45).unwrap_err();
    assert!(matches!(
        err,
        ApduError::Core(CoreError::ResponseChainingExceeded { max_rounds: 64 })
    ));
}

#[test]
fn type_a_memory_pseudo_apdus() {
    let mut mock = MockApduTransport {
        exchanges: VecDeque::new(),
    };
    mock.exchanges.push_back((
        vec![0xFF, 0xCA, 0x00, 0x00, 0x00],
        vec![0x04, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x90, 0x00],
    ));
    mock.exchanges.push_back((
        vec![
            0xFF, 0x82, 0x00, 0x00, 0x06, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        ],
        vec![0x90, 0x00],
    ));
    mock.exchanges.push_back((
        vec![0xFF, 0x86, 0x00, 0x00, 0x05, 0x01, 0x00, 0x04, 0x60, 0x00],
        vec![0x90, 0x00],
    ));
    mock.exchanges.push_back((
        vec![0xFF, 0xB0, 0x00, 0x04, 0x10],
        vec![0x42; 16].into_iter().chain([0x90, 0x00]).collect(),
    ));

    let mut card = TypeAMemoryCard::new(mock);
    assert_eq!(
        card.uid().unwrap(),
        vec![0x04, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66]
    );
    card.load_key(0, &[0xFF; 6]).unwrap();
    card.authenticate(4, MifareKeyType::KeyA, 0).unwrap();
    assert_eq!(card.read_blocks(4, 16).unwrap(), vec![0x42; 16]);
}

#[test]
fn pcsc_part3_atr_classification() {
    // FeliCa ATR (SS=0x11, NN=0x003B)
    let felica_atr = [
        0x3B, 0x8F, 0x80, 0x01, 0x80, 0x4F, 0x0C, 0xA0, 0x00, 0x00, 0x03, 0x06, 0x11, 0x00, 0x3B,
        0x00, 0x00, 0x00, 0x00, 0x42,
    ];
    let info = parse_atr(&felica_atr);
    assert_eq!(info.kind, CardKind::TypeF);
    assert_eq!(info.storage_card, Some(StorageCardType::FeliCa));

    // MIFARE Ultralight / NTAG ATR (SS=0x03, NN=0x0003)
    let ntag_atr = [
        0x3B, 0x8F, 0x80, 0x01, 0x80, 0x4F, 0x0C, 0xA0, 0x00, 0x00, 0x03, 0x06, 0x03, 0x00, 0x03,
        0x00, 0x00, 0x00, 0x00, 0x68,
    ];
    let info = parse_atr(&ntag_atr);
    assert_eq!(info.kind, CardKind::TypeAMemory);
    assert_eq!(
        info.storage_card,
        Some(StorageCardType::MifareUltralightOrNtag)
    );

    // ISO 14443-4 Type B (マイナンバーカード等の汎用 T=CL ATR)
    let type_b_atr = [
        0x3B, 0x88, 0x80, 0x01, 0x00, 0x00, 0x00, 0x00, 0x77, 0x81, 0x80, 0x00, 0x6E,
    ];
    let info = parse_atr(&type_b_atr);
    assert_eq!(info.kind, CardKind::Iso7816);
    assert_eq!(info.storage_card, None);

    // Extended APDU エンコード確認
    let cmd = CommandApdu::new(0x00, 0xB0, 0x00, 0x00).with_le(512);
    assert_eq!(
        cmd.to_vec().unwrap(),
        vec![0x00, 0xB0, 0x00, 0x00, 0x00, 0x02, 0x00]
    );
}

#[test]
fn read_blocks_auto_chunking_boundaries() {
    let picc_id = PiccId([0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08]);
    let svc = 0x090Fu16; // 非暗号読出し可（循環リードオンリ）
    let mut transport = MockTypeFTransport::new();

    // 10 ブロック（0..10）をデフォルトチャンク 4 で読み出す -> 4 + 4 + 2 の 3 回に自動分割
    let build_read_req = |blocks: &[u16]| {
        let mut msg = vec![0x06];
        msg.extend_from_slice(&picc_id.0);
        msg.push(0x01); // service count
        msg.extend_from_slice(&svc.to_le_bytes());
        msg.push(blocks.len() as u8);
        for &b in blocks {
            msg.push(0x80);
            msg.push(b as u8);
        }
        with_len(&msg)
    };
    let build_read_rsp = |blocks: &[u16]| {
        let mut msg = vec![0x07];
        msg.extend_from_slice(&picc_id.0);
        msg.extend_from_slice(&[0x00, 0x00]); // SF1=0, SF2=0
        msg.push(blocks.len() as u8);
        for &b in blocks {
            msg.extend_from_slice(&[b as u8; 16]);
        }
        with_len(&msg)
    };

    transport.expect(
        &build_read_req(&[0, 1, 2, 3]),
        &build_read_rsp(&[0, 1, 2, 3]),
    );
    transport.expect(
        &build_read_req(&[4, 5, 6, 7]),
        &build_read_rsp(&[4, 5, 6, 7]),
    );
    transport.expect(&build_read_req(&[8, 9]), &build_read_rsp(&[8, 9]));

    let mut card =
        TypeFCard::with_identity(transport, picc_id, ResponseTimeDescriptor::DEFAULT_SAFE);

    // 境界 1: 空スライスはコマンド送信なしで空 Vec
    assert!(card.read_blocks(svc, &[]).unwrap().is_empty());

    // 境界 2: chunk_size == 0 は InvalidParameter エラー
    assert!(matches!(
        card.read_blocks_chunked(svc, &[0], 0),
        Err(TypeFError::Core(CoreError::InvalidParameter(_)))
    ));

    // 境界 3: 10 ブロック読出し（4 + 4 + 2 へ自動分割して 10 ブロック連結）
    let all: Vec<u16> = (0..10).collect();
    let result = card.read_blocks(svc, &all).unwrap();
    assert_eq!(result.len(), 10);
    for (idx, block) in result.iter().enumerate() {
        assert_eq!(*block, [idx as u8; 16]);
    }
    card.into_inner().assert_drained();
}

#[test]
fn search_service_code_enumeration() {
    let picc_id = PiccId([0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08]);
    let mut transport = MockTypeFTransport::new();

    // Index 0 -> Area (area_code=0x0000, end=0xFFFE)
    transport.expect(
        &with_len(&[
            0x0A, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x00, 0x00,
        ]),
        &with_len(&[
            0x0B, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x00, 0x00, 0xFE, 0xFF,
        ]),
    );
    // Index 1 -> Service 0x090F (LE: 0F 09)
    transport.expect(
        &with_len(&[
            0x0A, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x01, 0x00,
        ]),
        &with_len(&[
            0x0B, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x0F, 0x09,
        ]),
    );
    // Index 2 -> Terminator 0xFFFF
    transport.expect(
        &with_len(&[
            0x0A, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x02, 0x00,
        ]),
        &with_len(&[
            0x0B, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0xFF, 0xFF,
        ]),
    );

    let mut card =
        TypeFCard::with_identity(transport, picc_id, ResponseTimeDescriptor::DEFAULT_SAFE);
    let entries = card.list_services().unwrap();
    assert_eq!(
        entries,
        vec![
            SearchServiceEntry::Area {
                area_code: 0x0000,
                end_service_code: 0xFFFE,
            },
            SearchServiceEntry::Service(ServiceCode(0x090F)),
        ]
    );
    card.into_inner().assert_drained();
}

#[test]
fn request_system_code_decodes_multiple_systems_be() {
    let picc_id = PiccId([0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08]);
    let mut transport = MockTypeFTransport::new();

    // 0x0C -> 0x0D: 2 systems (0x0003, 0xFE00) in Big-Endian
    transport.expect(
        &with_len(&[0x0C, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08]),
        &with_len(&[
            0x0D, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x02, 0x00, 0x03, 0xFE, 0x00,
        ]),
    );

    let mut card =
        TypeFCard::with_identity(transport, picc_id, ResponseTimeDescriptor::DEFAULT_SAFE);
    let systems = card.request_system_codes().unwrap();
    assert_eq!(systems, vec![SystemCode(0x0003), SystemCode(0xFE00)]);
    card.into_inner().assert_drained();
}

#[test]
fn type3_felica_lite_ndef_read() {
    let picc_id = PiccId([0x01, 0x2E, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF]);
    let pmm = [0x01, 0x20, 0x22, 0x04, 0x27, 0x67, 0x4E, 0xFF];
    let ndef_payload = b"\xD1\x01\x0B\x55\x04nfctap.dev";
    let mut aib = [0u8; 16];
    aib[0] = 0x10;
    aib[13] = ndef_payload.len() as u8;
    let mut blk1 = [0u8; 16];
    blk1[..ndef_payload.len()].copy_from_slice(ndef_payload);

    let mut transport = MockTypeFTransport::new();
    // 1. Poll System 0x12FC
    let mut poll_rsp = vec![0x01];
    poll_rsp.extend_from_slice(&picc_id.0);
    poll_rsp.extend_from_slice(&pmm);
    transport.expect(
        &with_len(&[0x00, 0x12, 0xFC, 0x00, 0x00]),
        &with_len(&poll_rsp),
    );
    // 2. Read AIB (Service 0x000B -> LE 0B 00, Block 0 -> 80 00)
    let mut aib_rsp = vec![0x07];
    aib_rsp.extend_from_slice(&picc_id.0);
    aib_rsp.extend_from_slice(&[0x00, 0x00, 0x01]);
    aib_rsp.extend_from_slice(&aib);
    transport.expect(
        &with_len(&[
            0x06, 0x01, 0x2E, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF, 0x01, 0x0B, 0x00, 0x01, 0x80,
            0x00,
        ]),
        &with_len(&aib_rsp),
    );
    // 3. Read Block 1
    let mut data_rsp = vec![0x07];
    data_rsp.extend_from_slice(&picc_id.0);
    data_rsp.extend_from_slice(&[0x00, 0x00, 0x01]);
    data_rsp.extend_from_slice(&blk1);
    transport.expect(
        &with_len(&[
            0x06, 0x01, 0x2E, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF, 0x01, 0x0B, 0x00, 0x01, 0x80,
            0x01,
        ]),
        &with_len(&data_rsp),
    );

    let mut card = TypeFCard::new(transport);
    let ndef = card.read_type3_ndef().unwrap();
    assert_eq!(ndef, ndef_payload);
    card.into_inner().assert_drained();
}

#[test]
fn type5_iso15693_atr_classification() {
    // Sony RC-S300 NXP ICODE SLIX ATR (SS=0x0C, NN=0x003D)
    let atr_sony = [
        0x3B, 0x8F, 0x80, 0x01, 0x80, 0x4F, 0x0C, 0xA0, 0x00, 0x00, 0x03, 0x06, 0x0C, 0x00, 0x3D,
        0x00, 0x00, 0x00, 0x00, 0x59,
    ];
    let info = parse_atr(&atr_sony);
    assert_eq!(info.kind, CardKind::Type5);
    assert_eq!(
        info.storage_card,
        Some(StorageCardType::Iso15693 { card_name: 0x003D })
    );

    // PC/SC Part 3 standard ISO 15693 Part 3 ATR (SS=0x0B)
    let atr_std = [
        0x3B, 0x8F, 0x80, 0x01, 0x80, 0x4F, 0x0C, 0xA0, 0x00, 0x00, 0x03, 0x06, 0x0B, 0x00, 0x14,
        0x00, 0x00, 0x00, 0x00, 0x70,
    ];
    let info_std = parse_atr(&atr_std);
    assert_eq!(info_std.kind, CardKind::Type5);
    assert_eq!(
        info_std.storage_card,
        Some(StorageCardType::Iso15693 { card_name: 0x0014 })
    );
}

#[test]
fn type_f_poll_system_and_read_block_shortcuts() {
    let picc_id = PiccId([0x01, 0x2E, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF]);
    let pmm = [0x01, 0x20, 0x22, 0x04, 0x27, 0x67, 0x4E, 0xFF];
    let block0 = [0xAA; 16];

    let mut transport = MockTypeFTransport::new();
    let mut poll_rsp = vec![0x01];
    poll_rsp.extend_from_slice(&picc_id.0);
    poll_rsp.extend_from_slice(&pmm);
    transport.expect(
        &with_len(&[0x00, 0x00, 0x03, 0x00, 0x00]),
        &with_len(&poll_rsp),
    );
    let mut read_rsp = vec![0x07];
    read_rsp.extend_from_slice(&picc_id.0);
    read_rsp.extend_from_slice(&[0x00, 0x00, 0x01]);
    read_rsp.extend_from_slice(&block0);
    transport.expect(
        &with_len(&[
            0x06, 0x01, 0x2E, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF, 0x01, 0x0F, 0x09, 0x01, 0x80,
            0x00,
        ]),
        &with_len(&read_rsp),
    );

    let mut card = TypeFCard::new(transport);
    let poll = card.poll_system(0x0003).unwrap();
    assert_eq!(poll.picc_id, picc_id);
    let blk = card.read_block(0x090F, 0).unwrap();
    assert_eq!(blk, block0);
    card.into_inner().assert_drained();
}

#[test]
fn type_f_read_services_shortcut() {
    let picc_id = PiccId([0x01, 0x2E, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF]);
    let pmm = [0x01, 0x20, 0x22, 0x04, 0x27, 0x67, 0x4E, 0xFF];
    let block0 = [0x11; 16];
    let block1 = [0x22; 16];

    let mut transport = MockTypeFTransport::new();
    let mut poll_rsp = vec![0x01];
    poll_rsp.extend_from_slice(&picc_id.0);
    poll_rsp.extend_from_slice(&pmm);
    transport.expect(
        &with_len(&[0x00, 0x83, 0x65, 0x00, 0x00]),
        &with_len(&poll_rsp),
    );
    let mut read_rsp = vec![0x07];
    read_rsp.extend_from_slice(&picc_id.0);
    read_rsp.extend_from_slice(&[0x00, 0x00, 0x02]);
    read_rsp.extend_from_slice(&block0);
    read_rsp.extend_from_slice(&block1);
    transport.expect(
        &with_len(&[
            0x06, 0x01, 0x2E, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF, 0x02, 0xCB, 0x09, 0x0B, 0x0A,
            0x02, 0x80, 0x00, 0x81, 0x03,
        ]),
        &with_len(&read_rsp),
    );

    let mut card = TypeFCard::new(transport);
    card.poll_system(0x8365).unwrap();
    let blocks = card
        .read_services(&[(0x09CB, &[0]), (0x0A0B, &[3])])
        .unwrap();
    assert_eq!(blocks, vec![block0, block1]);
    card.into_inner().assert_drained();
}
