//! Zero-allocation (`--no-default-features`, no-`alloc`) end-to-end tests for
//! `RawTypeFCard`, `RawIso7816Card`, `RawTypeAMemoryCard`, NTAG21x capacity detection,
//! and Type 2 Tag NDEF TLV read/write.

use nfctap_core::CoreError;
use nfctap_core::error::{Iso7816StatusError, StatusFlagError};
use nfctap_core::iso7816::{ApduError, CommandApdu, PinStatus, RawApduTransport, RawIso7816Card};
use nfctap_core::type_a::{
    MifareKeyType, NtagCapabilityContainer, NtagVariant, RawTypeAMemoryCard, decode_ndef_tlv,
    encode_ndef_tlv_into,
};
use nfctap_core::type_f::{
    BlockElement, FileId, PiccId, PiccMode, RawTypeFCard, RawTypeFTransport, RequestCode,
    ServiceCode, SystemCode, TimeSlot, TypeFError,
};

#[test]
fn error_types_implement_core_error_without_std() {
    fn assert_core_error<E: core::error::Error>() {}

    assert_core_error::<CoreError>();
    assert_core_error::<StatusFlagError>();
    assert_core_error::<Iso7816StatusError>();
    assert_core_error::<TypeFError<core::fmt::Error>>();
    assert_core_error::<ApduError<core::fmt::Error>>();
}

// ============================================================================
// Mock RawTypeFTransport (zero heap allocation)
// ============================================================================

struct MockRawTypeFTransport {
    picc_id: [u8; 8],
    pmm: [u8; 8],
    written_block: [u8; 16],
}

impl MockRawTypeFTransport {
    const fn new() -> Self {
        Self {
            picc_id: [0x01, 0x2E, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF],
            pmm: [0x01, 0x20, 0x22, 0x04, 0x27, 0x67, 0x4E, 0xFF],
            written_block: [0u8; 16],
        }
    }
}

impl RawTypeFTransport for MockRawTypeFTransport {
    type Error = &'static str;

    fn transceive_raw(
        &mut self,
        tx: &[u8],
        rx: &mut [u8],
        _timeout_us: u64,
    ) -> Result<usize, Self::Error> {
        if tx.len() < 2 {
            return Err("empty frame");
        }
        match tx[1] {
            // REQ (0x00) -> RSP_REQ (0x01) + IDm(8) + PMm(8) + SystemCode(2)
            0x00 => {
                let needed = 20;
                if rx.len() < needed {
                    return Ok(needed); // Trigger caller's BufferTooSmall check
                }
                rx[0] = needed as u8;
                rx[1] = 0x01;
                rx[2..10].copy_from_slice(&self.picc_id);
                rx[10..18].copy_from_slice(&self.pmm);
                rx[18..20].copy_from_slice(&[0x00, 0x03]);
                Ok(needed)
            }
            // RequestService (0x02) -> RSP (0x03) + IDm(8) + count(1) + versions(2*n)
            0x02 => {
                let count = tx[10] as usize;
                let needed = 11 + count * 2;
                if rx.len() < needed {
                    return Ok(needed);
                }
                rx[0] = needed as u8;
                rx[1] = 0x03;
                rx[2..10].copy_from_slice(&self.picc_id);
                rx[10] = count as u8;
                for i in 0..count {
                    let off = 11 + i * 2;
                    if i == 0 {
                        rx[off..off + 2].copy_from_slice(&0x0001u16.to_le_bytes());
                    } else {
                        rx[off..off + 2].copy_from_slice(&0xFFFFu16.to_le_bytes());
                    }
                }
                Ok(needed)
            }
            // RequestResponse (0x04) -> RSP (0x05) + IDm(8) + mode(1)
            0x04 => {
                let needed = 11;
                if rx.len() < needed {
                    return Ok(needed);
                }
                rx[0] = needed as u8;
                rx[1] = 0x05;
                rx[2..10].copy_from_slice(&self.picc_id);
                rx[10] = 0x00; // Mode 0
                Ok(needed)
            }
            // Read (0x06) -> RSP (0x07) + IDm(8) + SF1 + SF2 + count + blocks
            0x06 => {
                let num_services = tx[10] as usize;
                let num_blocks = tx[11 + num_services * 2] as usize;
                let needed = 13 + num_blocks * 16;
                if rx.len() < needed {
                    return Ok(needed);
                }
                rx[0] = needed as u8;
                rx[1] = 0x07;
                rx[2..10].copy_from_slice(&self.picc_id);
                rx[10] = 0x00;
                rx[11] = 0x00;
                rx[12] = num_blocks as u8;
                for i in 0..num_blocks {
                    let off = 13 + i * 16;
                    rx[off..off + 16].copy_from_slice(&self.written_block);
                    rx[off] = i as u8;
                }
                Ok(needed)
            }
            // Write (0x08) -> RSP (0x09) + IDm(8) + SF1 + SF2
            0x08 => {
                let data_start = tx.len() - 16;
                self.written_block.copy_from_slice(&tx[data_start..]);
                let needed = 12;
                if rx.len() < needed {
                    return Ok(needed);
                }
                rx[0] = needed as u8;
                rx[1] = 0x09;
                rx[2..10].copy_from_slice(&self.picc_id);
                rx[10] = 0x00;
                rx[11] = 0x00;
                Ok(needed)
            }
            // RequestSystemCode (0x0C) -> RSP (0x0D) + IDm(8) + count + codes(BE)
            0x0C => {
                let needed = 15;
                if rx.len() < needed {
                    return Ok(needed);
                }
                rx[0] = needed as u8;
                rx[1] = 0x0D;
                rx[2..10].copy_from_slice(&self.picc_id);
                rx[10] = 2;
                rx[11..13].copy_from_slice(&[0x00, 0x03]);
                rx[13..15].copy_from_slice(&[0xFE, 0x00]);
                Ok(needed)
            }
            _ => Err("unsupported Type F command"),
        }
    }
}

#[test]
fn raw_type_f_card_end_to_end_and_buffer_checks() {
    let mut tx_buf = [0u8; 255];
    let mut rx_buf = [0u8; 255];
    let mut card = RawTypeFCard::new(MockRawTypeFTransport::new(), &mut tx_buf, &mut rx_buf);

    let poll = card
        .polling(
            SystemCode::WILDCARD,
            RequestCode::SystemCode,
            TimeSlot::Slots1,
        )
        .unwrap();
    assert_eq!(
        poll.picc_id,
        PiccId([0x01, 0x2E, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF])
    );

    let mut versions = [None; 2];
    let vc = card
        .request_service(&[FileId(0x090F), FileId(0x1234)], &mut versions)
        .unwrap();
    assert_eq!(vc, 2);
    assert_eq!(versions, [Some(0x0001), None]);

    assert_eq!(card.current_mode().unwrap(), PiccMode::Mode0);

    let block_data = [[0xA5u8; 16]];
    card.write_without_encryption(
        &[ServiceCode(0x0009)],
        &[BlockElement::new(0, 0)],
        &block_data,
    )
    .unwrap();

    let mut out_blocks = [[0u8; 16]; 2];
    let read_count = card
        .read_without_encryption(
            &[ServiceCode(0x000B)],
            &[BlockElement::new(0, 0), BlockElement::new(0, 1)],
            &mut out_blocks,
        )
        .unwrap();
    assert_eq!(read_count, 2);
    assert_eq!(out_blocks[0][0], 0);
    assert_eq!(out_blocks[0][1..], [0xA5u8; 15]);
    assert_eq!(out_blocks[1][0], 1);

    // Undersized out_blocks must return BufferTooSmall without panicking
    let mut too_small_blocks = [[0u8; 16]; 1];
    let err = card
        .read_without_encryption(
            &[ServiceCode(0x000B)],
            &[BlockElement::new(0, 0), BlockElement::new(0, 1)],
            &mut too_small_blocks,
        )
        .unwrap_err();
    assert!(matches!(
        err,
        TypeFError::Core(CoreError::BufferTooSmall {
            needed: 2,
            available: 1
        })
    ));

    let mut sys_codes = [SystemCode(0); 4];
    let sc_count = card.request_system_code(&mut sys_codes).unwrap();
    assert_eq!(sc_count, 2);
    assert_eq!(sys_codes[0], SystemCode(0x0003));
    assert_eq!(sys_codes[1], SystemCode(0xFE00));

    // Undersized tx_buf / rx_buf must return BufferTooSmall without panicking
    let mut tiny_tx = [0u8; 4];
    let mut ok_rx = [0u8; 64];
    let mut tiny_card = RawTypeFCard::new(MockRawTypeFTransport::new(), &mut tiny_tx, &mut ok_rx);
    let err = tiny_card
        .polling(
            SystemCode::WILDCARD,
            RequestCode::SystemCode,
            TimeSlot::Slots1,
        )
        .unwrap_err();
    assert!(matches!(
        err,
        TypeFError::Core(CoreError::BufferTooSmall {
            needed: 6,
            available: 4
        })
    ));

    let mut ok_tx = [0u8; 64];
    let mut tiny_rx = [0u8; 8];
    let mut tiny_rx_card =
        RawTypeFCard::new(MockRawTypeFTransport::new(), &mut ok_tx, &mut tiny_rx);
    let err = tiny_rx_card
        .polling(
            SystemCode::WILDCARD,
            RequestCode::SystemCode,
            TimeSlot::Slots1,
        )
        .unwrap_err();
    assert!(matches!(
        err,
        TypeFError::Core(CoreError::BufferTooSmall {
            needed: 20,
            available: 8
        })
    ));
}

// ============================================================================
// Mock RawApduTransport for ISO 7816-4 (61 XX chaining + 6C XX retry + PIN)
// ============================================================================

struct MockRawIso7816 {
    pending_more: [u8; 4],
    pending_len: usize,
    pin_verified: bool,
}

impl MockRawIso7816 {
    const fn new() -> Self {
        Self {
            pending_more: [0; 4],
            pending_len: 0,
            pin_verified: false,
        }
    }
}

impl RawApduTransport for MockRawIso7816 {
    type Error = &'static str;

    fn transmit_apdu_raw(&mut self, apdu: &[u8], rx: &mut [u8]) -> Result<usize, Self::Error> {
        let write_rsp = |buf: &mut [u8], data: &[u8], sw: [u8; 2]| -> Result<usize, &'static str> {
            let total = data.len() + 2;
            if buf.len() < total {
                return Ok(total); // Trigger BufferTooSmall in caller
            }
            buf[..data.len()].copy_from_slice(data);
            buf[data.len()..total].copy_from_slice(&sw);
            Ok(total)
        };

        // SELECT AID with FCI -> 61 02 chaining
        if apdu.starts_with(&[0x00, 0xA4, 0x04, 0x00]) {
            self.pending_more[..2].copy_from_slice(&[0xCC, 0xDD]);
            self.pending_len = 2;
            return write_rsp(rx, &[0xAA, 0xBB], [0x61, 0x02]);
        }
        // SELECT AID without FCI or SELECT EF
        if apdu.starts_with(&[0x00, 0xA4]) {
            return write_rsp(rx, &[], [0x90, 0x00]);
        }
        // GET RESPONSE
        if apdu.starts_with(&[0x00, 0xC0]) {
            let len = self.pending_len;
            self.pending_len = 0;
            return write_rsp(rx, &self.pending_more[..len], [0x90, 0x00]);
        }
        // READ BINARY: return 6C 06 if Le != 6, else 6 bytes
        if apdu.starts_with(&[0x00, 0xB0, 0x00, 0x00]) && apdu.len() == 5 {
            if apdu[4] != 6 {
                return write_rsp(rx, &[], [0x6C, 0x06]);
            }
            return write_rsp(rx, b"NO_STD", [0x90, 0x00]);
        }
        // VERIFY PIN
        if apdu.starts_with(&[0x00, 0x20, 0x00, 0x80]) {
            if apdu.len() == 4 {
                return if self.pin_verified {
                    write_rsp(rx, &[], [0x90, 0x00])
                } else {
                    write_rsp(rx, &[], [0x63, 0xC3])
                };
            }
            if apdu.len() == 9 && &apdu[5..9] == b"1234" {
                self.pin_verified = true;
                return write_rsp(rx, &[], [0x90, 0x00]);
            }
            return write_rsp(rx, &[], [0x63, 0xC2]);
        }
        write_rsp(rx, &[], [0x6D, 0x00])
    }
}

#[test]
fn raw_iso7816_card_chaining_retry_and_buffer_checks() {
    let mut tx_buf = [0u8; 64];
    let mut rx_buf = [0u8; 64];
    let mut card = RawIso7816Card::new(MockRawIso7816::new(), &mut tx_buf, &mut rx_buf);

    card.select_aid(&[0xD2, 0x76, 0x00, 0x00, 0x85, 0x01, 0x01])
        .unwrap();

    // 61 XX GET RESPONSE chaining into caller-provided buffer
    let mut fci = [0u8; 8];
    let fci_len = card
        .select_aid_with_fci_into(&[0xD2, 0x76, 0x00, 0x00, 0x85, 0x01, 0x01], &mut fci)
        .unwrap();
    assert_eq!(&fci[..fci_len], &[0xAA, 0xBB, 0xCC, 0xDD]);

    // Undersized output buffer during 61 XX chaining -> BufferTooSmall
    let mut short_fci = [0u8; 3];
    let err = card
        .select_aid_with_fci_into(&[0xD2, 0x76, 0x00, 0x00, 0x85, 0x01, 0x01], &mut short_fci)
        .unwrap_err();
    assert!(matches!(
        err,
        ApduError::Core(CoreError::BufferTooSmall {
            needed: 4,
            available: 3
        })
    ));

    // 6C XX Le retry
    card.select_ef(0xE104).unwrap();
    let mut file_buf = [0u8; 16];
    let read_len = card.read_binary_into(0, &mut file_buf).unwrap();
    assert_eq!(&file_buf[..read_len], b"NO_STD");

    // PIN status & verify
    assert_eq!(
        card.pin_retries_left(0x80).unwrap(),
        PinStatus::RetriesLeft(3)
    );
    card.verify_pin(0x80, b"1234").unwrap();
    assert_eq!(card.pin_retries_left(0x80).unwrap(), PinStatus::Verified);

    // Undersized tx_buf -> BufferTooSmall
    let mut tiny_tx = [0u8; 3];
    let mut ok_rx = [0u8; 32];
    let mut tiny_card = RawIso7816Card::new(MockRawIso7816::new(), &mut tiny_tx, &mut ok_rx);
    let cmd = CommandApdu::new(0x00, 0xB0, 0x00, 0x00).with_le(6);
    let err = tiny_card.transmit_into(&cmd, &mut file_buf).unwrap_err();
    assert!(matches!(
        err,
        ApduError::Core(CoreError::BufferTooSmall {
            needed: 5,
            available: 3
        })
    ));
}

// ============================================================================
// Mock NTAG21x Tag (zero heap allocation) for RawTypeAMemoryCard + NDEF tests
// ============================================================================

struct MockNtagMemory<const SIZE: usize> {
    mem: [u8; SIZE],
}

impl<const SIZE: usize> MockNtagMemory<SIZE> {
    fn new_with_cc(cc: [u8; 4]) -> Self {
        let mut mem = [0u8; SIZE];
        mem[12..16].copy_from_slice(&cc);
        Self { mem }
    }
}

impl<const SIZE: usize> RawApduTransport for MockNtagMemory<SIZE> {
    type Error = &'static str;

    fn transmit_apdu_raw(&mut self, apdu: &[u8], rx: &mut [u8]) -> Result<usize, Self::Error> {
        let write_rsp = |buf: &mut [u8], data: &[u8], sw: [u8; 2]| -> Result<usize, &'static str> {
            let total = data.len() + 2;
            if buf.len() < total {
                return Ok(total);
            }
            buf[..data.len()].copy_from_slice(data);
            buf[data.len()..total].copy_from_slice(&sw);
            Ok(total)
        };

        // Get UID
        if apdu == [0xFF, 0xCA, 0x00, 0x00, 0x00] {
            return write_rsp(
                rx,
                &[0x04, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66],
                [0x90, 0x00],
            );
        }
        // Get ATS
        if apdu == [0xFF, 0xCA, 0x01, 0x00, 0x00] {
            return write_rsp(rx, &[0x05, 0x78, 0x80, 0x70, 0x02], [0x90, 0x00]);
        }
        // Read Binary Blocks: FF B0 <MSB> <LSB> <Len>
        if apdu.len() == 5 && apdu[0] == 0xFF && apdu[1] == 0xB0 {
            let page = u16::from_be_bytes([apdu[2], apdu[3]]) as usize;
            let len = apdu[4] as usize;
            let start = page * 4;
            if start + len <= self.mem.len() {
                return write_rsp(rx, &self.mem[start..start + len], [0x90, 0x00]);
            }
            return write_rsp(rx, &[], [0x6A, 0x82]);
        }
        // Update Binary Blocks: FF D6 <MSB> <LSB> <Lc> <Data...>
        if apdu.len() >= 5 && apdu[0] == 0xFF && apdu[1] == 0xD6 {
            let page = u16::from_be_bytes([apdu[2], apdu[3]]) as usize;
            let lc = apdu[4] as usize;
            let start = page * 4;
            if apdu.len() == 5 + lc && start + lc <= self.mem.len() {
                self.mem[start..start + lc].copy_from_slice(&apdu[5..]);
                return write_rsp(rx, &[], [0x90, 0x00]);
            }
            return write_rsp(rx, &[], [0x6A, 0x82]);
        }
        // Load Key / General Authenticate
        if apdu.starts_with(&[0xFF, 0x82]) || apdu.starts_with(&[0xFF, 0x86]) {
            return write_rsp(rx, &[], [0x90, 0x00]);
        }
        write_rsp(rx, &[], [0x6D, 0x00])
    }
}

#[test]
fn ntag_capacity_detection_variants() {
    let cc213 = NtagCapabilityContainer::parse([0xE1, 0x10, 0x12, 0x00]).unwrap();
    assert_eq!(cc213.variant, NtagVariant::Ntag213);
    assert_eq!(cc213.user_memory_bytes, 144);
    assert_eq!(cc213.user_page_range, (4, 39));
    assert!(cc213.is_readable());
    assert!(cc213.is_writable());

    let cc215 = NtagCapabilityContainer::parse([0xE1, 0x10, 0x3E, 0x00]).unwrap();
    assert_eq!(cc215.variant, NtagVariant::Ntag215);
    assert_eq!(cc215.user_memory_bytes, 504);
    assert_eq!(cc215.user_page_range, (4, 129));

    let cc216 = NtagCapabilityContainer::parse([0xE1, 0x10, 0x6D, 0x0F]).unwrap();
    assert_eq!(cc216.variant, NtagVariant::Ntag216);
    assert_eq!(cc216.user_memory_bytes, 888);
    assert_eq!(cc216.user_page_range, (4, 225));
    assert!(cc216.is_readable());
    assert!(!cc216.is_writable());

    assert!(NtagCapabilityContainer::parse([0x00, 0x10, 0x12, 0x00]).is_err());
    assert!(NtagCapabilityContainer::parse([0xE1, 0x10, 0x00, 0x00]).is_err());
}

#[test]
fn raw_type_a_ndef_read_write_and_protection_checks() {
    // 1. NTAG213: short NDEF roundtrip + UID/ATS/MIFARE auth
    let mut tx_buf = [0u8; 64];
    let mut rx_buf = [0u8; 64];
    let tag_mem = MockNtagMemory::<160>::new_with_cc([0xE1, 0x10, 0x12, 0x00]);
    let mut card = RawTypeAMemoryCard::new(tag_mem, &mut tx_buf, &mut rx_buf);

    let mut uid = [0u8; 10];
    let uid_len = card.uid_into(&mut uid).unwrap();
    assert_eq!(&uid[..uid_len], &[0x04, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66]);

    let mut ats = [0u8; 8];
    let ats_len = card.ats_into(&mut ats).unwrap();
    assert_eq!(&ats[..ats_len], &[0x05, 0x78, 0x80, 0x70, 0x02]);

    card.load_key(0, &[0xFF; 6]).unwrap();
    card.authenticate(4, MifareKeyType::KeyA, 0).unwrap();

    let ndef_uri = b"\xD1\x01\x0A\x55\x04nfctap.rs";
    card.write_ndef(ndef_uri).unwrap();

    let mut read_back = [0u8; 32];
    let read_len = card.read_ndef_into(&mut read_back).unwrap();
    assert_eq!(&read_back[..read_len], ndef_uri);

    // Undersized output buffer on read_ndef_into -> BufferTooSmall
    let mut too_small = [0u8; 4];
    let err = card.read_ndef_into(&mut too_small).unwrap_err();
    assert!(matches!(
        err,
        ApduError::Core(CoreError::BufferTooSmall {
            needed: 14,
            available: 4
        })
    ));

    // Oversized NDEF for NTAG213 (144B user memory; 142B payload -> 145B TLV > 144B) -> BufferTooSmall
    let oversized = [0x42u8; 142];
    let err = card.write_ndef(&oversized).unwrap_err();
    assert!(matches!(
        err,
        ApduError::Core(CoreError::BufferTooSmall {
            needed: 145,
            available: 144
        })
    ));

    // 2. Read-only CC (access = 0x0F) must reject write_ndef
    let ro_mem = MockNtagMemory::<160>::new_with_cc([0xE1, 0x10, 0x12, 0x0F]);
    let mut ro_card = RawTypeAMemoryCard::new(ro_mem, &mut tx_buf, &mut rx_buf);
    let err = ro_card.write_ndef(ndef_uri).unwrap_err();
    assert!(matches!(
        err,
        ApduError::Core(CoreError::InvalidParameter(_))
    ));

    // 3. NTAG215: 3-byte extended NDEF TLV length (300 bytes) roundtrip without heap
    let mem215 = MockNtagMemory::<520>::new_with_cc([0xE1, 0x10, 0x3E, 0x00]);
    let mut card215 = RawTypeAMemoryCard::new(mem215, &mut tx_buf, &mut rx_buf);
    let mut long_ndef = [0u8; 300];
    for (i, b) in long_ndef.iter_mut().enumerate() {
        *b = (i & 0xFF) as u8;
    }
    card215.write_ndef(&long_ndef).unwrap();

    let mut long_out = [0u8; 320];
    let long_len = card215.read_ndef_into(&mut long_out).unwrap();
    assert_eq!(long_len, 300);
    assert_eq!(&long_out[..long_len], &long_ndef);

    // 4. Standalone encode_ndef_tlv_into / decode_ndef_tlv roundtrip
    let mut tlv_buf = [0u8; 320];
    let tlv_len = encode_ndef_tlv_into(&long_ndef, &mut tlv_buf).unwrap();
    assert_eq!(tlv_len, 4 + 300 + 1);
    assert_eq!(decode_ndef_tlv(&tlv_buf[..tlv_len]).unwrap(), &long_ndef);
}

#[cfg(feature = "alloc")]
#[test]
fn alloc_type_a_ndef_and_transport_adapters() {
    extern crate alloc;
    use alloc::vec::Vec;
    use nfctap_core::iso7816::{ApduTransport, ApduTransportAdapter};
    use nfctap_core::type_a::TypeAMemoryCard;

    struct AllocNtag(MockNtagMemory<160>);

    impl ApduTransport for AllocNtag {
        type Error = &'static str;

        fn transmit_apdu(&mut self, apdu: &[u8]) -> Result<Vec<u8>, Self::Error> {
            let mut rx = [0u8; 64];
            let n = self.0.transmit_apdu_raw(apdu, &mut rx)?;
            Ok(rx[..n].to_vec())
        }
    }

    let mut card = TypeAMemoryCard::new(AllocNtag(MockNtagMemory::new_with_cc([
        0xE1, 0x10, 0x12, 0x00,
    ])));
    assert_eq!(card.read_cc().unwrap().variant, NtagVariant::Ntag213);

    let msg = b"\xD1\x01\x0A\x55\x04nfctap.rs";
    card.write_ndef(msg).unwrap();
    assert_eq!(card.read_ndef().unwrap(), msg);

    // Bridge alloc ApduTransport to RawTypeAMemoryCard via ApduTransportAdapter
    let mut tx_buf = [0u8; 64];
    let mut rx_buf = [0u8; 64];
    let mut raw = RawTypeAMemoryCard::new(
        ApduTransportAdapter::new(card.into_inner()),
        &mut tx_buf,
        &mut rx_buf,
    );
    let mut out = [0u8; 32];
    let n = raw.read_ndef_into(&mut out).unwrap();
    assert_eq!(&out[..n], msg);
}
