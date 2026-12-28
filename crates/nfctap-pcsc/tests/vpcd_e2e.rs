//! End-to-end PC/SC tests against `vsmartcard-vpcd` (Virtual Smart Card Reader).
//!
//! These tests connect a lightweight in-process virtual card emulator over TCP to `vpcd`
//! (`127.0.0.1:35963` by default, override with `NFCTAP_VPCD_PORT`) and exercise the real
//! OS PC/SC stack (`pcscd` + `libpcsclite` + `libifdvpcd.so`).
//!
//! Run with `pcscd` + `vsmartcard-vpcd` running:
//! ```bash
//! cargo test -p nfctap-pcsc --test vpcd_e2e -- --ignored --test-threads=1
//! ```

use std::io::{Read, Write};
use std::net::{Shutdown, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use nfctap_core::type_f::{RequestCode, SystemCode, TimeSlot};
use nfctap_core::type5::Type5BlockOrder;
use nfctap_pcsc::{
    ActiveTypeFStrategy, Card, CardOptions, PcscError, ShareMode, TypeFTransportMode,
    connect_reader, list_readers,
};

const DEFAULT_VPCD_PORT: u16 = 35963;

const VPCD_CTRL_ATR: u8 = 0x04;

/// FeliCa PC/SC Part 3 ATR (`RID A0 00 00 03 06`, `SS=0x11`, `NN=0x003B`).
const ATR_FELICA: &[u8] = &[
    0x3B, 0x8F, 0x80, 0x01, 0x80, 0x4F, 0x0C, 0xA0, 0x00, 0x00, 0x03, 0x06, 0x11, 0x00, 0x3B, 0x00,
    0x00, 0x00, 0x00, 0x42,
];

/// Generic ISO/IEC 7816-4 T=CL ATR.
const ATR_ISO7816: &[u8] = &[0x3B, 0x80, 0x80, 0x01, 0x01];

/// MIFARE Ultralight / NTAG PC/SC Part 3 ATR (`RID A0 00 00 03 06`, `SS=0x03`, `NN=0x0003`).
const ATR_TYPE_A_MEMORY: &[u8] = &[
    0x3B, 0x8F, 0x80, 0x01, 0x80, 0x4F, 0x0C, 0xA0, 0x00, 0x00, 0x03, 0x06, 0x03, 0x00, 0x03, 0x00,
    0x00, 0x00, 0x00, 0x68,
];

/// Topaz / Jewel (NFC Forum Type 1) PC/SC Part 3 ATR (`SS=0x03`, `NN=0x003A`).
const ATR_TOPAZ_TYPE1: &[u8] = &[
    0x3B, 0x8F, 0x80, 0x01, 0x80, 0x4F, 0x0C, 0xA0, 0x00, 0x00, 0x03, 0x06, 0x03, 0x00, 0x3A, 0x00,
    0x00, 0x00, 0x00, 0x51,
];

/// ISO/IEC 15693 / NXP ICODE SLIX (NFC Forum Type 5) ATR from Sony RC-S300 (`SS=0x0C`, `NN=0x003D`).
const ATR_ISO15693_TYPE5: &[u8] = &[
    0x3B, 0x8F, 0x80, 0x01, 0x80, 0x4F, 0x0C, 0xA0, 0x00, 0x00, 0x03, 0x06, 0x0C, 0x00, 0x3D, 0x00,
    0x00, 0x00, 0x00, 0x59,
];

fn vpcd_port() -> u16 {
    std::env::var("NFCTAP_VPCD_PORT")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(DEFAULT_VPCD_PORT)
}

/// Finds the `Virtual PCD` reader registered with `pcscd`.
///
/// Panics loudly if `pcscd` or `vsmartcard-vpcd` is not running so CI cannot pass silently.
fn find_vpcd_reader() -> String {
    let readers = list_readers().expect("failed to list PC/SC readers (is pcscd running?)");
    readers
        .into_iter()
        .find(|r| r.contains("Virtual PCD") || r.to_ascii_lowercase().contains("vpcd"))
        .expect(
            "no Virtual PCD reader found in pcscd; ensure vsmartcard-vpcd is installed and configured in /etc/reader.conf.d/vpcd",
        )
}

struct VpcdEmulator {
    stop: Arc<AtomicBool>,
    stream: TcpStream,
    handle: Option<JoinHandle<()>>,
    reader_name: String,
}

impl VpcdEmulator {
    fn start<F>(reader_name: String, atr: Vec<u8>, mut handler: F) -> Self
    where
        F: FnMut(&[u8]) -> Vec<u8> + Send + 'static,
    {
        let addr = format!("127.0.0.1:{}", vpcd_port());
        let deadline = Instant::now() + Duration::from_secs(5);
        let stream = loop {
            match TcpStream::connect(&addr) {
                Ok(s) => break s,
                Err(e) if Instant::now() < deadline => {
                    let _ = e;
                    thread::sleep(Duration::from_millis(50));
                }
                Err(e) => {
                    panic!(
                        "failed to connect to vsmartcard-vpcd at {addr} within 5s (is pcscd with vpcd running?): {e}"
                    );
                }
            }
        };

        stream
            .set_read_timeout(Some(Duration::from_millis(100)))
            .expect("failed to set TCP read timeout");
        let mut worker_stream = stream.try_clone().expect("failed to clone vpcd TcpStream");
        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&stop);

        let handle = thread::spawn(move || {
            let mut len_buf = [0u8; 2];
            while !stop_flag.load(Ordering::Relaxed) {
                match worker_stream.read_exact(&mut len_buf) {
                    Ok(()) => {}
                    Err(e)
                        if matches!(
                            e.kind(),
                            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                        ) =>
                    {
                        continue;
                    }
                    Err(_) => break,
                }
                let len = u16::from_be_bytes(len_buf) as usize;
                let mut payload = vec![0u8; len];
                if worker_stream.read_exact(&mut payload).is_err() {
                    break;
                }
                if len == 1 {
                    if payload[0] == VPCD_CTRL_ATR
                        && send_vpcd_frame(&mut worker_stream, &atr).is_err()
                    {
                        break;
                    }
                } else {
                    let rsp = handler(&payload);
                    if send_vpcd_frame(&mut worker_stream, &rsp).is_err() {
                        break;
                    }
                }
            }
        });

        Self {
            stop,
            stream,
            handle: Some(handle),
            reader_name,
        }
    }
}

impl Drop for VpcdEmulator {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        let _ = self.stream.shutdown(Shutdown::Both);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
        // Wait for pcscd/vpcd to observe card removal before the next test inserts another card.
        let deadline = Instant::now() + Duration::from_secs(3);
        let opts = CardOptions::new()
            .with_connect_retries(0, 10)
            .with_share_mode(ShareMode::Shared);
        while Instant::now() < deadline {
            match connect_reader(&self.reader_name, opts) {
                Err(PcscError::Pcsc(pcsc::Error::NoSmartcard | pcsc::Error::RemovedCard)) => {
                    // Allow vpcd to finish closing the old client socket before the next accept().
                    thread::sleep(Duration::from_millis(200));
                    break;
                }
                Ok(_) | Err(_) => thread::sleep(Duration::from_millis(50)),
            }
        }
    }
}

fn send_vpcd_frame(stream: &mut TcpStream, data: &[u8]) -> std::io::Result<()> {
    let len = u16::try_from(data.len()).expect("vpcd frame exceeds u16::MAX");
    stream.write_all(&len.to_be_bytes())?;
    stream.write_all(data)?;
    stream.flush()
}

fn connect_with_wait(reader_name: &str, options: CardOptions) -> Card {
    let deadline = Instant::now() + Duration::from_secs(8);
    loop {
        match connect_reader(reader_name, options) {
            Ok(card) => return card,
            Err(e) if Instant::now() < deadline => {
                let _ = e;
                thread::sleep(Duration::from_millis(50));
            }
            Err(e) => panic!("failed to connect to virtual card on '{reader_name}': {e}"),
        }
    }
}

/// Extracts Tag `0x95` (Transceive) payload from a PC/SC 2.01 `FF C2 00 01` Transparent Exchange APDU.
fn extract_transparent_tx_payload(apdu: &[u8]) -> Option<Vec<u8>> {
    if apdu.len() < 6 || apdu[0] != 0xFF || apdu[1] != 0xC2 || apdu[2] != 0x00 || apdu[3] != 0x01 {
        return None;
    }
    let lc = apdu[4] as usize;
    let data = apdu.get(5..5 + lc)?;
    let mut pos = 0;
    while pos < data.len() {
        let first = data[pos];
        pos += 1;
        let mut tag = u32::from(first);
        if (first & 0x1F) == 0x1F {
            loop {
                let b = *data.get(pos)?;
                pos += 1;
                tag = (tag << 8) | u32::from(b);
                if (b & 0x80) == 0 {
                    break;
                }
            }
        }
        let len_first = *data.get(pos)?;
        pos += 1;
        let len = if (len_first & 0x80) == 0 {
            usize::from(len_first)
        } else if len_first == 0x81 {
            let l = *data.get(pos)?;
            pos += 1;
            usize::from(l)
        } else {
            return None;
        };
        let value = data.get(pos..pos + len)?;
        pos += len;
        if tag == 0x95 {
            return Some(value.to_vec());
        }
    }
    None
}

/// Builds a PC/SC 2.01 Transparent Exchange BER-TLV response carrying `picc_rsp` in Tag `0x97`.
fn wrap_transparent_rx_payload(picc_rsp: &[u8]) -> Vec<u8> {
    let mut out = vec![0xC0, 0x03, 0x00, 0x90, 0x00, 0x97];
    if picc_rsp.len() < 0x80 {
        out.push(picc_rsp.len() as u8);
    } else {
        out.push(0x81);
        out.push(picc_rsp.len() as u8);
    }
    out.extend_from_slice(picc_rsp);
    out.extend_from_slice(&[0x90, 0x00]);
    out
}

/// Simulated FeliCa card responder for `REQ` (`0x00`) and `Read Without Encryption` (`0x06`).
fn handle_felica_frame(frame: &[u8]) -> Vec<u8> {
    const PICC_ID: [u8; 8] = [0x01, 0x2E, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF];
    const PMM: [u8; 8] = [0x01, 0x20, 0x22, 0x04, 0x27, 0x67, 0x4E, 0xFF];
    const SYS_CODE: [u8; 2] = [0x00, 0x03];

    if frame.len() < 2 {
        return vec![];
    }
    match frame[1] {
        // Polling (REQ = 0x00) -> RSP = 0x01 + IDm(8) + PMm(8) + optional RequestData(2)
        0x00 => {
            let req_code = frame.get(4).copied().unwrap_or(0x00);
            let mut rsp = Vec::with_capacity(20);
            rsp.push(0x00); // LEN placeholder
            rsp.push(0x01); // RSP_REQ
            rsp.extend_from_slice(&PICC_ID);
            rsp.extend_from_slice(&PMM);
            if req_code == 0x01 {
                rsp.extend_from_slice(&SYS_CODE);
            }
            rsp[0] = rsp.len() as u8;
            rsp
        }
        // Read Without Encryption (0x06) -> RSP = 0x07 + IDm(8) + SF1(0) + SF2(0) + NumBlocks + Blocks
        0x06 => {
            // [LEN, 0x06, IDm(8), NumServices(1), Services(2*n), NumBlocks(1), BlockList...]
            let num_services = frame.get(10).copied().unwrap_or(0) as usize;
            let num_blocks_idx = 11 + num_services * 2;
            let num_blocks = frame.get(num_blocks_idx).copied().unwrap_or(0);
            let mut rsp = Vec::with_capacity(13 + (num_blocks as usize) * 16);
            rsp.push(0x00); // LEN placeholder
            rsp.push(0x07); // RSP_READ
            rsp.extend_from_slice(&PICC_ID);
            rsp.push(0x00); // SF1 = OK
            rsp.push(0x00); // SF2 = OK
            rsp.push(num_blocks);
            for b in 0..num_blocks {
                let mut block = [0u8; 16];
                block[0] = 0xF0;
                block[1] = b;
                for (i, slot) in block[2..].iter_mut().enumerate() {
                    *slot = (b.wrapping_mul(16)).wrapping_add(i as u8);
                }
                rsp.extend_from_slice(&block);
            }
            rsp[0] = rsp.len() as u8;
            rsp
        }
        _ => vec![],
    }
}

#[test]
#[ignore = "requires pcscd with vsmartcard-vpcd"]
fn vpcd_e2e_type_f_transparent_session_poll_and_read() {
    let reader = find_vpcd_reader();
    let _emu = VpcdEmulator::start(reader.clone(), ATR_FELICA.to_vec(), |apdu| {
        if apdu == [0xFF, 0xC2, 0x00, 0x00, 0x02, 0x81, 0x00]
            || apdu == [0xFF, 0xC2, 0x00, 0x00, 0x02, 0x82, 0x00]
        {
            return vec![0xC0, 0x03, 0x00, 0x90, 0x00, 0x90, 0x00];
        }
        if let Some(payload) = extract_transparent_tx_payload(apdu) {
            let felica_rsp = handle_felica_frame(&payload);
            return wrap_transparent_rx_payload(&felica_rsp);
        }
        vec![0x6A, 0x81]
    });

    let options = CardOptions::new()
        .with_share_mode(ShareMode::Shared)
        .with_type_f_transport(TypeFTransportMode::TransparentSession);
    let card = connect_with_wait(&reader, options);
    let Card::TypeF(mut fcard) = card else {
        panic!("expected Card::TypeF for FeliCa ATR, got {card:?}");
    };

    let mut session = fcard
        .begin_session()
        .expect("begin_session over vpcd failed");
    assert_eq!(
        session.active_strategy(),
        ActiveTypeFStrategy::TransparentSession,
        "expected TransparentSession strategy"
    );

    let poll = session
        .poll(
            SystemCode::WILDCARD,
            RequestCode::SystemCode,
            TimeSlot::Slots1,
        )
        .expect("Type F poll failed");
    assert_eq!(
        poll.picc_id.0,
        [0x01, 0x2E, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF]
    );

    let blocks = session
        .read_blocks(0x090F, &[0, 1])
        .expect("Type F read_blocks failed");
    assert_eq!(blocks.len(), 2);
    assert_eq!(blocks[0][0..2], [0xF0, 0x00]);
    assert_eq!(blocks[1][0..2], [0xF0, 0x01]);
}

#[test]
#[ignore = "requires pcscd with vsmartcard-vpcd"]
fn vpcd_e2e_iso7816_select_and_read_binary_with_61_and_6c() {
    let reader = find_vpcd_reader();
    let mut pending_get_response: Vec<u8> = Vec::new();
    let _emu = VpcdEmulator::start(reader.clone(), ATR_ISO7816.to_vec(), move |apdu| {
        // SELECT AID with FCI (00 A4 04 00 07 D2 76 00 00 85 01 01 00) -> 61 02 chaining
        if apdu.starts_with(&[0x00, 0xA4, 0x04, 0x00]) {
            pending_get_response = vec![0xCC, 0xDD];
            return vec![0xAA, 0xBB, 0x61, 0x02];
        }
        // GET RESPONSE (00 C0 00 00 Le)
        if apdu.starts_with(&[0x00, 0xC0, 0x00, 0x00]) {
            let mut rsp = std::mem::take(&mut pending_get_response);
            rsp.extend_from_slice(&[0x90, 0x00]);
            return rsp;
        }
        // SELECT EF (00 A4 02 0C 02 E1 04)
        if apdu == [0x00, 0xA4, 0x02, 0x0C, 0x02, 0xE1, 0x04] {
            return vec![0x90, 0x00];
        }
        // READ BINARY (00 B0 00 00 Le): respond with 6C 08 when Le != 8, else 8-byte payload
        if apdu.starts_with(&[0x00, 0xB0, 0x00, 0x00]) && apdu.len() == 5 {
            let le = apdu[4];
            if le != 0x08 {
                return vec![0x6C, 0x08];
            }
            let mut rsp = b"NFCTAP78".to_vec();
            rsp.extend_from_slice(&[0x90, 0x00]);
            return rsp;
        }
        vec![0x6A, 0x82]
    });

    let card = connect_with_wait(
        &reader,
        CardOptions::new().with_share_mode(ShareMode::Shared),
    );
    let Card::Iso7816(mut iso) = card else {
        panic!("expected Card::Iso7816, got {card:?}");
    };

    // Exercises 61 XX GET RESPONSE chaining
    let fci = iso
        .select_aid_with_fci(&[0xD2, 0x76, 0x00, 0x00, 0x85, 0x01, 0x01])
        .expect("select_aid_with_fci failed");
    assert_eq!(fci, vec![0xAA, 0xBB, 0xCC, 0xDD]);

    iso.select_ef(0xE104).expect("select_ef failed");

    // Exercises 6C XX automatic Le retry (requests 16 bytes -> card returns 6C 08 -> retries with 8)
    let data = iso.read_binary(0, 16).expect("read_binary failed");
    assert_eq!(data, b"NFCTAP78");
}

#[test]
#[ignore = "requires pcscd with vsmartcard-vpcd"]
fn vpcd_e2e_type_a_memory_tag_ndef_read() {
    let reader = find_vpcd_reader();

    // Simulated NTAG213 memory image (4 bytes per page)
    let mut mem = [0u8; 64];
    // Page 3: Capability Container (E1 10 12 00)
    mem[12..16].copy_from_slice(&[0xE1, 0x10, 0x12, 0x00]);
    // Page 4..: Type 2 Tag NDEF TLV (0x03, len=0x0E, NDEF URI record "https://nfctap.rs", Terminator 0xFE)
    let ndef_tlv: &[u8] = &[
        0x03, 0x0E, // NDEF Message TLV (length 14)
        0xD1, 0x01, 0x0A, 0x55,
        0x04, // MB|ME|SR|TNF=1, type_len=1, payload_len=10, 'U', "https://"
        b'n', b'f', b'c', b't', b'a', b'p', b'.', b'r', b's', // "nfctap.rs"
        0xFE, // Terminator TLV
    ];
    mem[16..16 + ndef_tlv.len()].copy_from_slice(ndef_tlv);

    let _emu = VpcdEmulator::start(reader.clone(), ATR_TYPE_A_MEMORY.to_vec(), move |apdu| {
        // Get UID: FF CA 00 00 00
        if apdu == [0xFF, 0xCA, 0x00, 0x00, 0x00] {
            return vec![0x04, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x90, 0x00];
        }
        // Read Binary Blocks: FF B0 <MSB> <LSB> <Len>
        if apdu.len() == 5 && apdu[0] == 0xFF && apdu[1] == 0xB0 {
            let page = u16::from_be_bytes([apdu[2], apdu[3]]) as usize;
            let len = apdu[4] as usize;
            let start = page * 4;
            if start + len <= mem.len() {
                let mut rsp = mem[start..start + len].to_vec();
                rsp.extend_from_slice(&[0x90, 0x00]);
                return rsp;
            }
            return vec![0x6A, 0x82];
        }
        vec![0x6D, 0x00]
    });

    let card = connect_with_wait(
        &reader,
        CardOptions::new().with_share_mode(ShareMode::Shared),
    );
    let Card::TypeAMemory(mut tag) = card else {
        panic!("expected Card::TypeAMemory, got {card:?}");
    };

    let uid = tag.uid().expect("Type A Get UID failed");
    assert_eq!(uid, vec![0x04, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66]);

    let cc = tag.read_blocks(3, 4).expect("Type A read CC failed");
    assert_eq!(cc, vec![0xE1, 0x10, 0x12, 0x00]);

    let ndef_pages = tag.read_blocks(4, 20).expect("Type A read NDEF failed");
    assert_eq!(ndef_pages[0], 0x03, "expected NDEF Message TLV tag 0x03");
    let tlv_len = ndef_pages[1] as usize;
    let ndef_record = &ndef_pages[2..2 + tlv_len];
    assert_eq!(&ndef_record[0..5], &[0xD1, 0x01, 0x0A, 0x55, 0x04]);
    assert_eq!(&ndef_record[5..], b"nfctap.rs");
}

#[test]
#[ignore = "requires pcscd with vsmartcard-vpcd"]
fn vpcd_e2e_type_f_acr122u_d442_fallback_path() {
    let reader = find_vpcd_reader();
    let _emu = VpcdEmulator::start(reader.clone(), ATR_FELICA.to_vec(), |apdu| {
        // Explicitly reject PC/SC 2.01 FF C2 so only ACR122U / PN532 D4 42 path can succeed.
        if apdu.starts_with(&[0xFF, 0xC2]) {
            return vec![0x6A, 0x81];
        }
        // ACS ACR122U / PN532 InCommunicateThru: FF 00 00 00 <Lc> D4 42 <FeliCa frame>
        if apdu.len() >= 7
            && apdu[0] == 0xFF
            && apdu[1] == 0x00
            && apdu[2] == 0x00
            && apdu[3] == 0x00
            && apdu[5] == 0xD4
            && apdu[6] == 0x42
        {
            let lc = apdu[4] as usize;
            if apdu.len() >= 5 + lc && lc >= 2 {
                let felica_req = &apdu[7..5 + lc];
                let felica_rsp = handle_felica_frame(felica_req);
                let mut rsp = Vec::with_capacity(5 + felica_rsp.len());
                rsp.extend_from_slice(&[0xD5, 0x43, 0x00]);
                rsp.extend_from_slice(&felica_rsp);
                rsp.extend_from_slice(&[0x90, 0x00]);
                return rsp;
            }
        }
        vec![0x63, 0x00]
    });

    let options = CardOptions::new()
        .with_share_mode(ShareMode::Shared)
        .with_type_f_transport(TypeFTransportMode::AcsPn532);
    let card = connect_with_wait(&reader, options);
    let Card::TypeF(mut fcard) = card else {
        panic!("expected Card::TypeF for FeliCa ATR, got {card:?}");
    };

    let mut session = fcard
        .begin_session()
        .expect("begin_session (ACR122U D4 42) failed");
    assert_eq!(
        session.active_strategy(),
        ActiveTypeFStrategy::AcsPn532,
        "expected AcsPn532 strategy"
    );

    let poll = session
        .poll(
            SystemCode::WILDCARD,
            RequestCode::SystemCode,
            TimeSlot::Slots1,
        )
        .expect("ACR122U D4 42 poll failed");
    assert_eq!(
        poll.picc_id.0,
        [0x01, 0x2E, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF]
    );

    let blocks = session
        .read_blocks(0x090F, &[0])
        .expect("ACR122U D4 42 read_blocks failed");
    assert_eq!(blocks.len(), 1);
    assert_eq!(blocks[0][0..2], [0xF0, 0x00]);
}

#[test]
#[ignore = "requires pcscd with vsmartcard-vpcd"]
fn vpcd_e2e_type5_iso15693_rc_s300_ndef_read_and_write() {
    let reader = find_vpcd_reader();

    // Simulated NXP ICODE SLIX (112 B user memory, 4 B/block, Sony RC-S300 P1=blk P2=00 dialect)
    let mut mem = [0u8; 116];
    mem[0..4].copy_from_slice(&[0xE1, 0x40, 0x0E, 0x00]);

    let _emu = VpcdEmulator::start(reader.clone(), ATR_ISO15693_TYPE5.to_vec(), move |apdu| {
        if apdu == [0xFF, 0xCA, 0x00, 0x00, 0x00] {
            return vec![0xCA, 0x32, 0x1E, 0x06, 0xD0, 0x01, 0x04, 0xE0, 0x90, 0x00];
        }
        if apdu.len() >= 5 && apdu[0] == 0xFF && (apdu[1] == 0xB0 || apdu[1] == 0xD6) {
            let p1 = apdu[2];
            let p2 = apdu[3];
            // Emulate Sony RC-S300: reject P1=00, P2!=00 with SW=6B00
            if p1 == 0x00 && p2 != 0x00 {
                return vec![0x6B, 0x00];
            }
            let block = usize::from(u16::from_le_bytes([p1, p2]));
            let offset = block * 4;
            if apdu[1] == 0xB0 {
                let le = usize::from(apdu[4]);
                if offset + le <= mem.len() {
                    let mut rsp = mem[offset..offset + le].to_vec();
                    rsp.extend_from_slice(&[0x90, 0x00]);
                    return rsp;
                }
                return vec![0x6B, 0x00];
            } else {
                let lc = usize::from(apdu[4]);
                if offset + lc <= mem.len() && apdu.len() >= 5 + lc {
                    mem[offset..offset + lc].copy_from_slice(&apdu[5..5 + lc]);
                    return vec![0x90, 0x00];
                }
                return vec![0x6B, 0x00];
            }
        }
        vec![0x6D, 0x00]
    });

    let card = connect_with_wait(
        &reader,
        CardOptions::new().with_share_mode(ShareMode::Shared),
    );
    let Card::Type5(mut tag) = card else {
        panic!("expected Card::Type5 for ISO 15693 ATR, got {card:?}");
    };

    let uid = tag.uid().expect("Type 5 Get UID failed");
    assert_eq!(uid, vec![0xCA, 0x32, 0x1E, 0x06, 0xD0, 0x01, 0x04, 0xE0]);

    let cc = tag.read_cc().expect("Type 5 read_cc failed");
    assert_eq!(cc.user_memory_bytes, 112);
    assert!(cc.is_writable());

    let ndef_uri = b"\xD1\x01\x0D\x55\x04example.com";
    tag.write_ndef(ndef_uri).expect("Type 5 write_ndef failed");
    assert_eq!(
        tag.active_block_order(),
        Some(Type5BlockOrder::P1BlockP2Zero)
    );

    let read_back = tag.read_ndef().expect("Type 5 read_ndef failed");
    assert_eq!(read_back, ndef_uri);
}

#[test]
#[ignore = "requires pcscd with vsmartcard-vpcd"]
fn vpcd_e2e_type4_ndef_and_desfire_91af_chaining() {
    let reader = find_vpcd_reader();

    let payload = b"\xD1\x01\x0B\x55\x04nfctap.dev";
    let mut ndef_file = (payload.len() as u16).to_be_bytes().to_vec();
    ndef_file.extend_from_slice(payload);
    let cc = vec![
        0x00, 0x0F, 0x20, 0x00, 0xFF, 0x00, 0xFF, 0x04, 0x06, 0xE1, 0x04, 0x01, 0x00, 0x00, 0x00,
    ];
    let mut selected_ef = 0u16;
    let mut desfire_step = 0u8;

    let _emu = VpcdEmulator::start(reader.clone(), ATR_ISO7816.to_vec(), move |apdu| {
        // DESFire GetVersion (90 60) -> 91 AF -> 91 AF -> 91 00
        if apdu.starts_with(&[0x90, 0x60]) {
            desfire_step = 1;
            return vec![0x04, 0x01, 0x01, 0x01, 0x00, 0x18, 0x05, 0x91, 0xAF];
        }
        if apdu.starts_with(&[0x90, 0xAF]) {
            desfire_step += 1;
            return if desfire_step == 2 {
                vec![0x04, 0x01, 0x01, 0x01, 0x04, 0x18, 0x05, 0x91, 0xAF]
            } else {
                vec![0x04, 0xAA, 0xBB, 0xCC, 0x91, 0x00]
            };
        }
        // SELECT AID (Type 4 NDEF)
        if apdu.starts_with(&[0x00, 0xA4, 0x04]) {
            return vec![0x90, 0x00];
        }
        // SELECT EF (P1=0x00 Type 4 v2.0)
        if apdu.starts_with(&[0x00, 0xA4, 0x00, 0x0C]) && apdu.len() >= 7 {
            selected_ef = u16::from_be_bytes([apdu[5], apdu[6]]);
            return vec![0x90, 0x00];
        }
        // READ BINARY
        if apdu.starts_with(&[0x00, 0xB0]) && apdu.len() >= 5 {
            let off = usize::from(u16::from_be_bytes([apdu[2], apdu[3]]));
            let le = usize::from(apdu[4]);
            let src = if selected_ef == 0xE103 {
                &cc
            } else {
                &ndef_file
            };
            let end = (off + le).min(src.len());
            let mut rsp = src[off..end].to_vec();
            rsp.extend_from_slice(&[0x90, 0x00]);
            return rsp;
        }
        vec![0x6A, 0x82]
    });

    let card = connect_with_wait(
        &reader,
        CardOptions::new().with_share_mode(ShareMode::Shared),
    );
    let Card::Iso7816(mut iso) = card else {
        panic!("expected Card::Iso7816, got {card:?}");
    };

    let ndef = iso.read_type4_ndef().expect("read_type4_ndef failed");
    assert_eq!(ndef, payload);

    let ver = iso
        .transmit_desfire(0x60, &[])
        .expect("transmit_desfire failed");
    assert_eq!(ver.len(), 18);
}

#[test]
#[ignore = "requires pcscd with vsmartcard-vpcd"]
fn vpcd_e2e_type3_felica_lite_ndef_read() {
    let reader = find_vpcd_reader();

    let ndef_payload = b"\xD1\x01\x0B\x55\x04nfctap.dev";
    let mut aib = [0u8; 16];
    aib[0] = 0x10; // Ver 1.0
    aib[1] = 0x04; // Nbr
    aib[2] = 0x01; // Nbw
    aib[3..5].copy_from_slice(&14u16.to_be_bytes());
    aib[10] = 0x01; // RWFlag
    aib[13] = ndef_payload.len() as u8;
    let mut blk1 = [0u8; 16];
    blk1[..ndef_payload.len()].copy_from_slice(ndef_payload);

    let _emu = VpcdEmulator::start(reader.clone(), ATR_FELICA.to_vec(), move |apdu| {
        if apdu == [0xFF, 0xC2, 0x00, 0x00, 0x02, 0x81, 0x00]
            || apdu == [0xFF, 0xC2, 0x00, 0x00, 0x02, 0x82, 0x00]
        {
            return vec![0xC0, 0x03, 0x00, 0x90, 0x00, 0x90, 0x00];
        }
        if let Some(frame) = extract_transparent_tx_payload(apdu) {
            const PICC_ID: [u8; 8] = [0x01, 0x2E, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF];
            const PMM: [u8; 8] = [0x01, 0x20, 0x22, 0x04, 0x27, 0x67, 0x4E, 0xFF];
            if frame.len() >= 2 && frame[1] == 0x00 {
                let mut rsp = vec![18, 0x01];
                rsp.extend_from_slice(&PICC_ID);
                rsp.extend_from_slice(&PMM);
                return wrap_transparent_rx_payload(&rsp);
            }
            if frame.len() >= 14 && frame[1] == 0x06 {
                let blk_no = frame[frame.len() - 1];
                let mut rsp = vec![0, 0x07];
                rsp.extend_from_slice(&PICC_ID);
                rsp.extend_from_slice(&[0x00, 0x00, 0x01]);
                rsp.extend_from_slice(if blk_no == 0 { &aib } else { &blk1 });
                rsp[0] = rsp.len() as u8;
                return wrap_transparent_rx_payload(&rsp);
            }
        }
        vec![0x6A, 0x81]
    });

    let options = CardOptions::new()
        .with_share_mode(ShareMode::Shared)
        .with_type_f_transport(TypeFTransportMode::TransparentSession);
    let card = connect_with_wait(&reader, options);
    let Card::TypeF(mut fcard) = card else {
        panic!("expected Card::TypeF, got {card:?}");
    };
    let mut session = fcard.begin_session().expect("begin_session failed");
    let ndef = session.read_type3_ndef().expect("read_type3_ndef failed");
    assert_eq!(ndef, ndef_payload);
}

#[test]
#[ignore = "requires pcscd with vsmartcard-vpcd"]
fn vpcd_e2e_type1_topaz_ndef_read() {
    let reader = find_vpcd_reader();

    let mut mem = [0u8; 64];
    mem[8..12].copy_from_slice(&[0xE1, 0x10, 0x0E, 0x00]); // Type 1 CC
    let ndef_tlv: &[u8] = &[
        0x03, 0x0E, 0xD1, 0x01, 0x0A, 0x55, 0x04, b'n', b'f', b'c', b't', b'a', b'p', b'.', b'r',
        b's', 0xFE,
    ];
    mem[12..12 + ndef_tlv.len()].copy_from_slice(ndef_tlv);

    let _emu = VpcdEmulator::start(reader.clone(), ATR_TOPAZ_TYPE1.to_vec(), move |apdu| {
        if apdu.len() == 5 && apdu[0] == 0xFF && apdu[1] == 0xB0 {
            let page = u16::from_be_bytes([apdu[2], apdu[3]]) as usize;
            let len = apdu[4] as usize;
            let start = page * 4;
            if start + len <= mem.len() {
                let mut rsp = mem[start..start + len].to_vec();
                rsp.extend_from_slice(&[0x90, 0x00]);
                return rsp;
            }
            return vec![0x6A, 0x82];
        }
        vec![0x6D, 0x00]
    });

    let card = connect_with_wait(
        &reader,
        CardOptions::new().with_share_mode(ShareMode::Shared),
    );
    let Card::TypeAMemory(mut tag) = card else {
        panic!("expected Card::TypeAMemory for Topaz ATR, got {card:?}");
    };
    let ndef = tag.read_type1_ndef().expect("read_type1_ndef failed");
    assert_eq!(&ndef[0..5], &[0xD1, 0x01, 0x0A, 0x55, 0x04]);
    assert_eq!(&ndef[5..], b"nfctap.rs");
}
