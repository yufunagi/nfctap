//! Read-only public/unencrypted memory dump example for all supported card types:
//! - Type A memory tags (NTAG / MIFARE Ultralight): UID + all readable 4-byte pages from 0x00
//! - Type F (FeliCa): all system codes via 0x0C -> unauthenticated services via 0x0A -> blocks
//! - ISO/IEC 7816-4 (Type A / Type B): UID/ATS + public AID FCI + NFC Forum NDEF Type 4 dump
//!
//! Run with:
//! ```bash
//! cargo run -p nfctap --example dump
//! ```

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use nfctap::prelude::*;
use tokio::sync::Notify;

/// Safety cap on Type A memory pages to read (NTAG216 has 231 pages).
const MAX_TYPE_A_PAGES: u16 = 256;
/// Safety cap on Type F blocks to read per unauthenticated service.
const MAX_TYPE_F_BLOCKS_PER_SERVICE: u16 = 64;
/// Safety cap on NDEF Type 4 bytes to read.
const MAX_NDEF_DUMP_BYTES: usize = 256;

/// NFC Forum NDEF Type 4 Tag Application AID (`D2 76 00 00 85 01 01`).
const AID_NDEF_TYPE4: &[u8] = &[0xD2, 0x76, 0x00, 0x00, 0x85, 0x01, 0x01];
/// EMV Proximity Payment System Environment / PPSE (`2PAY.SYS.DDF01`).
const AID_PPSE: &[u8] = b"2PAY.SYS.DDF01";

#[tokio::main]
async fn main() -> Result<(), nfctap::Error> {
    let shutdown_flag = Arc::new(AtomicBool::new(false));
    let shutdown_notify = Arc::new(Notify::new());
    {
        let flag = Arc::clone(&shutdown_flag);
        let notify = Arc::clone(&shutdown_notify);
        ctrlc::set_handler(move || {
            flag.store(true, Ordering::SeqCst);
            notify.notify_waiters();
        })
        .expect("failed to register Ctrl+C handler");
    }

    match list_readers() {
        Ok(readers) => {
            println!("Detected PC/SC readers ({}):", readers.len());
            for r in &readers {
                println!("  - {r}");
            }
        }
        Err(e) => println!("Waiting for PC/SC service / readers: {e}"),
    }
    println!("Place a card on a reader to dump public/unencrypted contents (Ctrl+C to exit)...");

    let options = WatcherOptions::new().with_card_options(
        CardOptions::new()
            .with_share_mode(ShareMode::Exclusive)
            .with_type_f_transport(TypeFTransportMode::Auto),
    );
    let mut watcher = AsyncWatcher::with_options(options)?;

    loop {
        if shutdown_flag.load(Ordering::SeqCst) {
            break;
        }

        let event = tokio::select! {
            _ = shutdown_notify.notified() => break,
            ev = watcher.next_event() => match ev {
                Some(ev) => ev,
                None => break,
            },
        };

        match event {
            Ok(CardEvent::ReaderAdded { reader }) => println!("[+] Reader connected: {reader}"),
            Ok(CardEvent::ReaderRemoved { reader }) => {
                println!("[-] Reader disconnected: {reader}")
            }
            Ok(CardEvent::Removed { reader }) => println!("[{reader}] Card removed"),
            Ok(CardEvent::Touched { reader, atr, card }) => {
                let info = parse_atr(&atr);
                println!("\n[{reader}] Card touched");
                println!("  ATR:  {}", format_hex(&atr));
                println!("  Type: {:?}", info);

                match card {
                    Card::TypeAMemory(mut mem) => dump_type_a(&mut mem),
                    Card::Type5(mut tag) => dump_type5(&mut tag),
                    Card::TypeF(mut fcard) => dump_type_f(&mut fcard),
                    Card::Iso7816(mut iso) => dump_iso7816(&mut iso),
                    _ => println!("  Unsupported card type."),
                }
            }
            Ok(_) => {}
            Err(e) => eprintln!("[error] {e}"),
        }
    }

    watcher.shutdown().await;
    println!("\nExited cleanly.");
    Ok(())
}

/// Dumps an ISO/IEC 15693 (NFC Forum Type 5) tag's UID, CC, blocks, and NDEF payload.
fn dump_type5(tag: &mut PcscType5Card) {
    match tag.uid() {
        Ok(uid) => println!("  UID:  {}", format_hex(&uid)),
        Err(e) => eprintln!("  UID read failed: {e}"),
    }
    match tag.read_cc() {
        Ok(cc) => println!(
            "  CC:   {} bytes user memory (cc_len={}, writable={}, magic=0x{:02X})",
            cc.user_memory_bytes,
            cc.cc_len,
            cc.is_writable(),
            cc.magic
        ),
        Err(e) => eprintln!("  CC read failed: {e}"),
    }
    match tag.read_ndef() {
        Ok(ndef) => println!(
            "  NDEF: {} bytes (order={:?}): {}  |{}|",
            ndef.len(),
            tag.active_block_order(),
            format_hex(&ndef),
            format_ascii(&ndef)
        ),
        Err(e) => eprintln!("  NDEF read failed: {e}"),
    }
}

/// Dumps all readable 4-byte pages of a Type A memory tag (NTAG / MIFARE Ultralight) from page 0x00.
fn dump_type_a(mem: &mut PcscTypeAMemoryCard) {
    match mem.uid() {
        Ok(uid) => println!("  UID:  {}", format_hex(&uid)),
        Err(e) => eprintln!("  UID read failed: {e}"),
    }

    println!("  Memory pages (4 bytes/page):");
    let mut pages_read = 0u16;
    for page in 0..MAX_TYPE_A_PAGES {
        match mem.read_blocks(page, 4) {
            Ok(data) if !data.is_empty() => {
                println!(
                    "    page {:02X}: {:11}  |{}|",
                    page,
                    format_hex(&data),
                    format_ascii(&data)
                );
                pages_read += 1;
            }
            Ok(_) | Err(_) => break,
        }
    }
    println!("  Total pages read: {pages_read}");
}

/// Enumerates all Type F system codes via 0x0C (falling back to initial Poll's system code),
/// then dumps only unauthenticated services discovered via Search Service Code (0x0A).
fn dump_type_f(fcard: &mut PcscTypeFCard) {
    let mut session = match fcard.begin_session() {
        Ok(s) => s,
        Err(e) => {
            eprintln!("  Failed to open Type F session: {e}");
            return;
        }
    };

    let initial_poll = match session.poll(
        SystemCode::WILDCARD,
        RequestCode::SystemCode,
        TimeSlot::Slots1,
    ) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("  Initial Poll (REQ) failed: {e}");
            return;
        }
    };

    println!("  PICC ID: {}", initial_poll.picc_id);
    let default_sc = match initial_poll.request_data {
        Some(RequestData::SystemCode(sc)) => Some(sc),
        _ => None,
    };

    // Enumerate all system codes via Request System Code (0x0C), falling back to default_sc.
    let system_codes: Vec<SystemCode> = match session.request_system_codes() {
        Ok(codes) if !codes.is_empty() => codes,
        _ => default_sc.into_iter().collect(),
    };

    if system_codes.is_empty() {
        println!("  System codes: (unknown; using initial Poll target)");
        dump_type_f_current_system(&mut session);
        return;
    }

    println!(
        "  System codes ({}): {}",
        system_codes.len(),
        system_codes
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ")
    );

    for sc in system_codes {
        println!("\n  [System {sc}]");
        if let Err(e) = session.poll(sc, RequestCode::None, TimeSlot::Slots1) {
            eprintln!("    Poll({sc}) failed: {e}");
            continue;
        }
        dump_type_f_current_system(&mut session);
    }
}

fn dump_type_f_current_system(session: &mut TypeFSession<'_>) {
    let entries = match session.list_services() {
        Ok(list) => list,
        Err(e) => {
            eprintln!("    Search Service Code (0x0A) failed: {e}");
            return;
        }
    };

    let mut plain_services = Vec::new();
    let mut auth_services = 0usize;
    for entry in &entries {
        if let SearchServiceEntry::Service(svc) = *entry {
            if svc.validate_plain_read().is_ok() {
                plain_services.push(svc);
            } else {
                auth_services += 1;
            }
        }
    }

    println!(
        "    Services: {} unauthenticated readable, {} auth-required (skipped)",
        plain_services.len(),
        auth_services
    );

    for svc in plain_services {
        println!("    Service {svc}:");
        let mut blocks_read = 0u16;
        for block_no in 0..MAX_TYPE_F_BLOCKS_PER_SERVICE {
            match session.read(svc, &[block_no]) {
                Ok(blocks) if !blocks.is_empty() => {
                    let b = &blocks[0];
                    println!(
                        "      block {:04X}: {}  |{}|",
                        block_no,
                        format_hex(b),
                        format_ascii(b)
                    );
                    blocks_read += 1;
                }
                Ok(_) | Err(_) => break,
            }
        }
        if blocks_read == 0 {
            println!("      (no readable blocks)");
        }
    }
}

/// Strictly read-only inspection of ISO/IEC 7816-4 (Type A / Type B) cards.
/// Never sends VERIFY or write APDUs.
fn dump_iso7816(iso: &mut PcscIso7816Card) {
    // 1. PC/SC Get Data: UID (FF CA 00 00 00) and ATS / Historical Bytes (FF CA 01 00 00)
    let get_uid = CommandApdu::new(0xFF, 0xCA, 0x00, 0x00).with_le(0);
    if let Ok(uid) = iso.transmit(&get_uid) {
        if !uid.is_empty() {
            println!("  UID:  {}  |{}|", format_hex(&uid), format_ascii(&uid));
        }
    }
    let get_ats = CommandApdu::new(0xFF, 0xCA, 0x01, 0x00).with_le(0);
    if let Ok(ats) = iso.transmit(&get_ats) {
        if !ats.is_empty() {
            println!("  ATS:  {}  |{}|", format_hex(&ats), format_ascii(&ats));
        }
    }

    // 2. Probe well-known public AIDs with SELECT (00 A4 04 00 <len> <AID> 00)
    let mut ndef_selected = false;
    let public_aids: &[(&str, &[u8])] = &[
        ("NFC Forum NDEF Type 4 Tag", AID_NDEF_TYPE4),
        ("EMV PPSE (2PAY.SYS.DDF01)", AID_PPSE),
    ];

    for &(label, aid) in public_aids {
        if let Ok(fci) = iso.select_aid_with_fci(aid) {
            println!("  AID matched: {label} ({})", format_hex(aid));
            if !fci.is_empty() {
                println!("    FCI ({} bytes):", fci.len());
                print_hex_dump("      ", &fci);
            } else {
                println!("    FCI: (empty)");
            }
            if aid == AID_NDEF_TYPE4 {
                ndef_selected = true;
            }
        }
    }

    // 3. If NFC Forum NDEF Type 4 Tag was found, re-select it and dump CC + NDEF file
    if ndef_selected && iso.select_aid_with_fci(AID_NDEF_TYPE4).is_ok() {
        dump_ndef_type4(iso);
    }
}

fn dump_ndef_type4(iso: &mut PcscIso7816Card) {
    // Select Capability Container (CC) EF: 00 A4 00 0C 02 E1 03
    let select_cc = CommandApdu::new(0x00, 0xA4, 0x00, 0x0C).with_data(&[0xE1, 0x03]);
    if iso.transmit(&select_cc).is_err() {
        return;
    }
    let cc = match iso.read_binary(0, 15) {
        Ok(bytes) if !bytes.is_empty() => bytes,
        _ => return,
    };
    println!(
        "  NDEF Type 4 Capability Container (E103, {} bytes):",
        cc.len()
    );
    print_hex_dump("    ", &cc);

    let ndef_fid = parse_ndef_file_id_from_cc(&cc).unwrap_or(0xE104);
    let ndef_fid_bytes = ndef_fid.to_be_bytes();
    let select_ndef = CommandApdu::new(0x00, 0xA4, 0x00, 0x0C).with_data(&ndef_fid_bytes);
    if iso.transmit(&select_ndef).is_err() {
        return;
    }

    // First 2 bytes of the NDEF file store the big-endian NLEN (NDEF message length)
    let (offset, read_len) = match iso.read_binary(0, 2) {
        Ok(hdr) if hdr.len() == 2 => {
            let nlen = usize::from(u16::from_be_bytes([hdr[0], hdr[1]]));
            if nlen > 0 {
                (2u16, nlen.min(MAX_NDEF_DUMP_BYTES))
            } else {
                (0u16, MAX_NDEF_DUMP_BYTES)
            }
        }
        _ => (0u16, MAX_NDEF_DUMP_BYTES),
    };

    match iso.read_binary(offset, read_len) {
        Ok(data) if !data.is_empty() => {
            println!(
                "  NDEF File ({:04X}, {} bytes from offset {}):",
                ndef_fid,
                data.len(),
                offset
            );
            print_hex_dump("    ", &data);
        }
        Ok(_) => println!("  NDEF File ({:04X}): (empty)", ndef_fid),
        Err(e) => eprintln!("  NDEF File ({:04X}) read failed: {e}", ndef_fid),
    }
}

/// Extracts the 2-byte NDEF File ID from TLV tag 0x04 inside an NFC Forum Type 4 CC file.
fn parse_ndef_file_id_from_cc(cc: &[u8]) -> Option<u16> {
    if cc.len() < 7 {
        return None;
    }
    let mut i = 7;
    while i + 2 <= cc.len() {
        let tag = cc[i];
        let len = usize::from(cc[i + 1]);
        i += 2;
        if i + len > cc.len() {
            break;
        }
        if tag == 0x04 && len >= 6 {
            return Some(u16::from_be_bytes([cc[i], cc[i + 1]]));
        }
        i += len;
    }
    None
}

fn print_hex_dump(indent: &str, data: &[u8]) {
    for (idx, chunk) in data.chunks(16).enumerate() {
        let offset = idx * 16;
        println!(
            "{indent}{offset:04X}: {:47}  |{}|",
            format_hex(chunk),
            format_ascii(chunk)
        );
    }
}

fn format_hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(" ")
}

fn format_ascii(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|&b| {
            if (0x20..=0x7E).contains(&b) {
                b as char
            } else {
                '.'
            }
        })
        .collect()
}
