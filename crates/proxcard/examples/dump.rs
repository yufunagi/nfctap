//! Read-only unencrypted memory dump example for Type A memory tags and Type F (FeliCa) cards.
//!
//! Run with:
//! ```bash
//! cargo run -p proxcard --example dump
//! ```

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use proxcard::prelude::*;
use tokio::sync::Notify;

/// Safety cap on Type A memory pages to read (NTAG216 has 231 pages).
const MAX_TYPE_A_PAGES: u16 = 256;
/// Safety cap on Type F blocks to read per unauthenticated service.
const MAX_TYPE_F_BLOCKS_PER_SERVICE: u16 = 64;

#[tokio::main]
async fn main() -> Result<(), proxcard::Error> {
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
    println!("Place a card on a reader to dump unencrypted contents (Ctrl+C to exit)...");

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
                    Card::TypeF(mut fcard) => dump_type_f(&mut fcard),
                    Card::Iso7816(_) => {
                        println!(
                            "  ISO/IEC 7816-4 card detected (select an application AID to read files)."
                        );
                    }
                    _ => println!("  Unsupported card type."),
                }
            }
            Ok(_) => {}
            Err(e) => eprintln!("[error] {e}"),
        }
    }

    drop(watcher);
    println!("\nExited cleanly.");
    Ok(())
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

/// Enumerates Type F services via Search Service Code (0x0A) and dumps only unauthenticated services.
fn dump_type_f(fcard: &mut PcscTypeFCard) {
    let mut session = match fcard.begin_session() {
        Ok(s) => s,
        Err(e) => {
            eprintln!("  Failed to open Type F session: {e}");
            return;
        }
    };

    let poll = match session.poll(
        SystemCode::WILDCARD,
        RequestCode::SystemCode,
        TimeSlot::Slots1,
    ) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("  Poll (REQ) failed: {e}");
            return;
        }
    };

    println!("  PICC ID: {}", poll.picc_id);
    if let Some(RequestData::SystemCode(sc)) = poll.request_data {
        println!("  System:  {sc}");
    }

    let entries = match session.list_services() {
        Ok(list) => list,
        Err(e) => {
            eprintln!("  Search Service Code (0x0A) failed: {e}");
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
        "  Services found: {} unauthenticated readable, {} auth-required (skipped)",
        plain_services.len(),
        auth_services
    );

    for svc in plain_services {
        println!("  Service {svc}:");
        let mut blocks_read = 0u16;
        for block_no in 0..MAX_TYPE_F_BLOCKS_PER_SERVICE {
            match session.read(svc, &[block_no]) {
                Ok(blocks) if !blocks.is_empty() => {
                    let b = &blocks[0];
                    println!(
                        "    block {:04X}: {}  |{}|",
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
            println!("    (no readable blocks)");
        }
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
