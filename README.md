# proxcard

[![CI](https://github.com/yufunagi/proxcard/actions/workflows/ci.yml/badge.svg)](https://github.com/yufunagi/proxcard/actions/workflows/ci.yml)
[![Crates.io](https://img.shields.io/crates/v/proxcard.svg)](https://crates.io/crates/proxcard)
[![docs.rs](https://docs.rs/proxcard/badge.svg)](https://docs.rs/proxcard)
[![License](https://img.shields.io/crates/l/proxcard.svg)](./LICENSE-MIT)

[日本語版 README はこちら (README.ja.md)](./README.ja.md)

A high-level, cross-platform Rust NFC / contactless smart card library with **complete JIS X 6319-4:2026 (Type F / FeliCa)** support alongside **ISO/IEC 7816-4 (Type A / Type B)** and **Type A Memory (NTAG / MIFARE)** cards.

Designed so callers never need to touch raw command codes, little-endian byte swapping, block-list bit layouts, or PC/SC transparent session TLVs.

## Highlights

- **Zero command-byte knowledge**: Specify system codes, service codes, and block numbers (or AID / EF) directly with type-safe Rust APIs.
- **Full JIS X 6319-4:2026 (Type F) coverage**:
  - Polling & control (`REQ`, `WUP`, `HLT`, `ATTR`)
  - Service discovery (`RequestService`), mode query (`RequestResponse`), unencrypted `Read` / `Write`
  - Type-safe purse helpers (`read_purse`, `decrement`, `cashback`)
  - Pluggable mutual authentication & encrypted channel (`CipherProvider` trait for both legacy `Mode 2` and AES-128 `Mode 2 New`)
  - Annex G relay-attack countermeasure (**TNE proximity verification** with the errata-compliant fixed `65,535 µs` nonce exchange timeout)
  - Automatic 2-byte / 3-byte little-endian block element selection, dynamic timeout calculation from the Response Time Descriptor, and structured Status Flag 1/2 error mapping
- **Unified Type A / Type B / Type F dispatch**: PC/SC Part 3 ATR parsing automatically classifies touched cards into `Card::TypeF`, `Card::Iso7816` (with automatic `6C XX` / `61 XX` chaining), or `Card::TypeAMemory`.
- **Sync & Async (`tokio` / `futures_core::Stream`) card watching**: Multi-reader hot-plugging, Windows `SCardSvr` auto-recovery, and zero-latency (`0 ms`) physical card removal detection with pinpoint post-session RF recovery grace.
- **Reusable `#![no_std]` core**: `proxcard-core` has `#![forbid(unsafe_code)]` and builds without `std` or `alloc` (`default-features = false`) for embedded targets or FFI bindings.

## Crate Architecture

| Crate | Purpose |
|---|---|
| `proxcard-core` | `#![no_std]` (`alloc` optional) pure Rust protocol encoders/decoders, state machines, ATR parser, dynamic timeout math |
| `proxcard-pcsc` | Cross-platform PC/SC transport (`winscard.dll` / `libpcsclite` / `PCSC.framework`), Transparent Session (`FF C2`) + dialect fallback, `Watcher` & `AsyncWatcher` |
| `proxcard` | Facade crate re-exporting everything with a convenient `proxcard::prelude::*` |

## Quick Start

Add `proxcard` to your `Cargo.toml`:

```toml
[dependencies]
proxcard = "0.1"
tokio = { version = "1", features = ["rt-multi-thread", "macros"] }
```

Monitor readers asynchronously and read a Type F card:

```rust,no_run
use proxcard::prelude::*;

#[tokio::main]
async fn main() -> Result<(), proxcard::Error> {
    let options = WatcherOptions::new().with_card_options(
        CardOptions::new()
            .with_share_mode(ShareMode::Exclusive)
            .with_type_f_transport(TypeFTransportMode::Auto),
    );
    let mut watcher = AsyncWatcher::with_options(options)?;

    while let Some(event) = watcher.next_event().await {
        match event? {
            CardEvent::Touched { reader, card, .. } => {
                println!("Card touched on {reader}");
                if let Card::TypeF(mut fcard) = card {
                    let mut session = fcard.begin_session()?;
                    let poll = session.poll(
                        SystemCode::WILDCARD,
                        RequestCode::SystemCode,
                        TimeSlot::Slots1,
                    )?;
                    println!("PICC ID: {}", poll.picc_id);
                    println!("Mode: {:?}", session.current_mode()?);
                }
            }
            CardEvent::Removed { reader } => println!("Card removed from {reader}"),
            CardEvent::ReaderAdded { reader } => println!("Reader connected: {reader}"),
            CardEvent::ReaderRemoved { reader } => println!("Reader disconnected: {reader}"),
        }
    }
    Ok(())
}
```

Run the bundled CLI example:

```bash
cargo run -p proxcard --example monitor
```

Set `PROXCARD_TRACE=1` to dump raw CCID/APDU hex frames and watcher transitions to `stderr` for diagnostics.

## Platform Setup

### Windows

- Uses the built-in `winscard.dll` Smart Card service — no extra libraries required.
- Tested on real hardware with **SONY FeliCa Port/PaSoRi 4.0 (RC-S300)**.

### Linux (`pcscd` + `libpcsclite`)

Install `pkg-config`, `libpcsclite-dev`, `pcscd`, and `libccid`:

```bash
sudo apt update
sudo apt install -y pkg-config libpcsclite-dev pcscd libccid
sudo systemctl enable --now pcscd.socket pcscd.service
```

> **Note for Sony RC-S300 / CCID Transparent Session on Linux:**
> When entering PC/SC 2.01 Transparent Session (`FF C2 00 00 02 81 00`), the RC-S300 stops card-presence polling and signals slot removal to `pcscd`, which causes normal `SCardTransmit` sessions longer than ~19 ms to fail with `RemovedCard`.
> To allow `proxcard` to use `ShareMode::Direct` + `FEATURE_CCID_ESC_COMMAND` (`CM_IOCTL_GET_FEATURE_REQUEST`), enable `DRIVER_OPTION_CCID_EXCHANGE_AUTHORIZED` (`0x0001`) in `/etc/libccid_Info.plist`:
>
> ```xml
> <key>ifdDriverOptions</key>
> <string>0x0001</string>
> ```
>
> Then restart `pcscd`:
>
> ```bash
> sudo systemctl restart pcscd.service
> ```

### macOS

- Uses the built-in `PCSC.framework` (`CryptoTokenKit`) — no extra libraries required.
- `proxcard` automatically prefers `SCardBeginTransaction` + `SCardTransmit` on macOS and polls reader lists for hot-plug detection when `\\?PnP?\Notification` is unavailable.

## Running Tests

Unit tests & protocol vectors (no reader required):

```bash
cargo test --workspace --all-features
```

Live hardware integration tests (place a Type F card on a connected PC/SC reader):

```bash
cargo test -- --ignored --nocapture --test-threads=1
```

## License

Licensed under either of:

- Apache License, Version 2.0 ([LICENSE-APACHE](./LICENSE-APACHE))
- MIT license ([LICENSE-MIT](./LICENSE-MIT))

at your option.

## Trademarks & Disclaimer

- **FeliCa** and **PaSoRi** are registered trademarks or trademarks of Sony Group Corporation or its affiliates.
- **MIFARE** and **NTAG** are registered trademarks of NXP B.V.
- **Windows** is a registered trademark of Microsoft Corporation. **macOS** is a trademark of Apple Inc. **Linux** is a registered trademark of Linus Torvalds.
- All other product names, company names, and logos mentioned are trademarks or registered trademarks of their respective owners.

`proxcard` is an independent, unofficial open-source project and is not affiliated with, endorsed by, or sponsored by Sony Group Corporation, NXP B.V., the Japanese Industrial Standards Committee (JISC), or any other vendor or standards organization.

