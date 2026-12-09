# proxcard

[![CI](https://github.com/yufunagi/proxcard/actions/workflows/ci.yml/badge.svg)](https://github.com/yufunagi/proxcard/actions/workflows/ci.yml)
[![Crates.io](https://img.shields.io/crates/v/proxcard.svg)](https://crates.io/crates/proxcard)
[![docs.rs](https://docs.rs/proxcard/badge.svg)](https://docs.rs/proxcard)
[![License](https://img.shields.io/crates/l/proxcard.svg)](./LICENSE-MIT)

[日本語版 README](./README.ja.md)

Rust library for NFC and contactless smart cards over PC/SC, covering JIS X 6319-4:2026 (Type F / FeliCa), ISO/IEC 7816-4 (Type A / Type B), and PC/SC Type A memory tags (NTAG / MIFARE).

## Scope

- JIS X 6319-4:2026 (Type F)
  - Polling and control: `REQ`, `WUP`, `HLT`, `ATTR`
  - Service and mode queries: `RequestService`, `RequestResponse`
  - Plaintext read/write (`read`, `read_blocks` with automatic chunking, `write`), purse operations (`read_purse`, `decrement`, `cashback`)
  - Mutual authentication and encrypted channel via external `CipherProvider` trait (legacy Mode 2 and AES-128 Mode 2 New)
  - Annex G proximity verification (TNE), using the fixed 65,535 µs timeout for `TNE_NonceExchange`
  - 2-byte / 3-byte little-endian block element encoding, response timeout calculation from the Response Time Descriptor, and Status Flag 1/2 error types
- ISO/IEC 7816-4 (Type A / Type B)
  - `SELECT` (AID / EF), `READ BINARY`, `GET DATA`, `VERIFY`, raw APDU exchange
  - Automatic `6C XX` retry and `61 XX` `GET RESPONSE` chaining
- PC/SC Part 3 Type A memory tags (`FF CA`, `FF B0`, `FF D6`, `FF 82`, `FF 86`)
- PC/SC Part 3 ATR classification (`Card::TypeF`, `Card::Iso7816`, `Card::TypeAMemory`)
- Blocking (`Watcher`) and `tokio` async (`AsyncWatcher` / `futures_core::Stream`) multi-reader event monitoring

## Workspace Crates

| Crate | Description |
|---|---|
| `proxcard-core` | `#![no_std]` (`alloc` optional, `#![forbid(unsafe_code)]`) protocol encoders/decoders, ATR parser, timeout math, and card state machines |
| `proxcard-pcsc` | PC/SC transport (`winscard.dll` / `libpcsclite` / `PCSC.framework`), CCID Transparent Session (`FF C2`) with reader fallbacks, `Watcher` and `AsyncWatcher` |
| `proxcard` | Facade crate re-exporting `proxcard-core` and `proxcard-pcsc` with `proxcard::prelude::*` |

## Usage

```toml
[dependencies]
proxcard = "0.1"
tokio = { version = "1", features = ["rt-multi-thread", "macros"] }
```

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
            _ => {}
        }
    }
    Ok(())
}
```

Run the example CLI:

```bash
cargo run -p proxcard --example monitor
```

Set `PROXCARD_TRACE=1` to print raw CCID/APDU hex frames and watcher state transitions to `stderr`, or enable the optional `tracing` feature for structured logs.

## Platform Notes

### Windows

- Uses the built-in `winscard.dll` Smart Card service. No additional dependencies are required.
- Tested on SONY FeliCa Port/PaSoRi 4.0 (RC-S300).

### Linux (`pcscd` / `libpcsclite`)

Install `pkg-config`, `libpcsclite-dev`, `pcscd`, and `libccid`:

```bash
sudo apt update
sudo apt install -y pkg-config libpcsclite-dev pcscd libccid
sudo systemctl enable --now pcscd.socket pcscd.service
```

#### Sony RC-S300 and `libccid` Transparent Session

After receiving `Start Transparent Session` (`FF C2 00 00 02 81 00`), the RC-S300 stops card-presence polling and signals slot removal to `pcscd`. On a regular `SCardTransmit` handle, sessions lasting longer than ~19 ms fail with `RemovedCard`.

`proxcard` avoids this by querying `FEATURE_CCID_ESC_COMMAND` (`0x13`) via `CM_IOCTL_GET_FEATURE_REQUEST` and using `ShareMode::Direct`. Because `libccid` disables CCID escape commands by default, enable `DRIVER_OPTION_CCID_EXCHANGE_AUTHORIZED` (`0x0001`) in `/etc/libccid_Info.plist`:

```xml
<key>ifdDriverOptions</key>
<string>0x0001</string>
```

Then restart `pcscd`:

```bash
sudo systemctl restart pcscd.service
```

### macOS

- Uses the built-in `PCSC.framework`. No additional dependencies are required.
- Defaults to `SCardBeginTransaction` + `SCardTransmit` on existing card handles and falls back to periodic reader-list polling when `\\?PnP?\Notification` is unsupported.

## Testing

Unit tests and JIS X 6319-4 protocol vectors (no reader required):

```bash
cargo test --workspace --all-features
```

Hardware integration tests (requires a PC/SC reader with a Type F card placed on it):

```bash
cargo test -- --ignored --nocapture --test-threads=1
```

## License

Dual-licensed under Apache-2.0 ([LICENSE-APACHE](./LICENSE-APACHE)) or MIT ([LICENSE-MIT](./LICENSE-MIT)), at your option.

## Trademarks & Disclaimer

- **FeliCa** and **PaSoRi** are registered trademarks or trademarks of Sony Group Corporation or its affiliates.
- **MIFARE** and **NTAG** are registered trademarks of NXP B.V.
- **Windows** is a registered trademark of Microsoft Corporation. **macOS** is a trademark of Apple Inc. **Linux** is a registered trademark of Linus Torvalds.
- All other product names, company names, and logos mentioned are trademarks or registered trademarks of their respective owners.

`proxcard` is an independent, unofficial open-source project and is not affiliated with, endorsed by, or sponsored by Sony Group Corporation, NXP B.V., the Japanese Industrial Standards Committee (JISC), or any other vendor or standards organization.
