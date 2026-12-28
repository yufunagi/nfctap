# nfctap

[![CI](https://github.com/yufunagi/nfctap/actions/workflows/ci.yml/badge.svg)](https://github.com/yufunagi/nfctap/actions/workflows/ci.yml)
[![Crates.io](https://img.shields.io/crates/v/nfctap.svg)](https://crates.io/crates/nfctap)
[![docs.rs](https://docs.rs/nfctap/badge.svg)](https://docs.rs/nfctap)
[![License](https://img.shields.io/crates/l/nfctap.svg)](./LICENSE-MIT)

[日本語版 README](./README.ja.md)

Rust library for NFC and contactless smart cards over PC/SC, supporting ISO/IEC 7816-4 (Type A / Type B), PC/SC Type A memory tags (NTAG / MIFARE / Topaz), JIS X 6319-4:2026 (Type F / FeliCa), and ISO/IEC 15693 (Type 5 / ICODE).

## Scope

- PC/SC Part 3 ATR classification (`Card::TypeAMemory`, `Card::Iso7816`, `Card::TypeF`, `Card::Type5`)
- Blocking (`Watcher`) and `tokio` async (`AsyncWatcher` / `futures_core::Stream`) multi-reader event monitoring
- PC/SC Part 3 Type A memory tags (NTAG213 / 215 / 216, MIFARE Ultralight / Classic, Topaz / Jewel): `FF CA` (UID/ATS), `FF B0` (read), `FF D6` (write), `FF 82` (load key), `FF 86` (authenticate), automatic NTAG213/215/216 Capability Container capacity detection (`read_cc`), Type 2 Tag NDEF TLV read/write (`read_ndef` / `write_ndef`), and Type 1 Tag NDEF read (`read_type1_ndef`)
- ISO/IEC 15693 (Type 5 / ICODE SLIX / ST25TV): `FF CA` (UID), `FF B0` (read), `FF D6` (write), 4-byte / 8-byte Capability Container parsing (`read_cc`), Type 5 NDEF TLV read/write (`read_ndef` / `write_ndef`), and automatic P1/P2 block-order detection (`P1BlockP2Zero` / `P1ZeroP2Block`)
- Zero-allocation `#![no_std]` (no-`alloc`) high-level card APIs in `nfctap-core`: `RawTypeFCard`, `RawIso7816Card`, `RawTypeAMemoryCard`, and `RawType5Card` over caller-provided scratch buffers (`RawTypeFTransport` / `RawApduTransport`)
- ISO/IEC 7816-4 (Type A / Type B): `SELECT` (AID / EF), `READ BINARY`, `GET DATA`, `VERIFY`, raw APDU exchange with automatic `6C XX` retry and `61 XX` `GET RESPONSE` chaining, Type 4 Tag NDEF read (`read_type4_ndef`), and MIFARE DESFire native-wrapped `91 AF` chaining (`transmit_desfire`)
- JIS X 6319-4:2026 (Type F / FeliCa):
  - Polling and control: `REQ`, `WUP`, `HLT`, `ATTR`
  - Discovery and mode queries: `RequestService`, `RequestResponse`, `SearchServiceCode` (`0x0A`), `RequestSystemCode` (`0x0C`)
  - Plaintext read/write (`read`, `read_blocks` with automatic chunking, `write`), purse operations (`read_purse`, `decrement`, `cashback`), and Type 3 Tag NDEF read (`read_type3_ndef`)
  - Mutual authentication and encrypted channel via external `CipherProvider` trait (legacy Mode 2 and AES-128 Mode 2 New)
  - Annex G proximity verification (TNE), using the fixed 65,535 µs timeout for `TNE_NonceExchange`
  - 2-byte / 3-byte little-endian block element encoding, response timeout calculation from the Response Time Descriptor, and Status Flag 1/2 error types

## Supported Readers

- **Hardware-verified**: Sony FeliCa Port/PaSoRi 4.0 (**RC-S300**) on Windows and Linux (`pcscd` / `libccid`)
- **E2E-verified via `vsmartcard-vpcd`**:
  - Type F (FeliCa) over ACS ACR122U / PN532 pseudo-APDU (`FF 00 ... D4 42`) automatic fallback and Type 3 NDEF (FeliCa Lite-S) reads
  - Standard PC/SC Part 3 storage card reads (Type 1 Topaz / Jewel, Type 2 NTAG / MIFARE Ultralight)
  - ISO/IEC 7816-4 Type 4 NDEF Tag reads and MIFARE DESFire (`91 AF`) chaining
  - ISO/IEC 15693 Type 5 NDEF read/write (Sony RC-S300 P1/P2 dialect)
- **Other PC/SC readers**: Supports standard PC/SC 2.01 Transparent Session (`FF C2`) CCID readers (such as ACS ACR1252U and Identiv uTrust 3700 F) and automatic fallback to Sony PaSoRi passthrough APDU (`FF FE`) when `FF C2` is rejected.

## Workspace Crates

| Crate | Description |
|---|---|
| `nfctap-core` | `#![no_std]` (`alloc`/`std` optional, `#![forbid(unsafe_code)]`) protocol encoders/decoders, zero-allocation card APIs, ATR parser, NTAG NDEF helpers, and timeout math |
| `nfctap-pcsc` | PC/SC transport (`winscard.dll` / `libpcsclite` / `PCSC.framework`), CCID Transparent Session (`FF C2`) with reader fallbacks, `Watcher` and `AsyncWatcher` |
| `nfctap` | `#![no_std]` facade crate re-exporting `nfctap-core` and (optionally) `nfctap-pcsc` with `nfctap::prelude::*` |

### Feature Flags (`nfctap`)

| Feature | Default | Implies | Description |
|---|---|---|---|
| `alloc` | Via `std` | `nfctap-core/alloc` | Owned `nfctap-core` card handles (`TypeFCard`, `Iso7816Card`, `TypeAMemoryCard`, `Type5Card`) |
| `std` | Enabled | `alloc`, `nfctap-core/std` | Standard library support for `nfctap-core` |
| `pcsc` | Enabled | `std`, `dep:nfctap-pcsc` | OS PC/SC transport and blocking `Watcher` |
| `tokio` | Enabled | `pcsc`, `nfctap-pcsc/tokio` | Async `AsyncWatcher` (`tokio` + `futures_core::Stream`) |
| `tracing` | Disabled | `pcsc`, `nfctap-pcsc/tracing` | Structured `tracing` logs for APDU/CCID frames and watcher events |

For pure `#![no_std]` zero-allocation embedded usage, set `default-features = false` on `nfctap` (or `nfctap-core`).

## Usage

```toml
[dependencies]
nfctap = "0.3"
tokio = { version = "1", features = ["rt-multi-thread", "macros"] }
```

### Detecting cards and reading a Type A memory tag (NTAG / MIFARE Ultralight)

```rust,no_run
use nfctap::prelude::*;

#[tokio::main]
async fn main() -> Result<(), nfctap::Error> {
    let mut watcher = AsyncWatcher::start()?;

    while let Some(event) = watcher.next_event().await {
        match event? {
            CardEvent::Touched { reader, atr, card } => {
                println!("[{reader}] ATR: {:02X?}", atr);
                if let Card::TypeAMemory(mut tag) = card {
                    let uid = tag.uid()?;
                    let page4 = tag.read_blocks(4, 4)?;
                    println!("  UID:    {:02X?}", uid);
                    println!("  Page 4: {:02X?}", page4);
                }
            }
            CardEvent::Removed { reader } => println!("[{reader}] Card removed"),
            _ => {}
        }
    }
    Ok(())
}
```

### Reading a Type F (FeliCa) card

```rust,no_run
use nfctap::prelude::*;

fn read_type_f(mut fcard: PcscTypeFCard) -> Result<(), nfctap::Error> {
    let mut session = fcard.begin_session()?;
    let poll = session.poll(
        SystemCode::WILDCARD,
        RequestCode::SystemCode,
        TimeSlot::Slots1,
    )?;
    println!("PICC ID: {}", poll.picc_id);
    println!("Mode: {:?}", session.current_mode()?);

    // Read 4 blocks from an unauthenticated service (chunked automatically if > 4)
    let blocks = session.read_blocks(0x090F, &[0, 1, 2, 3])?;
    for (i, block) in blocks.iter().enumerate() {
        println!("block {i}: {:02X?}", block);
    }
    Ok(())
}
```

### Zero-allocation `#![no_std]` (no-`alloc`) & NTAG NDEF read/write

For embedded targets (`embassy`, `RTIC`, etc.), disable default features on `nfctap-core` and use `RawTypeFCard`, `RawIso7816Card`, or `RawTypeAMemoryCard` with stack-allocated buffers:

```rust,ignore
use nfctap_core::type_a::{NtagVariant, RawTypeAMemoryCard};

let mut tx_buf = [0u8; 64];
let mut rx_buf = [0u8; 64];
let mut tag = RawTypeAMemoryCard::new(my_raw_apdu_transport, &mut tx_buf, &mut rx_buf);

let cc = tag.read_cc()?; // Detects NtagVariant::Ntag213 / Ntag215 / Ntag216
let ndef_uri = b"\xD1\x01\x0A\x55\x04nfctap.rs";
tag.write_ndef(ndef_uri)?; // Verifies CC write permission and capacity

let mut out = [0u8; 64];
let len = tag.read_ndef_into(&mut out)?;
assert_eq!(&out[..len], ndef_uri);
```

## Examples

Monitor reader and card events:

```bash
cargo run -p nfctap --example monitor
```

Read-only dump of public/unencrypted memory across all card types (Type A memory pages, Type F all system codes & unauthenticated services, and ISO/IEC 7816-4 UID/ATS/public AIDs/NDEF Type 4):

```bash
cargo run -p nfctap --example dump
```

Set `NFCTAP_TRACE=1` to print raw CCID/APDU hex frames and watcher state transitions to `stderr`, or enable the optional `tracing` feature for structured logs.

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

`nfctap` avoids this by querying `FEATURE_CCID_ESC_COMMAND` (`0x13`) via `CM_IOCTL_GET_FEATURE_REQUEST` and using `ShareMode::Direct`. Because `libccid` disables CCID escape commands by default, enable `DRIVER_OPTION_CCID_EXCHANGE_AUTHORIZED` (`0x0001`) in `/etc/libccid_Info.plist`:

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

On Linux, you can also run end-to-end PC/SC tests without a physical reader by installing `vsmartcard-vpcd` (Virtual Smart Card Reader) and connecting a card emulator to `pcscd` over TCP.

## Roadmap

- `nfctap-usb`: Optional driverless direct-USB transport crate using `nusb` for readers such as Sony RC-S380 that do not expose PC/SC 2.01 CCID Transparent Session.

## License

Dual-licensed under Apache-2.0 ([LICENSE-APACHE](./LICENSE-APACHE)) or MIT ([LICENSE-MIT](./LICENSE-MIT)), at your option.
