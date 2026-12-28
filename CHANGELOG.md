# Changelog

All notable changes to `nfctap` (`nfctap-core`, `nfctap-pcsc`, `nfctap`) are documented in this file.

## [0.3.1] - 2026-12-28

### Added
- **Shorthand card and watcher helpers (`nfctap-core`, `nfctap-pcsc`, `nfctap`)**:
  - `Watcher::cards()` (`TouchedCards` iterator yielding touched `Card` handles) and `Watcher::wait_for_card()` for one-shot reads.
  - `Card::uid()` and `Card::read_ndef()` dispatching across Type F, ISO/IEC 7816-4, Type A memory (Type 1/2), and Type 5 tags.
  - `TypeFCard::poll_system`, `TypeFCard::read_block`, and `TypeFCard::read_services`; `PcscTypeFCard::session`, `read_block`, `read_blocks`, `read_services`, `uid`, and `read_type3_ndef`.
  - `Iso7816Card::uid()` (`FF CA 00 00 00`) and `Iso7816Card::read_record(sfi, record_no)` (`00 B2`).

## [0.3.0] - 2026-12-28

### Added
- **ISO/IEC 15693 (NFC Forum Type 5) support (`nfctap-core`, `nfctap-pcsc`, `nfctap`)**:
  - Added `CardKind::Type5`, `StorageCardType::Iso15693 { card_name }`, `PcscType5Card`, and `Card::Type5` for PC/SC Part 3 standard bytes `0x0B` / `0x0C` (e.g. NXP ICODE SLIX, ST25TV).
  - Added `Type5Card` and zero-allocation `RawType5Card` (`uid`, `read_block`, `write_block`, `read_cc` for 4-byte / 8-byte Capability Containers, `read_ndef`, `write_ndef`) with automatic `Type5BlockOrder` (`P1BlockP2Zero` / `P1ZeroP2Block`) detection for Sony RC-S300 and other PC/SC readers.
- **NFC Forum Type 1 / Type 3 / Type 4 NDEF & MIFARE DESFire helpers (`nfctap-core`)**:
  - `TypeAMemoryCard::read_type1_ndef` for Topaz / Jewel (Type 1) tags.
  - `TypeFCard::read_type3_ndef` for FeliCa Lite-S (`0x12FC` / `0x000B`).
  - `Iso7816Card::read_type4_ndef` with `SELECT EF` `P1=0x00` / `P1=0x02` fallback.
  - `Iso7816Card::transmit_desfire` for native-wrapped `90 <INS>` commands with automatic `91 AF` frame chaining.
- **Tests**:
  - Added `vsmartcard-vpcd` E2E tests covering Type 1, Type 3, Type 4 / DESFire `91 AF`, and Type 5 (Sony RC-S300 dialect) in `crates/nfctap-pcsc/tests/vpcd_e2e.rs`.

## [0.2.2] - 2026-12-10

### Changed
- Aligned workspace Cargo feature hierarchy with Rust `no_std` conventions:
  - `nfctap-core`: `default = ["std"]`, `alloc = []`, `std = ["alloc", "thiserror/std"]`; verified all public error types implement `core::error::Error` even with `--no-default-features`.
  - `nfctap-pcsc`: explicitly depends on `nfctap-core` with `default-features = false, features = ["std"]`.
  - `nfctap`: made `#![no_std]` with optional `nfctap-pcsc` (`alloc` -> `std` -> `pcsc` -> `tokio` / `tracing`, preserving `default = ["std", "pcsc", "tokio"]` for full backwards compatibility).
- Added staged feature-matrix checks (`--no-default-features`, `alloc`, `std`, `pcsc`) for `nfctap` and `nfctap-core` to GitHub Actions CI.

## [0.2.1] - 2026-12-10

### Fixed
- Added `required-features = ["tokio"]` to `monitor` and `dump` examples in `nfctap/Cargo.toml` so `cargo check --workspace --all-targets --no-default-features` compiles cleanly.
- Gated `use std::time::Duration;` in `crates/nfctap-pcsc/tests/live_hardware.rs` behind `#[cfg(feature = "tokio")]` to eliminate `unused_imports` warnings under `--no-default-features`.
- Added `--no-default-features` and default-feature workspace `--all-targets` check/clippy steps to GitHub Actions CI.

## [0.2.0] - 2026-12-10

### Added
- **Zero-allocation `#![no_std]` (no-`alloc`) high-level card APIs (`nfctap-core`)**:
  - `RawTypeFTransport`, `RawTypeFCard<'a, T>` (`polling`, `request_service`, `current_mode`, `read_without_encryption`, `write_without_encryption`, `request_system_code`), and `TypeFTransportAdapter<T>` bridge under `alloc`.
  - `RawApduTransport`, `RawIso7816Card<'a, T>` (`transmit_into` with `6C XX` retry and `61 XX` `GET RESPONSE` chaining, `select_aid`, `select_aid_with_fci_into`, `select_ef`, `read_binary_into`, `verify_pin`, `pin_retries_left`), and `ApduTransportAdapter<T>` bridge under `alloc`.
  - `RawTypeAMemoryCard<'a, T>` (`uid_into`, `ats_into`, `read_pages_into`, `write_page`, `load_key`, `authenticate`, `read_cc`, `read_ndef_into`, `write_ndef`).
  - Made `TypeFError<E>` and `ApduError<E>` available without `alloc`; all undersized buffers return `CoreError::BufferTooSmall { needed, available }` without panicking.
- **NTAG213 / NTAG215 / NTAG216 capacity detection & Type 2 Tag NDEF TLV helpers (`nfctap-core`)**:
  - `NtagCapabilityContainer::parse` and `NtagVariant` detecting NTAG213 (144B, pages `4..=39`), NTAG215 (504B, pages `4..=129`), NTAG216 (888B, pages `4..=225`), and generic Type 2 Tags, along with `is_readable()` / `is_writable()`.
  - `ndef_tlv_encoded_len`, `encode_ndef_tlv_into`, and `decode_ndef_tlv` supporting both 1-byte and 3-byte (`0xFF <hi> <lo>`) TLV lengths.
  - `read_cc`, `write_ndef` (with write-protection and capacity checks), and `read_ndef` / `read_ndef_into` on both `TypeAMemoryCard` and `RawTypeAMemoryCard`.
- **Automated Verification & Fuzzing**:
  - Added `vsmartcard-vpcd` end-to-end PC/SC test suite (`crates/nfctap-pcsc/tests/vpcd_e2e.rs`) and integrated it into GitHub Actions CI (`vpcd-e2e` job on `ubuntu-latest`).
  - Added standalone `cargo-fuzz` harness (`fuzz/`) targeting Type F decoders, ATR/Type A/NDEF/zero-alloc APIs, and PC/SC Transparent Session BER-TLV parsers.
  - Added `--no-default-features` zero-allocation integration tests (`crates/nfctap-core/tests/no_std_zero_alloc.rs`).

## [0.1.0] - 2026-12-10

- Initial release of `nfctap-core`, `nfctap-pcsc`, and `nfctap` supporting:
  - JIS X 6319-4:2026 (Type F / FeliCa): polling (`REQ`, `WUP`, `HLT`, `ATTR`), discovery (`RequestService`, `RequestResponse`, `SearchServiceCode`, `RequestSystemCode`), plaintext read/write and purse operations, mutual authentication and encrypted channel via `CipherProvider` (legacy Mode 2 and AES-128 Mode 2 New), and Annex G proximity verification (TNE).
  - ISO/IEC 7816-4 (Type A / Type B): `SELECT`, `READ BINARY`, `GET DATA`, `VERIFY` (`PinStatus`), and raw APDU exchange with automatic `6C XX` retry and bounded `61 XX` `GET RESPONSE` chaining.
  - PC/SC Part 3 Type A memory tags (NTAG / MIFARE): `FF CA`, `FF B0`, `FF D6`, `FF 82`, `FF 86`.
  - PC/SC transport (`winscard.dll` / `libpcsclite` / `PCSC.framework`), CCID Transparent Session (`FF C2`) with Sony PaSoRi (`FF FE`) and ACR122U / PN532 (`FF 00 ... D4 42`) automatic fallbacks, and blocking `Watcher` / Tokio `AsyncWatcher` (with `shutdown()`).
  - `#![no_std]` (`alloc`-optional, `#![forbid(unsafe_code)]`) core crate with English rustdoc across all crates.
