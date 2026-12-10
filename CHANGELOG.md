# Changelog

All notable changes to `nfctap` (`nfctap-core`, `nfctap-pcsc`, `nfctap`) are documented in this file.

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
