# Changelog

All notable changes to `nfctap` (`nfctap-core`, `nfctap-pcsc`, `nfctap`) are documented in this file.

## [0.1.0] - 2026-12-10

- Initial release of `nfctap-core`, `nfctap-pcsc`, and `nfctap` supporting:
  - JIS X 6319-4:2026 (Type F / FeliCa): polling (`REQ`, `WUP`, `HLT`, `ATTR`), discovery (`RequestService`, `RequestResponse`, `SearchServiceCode`, `RequestSystemCode`), plaintext read/write and purse operations, mutual authentication and encrypted channel via `CipherProvider` (legacy Mode 2 and AES-128 Mode 2 New), and Annex G proximity verification (TNE).
  - ISO/IEC 7816-4 (Type A / Type B): `SELECT`, `READ BINARY`, `GET DATA`, `VERIFY` (`PinStatus`), and raw APDU exchange with automatic `6C XX` retry and bounded `61 XX` `GET RESPONSE` chaining.
  - PC/SC Part 3 Type A memory tags (NTAG / MIFARE): `FF CA`, `FF B0`, `FF D6`, `FF 82`, `FF 86`.
  - PC/SC transport (`winscard.dll` / `libpcsclite` / `PCSC.framework`), CCID Transparent Session (`FF C2`) with Sony PaSoRi (`FF FE`) and ACR122U / PN532 (`FF 00 ... D4 42`) automatic fallbacks, and blocking `Watcher` / Tokio `AsyncWatcher` (with `shutdown()`).
  - `#![no_std]` (`alloc`-optional, `#![forbid(unsafe_code)]`) core crate with English rustdoc across all crates.
