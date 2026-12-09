# Changelog

All notable changes to `proxcard` (`proxcard-core`, `proxcard-pcsc`, `proxcard`) are documented in this file.

## [0.2.0] - 2026-12-09

### Breaking Changes
- `Iso7816Card::pin_retries_left` now returns `Result<PinStatus, ApduError<T::Error>>` (`PinStatus::Verified` / `PinStatus::RetriesLeft(u8)`) instead of a magic `0xFF` sentinel `u8`.
- `Card::from_pcsc_card` is now infallible and returns `Card` directly instead of `Result<Card, PcscError>`.
- `ApduError<E>` is now marked `#[non_exhaustive]`.
- Added `PcscError::CardDisconnected` for closed/disconnected card or session handles (replacing misleading reuse of `PcscError::WatcherClosed`).
- Added `CoreError::ResponseChainingExceeded { max_rounds }` for excessive ISO/IEC 7816-4 `61 XX` `GET RESPONSE` chaining (replacing `CoreError::Transport`).
- Hid `AnnexBCipherAdapter::with_file_count_override` from public docs (`#[doc(hidden)]`).

### Added
- `AsyncWatcher::shutdown(self)` for non-blocking graceful shutdown from Tokio async tasks (draining pending events and joining the background thread via `spawn_blocking`).
- Support for multi-byte (3+ byte) BER-TLV tags in `parse_transparent_exchange_response`.
- Dedicated `#![no_std]` (no-`alloc`) and malformed-frame test suite (`no_std_and_malformed.rs`), 3-byte BER-TLV tests, and unit tests for the extracted `WatcherStateMachine`.
- Named protocol constants in `proxcard_core::iso7816`, `proxcard_core::type_a`, and `proxcard_core::atr`.

### Fixed
- Fixed a potential `SCARDCONTEXT` leak on Windows in `DirectEscapeHandle::connect` when `reader_name` contains an interior NUL byte, added `// SAFETY:` invariants to all `unsafe` blocks, and validated `DWORD` length conversions.
- Added bounds checks on lengths returned by external `CipherProvider` / `AnnexBCipherCore` implementations and on `read_purse` / `secure_read_purse` block responses.
- Added missing `blocks.len() > 255` check in `encode_secure_write_plaintext`.
- Tightened `decode_request_system_code_response` to reject trailing garbage bytes.
- Made `max_response_time_us` use saturating arithmetic and capped `Iso7816Card::read_binary` initial `Vec::with_capacity`.
- Replaced per-APDU 4 KiB heap allocations in `PcscApduTransport` / `PcscTypeFTransport` with reusable receive scratch buffers and switched `status2` to `status2_len()`.
- Bounded `AsyncWatcher` channel capacity (64) and made `AsyncWatcher::drop` non-blocking on Tokio worker threads.
- Fixed `cargo test -p proxcard-core --no-default-features` compilation by gating `alloc`-dependent integration tests.

### Changed
- Split `proxcard-core/src/type_f/commands.rs` into `commands/{mod,poll,read_write,secure,tne}.rs` while preserving all public re-exports.
- Unified all public rustdoc comments (`///` and `//!`) across all three crates in English.

## [0.1.0] - 2026-12-09

- Initial release of `proxcard-core`, `proxcard-pcsc`, and `proxcard` supporting JIS X 6319-4:2026 (Type F / FeliCa), ISO/IEC 7816-4 (Type A / Type B), and PC/SC Part 3 Type A memory tags (NTAG / MIFARE).
