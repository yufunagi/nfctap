//! # `nfctap-core`
//!
//! Pure Rust (`#![no_std]`, `#![forbid(unsafe_code)]`) contactless smart card protocol crate
//! with no OS or PC/SC dependency.
//!
//! ## Modules
//! - [`type_f`]: JIS X 6319-4:2026 (Type F / FeliCa) frame codecs, dynamic timeout math,
//!   plaintext read/write with chunking, purse operations, `CipherProvider` mutual authentication
//!   and encrypted channel, and Annex G TNE proximity verification.
//! - [`iso7816`]: ISO/IEC 7816-4 APDU encoding/decoding and `Iso7816Card` with automatic
//!   `6C XX` retry and `61 XX` `GET RESPONSE` chaining.
//! - [`type_a`]: PC/SC Part 3 pseudo-APDU helpers for Type A memory tags (NTAG / MIFARE).
//! - [`atr`]: PC/SC Part 3 ATR parser and card-kind classification.
//!
//! ## Feature Flags
//! | Feature | Default | Description |
//! |---|---|---|
//! | `std` | Enabled | Implies `alloc` and enables `std` support (`thiserror/std`). |
//! | `alloc` | Via `std` | Enables owned card handles (`TypeFCard`, `SecureTypeFCard`, `Iso7816Card`, `TypeAMemoryCard`). |
//!
//! With `default-features = false`, zero-allocation high-level card handles (`RawTypeFCard`,
//! `RawIso7816Card`, `RawTypeAMemoryCard`), slice-based encoders/decoders, ATR parsing, NTAG
//! NDEF helpers, and `core::error::Error` implementations compile in `#![no_std]` environments
//! without an allocator.
//!
//! ## Example (`#![no_std]` frame encoding & ATR classification)
//! ```rust
//! use nfctap_core::atr::{CardKind, parse_atr};
//! use nfctap_core::type_f::commands::encode_req;
//! use nfctap_core::type_f::{RequestCode, SystemCode, TimeSlot};
//!
//! // Classify a PC/SC Part 3 FeliCa ATR
//! let atr = [
//!     0x3B, 0x8F, 0x80, 0x01, 0x80, 0x4F, 0x0C, 0xA0, 0x00, 0x00,
//!     0x03, 0x06, 0x11, 0x00, 0x3B, 0x00, 0x00, 0x00, 0x00, 0x42,
//! ];
//! assert_eq!(parse_atr(&atr).kind, CardKind::TypeF);
//!
//! // Encode a REQ command (with leading LEN byte) into a stack buffer
//! let mut buf = [0u8; 16];
//! let len = encode_req(SystemCode::WILDCARD, RequestCode::SystemCode, TimeSlot::Slots1, &mut buf)
//!     .unwrap();
//! assert_eq!(&buf[..len], &[0x06, 0x00, 0xFF, 0xFF, 0x01, 0x00]);
//! ```

#![no_std]
#![forbid(unsafe_code)]

#[cfg(feature = "alloc")]
extern crate alloc;

#[cfg(feature = "std")]
extern crate std;

pub mod atr;
pub mod error;
pub mod iso7816;
pub mod type5;
pub mod type_a;
pub mod type_f;

pub use error::{
    CoreError, ErrorBlockLocation, Iso7816StatusError, StatusCodeKind, StatusFlagError,
};
