//! # `nfctap`
//!
//! Cross-platform Rust library for NFC and contactless smart cards over PC/SC and `#![no_std]`
//! embedded targets, supporting **NFC-A / NFC-B / NFC-F / NFC-V** (**ISO/IEC 14443 Type A & B**,
//! **JIS X 6319-4:2026 / FeliCa**, **ISO/IEC 15693**) and **NFC Forum Type 1–5 NDEF tags**.
//!
//! ## Workspace Crates
//! - [`core`] (`nfctap-core`): `#![no_std]` (`alloc`/`std` optional) Pure Rust protocol layer
//! - `pcsc` (`nfctap-pcsc`, enabled by the `pcsc` feature): Windows / Linux / macOS PC/SC
//!   transport and watchers
//! - `nfctap` (this crate): `#![no_std]` unified facade re-exporting both crates and [`prelude`]
//!
//! ## Feature Flags
//! | Feature | Default | Implies | Description |
//! |---|---|---|---|
//! | `alloc` | Via `std` | `nfctap-core/alloc` | Owned `nfctap-core` card handles (`TypeFCard`, `Iso7816Card`, `TypeAMemoryCard`). |
//! | `std` | Enabled | `alloc`, `nfctap-core/std` | Standard library support for `nfctap-core`. |
//! | `pcsc` | Enabled | `std`, `dep:nfctap-pcsc` | OS PC/SC transport (`winscard.dll` / `libpcsclite` / `PCSC.framework`) and blocking `Watcher`. |
//! | `tokio` | Enabled | `pcsc`, `nfctap-pcsc/tokio` | Async `AsyncWatcher` (`tokio` + `futures_core::Stream`). |
//! | `tracing` | Disabled | `pcsc`, `nfctap-pcsc/tracing` | Structured `tracing` logs for APDU/CCID frames and watcher events. |
//!
//! Disable default features (`default-features = false`) for pure `#![no_std]` zero-allocation
//! embedded usage with `RawTypeFCard`, `RawIso7816Card`, and `RawTypeAMemoryCard`.
//!
//! ## Quick Start (`#![no_std]` zero-allocation)
//! ```rust
//! use nfctap::prelude::*;
//!
//! let cc = NtagCapabilityContainer::parse([0xE1, 0x10, 0x12, 0x00]).unwrap();
//! assert_eq!(cc.variant, NtagVariant::Ntag213);
//! assert_eq!(cc.user_memory_bytes, 144);
//! ```
//!
//! ## Quick Start (PC/SC Watcher, requires `pcsc` feature)
//! ```no_run
//! # #[cfg(feature = "pcsc")]
//! # fn main() -> Result<(), nfctap::Error> {
//! use nfctap::prelude::*;
//!
//! let options = WatcherOptions::new().with_card_options(
//!     CardOptions::new().with_share_mode(ShareMode::Exclusive),
//! );
//! let watcher = Watcher::with_options(options)?;
//! for event in watcher {
//!     if let CardEvent::Touched { reader, card, .. } = event? {
//!         println!("Touched on {reader}");
//!         if let Card::TypeF(mut fcard) = card {
//!             let mut session = fcard.begin_session()?;
//!             let poll = session.poll(
//!                 SystemCode::WILDCARD,
//!                 RequestCode::SystemCode,
//!                 TimeSlot::Slots1,
//!             )?;
//!             println!("PICC ID: {}", poll.picc_id);
//!         }
//!     }
//! }
//! # Ok(())
//! # }
//! # #[cfg(not(feature = "pcsc"))]
//! # fn main() {}
//! ```

#![no_std]
#![forbid(unsafe_code)]

pub use nfctap_core as core;
#[cfg(feature = "pcsc")]
pub use nfctap_pcsc as pcsc;

pub use nfctap_core::{
    CoreError, ErrorBlockLocation, Iso7816StatusError, StatusCodeKind, StatusFlagError, atr,
    iso7816, type_a, type_f, type5,
};
#[cfg(feature = "tokio")]
pub use nfctap_pcsc::AsyncWatcher;
#[cfg(feature = "pcsc")]
pub use nfctap_pcsc::{
    ActiveTypeFStrategy, Card, CardEvent, CardOptions, DEFAULT_POST_SESSION_GRACE,
    DEFAULT_SERVICE_RECOVERY_INTERVAL, PcscError as Error, PcscIso7816Card, PcscType5Card,
    PcscTypeAMemoryCard, PcscTypeFCard, ShareMode, TouchedCards, TypeFSession, TypeFTransportMode,
    Watcher, WatcherOptions, connect_reader, list_readers,
};

/// Commonly used types and functions for `nfctap` applications.
pub mod prelude {
    pub use nfctap_core::atr::{AtrInfo, CardKind, StorageCardType, parse_atr};
    pub use nfctap_core::error::{
        CoreError, ErrorBlockLocation, Iso7816StatusError, StatusCodeKind, StatusFlagError,
    };
    pub use nfctap_core::iso7816::{
        ApduError, CommandApdu, PinStatus, RawApduTransport, RawIso7816Card,
    };
    #[cfg(feature = "alloc")]
    pub use nfctap_core::iso7816::{ApduTransportAdapter, Iso7816Card};
    #[cfg(feature = "alloc")]
    pub use nfctap_core::type_a::TypeAMemoryCard;
    pub use nfctap_core::type_a::{
        MifareKeyType, NtagCapabilityContainer, NtagVariant, RawTypeAMemoryCard,
    };
    pub use nfctap_core::type_f::{
        AccessControl, AccessMode, Aes128Auth, AnnexBCipherAdapter, AnnexBCipherCore, AttrBitRate,
        AttrParams, Auth2Info, CipherProvider, EdcMode, FileId, FrameSizeCode, LegacyAuth, PiccId,
        PiccMode, PollResponse, ProtocolCapability, PurseBlock, RawTypeFCard, RawTypeFTransport,
        RequestCode, RequestData, ResponseTimeDescriptor, SearchServiceEntry, ServiceCode,
        SystemCode, TimeSlot, TneActivation, TneCapability, TneResult, TypeFError, WakeupResponse,
    };
    #[cfg(feature = "alloc")]
    pub use nfctap_core::type_f::{
        AttrResponse, DEFAULT_READ_CHUNK_SIZE, SecureTypeFCard, TneOptions, TypeFCard,
        TypeFTransportAdapter,
    };
    #[cfg(feature = "alloc")]
    pub use nfctap_core::type5::Type5Card;
    pub use nfctap_core::type5::{RawType5Card, Type5BlockOrder, Type5CapabilityContainer};
    #[cfg(feature = "tokio")]
    pub use nfctap_pcsc::AsyncWatcher;
    #[cfg(feature = "pcsc")]
    pub use nfctap_pcsc::{
        ActiveTypeFStrategy, Card, CardEvent, CardOptions, PcscError, PcscIso7816Card,
        PcscType5Card, PcscTypeAMemoryCard, PcscTypeFCard, ShareMode, TouchedCards, TypeFSession,
        TypeFTransportMode, Watcher, WatcherOptions, connect_reader, list_readers,
    };
}
