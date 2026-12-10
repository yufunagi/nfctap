//! # `nfctap`
//!
//! Cross-platform Rust library for NFC and contactless smart cards over PC/SC, supporting
//! **JIS X 6319-4:2026 (Type F / FeliCa)**, **ISO/IEC 7816-4 (Type A / Type B)**, and
//! **PC/SC Part 3 Type A memory tags (NTAG / MIFARE)**.
//!
//! ## Workspace Crates
//! - [`core`] (`nfctap-core`): `#![no_std]` (`alloc` optional) Pure Rust protocol layer
//! - [`pcsc`] (`nfctap-pcsc`): Windows / Linux / macOS PC/SC transport and watchers
//! - `nfctap` (this crate): Unified facade re-exporting both crates and [`prelude`]
//!
//! ## Feature Flags
//! | Feature | Default | Description |
//! |---|---|---|
//! | `tokio` | Enabled | Enables [`AsyncWatcher`] (`tokio` + `futures_core::Stream`). |
//! | `tracing` | Disabled | Enables structured `tracing` logs for APDU/CCID frames and watcher events. |
//!
//! ## Quick Start
//! ```no_run
//! use nfctap::prelude::*;
//!
//! fn main() -> Result<(), nfctap::Error> {
//!     let options = WatcherOptions::new().with_card_options(
//!         CardOptions::new().with_share_mode(ShareMode::Exclusive),
//!     );
//!     let watcher = Watcher::with_options(options)?;
//!     for event in watcher {
//!         if let CardEvent::Touched { reader, card, .. } = event? {
//!             println!("Touched on {reader}");
//!             if let Card::TypeF(mut fcard) = card {
//!                 let mut session = fcard.begin_session()?;
//!                 let poll = session.poll(
//!                     SystemCode::WILDCARD,
//!                     RequestCode::SystemCode,
//!                     TimeSlot::Slots1,
//!                 )?;
//!                 println!("PICC ID: {}", poll.picc_id);
//!             }
//!         }
//!     }
//!     Ok(())
//! }
//! ```

pub use nfctap_core as core;
pub use nfctap_pcsc as pcsc;

pub use nfctap_core::{
    CoreError, ErrorBlockLocation, Iso7816StatusError, StatusCodeKind, StatusFlagError, atr,
    iso7816, type_a, type_f,
};
#[cfg(feature = "tokio")]
pub use nfctap_pcsc::AsyncWatcher;
pub use nfctap_pcsc::{
    ActiveTypeFStrategy, Card, CardEvent, CardOptions, DEFAULT_POST_SESSION_GRACE,
    DEFAULT_SERVICE_RECOVERY_INTERVAL, PcscError as Error, PcscIso7816Card, PcscTypeAMemoryCard,
    PcscTypeFCard, ShareMode, TypeFSession, TypeFTransportMode, Watcher, WatcherOptions,
    connect_reader, list_readers,
};

/// Commonly used types and functions for `nfctap` applications.
pub mod prelude {
    pub use nfctap_core::atr::{AtrInfo, CardKind, StorageCardType, parse_atr};
    pub use nfctap_core::error::{
        CoreError, ErrorBlockLocation, Iso7816StatusError, StatusCodeKind, StatusFlagError,
    };
    pub use nfctap_core::iso7816::{
        ApduError, CommandApdu, Iso7816Card, PinStatus, RawApduTransport, RawIso7816Card,
    };
    pub use nfctap_core::type_a::{
        MifareKeyType, NtagCapabilityContainer, NtagVariant, RawTypeAMemoryCard, TypeAMemoryCard,
    };
    pub use nfctap_core::type_f::{
        AccessControl, AccessMode, Aes128Auth, AnnexBCipherAdapter, AnnexBCipherCore, AttrBitRate,
        AttrParams, AttrResponse, Auth2Info, CipherProvider, DEFAULT_READ_CHUNK_SIZE, EdcMode,
        FileId, FrameSizeCode, LegacyAuth, PiccId, PiccMode, PollResponse, ProtocolCapability,
        PurseBlock, RawTypeFCard, RawTypeFTransport, RequestCode, RequestData,
        ResponseTimeDescriptor, SearchServiceEntry, SecureTypeFCard, ServiceCode, SystemCode,
        TimeSlot, TneActivation, TneCapability, TneOptions, TneResult, TypeFCard, TypeFError,
        WakeupResponse,
    };
    #[cfg(feature = "tokio")]
    pub use nfctap_pcsc::AsyncWatcher;
    pub use nfctap_pcsc::{
        ActiveTypeFStrategy, Card, CardEvent, CardOptions, PcscError, PcscIso7816Card,
        PcscTypeAMemoryCard, PcscTypeFCard, ShareMode, TypeFSession, TypeFTransportMode, Watcher,
        WatcherOptions, connect_reader, list_readers,
    };
}
