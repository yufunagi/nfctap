//! # `nfctap-pcsc`
//!
//! Cross-platform PC/SC transport (`winscard.dll` / `libpcsclite` / `PCSC.framework`),
//! CCID Transparent Session handling, and blocking/async multi-reader watchers.
//!
//! ## Architecture
//! - **Type F transparent sessions ([`PcscTypeFCard`] / [`TypeFSession`])**:
//!   On Windows and Linux, prefers `ShareMode::Direct` + CCID Escape (dynamically discovered via
//!   `CM_IOCTL_GET_FEATURE_REQUEST` on Linux) and falls back to `SCardBeginTransaction` +
//!   `SCardTransmit` with ACS PN532 / Sony PaSoRi reader dialect fallbacks.
//! - **Card watchers ([`Watcher`] / [`AsyncWatcher`])**:
//!   Multi-reader hotplug, Windows `SCardSvr` stop/restart recovery, immediate (0 ms) physical
//!   removal detection, and targeted post-session RF grace ([`WatcherOptions::post_session_grace`]).
//!
//! ## Feature Flags
//! | Feature | Default | Description |
//! |---|---|---|
//! | `tokio` | Enabled | Enables [`AsyncWatcher`] (`tokio` + `futures_core::Stream`). |
//! | `tracing` | Disabled | Emits structured `tracing::trace!` / `tracing::debug!` events for APDU/CCID frames and watcher transitions. |
//!
//! ## Example (Blocking [`Watcher`])
//! ```no_run
//! use std::time::Duration;
//! use nfctap_pcsc::{Card, CardEvent, CardOptions, ShareMode, Watcher, WatcherOptions};
//!
//! fn main() -> Result<(), nfctap_pcsc::PcscError> {
//!     let options = WatcherOptions::new()
//!         .with_card_options(CardOptions::new().with_share_mode(ShareMode::Exclusive))
//!         .with_post_session_grace(Duration::from_millis(500));
//!
//!     let watcher = Watcher::with_options(options)?;
//!     for event in watcher {
//!         if let CardEvent::Touched { reader, card: Card::TypeF(mut fcard), .. } = event? {
//!             let _session = fcard.begin_session()?;
//!             println!("Type F session opened on {reader}");
//!         }
//!     }
//!     Ok(())
//! }
//! ```

#[cfg(feature = "tokio")]
pub mod async_watcher;
pub mod card;
pub mod error;
pub mod transparent;
pub mod watcher;
pub(crate) mod watcher_state;

#[cfg(feature = "tokio")]
pub use async_watcher::AsyncWatcher;
pub use card::{
    Card, PcscApduTransport, PcscIso7816Card, PcscType5Card, PcscTypeAMemoryCard, PcscTypeFCard,
    PcscTypeFTransport, TypeFSession, connect_reader, list_readers,
};
pub use error::PcscError;
pub use transparent::{ActiveTypeFStrategy, CardOptions, ShareMode, TypeFTransportMode};
pub use watcher::{
    CardEvent, DEFAULT_POST_SESSION_GRACE, DEFAULT_SERVICE_RECOVERY_INTERVAL, TouchedCards,
    Watcher, WatcherOptions,
};
