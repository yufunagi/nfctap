//! # `proxcard-pcsc`
//!
//! Windows (`winscard.dll`) / Linux (`libpcsclite`) / macOS (`PCSC.framework`) で動作する
//! クロスプラットフォーム PC/SC トランスポート層および同期・非同期カード監視クレート。
//!
//! ## アーキテクチャ
//! - **Type F 透過セッション（[`PcscTypeFCard`] / [`TypeFSession`]）**:
//!   Windows / Linux では `ShareMode::Direct` + CCID Escape（Linux は `CM_IOCTL_GET_FEATURE_REQUEST`
//!   による動的取得）を優先使用し、非対応リーダーや macOS では `SCardBeginTransaction` + `SCardTransmit`
//!   およびリーダー方言（ACS PN532 / Sony PaSoRi）へ自動フォールバックします。
//! - **カード監視（[`Watcher`] / [`AsyncWatcher`]）**:
//!   複数リーダーのホットプラグ、Windows `SCardSvr` 停止からの自動復帰、および通常時 0ms 即時離脱検知＋
//!   透過セッション終了直後のみのピンポイント RF 再確立猶予（[`WatcherOptions::post_session_grace`]）を提供します。
//!
//! ## Feature フラグ
//! | Feature | デフォルト | 説明 |
//! |---|---|---|
//! | `tokio` | 有効 | `tokio` / `futures_core::Stream` 対応の [`AsyncWatcher`] を有効化 |
//! | `tracing` | 無効 | APDU / CCID 送受信や `Watcher` 状態遷移を `tracing::trace!` / `tracing::debug!` で出力 |
//!
//! ## 使用例（同期 [`Watcher`]）
//! ```no_run
//! use std::time::Duration;
//! use proxcard_pcsc::{Card, CardEvent, CardOptions, ShareMode, Watcher, WatcherOptions};
//!
//! fn main() -> Result<(), proxcard_pcsc::PcscError> {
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

#[cfg(feature = "tokio")]
pub use async_watcher::AsyncWatcher;
pub use card::{
    Card, PcscApduTransport, PcscIso7816Card, PcscTypeAMemoryCard, PcscTypeFCard,
    PcscTypeFTransport, TypeFSession, connect_reader, list_readers,
};
pub use error::PcscError;
pub use transparent::{ActiveTypeFStrategy, CardOptions, ShareMode, TypeFTransportMode};
pub use watcher::{
    CardEvent, DEFAULT_POST_SESSION_GRACE, DEFAULT_SERVICE_RECOVERY_INTERVAL, Watcher,
    WatcherOptions,
};
