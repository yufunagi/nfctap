//! # `proxcard`
//!
//! コマンドバイトやエンディアン、ブロックリストのビット構成を一切意識せずに
//! **JIS X 6319-4:2026（Type F）** および **ISO/IEC 7816-4 / Type A・B** カードを統一的に扱える
//! クロスプラットフォーム高水準 NFC ライブラリ。
//!
//! ## クレート構成
//! - [`core`] (`proxcard-core`): `#![no_std]`（`alloc` 任意）の Pure Rust プロトコル層
//! - [`pcsc`] (`proxcard-pcsc`): Windows / Linux / macOS PC/SC トランスポート層および同期・非同期 `Watcher`
//! - `proxcard`（本クレート）: 上記を統合し [`prelude`] を提供するファサードクレート
//!
//! ## Feature フラグ
//! | Feature | デフォルト | 説明 |
//! |---|---|---|
//! | `tokio` | 有効 | `tokio` / `futures_core::Stream` 対応の [`AsyncWatcher`] を有効化 |
//! | `tracing` | 無効 | APDU / CCID 送受信および監視イベントの `tracing` 構造化ログを有効化 |
//!
//! ## クイックスタート
//! ```no_run
//! use proxcard::prelude::*;
//!
//! fn main() -> Result<(), proxcard::Error> {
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

pub use proxcard_core as core;
pub use proxcard_pcsc as pcsc;

pub use proxcard_core::{
    CoreError, ErrorBlockLocation, Iso7816StatusError, StatusCodeKind, StatusFlagError, atr,
    iso7816, type_a, type_f,
};
#[cfg(feature = "tokio")]
pub use proxcard_pcsc::AsyncWatcher;
pub use proxcard_pcsc::{
    ActiveTypeFStrategy, Card, CardEvent, CardOptions, DEFAULT_POST_SESSION_GRACE,
    DEFAULT_SERVICE_RECOVERY_INTERVAL, PcscError as Error, PcscIso7816Card, PcscTypeAMemoryCard,
    PcscTypeFCard, ShareMode, TypeFSession, TypeFTransportMode, Watcher, WatcherOptions,
    connect_reader, list_readers,
};

/// 利用頻度の高い型をまとめてインポートするためのプレリュード。
pub mod prelude {
    pub use proxcard_core::atr::{AtrInfo, CardKind, StorageCardType, parse_atr};
    pub use proxcard_core::error::{
        CoreError, ErrorBlockLocation, Iso7816StatusError, StatusCodeKind, StatusFlagError,
    };
    pub use proxcard_core::iso7816::{CommandApdu, Iso7816Card};
    pub use proxcard_core::type_a::{MifareKeyType, TypeAMemoryCard};
    pub use proxcard_core::type_f::{
        AccessControl, AccessMode, Aes128Auth, AnnexBCipherAdapter, AnnexBCipherCore, AttrBitRate,
        AttrParams, AttrResponse, Auth2Info, CipherProvider, DEFAULT_READ_CHUNK_SIZE, EdcMode,
        FileId, FrameSizeCode, LegacyAuth, PiccId, PiccMode, PollResponse, ProtocolCapability,
        PurseBlock, RequestCode, RequestData, ResponseTimeDescriptor, SearchServiceEntry,
        SecureTypeFCard, ServiceCode, SystemCode, TimeSlot, TneActivation, TneCapability,
        TneOptions, TneResult, TypeFCard, WakeupResponse,
    };
    #[cfg(feature = "tokio")]
    pub use proxcard_pcsc::AsyncWatcher;
    pub use proxcard_pcsc::{
        ActiveTypeFStrategy, Card, CardEvent, CardOptions, PcscError, PcscIso7816Card,
        PcscTypeAMemoryCard, PcscTypeFCard, ShareMode, TypeFSession, TypeFTransportMode, Watcher,
        WatcherOptions, connect_reader, list_readers,
    };
}
