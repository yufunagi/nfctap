//! # `proxcard-core`
//!
//! OS・PC/SC 非依存の Pure Rust（`#![no_std]` / `#![forbid(unsafe_code)]`）非接触 IC カードプロトコルクレート。
//!
//! ## 主なモジュール
//! - [`type_f`]: **JIS X 6319-4:2026（Type F / FeliCa）** 完全準拠（捕捉・状態遷移・非暗号読み書き・
//!   自動チャンク読出し・加減算アクセス・`CipherProvider` による相互認証/暗号通信・附属書 G TNE リレー攻撃対策・動的タイムアウト算出）
//! - [`iso7816`]: **ISO/IEC 7816-4** Type A / Type B 共通の APDU 構築・解析および `6C XX` / `61 XX` 自動ハンドリング
//! - [`type_a`]: PC/SC Part 3 擬似 APDU による **NTAG / MIFARE** メモリカード操作
//! - [`atr`]: PC/SC Part 3 規格に基づく ATR 解析とカード種別自動判別
//!
//! ## Feature フラグ
//! | Feature | デフォルト | 説明 |
//! |---|---|---|
//! | `alloc` | 有効 | `Vec` を扱う高レベルカード API（`TypeFCard`, `SecureTypeFCard`, `Iso7816Card`, `TypeAMemoryCard`）を有効化 |
//! | `std` | 無効 | `alloc` に加え `std::error::Error`（`thiserror/std`）を有効化 |
//!
//! `default-features = false` で `alloc` なしの完全 `#![no_std]` 環境（組み込みマイコン等）でも
//! スライスベースのエンコーダ／デコーダを利用できます。
//!
//! ## 使用例（`#![no_std]` フレーム構築・ATR 判別）
//! ```rust
//! use proxcard_core::atr::{CardKind, parse_atr};
//! use proxcard_core::type_f::commands::encode_req;
//! use proxcard_core::type_f::{RequestCode, SystemCode, TimeSlot};
//!
//! // PC/SC Part 3 FeliCa ATR の自動判別
//! let atr = [
//!     0x3B, 0x8F, 0x80, 0x01, 0x80, 0x4F, 0x0C, 0xA0, 0x00, 0x00,
//!     0x03, 0x06, 0x11, 0x00, 0x3B, 0x00, 0x00, 0x00, 0x00, 0x42,
//! ];
//! assert_eq!(parse_atr(&atr).kind, CardKind::TypeF);
//!
//! // REQ コマンド（LEN 付き）のスタックバッファエンコード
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
pub mod type_a;
pub mod type_f;

pub use error::{
    CoreError, ErrorBlockLocation, Iso7816StatusError, StatusCodeKind, StatusFlagError,
};
