//! `proxcard-pcsc` のエラー型定義。

use proxcard_core::CoreError;
use proxcard_core::iso7816::ApduError;
use proxcard_core::type_f::TypeFError;
use thiserror::Error;

/// PC/SC トランスポートおよび高レベルカード操作の統合エラー型。
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum PcscError {
    /// OS の PC/SC サービス（WinSCard / pcsc-lite / CryptoTokenKit）エラー。
    #[error("PC/SC error: {0}")]
    Pcsc(#[from] pcsc::Error),

    /// OS デバイスドライバ固有のエラーコード（例: Win32 `0x16` `ERROR_BAD_COMMAND` 等）。
    #[error("OS smart card device error (code=0x{code:08X})")]
    DeviceError { code: u32 },

    /// プロトコル層（`proxcard-core`）のエラー。
    #[error(transparent)]
    Core(#[from] CoreError),

    /// Transparent Session 制御・TLV 解析エラー。
    #[error("transparent session error: {0}")]
    TransparentSession(String),

    /// リーダー名に NUL バイトが含まれる等の文字列変換エラー。
    #[error("invalid reader name: {0}")]
    InvalidReaderName(String),

    /// 暗号学的乱数生成（TNE ノンス等）に失敗。
    #[error("random number generation failed: {0}")]
    Rng(String),

    /// カードが接続前に離脱した、または監視スレッドが終了した。
    #[error("watcher closed")]
    WatcherClosed,
}

impl From<TypeFError<PcscError>> for PcscError {
    fn from(err: TypeFError<PcscError>) -> Self {
        match err {
            TypeFError::Core(c) => Self::Core(c),
            TypeFError::Transport(t) => t,
            other => Self::TransparentSession(other.to_string()),
        }
    }
}

impl From<ApduError<PcscError>> for PcscError {
    fn from(err: ApduError<PcscError>) -> Self {
        match err {
            ApduError::Core(c) => Self::Core(c),
            ApduError::Transport(t) => t,
        }
    }
}
