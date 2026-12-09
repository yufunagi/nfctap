//! Error types for `proxcard-pcsc`.

use proxcard_core::CoreError;
use proxcard_core::iso7816::ApduError;
use proxcard_core::type_f::TypeFError;
use thiserror::Error;

/// Unified error type for PC/SC transport and high-level card operations.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum PcscError {
    /// OS PC/SC service error (WinSCard / pcsc-lite / CryptoTokenKit).
    #[error("PC/SC error: {0}")]
    Pcsc(#[from] pcsc::Error),

    /// Raw OS smart card driver error code (e.g. Win32 `0x16` `ERROR_BAD_COMMAND`).
    #[error("OS smart card device error (code=0x{code:08X})")]
    DeviceError { code: u32 },

    /// Protocol error from `proxcard-core`.
    #[error(transparent)]
    Core(#[from] CoreError),

    /// Transparent Session control or BER-TLV framing error.
    #[error("transparent session error: {0}")]
    TransparentSession(String),

    /// Reader name contains an interior NUL byte or cannot be converted for PC/SC.
    #[error("invalid reader name: {0}")]
    InvalidReaderName(String),

    /// Cryptographic random number generation failure (e.g. TNE nonce).
    #[error("random number generation failed: {0}")]
    Rng(String),

    /// Card or transparent session handle has already been disconnected or closed.
    #[error("card or session handle is disconnected")]
    CardDisconnected,

    /// Background watcher thread has stopped.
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
            other => Self::TransparentSession(other.to_string()),
        }
    }
}
