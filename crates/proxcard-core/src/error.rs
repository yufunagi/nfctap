//! 構造化エラー定義（JIS X 6319-4:2026 ステータスフラグおよび ISO/IEC 7816-4 SW1/SW2 対応）。

use core::fmt;
use thiserror::Error;

/// JIS X 6319-4:2026 10.5.3（図 53）に基づくステータスフラグ 1 の誤り発生箇所。
///
/// - `0x00` は正常終了でありエラーとしては生成されない。
/// - `0xFF` はブロックリストに依存しない誤り（[`Self::NonBlockSpecific`]）。
/// - それ以外の値は `b1` (LSB = `1 << 0`) を `(8n + 0)` 番目、`b8` (MSB = `1 << 7`) を `(8n + 7)` 番目とする
///   ビットマスク（[`Self::BlockMask`]）として保持する。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ErrorBlockLocation {
    /// ブロックリストの `(8n + k)` 番目（`k = 0..8`）に対応するビットマスク。
    ///
    /// ビット `k`（`1 << k`）が `1` の位置で誤りが発生したことを示す。
    BlockMask(u8),
    /// ブロックリストに依存しない誤り（ステータスフラグ 1 = `0xFF`）。
    NonBlockSpecific,
}

impl ErrorBlockLocation {
    /// ステータスフラグ 1 の生バイトから生成する（`0x00` の場合は `None`）。
    pub const fn from_flag1(flag1: u8) -> Option<Self> {
        match flag1 {
            0x00 => None,
            0xFF => Some(Self::NonBlockSpecific),
            mask => Some(Self::BlockMask(mask)),
        }
    }

    /// ステータスフラグ 1 の生バイトへ戻す。
    pub const fn to_flag1(self) -> u8 {
        match self {
            Self::BlockMask(mask) => mask,
            Self::NonBlockSpecific => 0xFF,
        }
    }

    /// ブロックリスト内の位置 `index`（0 始まり）のモジュロ 8 ビットが立っているかを判定する。
    pub const fn matches_block_index(self, index: usize) -> bool {
        match self {
            Self::BlockMask(mask) => (mask & (1u8 << (index % 8))) != 0,
            Self::NonBlockSpecific => false,
        }
    }

    /// 誤りが報告されたモジュロ 8 位置（`0..8`）を昇順に返すイテレータ。
    /// `NonBlockSpecific` の場合は空イテレータを返す。
    pub fn positions_mod8(self) -> impl Iterator<Item = u8> {
        let mask = match self {
            Self::BlockMask(m) => m,
            Self::NonBlockSpecific => 0,
        };
        (0u8..8).filter(move |&bit| (mask & (1u8 << bit)) != 0)
    }
}

impl fmt::Display for ErrorBlockLocation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::NonBlockSpecific => write!(f, "non-block-specific (0xFF)"),
            Self::BlockMask(mask) => {
                write!(f, "block mod8 mask 0x{mask:02X} (positions: ")?;
                let mut first = true;
                for bit in 0u8..8 {
                    if (mask & (1u8 << bit)) != 0 {
                        if !first {
                            write!(f, ", ")?;
                        }
                        write!(f, "8n+{bit}")?;
                        first = false;
                    }
                }
                write!(f, ")")
            }
        }
    }
}

/// JIS X 6319-4:2026 10.5.3（表 11）に基づくステータスフラグ 2 の意味分類。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum StatusCodeKind {
    /// `0x00`: 正常終了（通常は `flag1 != 0x00` と組み合わされないが念のため表現）。
    Success,
    /// `0x01`: 加減算誤り（減算結果が負、または戻入れ時のオーバフロー）。
    PurseArithmeticError,
    /// `0x02`: 戻入れ誤り（直前の減算値が戻入れデータより小さい）。
    CashbackError,
    /// `0x70`: 記憶域誤り（書込みエラーまたはビット化け）。
    MemoryError,
    /// `0x71`: 書込み回数オーバ（許容回数を超過）。
    WriteCountExceeded,
    /// 上記以外の RFU 値。
    Rfu(u8),
}

impl StatusCodeKind {
    /// ステータスフラグ 2 の生バイトから変換する。
    pub const fn from_flag2(flag2: u8) -> Self {
        match flag2 {
            0x00 => Self::Success,
            0x01 => Self::PurseArithmeticError,
            0x02 => Self::CashbackError,
            0x70 => Self::MemoryError,
            0x71 => Self::WriteCountExceeded,
            other => Self::Rfu(other),
        }
    }

    /// ステータスフラグ 2 の生バイトへ戻す。
    pub const fn to_flag2(self) -> u8 {
        match self {
            Self::Success => 0x00,
            Self::PurseArithmeticError => 0x01,
            Self::CashbackError => 0x02,
            Self::MemoryError => 0x70,
            Self::WriteCountExceeded => 0x71,
            Self::Rfu(v) => v,
        }
    }
}

impl fmt::Display for StatusCodeKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::Success => write!(f, "success (0x00)"),
            Self::PurseArithmeticError => write!(f, "purse arithmetic error (0x01)"),
            Self::CashbackError => write!(f, "cashback error (0x02)"),
            Self::MemoryError => write!(f, "memory error (0x70)"),
            Self::WriteCountExceeded => write!(f, "write count exceeded (0x71)"),
            Self::Rfu(v) => write!(f, "RFU status code (0x{v:02X})"),
        }
    }
}

/// Type F コマンドのステータスフラグ 1・2 によるエラー詳細。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("PICC status error: flag1=0x{flag1:02X} ({location}), flag2=0x{flag2:02X} ({kind})")]
pub struct StatusFlagError {
    pub flag1: u8,
    pub flag2: u8,
    pub location: ErrorBlockLocation,
    pub kind: StatusCodeKind,
}

impl StatusFlagError {
    /// `flag1` が非ゼロの場合に `StatusFlagError` を構築する。
    pub const fn from_flags(flag1: u8, flag2: u8) -> Option<Self> {
        let Some(location) = ErrorBlockLocation::from_flag1(flag1) else {
            return None;
        };
        Some(Self {
            flag1,
            flag2,
            location,
            kind: StatusCodeKind::from_flag2(flag2),
        })
    }
}

/// ISO/IEC 7816-4 レスポンス APDU の SW1/SW2 ステータスエラー。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum Iso7816StatusError {
    #[error("warning: state unchanged (SW={0:02X}{1:02X})")]
    WarningUnchanged(u8, u8),
    #[error("warning: state changed (SW={0:02X}{1:02X})")]
    WarningChanged(u8, u8),
    #[error("verification failed, {retries_left} retries remaining")]
    VerificationFailed { retries_left: u8 },
    #[error("wrong length (SW=6700)")]
    WrongLength,
    #[error("security status not satisfied (SW=6982)")]
    SecurityStatusNotSatisfied,
    #[error("authentication method blocked (SW=6983)")]
    AuthenticationMethodBlocked,
    #[error("conditions of use not satisfied (SW=6985)")]
    ConditionsOfUseNotSatisfied,
    #[error("command not allowed (SW=69{0:02X})")]
    CommandNotAllowed(u8),
    #[error("incorrect parameters in data field (SW=6A80)")]
    IncorrectDataParameters,
    #[error("function not supported (SW=6A81)")]
    FunctionNotSupported,
    #[error("file or application not found (SW=6A82)")]
    FileNotFound,
    #[error("record not found (SW=6A83)")]
    RecordNotFound,
    #[error("incorrect P1 or P2 (SW=6A86)")]
    IncorrectP1P2,
    #[error("wrong P1/P2 (SW=6B00)")]
    WrongP1P2,
    #[error("instruction code not supported (SW=6D00)")]
    InsNotSupported,
    #[error("class not supported (SW=6E00)")]
    ClaNotSupported,
    #[error("unexpected status word SW={sw1:02X}{sw2:02X}")]
    Other { sw1: u8, sw2: u8 },
}

impl Iso7816StatusError {
    /// SW1/SW2 からエラーへ変換する（`90 00` は `None`）。
    pub const fn from_sw(sw1: u8, sw2: u8) -> Option<Self> {
        match (sw1, sw2) {
            (0x90, 0x00) => None,
            (0x62, _) => Some(Self::WarningUnchanged(sw1, sw2)),
            (0x63, 0xC0..=0xCF) => Some(Self::VerificationFailed {
                retries_left: sw2 & 0x0F,
            }),
            (0x63, _) => Some(Self::WarningChanged(sw1, sw2)),
            (0x67, 0x00) => Some(Self::WrongLength),
            (0x69, 0x82) => Some(Self::SecurityStatusNotSatisfied),
            (0x69, 0x83) => Some(Self::AuthenticationMethodBlocked),
            (0x69, 0x85) => Some(Self::ConditionsOfUseNotSatisfied),
            (0x69, _) => Some(Self::CommandNotAllowed(sw2)),
            (0x6A, 0x80) => Some(Self::IncorrectDataParameters),
            (0x6A, 0x81) => Some(Self::FunctionNotSupported),
            (0x6A, 0x82) => Some(Self::FileNotFound),
            (0x6A, 0x83) => Some(Self::RecordNotFound),
            (0x6A, 0x86) => Some(Self::IncorrectP1P2),
            (0x6B, 0x00) => Some(Self::WrongP1P2),
            (0x6D, 0x00) => Some(Self::InsNotSupported),
            (0x6E, 0x00) => Some(Self::ClaNotSupported),
            _ => Some(Self::Other { sw1, sw2 }),
        }
    }
}

/// `proxcard-core` の共通エラー型。
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum CoreError {
    /// 出力バッファの長さが不足している。
    #[error("output buffer too small: needed {needed} bytes, available {available} bytes")]
    BufferTooSmall { needed: usize, available: usize },

    /// データフィールド長が JIS X 6319-4 フレーム上限（254 バイト）を超過した。
    #[error("payload exceeds maximum JIS X 6319-4 message length (254 bytes): {len} bytes")]
    FrameTooLarge { len: usize },

    /// 受信フレームの LEN フィールドやサイズが不正。
    #[error("invalid frame length: expected {expected} bytes, got {actual} bytes")]
    InvalidFrameLength { expected: usize, actual: usize },

    /// 受信フレームの CRC-16/XMODEM が不一致。
    #[error("CRC mismatch: expected 0x{expected:04X}, computed 0x{actual:04X}")]
    CrcMismatch { expected: u16, actual: u16 },

    /// レスポンスコードが期待値と一致しない。
    #[error("unexpected response code: expected {expected:02X?}, got {actual:02X?}")]
    UnexpectedResponseCode { expected: [u8; 2], actual: [u8; 2] },

    /// レスポンスに含まれる PICC 識別子が期待値と一致しない。
    #[error("PICC identifier mismatch")]
    PiccIdMismatch,

    /// コマンドパラメータや入力値が規格の制約に違反している。
    #[error("invalid parameter: {0}")]
    InvalidParameter(&'static str),

    /// サービスコードのアクセス制御処理区分が要求操作と適合しない。
    #[error("invalid access control for service 0x{service:04X}: {reason}")]
    InvalidAccessControl { service: u16, reason: &'static str },

    /// 相互認証済みセッションに登録されていないサービスコードが指定された。
    #[error("service 0x{service:04X} was not included in the authenticated service list")]
    UnauthenticatedService { service: u16 },

    /// PICC からエラーを示すステータスフラグが返却された。
    #[error(transparent)]
    StatusFlag(#[from] StatusFlagError),

    /// 暗号プロバイダ（`CipherProvider`）が認証失敗または暗号処理エラーを返した。
    #[error("cipher provider error: {0}")]
    Crypto(&'static str),

    /// TNE（リレー攻撃対策）が未対応または未活性化状態である。
    #[error("TNE is not supported or not activated (activation_info=0x{0:02X})")]
    TneNotActivated(u8),

    /// ISO/IEC 7816-4 レスポンス APDU が不正またはエラーステータスを返した。
    #[error(transparent)]
    Iso7816Status(#[from] Iso7816StatusError),

    /// ISO/IEC 7816-4 レスポンス長が不足している（SW1/SW2 の 2 バイト未満）。
    #[error("ISO 7816 response too short: {len} bytes")]
    Iso7816ResponseTooShort { len: usize },

    /// 下位トランスポート層でエラーが発生した。
    #[error("transport error: {0}")]
    Transport(&'static str),
}
