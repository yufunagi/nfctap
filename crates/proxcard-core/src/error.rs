//! Structured error types for JIS X 6319-4:2026 status flags and ISO/IEC 7816-4 SW1/SW2.

use core::fmt;
use thiserror::Error;

/// Error block location decoded from JIS X 6319-4:2026 Status Flag 1 (Section 10.5.3).
///
/// - `0x00` indicates success and never produces an `ErrorBlockLocation`.
/// - `0xFF` indicates a non-block-specific error ([`Self::NonBlockSpecific`]).
/// - Any other value is a bitmask ([`Self::BlockMask`]) where bit `k` (`1 << k`, LSB = 0)
///   corresponds to block list position `(8n + k)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ErrorBlockLocation {
    /// Modulo-8 bitmask of failing block list positions (`bit k` = position `8n + k`).
    BlockMask(u8),
    /// Non-block-specific error (Status Flag 1 = `0xFF`).
    NonBlockSpecific,
}

impl ErrorBlockLocation {
    /// Decodes Status Flag 1 into an error location (`0x00` returns `None`).
    pub const fn from_flag1(flag1: u8) -> Option<Self> {
        match flag1 {
            0x00 => None,
            0xFF => Some(Self::NonBlockSpecific),
            mask => Some(Self::BlockMask(mask)),
        }
    }

    /// Converts back to the raw Status Flag 1 byte.
    pub const fn to_flag1(self) -> u8 {
        match self {
            Self::BlockMask(mask) => mask,
            Self::NonBlockSpecific => 0xFF,
        }
    }

    /// Returns `true` if the bit corresponding to 0-based block list position `index` is set.
    pub const fn matches_block_index(self, index: usize) -> bool {
        match self {
            Self::BlockMask(mask) => (mask & (1u8 << (index % 8))) != 0,
            Self::NonBlockSpecific => false,
        }
    }

    /// Iterates over the set modulo-8 bit positions (`0..8`) in ascending order.
    ///
    /// Returns an empty iterator for [`Self::NonBlockSpecific`].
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

/// JIS X 6319-4:2026 Status Flag 2 classification (Section 10.5.3, Table 11).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum StatusCodeKind {
    /// `0x00`: Success.
    Success,
    /// `0x01`: Purse arithmetic error (underflow on decrement or overflow on cashback).
    PurseArithmeticError,
    /// `0x02`: Cashback error (cashback amount exceeds the previous decrement amount).
    CashbackError,
    /// `0x70`: Memory error (write failure or corrupted storage).
    MemoryError,
    /// `0x71`: Write count exceeded.
    WriteCountExceeded,
    /// Reserved for future use / vendor-specific status byte.
    Rfu(u8),
}

impl StatusCodeKind {
    /// Decodes a raw Status Flag 2 byte.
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

    /// Encodes back to the raw Status Flag 2 byte.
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

/// Detailed PICC error parsed from Type F Status Flag 1 and Status Flag 2.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("PICC status error: flag1=0x{flag1:02X} ({location}), flag2=0x{flag2:02X} ({kind})")]
pub struct StatusFlagError {
    pub flag1: u8,
    pub flag2: u8,
    pub location: ErrorBlockLocation,
    pub kind: StatusCodeKind,
}

impl StatusFlagError {
    /// Constructs a [`StatusFlagError`] if `flag1` is non-zero; returns `None` on success.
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

/// ISO/IEC 7816-4 response APDU status word (`SW1`/`SW2`) error.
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
    /// Maps `(sw1, sw2)` to an error, returning `None` for `90 00` (success).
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

/// Protocol-level error type for `proxcard-core`.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum CoreError {
    /// Caller-supplied output buffer is too small.
    #[error("output buffer too small: needed {needed} bytes, available {available} bytes")]
    BufferTooSmall { needed: usize, available: usize },

    /// Payload exceeds the JIS X 6319-4 maximum message length (254 bytes).
    #[error("payload exceeds maximum JIS X 6319-4 message length (254 bytes): {len} bytes")]
    FrameTooLarge { len: usize },

    /// Received frame length or leading `LEN` byte is invalid.
    #[error("invalid frame length: expected {expected} bytes, got {actual} bytes")]
    InvalidFrameLength { expected: usize, actual: usize },

    /// Received CRC-16/XMODEM checksum does not match the computed value.
    #[error("CRC mismatch: expected 0x{expected:04X}, computed 0x{actual:04X}")]
    CrcMismatch { expected: u16, actual: u16 },

    /// Response command code does not match the expected value.
    #[error("unexpected response code: expected {expected:02X?}, got {actual:02X?}")]
    UnexpectedResponseCode { expected: [u8; 2], actual: [u8; 2] },

    /// Response PICC identifier does not match the expected card.
    #[error("PICC identifier mismatch")]
    PiccIdMismatch,

    /// Command parameter violates protocol constraints.
    #[error("invalid parameter: {0}")]
    InvalidParameter(&'static str),

    /// Service code access control bits do not permit the requested operation.
    #[error("invalid access control for service 0x{service:04X}: {reason}")]
    InvalidAccessControl { service: u16, reason: &'static str },

    /// Service code was not registered during mutual authentication.
    #[error("service 0x{service:04X} was not included in the authenticated service list")]
    UnauthenticatedService { service: u16 },

    /// PICC returned a non-zero Status Flag 1.
    #[error(transparent)]
    StatusFlag(#[from] StatusFlagError),

    /// Cipher provider reported an authentication or cryptographic failure.
    #[error("cipher provider error: {0}")]
    Crypto(&'static str),

    /// TNE proximity verification is unsupported or not activated by the PICC.
    #[error("TNE is not supported or not activated (activation_info=0x{0:02X})")]
    TneNotActivated(u8),

    /// ISO/IEC 7816-4 response returned a non-`9000` status word.
    #[error(transparent)]
    Iso7816Status(#[from] Iso7816StatusError),

    /// ISO/IEC 7816-4 response is shorter than 2 bytes (missing SW1/SW2).
    #[error("ISO 7816 response too short: {len} bytes")]
    Iso7816ResponseTooShort { len: usize },

    /// ISO/IEC 7816-4 `61 XX` `GET RESPONSE` chaining exceeded the safety limit.
    #[error("ISO 7816 61 XX GET RESPONSE chaining exceeded safety limit ({max_rounds} rounds)")]
    ResponseChainingExceeded { max_rounds: u8 },

    /// Lower-level transport error.
    #[error("transport error: {0}")]
    Transport(&'static str),
}
