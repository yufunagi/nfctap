//! JIS X 6319-4:2026 domain types.

use core::fmt;

use crate::error::CoreError;

/// System code (2 bytes, transmitted big-endian).
///
/// See JIS X 6319-4:2026 Section 8.5.3.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct SystemCode(pub u16);

impl SystemCode {
    /// Wildcard for JIS X 6319-4:2026 compliant systems (`0xAAFF`).
    pub const COMMON_AA: Self = Self(0xAAFF);
    /// Universal wildcard including JIS X 6319-4:2005 systems (`0xFFFF`).
    pub const WILDCARD: Self = Self(0xFFFF);

    pub const fn new(code: u16) -> Self {
        Self(code)
    }

    pub const fn raw(self) -> u16 {
        self.0
    }

    pub const fn to_be_bytes(self) -> [u8; 2] {
        self.0.to_be_bytes()
    }

    pub const fn from_be_bytes(bytes: [u8; 2]) -> Self {
        Self(u16::from_be_bytes(bytes))
    }
}

impl From<u16> for SystemCode {
    fn from(value: u16) -> Self {
        Self(value)
    }
}

impl fmt::Display for SystemCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "0x{:04X}", self.0)
    }
}

impl fmt::Debug for SystemCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SystemCode(0x{:04X})", self.0)
    }
}

/// Area or service file identifier (2 bytes, transmitted little-endian in commands).
///
/// Upper 10 bits are the area/service number; lower 6 bits encode access control (Sections 9.2.2 / 9.2.3).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct FileId(pub u16);

impl FileId {
    /// Root area file identifier (`0x0000`).
    pub const ROOT_AREA: Self = Self(0x0000);

    pub const fn new(id: u16) -> Self {
        Self(id)
    }

    pub const fn raw(self) -> u16 {
        self.0
    }

    /// Returns the upper 10-bit area or service number.
    pub const fn number(self) -> u16 {
        self.0 >> 6
    }

    /// Returns the lower 6-bit access control code.
    pub const fn access_control_bits(self) -> u8 {
        (self.0 & 0x3F) as u8
    }

    /// Returns `true` if this identifier represents an area file (lower 6 bits `0x00` or `0x01`).
    pub const fn is_area(self) -> bool {
        self.access_control_bits() <= 0x01
    }

    /// Returns `true` if this identifier represents a service file.
    pub const fn is_service(self) -> bool {
        !self.is_area()
    }

    pub const fn to_le_bytes(self) -> [u8; 2] {
        self.0.to_le_bytes()
    }

    pub const fn from_le_bytes(bytes: [u8; 2]) -> Self {
        Self(u16::from_le_bytes(bytes))
    }
}

impl From<u16> for FileId {
    fn from(value: u16) -> Self {
        Self(value)
    }
}

impl From<ServiceCode> for FileId {
    fn from(value: ServiceCode) -> Self {
        Self(value.0)
    }
}

impl fmt::Display for FileId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "0x{:04X}", self.0)
    }
}

impl fmt::Debug for FileId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "FileId(0x{:04X})", self.0)
    }
}

/// Service file access control classification (JIS X 6319-4:2026 Table 9).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AccessControl {
    /// Random (fixed-length) read/write access.
    RandomReadWrite { auth_required: bool },
    /// Random (fixed-length) read-only access.
    RandomReadOnly { auth_required: bool },
    /// Cyclic read/write access.
    CyclicReadWrite { auth_required: bool },
    /// Cyclic read-only access.
    CyclicReadOnly { auth_required: bool },
    /// Purse direct access.
    PurseDirect { auth_required: bool },
    /// Purse cashback and decrement access.
    PurseCashbackDecrement { auth_required: bool },
    /// Purse decrement access.
    PurseDecrement { auth_required: bool },
    /// Purse read-only access.
    PurseReadOnly { auth_required: bool },
}

impl AccessControl {
    /// Parses from the lower 6 bits; returns `None` for area files or undefined values.
    pub const fn from_bits(bits: u8) -> Option<Self> {
        match bits & 0x3F {
            0b001001 => Some(Self::RandomReadWrite {
                auth_required: false,
            }),
            0b001011 => Some(Self::RandomReadOnly {
                auth_required: false,
            }),
            0b001101 => Some(Self::CyclicReadWrite {
                auth_required: false,
            }),
            0b001111 => Some(Self::CyclicReadOnly {
                auth_required: false,
            }),
            0b010001 => Some(Self::PurseDirect {
                auth_required: false,
            }),
            0b010011 => Some(Self::PurseCashbackDecrement {
                auth_required: false,
            }),
            0b010101 => Some(Self::PurseDecrement {
                auth_required: false,
            }),
            0b010111 => Some(Self::PurseReadOnly {
                auth_required: false,
            }),
            0b001000 => Some(Self::RandomReadWrite {
                auth_required: true,
            }),
            0b001010 => Some(Self::RandomReadOnly {
                auth_required: true,
            }),
            0b001100 => Some(Self::CyclicReadWrite {
                auth_required: true,
            }),
            0b001110 => Some(Self::CyclicReadOnly {
                auth_required: true,
            }),
            0b010000 => Some(Self::PurseDirect {
                auth_required: true,
            }),
            0b010010 => Some(Self::PurseCashbackDecrement {
                auth_required: true,
            }),
            0b010100 => Some(Self::PurseDecrement {
                auth_required: true,
            }),
            0b010110 => Some(Self::PurseReadOnly {
                auth_required: true,
            }),
            _ => None,
        }
    }

    pub const fn requires_auth(self) -> bool {
        match self {
            Self::RandomReadWrite { auth_required }
            | Self::RandomReadOnly { auth_required }
            | Self::CyclicReadWrite { auth_required }
            | Self::CyclicReadOnly { auth_required }
            | Self::PurseDirect { auth_required }
            | Self::PurseCashbackDecrement { auth_required }
            | Self::PurseDecrement { auth_required }
            | Self::PurseReadOnly { auth_required } => auth_required,
        }
    }

    pub const fn is_writable(self) -> bool {
        matches!(
            self,
            Self::RandomReadWrite { .. }
                | Self::CyclicReadWrite { .. }
                | Self::PurseDirect { .. }
                | Self::PurseCashbackDecrement { .. }
                | Self::PurseDecrement { .. }
        )
    }

    pub const fn is_purse(self) -> bool {
        matches!(
            self,
            Self::PurseDirect { .. }
                | Self::PurseCashbackDecrement { .. }
                | Self::PurseDecrement { .. }
                | Self::PurseReadOnly { .. }
        )
    }

    pub const fn allows_decrement(self) -> bool {
        matches!(
            self,
            Self::PurseDecrement { .. } | Self::PurseCashbackDecrement { .. }
        )
    }

    pub const fn allows_cashback(self) -> bool {
        matches!(self, Self::PurseCashbackDecrement { .. })
    }

    pub const fn is_cyclic(self) -> bool {
        matches!(
            self,
            Self::CyclicReadWrite { .. } | Self::CyclicReadOnly { .. }
        )
    }
}

/// Service file identifier (service code).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct ServiceCode(pub u16);

impl ServiceCode {
    pub const fn new(code: u16) -> Self {
        Self(code)
    }

    pub const fn raw(self) -> u16 {
        self.0
    }

    pub const fn service_number(self) -> u16 {
        self.0 >> 6
    }

    pub const fn access_control(self) -> Option<AccessControl> {
        AccessControl::from_bits((self.0 & 0x3F) as u8)
    }

    pub const fn to_le_bytes(self) -> [u8; 2] {
        self.0.to_le_bytes()
    }

    pub const fn from_le_bytes(bytes: [u8; 2]) -> Self {
        Self(u16::from_le_bytes(bytes))
    }

    /// Validates whether plaintext (Mode 0) read is permitted.
    pub const fn validate_plain_read(self) -> Result<(), CoreError> {
        match self.access_control() {
            Some(ac) if !ac.requires_auth() => Ok(()),
            Some(_) => Err(CoreError::InvalidAccessControl {
                service: self.0,
                reason: "service requires mutual authentication; use SecureRead instead",
            }),
            None => Err(CoreError::InvalidAccessControl {
                service: self.0,
                reason: "not a valid service file identifier",
            }),
        }
    }

    /// Validates whether plaintext (Mode 0) write is permitted.
    pub const fn validate_plain_write(self, block_number: u16) -> Result<(), CoreError> {
        match self.access_control() {
            Some(ac) if ac.requires_auth() => Err(CoreError::InvalidAccessControl {
                service: self.0,
                reason: "service requires mutual authentication; use SecureWrite instead",
            }),
            Some(ac) if !ac.is_writable() => Err(CoreError::InvalidAccessControl {
                service: self.0,
                reason: "service is read-only",
            }),
            Some(ac) if ac.is_cyclic() && block_number != 0 => {
                Err(CoreError::InvalidAccessControl {
                    service: self.0,
                    reason: "cyclic service writes must specify block number 0",
                })
            }
            Some(_) => Ok(()),
            None => Err(CoreError::InvalidAccessControl {
                service: self.0,
                reason: "not a valid service file identifier",
            }),
        }
    }

    /// Validates whether encrypted (Mode 2 / Mode 2 New) read is permitted.
    pub const fn validate_secure_read(self) -> Result<(), CoreError> {
        match self.access_control() {
            Some(_) => Ok(()),
            None => Err(CoreError::InvalidAccessControl {
                service: self.0,
                reason: "not a valid service file identifier",
            }),
        }
    }

    /// Validates whether encrypted (Mode 2 / Mode 2 New) write is permitted.
    pub const fn validate_secure_write(self, block_number: u16) -> Result<(), CoreError> {
        match self.access_control() {
            Some(ac) if !ac.is_writable() => Err(CoreError::InvalidAccessControl {
                service: self.0,
                reason: "service is read-only",
            }),
            Some(ac) if ac.is_cyclic() && block_number != 0 => {
                Err(CoreError::InvalidAccessControl {
                    service: self.0,
                    reason: "cyclic service writes must specify block number 0",
                })
            }
            Some(_) => Ok(()),
            None => Err(CoreError::InvalidAccessControl {
                service: self.0,
                reason: "not a valid service file identifier",
            }),
        }
    }

    /// Validates whether purse decrement access is permitted.
    pub const fn validate_decrement(self, secure: bool) -> Result<(), CoreError> {
        match self.access_control() {
            Some(ac) if !secure && ac.requires_auth() => Err(CoreError::InvalidAccessControl {
                service: self.0,
                reason: "service requires mutual authentication",
            }),
            Some(ac) if !ac.allows_decrement() => Err(CoreError::InvalidAccessControl {
                service: self.0,
                reason: "service does not support decrement access",
            }),
            Some(_) => Ok(()),
            None => Err(CoreError::InvalidAccessControl {
                service: self.0,
                reason: "not a valid service file identifier",
            }),
        }
    }

    /// Validates whether purse cashback access is permitted.
    pub const fn validate_cashback(self, secure: bool) -> Result<(), CoreError> {
        match self.access_control() {
            Some(ac) if !secure && ac.requires_auth() => Err(CoreError::InvalidAccessControl {
                service: self.0,
                reason: "service requires mutual authentication",
            }),
            Some(ac) if !ac.allows_cashback() => Err(CoreError::InvalidAccessControl {
                service: self.0,
                reason: "service does not support cashback access",
            }),
            Some(_) => Ok(()),
            None => Err(CoreError::InvalidAccessControl {
                service: self.0,
                reason: "not a valid service file identifier",
            }),
        }
    }
}

impl From<u16> for ServiceCode {
    fn from(value: u16) -> Self {
        Self(value)
    }
}

impl fmt::Display for ServiceCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "0x{:04X}", self.0)
    }
}

impl fmt::Debug for ServiceCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ServiceCode(0x{:04X})", self.0)
    }
}

/// 8-byte PICC identifier (NFCID2 / IDm).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PiccId(pub [u8; 8]);

impl PiccId {
    pub const fn new(bytes: [u8; 8]) -> Self {
        Self(bytes)
    }

    pub const fn as_bytes(&self) -> &[u8; 8] {
        &self.0
    }

    /// Returns `true` if the identifier starts with `02 FE` (Section 8.6.2).
    pub const fn is_jis2026_prefix(&self) -> bool {
        self.0[0] == 0x02 && self.0[1] == 0xFE
    }
}

impl From<[u8; 8]> for PiccId {
    fn from(value: [u8; 8]) -> Self {
        Self(value)
    }
}

impl fmt::Display for PiccId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for b in &self.0 {
            write!(f, "{b:02X}")?;
        }
        Ok(())
    }
}

/// 8-byte Response Time Descriptor (Pad / PMm; Section 8.6.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ResponseTimeDescriptor(pub [u8; 8]);

impl ResponseTimeDescriptor {
    /// Conservative default descriptor (`0xFF` for all parameters = maximum timeout).
    pub const DEFAULT_SAFE: Self = Self([0xFF; 8]);

    pub const fn new(bytes: [u8; 8]) -> Self {
        Self(bytes)
    }

    pub const fn as_bytes(&self) -> &[u8; 8] {
        &self.0
    }

    /// B3: parameter for `RequestService`.
    pub const fn request_service_param(&self) -> u8 {
        self.0[2]
    }

    /// B4: parameter for `RequestResponse`.
    pub const fn request_response_param(&self) -> u8 {
        self.0[3]
    }

    /// B5: parameter for `Authentication` commands.
    pub const fn authentication_param(&self) -> u8 {
        self.0[4]
    }

    /// B6: parameter for `Read` commands.
    pub const fn read_param(&self) -> u8 {
        self.0[5]
    }

    /// B7: parameter for `Write` commands.
    pub const fn write_param(&self) -> u8 {
        self.0[6]
    }
}

impl From<[u8; 8]> for ResponseTimeDescriptor {
    fn from(value: [u8; 8]) -> Self {
        Self(value)
    }
}

impl fmt::Display for ResponseTimeDescriptor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for b in &self.0 {
            write!(f, "{b:02X}")?;
        }
        Ok(())
    }
}

/// Request code for the `REQ` command (Section 8.5.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum RequestCode {
    /// `0x00`: No request data (JIS X 6319-4:2005 compatible).
    None = 0x00,
    /// `0x01`: Request system code.
    SystemCode = 0x01,
    /// `0x02`: Request transmission protocol capability.
    ProtocolCapability = 0x02,
}

impl RequestCode {
    pub const fn as_byte(self) -> u8 {
        self as u8
    }
}

/// Time-slot count for `REQ` / `WUP` anticollision (Section 8.5.5, Table 3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum TimeSlot {
    Slots1 = 0x00,
    Slots2 = 0x01,
    Slots4 = 0x03,
    Slots8 = 0x07,
    Slots16 = 0x0F,
}

impl TimeSlot {
    pub const fn as_byte(self) -> u8 {
        self as u8
    }

    /// Returns the actual number of slots (1, 2, 4, 8, or 16).
    pub const fn slot_count(self) -> u8 {
        (self as u8) + 1
    }
}

/// Transmission protocol capability from a `REQ` response (Section 8.6.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ProtocolCapability {
    pub edc_mode: EdcMode,
    pub auto_bitrate_detect: bool,
    pub supports_fc32: bool,
    pub supports_fc64: bool,
    pub raw: [u8; 2],
}

impl ProtocolCapability {
    pub const fn from_bytes(bytes: [u8; 2]) -> Self {
        let edc_mode = EdcMode::from_byte(bytes[0]);
        let b2 = bytes[1];
        Self {
            edc_mode,
            auto_bitrate_detect: (b2 & 0x80) != 0,
            supports_fc32: (b2 & 0x02) != 0,
            supports_fc64: (b2 & 0x01) != 0,
            raw: bytes,
        }
    }
}

/// ISO/IEC 14443-4 block EDC mode (REQ B1 / ATTR CP2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EdcMode {
    /// `0x00`: JIS X 6319-4:2010 compliant only.
    Jis2010Only,
    /// `0x01`: Omit EDC for JIS X 6319-4:2010, otherwise pass through.
    OmitEdcIfJis2010,
    /// `0x02`: Always set EDC to `0000`.
    ZeroEdc,
    /// `0x04`: Use ISO/IEC 14443-3 CRC_A.
    CrcA,
    /// `0x08`: Use ISO/IEC 14443-3 CRC_B.
    CrcB,
    /// `0x10`: Use JIS X 5211 A.3 CRC.
    Jis5211Crc,
    /// Undefined or reserved value.
    Unknown(u8),
}

impl EdcMode {
    pub const fn from_byte(b: u8) -> Self {
        match b {
            0x00 => Self::Jis2010Only,
            0x01 => Self::OmitEdcIfJis2010,
            0x02 => Self::ZeroEdc,
            0x04 => Self::CrcA,
            0x08 => Self::CrcB,
            0x10 => Self::Jis5211Crc,
            other => Self::Unknown(other),
        }
    }

    pub const fn to_byte(self) -> u8 {
        match self {
            Self::Jis2010Only => 0x00,
            Self::OmitEdcIfJis2010 => 0x01,
            Self::ZeroEdc => 0x02,
            Self::CrcA => 0x04,
            Self::CrcB => 0x08,
            Self::Jis5211Crc => 0x10,
            Self::Unknown(v) => v,
        }
    }
}

/// Optional 2-byte request data in a `REQ` response (Section 8.6.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RequestData {
    SystemCode(SystemCode),
    ProtocolCapability(ProtocolCapability),
    Raw([u8; 2]),
}

/// Single entry returned by `Search Service Code` (`0x0A` / `0x0B`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SearchServiceEntry {
    /// Area definition (area code and end service code).
    Area {
        area_code: u16,
        end_service_code: u16,
    },
    /// Service code.
    Service(ServiceCode),
}

/// Decoded `REQ` response (Section 8.6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PollResponse {
    pub picc_id: PiccId,
    pub response_time: ResponseTimeDescriptor,
    pub request_data: Option<RequestData>,
}

/// Decoded `WUP` response (Section 8.8).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct WakeupResponse {
    pub picc_id: PiccId,
    pub response_time: ResponseTimeDescriptor,
}

/// Current PICC mode returned by `RequestResponse` (Section 10.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PiccMode {
    /// `0x00`: Mode 0.
    Mode0,
    /// `0x01`: Mode 1 or Mode 1 New.
    Mode1,
    /// `0x02`: Mode 2 or Mode 2 New.
    Mode2,
    /// Unknown / non-standard mode byte.
    Unknown(u8),
}

impl PiccMode {
    pub const fn from_byte(b: u8) -> Self {
        match b {
            0x00 => Self::Mode0,
            0x01 => Self::Mode1,
            0x02 => Self::Mode2,
            other => Self::Unknown(other),
        }
    }
}

/// Block element access mode (Section 10.5.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[repr(u8)]
pub enum AccessMode {
    /// `0b000`: Direct, cyclic, or purse decrement access.
    #[default]
    Normal = 0b000,
    /// `0b001`: Purse cashback access.
    Cashback = 0b001,
}

/// Single block-list element (automatically encoded as 2-byte or 3-byte LE).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct BlockElement {
    /// 0-based index into the command or authenticated service list (`0..=15`).
    pub service_index: u8,
    /// Access mode (normal or cashback).
    pub access_mode: AccessMode,
    /// Block number (`0..=255` -> 2-byte element, `256..` -> 3-byte LE element).
    pub block_number: u16,
}

impl BlockElement {
    pub const fn new(service_index: u8, block_number: u16) -> Self {
        Self {
            service_index,
            access_mode: AccessMode::Normal,
            block_number,
        }
    }

    pub const fn with_access_mode(
        service_index: u8,
        access_mode: AccessMode,
        block_number: u16,
    ) -> Self {
        Self {
            service_index,
            access_mode,
            block_number,
        }
    }

    /// Encoded byte length (2 or 3).
    pub const fn encoded_len(self) -> usize {
        if self.block_number <= 0xFF { 2 } else { 3 }
    }

    /// Encodes this block element into `out`.
    pub fn encode(self, out: &mut [u8]) -> Result<usize, CoreError> {
        if self.service_index > 0x0F {
            return Err(CoreError::InvalidParameter(
                "service_index in block element must be 0..=15",
            ));
        }
        let needed = self.encoded_len();
        if out.len() < needed {
            return Err(CoreError::BufferTooSmall {
                needed,
                available: out.len(),
            });
        }
        let mode_bits = (self.access_mode as u8 & 0x07) << 4;
        let idx_bits = self.service_index & 0x0F;
        if self.block_number <= 0xFF {
            // 2バイト型: b8 = 1
            out[0] = 0x80 | mode_bits | idx_bits;
            out[1] = self.block_number as u8;
            Ok(2)
        } else {
            // 3バイト型: b8 = 0, ブロック番号はリトルエンディアン
            let le = self.block_number.to_le_bytes();
            out[0] = mode_bits | idx_bits;
            out[1] = le[0];
            out[2] = le[1];
            Ok(3)
        }
    }
}

/// 16-byte purse (add/subtract) block data (Sections 9.4 / 9.5.4.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PurseBlock {
    /// Balance / value (4-byte unsigned little-endian integer).
    pub value: u32,
    /// Cashback allowance (4-byte unsigned little-endian integer).
    pub cashback: u32,
    /// User data (6 bytes).
    pub user_data: [u8; 6],
    /// Execution ID (2 bytes, replay/duplicate protection).
    pub exec_id: [u8; 2],
}

impl PurseBlock {
    pub const fn from_bytes(block: [u8; 16]) -> Self {
        let value = u32::from_le_bytes([block[0], block[1], block[2], block[3]]);
        let cashback = u32::from_le_bytes([block[4], block[5], block[6], block[7]]);
        let user_data = [
            block[8], block[9], block[10], block[11], block[12], block[13],
        ];
        let exec_id = [block[14], block[15]];
        Self {
            value,
            cashback,
            user_data,
            exec_id,
        }
    }

    pub const fn to_bytes(self) -> [u8; 16] {
        let v = self.value.to_le_bytes();
        let c = self.cashback.to_le_bytes();
        [
            v[0],
            v[1],
            v[2],
            v[3],
            c[0],
            c[1],
            c[2],
            c[3],
            self.user_data[0],
            self.user_data[1],
            self.user_data[2],
            self.user_data[3],
            self.user_data[4],
            self.user_data[5],
            self.exec_id[0],
            self.exec_id[1],
        ]
    }
}

/// 16-byte purse decrement write block (Section 9.5.4.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DecrementBlock {
    /// Decrement amount (4-byte little-endian).
    pub amount: u32,
    /// Execution ID (2 bytes).
    pub exec_id: [u8; 2],
}

impl DecrementBlock {
    pub const fn new(amount: u32, exec_id: [u8; 2]) -> Self {
        Self { amount, exec_id }
    }

    pub const fn to_bytes(self) -> [u8; 16] {
        let a = self.amount.to_le_bytes();
        [
            a[0],
            a[1],
            a[2],
            a[3],
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            self.exec_id[0],
            self.exec_id[1],
        ]
    }
}

/// 16-byte purse cashback write block (Section 9.5.4.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CashbackBlock {
    /// Cashback amount (4-byte little-endian).
    pub amount: u32,
    /// Execution ID (2 bytes).
    pub exec_id: [u8; 2],
}

impl CashbackBlock {
    pub const fn new(amount: u32, exec_id: [u8; 2]) -> Self {
        Self { amount, exec_id }
    }

    pub const fn to_bytes(self) -> [u8; 16] {
        let a = self.amount.to_le_bytes();
        [
            a[0],
            a[1],
            a[2],
            a[3],
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            self.exec_id[0],
            self.exec_id[1],
        ]
    }
}

/// Bit-rate selector for the `ATTR` command (Section 8.11.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[repr(u8)]
pub enum AttrBitRate {
    #[default]
    Fc128 = 0b00,
    Fc64 = 0b01,
    Fc32 = 0b10,
    Fc16 = 0b11,
}

/// Maximum frame size code (FSDI / FSCI; Table 7).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum FrameSizeCode {
    Bytes16 = 0,
    Bytes24 = 1,
    Bytes32 = 2,
    Bytes40 = 3,
    Bytes48 = 4,
    Bytes64 = 5,
    Bytes96 = 6,
    Bytes128 = 7,
    Bytes256 = 8,
}

impl FrameSizeCode {
    pub const fn to_bytes_len(self) -> usize {
        match self {
            Self::Bytes16 => 16,
            Self::Bytes24 => 24,
            Self::Bytes32 => 32,
            Self::Bytes40 => 40,
            Self::Bytes48 => 48,
            Self::Bytes64 => 64,
            Self::Bytes96 => 96,
            Self::Bytes128 => 128,
            Self::Bytes256 => 256,
        }
    }

    pub const fn from_nibble(n: u8) -> Option<Self> {
        match n & 0x0F {
            0 => Some(Self::Bytes16),
            1 => Some(Self::Bytes24),
            2 => Some(Self::Bytes32),
            3 => Some(Self::Bytes40),
            4 => Some(Self::Bytes48),
            5 => Some(Self::Bytes64),
            6 => Some(Self::Bytes96),
            7 => Some(Self::Bytes128),
            8 => Some(Self::Bytes256),
            _ => None,
        }
    }
}

/// Parameters for the `ATTR` command (Section 8.11).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AttrParams<'a> {
    pub picc_to_pcd_bitrate: AttrBitRate,
    pub pcd_to_picc_bitrate: AttrBitRate,
    pub fsdi: FrameSizeCode,
    pub edc_mode: EdcMode,
    /// Card Identifier (`0..=14`, or `0` when unused).
    pub cid: u8,
    /// Optional `INFC` payload.
    pub infc: &'a [u8],
}

impl<'a> Default for AttrParams<'a> {
    fn default() -> Self {
        Self {
            picc_to_pcd_bitrate: AttrBitRate::Fc128,
            pcd_to_picc_bitrate: AttrBitRate::Fc128,
            fsdi: FrameSizeCode::Bytes256,
            edc_mode: EdcMode::Jis2010Only,
            cid: 0,
            infc: &[],
        }
    }
}

impl<'a> AttrParams<'a> {
    pub const fn cp1(&self) -> u8 {
        ((self.picc_to_pcd_bitrate as u8) << 6)
            | ((self.pcd_to_picc_bitrate as u8) << 4)
            | (self.fsdi as u8 & 0x0F)
    }

    pub const fn cp2(&self) -> u8 {
        self.edc_mode.to_byte()
    }

    pub const fn cp3(&self) -> Result<u8, CoreError> {
        if self.cid > 14 {
            return Err(CoreError::InvalidParameter("ATTR CID must be in 0..=14"));
        }
        Ok(self.cid & 0x0F)
    }
}

/// Header fields of an `ATTR` response (Section 8.12).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AttrResponseHeader {
    pub mbli: u8,
    pub cid: u8,
    pub fwi: u8,
    pub nad_supported: bool,
    pub cid_supported: bool,
    pub fsci: Option<FrameSizeCode>,
    pub rp3: u8,
}

impl AttrResponseHeader {
    /// Computes Maximum Buffer Length (Section 8.12.2); returns `None` if MBLI is 0 or FSCI is unknown.
    pub const fn max_buffer_length(&self) -> Option<usize> {
        if self.mbli == 0 {
            return None;
        }
        let Some(fsci) = self.fsci else {
            return None;
        };
        Some(fsci.to_bytes_len() << (self.mbli - 1))
    }
}

/// `TNE_Capability` response (Annex G.2.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TneCapability {
    pub supported: bool,
    pub raw: u8,
}

impl TneCapability {
    pub const fn from_byte(raw: u8) -> Self {
        Self {
            supported: (raw & 0x01) != 0,
            raw,
        }
    }
}

/// `TNE_Activation` response (Annex G.2.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TneActivation {
    pub supported: bool,
    pub activated: bool,
    pub raw: u8,
}

impl TneActivation {
    pub const fn from_byte(raw: u8) -> Self {
        Self {
            supported: (raw & 0x01) != 0,
            activated: (raw & 0x02) != 0,
            raw,
        }
    }

    /// Annex G.2.6 step b: returns `true` only when `(b2, b1) == 0b11` (ready for `TNE_NonceExchange`).
    pub const fn can_proceed(&self) -> bool {
        self.supported && self.activated
    }
}

/// Result of Annex G TNE (Timed Nonce Exchange) proximity verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TneResult {
    /// 4-byte nonce generated and sent by the PCD.
    pub pcd_nonce: [u8; 4],
    /// 4-byte nonce returned by the PICC.
    pub picc_nonce: [u8; 4],
    /// `TNE_NonceExchange` round-trip time measured by the PCD (µs).
    pub pcd_response_time_us: u16,
    /// Response time reported by the PICC via `TNE_TimingExchange` (µs, decoded LE).
    pub picc_response_time_us: u16,
}
