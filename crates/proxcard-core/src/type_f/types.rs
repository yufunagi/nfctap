//! JIS X 6319-4:2026 ドメイン型定義。

use core::fmt;

use crate::error::CoreError;

/// システムコード（2 バイト、ビッグエンディアン伝送）。
///
/// JIS X 6319-4:2026 8.5.3 参照。
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct SystemCode(pub u16);

impl SystemCode {
    /// JIS X 6319-4:2026 適合システム向けのワイルドカード（分野を特定しない: `0xAAFF`）。
    pub const COMMON_AA: Self = Self(0xAAFF);
    /// JIS X 6319-4:2005 後方互換を含む全システムワイルドカード（`0xFFFF`）。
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

/// エリアファイル識別子またはサービスファイル識別子（2 バイト、コマンド内ではリトルエンディアン伝送）。
///
/// 上位 10 ビットがエリア番号／サービス番号、下位 6 ビットがアクセス制御処理区分（9.2.2 / 9.2.3）。
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct FileId(pub u16);

impl FileId {
    /// ルートエリアファイル識別子（`0x0000`）。
    pub const ROOT_AREA: Self = Self(0x0000);

    pub const fn new(id: u16) -> Self {
        Self(id)
    }

    pub const fn raw(self) -> u16 {
        self.0
    }

    /// 上位 10 ビットのエリア番号／サービス番号を返す。
    pub const fn number(self) -> u16 {
        self.0 >> 6
    }

    /// 下位 6 ビットのアクセス制御処理区分を返す。
    pub const fn access_control_bits(self) -> u8 {
        (self.0 & 0x3F) as u8
    }

    /// エリアファイル識別子であるか判定する（下位 6 ビットが `000000` または `000001`）。
    pub const fn is_area(self) -> bool {
        self.access_control_bits() <= 0x01
    }

    /// サービスファイル識別子であるか判定する。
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

/// サービスファイルのアクセス制御処理区分（JIS X 6319-4:2026 表 9）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AccessControl {
    /// 固定長順編成アクセス（リード又はライト）
    RandomReadWrite { auth_required: bool },
    /// 固定長順編成アクセス（リードオンリ）
    RandomReadOnly { auth_required: bool },
    /// 循環順編成アクセス（リード又はライト）
    CyclicReadWrite { auth_required: bool },
    /// 循環順編成アクセス（リードオンリ）
    CyclicReadOnly { auth_required: bool },
    /// 加減算アクセス（直接）
    PurseDirect { auth_required: bool },
    /// 加減算アクセス（戻入れ及び減算）
    PurseCashbackDecrement { auth_required: bool },
    /// 加減算アクセス（減算）
    PurseDecrement { auth_required: bool },
    /// 加減算アクセス（リードオンリ）
    PurseReadOnly { auth_required: bool },
}

impl AccessControl {
    /// 下位 6 ビットから解析する。表 9 に定義されない値（エリアファイル等）は `None`。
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

/// サービスファイル識別子（サービスコード）。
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

    /// 平文（Mode 0）での読出し可否を検証する。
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

    /// 平文（Mode 0）での通常書込み可否を検証する。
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

    /// 暗号通信（Mode 2 / Mode 2 New）での読出し可否を検証する。
    pub const fn validate_secure_read(self) -> Result<(), CoreError> {
        match self.access_control() {
            Some(_) => Ok(()),
            None => Err(CoreError::InvalidAccessControl {
                service: self.0,
                reason: "not a valid service file identifier",
            }),
        }
    }

    /// 暗号通信（Mode 2 / Mode 2 New）での書込み可否を検証する。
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

    /// 減算アクセスの妥当性を検証する。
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

    /// 戻入れアクセスの妥当性を検証する。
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

/// PICC 識別子（8 バイト、NFCID2 / IDm 相当）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PiccId(pub [u8; 8]);

impl PiccId {
    pub const fn new(bytes: [u8; 8]) -> Self {
        Self(bytes)
    }

    pub const fn as_bytes(&self) -> &[u8; 8] {
        &self.0
    }

    /// JIS X 6319-4:2026 8.6.2 で規定される先頭 2 バイト `02FE` を持つか判定する。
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

/// 応答時間記述子（8 バイト、Pad / PMm 相当）。JIS X 6319-4:2026 8.6.3 参照。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ResponseTimeDescriptor(pub [u8; 8]);

impl ResponseTimeDescriptor {
    /// デフォルトの安全な応答時間記述子（全パラメタ `0xFF` = 最大待ち時間）。
    pub const DEFAULT_SAFE: Self = Self([0xFF; 8]);

    pub const fn new(bytes: [u8; 8]) -> Self {
        Self(bytes)
    }

    pub const fn as_bytes(&self) -> &[u8; 8] {
        &self.0
    }

    /// B3: `RequestService` コマンド用パラメタ。
    pub const fn request_service_param(&self) -> u8 {
        self.0[2]
    }

    /// B4: `RequestResponse` コマンド用パラメタ。
    pub const fn request_response_param(&self) -> u8 {
        self.0[3]
    }

    /// B5: `Authentication` 系コマンド用パラメタ。
    pub const fn authentication_param(&self) -> u8 {
        self.0[4]
    }

    /// B6: `Read` 系コマンド用パラメタ。
    pub const fn read_param(&self) -> u8 {
        self.0[5]
    }

    /// B7: `Write` 系コマンド用パラメタ。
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

/// `REQ` コマンドのリクエストコード（8.5.4）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum RequestCode {
    /// `0x00`: リクエストデータなし（JIS X 6319-4:2005 互換）。
    None = 0x00,
    /// `0x01`: システムコードを要求。
    SystemCode = 0x01,
    /// `0x02`: 伝送プロトコル能力を要求。
    ProtocolCapability = 0x02,
}

impl RequestCode {
    pub const fn as_byte(self) -> u8 {
        self as u8
    }
}

/// `REQ` / `WUP` コマンドのタイムスロット数（8.5.5 表 3）。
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

    /// 実際のスロット数（1, 2, 4, 8, 16）。
    pub const fn slot_count(self) -> u8 {
        (self as u8) + 1
    }
}

/// `REQ` レスポンスの伝送プロトコル能力（8.6.4 図 19・20）。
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

/// ISO/IEC 14443-4 ブロック形式の EDC 方式（図 20 B1 / ATTR コマンド CP2）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EdcMode {
    /// `0x00`: JIS X 6319-4:2010 仕様のみ適合。
    Jis2010Only,
    /// `0x01`: JIS X 6319-4:2010 適合時は EDC 省略、それ以外はそのまま伝送。
    OmitEdcIfJis2010,
    /// `0x02`: EDC を常に `0000` とする。
    ZeroEdc,
    /// `0x04`: ISO/IEC 14443-3 CRC_A を EDC に設定。
    CrcA,
    /// `0x08`: ISO/IEC 14443-3 CRC_B を EDC に設定。
    CrcB,
    /// `0x10`: JIS X 5211 A.3 の CRC を EDC に設定。
    Jis5211Crc,
    /// 未定義・禁止値。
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

/// `REQ` レスポンスの任意 2 バイトリクエストデータ（8.6.4）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RequestData {
    SystemCode(SystemCode),
    ProtocolCapability(ProtocolCapability),
    Raw([u8; 2]),
}

/// `Search Service Code`（`0x0A` / `0x0B`）の 1 エントリ応答。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SearchServiceEntry {
    /// エリア定義（エリアコード＋終端サービスコード）
    Area {
        area_code: u16,
        end_service_code: u16,
    },
    /// サービスコード
    Service(ServiceCode),
}

/// `REQ` レスポンス（8.6）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PollResponse {
    pub picc_id: PiccId,
    pub response_time: ResponseTimeDescriptor,
    pub request_data: Option<RequestData>,
}

/// `WUP` レスポンス（8.8）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct WakeupResponse {
    pub picc_id: PiccId,
    pub response_time: ResponseTimeDescriptor,
}

/// `RequestResponse` で取得される PICC の現在モード（10.4 図 48）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PiccMode {
    /// `0x00`: モード 0
    Mode0,
    /// `0x01`: モード 1 またはモード 1 New
    Mode1,
    /// `0x02`: モード 2 またはモード 2 New
    Mode2,
    /// 規格外のモード値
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

/// ブロックエレメントのアクセスモード（10.5.1 図 50・51）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[repr(u8)]
pub enum AccessMode {
    /// `b"000"`: 直接アクセス、循環順編成アクセス、または減算アクセス。
    #[default]
    Normal = 0b000,
    /// `b"001"`: 戻入れアクセス（Cashback）。
    Cashback = 0b001,
}

/// ブロックリストの 1 要素（2 バイト型 / 3 バイト型をブロック番号から自動選択）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct BlockElement {
    /// コマンド内サービスファイル識別子リスト（または認証時サービスリスト）における 0 始まり順番（0..=15）。
    pub service_index: u8,
    /// アクセスモード（通常 or 戻入れ）。
    pub access_mode: AccessMode,
    /// サービス内ブロック番号（`0..=255` は 2 バイト型、`256..` は 3 バイト型 LE で自動符号化）。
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

    /// エンコード後のバイト数（2 または 3）。
    pub const fn encoded_len(self) -> usize {
        if self.block_number <= 0xFF { 2 } else { 3 }
    }

    /// 出力バッファへブロックエレメントを書き込む。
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

/// 加減算アクセス用ブロックデータ（16 バイト、JIS X 6319-4:2026 9.4 図 38 / 9.5.4.2 図 41）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PurseBlock {
    /// 被加減算データ（4 バイト、リトルエンディアン符号なし整数）。
    pub value: u32,
    /// 戻入れデータ（4 バイト、リトルエンディアン符号なし整数）。
    pub cashback: u32,
    /// ユーザデータ（6 バイト）。
    pub user_data: [u8; 6],
    /// 実行識別子（2 バイト、再送重複防止用）。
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

/// 減算アクセス用書込みブロック（16 バイト、9.5.4.3 図 42）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DecrementBlock {
    /// 減算用データ（4 バイト、リトルエンディアン）。
    pub amount: u32,
    /// 実行識別子（2 バイト）。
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

/// 戻入れアクセス用書込みブロック（16 バイト、9.5.4.4 図 43）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CashbackBlock {
    /// 加算用データ（4 バイト、リトルエンディアン）。
    pub amount: u32,
    /// 実行識別子（2 バイト）。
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

/// `ATTR` コマンドのビット伝送速度指定（8.11.2 表 5・6）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[repr(u8)]
pub enum AttrBitRate {
    #[default]
    Fc128 = 0b00,
    Fc64 = 0b01,
    Fc32 = 0b10,
    Fc16 = 0b11,
}

/// `ATTR` コマンド／レスポンスの最大フレームサイズコード（FSDI / FSCI、表 7）。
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

/// `ATTR` コマンドパラメータ（8.11）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AttrParams<'a> {
    pub picc_to_pcd_bitrate: AttrBitRate,
    pub pcd_to_picc_bitrate: AttrBitRate,
    pub fsdi: FrameSizeCode,
    pub edc_mode: EdcMode,
    /// Card Identifier (`0..=14`, 未使用時は `0`)。
    pub cid: u8,
    /// 任意の INFC フィールド。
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

/// `ATTR` レスポンスのヘッダ部（8.12）。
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
    /// MBL（Maximum Buffer Length）を計算する（8.12.2）。MBLI が 0 または FSCI 不明なら `None`。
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

/// `TNE_Capability` レスポンス（附属書 G G.2.2）。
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

/// `TNE_Activation` レスポンス（附属書 G G.2.3）。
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

    /// G.2.6 ステップ b: `(b2, b1)` が `b"11"` の場合のみ `TNE_NonceExchange` へ進んでよい。
    pub const fn can_proceed(&self) -> bool {
        self.supported && self.activated
    }
}

/// TNE（時間制限付きノンス交換法）による近接検証結果（附属書 G）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TneResult {
    /// PCD が生成・送信した 4 バイトノンス。
    pub pcd_nonce: [u8; 4],
    /// PICC が返却した 4 バイトノンス。
    pub picc_nonce: [u8; 4],
    /// PCD 側で計測した `TNE_NonceExchange` 応答時間（µs）。
    pub pcd_response_time_us: u16,
    /// PICC 側から `TNE_TimingExchange` で返却された応答時間（µs、リトルエンディアンデコード済み）。
    pub picc_response_time_us: u16,
}
