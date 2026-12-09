//! PC/SC Part 3（Section 3.1.3.2.3.1）準拠の ATR パーサおよびカード種別自動判別。

/// PC/SC リーダーから返却された ATR に基づくカード種別分類。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum CardKind {
    /// Type F（JIS X 6319-4 / FeliCa）
    TypeF,
    /// Type A メモリカード（MIFARE Classic / Ultralight / NTAG 等）
    TypeAMemory,
    /// ISO/IEC 7816-4 準拠カード（ISO 14443-4 Type A / Type B / 接触型スマートカード）
    Iso7816,
}

/// PC/SC Part 3 Registered Application Provider Identifier (`A0 00 00 03 06`) によるストレージカード詳細。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum StorageCardType {
    MifareClassic1K,
    MifareClassic4K,
    MifareUltralightOrNtag,
    MifareMini,
    FeliCa,
    TopazJewel,
    Unknown { standard: u8, card_name: u16 },
}

/// ATR 解析結果。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AtrInfo {
    pub kind: CardKind,
    pub storage_card: Option<StorageCardType>,
}

/// PC/SC Workgroup Registered Application Provider Identifier (RID)。
const PCSC_RID: [u8; 5] = [0xA0, 0x00, 0x00, 0x03, 0x06];

/// PC/SC Part 3 規格に基づいて ATR バイト列を解析し、カード種別を判別する。
///
/// - Historical Bytes 内に PC/SC RID (`A0 00 00 03 06`) が含まれる場合、続く `SS`（Standard）と
///   `NN`（2 バイト BE Card Name）から Type F（`SS == 0x11` または `NN == 0x003B`）や
///   Type A メモリカード（`SS == 0x03` / MIFARE / NTAG）を識別する。
/// - RID が含まれない場合（T=CL 対応 ISO 14443-4 Type A / Type B カードや接触型 IC カード）は
///   [`CardKind::Iso7816`] と判定する。
pub fn parse_atr(atr: &[u8]) -> AtrInfo {
    // PC/SC Part 3 Storage Card ATR 内の RID "A0 00 00 03 06" を探索
    if let Some(pos) = find_subslice(atr, &PCSC_RID) {
        let after = pos + PCSC_RID.len();
        if atr.len() >= after + 3 {
            let standard = atr[after];
            let card_name = u16::from_be_bytes([atr[after + 1], atr[after + 2]]);
            let storage = match (standard, card_name) {
                (0x11, _) | (_, 0x003B) => StorageCardType::FeliCa,
                (_, 0x0001) => StorageCardType::MifareClassic1K,
                (_, 0x0002) => StorageCardType::MifareClassic4K,
                (_, 0x0003) => StorageCardType::MifareUltralightOrNtag,
                (_, 0x0026) => StorageCardType::MifareMini,
                (_, 0x003A) => StorageCardType::TopazJewel,
                _ => StorageCardType::Unknown {
                    standard,
                    card_name,
                },
            };
            let kind = match storage {
                StorageCardType::FeliCa => CardKind::TypeF,
                StorageCardType::MifareClassic1K
                | StorageCardType::MifareClassic4K
                | StorageCardType::MifareUltralightOrNtag
                | StorageCardType::MifareMini
                | StorageCardType::TopazJewel => CardKind::TypeAMemory,
                StorageCardType::Unknown { standard: 0x03, .. } => CardKind::TypeAMemory,
                StorageCardType::Unknown { .. } => CardKind::Iso7816,
            };
            return AtrInfo {
                kind,
                storage_card: Some(storage),
            };
        }
    }

    AtrInfo {
        kind: CardKind::Iso7816,
        storage_card: None,
    }
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}
