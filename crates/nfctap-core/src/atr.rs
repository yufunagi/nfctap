//! PC/SC Part 3 (Section 3.1.3.2.3.1) ATR parser and card-kind classification.

/// High-level card classification derived from a PC/SC ATR.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum CardKind {
    /// Type F (JIS X 6319-4 / FeliCa).
    TypeF,
    /// Type A storage/memory card (MIFARE Classic / Ultralight / NTAG / Topaz).
    TypeAMemory,
    /// Type 5 / ISO/IEC 15693 vicinity card (ICODE SLIX / ST25TV / Tag-it).
    Type5,
    /// ISO/IEC 7816-4 card (ISO 14443-4 Type A / Type B or contact smart card).
    Iso7816,
}

/// Storage card subtype identified via the PC/SC Part 3 RID (`A0 00 00 03 06`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum StorageCardType {
    MifareClassic1K,
    MifareClassic4K,
    MifareUltralightOrNtag,
    MifareMini,
    FeliCa,
    TopazJewel,
    /// ISO/IEC 15693 (NFC Forum Type 5) storage card (e.g. NXP ICODE SLI/SLIX, ST25TV).
    Iso15693 {
        card_name: u16,
    },
    Unknown {
        standard: u8,
        card_name: u16,
    },
}

/// Result of parsing a PC/SC ATR byte sequence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AtrInfo {
    pub kind: CardKind,
    pub storage_card: Option<StorageCardType>,
}

/// PC/SC Workgroup Registered Application Provider Identifier (RID).
const PCSC_RID: [u8; 5] = [0xA0, 0x00, 0x00, 0x03, 0x06];

/// PC/SC Part 3 Standard byte (`SS`): ISO 14443A Part 3.
const STD_ISO14443A_PART3: u8 = 0x03;
/// PC/SC Part 3 Standard byte (`SS`): ISO 15693 Part 3.
const STD_ISO15693_PART3: u8 = 0x0B;
/// PC/SC Part 3 Standard byte (`SS`): ISO 15693 Part 4 (also used by Sony RC-S300 for ICODE SLIX).
const STD_ISO15693_PART4: u8 = 0x0C;
/// PC/SC Part 3 Standard byte (`SS`): FeliCa.
const STD_FELICA: u8 = 0x11;

/// PC/SC Part 3 Card Name (`NN`, big-endian) identifiers.
const CARD_NAME_MIFARE_CLASSIC_1K: u16 = 0x0001;
const CARD_NAME_MIFARE_CLASSIC_4K: u16 = 0x0002;
const CARD_NAME_MIFARE_ULTRALIGHT: u16 = 0x0003;
const CARD_NAME_MIFARE_MINI: u16 = 0x0026;
const CARD_NAME_TOPAZ_JEWEL: u16 = 0x003A;
const CARD_NAME_FELICA: u16 = 0x003B;

/// Parses a PC/SC Part 3 ATR and classifies the card type.
///
/// - When the PC/SC RID (`A0 00 00 03 06`) is present in the historical bytes, the
///   following standard (`SS`) and 2-byte big-endian card name (`NN`) determine whether
///   the card is Type F (`SS == 0x11` or `NN == 0x003B`) or a Type A memory tag.
/// - Otherwise (T=CL ISO 14443-4 Type A/B or contact smart cards), returns
///   [`CardKind::Iso7816`].
pub fn parse_atr(atr: &[u8]) -> AtrInfo {
    if let Some(pos) = find_subslice(atr, &PCSC_RID) {
        let after = pos + PCSC_RID.len();
        if atr.len() >= after + 3 {
            let standard = atr[after];
            let card_name = u16::from_be_bytes([atr[after + 1], atr[after + 2]]);
            let storage = match (standard, card_name) {
                (STD_FELICA, _) | (_, CARD_NAME_FELICA) => StorageCardType::FeliCa,
                (_, CARD_NAME_MIFARE_CLASSIC_1K) => StorageCardType::MifareClassic1K,
                (_, CARD_NAME_MIFARE_CLASSIC_4K) => StorageCardType::MifareClassic4K,
                (_, CARD_NAME_MIFARE_ULTRALIGHT) => StorageCardType::MifareUltralightOrNtag,
                (_, CARD_NAME_MIFARE_MINI) => StorageCardType::MifareMini,
                (_, CARD_NAME_TOPAZ_JEWEL) => StorageCardType::TopazJewel,
                (STD_ISO15693_PART3 | STD_ISO15693_PART4, _) => {
                    StorageCardType::Iso15693 { card_name }
                }
                _ => StorageCardType::Unknown {
                    standard,
                    card_name,
                },
            };
            let kind = match storage {
                StorageCardType::FeliCa => CardKind::TypeF,
                StorageCardType::Iso15693 { .. } => CardKind::Type5,
                StorageCardType::MifareClassic1K
                | StorageCardType::MifareClassic4K
                | StorageCardType::MifareUltralightOrNtag
                | StorageCardType::MifareMini
                | StorageCardType::TopazJewel => CardKind::TypeAMemory,
                StorageCardType::Unknown {
                    standard: STD_ISO14443A_PART3,
                    ..
                } => CardKind::TypeAMemory,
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
