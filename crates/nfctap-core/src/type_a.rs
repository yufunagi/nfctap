//! PC/SC Part 3 pseudo-APDU operations for Type A memory tags (NTAG / MIFARE),
//! NTAG213/215/216 Capability Container capacity detection, and Type 2 Tag NDEF TLV helpers.

#[cfg(feature = "alloc")]
use alloc::vec;
#[cfg(feature = "alloc")]
use alloc::vec::Vec;

use crate::error::CoreError;
use crate::iso7816::{ApduError, CommandApdu, RawApduTransport, ResponseApduRef};

#[cfg(feature = "alloc")]
use crate::iso7816::ApduTransport;

/// PC/SC Part 3 pseudo-APDU class byte (`0xFF`).
pub const CLA_PCSC_PSEUDO: u8 = 0xFF;
/// `Load Authentication Keys` instruction (`0x82`).
pub const INS_LOAD_KEY: u8 = 0x82;
/// `General Authenticate` instruction (`0x86`).
pub const INS_GENERAL_AUTHENTICATE: u8 = 0x86;
/// `Read Binary Blocks` instruction (`0xB0`).
pub const INS_READ_BINARY_BLOCKS: u8 = 0xB0;
/// `Get Data` instruction (`0xCA`).
pub const INS_GET_DATA: u8 = 0xCA;
/// `Update Binary Blocks` instruction (`0xD6`).
pub const INS_UPDATE_BINARY_BLOCKS: u8 = 0xD6;

/// Type 2 Tag Capability Container (CC) page number (`Page 3`).
pub const TYPE2_CC_PAGE: u16 = 3;
/// First user memory page on Type 2 Tags / NTAG21x (`Page 4`).
pub const TYPE2_USER_MEMORY_START_PAGE: u16 = 4;
/// Bytes per page on Type 2 Tags (NTAG / MIFARE Ultralight).
pub const TYPE2_PAGE_SIZE: usize = 4;

/// NDEF magic number stored in Capability Container byte 0 (`0xE1`).
pub const NDEF_MAGIC_NUMBER: u8 = 0xE1;
/// Capability Container byte 2 value for NTAG213 (144 bytes user memory, pages `4..=39`).
pub const NTAG213_CC_SIZE_BYTE: u8 = 0x12;
/// Capability Container byte 2 value for NTAG215 (504 bytes user memory, pages `4..=129`).
pub const NTAG215_CC_SIZE_BYTE: u8 = 0x3E;
/// Capability Container byte 2 value for NTAG216 (888 bytes user memory, pages `4..=225`).
pub const NTAG216_CC_SIZE_BYTE: u8 = 0x6D;

/// Type 2 Tag NULL TLV tag (`0x00`).
pub const TLV_NULL: u8 = 0x00;
/// Type 2 Tag NDEF Message TLV tag (`0x03`).
pub const TLV_NDEF_MESSAGE: u8 = 0x03;
/// Type 2 Tag Terminator TLV tag (`0xFE`).
pub const TLV_TERMINATOR: u8 = 0xFE;

/// MIFARE Classic authentication key type for PC/SC Part 3 General Authenticate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum MifareKeyType {
    /// Key A (`0x60`).
    KeyA = 0x60,
    /// Key B (`0x61`).
    KeyB = 0x61,
}

/// Identified NTAG21x / Type 2 Tag variant derived from Capability Container byte 2.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum NtagVariant {
    /// NTAG213: CC byte 2 = `0x12`, 144 bytes user memory, pages `4..=39`.
    Ntag213,
    /// NTAG215: CC byte 2 = `0x3E`, 504 bytes user memory, pages `4..=129`.
    Ntag215,
    /// NTAG216: CC byte 2 = `0x6D`, 888 bytes user memory, pages `4..=225`.
    Ntag216,
    /// Other NFC Forum Type 2 Tag with `size_byte * 8` bytes of user memory.
    Other { size_byte: u8 },
}

/// Parsed 4-byte NFC Forum Type 2 Tag / NTAG21x Capability Container (Page 3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NtagCapabilityContainer {
    /// Raw 4-byte Capability Container (`[magic, version, size_byte, access]`).
    pub raw: [u8; 4],
    /// Identified NTAG variant.
    pub variant: NtagVariant,
    /// Total user memory capacity in bytes.
    pub user_memory_bytes: usize,
    /// Inclusive user memory page range `(start_page, end_page)` (starts at page `4`).
    pub user_page_range: (u16, u16),
}

impl NtagCapabilityContainer {
    /// Parses a 4-byte Type 2 Tag Capability Container (`Page 3`).
    ///
    /// # Errors
    /// Returns [`CoreError::InvalidParameter`] if byte 0 is not `0xE1` or byte 2 is `0x00`.
    pub const fn parse(cc: [u8; 4]) -> Result<Self, CoreError> {
        if cc[0] != NDEF_MAGIC_NUMBER {
            return Err(CoreError::InvalidParameter(
                "invalid Capability Container magic byte (expected 0xE1)",
            ));
        }
        let size_byte = cc[2];
        if size_byte == 0x00 {
            return Err(CoreError::InvalidParameter(
                "invalid Capability Container size byte (0x00)",
            ));
        }
        let (variant, user_memory_bytes, last_page) = match size_byte {
            NTAG213_CC_SIZE_BYTE => (NtagVariant::Ntag213, 144, 39),
            NTAG215_CC_SIZE_BYTE => (NtagVariant::Ntag215, 504, 129),
            NTAG216_CC_SIZE_BYTE => (NtagVariant::Ntag216, 888, 225),
            other => {
                let bytes = (other as usize) * 8;
                let pages = (other as u16) * 2;
                (
                    NtagVariant::Other { size_byte: other },
                    bytes,
                    TYPE2_USER_MEMORY_START_PAGE + pages - 1,
                )
            }
        };
        Ok(Self {
            raw: cc,
            variant,
            user_memory_bytes,
            user_page_range: (TYPE2_USER_MEMORY_START_PAGE, last_page),
        })
    }

    /// Returns the NDEF mapping version byte (CC byte 1: high nibble = major, low nibble = minor).
    pub const fn mapping_version(&self) -> u8 {
        self.raw[1]
    }

    /// Returns the read/write access condition byte (CC byte 3).
    pub const fn access_byte(&self) -> u8 {
        self.raw[3]
    }

    /// Returns `true` if read access is granted without security (`(access >> 4) == 0x00`).
    pub const fn is_readable(&self) -> bool {
        (self.raw[3] >> 4) == 0x00
    }

    /// Returns `true` if write access is granted without security (`(access & 0x0F) == 0x00`).
    pub const fn is_writable(&self) -> bool {
        (self.raw[3] & 0x0F) == 0x00
    }
}

/// Computes the encoded byte length of a Type 2 Tag NDEF TLV (`0x03 <len> <msg> 0xFE`).
///
/// Uses 1-byte length for `ndef_len <= 0xFE` and 3-byte length (`0xFF <hi> <lo>`) for
/// `0xFF..=0xFFFE`.
///
/// # Errors
/// Returns [`CoreError::InvalidParameter`] if `ndef_len > 0xFFFE`.
pub const fn ndef_tlv_encoded_len(ndef_len: usize) -> Result<usize, CoreError> {
    if ndef_len <= 0xFE {
        Ok(2 + ndef_len + 1)
    } else if ndef_len <= 0xFFFE {
        Ok(4 + ndef_len + 1)
    } else {
        Err(CoreError::InvalidParameter(
            "NDEF message exceeds Type 2 Tag TLV maximum length (65534 bytes)",
        ))
    }
}

/// Encodes `ndef_message` as a Type 2 Tag NDEF Message TLV (`0x03`) followed by a
/// Terminator TLV (`0xFE`) into `out`, returning the number of bytes written.
///
/// # Errors
/// Returns [`CoreError::InvalidParameter`] if `ndef_message.len() > 0xFFFE`, or
/// [`CoreError::BufferTooSmall`] if `out` is smaller than [`ndef_tlv_encoded_len`].
pub fn encode_ndef_tlv_into(ndef_message: &[u8], out: &mut [u8]) -> Result<usize, CoreError> {
    let needed = ndef_tlv_encoded_len(ndef_message.len())?;
    if out.len() < needed {
        return Err(CoreError::BufferTooSmall {
            needed,
            available: out.len(),
        });
    }
    let mut pos = 0;
    out[pos] = TLV_NDEF_MESSAGE;
    pos += 1;
    if ndef_message.len() <= 0xFE {
        out[pos] = ndef_message.len() as u8;
        pos += 1;
    } else {
        let len_be = (ndef_message.len() as u16).to_be_bytes();
        out[pos] = 0xFF;
        out[pos + 1] = len_be[0];
        out[pos + 2] = len_be[1];
        pos += 3;
    }
    out[pos..pos + ndef_message.len()].copy_from_slice(ndef_message);
    pos += ndef_message.len();
    out[pos] = TLV_TERMINATOR;
    pos += 1;
    Ok(pos)
}

/// Extracts the first NDEF Message TLV (`0x03`) payload slice from raw Type 2 Tag user memory.
///
/// Skips NULL TLVs (`0x00`) and other non-NDEF TLVs, stopping at the Terminator TLV (`0xFE`).
///
/// # Errors
/// Returns [`CoreError::InvalidFrameLength`] on truncated TLV length/value or
/// [`CoreError::InvalidParameter`] if no NDEF Message TLV is present.
pub fn decode_ndef_tlv(user_memory: &[u8]) -> Result<&[u8], CoreError> {
    let mut pos = 0;
    while pos < user_memory.len() {
        let tag = user_memory[pos];
        pos += 1;
        if tag == TLV_NULL {
            continue;
        }
        if tag == TLV_TERMINATOR {
            break;
        }
        if pos >= user_memory.len() {
            return Err(CoreError::InvalidFrameLength {
                expected: pos + 1,
                actual: user_memory.len(),
            });
        }
        let len_first = user_memory[pos];
        pos += 1;
        let value_len = if len_first == 0xFF {
            if pos + 2 > user_memory.len() {
                return Err(CoreError::InvalidFrameLength {
                    expected: pos + 2,
                    actual: user_memory.len(),
                });
            }
            let len = u16::from_be_bytes([user_memory[pos], user_memory[pos + 1]]) as usize;
            pos += 2;
            len
        } else {
            usize::from(len_first)
        };
        let end = pos
            .checked_add(value_len)
            .ok_or(CoreError::InvalidFrameLength {
                expected: usize::MAX,
                actual: user_memory.len(),
            })?;
        if end > user_memory.len() {
            return Err(CoreError::InvalidFrameLength {
                expected: end,
                actual: user_memory.len(),
            });
        }
        if tag == TLV_NDEF_MESSAGE {
            return Ok(&user_memory[pos..end]);
        }
        pos = end;
    }
    Err(CoreError::InvalidParameter(
        "no NDEF Message TLV (0x03) found in user memory",
    ))
}

/// Returns the byte at `index` of the framed NDEF TLV (`0x03 <len> <msg> 0xFE`),
/// or `0x00` for trailing page-alignment padding.
fn ndef_tlv_stream_byte(ndef_message: &[u8], index: usize) -> u8 {
    let (header_len, header_bytes): (usize, [u8; 4]) = if ndef_message.len() <= 0xFE {
        (2, [TLV_NDEF_MESSAGE, ndef_message.len() as u8, 0, 0])
    } else {
        let [hi, lo] = (ndef_message.len() as u16).to_be_bytes();
        (4, [TLV_NDEF_MESSAGE, 0xFF, hi, lo])
    };
    if index < header_len {
        header_bytes[index]
    } else if index < header_len + ndef_message.len() {
        ndef_message[index - header_len]
    } else if index == header_len + ndef_message.len() {
        TLV_TERMINATOR
    } else {
        0x00
    }
}

/// Builds the `FF CA 00 00 00` (Get UID) command APDU.
pub const fn apdu_get_uid() -> CommandApdu<'static> {
    CommandApdu::new(CLA_PCSC_PSEUDO, INS_GET_DATA, 0x00, 0x00).with_le(0)
}

/// Builds the `FF CA 01 00 00` (Get ATS) command APDU.
pub const fn apdu_get_ats() -> CommandApdu<'static> {
    CommandApdu::new(CLA_PCSC_PSEUDO, INS_GET_DATA, 0x01, 0x00).with_le(0)
}

/// Builds the `FF B0 <MSB> <LSB> <Len>` (Read Binary Blocks) command APDU.
pub const fn apdu_read_binary(block: u16, len: u8) -> CommandApdu<'static> {
    let [msb, lsb] = block.to_be_bytes();
    CommandApdu::new(CLA_PCSC_PSEUDO, INS_READ_BINARY_BLOCKS, msb, lsb).with_le(len as usize)
}

/// Builds the `FF D6 <MSB> <LSB> <Len> <Data...>` (Update Binary Blocks) command APDU.
pub const fn apdu_update_binary(block: u16, data: &[u8]) -> CommandApdu<'_> {
    let [msb, lsb] = block.to_be_bytes();
    CommandApdu::new(CLA_PCSC_PSEUDO, INS_UPDATE_BINARY_BLOCKS, msb, lsb).with_data(data)
}

/// Builds the `FF 82 00 <key_slot> 06 <key>` (Load Authentication Keys) command APDU.
pub const fn apdu_load_key(key_slot: u8, key: &[u8; 6]) -> CommandApdu<'_> {
    CommandApdu::new(CLA_PCSC_PSEUDO, INS_LOAD_KEY, 0x00, key_slot).with_data(key)
}

/// Builds the 5-byte data payload for `FF 86 00 00 05` (General Authenticate).
pub const fn build_general_authenticate_data(
    block: u8,
    key_type: MifareKeyType,
    key_slot: u8,
) -> [u8; 5] {
    [0x01, 0x00, block, key_type as u8, key_slot]
}

// ============================================================================
// Zero-allocation (#![no_std], no-alloc) Type A memory card handle
// ============================================================================

/// Zero-allocation Type A memory tag handle (NTAG213/215/216, MIFARE Ultralight / Classic)
/// usable in `#![no_std]` without `alloc`.
#[derive(Debug)]
pub struct RawTypeAMemoryCard<'a, T> {
    transport: T,
    tx_buf: &'a mut [u8],
    rx_buf: &'a mut [u8],
}

impl<'a, T> RawTypeAMemoryCard<'a, T> {
    /// Creates a new zero-allocation Type A memory tag handle using caller-provided buffers.
    pub fn new(transport: T, tx_buf: &'a mut [u8], rx_buf: &'a mut [u8]) -> Self {
        Self {
            transport,
            tx_buf,
            rx_buf,
        }
    }

    /// Borrows the underlying transport.
    pub fn transport(&self) -> &T {
        &self.transport
    }

    /// Mutably borrows the underlying transport.
    pub fn transport_mut(&mut self) -> &mut T {
        &mut self.transport
    }

    /// Consumes the handle and returns the underlying transport.
    pub fn into_inner(self) -> T {
        self.transport
    }
}

impl<T: RawApduTransport> RawTypeAMemoryCard<'_, T> {
    fn exec_into(
        &mut self,
        cmd: &CommandApdu<'_>,
        out: &mut [u8],
    ) -> Result<usize, ApduError<T::Error>> {
        let tx_len = cmd.encode(self.tx_buf)?;
        let rx_len = self
            .transport
            .transmit_apdu_raw(&self.tx_buf[..tx_len], self.rx_buf)
            .map_err(ApduError::Transport)?;
        if rx_len > self.rx_buf.len() {
            return Err(CoreError::BufferTooSmall {
                needed: rx_len,
                available: self.rx_buf.len(),
            }
            .into());
        }
        let parsed = ResponseApduRef::parse(&self.rx_buf[..rx_len])?;
        let data = parsed.into_result()?;
        if data.len() > out.len() {
            return Err(CoreError::BufferTooSmall {
                needed: data.len(),
                available: out.len(),
            }
            .into());
        }
        out[..data.len()].copy_from_slice(data);
        Ok(data.len())
    }

    /// Reads the card UID (`FF CA 00 00 00`) into `out`.
    ///
    /// # Errors
    /// Returns [`ApduError`] on buffer-size, status-word, or transport failure.
    pub fn uid_into(&mut self, out: &mut [u8]) -> Result<usize, ApduError<T::Error>> {
        self.exec_into(&apdu_get_uid(), out)
    }

    /// Reads the card ATS / historical bytes (`FF CA 01 00 00`) into `out`.
    ///
    /// # Errors
    /// Returns [`ApduError`] on buffer-size, status-word, or transport failure.
    pub fn ats_into(&mut self, out: &mut [u8]) -> Result<usize, ApduError<T::Error>> {
        self.exec_into(&apdu_get_ats(), out)
    }

    /// Reads Type 2 Tag pages starting at `start_page` into `out` (`FF B0`).
    ///
    /// Reads in chunks aligned to 4-byte pages (up to 16 bytes per APDU for broad reader
    /// compatibility). Returns the number of bytes read.
    ///
    /// # Errors
    /// Returns [`CoreError::InvalidParameter`] if `out.len()` is not a multiple of 4 when
    /// spanning multiple chunks, or [`ApduError`] on status-word / transport / buffer error.
    pub fn read_pages_into(
        &mut self,
        start_page: u16,
        out: &mut [u8],
    ) -> Result<usize, ApduError<T::Error>> {
        if out.is_empty() {
            return Ok(0);
        }
        if out.len() <= 16 {
            return self.exec_into(&apdu_read_binary(start_page, out.len() as u8), out);
        }
        let mut total = 0usize;
        let mut page = start_page;
        while total < out.len() {
            let remaining = out.len() - total;
            let chunk = remaining.min(16);
            let n = self.exec_into(
                &apdu_read_binary(page, chunk as u8),
                &mut out[total..total + chunk],
            )?;
            total += n;
            if n < chunk {
                break;
            }
            let pages_advanced = (n / TYPE2_PAGE_SIZE) as u16;
            page = page
                .checked_add(pages_advanced)
                .ok_or(CoreError::InvalidParameter("Type A page address overflow"))?;
        }
        Ok(total)
    }

    /// Writes `data` (1..=255 bytes; typically 4 bytes for NTAG/Ultralight) to `page` (`FF D6`).
    ///
    /// # Errors
    /// Returns [`CoreError::InvalidParameter`] if `data` is empty or exceeds 255 bytes,
    /// or [`ApduError`] on card/buffer/transport failure.
    pub fn write_page(&mut self, page: u16, data: &[u8]) -> Result<(), ApduError<T::Error>> {
        if data.is_empty() || data.len() > 255 {
            return Err(
                CoreError::InvalidParameter("write_page data must be 1..=255 bytes").into(),
            );
        }
        let _ = self.exec_into(&apdu_update_binary(page, data), &mut [])?;
        Ok(())
    }

    /// Loads a 6-byte MIFARE authentication key into a volatile reader slot (`FF 82`).
    ///
    /// # Errors
    /// Returns [`ApduError`] on buffer-size, status-word, or transport failure.
    pub fn load_key(&mut self, key_slot: u8, key: &[u8; 6]) -> Result<(), ApduError<T::Error>> {
        let _ = self.exec_into(&apdu_load_key(key_slot, key), &mut [])?;
        Ok(())
    }

    /// Authenticates `block` using a previously loaded key slot (`FF 86`).
    ///
    /// # Errors
    /// Returns [`ApduError`] on authentication, buffer-size, or transport failure.
    pub fn authenticate(
        &mut self,
        block: u8,
        key_type: MifareKeyType,
        key_slot: u8,
    ) -> Result<(), ApduError<T::Error>> {
        let data = build_general_authenticate_data(block, key_type, key_slot);
        let cmd = CommandApdu::new(CLA_PCSC_PSEUDO, INS_GENERAL_AUTHENTICATE, 0x00, 0x00)
            .with_data(&data);
        let _ = self.exec_into(&cmd, &mut [])?;
        Ok(())
    }

    /// Reads and parses the 4-byte NTAG21x / Type 2 Tag Capability Container from Page 3.
    ///
    /// # Errors
    /// Returns [`ApduError`] if Page 3 cannot be read or contains an invalid Capability Container.
    pub fn read_cc(&mut self) -> Result<NtagCapabilityContainer, ApduError<T::Error>> {
        let mut cc = [0u8; 4];
        let n = self.read_pages_into(TYPE2_CC_PAGE, &mut cc)?;
        if n < 4 {
            return Err(CoreError::InvalidFrameLength {
                expected: 4,
                actual: n,
            }
            .into());
        }
        Ok(NtagCapabilityContainer::parse(cc)?)
    }

    /// Writes `ndef_message` as a Type 2 Tag NDEF Message TLV (`0x03`) + Terminator TLV (`0xFE`)
    /// starting at Page 4, after verifying Capability Container write permissions and capacity.
    ///
    /// Performs zero heap allocations by streaming 4-byte pages directly.
    ///
    /// # Errors
    /// - [`CoreError::InvalidParameter`] if the Capability Container is invalid or write-protected
    ///   (read-only), or if `ndef_message` exceeds the Type 2 Tag TLV length limit.
    /// - [`CoreError::BufferTooSmall`] if the framed TLV exceeds the tag's user memory capacity.
    /// - [`ApduError`] on card or transport failure.
    pub fn write_ndef(&mut self, ndef_message: &[u8]) -> Result<(), ApduError<T::Error>> {
        let cc = self.read_cc()?;
        if !cc.is_writable() {
            return Err(CoreError::InvalidParameter(
                "tag Capability Container is write-protected (read-only)",
            )
            .into());
        }
        let encoded_len = ndef_tlv_encoded_len(ndef_message.len())?;
        if encoded_len > cc.user_memory_bytes {
            return Err(CoreError::BufferTooSmall {
                needed: encoded_len,
                available: cc.user_memory_bytes,
            }
            .into());
        }
        let page_count = encoded_len.div_ceil(TYPE2_PAGE_SIZE);
        for p in 0..page_count {
            let base = p * TYPE2_PAGE_SIZE;
            let page_data = [
                ndef_tlv_stream_byte(ndef_message, base),
                ndef_tlv_stream_byte(ndef_message, base + 1),
                ndef_tlv_stream_byte(ndef_message, base + 2),
                ndef_tlv_stream_byte(ndef_message, base + 3),
            ];
            let page_num = TYPE2_USER_MEMORY_START_PAGE + (p as u16);
            self.write_page(page_num, &page_data)?;
        }
        Ok(())
    }

    /// Reads the first NDEF Message TLV (`0x03`) payload from user memory into `out` without
    /// heap allocation.
    ///
    /// Returns the number of NDEF message bytes written into `out`.
    ///
    /// # Errors
    /// - [`CoreError::BufferTooSmall`] if `out` cannot hold the NDEF message payload.
    /// - [`CoreError::InvalidParameter`] if no NDEF Message TLV is found.
    /// - [`CoreError::InvalidFrameLength`] if the TLV is truncated past the tag's user memory.
    /// - [`ApduError`] on card or transport failure.
    pub fn read_ndef_into(&mut self, out: &mut [u8]) -> Result<usize, ApduError<T::Error>> {
        let cc = self.read_cc()?;
        let max_bytes = cc.user_memory_bytes;

        let mut cached_page: Option<u16> = None;
        let mut page_buf = [0u8; TYPE2_PAGE_SIZE];

        let mut read_user_byte =
            |card: &mut Self, offset: usize| -> Result<u8, ApduError<T::Error>> {
                if offset >= max_bytes {
                    return Err(CoreError::InvalidFrameLength {
                        expected: offset + 1,
                        actual: max_bytes,
                    }
                    .into());
                }
                let target_page = TYPE2_USER_MEMORY_START_PAGE + (offset / TYPE2_PAGE_SIZE) as u16;
                if cached_page != Some(target_page) {
                    let n = card.read_pages_into(target_page, &mut page_buf)?;
                    if n < TYPE2_PAGE_SIZE {
                        return Err(CoreError::InvalidFrameLength {
                            expected: TYPE2_PAGE_SIZE,
                            actual: n,
                        }
                        .into());
                    }
                    cached_page = Some(target_page);
                }
                Ok(page_buf[offset % TYPE2_PAGE_SIZE])
            };

        let mut pos = 0usize;
        while pos < max_bytes {
            let tag = read_user_byte(self, pos)?;
            pos += 1;
            if tag == TLV_NULL {
                continue;
            }
            if tag == TLV_TERMINATOR {
                break;
            }
            let len_first = read_user_byte(self, pos)?;
            pos += 1;
            let value_len = if len_first == 0xFF {
                let hi = read_user_byte(self, pos)?;
                let lo = read_user_byte(self, pos + 1)?;
                pos += 2;
                u16::from_be_bytes([hi, lo]) as usize
            } else {
                usize::from(len_first)
            };
            let end = pos
                .checked_add(value_len)
                .ok_or(CoreError::InvalidFrameLength {
                    expected: usize::MAX,
                    actual: max_bytes,
                })?;
            if end > max_bytes {
                return Err(CoreError::InvalidFrameLength {
                    expected: end,
                    actual: max_bytes,
                }
                .into());
            }
            if tag == TLV_NDEF_MESSAGE {
                if value_len > out.len() {
                    return Err(CoreError::BufferTooSmall {
                        needed: value_len,
                        available: out.len(),
                    }
                    .into());
                }
                for (i, dst) in out.iter_mut().take(value_len).enumerate() {
                    *dst = read_user_byte(self, pos + i)?;
                }
                return Ok(value_len);
            }
            pos = end;
        }
        Err(CoreError::InvalidParameter("no NDEF Message TLV (0x03) found in user memory").into())
    }
}

// ============================================================================
// Owned (alloc) Type A memory card handle
// ============================================================================

/// Type A memory tag handle (NTAG213/215/216, MIFARE Ultralight / Classic).
#[cfg(feature = "alloc")]
#[derive(Debug)]
pub struct TypeAMemoryCard<T> {
    transport: T,
}

#[cfg(feature = "alloc")]
impl<T> TypeAMemoryCard<T> {
    /// Wraps an APDU transport in a [`TypeAMemoryCard`].
    pub const fn new(transport: T) -> Self {
        Self { transport }
    }

    /// Borrows the underlying transport.
    pub fn transport(&self) -> &T {
        &self.transport
    }

    /// Mutably borrows the underlying transport.
    pub fn transport_mut(&mut self) -> &mut T {
        &mut self.transport
    }

    /// Consumes the handle and returns the underlying transport.
    pub fn into_inner(self) -> T {
        self.transport
    }
}

#[cfg(feature = "alloc")]
impl<T: ApduTransport> TypeAMemoryCard<T> {
    fn exec(&mut self, cmd: &CommandApdu<'_>) -> Result<Vec<u8>, ApduError<T::Error>> {
        let raw_rsp = self
            .transport
            .transmit_apdu(&cmd.to_vec()?)
            .map_err(ApduError::Transport)?;
        let parsed = ResponseApduRef::parse(&raw_rsp)?;
        Ok(parsed.into_result()?.to_vec())
    }

    /// Reads the card UID (`FF CA 00 00 00`).
    ///
    /// # Errors
    /// Returns [`ApduError`] on status-word or transport failure.
    pub fn uid(&mut self) -> Result<Vec<u8>, ApduError<T::Error>> {
        self.exec(&apdu_get_uid())
    }

    /// Reads the card ATS / historical bytes (`FF CA 01 00 00`).
    ///
    /// # Errors
    /// Returns [`ApduError`] on status-word or transport failure.
    pub fn ats(&mut self) -> Result<Vec<u8>, ApduError<T::Error>> {
        self.exec(&apdu_get_ats())
    }

    /// Reads `len` bytes starting at `block` / page number (`FF B0`).
    ///
    /// # Errors
    /// Returns [`ApduError`] on status-word or transport failure.
    pub fn read_blocks(&mut self, block: u16, len: u8) -> Result<Vec<u8>, ApduError<T::Error>> {
        self.exec(&apdu_read_binary(block, len))
    }

    /// Writes `data` (1..=255 bytes) to `block` / page number (`FF D6`).
    ///
    /// # Errors
    /// Returns [`CoreError::InvalidParameter`] if `data` is empty or exceeds 255 bytes,
    /// or [`ApduError`] on card/transport failure.
    pub fn write_block(&mut self, block: u16, data: &[u8]) -> Result<(), ApduError<T::Error>> {
        if data.is_empty() || data.len() > 255 {
            return Err(
                CoreError::InvalidParameter("write_block data must be 1..=255 bytes").into(),
            );
        }
        self.exec(&apdu_update_binary(block, data))?;
        Ok(())
    }

    /// Loads a 6-byte MIFARE authentication key into a volatile reader slot (`FF 82`).
    ///
    /// # Errors
    /// Returns [`ApduError`] on status-word or transport failure.
    pub fn load_key(&mut self, key_slot: u8, key: &[u8; 6]) -> Result<(), ApduError<T::Error>> {
        self.exec(&apdu_load_key(key_slot, key))?;
        Ok(())
    }

    /// Authenticates `block` using a previously loaded key slot (`FF 86`).
    ///
    /// # Errors
    /// Returns [`ApduError`] on authentication or transport failure.
    pub fn authenticate(
        &mut self,
        block: u8,
        key_type: MifareKeyType,
        key_slot: u8,
    ) -> Result<(), ApduError<T::Error>> {
        let data = build_general_authenticate_data(block, key_type, key_slot);
        let cmd = CommandApdu::new(CLA_PCSC_PSEUDO, INS_GENERAL_AUTHENTICATE, 0x00, 0x00)
            .with_data(&data);
        self.exec(&cmd)?;
        Ok(())
    }

    /// Reads and parses the 4-byte NTAG21x / Type 2 Tag Capability Container from Page 3.
    ///
    /// # Errors
    /// Returns [`ApduError`] if Page 3 cannot be read or contains an invalid Capability Container.
    pub fn read_cc(&mut self) -> Result<NtagCapabilityContainer, ApduError<T::Error>> {
        let bytes = self.read_blocks(TYPE2_CC_PAGE, 4)?;
        if bytes.len() < 4 {
            return Err(CoreError::InvalidFrameLength {
                expected: 4,
                actual: bytes.len(),
            }
            .into());
        }
        Ok(NtagCapabilityContainer::parse([
            bytes[0], bytes[1], bytes[2], bytes[3],
        ])?)
    }

    /// Reads the first NDEF Message TLV (`0x03`) payload from user memory.
    ///
    /// # Errors
    /// Returns [`ApduError`] if CC/user memory cannot be read or no valid NDEF TLV is found.
    pub fn read_ndef(&mut self) -> Result<Vec<u8>, ApduError<T::Error>> {
        let cc = self.read_cc()?;
        let mut user_mem = Vec::with_capacity(cc.user_memory_bytes);
        let mut page = TYPE2_USER_MEMORY_START_PAGE;
        while user_mem.len() < cc.user_memory_bytes {
            let remaining = cc.user_memory_bytes - user_mem.len();
            let chunk = remaining.min(16) as u8;
            let part = self.read_blocks(page, chunk)?;
            if part.is_empty() {
                break;
            }
            user_mem.extend_from_slice(&part);
            if part.len() < usize::from(chunk) {
                break;
            }
            page = page
                .checked_add((part.len() / TYPE2_PAGE_SIZE) as u16)
                .ok_or(CoreError::InvalidParameter("Type A page address overflow"))?;
        }
        Ok(decode_ndef_tlv(&user_mem)?.to_vec())
    }

    /// Writes `ndef_message` as a Type 2 Tag NDEF Message TLV (`0x03`) + Terminator TLV (`0xFE`)
    /// starting at Page 4, after verifying Capability Container write permissions and capacity.
    ///
    /// # Errors
    /// - [`CoreError::InvalidParameter`] if the Capability Container is invalid or write-protected
    ///   (read-only), or if `ndef_message` exceeds the Type 2 Tag TLV length limit.
    /// - [`CoreError::BufferTooSmall`] if the framed TLV exceeds the tag's user memory capacity.
    /// - [`ApduError`] on card or transport failure.
    pub fn write_ndef(&mut self, ndef_message: &[u8]) -> Result<(), ApduError<T::Error>> {
        let cc = self.read_cc()?;
        if !cc.is_writable() {
            return Err(CoreError::InvalidParameter(
                "tag Capability Container is write-protected (read-only)",
            )
            .into());
        }
        let encoded_len = ndef_tlv_encoded_len(ndef_message.len())?;
        if encoded_len > cc.user_memory_bytes {
            return Err(CoreError::BufferTooSmall {
                needed: encoded_len,
                available: cc.user_memory_bytes,
            }
            .into());
        }
        let padded_len = encoded_len.div_ceil(TYPE2_PAGE_SIZE) * TYPE2_PAGE_SIZE;
        let mut buf = vec![0u8; padded_len];
        encode_ndef_tlv_into(ndef_message, &mut buf)?;
        for (i, chunk) in buf.chunks_exact(TYPE2_PAGE_SIZE).enumerate() {
            let page_num = TYPE2_USER_MEMORY_START_PAGE + (i as u16);
            self.write_block(page_num, chunk)?;
        }
        Ok(())
    }

    /// Reads an NFC Forum Type 1 Tag (Topaz / Jewel) NDEF message via PC/SC Part 3 `READ BINARY`.
    ///
    /// Parses the 4-byte Type 1 Capability Container at byte offset 8 (block 2: `[0xE1, ver, tms, rwa]`)
    /// and extracts the first NDEF Message TLV (`0x03`) starting at byte offset 12 (block 3).
    ///
    /// # Errors
    /// Returns [`ApduError`] if the CC magic byte is not `0xE1`, reading fails, or no NDEF TLV is found.
    pub fn read_type1_ndef(&mut self) -> Result<Vec<u8>, ApduError<T::Error>> {
        let cc = self.read_blocks(2, 4)?;
        if cc.len() < 4 || cc[0] != NDEF_MAGIC_NUMBER {
            return Err(CoreError::InvalidParameter(
                "invalid Type 1 Capability Container magic byte (expected 0xE1)",
            )
            .into());
        }
        let max_bytes = (usize::from(cc[2]).saturating_add(1) * 8).min(512);
        let mut user_mem = Vec::with_capacity(max_bytes);
        let mut page = 3u16;
        while user_mem.len() < max_bytes {
            let part = self.read_blocks(page, TYPE2_PAGE_SIZE as u8)?;
            if part.is_empty() {
                break;
            }
            user_mem.extend_from_slice(&part);
            if let Ok(ndef) = decode_ndef_tlv(&user_mem) {
                return Ok(ndef.to_vec());
            }
            page = page
                .checked_add(1)
                .ok_or(CoreError::InvalidParameter("Type 1 block address overflow"))?;
        }
        Ok(decode_ndef_tlv(&user_mem)?.to_vec())
    }
}

#[cfg(all(test, feature = "alloc"))]
mod type1_tests {
    use super::*;

    struct MockTopazTag {
        mem: Vec<u8>,
    }

    impl ApduTransport for MockTopazTag {
        type Error = &'static str;

        fn transmit_apdu(&mut self, apdu: &[u8]) -> Result<Vec<u8>, Self::Error> {
            if apdu.len() >= 5 && apdu[0] == 0xFF && apdu[1] == 0xB0 {
                let page = usize::from(u16::from_be_bytes([apdu[2], apdu[3]]));
                let le = usize::from(apdu[4]);
                let start = page * 4;
                if start + le <= self.mem.len() {
                    let mut rsp = self.mem[start..start + le].to_vec();
                    rsp.extend_from_slice(&[0x90, 0x00]);
                    return Ok(rsp);
                }
            }
            Ok(vec![0x6B, 0x00])
        }
    }

    #[test]
    fn reads_type1_topaz_ndef_tlv() {
        let mut mem = vec![0u8; 64];
        // Block 2 (bytes 8..12): Type 1 CC (E1, v1.0, TMS=0x0E -> 120B, R/W=0x00)
        mem[8..12].copy_from_slice(&[0xE1, 0x10, 0x0E, 0x00]);
        let payload = b"\xD1\x01\x0B\x55\x04nfctap.dev";
        let n = encode_ndef_tlv_into(payload, &mut mem[12..]).unwrap();
        assert!(n > payload.len());

        let mut card = TypeAMemoryCard::new(MockTopazTag { mem });
        let decoded = card.read_type1_ndef().unwrap();
        assert_eq!(decoded, payload);
    }
}
