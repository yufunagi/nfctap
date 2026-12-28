//! PC/SC Part 3 pseudo-APDU operations for NFC Forum Type 5 (ISO/IEC 15693) tags
//! such as NXP ICODE SLI/SLIX, ST25TV, and TI Tag-it.
//!
//! Automatically detects and adapts to reader P1/P2 addressing dialects:
//! - **Sony RC-S300 / PC/SC ISO 15693 spec**: `P1 = block_lo`, `P2 = block_hi` (`FF B0 <blk> 00 <len>`)
//! - **Legacy / ACS readers**: `P1 = block_hi`, `P2 = block_lo` (`FF B0 00 <blk> <len>`)

#[cfg(feature = "alloc")]
use alloc::vec::Vec;

use crate::error::CoreError;
use crate::iso7816::{ApduError, CommandApdu, RawApduTransport, ResponseApduRef};
use crate::type_a::{
    CLA_PCSC_PSEUDO, INS_READ_BINARY_BLOCKS, INS_UPDATE_BINARY_BLOCKS, TLV_NDEF_MESSAGE, TLV_NULL,
    TLV_TERMINATOR, apdu_get_uid, ndef_tlv_encoded_len,
};

#[cfg(feature = "alloc")]
use crate::iso7816::ApduTransport;

/// Default block size in bytes for ISO/IEC 15693 / NFC Forum Type 5 tags.
pub const TYPE5_DEFAULT_BLOCK_SIZE: usize = 4;

/// Magic number for 1-byte block addressing Type 5 Capability Container (`0xE1`).
pub const TYPE5_CC_MAGIC_1BYTE: u8 = 0xE1;
/// Magic number for 2-byte extended addressing Type 5 Capability Container (`0xE2`).
pub const TYPE5_CC_MAGIC_2BYTE: u8 = 0xE2;

/// PC/SC Part 3 `READ BINARY` (`FF B0`) / `UPDATE BINARY` (`FF D6`) P1/P2 block-number byte order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Type5BlockOrder {
    /// `P1 = block_lo`, `P2 = block_hi` (e.g. Sony RC-S300: `FF B0 01 00 04` for block 1).
    P1BlockP2Zero,
    /// `P1 = block_hi`, `P2 = block_lo` (e.g. some ACS readers: `FF B0 00 01 04` for block 1).
    P1ZeroP2Block,
}

impl Type5BlockOrder {
    /// Splits a 16-bit block index into `(P1, P2)` according to this reader dialect.
    pub const fn encode_p1_p2(self, block: u16) -> (u8, u8) {
        match self {
            Self::P1BlockP2Zero => ((block & 0xFF) as u8, (block >> 8) as u8),
            Self::P1ZeroP2Block => ((block >> 8) as u8, (block & 0xFF) as u8),
        }
    }
}

/// Parsed NFC Forum Type 5 Tag Capability Container (4-byte standard or 8-byte extended).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Type5CapabilityContainer {
    /// Magic byte (`0xE1` for 1-byte addressing, `0xE2` for 2-byte extended addressing).
    pub magic: u8,
    /// Mapping version and access conditions byte (CC byte 1).
    pub version_access: u8,
    /// Capability Container length in bytes (`4` or `8`).
    pub cc_len: usize,
    /// User memory capacity (NDEF data area) in bytes (`MLEN * 8`).
    pub user_memory_bytes: usize,
    /// Additional feature flags byte (CC byte 3).
    pub feature_flags: u8,
}

impl Type5CapabilityContainer {
    /// Parses a 4-byte or 8-byte Type 5 Capability Container starting at block 0.
    ///
    /// # Errors
    /// Returns [`CoreError::InvalidFrameLength`] if `bytes` is too short (fewer than 4 bytes,
    /// or fewer than 8 bytes when `bytes[2] == 0x00`), or [`CoreError::InvalidParameter`] if
    /// byte 0 is neither `0xE1` nor `0xE2` or `MLEN` is zero.
    pub const fn parse(bytes: &[u8]) -> Result<Self, CoreError> {
        if bytes.len() < 4 {
            return Err(CoreError::InvalidFrameLength {
                expected: 4,
                actual: bytes.len(),
            });
        }
        let magic = bytes[0];
        if magic != TYPE5_CC_MAGIC_1BYTE && magic != TYPE5_CC_MAGIC_2BYTE {
            return Err(CoreError::InvalidParameter(
                "invalid Type 5 Capability Container magic byte (expected 0xE1 or 0xE2)",
            ));
        }
        let version_access = bytes[1];
        let mlen_byte = bytes[2];
        let feature_flags = bytes[3];

        if mlen_byte != 0x00 {
            Ok(Self {
                magic,
                version_access,
                cc_len: 4,
                user_memory_bytes: (mlen_byte as usize) * 8,
                feature_flags,
            })
        } else {
            if bytes.len() < 8 {
                return Err(CoreError::InvalidFrameLength {
                    expected: 8,
                    actual: bytes.len(),
                });
            }
            let mlen_ext = u16::from_be_bytes([bytes[6], bytes[7]]) as usize;
            if mlen_ext == 0 {
                return Err(CoreError::InvalidParameter(
                    "invalid extended Type 5 Capability Container MLEN (0)",
                ));
            }
            Ok(Self {
                magic,
                version_access,
                cc_len: 8,
                user_memory_bytes: mlen_ext * 8,
                feature_flags,
            })
        }
    }

    /// Returns `true` if the tag uses 2-byte extended block addressing (`magic == 0xE2`).
    pub const fn extended_addressing(&self) -> bool {
        self.magic == TYPE5_CC_MAGIC_2BYTE
    }

    /// Returns the NDEF mapping version nibble (upper 4 bits of CC byte 1).
    pub const fn mapping_version(&self) -> u8 {
        self.version_access >> 4
    }

    /// Returns `true` if read access is granted without security (`(byte1 >> 2) & 0x03 == 0`).
    pub const fn is_readable(&self) -> bool {
        ((self.version_access >> 2) & 0x03) == 0x00
    }

    /// Returns `true` if write access is granted without security (`byte1 & 0x03 == 0`).
    pub const fn is_writable(&self) -> bool {
        (self.version_access & 0x03) == 0x00
    }

    /// Returns `true` if the tag advertises Read Multiple Blocks support (CC byte 3 bit 0).
    pub const fn supports_multi_block_read(&self) -> bool {
        (self.feature_flags & 0x01) != 0
    }
}

/// Builds a PC/SC Part 3 `READ BINARY` (`FF B0`) APDU for an ISO/IEC 15693 block.
pub const fn apdu_type5_read_block(
    block: u16,
    len: u8,
    order: Type5BlockOrder,
) -> CommandApdu<'static> {
    let (p1, p2) = order.encode_p1_p2(block);
    CommandApdu::new(CLA_PCSC_PSEUDO, INS_READ_BINARY_BLOCKS, p1, p2).with_le(len as usize)
}

/// Builds a PC/SC Part 3 `UPDATE BINARY` (`FF D6`) APDU for an ISO/IEC 15693 block.
pub const fn apdu_type5_update_block(
    block: u16,
    data: &[u8],
    order: Type5BlockOrder,
) -> CommandApdu<'_> {
    let (p1, p2) = order.encode_p1_p2(block);
    CommandApdu::new(CLA_PCSC_PSEUDO, INS_UPDATE_BINARY_BLOCKS, p1, p2).with_data(data)
}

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

// ============================================================================
// Zero-allocation (#![no_std], no-alloc) Type 5 card handle
// ============================================================================

/// Zero-allocation NFC Forum Type 5 (ISO/IEC 15693) tag handle usable in `#![no_std]`
/// without `alloc`.
///
/// Automatically detects whether the attached PC/SC reader expects `P1=block, P2=00`
/// (Sony RC-S300) or `P1=00, P2=block` (legacy/ACS) on the first non-zero block access.
#[derive(Debug)]
pub struct RawType5Card<'a, T> {
    transport: T,
    tx_buf: &'a mut [u8],
    rx_buf: &'a mut [u8],
    block_order: Option<Type5BlockOrder>,
}

impl<'a, T> RawType5Card<'a, T> {
    /// Creates a new zero-allocation Type 5 tag handle using caller-provided buffers.
    pub fn new(transport: T, tx_buf: &'a mut [u8], rx_buf: &'a mut [u8]) -> Self {
        Self {
            transport,
            tx_buf,
            rx_buf,
            block_order: None,
        }
    }

    /// Pins a specific P1/P2 block-addressing order instead of auto-detecting.
    pub fn with_block_order(mut self, order: Type5BlockOrder) -> Self {
        self.block_order = Some(order);
        self
    }

    /// Returns the detected or configured [`Type5BlockOrder`], if known yet.
    pub const fn active_block_order(&self) -> Option<Type5BlockOrder> {
        self.block_order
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

impl<T: RawApduTransport> RawType5Card<'_, T> {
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

    /// Reads the 8-byte ISO/IEC 15693 UID (`FF CA 00 00 00`) into `out`.
    ///
    /// # Errors
    /// Returns [`ApduError`] on buffer-size, status-word, or transport failure.
    pub fn uid_into(&mut self, out: &mut [u8]) -> Result<usize, ApduError<T::Error>> {
        self.exec_into(&apdu_get_uid(), out)
    }

    /// Reads a single block into `out`, auto-detecting the reader's P1/P2 block-number dialect
    /// on the first non-zero block.
    ///
    /// # Errors
    /// Returns [`CoreError::InvalidParameter`] if `out` is empty or exceeds 255 bytes,
    /// or [`ApduError`] on status-word / buffer / transport failure.
    pub fn read_block_into(
        &mut self,
        block: u16,
        out: &mut [u8],
    ) -> Result<usize, ApduError<T::Error>> {
        if out.is_empty() || out.len() > 255 {
            return Err(CoreError::InvalidParameter(
                "read_block_into buffer must be 1..=255 bytes",
            )
            .into());
        }
        let len = out.len() as u8;
        if let Some(order) = self.block_order {
            return self.exec_into(&apdu_type5_read_block(block, len, order), out);
        }
        if block == 0 {
            return self.exec_into(
                &apdu_type5_read_block(0, len, Type5BlockOrder::P1BlockP2Zero),
                out,
            );
        }
        match self.exec_into(
            &apdu_type5_read_block(block, len, Type5BlockOrder::P1BlockP2Zero),
            out,
        ) {
            Ok(n) => {
                self.block_order = Some(Type5BlockOrder::P1BlockP2Zero);
                Ok(n)
            }
            Err(_) => {
                let n = self.exec_into(
                    &apdu_type5_read_block(block, len, Type5BlockOrder::P1ZeroP2Block),
                    out,
                )?;
                self.block_order = Some(Type5BlockOrder::P1ZeroP2Block);
                Ok(n)
            }
        }
    }

    /// Writes `data` (typically 4 bytes) to `block` (`FF D6`), auto-detecting P1/P2 order if needed.
    ///
    /// # Errors
    /// Returns [`CoreError::InvalidParameter`] if `data` is empty or exceeds 255 bytes,
    /// or [`ApduError`] on card / transport failure.
    pub fn write_block(&mut self, block: u16, data: &[u8]) -> Result<(), ApduError<T::Error>> {
        if data.is_empty() || data.len() > 255 {
            return Err(
                CoreError::InvalidParameter("write_block data must be 1..=255 bytes").into(),
            );
        }
        let order = match self.block_order {
            Some(o) => o,
            None => {
                let mut probe = [0u8; TYPE5_DEFAULT_BLOCK_SIZE];
                let _ = self.read_block_into(1, &mut probe);
                self.block_order.unwrap_or(Type5BlockOrder::P1BlockP2Zero)
            }
        };
        let _ = self.exec_into(&apdu_type5_update_block(block, data, order), &mut [])?;
        Ok(())
    }

    /// Reads and parses the Type 5 Capability Container starting at block 0 (4 or 8 bytes).
    ///
    /// # Errors
    /// Returns [`ApduError`] if block 0 (or block 1 for extended CC) cannot be read or is invalid.
    pub fn read_cc(&mut self) -> Result<Type5CapabilityContainer, ApduError<T::Error>> {
        let mut cc_buf = [0u8; 8];
        let n0 = self.read_block_into(0, &mut cc_buf[..4])?;
        if n0 < 4 {
            return Err(CoreError::InvalidFrameLength {
                expected: 4,
                actual: n0,
            }
            .into());
        }
        if (cc_buf[0] == TYPE5_CC_MAGIC_1BYTE || cc_buf[0] == TYPE5_CC_MAGIC_2BYTE)
            && cc_buf[2] == 0x00
        {
            let n1 = self.read_block_into(1, &mut cc_buf[4..8])?;
            if n1 < 4 {
                return Err(CoreError::InvalidFrameLength {
                    expected: 8,
                    actual: 4 + n1,
                }
                .into());
            }
            Ok(Type5CapabilityContainer::parse(&cc_buf)?)
        } else {
            Ok(Type5CapabilityContainer::parse(&cc_buf[..4])?)
        }
    }

    /// Reads the first NDEF Message TLV (`0x03`) payload into `out` without heap allocation.
    ///
    /// # Errors
    /// - [`CoreError::BufferTooSmall`] if `out` cannot hold the NDEF payload.
    /// - [`CoreError::InvalidParameter`] if no NDEF Message TLV is found.
    /// - [`CoreError::InvalidFrameLength`] if the TLV is truncated past user memory.
    /// - [`ApduError`] on card or transport failure.
    pub fn read_ndef_into(&mut self, out: &mut [u8]) -> Result<usize, ApduError<T::Error>> {
        let cc = self.read_cc()?;
        let max_bytes = cc.user_memory_bytes;
        let start_block = (cc.cc_len / TYPE5_DEFAULT_BLOCK_SIZE) as u16;

        let mut cached_block: Option<u16> = None;
        let mut block_buf = [0u8; TYPE5_DEFAULT_BLOCK_SIZE];

        let mut read_user_byte =
            |card: &mut Self, offset: usize| -> Result<u8, ApduError<T::Error>> {
                if offset >= max_bytes {
                    return Err(CoreError::InvalidFrameLength {
                        expected: offset + 1,
                        actual: max_bytes,
                    }
                    .into());
                }
                let target_blk = start_block + (offset / TYPE5_DEFAULT_BLOCK_SIZE) as u16;
                if cached_block != Some(target_blk) {
                    let n = card.read_block_into(target_blk, &mut block_buf)?;
                    if n < TYPE5_DEFAULT_BLOCK_SIZE {
                        return Err(CoreError::InvalidFrameLength {
                            expected: TYPE5_DEFAULT_BLOCK_SIZE,
                            actual: n,
                        }
                        .into());
                    }
                    cached_block = Some(target_blk);
                }
                Ok(block_buf[offset % TYPE5_DEFAULT_BLOCK_SIZE])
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

    /// Writes `ndef_message` as a Type 5 NDEF Message TLV (`0x03`) + Terminator TLV (`0xFE`)
    /// immediately after the Capability Container, performing zero heap allocations.
    ///
    /// # Errors
    /// - [`CoreError::InvalidParameter`] if the tag is write-protected or `ndef_message` is too large.
    /// - [`CoreError::BufferTooSmall`] if the framed TLV exceeds user memory capacity.
    /// - [`ApduError`] on card or transport failure.
    pub fn write_ndef(&mut self, ndef_message: &[u8]) -> Result<(), ApduError<T::Error>> {
        let cc = self.read_cc()?;
        if !cc.is_writable() {
            return Err(CoreError::InvalidParameter(
                "Type 5 tag Capability Container is write-protected (read-only)",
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
        let start_block = (cc.cc_len / TYPE5_DEFAULT_BLOCK_SIZE) as u16;
        let block_count = encoded_len.div_ceil(TYPE5_DEFAULT_BLOCK_SIZE);
        for b in 0..block_count {
            let base = b * TYPE5_DEFAULT_BLOCK_SIZE;
            let block_data = [
                ndef_tlv_stream_byte(ndef_message, base),
                ndef_tlv_stream_byte(ndef_message, base + 1),
                ndef_tlv_stream_byte(ndef_message, base + 2),
                ndef_tlv_stream_byte(ndef_message, base + 3),
            ];
            self.write_block(start_block + (b as u16), &block_data)?;
        }
        Ok(())
    }
}

// ============================================================================
// Owned (alloc) Type 5 card handle
// ============================================================================

/// Owned NFC Forum Type 5 (ISO/IEC 15693) tag handle (e.g. NXP ICODE SLIX, ST25TV).
///
/// Automatically detects the PC/SC reader's `FF B0` / `FF D6` P1/P2 block-addressing dialect
/// (Sony RC-S300 `P1=block, P2=00` vs legacy `P1=00, P2=block`).
#[cfg(feature = "alloc")]
#[derive(Debug)]
pub struct Type5Card<T> {
    transport: T,
    block_order: Option<Type5BlockOrder>,
}

#[cfg(feature = "alloc")]
impl<T> Type5Card<T> {
    /// Wraps an APDU transport in a [`Type5Card`].
    pub const fn new(transport: T) -> Self {
        Self {
            transport,
            block_order: None,
        }
    }

    /// Pins a specific P1/P2 block-addressing order instead of auto-detecting.
    pub const fn with_block_order(mut self, order: Type5BlockOrder) -> Self {
        self.block_order = Some(order);
        self
    }

    /// Returns the detected or configured [`Type5BlockOrder`], if known yet.
    pub const fn active_block_order(&self) -> Option<Type5BlockOrder> {
        self.block_order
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
impl<T: ApduTransport> Type5Card<T> {
    fn exec(&mut self, cmd: &CommandApdu<'_>) -> Result<Vec<u8>, ApduError<T::Error>> {
        let raw_rsp = self
            .transport
            .transmit_apdu(&cmd.to_vec()?)
            .map_err(ApduError::Transport)?;
        let parsed = ResponseApduRef::parse(&raw_rsp)?;
        Ok(parsed.into_result()?.to_vec())
    }

    /// Reads the 8-byte ISO/IEC 15693 UID (`FF CA 00 00 00`).
    ///
    /// # Errors
    /// Returns [`ApduError`] on status-word or transport failure.
    pub fn uid(&mut self) -> Result<Vec<u8>, ApduError<T::Error>> {
        self.exec(&apdu_get_uid())
    }

    /// Reads `len` bytes from `block` (`FF B0`), auto-detecting the reader's P1/P2 dialect.
    ///
    /// # Errors
    /// Returns [`ApduError`] on status-word or transport failure.
    pub fn read_block(&mut self, block: u16, len: u8) -> Result<Vec<u8>, ApduError<T::Error>> {
        if let Some(order) = self.block_order {
            return self.exec(&apdu_type5_read_block(block, len, order));
        }
        if block == 0 {
            return self.exec(&apdu_type5_read_block(
                0,
                len,
                Type5BlockOrder::P1BlockP2Zero,
            ));
        }
        match self.exec(&apdu_type5_read_block(
            block,
            len,
            Type5BlockOrder::P1BlockP2Zero,
        )) {
            Ok(data) => {
                self.block_order = Some(Type5BlockOrder::P1BlockP2Zero);
                Ok(data)
            }
            Err(_) => {
                let data = self.exec(&apdu_type5_read_block(
                    block,
                    len,
                    Type5BlockOrder::P1ZeroP2Block,
                ))?;
                self.block_order = Some(Type5BlockOrder::P1ZeroP2Block);
                Ok(data)
            }
        }
    }

    /// Writes `data` (1..=255 bytes; typically 4 bytes) to `block` (`FF D6`).
    ///
    /// # Errors
    /// Returns [`CoreError::InvalidParameter`] if `data` is empty or exceeds 255 bytes,
    /// or [`ApduError`] on card or transport failure.
    pub fn write_block(&mut self, block: u16, data: &[u8]) -> Result<(), ApduError<T::Error>> {
        if data.is_empty() || data.len() > 255 {
            return Err(
                CoreError::InvalidParameter("write_block data must be 1..=255 bytes").into(),
            );
        }
        let order = match self.block_order {
            Some(o) => o,
            None => {
                let _ = self.read_block(1, TYPE5_DEFAULT_BLOCK_SIZE as u8);
                self.block_order.unwrap_or(Type5BlockOrder::P1BlockP2Zero)
            }
        };
        self.exec(&apdu_type5_update_block(block, data, order))?;
        Ok(())
    }

    /// Reads and parses the Type 5 Capability Container from block 0 (4 or 8 bytes).
    ///
    /// # Errors
    /// Returns [`ApduError`] if block 0 cannot be read or contains an invalid Capability Container.
    pub fn read_cc(&mut self) -> Result<Type5CapabilityContainer, ApduError<T::Error>> {
        let mut cc_bytes = self.read_block(0, 4)?;
        if cc_bytes.len() < 4 {
            return Err(CoreError::InvalidFrameLength {
                expected: 4,
                actual: cc_bytes.len(),
            }
            .into());
        }
        if (cc_bytes[0] == TYPE5_CC_MAGIC_1BYTE || cc_bytes[0] == TYPE5_CC_MAGIC_2BYTE)
            && cc_bytes[2] == 0x00
        {
            let b1 = self.read_block(1, 4)?;
            cc_bytes.extend_from_slice(&b1);
        }
        Ok(Type5CapabilityContainer::parse(&cc_bytes)?)
    }

    /// Reads the first NDEF Message TLV (`0x03`) payload from user memory.
    ///
    /// Stops reading blocks as soon as the NDEF TLV is complete or a Terminator TLV (`0xFE`)
    /// is encountered.
    ///
    /// # Errors
    /// Returns [`ApduError`] if CC/blocks cannot be read or no valid NDEF TLV is found.
    pub fn read_ndef(&mut self) -> Result<Vec<u8>, ApduError<T::Error>> {
        let cc = self.read_cc()?;
        let start_block = (cc.cc_len / TYPE5_DEFAULT_BLOCK_SIZE) as u16;
        let max_blocks = cc.user_memory_bytes.div_ceil(TYPE5_DEFAULT_BLOCK_SIZE) as u16;
        let mut user_mem = Vec::new();

        for i in 0..max_blocks {
            let blk_data = self.read_block(start_block + i, TYPE5_DEFAULT_BLOCK_SIZE as u8)?;
            if blk_data.is_empty() {
                break;
            }
            user_mem.extend_from_slice(&blk_data);

            // Check if a complete NDEF TLV or Terminator has been read so we stop early
            if let Some(res) = scan_ndef_tlv_progress(&user_mem) {
                return res.map_err(ApduError::Core);
            }
        }
        Err(CoreError::InvalidParameter("no NDEF Message TLV (0x03) found in user memory").into())
    }

    /// Writes `ndef_message` as a Type 5 NDEF Message TLV (`0x03`) + Terminator TLV (`0xFE`)
    /// immediately after the Capability Container, after verifying write permissions and capacity.
    ///
    /// # Errors
    /// - [`CoreError::InvalidParameter`] if the tag is write-protected or `ndef_message` is too large.
    /// - [`CoreError::BufferTooSmall`] if the framed TLV exceeds user memory capacity.
    /// - [`ApduError`] on card or transport failure.
    pub fn write_ndef(&mut self, ndef_message: &[u8]) -> Result<(), ApduError<T::Error>> {
        let cc = self.read_cc()?;
        if !cc.is_writable() {
            return Err(CoreError::InvalidParameter(
                "Type 5 tag Capability Container is write-protected (read-only)",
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
        let start_block = (cc.cc_len / TYPE5_DEFAULT_BLOCK_SIZE) as u16;
        let block_count = encoded_len.div_ceil(TYPE5_DEFAULT_BLOCK_SIZE);
        for b in 0..block_count {
            let base = b * TYPE5_DEFAULT_BLOCK_SIZE;
            let block_data = [
                ndef_tlv_stream_byte(ndef_message, base),
                ndef_tlv_stream_byte(ndef_message, base + 1),
                ndef_tlv_stream_byte(ndef_message, base + 2),
                ndef_tlv_stream_byte(ndef_message, base + 3),
            ];
            self.write_block(start_block + (b as u16), &block_data)?;
        }
        Ok(())
    }
}

/// Scans `buf` for a complete NDEF TLV (`0x03`) or Terminator (`0xFE`).
/// Returns `None` when more bytes are still needed.
#[cfg(feature = "alloc")]
fn scan_ndef_tlv_progress(buf: &[u8]) -> Option<Result<Vec<u8>, CoreError>> {
    let mut pos = 0;
    while pos < buf.len() {
        let tag = buf[pos];
        pos += 1;
        if tag == TLV_NULL {
            continue;
        }
        if tag == TLV_TERMINATOR {
            return Some(Err(CoreError::InvalidParameter(
                "no NDEF Message TLV (0x03) found in user memory",
            )));
        }
        if pos >= buf.len() {
            return None;
        }
        let len_first = buf[pos];
        pos += 1;
        let value_len = if len_first == 0xFF {
            if pos + 2 > buf.len() {
                return None;
            }
            let l = u16::from_be_bytes([buf[pos], buf[pos + 1]]) as usize;
            pos += 2;
            l
        } else {
            usize::from(len_first)
        };
        let end = pos.checked_add(value_len)?;
        if end > buf.len() {
            return None;
        }
        if tag == TLV_NDEF_MESSAGE {
            return Some(Ok(buf[pos..end].to_vec()));
        }
        pos = end;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(feature = "alloc")]
    use alloc::vec;

    #[test]
    fn parses_standard_and_extended_type5_cc() {
        // Real ICODE SLIX CC: E1 40 0E 00 -> 112 bytes, R/W
        let cc = Type5CapabilityContainer::parse(&[0xE1, 0x40, 0x0E, 0x00]).unwrap();
        assert_eq!(cc.cc_len, 4);
        assert_eq!(cc.user_memory_bytes, 112);
        assert!(cc.is_readable());
        assert!(cc.is_writable());
        assert!(!cc.extended_addressing());

        // Extended 8-byte CC: E2 40 00 01 00 00 01 00 -> 256 * 8 = 2048 bytes
        let ext =
            Type5CapabilityContainer::parse(&[0xE2, 0x40, 0x00, 0x01, 0x00, 0x00, 0x01, 0x00])
                .unwrap();
        assert_eq!(ext.cc_len, 8);
        assert_eq!(ext.user_memory_bytes, 2048);
        assert!(ext.extended_addressing());
        assert!(ext.supports_multi_block_read());
    }

    #[cfg(feature = "alloc")]
    struct MockType5Reader {
        memory: Vec<u8>,
        expected_order: Type5BlockOrder,
    }

    #[cfg(feature = "alloc")]
    impl ApduTransport for MockType5Reader {
        type Error = &'static str;

        fn transmit_apdu(&mut self, apdu: &[u8]) -> Result<Vec<u8>, Self::Error> {
            if apdu.len() < 5 || apdu[0] != 0xFF {
                return Ok(vec![0x6D, 0x00]);
            }
            let ins = apdu[1];
            let p1 = apdu[2];
            let p2 = apdu[3];
            let block: usize = match self.expected_order {
                Type5BlockOrder::P1BlockP2Zero => {
                    if p2 != 0 && p1 == 0 {
                        return Ok(vec![0x6B, 0x00]);
                    }
                    usize::from(u16::from_le_bytes([p1, p2]))
                }
                Type5BlockOrder::P1ZeroP2Block => {
                    if p1 != 0 && p2 == 0 {
                        return Ok(vec![0x6B, 0x00]);
                    }
                    usize::from(u16::from_be_bytes([p1, p2]))
                }
            };
            let offset = block * 4;
            if ins == INS_READ_BINARY_BLOCKS {
                let le = usize::from(apdu[4]);
                if offset + le > self.memory.len() {
                    return Ok(vec![0x6B, 0x00]);
                }
                let mut rsp = self.memory[offset..offset + le].to_vec();
                rsp.extend_from_slice(&[0x90, 0x00]);
                Ok(rsp)
            } else if ins == INS_UPDATE_BINARY_BLOCKS {
                let lc = usize::from(apdu[4]);
                if offset + lc > self.memory.len() || apdu.len() < 5 + lc {
                    return Ok(vec![0x6B, 0x00]);
                }
                self.memory[offset..offset + lc].copy_from_slice(&apdu[5..5 + lc]);
                Ok(vec![0x90, 0x00])
            } else {
                Ok(vec![0x6D, 0x00])
            }
        }
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn auto_detects_rc_s300_and_legacy_p1p2_and_roundtrips_ndef() {
        for order in [
            Type5BlockOrder::P1BlockP2Zero,
            Type5BlockOrder::P1ZeroP2Block,
        ] {
            let mut mem = vec![0u8; 116];
            mem[0..4].copy_from_slice(&[0xE1, 0x40, 0x0E, 0x00]); // 112 B, R/W
            let mock = MockType5Reader {
                memory: mem,
                expected_order: order,
            };
            let mut card = Type5Card::new(mock);

            let ndef_uri = b"\xD1\x01\x0D\x55\x04example.com";
            card.write_ndef(ndef_uri).unwrap();
            assert_eq!(card.active_block_order(), Some(order));

            let read_back = card.read_ndef().unwrap();
            assert_eq!(read_back, ndef_uri);
        }
    }
}
