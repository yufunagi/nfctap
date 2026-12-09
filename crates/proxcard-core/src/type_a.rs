//! PC/SC Part 3 pseudo-APDU operations for Type A memory tags (NTAG / MIFARE).

#[cfg(feature = "alloc")]
use alloc::vec::Vec;

#[cfg(feature = "alloc")]
use crate::error::CoreError;
use crate::iso7816::CommandApdu;

#[cfg(feature = "alloc")]
use crate::iso7816::{ApduError, ApduTransport, ResponseApduRef};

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

/// MIFARE Classic authentication key type for PC/SC Part 3 General Authenticate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum MifareKeyType {
    /// Key A (`0x60`).
    KeyA = 0x60,
    /// Key B (`0x61`).
    KeyB = 0x61,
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
}
