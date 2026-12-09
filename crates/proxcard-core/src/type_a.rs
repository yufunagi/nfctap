//! PC/SC Part 3 擬似 APDU による Type A メモリカード（NTAG / MIFARE）操作。

#[cfg(feature = "alloc")]
use alloc::vec::Vec;

#[cfg(feature = "alloc")]
use crate::error::CoreError;
use crate::iso7816::CommandApdu;

#[cfg(feature = "alloc")]
use crate::iso7816::{ApduError, ApduTransport, ResponseApduRef};

/// MIFARE Classic 認証鍵タイプ（PC/SC Part 3 General Authenticate）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum MifareKeyType {
    /// Key A (`0x60`)
    KeyA = 0x60,
    /// Key B (`0x61`)
    KeyB = 0x61,
}

/// `FF CA 00 00 00` (Get UID) コマンド APDU。
pub const fn apdu_get_uid() -> CommandApdu<'static> {
    CommandApdu::new(0xFF, 0xCA, 0x00, 0x00).with_le(0)
}

/// `FF CA 01 00 00` (Get ATS) コマンド APDU。
pub const fn apdu_get_ats() -> CommandApdu<'static> {
    CommandApdu::new(0xFF, 0xCA, 0x01, 0x00).with_le(0)
}

/// `FF B0 <MSB> <LSB> <Len>` (Read Binary Blocks) コマンド APDU。
pub const fn apdu_read_binary(block: u16, len: u8) -> CommandApdu<'static> {
    let [msb, lsb] = block.to_be_bytes();
    CommandApdu::new(0xFF, 0xB0, msb, lsb).with_le(len as usize)
}

/// `FF D6 <MSB> <LSB> <Len> <Data...>` (Update Binary Blocks) コマンド APDU。
pub const fn apdu_update_binary(block: u16, data: &[u8]) -> CommandApdu<'_> {
    let [msb, lsb] = block.to_be_bytes();
    CommandApdu::new(0xFF, 0xD6, msb, lsb).with_data(data)
}

/// `FF 82 00 <key_slot> 06 <key>` (Load Authentication Keys) コマンド APDU。
pub const fn apdu_load_key(key_slot: u8, key: &[u8; 6]) -> CommandApdu<'_> {
    CommandApdu::new(0xFF, 0x82, 0x00, key_slot).with_data(key)
}

/// `FF 86 00 00 05 01 00 <block> <key_type> <key_slot>` (General Authenticate) の 5 バイトデータ部を生成する。
pub const fn build_general_authenticate_data(
    block: u8,
    key_type: MifareKeyType,
    key_slot: u8,
) -> [u8; 5] {
    [0x01, 0x00, block, key_type as u8, key_slot]
}

/// Type A メモリカード（NTAG / MIFARE）用高レベルカードハンドル。
#[cfg(feature = "alloc")]
#[derive(Debug)]
pub struct TypeAMemoryCard<T> {
    transport: T,
}

#[cfg(feature = "alloc")]
impl<T> TypeAMemoryCard<T> {
    pub const fn new(transport: T) -> Self {
        Self { transport }
    }

    pub fn transport(&self) -> &T {
        &self.transport
    }

    pub fn transport_mut(&mut self) -> &mut T {
        &mut self.transport
    }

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

    /// UID を取得する（`FF CA 00 00 00`）。
    pub fn uid(&mut self) -> Result<Vec<u8>, ApduError<T::Error>> {
        self.exec(&apdu_get_uid())
    }

    /// ATS を取得する（`FF CA 01 00 00`）。
    pub fn ats(&mut self) -> Result<Vec<u8>, ApduError<T::Error>> {
        self.exec(&apdu_get_ats())
    }

    /// 指定ブロック／ページ番号から `len` バイトを読み出す（`FF B0`）。
    pub fn read_blocks(&mut self, block: u16, len: u8) -> Result<Vec<u8>, ApduError<T::Error>> {
        self.exec(&apdu_read_binary(block, len))
    }

    /// 指定ブロック／ページ番号へデータを書き込む（`FF D6`）。
    pub fn write_block(&mut self, block: u16, data: &[u8]) -> Result<(), ApduError<T::Error>> {
        if data.is_empty() || data.len() > 255 {
            return Err(
                CoreError::InvalidParameter("write_block data must be 1..=255 bytes").into(),
            );
        }
        self.exec(&apdu_update_binary(block, data))?;
        Ok(())
    }

    /// MIFARE 認証鍵（6 バイト）をリーダーの揮発性鍵スロット（通常 `0x00` または `0x01`）へロードする（`FF 82`）。
    pub fn load_key(&mut self, key_slot: u8, key: &[u8; 6]) -> Result<(), ApduError<T::Error>> {
        self.exec(&apdu_load_key(key_slot, key))?;
        Ok(())
    }

    /// ロード済み鍵スロットを用いて指定ブロックを認証する（`FF 86`）。
    pub fn authenticate(
        &mut self,
        block: u8,
        key_type: MifareKeyType,
        key_slot: u8,
    ) -> Result<(), ApduError<T::Error>> {
        let data = build_general_authenticate_data(block, key_type, key_slot);
        let cmd = CommandApdu::new(0xFF, 0x86, 0x00, 0x00).with_data(&data);
        self.exec(&cmd)?;
        Ok(())
    }
}
