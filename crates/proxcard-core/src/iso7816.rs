//! ISO/IEC 7816-4 APDU 構築・解析および高レベル `Iso7816Card`（Type A / Type B 共通）。
//!
//! `61 XX`（GET RESPONSE 継続読出し）および `6C XX`（Le 自動再送）を自動ハンドリングします。

#[cfg(feature = "alloc")]
use alloc::vec::Vec;

use crate::error::{CoreError, Iso7816StatusError};

/// ISO/IEC 7816-4 コマンド APDU（Short / Extended Lc・Le 自動対応）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CommandApdu<'a> {
    pub cla: u8,
    pub ins: u8,
    pub p1: u8,
    pub p2: u8,
    pub data: &'a [u8],
    /// 期待レスポンス長（`Some(0)` は Short APDU では `Le = 0x00`（最大 256B）、Extended では `0x0000`（最大 65536B））。
    pub le: Option<usize>,
}

impl<'a> CommandApdu<'a> {
    pub const fn new(cla: u8, ins: u8, p1: u8, p2: u8) -> Self {
        Self {
            cla,
            ins,
            p1,
            p2,
            data: &[],
            le: None,
        }
    }

    pub const fn with_data(mut self, data: &'a [u8]) -> Self {
        self.data = data;
        self
    }

    pub const fn with_le(mut self, le: usize) -> Self {
        self.le = Some(le);
        self
    }

    /// エンコード後のバイト数を計算する。
    pub fn encoded_len(&self) -> Result<usize, CoreError> {
        let extended = self.is_extended()?;
        let mut len = 4;
        if !self.data.is_empty() {
            len += if extended { 3 } else { 1 } + self.data.len();
        }
        if self.le.is_some() {
            len += if extended {
                if self.data.is_empty() { 3 } else { 2 }
            } else {
                1
            };
        }
        Ok(len)
    }

    fn is_extended(&self) -> Result<bool, CoreError> {
        if self.data.len() > 65535 {
            return Err(CoreError::InvalidParameter("APDU data exceeds 65535 bytes"));
        }
        if let Some(le) = self.le {
            if le > 65536 {
                return Err(CoreError::InvalidParameter("APDU Le exceeds 65536 bytes"));
            }
        }
        let data_ext = self.data.len() > 255;
        let le_ext = matches!(self.le, Some(le) if le > 256);
        Ok(data_ext || le_ext)
    }

    /// スライスへ APDU バイト列を書き込む（`#![no_std]` 対応）。
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, CoreError> {
        let needed = self.encoded_len()?;
        if out.len() < needed {
            return Err(CoreError::BufferTooSmall {
                needed,
                available: out.len(),
            });
        }
        let extended = self.is_extended()?;
        out[0] = self.cla;
        out[1] = self.ins;
        out[2] = self.p1;
        out[3] = self.p2;
        let mut pos = 4;

        if !self.data.is_empty() {
            if extended {
                out[pos] = 0x00;
                let lc = (self.data.len() as u16).to_be_bytes();
                out[pos + 1] = lc[0];
                out[pos + 2] = lc[1];
                pos += 3;
            } else {
                out[pos] = self.data.len() as u8;
                pos += 1;
            }
            out[pos..pos + self.data.len()].copy_from_slice(self.data);
            pos += self.data.len();
        }

        if let Some(le) = self.le {
            if extended {
                if self.data.is_empty() {
                    out[pos] = 0x00;
                    pos += 1;
                }
                let encoded_le: u16 = if le == 65536 { 0 } else { le as u16 };
                let bytes = encoded_le.to_be_bytes();
                out[pos] = bytes[0];
                out[pos + 1] = bytes[1];
                pos += 2;
            } else {
                out[pos] = if le == 256 { 0x00 } else { le as u8 };
                pos += 1;
            }
        }

        Ok(pos)
    }

    #[cfg(feature = "alloc")]
    pub fn to_vec(&self) -> Result<Vec<u8>, CoreError> {
        let len = self.encoded_len()?;
        let mut buf = alloc::vec![0u8; len];
        self.encode(&mut buf)?;
        Ok(buf)
    }
}

/// レスポンス APDU のスライスビュー（`#![no_std]`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResponseApduRef<'a> {
    pub data: &'a [u8],
    pub sw1: u8,
    pub sw2: u8,
}

impl<'a> ResponseApduRef<'a> {
    pub fn parse(raw: &'a [u8]) -> Result<Self, CoreError> {
        if raw.len() < 2 {
            return Err(CoreError::Iso7816ResponseTooShort { len: raw.len() });
        }
        let split = raw.len() - 2;
        Ok(Self {
            data: &raw[..split],
            sw1: raw[split],
            sw2: raw[split + 1],
        })
    }

    pub const fn is_ok(&self) -> bool {
        self.sw1 == 0x90 && self.sw2 == 0x00
    }

    pub const fn status_error(&self) -> Option<Iso7816StatusError> {
        Iso7816StatusError::from_sw(self.sw1, self.sw2)
    }

    pub fn into_result(self) -> Result<&'a [u8], CoreError> {
        if let Some(err) = self.status_error() {
            return Err(CoreError::Iso7816Status(err));
        }
        Ok(self.data)
    }
}

/// ISO/IEC 7816-4 / PC/SC 擬似 APDU 共通エラー型。
#[cfg(feature = "alloc")]
#[derive(Debug, thiserror::Error)]
pub enum ApduError<E> {
    #[error(transparent)]
    Core(#[from] CoreError),
    #[error("transport error: {0}")]
    Transport(E),
}

/// APDU 送受信トランスポートトレイト（`Iso7816Card` および `TypeAMemoryCard` で共有）。
#[cfg(feature = "alloc")]
pub trait ApduTransport {
    type Error;

    fn transmit_apdu(&mut self, apdu: &[u8]) -> Result<Vec<u8>, Self::Error>;
}

/// ISO/IEC 7816-4 高レベルカードハンドル（Type A / Type B 共通）。
#[cfg(feature = "alloc")]
#[derive(Debug)]
pub struct Iso7816Card<T> {
    transport: T,
}

#[cfg(feature = "alloc")]
impl<T> Iso7816Card<T> {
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
impl<T: ApduTransport> Iso7816Card<T> {
    /// 生 APDU バイト列をそのまま送受信する（`61 XX` / `6C XX` 自動処理なし）。
    pub fn transmit_raw(&mut self, apdu: &[u8]) -> Result<Vec<u8>, ApduError<T::Error>> {
        self.transport
            .transmit_apdu(apdu)
            .map_err(ApduError::Transport)
    }

    /// コマンド APDU を送信し、`6C XX`（Le 自動再送）および `61 XX`（GET RESPONSE 継続読出し）を
    /// 自動処理した上で、成功時（`90 00`）のレスポンスデータを返す。
    pub fn transmit(&mut self, cmd: &CommandApdu<'_>) -> Result<Vec<u8>, ApduError<T::Error>> {
        let mut current = *cmd;
        let raw = self.transmit_raw(&current.to_vec()?)?;
        let mut parsed = ResponseApduRef::parse(&raw)?;

        // 6C XX: 正しい Le を指定して再送（1 回のみ）
        let raw_retry;
        if parsed.sw1 == 0x6C {
            let correct_le = if parsed.sw2 == 0x00 {
                256
            } else {
                parsed.sw2 as usize
            };
            current.le = Some(correct_le);
            raw_retry = self.transmit_raw(&current.to_vec()?)?;
            parsed = ResponseApduRef::parse(&raw_retry)?;
        }

        let mut acc = Vec::from(parsed.data);
        let mut sw1 = parsed.sw1;
        let mut sw2 = parsed.sw2;

        // 61 XX: GET RESPONSE (00 C0 00 00 XX) で後続データを自動連結
        let mut rounds = 0u8;
        while sw1 == 0x61 {
            rounds = rounds.saturating_add(1);
            if rounds > 64 {
                return Err(CoreError::Transport("excessive 61 XX GET RESPONSE chaining").into());
            }
            let next_le = if sw2 == 0x00 { 256 } else { sw2 as usize };
            let get_resp = CommandApdu::new(current.cla, 0xC0, 0x00, 0x00).with_le(next_le);
            let more = self.transmit_raw(&get_resp.to_vec()?)?;
            let more_parsed = ResponseApduRef::parse(&more)?;
            acc.extend_from_slice(more_parsed.data);
            sw1 = more_parsed.sw1;
            sw2 = more_parsed.sw2;
        }

        if let Some(err) = Iso7816StatusError::from_sw(sw1, sw2) {
            return Err(CoreError::Iso7816Status(err).into());
        }
        Ok(acc)
    }

    /// DF（アプリケーション）を AID（DF 名）で選択する（`SELECT` `00 A4 04 0C`、FCI なし）。
    pub fn select_aid(&mut self, aid: &[u8]) -> Result<(), ApduError<T::Error>> {
        let cmd = CommandApdu::new(0x00, 0xA4, 0x04, 0x0C).with_data(aid);
        self.transmit(&cmd)?;
        Ok(())
    }

    /// DF（アプリケーション）を AID で選択し、FCI レスポンスデータを取得する（`00 A4 04 00`）。
    pub fn select_aid_with_fci(&mut self, aid: &[u8]) -> Result<Vec<u8>, ApduError<T::Error>> {
        let cmd = CommandApdu::new(0x00, 0xA4, 0x04, 0x00)
            .with_data(aid)
            .with_le(0);
        self.transmit(&cmd)
    }

    /// カレント DF 配下の EF を 2 バイトファイル識別子で選択する（`SELECT` `00 A4 02 0C`）。
    pub fn select_ef(&mut self, ef_id: u16) -> Result<(), ApduError<T::Error>> {
        let fid = ef_id.to_be_bytes();
        let cmd = CommandApdu::new(0x00, 0xA4, 0x02, 0x0C).with_data(&fid);
        self.transmit(&cmd)?;
        Ok(())
    }

    /// 選択中 EF からバイナリデータを読み出す（`READ BINARY` `00 B0`）。
    ///
    /// 256 バイトを超える指定時は自動的に複数回へ分割して連結する。
    pub fn read_binary(&mut self, offset: u16, len: usize) -> Result<Vec<u8>, ApduError<T::Error>> {
        if offset > 0x7FFF {
            return Err(CoreError::InvalidParameter("READ BINARY offset must be <= 0x7FFF").into());
        }
        if len == 0 {
            return Ok(Vec::new());
        }
        let mut out = Vec::with_capacity(len);
        let mut cur_off = offset as usize;
        while out.len() < len {
            let remaining = len - out.len();
            let chunk = remaining.min(256);
            if cur_off > 0x7FFF {
                return Err(
                    CoreError::InvalidParameter("READ BINARY offset overflow (> 0x7FFF)").into(),
                );
            }
            let p1 = ((cur_off >> 8) & 0x7F) as u8;
            let p2 = (cur_off & 0xFF) as u8;
            let cmd = CommandApdu::new(0x00, 0xB0, p1, p2).with_le(chunk);
            let part = self.transmit(&cmd)?;
            if part.is_empty() {
                break;
            }
            cur_off += part.len();
            out.extend_from_slice(&part);
            if part.len() < chunk {
                break;
            }
        }
        out.truncate(len);
        Ok(out)
    }

    /// `GET DATA` コマンド（`00 CA <P1> <P2>`）を実行する。
    pub fn get_data(&mut self, p1: u8, p2: u8) -> Result<Vec<u8>, ApduError<T::Error>> {
        let cmd = CommandApdu::new(0x00, 0xCA, p1, p2).with_le(0);
        self.transmit(&cmd)
    }

    /// `VERIFY` コマンド（`00 20 00 <P2>`）で PIN を照合する。
    ///
    /// PIN 不一致時は `CoreError::Iso7816Status(Iso7816StatusError::VerificationFailed { retries_left })` を返す。
    pub fn verify_pin(&mut self, p2: u8, pin: &[u8]) -> Result<(), ApduError<T::Error>> {
        let cmd = CommandApdu::new(0x00, 0x20, 0x00, p2).with_data(pin);
        self.transmit(&cmd)?;
        Ok(())
    }

    /// `VERIFY` 空送信（`00 20 00 <P2>`）で PIN の残り試行回数を確認する。
    ///
    /// カードが `63 CX` を返した場合は残り回数を `Ok(retries_left)` で返し、`90 00` なら認証済みとして `Ok(0xFF)` を返す。
    pub fn pin_retries_left(&mut self, p2: u8) -> Result<u8, ApduError<T::Error>> {
        let cmd = CommandApdu::new(0x00, 0x20, 0x00, p2);
        match self.transmit(&cmd) {
            Ok(_) => Ok(0xFF),
            Err(ApduError::Core(CoreError::Iso7816Status(
                Iso7816StatusError::VerificationFailed { retries_left },
            ))) => Ok(retries_left),
            Err(e) => Err(e),
        }
    }
}
