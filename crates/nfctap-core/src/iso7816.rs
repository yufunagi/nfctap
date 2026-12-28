//! ISO/IEC 7816-4 APDU encoding/decoding and [`Iso7816Card`] (Type A / Type B).
//!
//! Automatically handles `6C XX` (wrong `Le` retry) and `61 XX` (`GET RESPONSE` chaining).

#[cfg(feature = "alloc")]
use alloc::vec::Vec;

use crate::error::{CoreError, Iso7816StatusError};

/// ISO/IEC 7816-4 standard interindustry class byte (`0x00`).
pub const CLA_ISO7816: u8 = 0x00;
/// `VERIFY` instruction (`0x20`).
pub const INS_VERIFY: u8 = 0x20;
/// `SELECT` instruction (`0xA4`).
pub const INS_SELECT: u8 = 0xA4;
/// `READ BINARY` instruction (`0xB0`).
pub const INS_READ_BINARY: u8 = 0xB0;
/// `GET RESPONSE` instruction (`0xC0`).
pub const INS_GET_RESPONSE: u8 = 0xC0;
/// `GET DATA` instruction (`0xCA`).
pub const INS_GET_DATA: u8 = 0xCA;

/// Status word SW1 indicating more response bytes are available via `GET RESPONSE`.
pub const SW1_MORE_DATA: u8 = 0x61;
/// Status word SW1 indicating wrong `Le` (exact length is in `SW2`).
pub const SW1_WRONG_LE: u8 = 0x6C;
/// Status word indicating normal completion (`90 00`).
pub const SW_OK: [u8; 2] = [0x90, 0x00];

/// NFC Forum Type 4 Tag NDEF Application AID (`D2 76 00 00 85 01 01`).
pub const AID_NDEF_TYPE4: &[u8] = &[0xD2, 0x76, 0x00, 0x00, 0x85, 0x01, 0x01];
/// NFC Forum Type 4 Tag Capability Container EF identifier (`0xE103`).
pub const EF_TYPE4_CC: u16 = 0xE103;
/// Default NFC Forum Type 4 Tag NDEF EF identifier (`0xE104`).
pub const EF_TYPE4_NDEF_DEFAULT: u16 = 0xE104;

/// MIFARE DESFire native-wrapped APDU class byte (`0x90`).
pub const CLA_DESFIRE: u8 = 0x90;
/// MIFARE DESFire `AdditionalFrame` instruction (`0xAF`).
pub const INS_DESFIRE_ADDITIONAL_FRAME: u8 = 0xAF;
/// MIFARE DESFire native-wrapped response SW1 (`0x91`).
pub const SW1_DESFIRE: u8 = 0x91;

const MAX_GET_RESPONSE_ROUNDS: u8 = 64;
#[cfg(feature = "alloc")]
const MAX_READ_BINARY_CAPACITY: usize = 0x8000;

/// Result of querying PIN retry status via an empty `VERIFY` command.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PinStatus {
    /// PIN is already verified (`SW = 90 00`).
    Verified,
    /// PIN is not verified; contains the remaining retry counter (`SW = 63 CX`).
    RetriesLeft(u8),
}

/// ISO/IEC 7816-4 command APDU supporting both short and extended `Lc`/`Le` encoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CommandApdu<'a> {
    pub cla: u8,
    pub ins: u8,
    pub p1: u8,
    pub p2: u8,
    pub data: &'a [u8],
    /// Expected response length (`Some(0)` encodes `Le = 0x00` for short APDUs,
    /// requesting up to 256 bytes, or `0x0000` for extended APDUs).
    pub le: Option<usize>,
}

impl<'a> CommandApdu<'a> {
    /// Creates a Case 1 command APDU with empty data and no `Le`.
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

    /// Attaches command data (`Lc` + data field).
    pub const fn with_data(mut self, data: &'a [u8]) -> Self {
        self.data = data;
        self
    }

    /// Sets the expected response length (`Le`).
    pub const fn with_le(mut self, le: usize) -> Self {
        self.le = Some(le);
        self
    }

    /// Computes the encoded byte length of this APDU.
    ///
    /// # Errors
    /// Returns [`CoreError::InvalidParameter`] if `data.len() > 65535` or `le > 65536`.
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

    /// Encodes the command APDU into `out` (`#![no_std]` compatible).
    ///
    /// # Errors
    /// Returns [`CoreError::BufferTooSmall`] or [`CoreError::InvalidParameter`].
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

    /// Encodes the command APDU into a newly allocated `Vec<u8>`.
    ///
    /// # Errors
    /// Returns [`CoreError::InvalidParameter`] if `data` or `le` exceeds ISO 7816 limits.
    #[cfg(feature = "alloc")]
    pub fn to_vec(&self) -> Result<Vec<u8>, CoreError> {
        let len = self.encoded_len()?;
        let mut buf = alloc::vec![0u8; len];
        self.encode(&mut buf)?;
        Ok(buf)
    }
}

/// Zero-copy view of an ISO/IEC 7816-4 response APDU (`data || SW1 || SW2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResponseApduRef<'a> {
    pub data: &'a [u8],
    pub sw1: u8,
    pub sw2: u8,
}

impl<'a> ResponseApduRef<'a> {
    /// Parses a raw response APDU slice.
    ///
    /// # Errors
    /// Returns [`CoreError::Iso7816ResponseTooShort`] if `raw.len() < 2`.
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

    /// Returns `true` if `SW1 == 0x90` and `SW2 == 0x00`.
    pub const fn is_ok(&self) -> bool {
        self.sw1 == SW_OK[0] && self.sw2 == SW_OK[1]
    }

    /// Maps `(SW1, SW2)` to [`Iso7816StatusError`], returning `None` on `90 00`.
    pub const fn status_error(&self) -> Option<Iso7816StatusError> {
        Iso7816StatusError::from_sw(self.sw1, self.sw2)
    }

    /// Returns the response payload on `90 00`, or [`CoreError::Iso7816Status`] otherwise.
    ///
    /// # Errors
    /// Returns [`CoreError::Iso7816Status`] if `(sw1, sw2) != (0x90, 0x00)`.
    pub fn into_result(self) -> Result<&'a [u8], CoreError> {
        if let Some(err) = self.status_error() {
            return Err(CoreError::Iso7816Status(err));
        }
        Ok(self.data)
    }
}

/// Combined error type for ISO/IEC 7816-4 and PC/SC pseudo-APDU card operations.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ApduError<E> {
    #[error(transparent)]
    Core(#[from] CoreError),
    #[error("transport error: {0}")]
    Transport(E),
}

/// Zero-allocation raw APDU transport trait usable in `#![no_std]` without `alloc`.
///
/// Implementations transmit `apdu` and write the raw response APDU (payload + `SW1 SW2`)
/// into `rx`, returning the number of bytes written.
pub trait RawApduTransport {
    type Error;

    /// Transmits a command APDU and writes the raw response APDU into `rx`.
    fn transmit_apdu_raw(&mut self, apdu: &[u8], rx: &mut [u8]) -> Result<usize, Self::Error>;
}

impl<T: RawApduTransport + ?Sized> RawApduTransport for &mut T {
    type Error = T::Error;

    fn transmit_apdu_raw(&mut self, apdu: &[u8], rx: &mut [u8]) -> Result<usize, Self::Error> {
        (**self).transmit_apdu_raw(apdu, rx)
    }
}

/// Bridge adapting an `alloc`-based [`ApduTransport`] to [`RawApduTransport`].
#[cfg(feature = "alloc")]
#[derive(Debug)]
pub struct ApduTransportAdapter<T>(pub T);

#[cfg(feature = "alloc")]
impl<T> ApduTransportAdapter<T> {
    /// Wraps an [`ApduTransport`] so it can be used with [`RawIso7816Card`] or
    /// [`crate::type_a::RawTypeAMemoryCard`].
    pub const fn new(inner: T) -> Self {
        Self(inner)
    }

    /// Consumes the adapter and returns the underlying transport.
    pub fn into_inner(self) -> T {
        self.0
    }
}

#[cfg(feature = "alloc")]
impl<T: ApduTransport> RawApduTransport for ApduTransportAdapter<T> {
    type Error = ApduError<T::Error>;

    fn transmit_apdu_raw(&mut self, apdu: &[u8], rx: &mut [u8]) -> Result<usize, Self::Error> {
        let rsp = self.0.transmit_apdu(apdu).map_err(ApduError::Transport)?;
        if rsp.len() > rx.len() {
            return Err(CoreError::BufferTooSmall {
                needed: rsp.len(),
                available: rx.len(),
            }
            .into());
        }
        rx[..rsp.len()].copy_from_slice(&rsp);
        Ok(rsp.len())
    }
}

/// Zero-allocation ISO/IEC 7816-4 smart card handle usable without `alloc`.
///
/// Uses caller-provided `tx_buf` and `rx_buf` scratch buffers to encode command APDUs,
/// handle automatic `6C XX` Le retry and `61 XX` `GET RESPONSE` chaining, and write
/// response payloads directly into caller-provided output slices.
#[derive(Debug)]
pub struct RawIso7816Card<'a, T> {
    transport: T,
    tx_buf: &'a mut [u8],
    rx_buf: &'a mut [u8],
}

impl<'a, T> RawIso7816Card<'a, T> {
    /// Creates a new zero-allocation ISO/IEC 7816-4 card handle.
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

    /// Consumes the card handle and returns the underlying transport.
    pub fn into_inner(self) -> T {
        self.transport
    }
}

impl<T: RawApduTransport> RawIso7816Card<'_, T> {
    fn transmit_raw_len(&mut self, apdu_len: usize) -> Result<usize, ApduError<T::Error>> {
        if apdu_len > self.tx_buf.len() {
            return Err(CoreError::BufferTooSmall {
                needed: apdu_len,
                available: self.tx_buf.len(),
            }
            .into());
        }
        let rx_len = self
            .transport
            .transmit_apdu_raw(&self.tx_buf[..apdu_len], self.rx_buf)
            .map_err(ApduError::Transport)?;
        if rx_len > self.rx_buf.len() {
            return Err(CoreError::BufferTooSmall {
                needed: rx_len,
                available: self.rx_buf.len(),
            }
            .into());
        }
        Ok(rx_len)
    }

    /// Transmits raw APDU bytes without `61 XX` / `6C XX` handling, returning the raw response slice
    /// stored in the internal `rx_buf`.
    ///
    /// # Errors
    /// Returns [`ApduError::Core`] if `rx_buf` is too small, or [`ApduError::Transport`] on transport failure.
    pub fn transmit_raw(&mut self, apdu: &[u8]) -> Result<&[u8], ApduError<T::Error>> {
        let rx_len = self
            .transport
            .transmit_apdu_raw(apdu, self.rx_buf)
            .map_err(ApduError::Transport)?;
        if rx_len > self.rx_buf.len() {
            return Err(CoreError::BufferTooSmall {
                needed: rx_len,
                available: self.rx_buf.len(),
            }
            .into());
        }
        Ok(&self.rx_buf[..rx_len])
    }

    /// Sends a [`CommandApdu`], automatically handling `6C XX` retry and `61 XX` `GET RESPONSE`
    /// chaining, and writes the concatenated response payload into `out`.
    ///
    /// Returns the number of payload bytes written to `out`.
    ///
    /// # Errors
    /// Returns [`CoreError::BufferTooSmall`] if `tx_buf`, `rx_buf`, or `out` is too small,
    /// [`CoreError::Iso7816Status`] on non-`9000` status word, or [`ApduError::Transport`].
    pub fn transmit_into(
        &mut self,
        cmd: &CommandApdu<'_>,
        out: &mut [u8],
    ) -> Result<usize, ApduError<T::Error>> {
        let mut current = *cmd;
        let tx_len = current.encode(self.tx_buf)?;
        let mut rx_len = self.transmit_raw_len(tx_len)?;
        let mut parsed = ResponseApduRef::parse(&self.rx_buf[..rx_len])?;

        // 6C XX: retry once with the card-indicated Le
        if parsed.sw1 == SW1_WRONG_LE {
            let correct_le = if parsed.sw2 == 0x00 {
                256
            } else {
                parsed.sw2 as usize
            };
            current.le = Some(correct_le);
            let retry_tx_len = current.encode(self.tx_buf)?;
            rx_len = self.transmit_raw_len(retry_tx_len)?;
            parsed = ResponseApduRef::parse(&self.rx_buf[..rx_len])?;
        }

        let mut written = 0usize;
        if !parsed.data.is_empty() {
            if parsed.data.len() > out.len() {
                return Err(CoreError::BufferTooSmall {
                    needed: parsed.data.len(),
                    available: out.len(),
                }
                .into());
            }
            out[..parsed.data.len()].copy_from_slice(parsed.data);
            written = parsed.data.len();
        }
        let mut sw1 = parsed.sw1;
        let mut sw2 = parsed.sw2;

        // 61 XX: chain GET RESPONSE (CLA C0 00 00 XX)
        let mut rounds = 0u8;
        while sw1 == SW1_MORE_DATA {
            rounds = rounds.saturating_add(1);
            if rounds > MAX_GET_RESPONSE_ROUNDS {
                return Err(CoreError::ResponseChainingExceeded {
                    max_rounds: MAX_GET_RESPONSE_ROUNDS,
                }
                .into());
            }
            let next_le = if sw2 == 0x00 { 256 } else { sw2 as usize };
            let get_resp =
                CommandApdu::new(current.cla, INS_GET_RESPONSE, 0x00, 0x00).with_le(next_le);
            let gr_tx_len = get_resp.encode(self.tx_buf)?;
            let gr_rx_len = self.transmit_raw_len(gr_tx_len)?;
            let more_parsed = ResponseApduRef::parse(&self.rx_buf[..gr_rx_len])?;
            let next_written =
                written
                    .checked_add(more_parsed.data.len())
                    .ok_or(CoreError::BufferTooSmall {
                        needed: usize::MAX,
                        available: out.len(),
                    })?;
            if next_written > out.len() {
                return Err(CoreError::BufferTooSmall {
                    needed: next_written,
                    available: out.len(),
                }
                .into());
            }
            out[written..next_written].copy_from_slice(more_parsed.data);
            written = next_written;
            sw1 = more_parsed.sw1;
            sw2 = more_parsed.sw2;
        }

        if let Some(err) = Iso7816StatusError::from_sw(sw1, sw2) {
            return Err(CoreError::Iso7816Status(err).into());
        }
        Ok(written)
    }

    /// Selects a DF (application) by AID without returning FCI (`00 A4 04 0C`).
    ///
    /// # Errors
    /// Returns [`ApduError`] if the card rejects the selection or on buffer/transport error.
    pub fn select_aid(&mut self, aid: &[u8]) -> Result<(), ApduError<T::Error>> {
        let cmd = CommandApdu::new(CLA_ISO7816, INS_SELECT, 0x04, 0x0C).with_data(aid);
        let _ = self.transmit_into(&cmd, &mut [])?;
        Ok(())
    }

    /// Selects a DF (application) by AID and writes its FCI data into `out` (`00 A4 04 00`).
    ///
    /// # Errors
    /// Returns [`ApduError`] on buffer-size, status-word, or transport failure.
    pub fn select_aid_with_fci_into(
        &mut self,
        aid: &[u8],
        out: &mut [u8],
    ) -> Result<usize, ApduError<T::Error>> {
        let cmd = CommandApdu::new(CLA_ISO7816, INS_SELECT, 0x04, 0x00)
            .with_data(aid)
            .with_le(0);
        self.transmit_into(&cmd, out)
    }

    /// Selects an EF under the current DF by 2-byte file identifier (`00 A4 02 0C`).
    ///
    /// # Errors
    /// Returns [`ApduError`] if the file is not found or on buffer/transport failure.
    pub fn select_ef(&mut self, ef_id: u16) -> Result<(), ApduError<T::Error>> {
        let fid = ef_id.to_be_bytes();
        let cmd = CommandApdu::new(CLA_ISO7816, INS_SELECT, 0x02, 0x0C).with_data(&fid);
        let _ = self.transmit_into(&cmd, &mut [])?;
        Ok(())
    }

    /// Reads binary data from the currently selected EF (`READ BINARY` `00 B0`) directly into `out`.
    ///
    /// Requests larger than 256 bytes are automatically split into chunks. Returns the number of
    /// bytes actually read (which may be less than `out.len()` if the card reaches EOF early).
    ///
    /// # Errors
    /// Returns [`CoreError::InvalidParameter`] if `offset > 0x7FFF` or the offset overflows,
    /// or [`ApduError`] on buffer/card/transport error.
    pub fn read_binary_into(
        &mut self,
        offset: u16,
        out: &mut [u8],
    ) -> Result<usize, ApduError<T::Error>> {
        if offset > 0x7FFF {
            return Err(CoreError::InvalidParameter("READ BINARY offset must be <= 0x7FFF").into());
        }
        if out.is_empty() {
            return Ok(0);
        }
        let mut total_read = 0usize;
        let mut cur_off = offset as usize;
        while total_read < out.len() {
            let remaining = out.len() - total_read;
            let chunk = remaining.min(256);
            if cur_off > 0x7FFF {
                return Err(
                    CoreError::InvalidParameter("READ BINARY offset overflow (> 0x7FFF)").into(),
                );
            }
            let p1 = ((cur_off >> 8) & 0x7F) as u8;
            let p2 = (cur_off & 0xFF) as u8;
            let cmd = CommandApdu::new(CLA_ISO7816, INS_READ_BINARY, p1, p2).with_le(chunk);
            let n = self.transmit_into(&cmd, &mut out[total_read..total_read + chunk])?;
            if n == 0 {
                break;
            }
            cur_off += n;
            total_read += n;
            if n < chunk {
                break;
            }
        }
        Ok(total_read)
    }

    /// Verifies a PIN (`VERIFY` `00 20 00 <p2>`).
    ///
    /// # Errors
    /// Returns [`ApduError`] on verification failure or buffer/transport error.
    pub fn verify_pin(&mut self, p2: u8, pin: &[u8]) -> Result<(), ApduError<T::Error>> {
        let cmd = CommandApdu::new(CLA_ISO7816, INS_VERIFY, 0x00, p2).with_data(pin);
        let _ = self.transmit_into(&cmd, &mut [])?;
        Ok(())
    }

    /// Queries the PIN verification status using an empty `VERIFY` (`00 20 00 <p2>`).
    ///
    /// # Errors
    /// Returns [`ApduError`] for any status word other than `90 00` / `63 CX`, or on transport error.
    pub fn pin_retries_left(&mut self, p2: u8) -> Result<PinStatus, ApduError<T::Error>> {
        let cmd = CommandApdu::new(CLA_ISO7816, INS_VERIFY, 0x00, p2);
        match self.transmit_into(&cmd, &mut []) {
            Ok(_) => Ok(PinStatus::Verified),
            Err(ApduError::Core(CoreError::Iso7816Status(
                Iso7816StatusError::VerificationFailed { retries_left },
            ))) => Ok(PinStatus::RetriesLeft(retries_left)),
            Err(e) => Err(e),
        }
    }
}

/// Raw APDU transport trait shared by [`Iso7816Card`] and [`crate::type_a::TypeAMemoryCard`].
#[cfg(feature = "alloc")]
pub trait ApduTransport {
    type Error;

    /// Transmits a command APDU and returns the raw response APDU (including SW1/SW2).
    fn transmit_apdu(&mut self, apdu: &[u8]) -> Result<Vec<u8>, Self::Error>;
}

/// ISO/IEC 7816-4 smart card handle (Type A / Type B / contact).
#[cfg(feature = "alloc")]
#[derive(Debug)]
pub struct Iso7816Card<T> {
    transport: T,
}

#[cfg(feature = "alloc")]
impl<T> Iso7816Card<T> {
    /// Wraps an APDU transport in an [`Iso7816Card`].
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

    /// Consumes the card handle and returns the underlying transport.
    pub fn into_inner(self) -> T {
        self.transport
    }
}

#[cfg(feature = "alloc")]
impl<T: ApduTransport> Iso7816Card<T> {
    /// Transmits raw APDU bytes without `61 XX` / `6C XX` handling.
    ///
    /// # Errors
    /// Returns [`ApduError::Transport`] on transport failure.
    pub fn transmit_raw(&mut self, apdu: &[u8]) -> Result<Vec<u8>, ApduError<T::Error>> {
        self.transport
            .transmit_apdu(apdu)
            .map_err(ApduError::Transport)
    }

    /// Sends a [`CommandApdu`], automatically handling `6C XX` retry and `61 XX`
    /// `GET RESPONSE` chaining, and returns the concatenated response payload on `90 00`.
    ///
    /// # Errors
    /// Returns [`ApduError::Core`] on protocol or status-word error, or [`ApduError::Transport`].
    pub fn transmit(&mut self, cmd: &CommandApdu<'_>) -> Result<Vec<u8>, ApduError<T::Error>> {
        let mut current = *cmd;
        let raw = self.transmit_raw(&current.to_vec()?)?;
        let mut parsed = ResponseApduRef::parse(&raw)?;

        // 6C XX: retry once with the card-indicated Le
        let raw_retry;
        if parsed.sw1 == SW1_WRONG_LE {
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

        // 61 XX: chain GET RESPONSE (CLA C0 00 00 XX)
        let mut rounds = 0u8;
        while sw1 == SW1_MORE_DATA {
            rounds = rounds.saturating_add(1);
            if rounds > MAX_GET_RESPONSE_ROUNDS {
                return Err(CoreError::ResponseChainingExceeded {
                    max_rounds: MAX_GET_RESPONSE_ROUNDS,
                }
                .into());
            }
            let next_le = if sw2 == 0x00 { 256 } else { sw2 as usize };
            let get_resp =
                CommandApdu::new(current.cla, INS_GET_RESPONSE, 0x00, 0x00).with_le(next_le);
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

    /// Selects a DF (application) by AID without returning FCI (`00 A4 04 0C`).
    ///
    /// # Errors
    /// Returns [`ApduError`] if the card rejects the selection or transport fails.
    pub fn select_aid(&mut self, aid: &[u8]) -> Result<(), ApduError<T::Error>> {
        let cmd = CommandApdu::new(CLA_ISO7816, INS_SELECT, 0x04, 0x0C).with_data(aid);
        self.transmit(&cmd)?;
        Ok(())
    }

    /// Selects a DF (application) by AID and returns its FCI data (`00 A4 04 00`).
    ///
    /// # Errors
    /// Returns [`ApduError`] if the card rejects the selection or transport fails.
    pub fn select_aid_with_fci(&mut self, aid: &[u8]) -> Result<Vec<u8>, ApduError<T::Error>> {
        let cmd = CommandApdu::new(CLA_ISO7816, INS_SELECT, 0x04, 0x00)
            .with_data(aid)
            .with_le(0);
        self.transmit(&cmd)
    }

    /// Selects an EF under the current DF by 2-byte file identifier (`00 A4 02 0C`).
    ///
    /// # Errors
    /// Returns [`ApduError`] if the file is not found or transport fails.
    pub fn select_ef(&mut self, ef_id: u16) -> Result<(), ApduError<T::Error>> {
        let fid = ef_id.to_be_bytes();
        let cmd = CommandApdu::new(CLA_ISO7816, INS_SELECT, 0x02, 0x0C).with_data(&fid);
        self.transmit(&cmd)?;
        Ok(())
    }

    /// Reads binary data from the currently selected EF (`READ BINARY` `00 B0`).
    ///
    /// Requests larger than 256 bytes are automatically split into chunks.
    ///
    /// # Errors
    /// Returns [`CoreError::InvalidParameter`] if `offset > 0x7FFF` or the offset overflows.
    pub fn read_binary(&mut self, offset: u16, len: usize) -> Result<Vec<u8>, ApduError<T::Error>> {
        if offset > 0x7FFF {
            return Err(CoreError::InvalidParameter("READ BINARY offset must be <= 0x7FFF").into());
        }
        if len == 0 {
            return Ok(Vec::new());
        }
        let mut out = Vec::with_capacity(len.min(MAX_READ_BINARY_CAPACITY));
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
            let cmd = CommandApdu::new(CLA_ISO7816, INS_READ_BINARY, p1, p2).with_le(chunk);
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

    /// Reads the card UID / PUPI via the PC/SC Part 3 `GET DATA` pseudo-APDU (`FF CA 00 00 00`).
    ///
    /// # Errors
    /// Returns [`ApduError`] if the reader or card rejects the command or transport fails.
    pub fn uid(&mut self) -> Result<Vec<u8>, ApduError<T::Error>> {
        let cmd = CommandApdu::new(0xFF, INS_GET_DATA, 0x00, 0x00).with_le(0);
        self.transmit(&cmd)
    }

    /// Reads record `record_no` (1-based) from Short File Identifier `sfi` (`0..=31`) via
    /// `READ RECORD` (`00 B2 <record_no> <(sfi << 3) | 0x04> 00`).
    ///
    /// # Errors
    /// - `CoreError::InvalidParameter` if `sfi > 0x1F` or `record_no == 0`
    /// - `ApduError` on status-word or transport failure
    pub fn read_record(&mut self, sfi: u8, record_no: u8) -> Result<Vec<u8>, ApduError<T::Error>> {
        if sfi > 0x1F {
            return Err(CoreError::InvalidParameter("SFI must be in 0..=31").into());
        }
        if record_no == 0 {
            return Err(CoreError::InvalidParameter("record_no must be >= 1").into());
        }
        let p2 = (sfi << 3) | 0x04;
        let cmd = CommandApdu::new(CLA_ISO7816, 0xB2, record_no, p2).with_le(0);
        self.transmit(&cmd)
    }

    /// Executes `GET DATA` (`00 CA <p1> <p2> 00`).
    ///
    /// # Errors
    /// Returns [`ApduError`] on status-word or transport failure.
    pub fn get_data(&mut self, p1: u8, p2: u8) -> Result<Vec<u8>, ApduError<T::Error>> {
        let cmd = CommandApdu::new(CLA_ISO7816, INS_GET_DATA, p1, p2).with_le(0);
        self.transmit(&cmd)
    }

    /// Verifies a PIN (`VERIFY` `00 20 00 <p2>`).
    ///
    /// On mismatch, returns `CoreError::Iso7816Status(Iso7816StatusError::VerificationFailed { retries_left })`.
    ///
    /// # Errors
    /// Returns [`ApduError`] on verification failure or transport error.
    pub fn verify_pin(&mut self, p2: u8, pin: &[u8]) -> Result<(), ApduError<T::Error>> {
        let cmd = CommandApdu::new(CLA_ISO7816, INS_VERIFY, 0x00, p2).with_data(pin);
        self.transmit(&cmd)?;
        Ok(())
    }

    /// Queries the PIN verification status using an empty `VERIFY` (`00 20 00 <p2>`).
    ///
    /// Returns [`PinStatus::Verified`] on `90 00`, or [`PinStatus::RetriesLeft`] on `63 CX`.
    ///
    /// # Errors
    /// Returns [`ApduError`] for any other status word or transport failure.
    pub fn pin_retries_left(&mut self, p2: u8) -> Result<PinStatus, ApduError<T::Error>> {
        let cmd = CommandApdu::new(CLA_ISO7816, INS_VERIFY, 0x00, p2);
        match self.transmit(&cmd) {
            Ok(_) => Ok(PinStatus::Verified),
            Err(ApduError::Core(CoreError::Iso7816Status(
                Iso7816StatusError::VerificationFailed { retries_left },
            ))) => Ok(PinStatus::RetriesLeft(retries_left)),
            Err(e) => Err(e),
        }
    }

    /// Sends a MIFARE DESFire native-wrapped APDU (`90 <ins> 00 00 [Lc <data>] 00`) and
    /// automatically chains `91 AF` (`AdditionalFrame`) responses until `91 00` (`OPERATION_OK`).
    ///
    /// Useful for commands such as `GetVersion` (`0x60`) and `GetApplicationIDs` (`0x6A`).
    ///
    /// # Errors
    /// Returns [`ApduError`] on non-`91 00` status word, excessive chaining, or transport failure.
    pub fn transmit_desfire(
        &mut self,
        ins: u8,
        data: &[u8],
    ) -> Result<Vec<u8>, ApduError<T::Error>> {
        let mut cmd = CommandApdu::new(CLA_DESFIRE, ins, 0x00, 0x00).with_le(0);
        if !data.is_empty() {
            cmd = cmd.with_data(data);
        }
        let raw = self.transmit_raw(&cmd.to_vec()?)?;
        let parsed = ResponseApduRef::parse(&raw)?;
        let mut acc = Vec::from(parsed.data);
        let mut sw1 = parsed.sw1;
        let mut sw2 = parsed.sw2;

        let mut rounds = 0u8;
        while sw1 == SW1_DESFIRE && sw2 == INS_DESFIRE_ADDITIONAL_FRAME {
            rounds = rounds.saturating_add(1);
            if rounds > MAX_GET_RESPONSE_ROUNDS {
                return Err(CoreError::ResponseChainingExceeded {
                    max_rounds: MAX_GET_RESPONSE_ROUNDS,
                }
                .into());
            }
            let next_cmd =
                CommandApdu::new(CLA_DESFIRE, INS_DESFIRE_ADDITIONAL_FRAME, 0x00, 0x00).with_le(0);
            let more = self.transmit_raw(&next_cmd.to_vec()?)?;
            let more_parsed = ResponseApduRef::parse(&more)?;
            acc.extend_from_slice(more_parsed.data);
            sw1 = more_parsed.sw1;
            sw2 = more_parsed.sw2;
        }

        if sw1 == SW1_DESFIRE && sw2 == 0x00 {
            return Ok(acc);
        }
        Err(CoreError::Iso7816Status(
            Iso7816StatusError::from_sw(sw1, sw2).unwrap_or(Iso7816StatusError::Other { sw1, sw2 }),
        )
        .into())
    }

    /// Reads an NFC Forum Type 4 Tag NDEF message over ISO/IEC 7816-4.
    ///
    /// Selects the NDEF application (`D2 76 00 00 85 01 01`), reads the Capability Container
    /// (`EF E103`) to locate the NDEF File ID (default `0xE104`), and returns the NDEF payload.
    /// Automatically tries both `P1=0x00` (NFC Forum Type 4 v2.0) and `P1=0x02` (`SELECT EF`)
    /// for broad tag and Android HCE compatibility.
    ///
    /// # Errors
    /// Returns [`ApduError`] if selection, CC parsing, or `READ BINARY` fails.
    pub fn read_type4_ndef(&mut self) -> Result<Vec<u8>, ApduError<T::Error>> {
        self.select_aid_with_fci(AID_NDEF_TYPE4)?;
        self.select_ef_compat(EF_TYPE4_CC)?;
        let cc = self.read_binary(0, 15)?;
        let ndef_fid = parse_type4_cc_ndef_fid(&cc).unwrap_or(EF_TYPE4_NDEF_DEFAULT);
        self.select_ef_compat(ndef_fid)?;
        let hdr = self.read_binary(0, 2)?;
        if hdr.len() < 2 {
            return Err(CoreError::InvalidFrameLength {
                expected: 2,
                actual: hdr.len(),
            }
            .into());
        }
        let nlen = usize::from(u16::from_be_bytes([hdr[0], hdr[1]]));
        if nlen == 0 {
            return Ok(Vec::new());
        }
        if nlen > MAX_READ_BINARY_CAPACITY {
            return Err(CoreError::InvalidParameter(
                "Type 4 NDEF length exceeds safe limit (32768 B)",
            )
            .into());
        }
        self.read_binary(2, nlen)
    }

    /// Selects an EF by 2-byte FID, trying `00 A4 00 0C` (Type 4 v2.0) first and falling back
    /// to `00 A4 02 0C` if the card rejects `P1=0x00`.
    fn select_ef_compat(&mut self, ef_id: u16) -> Result<(), ApduError<T::Error>> {
        let fid = ef_id.to_be_bytes();
        let cmd_p1_00 = CommandApdu::new(CLA_ISO7816, INS_SELECT, 0x00, 0x0C).with_data(&fid);
        if self.transmit(&cmd_p1_00).is_ok() {
            return Ok(());
        }
        self.select_ef(ef_id)
    }
}

/// Extracts the 2-byte NDEF File ID from TLV tag `0x04` inside an NFC Forum Type 4 CC file.
#[cfg(feature = "alloc")]
fn parse_type4_cc_ndef_fid(cc: &[u8]) -> Option<u16> {
    if cc.len() < 7 {
        return None;
    }
    let mut i = 7;
    while i + 2 <= cc.len() {
        let tag = cc[i];
        let len = usize::from(cc[i + 1]);
        i += 2;
        if i + len > cc.len() {
            break;
        }
        if tag == 0x04 && len >= 6 {
            return Some(u16::from_be_bytes([cc[i], cc[i + 1]]));
        }
        i += len;
    }
    None
}

#[cfg(all(test, feature = "alloc"))]
mod tests {
    use super::*;
    use alloc::vec;

    struct MockIsoCard {
        selected_ef: u16,
        cc: Vec<u8>,
        ndef_file: Vec<u8>,
        desfire_step: usize,
    }

    impl ApduTransport for MockIsoCard {
        type Error = &'static str;

        fn transmit_apdu(&mut self, apdu: &[u8]) -> Result<Vec<u8>, Self::Error> {
            // DESFire GetVersion (90 60) + 2x AdditionalFrame (90 AF)
            if apdu.starts_with(&[0x90, 0x60]) {
                self.desfire_step = 1;
                return Ok(vec![0x04, 0x01, 0x01, 0x01, 0x00, 0x18, 0x05, 0x91, 0xAF]);
            }
            if apdu.starts_with(&[0x90, 0xAF]) {
                self.desfire_step += 1;
                return if self.desfire_step == 2 {
                    Ok(vec![0x04, 0x01, 0x01, 0x01, 0x04, 0x18, 0x05, 0x91, 0xAF])
                } else {
                    Ok(vec![0x04, 0xAA, 0xBB, 0xCC, 0x91, 0x00])
                };
            }
            // PC/SC GET DATA (UID)
            if apdu == [0xFF, 0xCA, 0x00, 0x00, 0x00] {
                return Ok(vec![0x04, 0x11, 0x22, 0x33, 0x90, 0x00]);
            }
            // READ RECORD (SFI 0x07, record 1 -> P2 = (7 << 3) | 4 = 0x3C)
            if apdu == [0x00, 0xB2, 0x01, 0x3C, 0x00] {
                return Ok(vec![0xAA, 0xBB, 0xCC, 0x90, 0x00]);
            }
            // SELECT AID
            if apdu.starts_with(&[0x00, 0xA4, 0x04]) {
                return Ok(vec![0x90, 0x00]);
            }
            // SELECT EF
            if apdu.starts_with(&[0x00, 0xA4, 0x02]) && apdu.len() >= 7 {
                self.selected_ef = u16::from_be_bytes([apdu[5], apdu[6]]);
                return Ok(vec![0x90, 0x00]);
            }
            // READ BINARY
            if apdu.starts_with(&[0x00, 0xB0]) && apdu.len() >= 5 {
                let off = usize::from(u16::from_be_bytes([apdu[2], apdu[3]]));
                let le = usize::from(apdu[4]);
                let src = if self.selected_ef == EF_TYPE4_CC {
                    &self.cc
                } else {
                    &self.ndef_file
                };
                let end = (off + le).min(src.len());
                let mut rsp = src[off..end].to_vec();
                rsp.extend_from_slice(&[0x90, 0x00]);
                return Ok(rsp);
            }
            Ok(vec![0x6A, 0x82])
        }
    }

    #[test]
    fn desfire_chaining_and_type4_ndef_read() {
        let payload = b"\xD1\x01\x0B\x55\x04nfctap.dev";
        let mut ndef_file = (payload.len() as u16).to_be_bytes().to_vec();
        ndef_file.extend_from_slice(payload);
        let cc = vec![
            0x00, 0x0F, 0x20, 0x00, 0xFF, 0x00, 0xFF, 0x04, 0x06, 0xE1, 0x04, 0x01, 0x00, 0x00,
            0x00,
        ];
        let mut iso = Iso7816Card::new(MockIsoCard {
            selected_ef: 0,
            cc,
            ndef_file,
            desfire_step: 0,
        });

        let ver = iso.transmit_desfire(0x60, &[]).unwrap();
        assert_eq!(ver.len(), 18);

        let ndef = iso.read_type4_ndef().unwrap();
        assert_eq!(ndef, payload);

        assert_eq!(iso.uid().unwrap(), vec![0x04, 0x11, 0x22, 0x33]);
        assert_eq!(iso.read_record(0x07, 1).unwrap(), vec![0xAA, 0xBB, 0xCC]);
        assert!(iso.read_record(0x20, 1).is_err());
        assert!(iso.read_record(0x07, 0).is_err());
    }
}
