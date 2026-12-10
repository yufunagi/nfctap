//! Zero-allocation (`#![no_std]`, no-`alloc`) Type F (JIS X 6319-4:2026) card API.
//!
//! Uses caller-provided scratch buffers for framing and decoding so embedded targets
//! (such as `embassy` or `RTIC`) can perform high-level Type F operations without a heap.

use thiserror::Error;

use crate::error::CoreError;

use super::commands::{
    decode_read_response, decode_req_response, decode_request_response,
    decode_request_service_response, decode_request_system_code_response, decode_write_response,
    encode_read, encode_req, encode_request_response, encode_request_service,
    encode_request_system_code, encode_write,
};
use super::timing::CommandTiming;
use super::types::{
    BlockElement, FileId, PiccId, PiccMode, PollResponse, RequestCode, ResponseTimeDescriptor,
    ServiceCode, SystemCode, TimeSlot,
};

#[cfg(feature = "alloc")]
use super::card::TypeFTransport;

/// Combined protocol and transport error type for Type F card operations.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum TypeFError<E> {
    #[error(transparent)]
    Core(#[from] CoreError),
    #[error("transport error: {0}")]
    Transport(E),
}

/// Zero-allocation transparent frame transport trait for Type F (JIS X 6319-4) cards.
///
/// `tx` is a `LEN`-prefixed JIS X 6319-4 information field (up to 255 bytes).
/// Implementations write the received `LEN`-prefixed response frame into `rx` and return
/// the number of bytes written.
///
/// # Errors
/// Returns `Self::Error` on underlying transport failure.
pub trait RawTypeFTransport {
    type Error;

    fn transceive_raw(
        &mut self,
        tx: &[u8],
        rx: &mut [u8],
        timeout_us: u64,
    ) -> Result<usize, Self::Error>;
}

impl<T: RawTypeFTransport + ?Sized> RawTypeFTransport for &mut T {
    type Error = T::Error;

    fn transceive_raw(
        &mut self,
        tx: &[u8],
        rx: &mut [u8],
        timeout_us: u64,
    ) -> Result<usize, Self::Error> {
        (**self).transceive_raw(tx, rx, timeout_us)
    }
}

/// Bridge adapting an `alloc`-based [`TypeFTransport`] to [`RawTypeFTransport`].
#[cfg(feature = "alloc")]
#[derive(Debug)]
pub struct TypeFTransportAdapter<T>(pub T);

#[cfg(feature = "alloc")]
impl<T> TypeFTransportAdapter<T> {
    /// Wraps a [`TypeFTransport`] so it can be used with [`RawTypeFCard`].
    pub const fn new(inner: T) -> Self {
        Self(inner)
    }

    /// Consumes the adapter and returns the underlying transport.
    pub fn into_inner(self) -> T {
        self.0
    }
}

#[cfg(feature = "alloc")]
impl<T: TypeFTransport> RawTypeFTransport for TypeFTransportAdapter<T> {
    type Error = TypeFError<T::Error>;

    fn transceive_raw(
        &mut self,
        tx: &[u8],
        rx: &mut [u8],
        timeout_us: u64,
    ) -> Result<usize, Self::Error> {
        let rsp = self
            .0
            .transceive(tx, timeout_us)
            .map_err(TypeFError::Transport)?;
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

/// Zero-allocation Type F (JIS X 6319-4:2026) card handle using caller-provided buffers.
///
/// Recommended scratch buffer sizes are `255` bytes (`MAX_INFO_FIELD_LEN`) for both
/// `tx_buf` and `rx_buf`, though smaller buffers are accepted as long as they fit the
/// commands and responses you issue (undersized buffers return [`CoreError::BufferTooSmall`]).
#[derive(Debug)]
pub struct RawTypeFCard<'a, T> {
    transport: T,
    tx_buf: &'a mut [u8],
    rx_buf: &'a mut [u8],
    picc_id: Option<PiccId>,
    response_time: ResponseTimeDescriptor,
}

impl<'a, T> RawTypeFCard<'a, T> {
    /// Creates an unpolled zero-allocation card handle.
    pub fn new(transport: T, tx_buf: &'a mut [u8], rx_buf: &'a mut [u8]) -> Self {
        Self {
            transport,
            tx_buf,
            rx_buf,
            picc_id: None,
            response_time: ResponseTimeDescriptor::DEFAULT_SAFE,
        }
    }

    /// Creates a zero-allocation card handle with a known PICC ID and response time descriptor.
    pub fn with_identity(
        transport: T,
        picc_id: PiccId,
        response_time: ResponseTimeDescriptor,
        tx_buf: &'a mut [u8],
        rx_buf: &'a mut [u8],
    ) -> Self {
        Self {
            transport,
            tx_buf,
            rx_buf,
            picc_id: Some(picc_id),
            response_time,
        }
    }

    /// Returns the captured PICC identifier (IDm), if polled.
    pub const fn picc_id(&self) -> Option<PiccId> {
        self.picc_id
    }

    /// Returns the active response time descriptor (PMm).
    pub const fn response_time(&self) -> ResponseTimeDescriptor {
        self.response_time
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

    fn require_picc_id(&self) -> Result<PiccId, CoreError> {
        self.picc_id.ok_or(CoreError::InvalidParameter(
            "PICC not polled yet; call polling() first",
        ))
    }
}

impl<T: RawTypeFTransport> RawTypeFCard<'_, T> {
    fn transceive(
        &mut self,
        tx_len: usize,
        timing: CommandTiming,
    ) -> Result<usize, TypeFError<T::Error>> {
        if tx_len > self.tx_buf.len() {
            return Err(CoreError::BufferTooSmall {
                needed: tx_len,
                available: self.tx_buf.len(),
            }
            .into());
        }
        let timeout_us = self.response_time.timeout_us(timing);
        let rx_len = self
            .transport
            .transceive_raw(&self.tx_buf[..tx_len], self.rx_buf, timeout_us)
            .map_err(TypeFError::Transport)?;
        if rx_len > self.rx_buf.len() {
            return Err(CoreError::BufferTooSmall {
                needed: rx_len,
                available: self.rx_buf.len(),
            }
            .into());
        }
        Ok(rx_len)
    }

    /// Executes `REQ` (Polling, `0x00`), caching the returned PICC ID and Response Time Descriptor.
    ///
    /// # Errors
    /// Returns [`TypeFError`] on buffer-size, framing, or transport failure.
    pub fn polling(
        &mut self,
        system_code: SystemCode,
        request_code: RequestCode,
        time_slot: TimeSlot,
    ) -> Result<PollResponse, TypeFError<T::Error>> {
        let tx_len = encode_req(system_code, request_code, time_slot, self.tx_buf)?;
        let rx_len = self.transceive(tx_len, CommandTiming::Anticollision(time_slot))?;
        let rsp = decode_req_response(&self.rx_buf[..rx_len], request_code)?;
        self.picc_id = Some(rsp.picc_id);
        self.response_time = rsp.response_time;
        Ok(rsp)
    }

    /// Queries key versions for `files` (`RequestService`, `0x02`) into `out_versions`.
    ///
    /// Returns the number of version entries written.
    ///
    /// # Errors
    /// Returns [`TypeFError`] if not polled, `out_versions` is too small, or on protocol/transport error.
    pub fn request_service(
        &mut self,
        files: &[FileId],
        out_versions: &mut [Option<u16>],
    ) -> Result<usize, TypeFError<T::Error>> {
        let id = self.require_picc_id()?;
        let tx_len = encode_request_service(id, files, self.tx_buf)?;
        let rx_len = self.transceive(
            tx_len,
            CommandTiming::RequestService {
                file_count: files.len(),
            },
        )?;
        let count =
            decode_request_service_response(&self.rx_buf[..rx_len], Some(id), out_versions)?;
        Ok(count)
    }

    /// Queries the card's current mode (`RequestResponse`, `0x04`).
    ///
    /// # Errors
    /// Returns [`TypeFError`] if not polled or on protocol/transport error.
    pub fn current_mode(&mut self) -> Result<PiccMode, TypeFError<T::Error>> {
        let id = self.require_picc_id()?;
        let tx_len = encode_request_response(id, self.tx_buf)?;
        let rx_len = self.transceive(tx_len, CommandTiming::RequestResponse)?;
        let mode = decode_request_response(&self.rx_buf[..rx_len], Some(id))?;
        Ok(mode)
    }

    /// Reads plaintext blocks (`Read Without Encryption`, `0x06`) directly into `out_blocks`.
    ///
    /// Returns the number of 16-byte blocks written.
    ///
    /// # Errors
    /// Returns [`TypeFError`] if not polled, buffers are too small, the card reports a status flag error,
    /// or on transport failure.
    pub fn read_without_encryption(
        &mut self,
        services: &[ServiceCode],
        blocks: &[BlockElement],
        out_blocks: &mut [[u8; 16]],
    ) -> Result<usize, TypeFError<T::Error>> {
        let id = self.require_picc_id()?;
        if out_blocks.len() < blocks.len() {
            return Err(CoreError::BufferTooSmall {
                needed: blocks.len(),
                available: out_blocks.len(),
            }
            .into());
        }
        let tx_len = encode_read(id, services, blocks, self.tx_buf)?;
        let rx_len = self.transceive(
            tx_len,
            CommandTiming::Read {
                block_count: blocks.len(),
            },
        )?;
        let count = decode_read_response(&self.rx_buf[..rx_len], Some(id), out_blocks)?;
        Ok(count)
    }

    /// Writes plaintext blocks (`Write Without Encryption`, `0x08`).
    ///
    /// # Errors
    /// Returns [`TypeFError`] if not polled, buffers are too small, the card reports a status flag error,
    /// or on transport failure.
    pub fn write_without_encryption(
        &mut self,
        services: &[ServiceCode],
        blocks: &[BlockElement],
        data: &[[u8; 16]],
    ) -> Result<(), TypeFError<T::Error>> {
        let id = self.require_picc_id()?;
        let tx_len = encode_write(id, services, blocks, data, self.tx_buf)?;
        let rx_len = self.transceive(
            tx_len,
            CommandTiming::Write {
                block_count: blocks.len(),
            },
        )?;
        decode_write_response(&self.rx_buf[..rx_len], Some(id))?;
        Ok(())
    }

    /// Lists system codes supported by the PICC (`RequestSystemCode`, `0x0C`) into `out`.
    ///
    /// Returns the number of [`SystemCode`] entries written.
    ///
    /// # Errors
    /// Returns [`TypeFError`] if not polled, `out` is too small, or on protocol/transport error.
    pub fn request_system_code(
        &mut self,
        out: &mut [SystemCode],
    ) -> Result<usize, TypeFError<T::Error>> {
        let id = self.require_picc_id()?;
        let tx_len = encode_request_system_code(id, self.tx_buf)?;
        let rx_len = self.transceive(tx_len, CommandTiming::RequestResponse)?;
        let count = decode_request_system_code_response(&self.rx_buf[..rx_len], Some(id), out)?;
        Ok(count)
    }
}
