//! High-level Type F (JIS X 6319-4:2026) card API and typestate encrypted session.
//!
//! Available when the `alloc` feature is enabled.

use alloc::vec;
use alloc::vec::Vec;
use core::marker::PhantomData;

pub use super::raw::TypeFError;
use crate::error::CoreError;

use super::commands::{
    decode_attr_response, decode_authentication1_response, decode_authentication2_response,
    decode_extended_response, decode_hlt_response, decode_read_response, decode_req_response,
    decode_request_response, decode_request_service_response, decode_request_system_code_response,
    decode_search_service_code_response, decode_secure_read_plaintext,
    decode_secure_response_frame, decode_secure_write_plaintext, decode_tne_activation_response,
    decode_tne_capability_response, decode_tne_nonce_exchange_response,
    decode_tne_timing_exchange_response, decode_vendor_response, decode_write_response,
    decode_wup_response, encode_attr, encode_authentication1, encode_authentication2,
    encode_extended_command, encode_hlt, encode_read, encode_req, encode_request_response,
    encode_request_service, encode_request_system_code, encode_search_service_code,
    encode_secure_command_frame, encode_secure_read_plaintext, encode_secure_write_plaintext,
    encode_tne_activation, encode_tne_capability, encode_tne_nonce_exchange,
    encode_tne_timing_exchange, encode_vendor_command, encode_write, encode_wup,
};
use super::crypto::{Aes128Auth, Auth2Info, AuthScheme, CipherProvider, LegacyAuth};
use super::frame::MAX_INFO_FIELD_LEN;
use super::timing::CommandTiming;
use super::types::{
    AccessMode, AttrParams, AttrResponseHeader, BlockElement, CashbackBlock, DecrementBlock,
    FileId, PiccId, PiccMode, PollResponse, PurseBlock, RequestCode, ResponseTimeDescriptor,
    SearchServiceEntry, ServiceCode, SystemCode, TimeSlot, TneActivation, TneCapability, TneResult,
    WakeupResponse,
};

/// Default safe block count per `Read` command used by [`TypeFCard::read_blocks`].
///
/// Most Type F cards guarantee at least 4 blocks per single `Read` command.
/// Larger requests are automatically split into chunks of this size.
pub const DEFAULT_READ_CHUNK_SIZE: usize = 4;

/// Transparent frame transport trait for Type F (JIS X 6319-4) cards.
///
/// `frame` is a `LEN`-prefixed JIS X 6319-4 information field (up to 255 bytes).
/// `timeout_us` is the maximum response timeout in microseconds.
pub trait TypeFTransport {
    type Error;

    fn transceive(&mut self, frame: &[u8], timeout_us: u64) -> Result<Vec<u8>, Self::Error>;
}

/// Owned `ATTR` response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttrResponse {
    pub header: AttrResponseHeader,
    pub infr: Vec<u8>,
}

/// Options controlling Annex G TNE proximity verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TneOptions {
    /// Whether to run step a (`TNE_Capability`; default: `true`).
    pub check_capability: bool,
    /// Whether to run step d (`TNE_TimingExchange`; default: `true`).
    pub exchange_timing: bool,
}

impl Default for TneOptions {
    fn default() -> Self {
        Self {
            check_capability: true,
            exchange_timing: true,
        }
    }
}

/// Type F (JIS X 6319-4:2026) card handle in Mode 0 (plaintext).
///
/// Mutual authentication borrows this handle into [`SecureTypeFCard`] (Mode 2 / Mode 2 New),
/// preventing accidental plaintext `Read`/`Write` calls while an encrypted session is active.
#[derive(Debug)]
pub struct TypeFCard<T> {
    transport: T,
    picc_id: Option<PiccId>,
    response_time: ResponseTimeDescriptor,
}

impl<T> TypeFCard<T> {
    /// Creates an unpolled card handle (call `poll` or `wakeup` to capture the PICC ID).
    pub const fn new(transport: T) -> Self {
        Self {
            transport,
            picc_id: None,
            response_time: ResponseTimeDescriptor::DEFAULT_SAFE,
        }
    }

    /// Creates a card handle with a known PICC identifier and response time descriptor.
    pub const fn with_identity(
        transport: T,
        picc_id: PiccId,
        response_time: ResponseTimeDescriptor,
    ) -> Self {
        Self {
            transport,
            picc_id: Some(picc_id),
            response_time,
        }
    }

    pub const fn picc_id(&self) -> Option<PiccId> {
        self.picc_id
    }

    pub const fn response_time(&self) -> ResponseTimeDescriptor {
        self.response_time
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

    fn require_picc_id(&self) -> Result<PiccId, CoreError> {
        self.picc_id.ok_or(CoreError::InvalidParameter(
            "PICC not polled yet; call poll() or wakeup() first",
        ))
    }
}

impl<T: TypeFTransport> TypeFCard<T> {
    fn send(
        &mut self,
        frame: &[u8],
        timing: CommandTiming,
    ) -> Result<Vec<u8>, TypeFError<T::Error>> {
        let timeout_us = self.response_time.timeout_us(timing);
        self.transport
            .transceive(frame, timeout_us)
            .map_err(TypeFError::Transport)
    }

    // ------------------------------------------------------------------------
    // 捕捉・状態遷移制御（REQ / WUP / HLT / ATTR）
    // ------------------------------------------------------------------------

    /// Polls a PICC via `REQ` (`0x00`) and stores its PICC ID and response time descriptor.
    pub fn poll(
        &mut self,
        system_code: impl Into<SystemCode>,
        request_code: RequestCode,
        time_slot: TimeSlot,
    ) -> Result<PollResponse, TypeFError<T::Error>> {
        let mut buf = [0u8; 16];
        let len = encode_req(system_code.into(), request_code, time_slot, &mut buf)?;
        let rsp = self.send(&buf[..len], CommandTiming::Anticollision(time_slot))?;
        let parsed = decode_req_response(&rsp, request_code)?;
        self.picc_id = Some(parsed.picc_id);
        self.response_time = parsed.response_time;
        Ok(parsed)
    }

    /// Wakes a halted PICC via `WUP` (`0xD604`, 1 time slot).
    pub fn wakeup(
        &mut self,
        system_code: impl Into<SystemCode>,
    ) -> Result<WakeupResponse, TypeFError<T::Error>> {
        self.wakeup_with_slot(system_code, TimeSlot::Slots1)
    }

    /// Wakes a halted PICC via `WUP` (`0xD604`) with an explicit time-slot count.
    pub fn wakeup_with_slot(
        &mut self,
        system_code: impl Into<SystemCode>,
        time_slot: TimeSlot,
    ) -> Result<WakeupResponse, TypeFError<T::Error>> {
        let mut buf = [0u8; 16];
        let len = encode_wup(system_code.into(), time_slot, &mut buf)?;
        let rsp = self.send(&buf[..len], CommandTiming::Anticollision(time_slot))?;
        let parsed = decode_wup_response(&rsp)?;
        self.picc_id = Some(parsed.picc_id);
        self.response_time = parsed.response_time;
        Ok(parsed)
    }

    /// Transitions the PICC to HALT state via `HLT` (`0xD602`).
    pub fn halt(&mut self) -> Result<(), TypeFError<T::Error>> {
        let picc_id = self.require_picc_id()?;
        let mut buf = [0u8; 16];
        let len = encode_hlt(picc_id, &mut buf)?;
        let rsp = self.send(&buf[..len], CommandTiming::ExtendedDefault)?;
        decode_hlt_response(&rsp, Some(picc_id))?;
        Ok(())
    }

    /// Activates ISO/IEC 14443-4 higher-layer protocol via `ATTR` (`0xD600`).
    pub fn activate_iso14443_4(
        &mut self,
        params: &AttrParams<'_>,
    ) -> Result<AttrResponse, TypeFError<T::Error>> {
        let picc_id = self.require_picc_id()?;
        let mut buf = [0u8; MAX_INFO_FIELD_LEN];
        let len = encode_attr(picc_id, params, &mut buf)?;
        let rsp = self.send(&buf[..len], CommandTiming::ExtendedDefault)?;
        let (header, infr) = decode_attr_response(&rsp)?;
        Ok(AttrResponse {
            header,
            infr: infr.to_vec(),
        })
    }

    // ------------------------------------------------------------------------
    // 状態確認（RequestService / RequestResponse）
    // ------------------------------------------------------------------------

    /// Queries area/service existence and key versions via `RequestService` (`0x02`).
    ///
    /// Absent files (`0xFFFF`) are returned as `None`.
    pub fn exists_services(
        &mut self,
        files: &[u16],
    ) -> Result<Vec<Option<u16>>, TypeFError<T::Error>> {
        let picc_id = self.require_picc_id()?;
        let file_ids: Vec<FileId> = files.iter().copied().map(FileId).collect();
        let mut buf = [0u8; MAX_INFO_FIELD_LEN];
        let len = encode_request_service(picc_id, &file_ids, &mut buf)?;
        let rsp = self.send(
            &buf[..len],
            CommandTiming::RequestService {
                file_count: file_ids.len(),
            },
        )?;
        let mut out = vec![None; file_ids.len()];
        let count = decode_request_service_response(&rsp, Some(picc_id), &mut out)?;
        out.truncate(count);
        Ok(out)
    }

    /// Queries the current PICC mode via `RequestResponse` (`0x04`).
    pub fn current_mode(&mut self) -> Result<PiccMode, TypeFError<T::Error>> {
        let picc_id = self.require_picc_id()?;
        let mut buf = [0u8; 16];
        let len = encode_request_response(picc_id, &mut buf)?;
        let rsp = self.send(&buf[..len], CommandTiming::RequestResponse)?;
        Ok(decode_request_response(&rsp, Some(picc_id))?)
    }

    /// Queries a single area/service entry at `index` via `Search Service Code` (`0x0A`).
    ///
    /// Returns `Ok(None)` when the card signals end-of-table (`0xFFFF`).
    ///
    /// # Errors
    /// - `CoreError::InvalidParameter` if the card has not been polled yet
    /// - Malformed response frame or transport failure
    pub fn search_service_code(
        &mut self,
        index: u16,
    ) -> Result<Option<SearchServiceEntry>, TypeFError<T::Error>> {
        let picc_id = self.require_picc_id()?;
        let mut buf = [0u8; 16];
        let len = encode_search_service_code(picc_id, index, &mut buf)?;
        let rsp = self.send(&buf[..len], CommandTiming::RequestService { file_count: 1 })?;
        Ok(decode_search_service_code_response(&rsp, Some(picc_id))?)
    }

    /// Enumerates all area and service entries via `Search Service Code` (`0x0A`) from index `0`
    /// until end-of-table (`0xFFFF`).
    ///
    /// Capped at 1024 entries to guard against malformed cards.
    ///
    /// # Errors
    /// - `CoreError::InvalidParameter` if the card has not been polled yet
    /// - Transport failure or malformed response during enumeration
    pub fn list_services(&mut self) -> Result<Vec<SearchServiceEntry>, TypeFError<T::Error>> {
        const MAX_ENTRIES: u16 = 1024;
        let mut entries = Vec::new();
        for index in 0..MAX_ENTRIES {
            match self.search_service_code(index)? {
                Some(entry) => entries.push(entry),
                None => break,
            }
        }
        Ok(entries)
    }

    /// Queries all system codes on the card via `Request System Code` (`0x0C`).
    ///
    /// # Errors
    /// - `CoreError::InvalidParameter` if the card has not been polled yet
    /// - Card does not support `0x0C` or transport failure
    pub fn request_system_codes(&mut self) -> Result<Vec<SystemCode>, TypeFError<T::Error>> {
        let picc_id = self.require_picc_id()?;
        let mut buf = [0u8; 16];
        let len = encode_request_system_code(picc_id, &mut buf)?;
        let rsp = self.send(&buf[..len], CommandTiming::RequestResponse)?;
        let mut out = [SystemCode(0); 32];
        let count = decode_request_system_code_response(&rsp, Some(picc_id), &mut out)?;
        Ok(out[..count].to_vec())
    }

    // ------------------------------------------------------------------------
    // 非暗号読み書き（Read / Write）＋加減算ヘルパー
    // ------------------------------------------------------------------------

    /// Reads blocks from a single service in one `Read` (`0x06`) command with pre-flight access validation.
    ///
    /// For larger block lists, prefer [`Self::read_blocks`] or
    /// [`Self::read_blocks_chunked`].
    ///
    /// # Errors
    /// - `CoreError::InvalidParameter` if the card has not been polled yet
    /// - `CoreError::InvalidAccessControl` if the service does not permit plaintext read
    /// - `CoreError::StatusFlag` or transport failure
    pub fn read(
        &mut self,
        service_code: impl Into<ServiceCode>,
        blocks: &[u16],
    ) -> Result<Vec<[u8; 16]>, TypeFError<T::Error>> {
        let svc = service_code.into();
        svc.validate_plain_read()?;
        self.read_unchecked(svc, blocks)
    }

    /// Reads arbitrarily many blocks from a single service, automatically chunking into
    /// [`DEFAULT_READ_CHUNK_SIZE`] (4) blocks per command.
    ///
    /// Returns an empty `Vec` without transmitting if `blocks` is empty.
    ///
    /// # Errors
    /// - `CoreError::InvalidParameter` if the card has not been polled yet
    /// - `CoreError::InvalidAccessControl` if the service does not permit plaintext read
    /// - `CoreError::StatusFlag` or transport failure on any chunk
    pub fn read_blocks(
        &mut self,
        service_code: impl Into<ServiceCode>,
        blocks: &[u16],
    ) -> Result<Vec<[u8; 16]>, TypeFError<T::Error>> {
        self.read_blocks_chunked(service_code, blocks, DEFAULT_READ_CHUNK_SIZE)
    }

    /// Reads arbitrarily many blocks from a single service using an explicit `chunk_size`.
    ///
    ///
    /// # Errors
    /// - `CoreError::InvalidParameter` if `chunk_size == 0`
    /// - Any protocol or transport error as in [`Self::read_blocks`]
    pub fn read_blocks_chunked(
        &mut self,
        service_code: impl Into<ServiceCode>,
        blocks: &[u16],
        chunk_size: usize,
    ) -> Result<Vec<[u8; 16]>, TypeFError<T::Error>> {
        if chunk_size == 0 {
            return Err(CoreError::InvalidParameter("chunk_size must be >= 1").into());
        }
        let svc = service_code.into();
        svc.validate_plain_read()?;
        if blocks.is_empty() {
            return Ok(Vec::new());
        }
        let mut out = Vec::with_capacity(blocks.len());
        for chunk in blocks.chunks(chunk_size) {
            let part = self.read_unchecked(svc, chunk)?;
            out.extend_from_slice(&part);
        }
        Ok(out)
    }

    /// Reads blocks from a single service without pre-flight access control validation.
    pub fn read_unchecked(
        &mut self,
        service_code: impl Into<ServiceCode>,
        blocks: &[u16],
    ) -> Result<Vec<[u8; 16]>, TypeFError<T::Error>> {
        let svc = service_code.into();
        let elems: Vec<BlockElement> = blocks
            .iter()
            .copied()
            .map(|b| BlockElement::new(0, b))
            .collect();
        self.read_raw(&[svc], &elems)
    }

    /// Starts a multi-service `Read` batch builder.
    pub fn read_batch(&mut self) -> ReadBatch<'_, T> {
        ReadBatch {
            card: self,
            services: Vec::new(),
            blocks: Vec::new(),
            validate: true,
        }
    }

    pub(crate) fn read_raw(
        &mut self,
        services: &[ServiceCode],
        blocks: &[BlockElement],
    ) -> Result<Vec<[u8; 16]>, TypeFError<T::Error>> {
        let picc_id = self.require_picc_id()?;
        let mut buf = [0u8; MAX_INFO_FIELD_LEN];
        let len = encode_read(picc_id, services, blocks, &mut buf)?;
        let rsp = self.send(
            &buf[..len],
            CommandTiming::Read {
                block_count: blocks.len(),
            },
        )?;
        let mut out = vec![[0u8; 16]; blocks.len()];
        let count = decode_read_response(&rsp, Some(picc_id), &mut out)?;
        out.truncate(count);
        Ok(out)
    }

    /// Writes blocks to a single service in one `Write` (`0x08`) command with access validation.
    pub fn write(
        &mut self,
        service_code: impl Into<ServiceCode>,
        blocks: &[(u16, [u8; 16])],
    ) -> Result<(), TypeFError<T::Error>> {
        let svc = service_code.into();
        for &(blk, _) in blocks {
            svc.validate_plain_write(blk)?;
        }
        self.write_unchecked(svc, blocks)
    }

    /// Writes blocks to a single service without pre-flight access control validation.
    pub fn write_unchecked(
        &mut self,
        service_code: impl Into<ServiceCode>,
        blocks: &[(u16, [u8; 16])],
    ) -> Result<(), TypeFError<T::Error>> {
        let svc = service_code.into();
        let elems: Vec<BlockElement> = blocks
            .iter()
            .map(|&(b, _)| BlockElement::new(0, b))
            .collect();
        let data: Vec<[u8; 16]> = blocks.iter().map(|&(_, d)| d).collect();
        self.write_raw(&[svc], &elems, &data)
    }

    /// Starts a multi-service atomic `Write` batch builder.
    pub fn write_batch(&mut self) -> WriteBatch<'_, T> {
        WriteBatch {
            card: self,
            services: Vec::new(),
            blocks: Vec::new(),
            data: Vec::new(),
            validate: true,
        }
    }

    pub(crate) fn write_raw(
        &mut self,
        services: &[ServiceCode],
        blocks: &[BlockElement],
        data: &[[u8; 16]],
    ) -> Result<(), TypeFError<T::Error>> {
        let picc_id = self.require_picc_id()?;
        let mut buf = [0u8; MAX_INFO_FIELD_LEN];
        let len = encode_write(picc_id, services, blocks, data, &mut buf)?;
        let rsp = self.send(
            &buf[..len],
            CommandTiming::Write {
                block_count: blocks.len(),
            },
        )?;
        decode_write_response(&rsp, Some(picc_id))?;
        Ok(())
    }

    /// Reads a 16-byte purse block and decodes it into a [`PurseBlock`].
    pub fn read_purse(
        &mut self,
        service_code: impl Into<ServiceCode>,
        block: u16,
    ) -> Result<PurseBlock, TypeFError<T::Error>> {
        let svc = service_code.into();
        if let Some(ac) = svc.access_control() {
            if !ac.is_purse() {
                return Err(CoreError::InvalidAccessControl {
                    service: svc.raw(),
                    reason: "service is not a purse (add-subtract) service",
                }
                .into());
            }
        }
        let blocks = self.read(svc, &[block])?;
        let first = blocks
            .first()
            .copied()
            .ok_or(CoreError::InvalidFrameLength {
                expected: 1,
                actual: 0,
            })?;
        Ok(PurseBlock::from_bytes(first))
    }

    /// Decrements a purse block by `amount` (Section 9.5.4.3).
    pub fn decrement(
        &mut self,
        service_code: impl Into<ServiceCode>,
        block: u16,
        amount: u32,
        exec_id: [u8; 2],
    ) -> Result<(), TypeFError<T::Error>> {
        let svc = service_code.into();
        svc.validate_decrement(false)?;
        let payload = DecrementBlock::new(amount, exec_id).to_bytes();
        self.write_raw(&[svc], &[BlockElement::new(0, block)], &[payload])
    }

    /// Convenience wrapper around [`Self::poll`] using `RequestCode::None` and `TimeSlot::Slots1`.
    ///
    /// Accepts any `impl Into<SystemCode>` (such as `0x0003u16` or `SystemCode::WILDCARD`).
    pub fn poll_system(
        &mut self,
        system_code: impl Into<SystemCode>,
    ) -> Result<PollResponse, TypeFError<T::Error>> {
        self.poll(system_code.into(), RequestCode::None, TimeSlot::Slots1)
    }

    /// Reads a single 16-byte plaintext block from `service_code` at `block`.
    ///
    /// # Errors
    /// Returns [`TypeFError`] on access-control, framing, status-flag, or transport error.
    pub fn read_block(
        &mut self,
        service_code: impl Into<ServiceCode>,
        block: u16,
    ) -> Result<[u8; 16], TypeFError<T::Error>> {
        let blocks = self.read_blocks(service_code, &[block])?;
        blocks.into_iter().next().ok_or(
            CoreError::InvalidFrameLength {
                expected: 16,
                actual: 0,
            }
            .into(),
        )
    }

    /// Reads plaintext blocks across multiple services in a single JIS X 6319-4 `Read` command.
    ///
    /// Shorthand for chaining [`Self::read_batch`], `.service(...)`, and `.execute()`.
    ///
    /// # Errors
    /// Returns [`TypeFError`] on access-control, framing, limit, status-flag, or transport error.
    pub fn read_services(
        &mut self,
        services: &[(u16, &[u16])],
    ) -> Result<Vec<[u8; 16]>, TypeFError<T::Error>> {
        let mut batch = self.read_batch();
        for &(service_code, blocks) in services {
            batch = batch.service(service_code, blocks)?;
        }
        batch.execute()
    }

    /// Reads an NFC Forum Type 3 Tag (FeliCa Lite-S) NDEF message from System `0x12FC`,
    /// Service `0x000B`.
    ///
    /// Polls System `0x12FC`, parses the 16-byte Attribute Information Block (block 0) to
    /// obtain `Ln` (NDEF length), and reads the required data blocks via [`Self::read_blocks`].
    ///
    /// # Errors
    /// Returns [`TypeFError`] if polling, block reading, or AIB validation fails.
    pub fn read_type3_ndef(&mut self) -> Result<Vec<u8>, TypeFError<T::Error>> {
        const SYSTEM_NDEF_TYPE3: SystemCode = SystemCode::new(0x12FC);
        const SERVICE_NDEF_READ: u16 = 0x000B;
        const MAX_TYPE3_NDEF_LEN: usize = 32_768;

        self.poll(SYSTEM_NDEF_TYPE3, RequestCode::None, TimeSlot::Slots1)?;
        let aib_blocks = self.read_blocks(SERVICE_NDEF_READ, &[0])?;
        let aib = aib_blocks.first().ok_or(CoreError::InvalidFrameLength {
            expected: 16,
            actual: 0,
        })?;
        let nlen =
            ((usize::from(aib[11])) << 16) | ((usize::from(aib[12])) << 8) | usize::from(aib[13]);
        if nlen == 0 {
            return Ok(Vec::new());
        }
        if nlen > MAX_TYPE3_NDEF_LEN {
            return Err(CoreError::InvalidParameter(
                "Type 3 NDEF length exceeds safe limit (32768 B)",
            )
            .into());
        }
        let block_count = nlen.div_ceil(16);
        let indices: Vec<u16> = (1..=(block_count as u16)).collect();
        let data_blocks = self.read_blocks(SERVICE_NDEF_READ, &indices)?;
        let mut raw = Vec::with_capacity(nlen);
        for blk in &data_blocks {
            raw.extend_from_slice(blk);
        }
        raw.truncate(nlen);
        Ok(raw)
    }

    /// Applies a cashback (add) of `amount` to a purse block within the previous decrement (Section 9.5.4.4).
    ///
    /// Automatically sets the cashback access mode (`0b001`) on the block element.
    pub fn cashback(
        &mut self,
        service_code: impl Into<ServiceCode>,
        block: u16,
        amount: u32,
        exec_id: [u8; 2],
    ) -> Result<(), TypeFError<T::Error>> {
        let svc = service_code.into();
        svc.validate_cashback(false)?;
        let payload = CashbackBlock::new(amount, exec_id).to_bytes();
        let elem = BlockElement::with_access_mode(0, AccessMode::Cashback, block);
        self.write_raw(&[svc], &[elem], &[payload])
    }

    // ------------------------------------------------------------------------
    // 相互認証（Mode 0 -> Mode 2 / Mode 2 New）
    // ------------------------------------------------------------------------

    /// Performs legacy mutual authentication (`0x10` + `0x12`) and returns a Mode 2 session.
    ///
    pub fn authenticate<'a, C: CipherProvider>(
        &'a mut self,
        services: &[u16],
        cipher: &'a mut C,
    ) -> Result<SecureTypeFCard<'a, T, LegacyAuth, C>, TypeFError<T::Error>> {
        self.authenticate_impl::<LegacyAuth, C>(&[], services, cipher)
    }

    /// Performs legacy mutual authentication including explicit area file identifiers.
    pub fn authenticate_with_areas<'a, C: CipherProvider>(
        &'a mut self,
        areas: &[u16],
        services: &[u16],
        cipher: &'a mut C,
    ) -> Result<SecureTypeFCard<'a, T, LegacyAuth, C>, TypeFError<T::Error>> {
        self.authenticate_impl::<LegacyAuth, C>(areas, services, cipher)
    }

    /// Performs AES-128 mutual authentication (`0x40` + `0x42`) and returns a Mode 2 New session.
    ///
    pub fn authenticate_aes<'a, C: CipherProvider>(
        &'a mut self,
        services: &[u16],
        cipher: &'a mut C,
    ) -> Result<SecureTypeFCard<'a, T, Aes128Auth, C>, TypeFError<T::Error>> {
        self.authenticate_impl::<Aes128Auth, C>(&[], services, cipher)
    }

    /// Performs AES-128 mutual authentication including explicit area file identifiers.
    pub fn authenticate_aes_with_areas<'a, C: CipherProvider>(
        &'a mut self,
        areas: &[u16],
        services: &[u16],
        cipher: &'a mut C,
    ) -> Result<SecureTypeFCard<'a, T, Aes128Auth, C>, TypeFError<T::Error>> {
        self.authenticate_impl::<Aes128Auth, C>(areas, services, cipher)
    }

    fn authenticate_impl<'a, S: AuthScheme, C: CipherProvider>(
        &'a mut self,
        areas: &[u16],
        services: &[u16],
        cipher: &'a mut C,
    ) -> Result<SecureTypeFCard<'a, T, S, C>, TypeFError<T::Error>> {
        if services.is_empty() || services.len() > 16 {
            return Err(CoreError::InvalidParameter(
                "authentication requires 1..=16 service identifiers",
            )
            .into());
        }
        let picc_id = self.require_picc_id()?;

        let mut all_files = Vec::with_capacity(areas.len() + services.len());
        for &a in areas {
            all_files.push(FileId(a));
        }
        let service_codes: Vec<ServiceCode> = services.iter().copied().map(ServiceCode).collect();
        for &s in &service_codes {
            all_files.push(FileId::from(s));
        }

        // Step 1: Authentication1 / NewAuthentication1
        let mut auth1_params = [0u8; MAX_INFO_FIELD_LEN];
        let auth1_params_len = cipher.build_auth1_params(picc_id, &all_files, &mut auth1_params)?;
        let auth1_slice = auth1_params
            .get(..auth1_params_len)
            .ok_or(CoreError::Crypto(
                "build_auth1_params returned out-of-bounds length",
            ))?;
        let mut frame = [0u8; MAX_INFO_FIELD_LEN];
        let frame_len = encode_authentication1(
            S::CMD_AUTH1,
            picc_id,
            S::AUTH_DESCRIPTOR,
            auth1_slice,
            &mut frame,
        )?;
        let rsp1 = self.send(
            &frame[..frame_len],
            CommandTiming::Authentication1 {
                file_count: all_files.len(),
            },
        )?;
        let rsp1_params = decode_authentication1_response(&rsp1, S::RSP_AUTH1, Some(picc_id))?;

        // Step 2: Authentication2 / NewAuthentication2
        let mut auth2_params = [0u8; MAX_INFO_FIELD_LEN];
        let auth2_params_len =
            cipher.verify_auth1_and_build_auth2(picc_id, rsp1_params, &mut auth2_params)?;
        let auth2_slice = auth2_params
            .get(..auth2_params_len)
            .ok_or(CoreError::Crypto(
                "verify_auth1_and_build_auth2 returned out-of-bounds length",
            ))?;
        let frame2_len = encode_authentication2(S::CMD_AUTH2, picc_id, auth2_slice, &mut frame)?;
        let rsp2 = self.send(&frame[..frame2_len], CommandTiming::Authentication2)?;
        let rsp2_params = decode_authentication2_response(&rsp2, S::RSP_AUTH2)?;
        let auth2_info = cipher.verify_auth2(picc_id, rsp2_params)?;

        Ok(SecureTypeFCard {
            card: self,
            cipher,
            authenticated_services: service_codes,
            auth2_info,
            _scheme: PhantomData,
        })
    }

    // ------------------------------------------------------------------------
    // リレー攻撃対策機構（附属書 G: TNE 法）
    // ------------------------------------------------------------------------

    /// Queries TNE capability via `TNE_Capability` (`0xD610`).
    pub fn tne_capability(&mut self) -> Result<TneCapability, TypeFError<T::Error>> {
        let picc_id = self.require_picc_id()?;
        let mut buf = [0u8; 16];
        let len = encode_tne_capability(picc_id, &mut buf)?;
        let rsp = self.send(&buf[..len], CommandTiming::ExtendedDefault)?;
        Ok(decode_tne_capability_response(&rsp, Some(picc_id))?)
    }

    /// Activates TNE on the PICC via `TNE_Activation` (`0xD612`).
    pub fn tne_activation(&mut self) -> Result<TneActivation, TypeFError<T::Error>> {
        let picc_id = self.require_picc_id()?;
        let mut buf = [0u8; 16];
        let len = encode_tne_activation(picc_id, &mut buf)?;
        let rsp = self.send(&buf[..len], CommandTiming::ExtendedDefault)?;
        Ok(decode_tne_activation_response(&rsp, Some(picc_id))?)
    }

    /// Exchanges nonces via `TNE_NonceExchange` (`0xD614`, fixed 65,535 µs timeout per errata).
    pub fn tne_nonce_exchange(
        &mut self,
        pcd_nonce: [u8; 4],
    ) -> Result<[u8; 4], TypeFError<T::Error>> {
        let picc_id = self.require_picc_id()?;
        let mut buf = [0u8; 20];
        let len = encode_tne_nonce_exchange(picc_id, pcd_nonce, &mut buf)?;
        let rsp = self.send(&buf[..len], CommandTiming::TneNonceExchange)?;
        Ok(decode_tne_nonce_exchange_response(&rsp, Some(picc_id))?)
    }

    /// Exchanges timing measurements via `TNE_TimingExchange` (`0xD616`), returning PICC time (µs).
    pub fn tne_timing_exchange(
        &mut self,
        pcd_response_time_us: u16,
    ) -> Result<u16, TypeFError<T::Error>> {
        let picc_id = self.require_picc_id()?;
        let mut buf = [0u8; 16];
        let len = encode_tne_timing_exchange(picc_id, pcd_response_time_us, &mut buf)?;
        let rsp = self.send(&buf[..len], CommandTiming::ExtendedDefault)?;
        Ok(decode_tne_timing_exchange_response(&rsp, Some(picc_id))?)
    }

    /// Runs the full Annex G.2.6 TNE proximity sequence with caller-supplied nonce and timing closure.
    ///
    /// `measure_nonce_exchange` executes `tne_nonce_exchange` and returns
    /// `(elapsed_us, Result<[u8; 4], TypeFError<T::Error>>)`.
    pub fn verify_proximity_with<F>(
        &mut self,
        pcd_nonce: [u8; 4],
        options: TneOptions,
        measure_nonce_exchange: F,
    ) -> Result<TneResult, TypeFError<T::Error>>
    where
        F: FnOnce(&mut Self, [u8; 4]) -> (u16, Result<[u8; 4], TypeFError<T::Error>>),
    {
        if options.check_capability {
            let cap = self.tne_capability()?;
            if !cap.supported {
                return Err(CoreError::TneNotActivated(cap.raw).into());
            }
        }
        let act = self.tne_activation()?;
        if !act.can_proceed() {
            return Err(CoreError::TneNotActivated(act.raw).into());
        }
        let (pcd_response_time_us, nonce_res) = measure_nonce_exchange(self, pcd_nonce);
        let picc_nonce = nonce_res?;
        let picc_response_time_us = if options.exchange_timing {
            self.tne_timing_exchange(pcd_response_time_us)?
        } else {
            0
        };
        Ok(TneResult {
            pcd_nonce,
            picc_nonce,
            pcd_response_time_us,
            picc_response_time_us,
        })
    }

    // ------------------------------------------------------------------------
    // 独自コマンド (`0xCA XX`) / 拡張コマンド (`0xD6 XX`)
    // ------------------------------------------------------------------------

    /// Sends and receives a raw vendor-specific command (`0xCA XX`, Section 10.10).
    pub fn vendor_command(
        &mut self,
        sub_cmd: u8,
        params: &[u8],
    ) -> Result<Vec<u8>, TypeFError<T::Error>> {
        let mut buf = [0u8; MAX_INFO_FIELD_LEN];
        let len = encode_vendor_command(sub_cmd, params, &mut buf)?;
        let rsp = self.send(&buf[..len], CommandTiming::ExtendedDefault)?;
        Ok(decode_vendor_response(&rsp, sub_cmd)?.to_vec())
    }

    /// Sends and receives a raw extended command (`0xD6 XX`, Section 10.11).
    pub fn extended_command(
        &mut self,
        sub_cmd: u8,
        params: &[u8],
    ) -> Result<Vec<u8>, TypeFError<T::Error>> {
        let mut buf = [0u8; MAX_INFO_FIELD_LEN];
        let len = encode_extended_command(sub_cmd, params, &mut buf)?;
        let rsp = self.send(&buf[..len], CommandTiming::ExtendedDefault)?;
        Ok(decode_extended_response(&rsp, sub_cmd)?.to_vec())
    }
}

// ============================================================================
// 複数サービス横断バッチビルダー（非暗号 Read / Write）
// ============================================================================

fn intern_service(services: &mut Vec<ServiceCode>, svc: ServiceCode) -> Result<u8, CoreError> {
    if let Some(idx) = services.iter().position(|&s| s == svc) {
        return Ok(idx as u8);
    }
    if services.len() >= 16 {
        return Err(CoreError::InvalidParameter(
            "a single command can reference at most 16 services",
        ));
    }
    let idx = services.len() as u8;
    services.push(svc);
    Ok(idx)
}

/// Multi-service `Read` batch builder.
pub struct ReadBatch<'a, T> {
    card: &'a mut TypeFCard<T>,
    services: Vec<ServiceCode>,
    blocks: Vec<BlockElement>,
    validate: bool,
}

impl<'a, T: TypeFTransport> ReadBatch<'a, T> {
    /// Disables pre-flight access control validation.
    pub fn unchecked(mut self) -> Self {
        self.validate = false;
        self
    }

    /// Adds a service and block list to the batch.
    pub fn service(
        mut self,
        service_code: impl Into<ServiceCode>,
        blocks: &[u16],
    ) -> Result<Self, CoreError> {
        let svc = service_code.into();
        if self.validate {
            svc.validate_plain_read()?;
        }
        let idx = intern_service(&mut self.services, svc)?;
        for &b in blocks {
            self.blocks.push(BlockElement::new(idx, b));
        }
        Ok(self)
    }

    /// Executes the batched `Read` command.
    pub fn execute(self) -> Result<Vec<[u8; 16]>, TypeFError<T::Error>> {
        self.card.read_raw(&self.services, &self.blocks)
    }
}

/// Multi-service atomic `Write` batch builder.
pub struct WriteBatch<'a, T> {
    card: &'a mut TypeFCard<T>,
    services: Vec<ServiceCode>,
    blocks: Vec<BlockElement>,
    data: Vec<[u8; 16]>,
    validate: bool,
}

impl<'a, T: TypeFTransport> WriteBatch<'a, T> {
    /// Disables pre-flight access control validation.
    pub fn unchecked(mut self) -> Self {
        self.validate = false;
        self
    }

    /// Adds a block write to the batch.
    pub fn write(
        mut self,
        service_code: impl Into<ServiceCode>,
        block: u16,
        data: [u8; 16],
    ) -> Result<Self, CoreError> {
        let svc = service_code.into();
        if self.validate {
            svc.validate_plain_write(block)?;
        }
        let idx = intern_service(&mut self.services, svc)?;
        self.blocks.push(BlockElement::new(idx, block));
        self.data.push(data);
        Ok(self)
    }

    /// Registers a service identifier without adding a block operation.
    pub fn declare_service(
        mut self,
        service_code: impl Into<ServiceCode>,
    ) -> Result<Self, CoreError> {
        let svc = service_code.into();
        intern_service(&mut self.services, svc)?;
        Ok(self)
    }

    /// Adds a purse decrement operation to the batch.
    pub fn decrement(
        mut self,
        service_code: impl Into<ServiceCode>,
        block: u16,
        amount: u32,
        exec_id: [u8; 2],
    ) -> Result<Self, CoreError> {
        let svc = service_code.into();
        if self.validate {
            svc.validate_decrement(false)?;
        }
        let idx = intern_service(&mut self.services, svc)?;
        self.blocks.push(BlockElement::new(idx, block));
        self.data
            .push(DecrementBlock::new(amount, exec_id).to_bytes());
        Ok(self)
    }

    /// Adds a purse cashback operation to the batch (sets access mode `0b001`).
    pub fn cashback(
        mut self,
        service_code: impl Into<ServiceCode>,
        block: u16,
        amount: u32,
        exec_id: [u8; 2],
    ) -> Result<Self, CoreError> {
        let svc = service_code.into();
        if self.validate {
            svc.validate_cashback(false)?;
        }
        let idx = intern_service(&mut self.services, svc)?;
        self.blocks.push(BlockElement::with_access_mode(
            idx,
            AccessMode::Cashback,
            block,
        ));
        self.data
            .push(CashbackBlock::new(amount, exec_id).to_bytes());
        Ok(self)
    }

    /// Executes all queued writes atomically in a single `Write` command.
    pub fn execute(self) -> Result<(), TypeFError<T::Error>> {
        self.card
            .write_raw(&self.services, &self.blocks, &self.data)
    }
}

// ============================================================================
// Typestate 暗号セッションハンドル（Mode 2 / Mode 2 New）
// ============================================================================

/// Authenticated encrypted session handle (Mode 2 / Mode 2 New).
///
/// Retains the authenticated service list and resolves 0-based service indices
/// automatically when encoding `SecureRead` / `SecureWrite` block lists.
///
pub struct SecureTypeFCard<'a, T, S: AuthScheme, C: CipherProvider> {
    card: &'a mut TypeFCard<T>,
    cipher: &'a mut C,
    authenticated_services: Vec<ServiceCode>,
    auth2_info: Auth2Info,
    _scheme: PhantomData<S>,
}

impl<'a, T, S: AuthScheme, C: CipherProvider> SecureTypeFCard<'a, T, S, C> {
    /// Issuance metadata (`IDi` / `PMi`) returned during authentication.
    pub const fn auth2_info(&self) -> Auth2Info {
        self.auth2_info
    }

    /// Service codes authenticated in this session (order matches block-list indices).
    pub fn authenticated_services(&self) -> &[ServiceCode] {
        &self.authenticated_services
    }

    fn resolve_service_index(&self, svc: ServiceCode) -> Result<u8, CoreError> {
        self.authenticated_services
            .iter()
            .position(|&s| s == svc)
            .map(|idx| idx as u8)
            .ok_or(CoreError::UnauthenticatedService { service: svc.raw() })
    }
}

impl<'a, T: TypeFTransport, S: AuthScheme, C: CipherProvider> SecureTypeFCard<'a, T, S, C> {
    /// Mode-independent command: `RequestService` (`0x02`).
    pub fn exists_services(
        &mut self,
        files: &[u16],
    ) -> Result<Vec<Option<u16>>, TypeFError<T::Error>> {
        self.card.exists_services(files)
    }

    /// Mode-independent command: `RequestResponse` (`0x04`).
    pub fn current_mode(&mut self) -> Result<PiccMode, TypeFError<T::Error>> {
        self.card.current_mode()
    }

    /// Mode-independent command: Annex G TNE proximity verification.
    pub fn verify_proximity_with<F>(
        &mut self,
        pcd_nonce: [u8; 4],
        options: TneOptions,
        measure_nonce_exchange: F,
    ) -> Result<TneResult, TypeFError<T::Error>>
    where
        F: FnOnce(&mut TypeFCard<T>, [u8; 4]) -> (u16, Result<[u8; 4], TypeFError<T::Error>>),
    {
        self.card
            .verify_proximity_with(pcd_nonce, options, measure_nonce_exchange)
    }

    /// Reads blocks over the encrypted channel (`SecureRead` / `NewSecureRead`).
    pub fn secure_read(
        &mut self,
        service_code: impl Into<ServiceCode>,
        blocks: &[u16],
    ) -> Result<Vec<[u8; 16]>, TypeFError<T::Error>> {
        let svc = service_code.into();
        svc.validate_secure_read()?;
        let idx = self.resolve_service_index(svc)?;
        let elems: Vec<BlockElement> = blocks
            .iter()
            .copied()
            .map(|b| BlockElement::new(idx, b))
            .collect();
        self.secure_read_raw(&elems)
    }

    /// Starts a multi-service `SecureRead` / `NewSecureRead` batch builder.
    pub fn secure_read_batch(&mut self) -> SecureReadBatch<'_, 'a, T, S, C> {
        SecureReadBatch {
            session: self,
            blocks: Vec::new(),
            validate: true,
        }
    }

    pub(crate) fn secure_read_raw(
        &mut self,
        blocks: &[BlockElement],
    ) -> Result<Vec<[u8; 16]>, TypeFError<T::Error>> {
        let mut plain_req = [0u8; MAX_INFO_FIELD_LEN];
        let plain_len = encode_secure_read_plaintext(blocks, &mut plain_req)?;
        let mut cipher_req = [0u8; MAX_INFO_FIELD_LEN];
        let cipher_len = self
            .cipher
            .encrypt_command_params(&plain_req[..plain_len], &mut cipher_req)?;
        let cipher_slice = cipher_req.get(..cipher_len).ok_or(CoreError::Crypto(
            "encrypt_command_params returned out-of-bounds length",
        ))?;
        let mut frame = [0u8; MAX_INFO_FIELD_LEN];
        let frame_len = encode_secure_command_frame(S::CMD_SECURE_READ, cipher_slice, &mut frame)?;

        let rsp = self.card.send(
            &frame[..frame_len],
            CommandTiming::Read {
                block_count: blocks.len(),
            },
        )?;
        let cipher_rsp = decode_secure_response_frame(&rsp, S::RSP_SECURE_READ)?;
        let mut plain_rsp = [0u8; MAX_INFO_FIELD_LEN];
        let plain_rsp_len = self
            .cipher
            .decrypt_response_params(cipher_rsp, &mut plain_rsp)?;
        let plain_rsp_slice = plain_rsp.get(..plain_rsp_len).ok_or(CoreError::Crypto(
            "decrypt_response_params returned out-of-bounds length",
        ))?;
        let mut out = vec![[0u8; 16]; blocks.len()];
        let count = decode_secure_read_plaintext(plain_rsp_slice, &mut out)?;
        out.truncate(count);
        Ok(out)
    }

    /// Writes blocks over the encrypted channel (`SecureWrite` / `NewSecureWrite`).
    pub fn secure_write(
        &mut self,
        service_code: impl Into<ServiceCode>,
        blocks: &[(u16, [u8; 16])],
    ) -> Result<(), TypeFError<T::Error>> {
        let svc = service_code.into();
        for &(blk, _) in blocks {
            svc.validate_secure_write(blk)?;
        }
        let idx = self.resolve_service_index(svc)?;
        let elems: Vec<BlockElement> = blocks
            .iter()
            .map(|&(b, _)| BlockElement::new(idx, b))
            .collect();
        let data: Vec<[u8; 16]> = blocks.iter().map(|&(_, d)| d).collect();
        self.secure_write_raw(&elems, &data)
    }

    /// Starts a multi-service atomic `SecureWrite` / `NewSecureWrite` batch builder.
    pub fn secure_write_batch(&mut self) -> SecureWriteBatch<'_, 'a, T, S, C> {
        SecureWriteBatch {
            session: self,
            blocks: Vec::new(),
            data: Vec::new(),
            validate: true,
        }
    }

    pub(crate) fn secure_write_raw(
        &mut self,
        blocks: &[BlockElement],
        data: &[[u8; 16]],
    ) -> Result<(), TypeFError<T::Error>> {
        let mut plain_req = [0u8; MAX_INFO_FIELD_LEN];
        let plain_len = encode_secure_write_plaintext(blocks, data, &mut plain_req)?;
        let mut cipher_req = [0u8; MAX_INFO_FIELD_LEN];
        let cipher_len = self
            .cipher
            .encrypt_command_params(&plain_req[..plain_len], &mut cipher_req)?;
        let cipher_slice = cipher_req.get(..cipher_len).ok_or(CoreError::Crypto(
            "encrypt_command_params returned out-of-bounds length",
        ))?;
        let mut frame = [0u8; MAX_INFO_FIELD_LEN];
        let frame_len = encode_secure_command_frame(S::CMD_SECURE_WRITE, cipher_slice, &mut frame)?;

        let rsp = self.card.send(
            &frame[..frame_len],
            CommandTiming::Write {
                block_count: blocks.len(),
            },
        )?;
        let cipher_rsp = decode_secure_response_frame(&rsp, S::RSP_SECURE_WRITE)?;
        let mut plain_rsp = [0u8; MAX_INFO_FIELD_LEN];
        let plain_rsp_len = self
            .cipher
            .decrypt_response_params(cipher_rsp, &mut plain_rsp)?;
        let plain_rsp_slice = plain_rsp.get(..plain_rsp_len).ok_or(CoreError::Crypto(
            "decrypt_response_params returned out-of-bounds length",
        ))?;
        decode_secure_write_plaintext(plain_rsp_slice)?;
        Ok(())
    }

    /// Reads a purse block over the encrypted channel.
    pub fn secure_read_purse(
        &mut self,
        service_code: impl Into<ServiceCode>,
        block: u16,
    ) -> Result<PurseBlock, TypeFError<T::Error>> {
        let svc = service_code.into();
        let blocks = self.secure_read(svc, &[block])?;
        let first = blocks
            .first()
            .copied()
            .ok_or(CoreError::InvalidFrameLength {
                expected: 1,
                actual: 0,
            })?;
        Ok(PurseBlock::from_bytes(first))
    }

    /// Decrements a purse block over the encrypted channel.
    pub fn secure_decrement(
        &mut self,
        service_code: impl Into<ServiceCode>,
        block: u16,
        amount: u32,
        exec_id: [u8; 2],
    ) -> Result<(), TypeFError<T::Error>> {
        let svc = service_code.into();
        svc.validate_decrement(true)?;
        let idx = self.resolve_service_index(svc)?;
        let payload = DecrementBlock::new(amount, exec_id).to_bytes();
        self.secure_write_raw(&[BlockElement::new(idx, block)], &[payload])
    }

    /// Applies a purse cashback over the encrypted channel.
    pub fn secure_cashback(
        &mut self,
        service_code: impl Into<ServiceCode>,
        block: u16,
        amount: u32,
        exec_id: [u8; 2],
    ) -> Result<(), TypeFError<T::Error>> {
        let svc = service_code.into();
        svc.validate_cashback(true)?;
        let idx = self.resolve_service_index(svc)?;
        let payload = CashbackBlock::new(amount, exec_id).to_bytes();
        let elem = BlockElement::with_access_mode(idx, AccessMode::Cashback, block);
        self.secure_write_raw(&[elem], &[payload])
    }
}

/// Multi-service `SecureRead` / `NewSecureRead` batch builder.
pub struct SecureReadBatch<'s, 'a, T, S: AuthScheme, C: CipherProvider> {
    session: &'s mut SecureTypeFCard<'a, T, S, C>,
    blocks: Vec<BlockElement>,
    validate: bool,
}

impl<'s, 'a, T: TypeFTransport, S: AuthScheme, C: CipherProvider> SecureReadBatch<'s, 'a, T, S, C> {
    pub fn unchecked(mut self) -> Self {
        self.validate = false;
        self
    }

    pub fn service(
        mut self,
        service_code: impl Into<ServiceCode>,
        blocks: &[u16],
    ) -> Result<Self, CoreError> {
        let svc = service_code.into();
        if self.validate {
            svc.validate_secure_read()?;
        }
        let idx = self.session.resolve_service_index(svc)?;
        for &b in blocks {
            self.blocks.push(BlockElement::new(idx, b));
        }
        Ok(self)
    }

    pub fn execute(self) -> Result<Vec<[u8; 16]>, TypeFError<T::Error>> {
        self.session.secure_read_raw(&self.blocks)
    }
}

/// Multi-service `SecureWrite` / `NewSecureWrite` batch builder.
pub struct SecureWriteBatch<'s, 'a, T, S: AuthScheme, C: CipherProvider> {
    session: &'s mut SecureTypeFCard<'a, T, S, C>,
    blocks: Vec<BlockElement>,
    data: Vec<[u8; 16]>,
    validate: bool,
}

impl<'s, 'a, T: TypeFTransport, S: AuthScheme, C: CipherProvider>
    SecureWriteBatch<'s, 'a, T, S, C>
{
    pub fn unchecked(mut self) -> Self {
        self.validate = false;
        self
    }

    pub fn write(
        mut self,
        service_code: impl Into<ServiceCode>,
        block: u16,
        data: [u8; 16],
    ) -> Result<Self, CoreError> {
        let svc = service_code.into();
        if self.validate {
            svc.validate_secure_write(block)?;
        }
        let idx = self.session.resolve_service_index(svc)?;
        self.blocks.push(BlockElement::new(idx, block));
        self.data.push(data);
        Ok(self)
    }

    pub fn decrement(
        mut self,
        service_code: impl Into<ServiceCode>,
        block: u16,
        amount: u32,
        exec_id: [u8; 2],
    ) -> Result<Self, CoreError> {
        let svc = service_code.into();
        if self.validate {
            svc.validate_decrement(true)?;
        }
        let idx = self.session.resolve_service_index(svc)?;
        self.blocks.push(BlockElement::new(idx, block));
        self.data
            .push(DecrementBlock::new(amount, exec_id).to_bytes());
        Ok(self)
    }

    pub fn cashback(
        mut self,
        service_code: impl Into<ServiceCode>,
        block: u16,
        amount: u32,
        exec_id: [u8; 2],
    ) -> Result<Self, CoreError> {
        let svc = service_code.into();
        if self.validate {
            svc.validate_cashback(true)?;
        }
        let idx = self.session.resolve_service_index(svc)?;
        self.blocks.push(BlockElement::with_access_mode(
            idx,
            AccessMode::Cashback,
            block,
        ));
        self.data
            .push(CashbackBlock::new(amount, exec_id).to_bytes());
        Ok(self)
    }

    pub fn execute(self) -> Result<(), TypeFError<T::Error>> {
        self.session.secure_write_raw(&self.blocks, &self.data)
    }
}
