//! PC/SC card handles, ATR classification dispatch, and Type F transparent sessions.
//!
//! On Windows and Linux, Type F sessions prefer `DirectEscapeHandle` (`ShareMode::Direct` +
//! CCID Escape) to avoid CCID driver `RemovedCard` interruptions during transparent mode,
//! falling back to `SCardBeginTransaction` + `SCardTransmit` (and reader dialects) when
//! unsupported or on macOS.

use std::collections::HashMap;
use std::ffi::CString;
use std::fmt;
use std::ops::{Deref, DerefMut};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use nfctap_core::atr::{AtrInfo, CardKind, parse_atr};
use nfctap_core::iso7816::{ApduTransport, Iso7816Card, ResponseApduRef};
use nfctap_core::type_a::TypeAMemoryCard;
use nfctap_core::type_f::{
    ServiceCode, SystemCode, TneOptions, TneResult, TypeFCard, TypeFTransport,
};
use nfctap_core::type5::Type5Card;

use crate::error::PcscError;
use crate::transparent::{
    APDU_END_TRANSPARENT_SESSION, APDU_START_TRANSPARENT_SESSION, ActiveTypeFStrategy, CardOptions,
    DirectEscapeHandle, ShareMode, TypeFTransportMode, build_acs_pn532_apdu,
    build_sony_pasori_apdu, build_transparent_exchange_apdu, guard_pcsc_panic, ignore_pcsc_panic,
    infer_fallback_strategy, parse_acs_pn532_response, parse_sony_pasori_response,
    parse_transparent_exchange_response, transmit_card_traced, transmit_tx_traced,
};

/// Reusable APDU receive scratch buffer size (sufficient for extended APDUs and Type F responses).
const MAX_RX_BUFFER: usize = 4096;

/// Platform policy for preferring `ShareMode::Direct` + CCID Escape on Type F sessions.
const PREFER_DIRECT_ESCAPE: bool = !cfg!(target_os = "macos");

/// Per-reader transparent session lifecycle state shared with `Watcher`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SessionState {
    /// A transparent session is currently open on this reader.
    Active,
    /// A transparent session ended at the recorded instant.
    Ended(Instant),
}

/// Thread-safe map of per-reader transparent session states shared with `Watcher`.
pub(crate) type SessionTracker = Arc<Mutex<HashMap<String, SessionState>>>;

/// RAII guard for [`SessionState::Active`] lifecycle transitions.
struct SessionGuard {
    tracker: Option<SessionTracker>,
    reader_name: String,
    started: bool,
}

impl SessionGuard {
    fn begin(tracker: Option<SessionTracker>, reader_name: &str) -> Self {
        if let Some(map) = &tracker {
            let mut guard = map.lock().unwrap_or_else(|e| e.into_inner());
            guard.insert(reader_name.to_string(), SessionState::Active);
        }
        Self {
            tracker,
            reader_name: reader_name.to_string(),
            started: false,
        }
    }

    fn mark_started(&mut self) {
        self.started = true;
    }
}

impl Drop for SessionGuard {
    fn drop(&mut self) {
        if let Some(map) = &self.tracker {
            let mut guard = map.lock().unwrap_or_else(|e| e.into_inner());
            if self.started {
                guard.insert(
                    self.reader_name.clone(),
                    SessionState::Ended(Instant::now()),
                );
            } else {
                guard.remove(&self.reader_name);
            }
        }
    }
}

/// Generic PC/SC APDU transport used by [`PcscIso7816Card`] and [`PcscTypeAMemoryCard`].
pub struct PcscApduTransport {
    card: pcsc::Card,
    reader_name: String,
    atr: Vec<u8>,
    rx_buf: Vec<u8>,
}

impl PcscApduTransport {
    /// Creates a new APDU transport wrapping a connected `pcsc::Card`.
    pub fn new(card: pcsc::Card, reader_name: String, atr: Vec<u8>) -> Self {
        Self {
            card,
            reader_name,
            atr,
            rx_buf: vec![0u8; MAX_RX_BUFFER],
        }
    }

    /// Returns the PC/SC reader name.
    pub fn reader_name(&self) -> &str {
        &self.reader_name
    }

    /// Returns the ATR bytes captured when connecting.
    pub fn atr(&self) -> &[u8] {
        &self.atr
    }

    /// Borrows the underlying `pcsc::Card` handle.
    pub fn pcsc_card(&self) -> &pcsc::Card {
        &self.card
    }
}

impl fmt::Debug for PcscApduTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PcscApduTransport")
            .field("reader_name", &self.reader_name)
            .field("atr_len", &self.atr.len())
            .finish()
    }
}

impl ApduTransport for PcscApduTransport {
    type Error = PcscError;

    fn transmit_apdu(&mut self, apdu: &[u8]) -> Result<Vec<u8>, Self::Error> {
        let rsp = transmit_card_traced(&self.card, apdu, &mut self.rx_buf)?;
        Ok(rsp.to_vec())
    }
}

enum SessionBackend<'a> {
    DirectEscape { handle: Option<DirectEscapeHandle> },
    Transaction { tx: Option<pcsc::Transaction<'a>> },
}

/// Type F transparent frame transport over PC/SC.
pub struct PcscTypeFTransport<'a> {
    backend: SessionBackend<'a>,
    reader_name: String,
    strategy: ActiveTypeFStrategy,
    session_active: bool,
    rx_buf: Vec<u8>,
    session_guard: Option<SessionGuard>,
}

impl<'a> PcscTypeFTransport<'a> {
    fn try_open_direct(
        reader_name: &str,
        options: CardOptions,
        session_tracker: Option<SessionTracker>,
    ) -> Option<Self> {
        let retry_delay = Duration::from_millis(options.connect_retry_delay_ms);
        let mut attempt = 0u8;
        let handle = loop {
            match DirectEscapeHandle::connect(reader_name) {
                Ok(h) => break h,
                Err(PcscError::Pcsc(pcsc::Error::SharingViolation))
                    if attempt < options.connect_retries =>
                {
                    attempt += 1;
                    std::thread::sleep(retry_delay);
                }
                Err(_) => return None,
            }
        };
        let mut guard = SessionGuard::begin(session_tracker, reader_name);
        let mut rx_buf = vec![0u8; MAX_RX_BUFFER];
        let rsp = handle
            .control_traced(&APDU_START_TRANSPARENT_SESSION, &mut rx_buf[..256])
            .ok()?;
        let parsed = ResponseApduRef::parse(rsp).ok()?;
        if !parsed.is_ok() {
            return None;
        }
        guard.mark_started();
        Some(Self {
            backend: SessionBackend::DirectEscape {
                handle: Some(handle),
            },
            reader_name: reader_name.to_string(),
            strategy: ActiveTypeFStrategy::TransparentSession,
            session_active: true,
            rx_buf,
            session_guard: Some(guard),
        })
    }

    fn open_on_card(
        card: &'a mut pcsc::Card,
        reader_name: &str,
        mode: TypeFTransportMode,
        session_tracker: Option<SessionTracker>,
    ) -> Result<Self, PcscError> {
        let tx = guard_pcsc_panic(|| card.transaction())?;
        let mut transport = Self {
            backend: SessionBackend::Transaction { tx: Some(tx) },
            reader_name: reader_name.to_string(),
            strategy: ActiveTypeFStrategy::TransparentSession,
            session_active: false,
            rx_buf: vec![0u8; MAX_RX_BUFFER],
            session_guard: None,
        };

        match mode {
            TypeFTransportMode::Auto => {
                let mut guard = SessionGuard::begin(session_tracker, reader_name);
                if transport.try_start_transparent_session_tx() {
                    guard.mark_started();
                    transport.strategy = ActiveTypeFStrategy::TransparentSession;
                    transport.session_active = true;
                    transport.session_guard = Some(guard);
                } else {
                    transport.strategy = infer_fallback_strategy(reader_name);
                }
            }
            TypeFTransportMode::TransparentSession => {
                let mut guard = SessionGuard::begin(session_tracker, reader_name);
                if !transport.try_start_transparent_session_tx() {
                    return Err(PcscError::TransparentSession(format!(
                        "reader '{reader_name}' rejected PC/SC 2.01 Start Transparent Session (FF C2)"
                    )));
                }
                guard.mark_started();
                transport.strategy = ActiveTypeFStrategy::TransparentSession;
                transport.session_active = true;
                transport.session_guard = Some(guard);
            }
            TypeFTransportMode::AcsPn532 => {
                transport.strategy = ActiveTypeFStrategy::AcsPn532;
            }
            TypeFTransportMode::SonyPasori => {
                transport.strategy = ActiveTypeFStrategy::SonyPasori;
            }
        }

        Ok(transport)
    }

    fn try_start_transparent_session_tx(&mut self) -> bool {
        let SessionBackend::Transaction { tx: Some(tx) } = &self.backend else {
            return false;
        };
        let Ok(rsp) =
            transmit_tx_traced(tx, &APDU_START_TRANSPARENT_SESSION, &mut self.rx_buf[..256])
        else {
            return false;
        };
        let Ok(parsed) = ResponseApduRef::parse(rsp) else {
            return false;
        };
        parsed.is_ok()
    }

    fn send_apdu(&mut self, apdu: &[u8]) -> Result<&[u8], PcscError> {
        match &self.backend {
            SessionBackend::DirectEscape {
                handle: Some(handle),
            } => handle.control_traced(apdu, &mut self.rx_buf),
            SessionBackend::Transaction { tx: Some(tx) } => {
                transmit_tx_traced(tx, apdu, &mut self.rx_buf)
            }
            _ => Err(PcscError::CardDisconnected),
        }
    }

    /// Returns the active transparent tunneling strategy.
    pub fn active_strategy(&self) -> ActiveTypeFStrategy {
        self.strategy
    }
}

impl Drop for PcscTypeFTransport<'_> {
    fn drop(&mut self) {
        match &mut self.backend {
            SessionBackend::DirectEscape { handle } => {
                if let Some(h) = handle.take() {
                    if self.session_active {
                        let mut rx = [0u8; 64];
                        let _ = h.control_traced(&APDU_END_TRANSPARENT_SESSION, &mut rx);
                        self.session_active = false;
                    }
                    drop(h);
                }
            }
            SessionBackend::Transaction { tx } => {
                if let Some(t) = tx.take() {
                    let mut ended_cleanly = true;
                    if self.session_active {
                        let mut rx = [0u8; 64];
                        ended_cleanly =
                            transmit_tx_traced(&t, &APDU_END_TRANSPARENT_SESSION, &mut rx)
                                .ok()
                                .and_then(|r| ResponseApduRef::parse(r).ok())
                                .is_some_and(|p| p.is_ok());
                        self.session_active = false;
                    }
                    let disp = if ended_cleanly {
                        pcsc::Disposition::LeaveCard
                    } else {
                        pcsc::Disposition::ResetCard
                    };
                    ignore_pcsc_panic(|| {
                        let _ = t.end(disp);
                    });
                    if !ended_cleanly {
                        force_end_transparent_session_direct(&self.reader_name);
                    }
                }
            }
        }
        // Release SessionGuard after 82 00 and handle disconnect to record Ended(now).
        drop(self.session_guard.take());
    }
}

impl fmt::Debug for PcscTypeFTransport<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PcscTypeFTransport")
            .field("reader_name", &self.reader_name)
            .field("strategy", &self.strategy)
            .field("session_active", &self.session_active)
            .finish()
    }
}

impl TypeFTransport for PcscTypeFTransport<'_> {
    type Error = PcscError;

    fn transceive(&mut self, frame: &[u8], timeout_us: u64) -> Result<Vec<u8>, Self::Error> {
        match self.strategy {
            ActiveTypeFStrategy::TransparentSession => {
                let apdu = build_transparent_exchange_apdu(frame, timeout_us)?;
                let rsp = self.send_apdu(&apdu)?;
                parse_transparent_exchange_response(rsp)
            }
            ActiveTypeFStrategy::AcsPn532 => {
                let apdu = build_acs_pn532_apdu(frame)?;
                let rsp = self.send_apdu(&apdu)?;
                parse_acs_pn532_response(rsp)
            }
            ActiveTypeFStrategy::SonyPasori => {
                let apdu = build_sony_pasori_apdu(frame)?;
                let rsp = self.send_apdu(&apdu)?;
                parse_sony_pasori_response(rsp)
            }
        }
    }
}

/// Active Type F transparent session handle.
///
/// Derefs to [`TypeFCard<PcscTypeFTransport<'_>>`], exposing all `nfctap-core` Type F
/// methods. Automatically sends `End Transparent Session` on `Drop`.
pub struct TypeFSession<'a> {
    inner: TypeFCard<PcscTypeFTransport<'a>>,
}

impl<'a> TypeFSession<'a> {
    /// Returns the active transparent tunneling strategy.
    pub fn active_strategy(&self) -> ActiveTypeFStrategy {
        self.inner.transport().active_strategy()
    }

    /// Runs the Annex G (TNE) proximity verification sequence with default options.
    ///
    /// # Errors
    /// Returns [`PcscError::Rng`], [`PcscError::Core`], or transport errors.
    pub fn verify_proximity(&mut self) -> Result<TneResult, PcscError> {
        self.verify_proximity_with_options(TneOptions::default())
    }

    /// Runs the Annex G (TNE) proximity verification sequence with explicit [`TneOptions`].
    ///
    /// # Errors
    /// Returns [`PcscError::Rng`], [`PcscError::Core`], or transport errors.
    pub fn verify_proximity_with_options(
        &mut self,
        options: TneOptions,
    ) -> Result<TneResult, PcscError> {
        let mut pcd_nonce = [0u8; 4];
        getrandom::fill(&mut pcd_nonce).map_err(|e| PcscError::Rng(e.to_string()))?;

        let result = self
            .inner
            .verify_proximity_with(pcd_nonce, options, |card, nonce| {
                let start = Instant::now();
                let res = card.tne_nonce_exchange(nonce);
                let elapsed_us = u16::try_from(start.elapsed().as_micros()).unwrap_or(u16::MAX);
                (elapsed_us, res)
            })?;
        Ok(result)
    }
}

impl fmt::Debug for TypeFSession<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TypeFSession")
            .field("strategy", &self.active_strategy())
            .finish()
    }
}

impl<'a> Deref for TypeFSession<'a> {
    type Target = TypeFCard<PcscTypeFTransport<'a>>;

    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}

impl DerefMut for TypeFSession<'_> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.inner
    }
}

/// Connected PC/SC Type F card handle.
///
/// Call [`Self::begin_session`] to open a [`TypeFSession`] and exchange Type F frames.
pub struct PcscTypeFCard {
    card: Option<pcsc::Card>,
    reader_name: String,
    atr: Vec<u8>,
    options: CardOptions,
    session_tracker: Option<SessionTracker>,
}

impl PcscTypeFCard {
    /// Creates a [`PcscTypeFCard`] from a connected `pcsc::Card`.
    pub fn new(
        card: pcsc::Card,
        reader_name: String,
        atr: Vec<u8>,
        mode: TypeFTransportMode,
    ) -> Self {
        Self::with_session_tracker(
            card,
            reader_name,
            atr,
            CardOptions::new().with_type_f_transport(mode),
            None,
        )
    }

    pub(crate) fn with_session_tracker(
        card: pcsc::Card,
        reader_name: String,
        atr: Vec<u8>,
        options: CardOptions,
        session_tracker: Option<SessionTracker>,
    ) -> Self {
        Self {
            card: Some(card),
            reader_name,
            atr,
            options,
            session_tracker,
        }
    }

    /// Returns the PC/SC reader name.
    pub fn reader_name(&self) -> &str {
        &self.reader_name
    }

    /// Returns the ATR bytes captured when connecting.
    pub fn atr(&self) -> &[u8] {
        &self.atr
    }

    /// Opens a Type F transparent session ([`TypeFSession`]).
    ///
    /// On Windows and Linux with `Auto` / `TransparentSession`, tries `ShareMode::Direct` +
    /// CCID Escape first and falls back to `SCardBeginTransaction` + `SCardTransmit`.
    /// On macOS, prefers the existing card handle transaction path directly.
    ///
    /// # Errors
    /// - Reconnecting or starting a PC/SC transaction fails
    /// - `TypeFTransportMode::TransparentSession` was requested and the reader rejected `FF C2`
    pub fn begin_session(&mut self) -> Result<TypeFSession<'_>, PcscError> {
        if PREFER_DIRECT_ESCAPE
            && matches!(
                self.options.type_f_transport,
                TypeFTransportMode::Auto | TypeFTransportMode::TransparentSession
            )
        {
            if let Some(c) = self.card.take() {
                ignore_pcsc_panic(|| {
                    let _ = c.disconnect(pcsc::Disposition::LeaveCard);
                });
            }
            if let Some(transport) = PcscTypeFTransport::try_open_direct(
                &self.reader_name,
                self.options,
                self.session_tracker.clone(),
            ) {
                return Ok(TypeFSession {
                    inner: TypeFCard::new(transport),
                });
            }
            let ctx = guard_pcsc_panic(|| pcsc::Context::establish(pcsc::Scope::User))?;
            self.card = Some(connect_pcsc_card_with_retries(
                &ctx,
                &self.reader_name,
                self.options,
            )?);
        }

        let card = self.card.as_mut().ok_or(PcscError::CardDisconnected)?;
        let transport = PcscTypeFTransport::open_on_card(
            card,
            &self.reader_name,
            self.options.type_f_transport,
            self.session_tracker.clone(),
        )?;
        Ok(TypeFSession {
            inner: TypeFCard::new(transport),
        })
    }

    /// Opens a transparent session and polls `system_code` with `RequestCode::None` and
    /// `TimeSlot::Slots1`.
    ///
    /// Equivalent to calling [`Self::begin_session`] followed by [`TypeFCard::poll_system`].
    ///
    /// # Errors
    /// Returns [`PcscError`] if session establishment or polling fails.
    pub fn session(
        &mut self,
        system_code: impl Into<SystemCode>,
    ) -> Result<TypeFSession<'_>, PcscError> {
        let mut session = self.begin_session()?;
        session.poll_system(system_code)?;
        Ok(session)
    }

    /// One-shot helper that opens a session, polls `system_code`, and reads a single 16-byte
    /// plaintext block from `service_code`.
    ///
    /// # Errors
    /// Returns [`PcscError`] if session establishment, polling, or reading fails.
    pub fn read_block(
        &mut self,
        system_code: impl Into<SystemCode>,
        service_code: impl Into<ServiceCode>,
        block: u16,
    ) -> Result<[u8; 16], PcscError> {
        let mut session = self.session(system_code)?;
        Ok(session.read_block(service_code, block)?)
    }

    /// One-shot helper that opens a session, polls `system_code`, and reads plaintext `blocks`
    /// from `service_code` (auto-chunked when more than 4 blocks are requested).
    ///
    /// # Errors
    /// Returns [`PcscError`] if session establishment, polling, or reading fails.
    pub fn read_blocks(
        &mut self,
        system_code: impl Into<SystemCode>,
        service_code: impl Into<ServiceCode>,
        blocks: &[u16],
    ) -> Result<Vec<[u8; 16]>, PcscError> {
        let mut session = self.session(system_code)?;
        Ok(session.read_blocks(service_code, blocks)?)
    }

    /// One-shot helper that opens a session, polls `system_code`, and reads plaintext blocks
    /// across multiple services in a single JIS X 6319-4 `Read` command.
    ///
    /// # Errors
    /// Returns [`PcscError`] if session establishment, polling, or reading fails.
    pub fn read_services(
        &mut self,
        system_code: impl Into<SystemCode>,
        services: &[(u16, &[u16])],
    ) -> Result<Vec<[u8; 16]>, PcscError> {
        let mut session = self.session(system_code)?;
        Ok(session.read_services(services)?)
    }

    /// One-shot helper that polls the card with `SystemCode::WILDCARD` (`0xFFFF`) and returns
    /// its 8-byte `IDm` (`PICC_ID`).
    ///
    /// # Errors
    /// Returns [`PcscError`] if session establishment or polling fails.
    pub fn uid(&mut self) -> Result<Vec<u8>, PcscError> {
        let mut session = self.begin_session()?;
        let poll = session.poll_system(SystemCode::WILDCARD)?;
        Ok(poll.picc_id.0.to_vec())
    }

    /// One-shot helper that opens a session and reads an NFC Forum Type 3 Tag NDEF message
    /// (System `0x12FC`, Service `0x000B`).
    ///
    /// # Errors
    /// Returns [`PcscError`] if session establishment, polling, or NDEF reading fails.
    pub fn read_type3_ndef(&mut self) -> Result<Vec<u8>, PcscError> {
        let mut session = self.begin_session()?;
        Ok(session.read_type3_ndef()?)
    }
}

impl fmt::Debug for PcscTypeFCard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PcscTypeFCard")
            .field("reader_name", &self.reader_name)
            .field("atr_len", &self.atr.len())
            .field("options", &self.options)
            .finish()
    }
}

impl Drop for PcscTypeFCard {
    fn drop(&mut self) {
        if let Some(card) = self.card.take() {
            ignore_pcsc_panic(|| {
                let _ = card.disconnect(pcsc::Disposition::LeaveCard);
            });
        }
    }
}

/// Sends `End Transparent Session` (`FF C2 00 00 02 82 00`) directly to the reader via
/// `ShareMode::Direct` + CCID Escape to recover stuck readers.
pub(crate) fn force_end_transparent_session_direct(reader_name: &str) {
    if let Ok(handle) = DirectEscapeHandle::connect(reader_name) {
        let mut rx = [0u8; 64];
        let _ = handle.control_traced(&APDU_END_TRANSPARENT_SESSION, &mut rx);
    }
}

/// Connected PC/SC ISO/IEC 7816-4 card handle (Type A / Type B / contact).
pub type PcscIso7816Card = Iso7816Card<PcscApduTransport>;

/// Connected PC/SC Type A memory tag handle (NTAG / MIFARE).
pub type PcscTypeAMemoryCard = TypeAMemoryCard<PcscApduTransport>;

/// Connected PC/SC Type 5 (ISO/IEC 15693) tag handle (ICODE SLIX / ST25TV / Tag-it).
pub type PcscType5Card = Type5Card<PcscApduTransport>;

/// Card handle automatically classified from its PC/SC Part 3 ATR.
#[derive(Debug)]
#[non_exhaustive]
pub enum Card {
    /// Type F (JIS X 6319-4:2026 / FeliCa).
    TypeF(PcscTypeFCard),
    /// ISO/IEC 7816-4 (ISO 14443-4 Type A / Type B / contact smart card).
    Iso7816(PcscIso7816Card),
    /// Type A memory tag (NTAG / MIFARE).
    TypeAMemory(PcscTypeAMemoryCard),
    /// Type 5 / ISO/IEC 15693 vicinity tag (ICODE SLIX / ST25TV / Tag-it).
    Type5(PcscType5Card),
}

impl Card {
    /// Classifies a connected `pcsc::Card` by its ATR and wraps it in the matching handle.
    pub fn from_pcsc_card(
        card: pcsc::Card,
        reader_name: String,
        atr: Vec<u8>,
        options: CardOptions,
    ) -> Self {
        Self::from_pcsc_card_with_tracker(card, reader_name, atr, options, None)
    }

    pub(crate) fn from_pcsc_card_with_tracker(
        card: pcsc::Card,
        reader_name: String,
        atr: Vec<u8>,
        options: CardOptions,
        session_tracker: Option<SessionTracker>,
    ) -> Self {
        let info: AtrInfo = parse_atr(&atr);
        match info.kind {
            CardKind::TypeF => Self::TypeF(PcscTypeFCard::with_session_tracker(
                card,
                reader_name,
                atr,
                options,
                session_tracker,
            )),
            CardKind::TypeAMemory => {
                let transport = PcscApduTransport::new(card, reader_name, atr);
                Self::TypeAMemory(TypeAMemoryCard::new(transport))
            }
            CardKind::Type5 => {
                let transport = PcscApduTransport::new(card, reader_name, atr);
                Self::Type5(Type5Card::new(transport))
            }
            CardKind::Iso7816 | _ => {
                let transport = PcscApduTransport::new(card, reader_name, atr);
                Self::Iso7816(Iso7816Card::new(transport))
            }
        }
    }

    /// Reads the card's primary identifier regardless of protocol:
    /// - Type F (FeliCa): 8-byte `IDm` via wildcard polling (`0xFFFF`)
    /// - ISO/IEC 7816-4 / Type A Memory / Type 5: card UID / PUPI via `FF CA 00 00 00`
    ///
    /// # Errors
    /// Returns [`PcscError`] if communicating with the card fails.
    pub fn uid(&mut self) -> Result<Vec<u8>, PcscError> {
        match self {
            Self::TypeF(f) => f.uid(),
            Self::Iso7816(iso) => Ok(iso.uid()?),
            Self::TypeAMemory(tag) => Ok(tag.uid()?),
            Self::Type5(tag) => Ok(tag.uid()?),
        }
    }

    /// Reads an NFC Forum NDEF message regardless of tag type (Type 1, 2, 3, 4, or 5).
    ///
    /// # Errors
    /// Returns [`PcscError`] if the card is not NDEF-formatted or reading fails.
    pub fn read_ndef(&mut self) -> Result<Vec<u8>, PcscError> {
        match self {
            Self::TypeF(f) => f.read_type3_ndef(),
            Self::Iso7816(iso) => Ok(iso.read_type4_ndef()?),
            Self::TypeAMemory(tag) => Ok(tag.read_ndef()?),
            Self::Type5(tag) => Ok(tag.read_ndef()?),
        }
    }
}

/// Lists currently connected PC/SC readers.
///
/// Returns an empty `Vec` if no readers are attached.
///
/// # Errors
/// Returns [`PcscError`] if the OS PC/SC service cannot be contacted.
pub fn list_readers() -> Result<Vec<String>, PcscError> {
    let ctx = guard_pcsc_panic(|| pcsc::Context::establish(pcsc::Scope::User))?;
    list_readers_with_context(&ctx)
}

pub(crate) fn list_readers_with_context(ctx: &pcsc::Context) -> Result<Vec<String>, PcscError> {
    let len = match guard_pcsc_panic(|| ctx.list_readers_len()) {
        Ok(l) => l,
        Err(PcscError::Pcsc(pcsc::Error::NoReadersAvailable)) => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    let mut buf = vec![0u8; len];
    let readers = match guard_pcsc_panic(|| {
        ctx.list_readers(&mut buf).map(|iter| {
            iter.map(|cstr| cstr.to_string_lossy().into_owned())
                .collect()
        })
    }) {
        Ok(list) => list,
        Err(PcscError::Pcsc(pcsc::Error::NoReadersAvailable)) => Vec::new(),
        Err(e) => return Err(e),
    };
    Ok(readers)
}

/// Connects to the card currently present on `reader_name` and returns a classified [`Card`].
///
/// # Errors
/// - `reader_name` is invalid or unknown
/// - No card is present (`NoSmartcard` / `RemovedCard`) or sharing conflict persists
/// - Card returned an empty ATR (`UnresponsiveCard`)
pub fn connect_reader(reader_name: &str, options: CardOptions) -> Result<Card, PcscError> {
    let ctx = guard_pcsc_panic(|| pcsc::Context::establish(pcsc::Scope::User))?;
    connect_reader_with_context(&ctx, reader_name, options, None)
}

fn connect_pcsc_card_with_retries(
    ctx: &pcsc::Context,
    reader_name: &str,
    options: CardOptions,
) -> Result<pcsc::Card, PcscError> {
    let c_name = CString::new(reader_name)
        .map_err(|_| PcscError::InvalidReaderName(reader_name.to_string()))?;
    let retry_delay = Duration::from_millis(options.connect_retry_delay_ms);

    let mut share_mode = options.share_mode;
    let mut attempt = 0u8;
    loop {
        match guard_pcsc_panic(|| ctx.connect(&c_name, share_mode.to_pcsc(), pcsc::Protocols::ANY))
        {
            Ok(card) => return Ok(card),
            Err(PcscError::Pcsc(pcsc::Error::SharingViolation | pcsc::Error::ProtoMismatch))
                if attempt < options.connect_retries =>
            {
                attempt += 1;
                std::thread::sleep(retry_delay);
            }
            Err(PcscError::Pcsc(pcsc::Error::RemovedCard | pcsc::Error::NoSmartcard))
                if options.retry_on_removed_card && attempt < options.connect_retries =>
            {
                attempt += 1;
                std::thread::sleep(retry_delay);
            }
            Err(PcscError::Pcsc(pcsc::Error::SharingViolation))
                if share_mode == ShareMode::Exclusive && options.fallback_to_shared =>
            {
                share_mode = ShareMode::Shared;
                std::thread::sleep(retry_delay);
            }
            Err(e) => return Err(e),
        }
    }
}

pub(crate) fn connect_reader_with_context(
    ctx: &pcsc::Context,
    reader_name: &str,
    options: CardOptions,
    session_tracker: Option<SessionTracker>,
) -> Result<Card, PcscError> {
    let pcsc_card = connect_pcsc_card_with_retries(ctx, reader_name, options)?;

    let (name_len, atr_len) = guard_pcsc_panic(|| pcsc_card.status2_len())?;
    let mut name_buf = vec![0u8; name_len.max(1)];
    let mut atr_buf = vec![0u8; atr_len.max(pcsc::MAX_ATR_SIZE)];
    let atr = guard_pcsc_panic(|| {
        pcsc_card
            .status2(&mut name_buf, &mut atr_buf)
            .map(|s| s.atr().to_vec())
    })?;
    if atr.is_empty() {
        ignore_pcsc_panic(|| {
            let _ = pcsc_card.disconnect(pcsc::Disposition::LeaveCard);
        });
        return Err(PcscError::Pcsc(pcsc::Error::UnresponsiveCard));
    }
    Ok(Card::from_pcsc_card_with_tracker(
        pcsc_card,
        reader_name.to_string(),
        atr,
        options,
        session_tracker,
    ))
}
