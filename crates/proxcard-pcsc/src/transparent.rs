//! PC/SC connection options and Type F transparent transport codecs
//! (PC/SC 2.01 Transparent Session, ACS PN532, and Sony PaSoRi).

use proxcard_core::iso7816::ResponseApduRef;

use crate::error::PcscError;

/// PC/SC card connection share mode.
///
/// Use [`ShareMode::Exclusive`] with Type F Transparent Sessions to prevent other processes
/// from interrupting the card state mid-session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum ShareMode {
    /// Share the reader among processes (`SCARD_SHARE_SHARED`).
    #[default]
    Shared,
    /// Acquire exclusive access to the card (`SCARD_SHARE_EXCLUSIVE`).
    Exclusive,
}

impl ShareMode {
    pub(crate) const fn to_pcsc(self) -> pcsc::ShareMode {
        match self {
            Self::Shared => pcsc::ShareMode::Shared,
            Self::Exclusive => pcsc::ShareMode::Exclusive,
        }
    }
}

/// Strategy for tunneling JIS X 6319-4 (Type F) frames over PC/SC.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum TypeFTransportMode {
    /// Automatic selection (default): try PC/SC 2.01 Transparent Session (`FF C2`) first,
    /// falling back to ACS PN532 or Sony PaSoRi dialects based on the reader name.
    #[default]
    Auto,
    /// Explicitly require PC/SC 2.01 Part 3 Transparent Session (`FF C2 00 00/01/02`).
    TransparentSession,
    /// Explicitly use ACS ACR122U / PN532 `InCommunicateThru` (`FF 00 00 00 <len> D4 42 ...`).
    AcsPn532,
    /// Explicitly use Sony PaSoRi passthrough APDU (`FF FE 00 00 <len> ...`).
    SonyPasori,
}

/// Connection and retry options for opening PC/SC cards.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CardOptions {
    /// PC/SC share mode (default: [`ShareMode::Shared`]).
    pub share_mode: ShareMode,
    /// Type F transparent tunneling mode (default: [`TypeFTransportMode::Auto`]).
    pub type_f_transport: TypeFTransportMode,
    /// Number of retries on `SharingViolation` / `ProtoMismatch` (default: `5`).
    pub connect_retries: u8,
    /// Delay between connection retries in milliseconds (default: `50` ms).
    pub connect_retry_delay_ms: u64,
    /// Fall back from [`ShareMode::Exclusive`] to [`ShareMode::Shared`] if `SharingViolation`
    /// persists after retries (default: `true`).
    pub fallback_to_shared: bool,
    /// Also retry on `RemovedCard` (Windows) and `NoSmartcard` (Linux `pcscd`) within
    /// `connect_retries` (default: `false`).
    ///
    /// Useful when immediately reopening a card right after a Transparent Session ends.
    pub retry_on_removed_card: bool,
}

impl Default for CardOptions {
    fn default() -> Self {
        Self::new()
    }
}

impl CardOptions {
    /// Creates a new [`CardOptions`] with default values.
    pub const fn new() -> Self {
        Self {
            share_mode: ShareMode::Shared,
            type_f_transport: TypeFTransportMode::Auto,
            connect_retries: 5,
            connect_retry_delay_ms: 50,
            fallback_to_shared: true,
            retry_on_removed_card: false,
        }
    }

    /// Sets the PC/SC share mode.
    pub const fn with_share_mode(mut self, mode: ShareMode) -> Self {
        self.share_mode = mode;
        self
    }

    /// Sets the Type F transparent transport mode.
    pub const fn with_type_f_transport(mut self, mode: TypeFTransportMode) -> Self {
        self.type_f_transport = mode;
        self
    }

    /// Configures connection retry count and delay in milliseconds.
    pub const fn with_connect_retries(mut self, retries: u8, delay_ms: u64) -> Self {
        self.connect_retries = retries;
        self.connect_retry_delay_ms = delay_ms;
        self
    }

    /// Sets whether to fall back from `Exclusive` to `Shared` on `SharingViolation`.
    pub const fn with_fallback_to_shared(mut self, enable: bool) -> Self {
        self.fallback_to_shared = enable;
        self
    }

    /// Sets whether to retry on `RemovedCard` / `NoSmartcard`.
    pub const fn with_retry_on_removed_card(mut self, enable: bool) -> Self {
        self.retry_on_removed_card = enable;
        self
    }
}

/// Active Type F transparent tunneling backend selected for a session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ActiveTypeFStrategy {
    /// PC/SC 2.01 Part 3 Transparent Session (`FF C2`).
    TransparentSession,
    /// ACS ACR122U / PN532 (`FF 00 00 00 ... D4 42 ...`).
    AcsPn532,
    /// Sony PaSoRi passthrough APDU (`FF FE 00 00 ...`).
    SonyPasori,
}

// ============================================================================
// PC/SC 2.01 Part 3 Transparent Session (FF C2) APDU & BER-TLV codecs
// ============================================================================

/// `Start Transparent Session` APDU (`FF C2 00 00 02 81 00`).
pub const APDU_START_TRANSPARENT_SESSION: [u8; 7] = [0xFF, 0xC2, 0x00, 0x00, 0x02, 0x81, 0x00];

/// `End Transparent Session` APDU (`FF C2 00 00 02 82 00`).
pub const APDU_END_TRANSPARENT_SESSION: [u8; 7] = [0xFF, 0xC2, 0x00, 0x00, 0x02, 0x82, 0x00];

/// Default Windows CCID Escape IOCTL code (`SCARD_CTL_CODE(3500)`).
///
/// On Linux/macOS, `FEATURE_CCID_ESC_COMMAND` (`0x13`) is queried dynamically via
/// `CM_IOCTL_GET_FEATURE_REQUEST` (`SCARD_CTL_CODE(3400)`).
pub fn ioctl_ccid_escape() -> u32 {
    pcsc::ctl_code(3500) as u32
}

/// PC/SC Part 10 `FEATURE_CCID_ESC_COMMAND` feature tag (`0x13`).
pub const FEATURE_CCID_ESC_COMMAND: u8 = 0x13;

/// Extracts the 4-byte big-endian `FEATURE_CCID_ESC_COMMAND` (`0x13`) IOCTL code from a
/// `CM_IOCTL_GET_FEATURE_REQUEST` (`SCARD_CTL_CODE(3400)`) TLV response.
pub fn parse_ccid_escape_ioctl(tlv: &[u8]) -> Option<u32> {
    let mut i = 0;
    while i + 2 <= tlv.len() {
        let tag = tlv[i];
        let len = usize::from(tlv[i + 1]);
        i += 2;
        if i + len > tlv.len() {
            break;
        }
        if tag == FEATURE_CCID_ESC_COMMAND && len == 4 {
            return Some(u32::from_be_bytes([
                tlv[i],
                tlv[i + 1],
                tlv[i + 2],
                tlv[i + 3],
            ]));
        }
        i += len;
    }
    None
}

/// Returns `true` when `PROXCARD_TRACE` is set to `"1"` or `"true"`.
pub(crate) fn trace_enabled() -> bool {
    static ENABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ENABLED.get_or_init(|| {
        std::env::var("PROXCARD_TRACE")
            .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
            .unwrap_or(false)
    })
}

fn format_hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(" ")
}

/// Guards against `pcsc` v2.9 panicking in debug builds on unknown Win32 error codes (e.g. `0x16`).
pub(crate) fn guard_pcsc_panic<T, F>(f: F) -> Result<T, PcscError>
where
    F: FnOnce() -> Result<T, pcsc::Error>,
{
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)) {
        Ok(Ok(val)) => Ok(val),
        Ok(Err(e)) => Err(PcscError::Pcsc(e)),
        Err(_) => Err(PcscError::Pcsc(pcsc::Error::UnknownError)),
    }
}

/// Suppresses `pcsc` panics during `Drop` cleanup so the process cannot abort on unwind.
pub(crate) fn ignore_pcsc_panic<F: FnOnce()>(f: F) {
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(f));
}

fn trace_exchange<'a, F>(tag: &str, apdu: &[u8], f: F) -> Result<&'a [u8], PcscError>
where
    F: FnOnce() -> Result<&'a [u8], PcscError>,
{
    let stderr_trace = trace_enabled();
    #[cfg(feature = "tracing")]
    let need_timer = stderr_trace || tracing::enabled!(tracing::Level::TRACE);
    #[cfg(not(feature = "tracing"))]
    let need_timer = stderr_trace;

    let start = need_timer.then(std::time::Instant::now);
    if stderr_trace {
        eprintln!("[{tag} TX] ({} B) {}", apdu.len(), format_hex(apdu));
    }
    #[cfg(feature = "tracing")]
    if tracing::enabled!(tracing::Level::TRACE) {
        tracing::trace!(target: "proxcard_pcsc::apdu", channel = tag, len = apdu.len(), tx = %format_hex(apdu), "TX");
    }
    match f() {
        Ok(rsp) => {
            if let Some(s) = start {
                let elapsed_ms = s.elapsed().as_secs_f64() * 1000.0;
                if stderr_trace {
                    eprintln!(
                        "[{tag} RX] ({} B, {elapsed_ms:.2} ms) {}",
                        rsp.len(),
                        format_hex(rsp)
                    );
                }
                #[cfg(feature = "tracing")]
                if tracing::enabled!(tracing::Level::TRACE) {
                    tracing::trace!(target: "proxcard_pcsc::apdu", channel = tag, len = rsp.len(), elapsed_ms, rx = %format_hex(rsp), "RX");
                }
            }
            Ok(rsp)
        }
        Err(e) => {
            if let Some(s) = start {
                let elapsed_ms = s.elapsed().as_secs_f64() * 1000.0;
                if stderr_trace {
                    eprintln!("[{tag} ERR] ({elapsed_ms:.2} ms) {e}");
                }
                #[cfg(feature = "tracing")]
                tracing::debug!(target: "proxcard_pcsc::apdu", channel = tag, elapsed_ms, error = %e, "exchange error");
            }
            Err(e)
        }
    }
}

pub(crate) fn transmit_tx_traced<'a>(
    tx: &pcsc::Transaction<'_>,
    apdu: &[u8],
    rx: &'a mut [u8],
) -> Result<&'a [u8], PcscError> {
    trace_exchange("APDU", apdu, || guard_pcsc_panic(|| tx.transmit(apdu, rx)))
}

pub(crate) fn transmit_card_traced<'a>(
    card: &pcsc::Card,
    apdu: &[u8],
    rx: &'a mut [u8],
) -> Result<&'a [u8], PcscError> {
    trace_exchange("APDU", apdu, || {
        guard_pcsc_panic(|| card.transmit(apdu, rx))
    })
}

/// Panic-safe `ShareMode::Direct` + `IOCTL_CCID_ESCAPE` handle.
///
/// On Windows, calls `pcsc-sys` (`SCardConnect` / `SCardControl` / `SCardDisconnect`) directly
/// to avoid `pcsc` v2.9 panicking on transient Win32 error codes such as `0x16`.
#[cfg(windows)]
pub(crate) struct DirectEscapeHandle {
    ctx: pcsc_sys::SCARDCONTEXT,
    card: pcsc_sys::SCARDHANDLE,
    ctl: u32,
}

#[cfg(windows)]
impl DirectEscapeHandle {
    pub(crate) fn connect(reader_name: &str) -> Result<Self, PcscError> {
        // Validate reader_name before establishing a PC/SC context so early returns cannot leak ctx.
        let c_name = std::ffi::CString::new(reader_name)
            .map_err(|_| PcscError::InvalidReaderName(reader_name.to_string()))?;

        let mut ctx: pcsc_sys::SCARDCONTEXT = 0;
        // SAFETY: `&mut ctx` is a valid, aligned out-pointer; reserved pointers are null per WinSCard API.
        let rc = unsafe {
            pcsc_sys::SCardEstablishContext(
                pcsc_sys::SCARD_SCOPE_USER,
                std::ptr::null(),
                std::ptr::null(),
                &mut ctx,
            )
        };
        if rc != pcsc_sys::SCARD_S_SUCCESS {
            return Err(PcscError::DeviceError { code: rc as u32 });
        }

        let mut card: pcsc_sys::SCARDHANDLE = 0;
        let mut active_proto: pcsc_sys::DWORD = 0;
        // SAFETY: `ctx` is a valid established SCARDCONTEXT, `c_name` is a NUL-terminated C string
        // alive for the duration of the call, and `&mut card` / `&mut active_proto` are valid out-pointers.
        let rc = unsafe {
            pcsc_sys::SCardConnect(
                ctx,
                c_name.as_ptr(),
                pcsc_sys::SCARD_SHARE_DIRECT,
                0,
                &mut card,
                &mut active_proto,
            )
        };
        if rc != pcsc_sys::SCARD_S_SUCCESS {
            // SAFETY: `ctx` was successfully established above and is not used after release.
            unsafe {
                let _ = pcsc_sys::SCardReleaseContext(ctx);
            }
            if rc == pcsc_sys::SCARD_E_SHARING_VIOLATION {
                return Err(PcscError::Pcsc(pcsc::Error::SharingViolation));
            }
            return Err(PcscError::DeviceError { code: rc as u32 });
        }

        Ok(Self {
            ctx,
            card,
            ctl: ioctl_ccid_escape(),
        })
    }

    fn control_raw<'a>(&self, apdu: &[u8], rx: &'a mut [u8]) -> Result<&'a [u8], PcscError> {
        let tx_len = pcsc_sys::DWORD::try_from(apdu.len()).map_err(|_| {
            PcscError::TransparentSession(format!(
                "APDU too large for SCardControl: {} bytes",
                apdu.len()
            ))
        })?;
        let rx_len = pcsc_sys::DWORD::try_from(rx.len()).map_err(|_| {
            PcscError::TransparentSession(format!(
                "RX buffer too large for SCardControl: {} bytes",
                rx.len()
            ))
        })?;
        let mut bytes_returned: pcsc_sys::DWORD = 0;
        // SAFETY: `self.card` is a live SCARDHANDLE owned by `self`; `apdu` and `rx` are valid
        // buffers for `tx_len` and `rx_len` bytes respectively; `&mut bytes_returned` is a valid out-pointer.
        let rc = unsafe {
            pcsc_sys::SCardControl(
                self.card,
                self.ctl,
                apdu.as_ptr().cast(),
                tx_len,
                rx.as_mut_ptr().cast(),
                rx_len,
                &mut bytes_returned,
            )
        };
        if rc == pcsc_sys::SCARD_S_SUCCESS {
            let len = (bytes_returned as usize).min(rx.len());
            Ok(&rx[..len])
        } else {
            Err(PcscError::DeviceError { code: rc as u32 })
        }
    }
}

#[cfg(windows)]
impl Drop for DirectEscapeHandle {
    fn drop(&mut self) {
        // SAFETY: `self.card` and `self.ctx` are valid handles owned exclusively by `self`
        // and released exactly once in `Drop` (card disconnected before context release).
        unsafe {
            let _ = pcsc_sys::SCardDisconnect(self.card, pcsc_sys::SCARD_LEAVE_CARD);
            let _ = pcsc_sys::SCardReleaseContext(self.ctx);
        }
    }
}

#[cfg(not(windows))]
pub(crate) struct DirectEscapeHandle {
    card: Option<pcsc::Card>,
    ctl: u32,
}

#[cfg(not(windows))]
fn discover_ccid_escape_ioctl(card: &pcsc::Card) -> Option<u32> {
    let get_feature_ctl = pcsc::ctl_code(3400);
    let mut buf = [0u8; 256];
    if let Ok(rsp) = guard_pcsc_panic(|| card.control(get_feature_ctl, &[], &mut buf)) {
        if let Some(ctl) = parse_ccid_escape_ioctl(rsp) {
            return Some(ctl);
        }
    }
    // Linux libccid fallback: IOCTL_SMARTCARD_VENDOR_IFD_EXCHANGE (SCARD_CTL_CODE(1))
    #[cfg(target_os = "linux")]
    {
        Some(pcsc::ctl_code(1) as u32)
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

#[cfg(not(windows))]
impl DirectEscapeHandle {
    pub(crate) fn connect(reader_name: &str) -> Result<Self, PcscError> {
        let c_name = std::ffi::CString::new(reader_name)
            .map_err(|_| PcscError::InvalidReaderName(reader_name.to_string()))?;
        let ctx = guard_pcsc_panic(|| pcsc::Context::establish(pcsc::Scope::User))?;
        let card = guard_pcsc_panic(|| {
            ctx.connect(&c_name, pcsc::ShareMode::Direct, pcsc::Protocols::empty())
        })?;
        let Some(ctl) = discover_ccid_escape_ioctl(&card) else {
            ignore_pcsc_panic(|| {
                let _ = card.disconnect(pcsc::Disposition::LeaveCard);
            });
            return Err(PcscError::Pcsc(pcsc::Error::UnsupportedFeature));
        };
        Ok(Self {
            card: Some(card),
            ctl,
        })
    }

    fn control_raw<'a>(&self, apdu: &[u8], rx: &'a mut [u8]) -> Result<&'a [u8], PcscError> {
        let card = self.card.as_ref().ok_or(PcscError::CardDisconnected)?;
        guard_pcsc_panic(|| card.control(self.ctl as _, apdu, rx))
    }
}

#[cfg(not(windows))]
impl Drop for DirectEscapeHandle {
    fn drop(&mut self) {
        if let Some(c) = self.card.take() {
            ignore_pcsc_panic(|| {
                let _ = c.disconnect(pcsc::Disposition::LeaveCard);
            });
        }
    }
}

impl DirectEscapeHandle {
    pub(crate) fn control_traced<'a>(
        &self,
        apdu: &[u8],
        rx: &'a mut [u8],
    ) -> Result<&'a [u8], PcscError> {
        trace_exchange("CCID", apdu, || self.control_raw(apdu, rx))
    }
}

/// Builds a PC/SC 2.01 `Transparent Exchange` (`FF C2 00 01`) APDU containing:
///
/// - `5F 46 04 <timeout_us as u32 LE>`: Timer TLV
/// - `95 <len> <payload>`: Transceive TLV (`LEN`-prefixed JIS X 6319-4 information field)
///
/// # Errors
/// Returns [`PcscError::TransparentSession`] if `payload.len() > 255`.
pub fn build_transparent_exchange_apdu(
    payload: &[u8],
    timeout_us: u64,
) -> Result<Vec<u8>, PcscError> {
    if payload.len() > 255 {
        return Err(PcscError::TransparentSession(format!(
            "payload too large for transparent exchange: {} bytes",
            payload.len()
        )));
    }
    let timeout_u32 = u32::try_from(timeout_us).unwrap_or(u32::MAX);
    let timer_le = timeout_u32.to_le_bytes();

    // TLV: [5F 46 04 <4B>] (7B) + [95 <len_bytes> <payload>]
    let mut data = Vec::with_capacity(7 + 3 + payload.len());
    data.extend_from_slice(&[0x5F, 0x46, 0x04]);
    data.extend_from_slice(&timer_le);
    data.push(0x95);
    encode_ber_len(payload.len(), &mut data);
    data.extend_from_slice(payload);

    // APDU: FF C2 00 01 <Lc> <data> <Le=00>
    let mut apdu = Vec::with_capacity(5 + data.len() + 3);
    apdu.extend_from_slice(&[0xFF, 0xC2, 0x00, 0x01]);
    if data.len() <= 255 {
        apdu.push(data.len() as u8);
        apdu.extend_from_slice(&data);
        apdu.push(0x00);
    } else {
        apdu.push(0x00);
        let lc = (data.len() as u16).to_be_bytes();
        apdu.extend_from_slice(&lc);
        apdu.extend_from_slice(&data);
        apdu.extend_from_slice(&[0x00, 0x00]);
    }
    Ok(apdu)
}

/// Parses a PC/SC 2.01 `Transparent Exchange` response (BER-TLV + SW1/SW2) and extracts
/// the PICC response payload from Tag `0x97`.
///
/// Supports multi-byte BER-TLV tags (including 3+ byte tags with continuation bit `0x80`).
///
/// # Errors
/// Returns [`PcscError::Core`] on non-`9000` APDU status, or [`PcscError::TransparentSession`]
/// on malformed TLV or reader-reported Tag `0xC0` error.
pub fn parse_transparent_exchange_response(raw_apdu_rsp: &[u8]) -> Result<Vec<u8>, PcscError> {
    let parsed = ResponseApduRef::parse(raw_apdu_rsp)?;
    let data = parsed.into_result()?;

    let mut pos = 0;
    let mut picc_response: Option<Vec<u8>> = None;
    let mut error_status: Option<[u8; 3]> = None;

    while pos < data.len() {
        let tag = decode_ber_tag(data, &mut pos)?;
        let len = decode_ber_len(data, &mut pos)?;
        if pos.checked_add(len).is_none_or(|end| end > data.len()) {
            return Err(PcscError::TransparentSession(format!(
                "BER-TLV value out of bounds for tag 0x{tag:X}"
            )));
        }
        let value = &data[pos..pos + len];
        pos += len;

        match tag {
            // Tag 0x97: Response Data from ICC
            0x97 => picc_response = Some(value.to_vec()),
            // Tag 0xC0: Error Status (3 bytes: [err_idx, sw1, sw2])
            0xC0 if value.len() >= 3 && (value[1] != 0x90 || value[2] != 0x00) => {
                error_status = Some([value[0], value[1], value[2]]);
            }
            _ => {}
        }
    }

    if let Some(payload) = picc_response {
        return Ok(payload);
    }
    if let Some([idx, sw1, sw2]) = error_status {
        return Err(PcscError::TransparentSession(format!(
            "reader reported TLV error at object #{idx}: status={sw1:02X}{sw2:02X}"
        )));
    }
    Err(PcscError::TransparentSession(
        "missing response data TLV (tag 0x97) in transparent exchange response".into(),
    ))
}

/// Builds an ACS ACR122U / PN532 `InCommunicateThru` APDU (`FF 00 00 00 <Lc> D4 42 <payload>`).
///
/// # Errors
/// Returns [`PcscError::TransparentSession`] if `payload.len() + 2 > 255`.
pub fn build_acs_pn532_apdu(payload: &[u8]) -> Result<Vec<u8>, PcscError> {
    let lc = 2 + payload.len();
    if lc > 255 {
        return Err(PcscError::TransparentSession(format!(
            "payload too large for ACS PN532 InCommunicateThru: {} bytes",
            payload.len()
        )));
    }
    let mut apdu = Vec::with_capacity(5 + lc);
    apdu.extend_from_slice(&[0xFF, 0x00, 0x00, 0x00, lc as u8, 0xD4, 0x42]);
    apdu.extend_from_slice(payload);
    Ok(apdu)
}

/// Parses an ACS ACR122U / PN532 `InCommunicateThru` response (`D5 43 <status> <payload> 90 00`).
///
/// # Errors
/// Returns [`PcscError::Core`] or [`PcscError::TransparentSession`] on invalid header or error status.
pub fn parse_acs_pn532_response(raw_apdu_rsp: &[u8]) -> Result<Vec<u8>, PcscError> {
    let parsed = ResponseApduRef::parse(raw_apdu_rsp)?;
    let data = parsed.into_result()?;
    if data.len() < 3 || data[0] != 0xD5 || data[1] != 0x43 {
        return Err(PcscError::TransparentSession(format!(
            "unexpected PN532 response header: {:02X?}",
            &data[..data.len().min(4)]
        )));
    }
    let pn532_status = data[2] & 0x3F;
    if pn532_status != 0x00 {
        return Err(PcscError::TransparentSession(format!(
            "PN532 InCommunicateThru error status: 0x{pn532_status:02X}"
        )));
    }
    Ok(data[3..].to_vec())
}

/// Builds a Sony PaSoRi passthrough APDU (`FF FE 00 00 <Lc> <payload>`).
///
/// # Errors
/// Returns [`PcscError::TransparentSession`] if `payload.len() > 255`.
pub fn build_sony_pasori_apdu(payload: &[u8]) -> Result<Vec<u8>, PcscError> {
    if payload.len() > 255 {
        return Err(PcscError::TransparentSession(format!(
            "payload too large for Sony PaSoRi APDU: {} bytes",
            payload.len()
        )));
    }
    let mut apdu = Vec::with_capacity(5 + payload.len());
    apdu.extend_from_slice(&[0xFF, 0xFE, 0x00, 0x00, payload.len() as u8]);
    apdu.extend_from_slice(payload);
    Ok(apdu)
}

/// Parses a Sony PaSoRi passthrough response (`<payload> 90 00`).
///
/// # Errors
/// Returns [`PcscError::Core`] on non-`9000` status word or truncated response.
pub fn parse_sony_pasori_response(raw_apdu_rsp: &[u8]) -> Result<Vec<u8>, PcscError> {
    let parsed = ResponseApduRef::parse(raw_apdu_rsp)?;
    Ok(parsed.into_result()?.to_vec())
}

/// Infers the fallback Type F dialect from a PC/SC reader name when `FF C2` is rejected.
pub fn infer_fallback_strategy(reader_name: &str) -> ActiveTypeFStrategy {
    let lower = reader_name.to_ascii_lowercase();
    if lower.contains("acr122") || lower.contains("pn532") || lower.contains("acs") {
        ActiveTypeFStrategy::AcsPn532
    } else {
        ActiveTypeFStrategy::SonyPasori
    }
}

fn decode_ber_tag(data: &[u8], pos: &mut usize) -> Result<u32, PcscError> {
    if *pos >= data.len() {
        return Err(PcscError::TransparentSession(
            "truncated BER-TLV tag".into(),
        ));
    }
    let first = data[*pos];
    *pos += 1;
    let mut tag = u32::from(first);
    if (first & 0x1F) == 0x1F {
        let mut extra = 0usize;
        loop {
            if *pos >= data.len() {
                return Err(PcscError::TransparentSession(
                    "truncated multi-byte BER-TLV tag".into(),
                ));
            }
            if extra >= 3 {
                return Err(PcscError::TransparentSession(
                    "BER-TLV tag exceeds 4 bytes".into(),
                ));
            }
            let b = data[*pos];
            *pos += 1;
            tag = (tag << 8) | u32::from(b);
            extra += 1;
            if (b & 0x80) == 0 {
                break;
            }
        }
    }
    Ok(tag)
}

fn encode_ber_len(len: usize, out: &mut Vec<u8>) {
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xFF {
        out.push(0x81);
        out.push(len as u8);
    } else {
        out.push(0x82);
        let be = (len as u16).to_be_bytes();
        out.push(be[0]);
        out.push(be[1]);
    }
}

fn decode_ber_len(data: &[u8], pos: &mut usize) -> Result<usize, PcscError> {
    if *pos >= data.len() {
        return Err(PcscError::TransparentSession(
            "truncated BER-TLV length".into(),
        ));
    }
    let first = data[*pos];
    *pos += 1;
    if (first & 0x80) == 0 {
        Ok(usize::from(first))
    } else {
        let num_bytes = usize::from(first & 0x7F);
        if num_bytes == 0 || num_bytes > 2 || *pos + num_bytes > data.len() {
            return Err(PcscError::TransparentSession(
                "invalid BER-TLV length encoding".into(),
            ));
        }
        let mut len = 0usize;
        for _ in 0..num_bytes {
            len = (len << 8) | usize::from(data[*pos]);
            *pos += 1;
        }
        Ok(len)
    }
}
