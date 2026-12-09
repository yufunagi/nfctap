//! PC/SC 接続オプションおよび Type F 透過通信戦略（PC/SC 2.01 Transparent Session / ACS PN532 / Sony PaSoRi）。

use proxcard_core::iso7816::ResponseApduRef;

use crate::error::PcscError;

/// PC/SC カード接続時の共有モード。
///
/// Type F の Transparent Session 利用時に他プロセスからの割り込みによる状態リセットを防ぐ場合は
/// [`ShareMode::Exclusive`] を推奨します。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum ShareMode {
    /// 複数プロセス間でリーダーを共有（`SCARD_SHARE_SHARED`）。
    #[default]
    Shared,
    /// カードを排他占有（`SCARD_SHARE_EXCLUSIVE`）。Transparent Session や相互認証時の安定性向上に有効。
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

/// Type F（JIS X 6319-4）透過フレーム送受信方式の選択。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum TypeFTransportMode {
    /// 自動判定（推奨）: PC/SC 2.01 標準の Transparent Session (`FF C2`) を優先試行し、
    /// 非対応応答時はリーダー名から ACS PN532 / Sony PaSoRi 方言へ自動フォールバックする。
    #[default]
    Auto,
    /// PC/SC 2.01 Part 3 標準 Transparent Session (`FF C2 00 00/01/02`) を明示使用。
    TransparentSession,
    /// ACS ACR122U / PN532 Direct Transmit (`FF 00 00 00 <len> D4 42 <payload>`) を明示使用。
    AcsPn532,
    /// Sony PaSoRi (RC-S380 等) 独自透過 APDU (`FF FE 00 00 <len> <payload>`) を明示使用。
    SonyPasori,
}

/// カード接続・監視時の設定オプション。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CardOptions {
    /// PC/SC 接続共有モード（デフォルト: `ShareMode::Shared`）。
    pub share_mode: ShareMode,
    /// Type F 透過通信方式（デフォルト: `TypeFTransportMode::Auto`）。
    pub type_f_transport: TypeFTransportMode,
    /// `SharingViolation` / `ProtoMismatch` 発生時の接続リトライ回数（デフォルト: `5`）。
    pub connect_retries: u8,
    /// 接続リトライ間隔（ミリ秒、デフォルト: `50` ms）。
    pub connect_retry_delay_ms: u64,
    /// `ShareMode::Exclusive` で `SharingViolation` が解消しない場合に `ShareMode::Shared` へフォールバックするか（デフォルト: `true`）。
    pub fallback_to_shared: bool,
    /// `RemovedCard`（Windows）および `NoSmartcard`（Linux `pcscd`）発生時も
    /// `connect_retries` の範囲で再試行するか（デフォルト: `false`）。
    ///
    /// 透過セッション終了直後の RF 再確立待ち中に即座に `connect_reader` を呼び出す場合などに有効化します。
    pub retry_on_removed_card: bool,
}

impl Default for CardOptions {
    fn default() -> Self {
        Self::new()
    }
}

impl CardOptions {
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

    pub const fn with_share_mode(mut self, mode: ShareMode) -> Self {
        self.share_mode = mode;
        self
    }

    pub const fn with_type_f_transport(mut self, mode: TypeFTransportMode) -> Self {
        self.type_f_transport = mode;
        self
    }

    pub const fn with_connect_retries(mut self, retries: u8, delay_ms: u64) -> Self {
        self.connect_retries = retries;
        self.connect_retry_delay_ms = delay_ms;
        self
    }

    pub const fn with_fallback_to_shared(mut self, enable: bool) -> Self {
        self.fallback_to_shared = enable;
        self
    }

    pub const fn with_retry_on_removed_card(mut self, enable: bool) -> Self {
        self.retry_on_removed_card = enable;
        self
    }
}

/// 実際に確定した Type F 透過通信バックエンド。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ActiveTypeFStrategy {
    /// PC/SC 2.01 Part 3 Transparent Session (`FF C2`)
    TransparentSession,
    /// ACS ACR122U / PN532 (`FF 00 00 00 ... D4 42 ...`)
    AcsPn532,
    /// Sony PaSoRi (`FF FE 00 00 ...`)
    SonyPasori,
}

// ============================================================================
// PC/SC 2.01 Part 3 Transparent Session (FF C2) APDU & BER-TLV エンコード/デコード
// ============================================================================

/// `Start Transparent Session` APDU: `FF C2 00 00 02 81 00`
pub const APDU_START_TRANSPARENT_SESSION: [u8; 7] = [0xFF, 0xC2, 0x00, 0x00, 0x02, 0x81, 0x00];

/// `End Transparent Session` APDU（PC/SC 2.01 Part 3 Manage Session `P2=0x00`）: `FF C2 00 00 02 82 00`
pub const APDU_END_TRANSPARENT_SESSION: [u8; 7] = [0xFF, 0xC2, 0x00, 0x00, 0x02, 0x82, 0x00];

/// PC/SC CCID Escape コマンド用 IOCTL コードの既定値（Windows 向け `SCARD_CTL_CODE(3500)`）。
///
/// Linux / macOS では `CM_IOCTL_GET_FEATURE_REQUEST` (`SCARD_CTL_CODE(3400)`) 経由で
/// `FEATURE_CCID_ESC_COMMAND` (`0x13`) を動的取得します。
pub fn ioctl_ccid_escape() -> u32 {
    pcsc::ctl_code(3500) as u32
}

/// PC/SC Part 10 `FEATURE_CCID_ESC_COMMAND` の機能タグ値（`0x13`）。
pub const FEATURE_CCID_ESC_COMMAND: u8 = 0x13;

/// PC/SC Part 10 `CM_IOCTL_GET_FEATURE_REQUEST` (`SCARD_CTL_CODE(3400)`) レスポンス TLV から
/// `FEATURE_CCID_ESC_COMMAND` (`0x13`) の IOCTL コード（4 バイトビッグエンディアン）を抽出する。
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

/// 環境変数 `PROXCARD_TRACE` が `"1"` または `"true"` のときのみ APDU 16 進トレースを有効化する。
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

/// `pcsc` クレート（v2.9）が debug ビルド時に未知の Win32 エラーコード（`0x16` 等）で
/// パニックする挙動を安全に `PcscError` へ変換するガード。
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

/// `Drop` 等のクリーンアップ処理中に `pcsc` クレート内パニックでプロセスが異常終了するのを防ぐガード。
pub(crate) fn ignore_pcsc_panic<F: FnOnce()>(f: F) {
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(f));
}

/// 送受信トレース（`tracing` feature または `PROXCARD_TRACE=1`）を共通化するヘルパー。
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

/// トランザクション上で生 APDU を送受信する（`PROXCARD_TRACE=1` 時のみ 16 進ダンプ）。
pub(crate) fn transmit_tx_traced<'a>(
    tx: &pcsc::Transaction<'_>,
    apdu: &[u8],
    rx: &'a mut [u8],
) -> Result<&'a [u8], PcscError> {
    trace_exchange("APDU", apdu, || guard_pcsc_panic(|| tx.transmit(apdu, rx)))
}

/// カードハンドル上で生 APDU を送受信する（`PROXCARD_TRACE=1` 時のみ 16 進ダンプ）。
pub(crate) fn transmit_card_traced<'a>(
    card: &pcsc::Card,
    apdu: &[u8],
    rx: &'a mut [u8],
) -> Result<&'a [u8], PcscError> {
    trace_exchange("APDU", apdu, || {
        guard_pcsc_panic(|| card.transmit(apdu, rx))
    })
}

/// `ShareMode::Direct` + `IOCTL_CCID_ESCAPE` 用のパニック安全ハンドル。
///
/// Windows では `pcsc-sys` 経由で `SCardConnect` / `SCardControl` / `SCardDisconnect` を
/// 直接呼び出すことで、デバイス過渡状態の Win32 エラー（`0x16` 等）による `pcsc` クレート内パニックを
/// 完全に回避します。
#[cfg(windows)]
pub(crate) struct DirectEscapeHandle {
    ctx: pcsc_sys::SCARDCONTEXT,
    card: pcsc_sys::SCARDHANDLE,
    ctl: u32,
}

#[cfg(windows)]
impl DirectEscapeHandle {
    pub(crate) fn connect(reader_name: &str) -> Result<Self, PcscError> {
        let mut ctx: pcsc_sys::SCARDCONTEXT = 0;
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

        let c_name = std::ffi::CString::new(reader_name)
            .map_err(|_| PcscError::InvalidReaderName(reader_name.to_string()))?;
        let mut card: pcsc_sys::SCARDHANDLE = 0;
        let mut active_proto: pcsc_sys::DWORD = 0;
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
        let mut bytes_returned: pcsc_sys::DWORD = 0;
        let rc = unsafe {
            pcsc_sys::SCardControl(
                self.card,
                self.ctl,
                apdu.as_ptr().cast(),
                apdu.len() as pcsc_sys::DWORD,
                rx.as_mut_ptr().cast(),
                rx.len() as pcsc_sys::DWORD,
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
    // Linux libccid 向けフォールバック: IOCTL_SMARTCARD_VENDOR_IFD_EXCHANGE (SCARD_CTL_CODE(1))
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
        let ctx = guard_pcsc_panic(|| pcsc::Context::establish(pcsc::Scope::User))?;
        let c_name = std::ffi::CString::new(reader_name)
            .map_err(|_| PcscError::InvalidReaderName(reader_name.to_string()))?;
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
        let card = self.card.as_ref().ok_or(PcscError::WatcherClosed)?;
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
    /// `IOCTL_CCID_ESCAPE` 経由でコマンドを送受信する（`PROXCARD_TRACE=1` 時のみ 16 進ダンプ）。
    pub(crate) fn control_traced<'a>(
        &self,
        apdu: &[u8],
        rx: &'a mut [u8],
    ) -> Result<&'a [u8], PcscError> {
        trace_exchange("CCID", apdu, || self.control_raw(apdu, rx))
    }
}

/// PC/SC 2.01 `Transparent Exchange` (`FF C2 00 01`) のデータオブジェクトを構築する。
///
/// - `5F 46 04 <timeout_us as u32 LE>`: Timer TLV（動的タイムアウト通知）
/// - `95 <len> <payload>`: Transceive TLV（先頭 LEN 付き JIS X 6319-4 情報フィールド）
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

    // APDU 構築 (FF C2 00 01 <Lc> <data> <Le=00>)
    let mut apdu = Vec::with_capacity(5 + data.len() + 3);
    apdu.extend_from_slice(&[0xFF, 0xC2, 0x00, 0x01]);
    if data.len() <= 255 {
        apdu.push(data.len() as u8);
        apdu.extend_from_slice(&data);
        apdu.push(0x00);
    } else {
        // Extended APDU
        apdu.push(0x00);
        let lc = (data.len() as u16).to_be_bytes();
        apdu.extend_from_slice(&lc);
        apdu.extend_from_slice(&data);
        apdu.extend_from_slice(&[0x00, 0x00]);
    }
    Ok(apdu)
}

/// `Transparent Exchange` レスポンス（BER-TLV + SW1/SW2）から PICC 応答ペイロード（Tag `97`）を抽出する。
pub fn parse_transparent_exchange_response(raw_apdu_rsp: &[u8]) -> Result<Vec<u8>, PcscError> {
    let parsed = ResponseApduRef::parse(raw_apdu_rsp)?;
    let data = parsed.into_result()?;

    let mut pos = 0;
    let mut picc_response: Option<Vec<u8>> = None;
    let mut error_status: Option<[u8; 3]> = None;

    while pos < data.len() {
        let tag_first = data[pos];
        pos += 1;
        let tag: u16 = if (tag_first & 0x1F) == 0x1F {
            if pos >= data.len() {
                return Err(PcscError::TransparentSession(
                    "truncated 2-byte BER-TLV tag".into(),
                ));
            }
            let second = data[pos];
            pos += 1;
            u16::from_be_bytes([tag_first, second])
        } else {
            u16::from(tag_first)
        };

        let len = decode_ber_len(data, &mut pos)?;
        if pos + len > data.len() {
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

/// ACS ACR122U / PN532 `InCommunicateThru` 透過 APDU (`FF 00 00 00 <Lc> D4 42 <payload>`) を構築する。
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

/// ACS ACR122U / PN532 `InCommunicateThru` レスポンス (`D5 43 <status> <payload> 90 00`) を解析する。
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

/// Sony PaSoRi 独自透過 APDU (`FF FE 00 00 <Lc> <payload>`) を構築する。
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

/// Sony PaSoRi 独自透過レスポンス (`<payload> 90 00`) を解析する。
pub fn parse_sony_pasori_response(raw_apdu_rsp: &[u8]) -> Result<Vec<u8>, PcscError> {
    let parsed = ResponseApduRef::parse(raw_apdu_rsp)?;
    Ok(parsed.into_result()?.to_vec())
}

/// リーダー名から `FF C2` 非対応時のフォールバック戦略を推定する。
pub fn infer_fallback_strategy(reader_name: &str) -> ActiveTypeFStrategy {
    let lower = reader_name.to_ascii_lowercase();
    if lower.contains("acr122") || lower.contains("pn532") || lower.contains("acs") {
        ActiveTypeFStrategy::AcsPn532
    } else {
        // Sony PaSoRi (RC-S380 / RC-S370 等) およびその他国内リーダー向けデフォルトフォールバック
        ActiveTypeFStrategy::SonyPasori
    }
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
