//! PC/SC カードハンドル・ATR 自動振り分け・Type F 透過セッション実装。
//!
//! Type F の透過セッションでは、Windows CCID ドライバによるカード離脱誤認（`SCARD_W_REMOVED_CARD`）および
//! Win32 エラー `0x16` 等による `pcsc` クレート内パニックを回避するため、
//! `DirectEscapeHandle`（`ShareMode::Direct` + `IOCTL_CCID_ESCAPE`）経由の PC/SC 2.01 Transparent Session を
//! 優先使用し、非対応リーダーでは `SCardBeginTransaction` 保護下の通常 `SCardTransmit` へ自動フォールバックします。

use std::collections::HashMap;
use std::ffi::CString;
use std::fmt;
use std::ops::{Deref, DerefMut};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use proxcard_core::atr::{AtrInfo, CardKind, parse_atr};
use proxcard_core::iso7816::{ApduTransport, Iso7816Card, ResponseApduRef};
use proxcard_core::type_a::TypeAMemoryCard;
use proxcard_core::type_f::{TneOptions, TneResult, TypeFCard, TypeFTransport};

use crate::error::PcscError;
use crate::transparent::{
    APDU_END_TRANSPARENT_SESSION, APDU_START_TRANSPARENT_SESSION, ActiveTypeFStrategy, CardOptions,
    DirectEscapeHandle, ShareMode, TypeFTransportMode, build_acs_pn532_apdu,
    build_sony_pasori_apdu, build_transparent_exchange_apdu, guard_pcsc_panic, ignore_pcsc_panic,
    infer_fallback_strategy, parse_acs_pn532_response, parse_sony_pasori_response,
    parse_transparent_exchange_response, transmit_card_traced, transmit_tx_traced,
};

/// 受信 APDU バッファサイズ（Extended APDU / 最大透過レスポンスを余裕をもって収容）。
const MAX_RX_BUFFER: usize = 4096;

/// OS ごとの `DirectEscapeHandle` 優先ポリシー。
///
/// Windows / Linux では RC-S300 等の CCID ドライバによるセッション中 `RemovedCard` を防ぐため
/// `ShareMode::Direct` + CCID Escape を優先し、macOS (`CryptoTokenKit`) では無駄な切断・再接続を避けて
/// 既存ハンドル上の `SCardBeginTransaction` + `SCardTransmit` 経路を優先します。
const PREFER_DIRECT_ESCAPE: bool = !cfg!(target_os = "macos");

/// リーダーごとの透過セッション状態（`Watcher` との共有用）。
#[derive(Debug, Clone, Copy)]
pub(crate) enum SessionState {
    /// 透過セッション実行中（Linux `pcscd` では実行中も `EMPTY` が通知されるため離脱とみなさない）。
    Active,
    /// 透過セッション終了直後（`post_session_grace` 以内の `EMPTY` を RF 再確立瞬断として吸収）。
    Ended(Instant),
}

/// リーダーごとの透過セッション状態を `Watcher` と共有するためのトラッカー。
pub(crate) type SessionTracker = Arc<Mutex<HashMap<String, SessionState>>>;

/// `SessionState::Active` のライフサイクルを RAII で管理するガード。
///
/// - 生成時に `SessionState::Active` を記録する。
/// - セッションが正常開始（`81 00` 成功）した場合は [`Self::mark_started`] を呼ぶ。
/// - `Drop` 時に `started == true` なら `SessionState::Ended(Instant::now())` へ遷移し、
///   `started == false`（開始前エラーやパニック）ならエントリを削除して `Active` 固着や誤猶予を防ぐ。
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

/// PC/SC カードへの汎用 APDU 送受信トランスポート（`Iso7816Card` / `TypeAMemoryCard` 用）。
pub struct PcscApduTransport {
    card: pcsc::Card,
    reader_name: String,
    atr: Vec<u8>,
}

impl PcscApduTransport {
    pub fn new(card: pcsc::Card, reader_name: String, atr: Vec<u8>) -> Self {
        Self {
            card,
            reader_name,
            atr,
        }
    }

    pub fn reader_name(&self) -> &str {
        &self.reader_name
    }

    pub fn atr(&self) -> &[u8] {
        &self.atr
    }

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
        let mut rx = vec![0u8; MAX_RX_BUFFER];
        let rsp = transmit_card_traced(&self.card, apdu, &mut rx)?;
        Ok(rsp.to_vec())
    }
}

/// 透過セッションの内部通信バックエンド。
enum SessionBackend<'a> {
    /// `ShareMode::Direct` + `IOCTL_CCID_ESCAPE`（リーダー本体への直接透過接続、パニック安全）
    DirectEscape { handle: Option<DirectEscapeHandle> },
    /// 通常カードハンドル上の `SCardBeginTransaction` + `SCardTransmit`
    Transaction { tx: Option<pcsc::Transaction<'a>> },
}

/// Type F 透過トランスポート（`DirectEscapeHandle` 優先、非対応時は `Transaction + Transmit`）。
pub struct PcscTypeFTransport<'a> {
    backend: SessionBackend<'a>,
    reader_name: String,
    strategy: ActiveTypeFStrategy,
    session_active: bool,
    // フィールド宣言順により `Drop::drop` 実行後に解放され、`82 00` 完了後に `Ended` へ遷移する
    session_guard: Option<SessionGuard>,
}

impl<'a> PcscTypeFTransport<'a> {
    /// `DirectEscapeHandle` で Transparent Session の開始を試行する。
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
        let mut rx = vec![0u8; 256];
        let rsp = handle
            .control_traced(&APDU_START_TRANSPARENT_SESSION, &mut rx)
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
        let mut rx = vec![0u8; 256];
        let Ok(rsp) = transmit_tx_traced(tx, &APDU_START_TRANSPARENT_SESSION, &mut rx) else {
            return false;
        };
        let Ok(parsed) = ResponseApduRef::parse(rsp) else {
            return false;
        };
        parsed.is_ok()
    }

    fn send_apdu<'r>(&self, apdu: &[u8], rx: &'r mut [u8]) -> Result<&'r [u8], PcscError> {
        match &self.backend {
            SessionBackend::DirectEscape {
                handle: Some(handle),
            } => handle.control_traced(apdu, rx),
            SessionBackend::Transaction { tx: Some(tx) } => transmit_tx_traced(tx, apdu, rx),
            _ => Err(PcscError::WatcherClosed),
        }
    }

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
        // `82 00` 送信およびハンドル解放の直後に SessionGuard を解放し、`Ended(now)` へ遷移させる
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
        let mut rx = vec![0u8; MAX_RX_BUFFER];
        match self.strategy {
            ActiveTypeFStrategy::TransparentSession => {
                let apdu = build_transparent_exchange_apdu(frame, timeout_us)?;
                let rsp = self.send_apdu(&apdu, &mut rx)?;
                parse_transparent_exchange_response(rsp)
            }
            ActiveTypeFStrategy::AcsPn532 => {
                let apdu = build_acs_pn532_apdu(frame)?;
                let rsp = self.send_apdu(&apdu, &mut rx)?;
                parse_acs_pn532_response(rsp)
            }
            ActiveTypeFStrategy::SonyPasori => {
                let apdu = build_sony_pasori_apdu(frame)?;
                let rsp = self.send_apdu(&apdu, &mut rx)?;
                parse_sony_pasori_response(rsp)
            }
        }
    }
}

/// 透過セッションハンドル。
///
/// [`TypeFCard<PcscTypeFTransport<'_>>`] へ `Deref` / `DerefMut` するため、
/// `proxcard-core` の全 Type F メソッドをそのまま呼び出せます。
/// `Drop` 時に必ず `End Transparent Session` を送信してリーダーの自動ポーリングを復帰させます。
pub struct TypeFSession<'a> {
    inner: TypeFCard<PcscTypeFTransport<'a>>,
}

impl<'a> TypeFSession<'a> {
    /// 現在有効な透過通信戦略を返す。
    pub fn active_strategy(&self) -> ActiveTypeFStrategy {
        self.inner.transport().active_strategy()
    }

    /// 附属書 G（TNE 法）によるリレー攻撃対策検証を一括実行する。
    pub fn verify_proximity(&mut self) -> Result<TneResult, PcscError> {
        self.verify_proximity_with_options(TneOptions::default())
    }

    /// ステップ a/d の省略等を指定して TNE 近接検証を実行する。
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

/// PC/SC 接続済み Type F カードハンドル。
///
/// [`Self::begin_session`] で透過セッション（[`TypeFSession`]）を開始してコマンドを送受信します。
pub struct PcscTypeFCard {
    card: Option<pcsc::Card>,
    reader_name: String,
    atr: Vec<u8>,
    options: CardOptions,
    session_tracker: Option<SessionTracker>,
}

impl PcscTypeFCard {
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

    pub fn reader_name(&self) -> &str {
        &self.reader_name
    }

    pub fn atr(&self) -> &[u8] {
        &self.atr
    }

    /// 透過セッション（[`TypeFSession`]）を開始する。
    ///
    /// `Auto` / `TransparentSession` の場合、Windows / Linux ではまず `DirectEscapeHandle`
    /// （`ShareMode::Direct` + CCID Escape）経由の接続を試行し、非対応時は通常ハンドル上の
    /// `SCardBeginTransaction` + `SCardTransmit` へフォールバックします。
    /// macOS では既存ハンドル上の `Transaction` 経路を優先します。
    ///
    /// # Errors
    /// - PC/SC 接続の再確立やトランザクション開始に失敗した場合
    /// - `TypeFTransportMode::TransparentSession` 指定時にリーダーが `FF C2` を拒否した場合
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
            // Direct 非対応リーダーの場合は connect_retries / fallback_to_shared 付きで通常接続を再確立
            let ctx = guard_pcsc_panic(|| pcsc::Context::establish(pcsc::Scope::User))?;
            self.card = Some(connect_pcsc_card_with_retries(
                &ctx,
                &self.reader_name,
                self.options,
            )?);
        }

        let card = self.card.as_mut().ok_or(PcscError::WatcherClosed)?;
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

/// `RemovedCard` 等で通常ハンドル経由の `End Transparent Session` がブロックされた場合や
/// 起動時リセット時に、`DirectEscapeHandle`（`ShareMode::Direct` + `IOCTL_CCID_ESCAPE`）で
/// リーダー本体へ直接 `End Transparent Session` (`FF C2 00 00 02 82 00`) を送る。
pub(crate) fn force_end_transparent_session_direct(reader_name: &str) {
    if let Ok(handle) = DirectEscapeHandle::connect(reader_name) {
        let mut rx = [0u8; 64];
        let _ = handle.control_traced(&APDU_END_TRANSPARENT_SESSION, &mut rx);
    }
}

/// PC/SC 接続済み ISO/IEC 7816-4 カードハンドル（Type A / Type B 共通）。
pub type PcscIso7816Card = Iso7816Card<PcscApduTransport>;

/// PC/SC 接続済み Type A メモリカードハンドル（NTAG / MIFARE）。
pub type PcscTypeAMemoryCard = TypeAMemoryCard<PcscApduTransport>;

/// ATR により自動判別されたカードハンドル。
#[derive(Debug)]
#[non_exhaustive]
pub enum Card {
    /// Type F（JIS X 6319-4:2026 / FeliCa）
    TypeF(PcscTypeFCard),
    /// ISO/IEC 7816-4（ISO 14443-4 Type A / Type B / 接触型スマートカード）
    Iso7816(PcscIso7816Card),
    /// Type A メモリカード（NTAG / MIFARE）
    TypeAMemory(PcscTypeAMemoryCard),
}

impl Card {
    /// 接続済み `pcsc::Card` の ATR を解析し、適切な高レベルハンドルへ自動振り分けする。
    ///
    /// # Errors
    /// 将来の拡張でカード初期化に失敗した場合に `PcscError` を返します。
    pub fn from_pcsc_card(
        card: pcsc::Card,
        reader_name: String,
        atr: Vec<u8>,
        options: CardOptions,
    ) -> Result<Self, PcscError> {
        Self::from_pcsc_card_with_tracker(card, reader_name, atr, options, None)
    }

    pub(crate) fn from_pcsc_card_with_tracker(
        card: pcsc::Card,
        reader_name: String,
        atr: Vec<u8>,
        options: CardOptions,
        session_tracker: Option<SessionTracker>,
    ) -> Result<Self, PcscError> {
        let info: AtrInfo = parse_atr(&atr);
        match info.kind {
            CardKind::TypeF => Ok(Self::TypeF(PcscTypeFCard::with_session_tracker(
                card,
                reader_name,
                atr,
                options,
                session_tracker,
            ))),
            CardKind::TypeAMemory => {
                let transport = PcscApduTransport::new(card, reader_name, atr);
                Ok(Self::TypeAMemory(TypeAMemoryCard::new(transport)))
            }
            CardKind::Iso7816 | _ => {
                let transport = PcscApduTransport::new(card, reader_name, atr);
                Ok(Self::Iso7816(Iso7816Card::new(transport)))
            }
        }
    }
}

/// 接続中の PC/SC リーダー一覧を取得する。
///
/// リーダーが 1 台も接続されていない場合はエラーではなく空の `Vec` を返します。
///
/// # Errors
/// OS の PC/SC サービス（`SCardSvr` / `pcscd`）へ接続できない場合等に `PcscError` を返します。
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

/// 指定リーダーに現在タッチされているカードへ接続し、ATR 解析により自動振り分けした [`Card`] を返す。
///
/// # Errors
/// - リーダー名が不正（NUL バイト含有）または存在しない場合
/// - カードが未設置（`NoSmartcard` / `RemovedCard`）または他プロセスと共有競合した場合
/// - ATR が空の過渡状態（`UnresponsiveCard`）だった場合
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

    let mut name_buf = vec![0u8; 256];
    let mut atr_buf = [0u8; pcsc::MAX_ATR_SIZE];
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
    Card::from_pcsc_card_with_tracker(
        pcsc_card,
        reader_name.to_string(),
        atr,
        options,
        session_tracker,
    )
}
