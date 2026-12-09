//! 複数 PC/SC リーダー監視および同期 `Watcher` イテレータ実装。
//!
//! - `PcscTypeFTransport` の透過セッション状態（`Active` / `Ended`）をリーダーごとに共有し、
//!   **セッション実行中および終了直後の猶予時間（デフォルト 500ms）内に発生した `EMPTY` のみ** RF 再起動瞬断として吸収します。
//! - それ以外の通常状態での物理的なカード離脱は **0ms（デバウンスなし）で即座に `CardEvent::Removed` を発火** します。
//! - 空 ATR 過渡状態のガード、USB 抜き差し（`\\?PnP?\Notification`）、Windows `SCardSvr` 停止からの自動復帰に対応します。

use std::collections::{HashMap, HashSet};
use std::ffi::CString;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crate::card::{
    Card, SessionState, SessionTracker, connect_reader_with_context,
    force_end_transparent_session_direct, list_readers_with_context,
};
use crate::error::PcscError;
use crate::transparent::{CardOptions, guard_pcsc_panic, ignore_pcsc_panic, trace_enabled};

/// リーダー挿抜通知用の PC/SC 標準仮想リーダー名。
const PNP_NOTIFICATION_READER: &str = "\\\\?PnP?\\Notification";

/// デフォルトの透過セッション終了後 RF 再確立猶予時間。
///
/// RC-S300 等の CCID リーダーは `End Transparent Session` (`82 00`) 後の RF 再起動に
/// 約 350〜450ms 要するため、余裕をもって 500ms としています。
/// （この猶予は自前の透過セッション終了直後の `EMPTY` にのみ適用され、通常時の物理離脱は 0ms で即時発火します。）
pub const DEFAULT_POST_SESSION_GRACE: Duration = Duration::from_millis(500);

/// デフォルトの `SCardSvr` 停止・再起動時の再確立リトライ間隔。
pub const DEFAULT_SERVICE_RECOVERY_INTERVAL: Duration = Duration::from_millis(500);

/// 透過セッション実行中に保留された `EMPTY` 状態を再評価するポーリング間隔。
const ACTIVE_SESSION_POLL_INTERVAL: Duration = Duration::from_millis(50);

/// `Watcher` / `AsyncWatcher` の監視オプション。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WatcherOptions {
    /// カード接続時のオプション（共有モード・透過通信方式・接続リトライ等）。
    pub card: CardOptions,
    /// 透過セッション終了（`End Transparent Session`）直後にリーダーの RF 再起動に伴う
    /// 一時的な `EMPTY` 遷移を無視する猶予時間（デフォルト: `500ms`）。
    ///
    /// この猶予時間外（通常状態）でのカード離脱はデバウンスなしで即座に `CardEvent::Removed` を発火します。
    /// `Duration::ZERO` を指定すると、セッション終了直後も含め常に即時発火します。
    pub post_session_grace: Duration,
    /// `SCardSvr` 停止・再起動時のコンテキスト再確立リトライ間隔（デフォルト: `500ms`）。
    pub service_recovery_interval: Duration,
}

impl Default for WatcherOptions {
    fn default() -> Self {
        Self {
            card: CardOptions::default(),
            post_session_grace: DEFAULT_POST_SESSION_GRACE,
            service_recovery_interval: DEFAULT_SERVICE_RECOVERY_INTERVAL,
        }
    }
}

impl From<CardOptions> for WatcherOptions {
    fn from(card: CardOptions) -> Self {
        Self {
            card,
            ..Self::default()
        }
    }
}

impl WatcherOptions {
    /// デフォルト設定の [`WatcherOptions`] を生成する。
    pub fn new() -> Self {
        Self::default()
    }

    /// カード接続オプション（共有モード・透過通信方式等）を設定する。
    pub fn with_card_options(mut self, card: CardOptions) -> Self {
        self.card = card;
        self
    }

    /// 透過セッション終了後の RF 再確立猶予時間を設定する。
    pub fn with_post_session_grace(mut self, grace: Duration) -> Self {
        self.post_session_grace = grace;
        self
    }

    /// `SCardSvr` 停止時の自動復帰リトライ間隔を設定する。
    pub fn with_service_recovery_interval(mut self, interval: Duration) -> Self {
        self.service_recovery_interval = interval;
        self
    }
}

/// カード監視イベント。
#[derive(Debug)]
#[non_exhaustive]
pub enum CardEvent {
    /// カードがリーダーにタッチされ、ATR 判別済みのハンドルが確立された。
    Touched {
        reader: String,
        atr: Vec<u8>,
        card: Card,
    },
    /// カードがリーダーから離脱した。
    Removed { reader: String },
    /// 新しい PC/SC リーダーが接続された。
    ReaderAdded { reader: String },
    /// PC/SC リーダーが取り外された。
    ReaderRemoved { reader: String },
}

/// 同期／非同期 `Watcher` 共通のバックグラウンド監視スレッド停止ハンドル。
pub(crate) struct WatcherHandle {
    stop: Arc<AtomicBool>,
    active_ctx: Arc<Mutex<Option<pcsc::Context>>>,
    handle: Option<JoinHandle<()>>,
}

impl WatcherHandle {
    pub(crate) fn spawn<F>(
        thread_name: &str,
        options: WatcherOptions,
        emit: F,
    ) -> Result<Self, PcscError>
    where
        F: FnMut(Result<CardEvent, PcscError>) -> bool + Send + 'static,
    {
        let initial_ctx = establish_initial_context()?;
        let active_ctx = Arc::new(Mutex::new(initial_ctx.clone()));
        let stop = Arc::new(AtomicBool::new(false));

        let stop_clone = Arc::clone(&stop);
        let ctx_slot = Arc::clone(&active_ctx);
        let handle = thread::Builder::new()
            .name(thread_name.into())
            .spawn(move || {
                run_watch_loop(initial_ctx, ctx_slot, options, stop_clone, emit);
            })
            .map_err(|e| {
                PcscError::TransparentSession(format!("failed to spawn watcher thread: {e}"))
            })?;

        Ok(Self {
            stop,
            active_ctx,
            handle: Some(handle),
        })
    }
}

impl Drop for WatcherHandle {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Ok(guard) = self.active_ctx.lock() {
            if let Some(ctx) = guard.as_ref() {
                ignore_pcsc_panic(|| {
                    let _ = ctx.cancel();
                });
            }
        }
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

/// 同期カード監視ハンドル（`Iterator<Item = Result<CardEvent, PcscError>>` を実装）。
pub struct Watcher {
    rx: mpsc::Receiver<Result<CardEvent, PcscError>>,
    _handle: WatcherHandle,
}

impl Watcher {
    /// デフォルト設定（[`WatcherOptions::default()`]）で全リーダーの監視を開始する。
    pub fn start() -> Result<Self, PcscError> {
        Self::with_options(WatcherOptions::default())
    }

    /// 接続共有モードや透過通信方式を指定して監視を開始する。
    pub fn start_with_options(options: CardOptions) -> Result<Self, PcscError> {
        Self::with_options(WatcherOptions::from(options))
    }

    /// [`WatcherOptions`]（セッション終了猶予時間・カード接続設定等）を指定して監視を開始する。
    pub fn with_options(options: WatcherOptions) -> Result<Self, PcscError> {
        let (tx, rx) = mpsc::channel();
        let handle = WatcherHandle::spawn("proxcard-pcsc-watcher", options, move |ev| {
            tx.send(ev).is_ok()
        })?;
        Ok(Self {
            rx,
            _handle: handle,
        })
    }

    /// 次のカードイベントをブロッキング待機して取得する。
    pub fn next_event(&mut self) -> Option<Result<CardEvent, PcscError>> {
        self.rx.recv().ok()
    }
}

impl Iterator for Watcher {
    type Item = Result<CardEvent, PcscError>;

    fn next(&mut self) -> Option<Self::Item> {
        self.next_event()
    }
}

/// 初期 PC/SC コンテキストを確立する。
pub(crate) fn establish_initial_context() -> Result<Option<pcsc::Context>, PcscError> {
    match guard_pcsc_panic(|| pcsc::Context::establish(pcsc::Scope::User)) {
        Ok(ctx) => Ok(Some(ctx)),
        Err(PcscError::Pcsc(e)) if is_service_stopped_error(e) => Ok(None),
        Err(e) => Err(e),
    }
}

fn is_service_stopped_error(err: pcsc::Error) -> bool {
    matches!(
        err,
        pcsc::Error::ServiceStopped
            | pcsc::Error::NoService
            | pcsc::Error::InvalidHandle
            | pcsc::Error::SystemCancelled
    )
}

fn build_reader_states(known: &[String], use_pnp: bool) -> Vec<pcsc::ReaderState> {
    let mut list = Vec::with_capacity(known.len() + usize::from(use_pnp));
    if use_pnp {
        if let Ok(pnp) = CString::new(PNP_NOTIFICATION_READER) {
            list.push(pcsc::ReaderState::new(pnp, pcsc::State::UNAWARE));
        }
    }
    for name in known {
        if let Ok(cname) = CString::new(name.as_str()) {
            list.push(pcsc::ReaderState::new(cname, pcsc::State::UNAWARE));
        }
    }
    list
}

/// セッション実行中または終了直後に観測された `EMPTY` の保留状態。
#[derive(Debug, Clone, Copy)]
enum PendingRemoval {
    /// 透過セッション実行中に観測された `EMPTY`（セッション終了を待ってから猶予期限を設定）。
    DuringActiveSession,
    /// セッション終了後に設定された RF 再確立猶予期限。
    GraceDeadline(Instant),
}

/// 同期／非同期 `Watcher` 共通の PC/SC 監視ループ。
pub(crate) fn run_watch_loop<F>(
    mut initial_ctx: Option<pcsc::Context>,
    active_ctx: Arc<Mutex<Option<pcsc::Context>>>,
    options: WatcherOptions,
    stop: Arc<AtomicBool>,
    mut emit: F,
) where
    F: FnMut(Result<CardEvent, PcscError>) -> bool,
{
    let mut is_first_session = true;
    let session_tracker: SessionTracker = Arc::new(Mutex::new(HashMap::new()));

    while !stop.load(Ordering::SeqCst) {
        let ctx = match initial_ctx.take() {
            Some(c) => c,
            None => match guard_pcsc_panic(|| pcsc::Context::establish(pcsc::Scope::User)) {
                Ok(c) => c,
                Err(PcscError::Pcsc(e)) if is_service_stopped_error(e) => {
                    thread::sleep(options.service_recovery_interval);
                    continue;
                }
                Err(e) => {
                    if !emit(Err(e)) {
                        return;
                    }
                    thread::sleep(options.service_recovery_interval);
                    continue;
                }
            },
        };

        if let Ok(mut guard) = active_ctx.lock() {
            *guard = Some(ctx.clone());
        }

        let mut known_readers = match list_readers_with_context(&ctx) {
            Ok(readers) => readers,
            Err(PcscError::Pcsc(e)) if is_service_stopped_error(e) => {
                if let Ok(mut guard) = active_ctx.lock() {
                    *guard = None;
                }
                thread::sleep(options.service_recovery_interval);
                continue;
            }
            Err(e) => {
                if !emit(Err(e)) {
                    return;
                }
                thread::sleep(options.service_recovery_interval);
                continue;
            }
        };

        for reader in &known_readers {
            force_end_transparent_session_direct(reader);
            if !is_first_session
                && !emit(Ok(CardEvent::ReaderAdded {
                    reader: reader.clone(),
                }))
            {
                return;
            }
        }
        is_first_session = false;

        let mut use_pnp = true;
        let mut states = build_reader_states(&known_readers, use_pnp);
        // 現在カードが載っている（Touched 発火済み）とみなしているリーダー集合
        let mut present_readers: HashSet<String> = HashSet::new();
        // セッション実行中・終了直後の EMPTY に対して RF 再確立を待機しているリーダー
        let mut pending_removals: HashMap<String, PendingRemoval> = HashMap::new();

        while !stop.load(Ordering::SeqCst) {
            if states.is_empty() {
                thread::sleep(options.service_recovery_interval);
                match list_readers_with_context(&ctx) {
                    Ok(current) if !current.is_empty() => {
                        for r in &current {
                            force_end_transparent_session_direct(r);
                            if !emit(Ok(CardEvent::ReaderAdded { reader: r.clone() })) {
                                return;
                            }
                        }
                        known_readers = current;
                        states = build_reader_states(&known_readers, use_pnp);
                    }
                    Ok(_) => {}
                    Err(PcscError::Pcsc(e)) if is_service_stopped_error(e) => break,
                    Err(e) => {
                        if !emit(Err(e)) {
                            return;
                        }
                    }
                }
                continue;
            }

            let wait_timeout = pending_removals
                .values()
                .map(|pending| match *pending {
                    PendingRemoval::DuringActiveSession => ACTIVE_SESSION_POLL_INTERVAL,
                    PendingRemoval::GraceDeadline(deadline) => deadline
                        .saturating_duration_since(Instant::now())
                        .max(Duration::from_millis(1)),
                })
                .min()
                .unwrap_or(Duration::from_secs(1));

            let status_changed =
                match guard_pcsc_panic(|| ctx.get_status_change(wait_timeout, &mut states)) {
                    Ok(()) => true,
                    Err(PcscError::Pcsc(pcsc::Error::Timeout)) => false,
                    Err(PcscError::Pcsc(pcsc::Error::Cancelled)) => return,
                    Err(PcscError::Pcsc(pcsc::Error::UnknownReader)) if use_pnp => {
                        use_pnp = false;
                        states = build_reader_states(&known_readers, false);
                        continue;
                    }
                    Err(PcscError::Pcsc(e)) if is_service_stopped_error(e) => break,
                    Err(e) => {
                        if !emit(Err(e)) {
                            return;
                        }
                        thread::sleep(options.service_recovery_interval);
                        continue;
                    }
                };

            // `\\?PnP?\Notification` 非対応環境（macOS PCSC.framework 等）ではタイムアウトごとに
            // リーダー一覧を再確認してホットプラグ挿抜を検知する
            let mut readers_changed = !use_pnp && !status_changed;
            let mut service_dropped = false;
            let mut pending_events: Vec<Result<CardEvent, PcscError>> = Vec::new();

            if status_changed {
                let now = Instant::now();
                for rs in &mut states {
                    let name = rs.name().to_string_lossy().into_owned();
                    let event_state = rs.event_state();

                    if name == PNP_NOTIFICATION_READER {
                        if event_state.contains(pcsc::State::CHANGED) {
                            readers_changed = true;
                        }
                        rs.sync_current_state();
                        continue;
                    }

                    if !event_state.contains(pcsc::State::CHANGED) {
                        continue;
                    }

                    let atr = rs.atr().to_vec();
                    if trace_enabled() {
                        eprintln!(
                            "[WATCHER] reader='{name}' state={event_state:?} atr_len={}",
                            atr.len()
                        );
                    }
                    #[cfg(feature = "tracing")]
                    tracing::trace!(
                        target: "proxcard_pcsc::watcher",
                        reader = %name,
                        state = ?event_state,
                        atr_len = atr.len(),
                        "reader status changed"
                    );
                    let is_present = event_state.contains(pcsc::State::PRESENT)
                        && !event_state.contains(pcsc::State::MUTE);
                    let is_empty = event_state.contains(pcsc::State::EMPTY);

                    if is_present {
                        // RF 瞬断からの復帰であれば保留をキャンセルし、以降の物理離脱が即時発火するよう終了記録も消去
                        if pending_removals.remove(&name).is_some() {
                            let mut guard =
                                session_tracker.lock().unwrap_or_else(|e| e.into_inner());
                            if matches!(guard.get(&name), Some(SessionState::Ended(_))) {
                                guard.remove(&name);
                            }
                        }

                        // ATR が空の過渡状態では Touched を発火しない
                        if !present_readers.contains(&name) && !atr.is_empty() {
                            match connect_reader_with_context(
                                &ctx,
                                &name,
                                options.card,
                                Some(Arc::clone(&session_tracker)),
                            ) {
                                Ok(card) => {
                                    #[cfg(feature = "tracing")]
                                    tracing::debug!(
                                        target: "proxcard_pcsc::watcher",
                                        reader = %name,
                                        atr_len = atr.len(),
                                        "card touched"
                                    );
                                    present_readers.insert(name.clone());
                                    pending_events.push(Ok(CardEvent::Touched {
                                        reader: name,
                                        atr,
                                        card,
                                    }));
                                }
                                Err(PcscError::Pcsc(e)) if is_service_stopped_error(e) => {
                                    service_dropped = true;
                                    break;
                                }
                                Err(PcscError::Pcsc(
                                    pcsc::Error::RemovedCard
                                    | pcsc::Error::NoSmartcard
                                    | pcsc::Error::UnresponsiveCard,
                                )) => {
                                    // タッチ直後の過渡状態は無視し、次イベントでの再試行を許容
                                }
                                Err(e) => {
                                    present_readers.insert(name);
                                    pending_events.push(Err(e));
                                }
                            }
                        }
                    } else if is_empty && present_readers.contains(&name) {
                        // 自前の透過セッション実行中、または終了直後（post_session_grace 以内）の
                        // EMPTY のみ RF 再確立を待つ。それ以外の通常状態では 0ms で即座に Removed を発火する。
                        let session_state = session_tracker
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .get(&name)
                            .copied();

                        match session_state {
                            Some(SessionState::Active) => {
                                pending_removals
                                    .entry(name)
                                    .or_insert(PendingRemoval::DuringActiveSession);
                            }
                            Some(SessionState::Ended(ended_at))
                                if !options.post_session_grace.is_zero()
                                    && now.saturating_duration_since(ended_at)
                                        <= options.post_session_grace =>
                            {
                                pending_removals.entry(name).or_insert(
                                    PendingRemoval::GraceDeadline(
                                        ended_at + options.post_session_grace,
                                    ),
                                );
                            }
                            _ => {
                                pending_removals.remove(&name);
                                if present_readers.remove(&name) {
                                    #[cfg(feature = "tracing")]
                                    tracing::debug!(
                                        target: "proxcard_pcsc::watcher",
                                        reader = %name,
                                        "card removed (immediate)"
                                    );
                                    pending_events.push(Ok(CardEvent::Removed { reader: name }));
                                }
                            }
                        }
                    }
                    rs.sync_current_state();
                }
            }

            // セッション実行中に保留された EMPTY について、セッション終了を確認したら猶予期限へ昇格
            let now = Instant::now();
            {
                let guard = session_tracker.lock().unwrap_or_else(|e| e.into_inner());
                for (reader, pending) in &mut pending_removals {
                    if matches!(pending, PendingRemoval::DuringActiveSession) {
                        match guard.get(reader).copied() {
                            Some(SessionState::Active) => {}
                            Some(SessionState::Ended(ended_at)) => {
                                *pending = PendingRemoval::GraceDeadline(
                                    ended_at + options.post_session_grace,
                                );
                            }
                            None => {
                                *pending = PendingRemoval::GraceDeadline(now);
                            }
                        }
                    }
                }
            }

            // セッション終了後猶予（post_session_grace）を超過しても PRESENT に戻らなかった離脱を確定
            let confirmed_removed: Vec<String> = pending_removals
                .iter()
                .filter(|(_, pending)| {
                    matches!(pending, PendingRemoval::GraceDeadline(deadline) if now >= *deadline)
                })
                .map(|(reader, _)| reader.clone())
                .collect();
            for reader in confirmed_removed {
                pending_removals.remove(&reader);
                session_tracker
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(&reader);
                if present_readers.remove(&reader) {
                    #[cfg(feature = "tracing")]
                    tracing::debug!(
                        target: "proxcard_pcsc::watcher",
                        reader = %reader,
                        "card removed (after post-session grace)"
                    );
                    pending_events.push(Ok(CardEvent::Removed { reader }));
                }
            }

            for ev in pending_events {
                if !emit(ev) {
                    return;
                }
            }

            if service_dropped {
                break;
            }

            if readers_changed {
                match list_readers_with_context(&ctx) {
                    Ok(current) => {
                        let prev_set: HashSet<&str> =
                            known_readers.iter().map(String::as_str).collect();
                        let curr_set: HashSet<&str> = current.iter().map(String::as_str).collect();

                        for removed in known_readers
                            .iter()
                            .filter(|r| !curr_set.contains(r.as_str()))
                        {
                            pending_removals.remove(removed);
                            session_tracker
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .remove(removed);
                            if present_readers.remove(removed)
                                && !emit(Ok(CardEvent::Removed {
                                    reader: removed.clone(),
                                }))
                            {
                                return;
                            }
                            if !emit(Ok(CardEvent::ReaderRemoved {
                                reader: removed.clone(),
                            })) {
                                return;
                            }
                        }
                        for added in current.iter().filter(|r| !prev_set.contains(r.as_str())) {
                            force_end_transparent_session_direct(added);
                            if !emit(Ok(CardEvent::ReaderAdded {
                                reader: added.clone(),
                            })) {
                                return;
                            }
                        }

                        if prev_set != curr_set {
                            known_readers = current;
                            let mut next_states =
                                Vec::with_capacity(known_readers.len() + usize::from(use_pnp));
                            // PnP 監視エントリは sync_current_state() 済みのまま引き継ぎ、UNAWARE ループを防ぐ
                            if let Some(pnp_state) = states
                                .drain(..)
                                .find(|s| s.name().to_string_lossy() == PNP_NOTIFICATION_READER)
                            {
                                next_states.push(pnp_state);
                            } else if use_pnp {
                                if let Ok(pnp) = CString::new(PNP_NOTIFICATION_READER) {
                                    next_states
                                        .push(pcsc::ReaderState::new(pnp, pcsc::State::UNAWARE));
                                }
                            }
                            for name in &known_readers {
                                if let Ok(cname) = CString::new(name.as_str()) {
                                    next_states
                                        .push(pcsc::ReaderState::new(cname, pcsc::State::UNAWARE));
                                }
                            }
                            states = next_states;
                        }
                    }
                    Err(PcscError::Pcsc(e)) if is_service_stopped_error(e) => break,
                    Err(e) => {
                        if !emit(Err(e)) {
                            return;
                        }
                    }
                }
            }
        }

        // 内側ループ終了（SCardSvr 停止等）: キャッシュ全破棄と離脱・切断イベント通知
        pending_removals.clear();
        session_tracker
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        for reader in present_readers.drain() {
            if !emit(Ok(CardEvent::Removed { reader })) {
                return;
            }
        }
        for reader in known_readers.drain(..) {
            if !emit(Ok(CardEvent::ReaderRemoved { reader })) {
                return;
            }
        }
        if let Ok(mut guard) = active_ctx.lock() {
            *guard = None;
        }
        if !stop.load(Ordering::SeqCst) {
            thread::sleep(options.service_recovery_interval);
        }
    }
}
