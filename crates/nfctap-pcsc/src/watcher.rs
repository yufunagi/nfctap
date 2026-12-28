//! Multi-reader PC/SC watcher and blocking [`Watcher`] iterator.
//!
//! Shares per-reader transparent session state (`Active` / `Ended`) with `PcscTypeFTransport`
//! so that `EMPTY` glitches caused by RF restart during or right after a transparent session
//! are absorbed within [`WatcherOptions::post_session_grace`], while normal physical removals
//! fire [`CardEvent::Removed`] immediately (0 ms).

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
use crate::watcher_state::{EmptyDecision, PresentDecision, WatcherStateMachine};

/// Standard PC/SC pseudo-reader name for PnP reader arrival/removal notifications.
const PNP_NOTIFICATION_READER: &str = "\\\\?PnP?\\Notification";

/// Default grace period after `End Transparent Session` (`82 00`) for RF re-establishment.
///
/// Readers such as Sony RC-S300 take ~350-450 ms to re-establish RF polling after ending a
/// transparent session. Applied only to `EMPTY` transitions immediately following our own
/// transparent session; normal physical removals still fire immediately (0 ms).
pub const DEFAULT_POST_SESSION_GRACE: Duration = Duration::from_millis(500);

/// Default retry interval when recovering from a stopped PC/SC service (`SCardSvr` / `pcscd`).
pub const DEFAULT_SERVICE_RECOVERY_INTERVAL: Duration = Duration::from_millis(500);

/// Configuration options for [`Watcher`] and [`crate::AsyncWatcher`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WatcherOptions {
    /// Card connection options (share mode, Type F dialect, retry settings).
    pub card: CardOptions,
    /// Grace duration after `End Transparent Session` to absorb RF restart `EMPTY` glitches
    /// (default: `500 ms`). Set to [`Duration::ZERO`] to disable.
    pub post_session_grace: Duration,
    /// Retry interval when the PC/SC service stops or restarts (default: `500 ms`).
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
    /// Creates a new [`WatcherOptions`] with default settings.
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the [`CardOptions`] used when connecting to touched cards.
    pub fn with_card_options(mut self, card: CardOptions) -> Self {
        self.card = card;
        self
    }

    /// Sets the post-session RF re-establishment grace duration.
    pub fn with_post_session_grace(mut self, grace: Duration) -> Self {
        self.post_session_grace = grace;
        self
    }

    /// Sets the PC/SC service recovery retry interval.
    pub fn with_service_recovery_interval(mut self, interval: Duration) -> Self {
        self.service_recovery_interval = interval;
        self
    }
}

/// Events emitted by [`Watcher`] and [`crate::AsyncWatcher`].
#[derive(Debug)]
#[non_exhaustive]
pub enum CardEvent {
    /// A card was placed on `reader` and classified from its ATR.
    Touched {
        reader: String,
        atr: Vec<u8>,
        card: Card,
    },
    /// The card was removed from `reader`.
    Removed { reader: String },
    /// A new PC/SC reader was attached.
    ReaderAdded { reader: String },
    /// A PC/SC reader was detached.
    ReaderRemoved { reader: String },
}

/// Shared background watcher thread handle used by both [`Watcher`] and [`crate::AsyncWatcher`].
pub(crate) struct WatcherHandle {
    stop: Arc<AtomicBool>,
    active_ctx: Arc<Mutex<Option<pcsc::Context>>>,
    handle: Option<JoinHandle<()>>,
    join_on_drop: bool,
}

impl WatcherHandle {
    pub(crate) fn spawn<F>(
        thread_name: &str,
        options: WatcherOptions,
        join_on_drop: bool,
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
            join_on_drop,
        })
    }

    /// Signals the background thread to stop and cancels any blocked `SCardGetStatusChange`.
    pub(crate) fn cancel(&self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Ok(guard) = self.active_ctx.lock() {
            if let Some(ctx) = guard.as_ref() {
                ignore_pcsc_panic(|| {
                    let _ = ctx.cancel();
                });
            }
        }
    }

    /// Cancels and takes the `JoinHandle` so callers (e.g. `AsyncWatcher::shutdown`) can join off-thread.
    #[cfg(feature = "tokio")]
    pub(crate) fn cancel_and_take_join_handle(&mut self) -> Option<JoinHandle<()>> {
        self.cancel();
        self.handle.take()
    }
}

impl Drop for WatcherHandle {
    fn drop(&mut self) {
        self.cancel();
        if self.join_on_drop {
            if let Some(handle) = self.handle.take() {
                let _ = handle.join();
            }
        }
    }
}

/// Blocking multi-reader card watcher implementing `Iterator<Item = Result<CardEvent, PcscError>>`.
pub struct Watcher {
    rx: mpsc::Receiver<Result<CardEvent, PcscError>>,
    _handle: WatcherHandle,
}

impl Watcher {
    /// Starts watching all PC/SC readers with default [`WatcherOptions`].
    ///
    /// # Errors
    /// Returns [`PcscError`] if establishing the PC/SC context or spawning the watcher thread fails.
    pub fn start() -> Result<Self, PcscError> {
        Self::with_options(WatcherOptions::default())
    }

    /// Starts watching all PC/SC readers with the given [`CardOptions`].
    ///
    /// # Errors
    /// Returns [`PcscError`] if establishing the PC/SC context or spawning the watcher thread fails.
    pub fn start_with_options(options: CardOptions) -> Result<Self, PcscError> {
        Self::with_options(WatcherOptions::from(options))
    }

    /// Starts watching all PC/SC readers with full [`WatcherOptions`].
    ///
    /// # Errors
    /// Returns [`PcscError`] if establishing the PC/SC context or spawning the watcher thread fails.
    pub fn with_options(options: WatcherOptions) -> Result<Self, PcscError> {
        let (tx, rx) = mpsc::channel();
        let handle = WatcherHandle::spawn("nfctap-pcsc-watcher", options, true, move |ev| {
            tx.send(ev).is_ok()
        })?;
        Ok(Self {
            rx,
            _handle: handle,
        })
    }

    /// Blocks until the next card or reader event arrives.
    pub fn next_event(&mut self) -> Option<Result<CardEvent, PcscError>> {
        self.rx.recv().ok()
    }

    /// Converts this watcher into an iterator yielding only [`Card`] handles from
    /// [`CardEvent::Touched`] events (skipping removal and reader hot-plug notifications).
    pub fn cards(self) -> TouchedCards {
        TouchedCards(self)
    }

    /// Starts a temporary watcher, blocks until a single card is touched, and returns it.
    ///
    /// Convenient for one-shot CLI tools and scripts that only need to read one card.
    ///
    /// # Errors
    /// Returns [`PcscError`] if starting the watcher fails, the watcher stops before a card
    /// is touched, or connecting to the touched card fails.
    pub fn wait_for_card() -> Result<Card, PcscError> {
        Self::start()?
            .cards()
            .next()
            .unwrap_or(Err(PcscError::WatcherClosed))
    }
}

/// Iterator adapter created by [`Watcher::cards`] that yields each touched [`Card`].
pub struct TouchedCards(Watcher);

impl TouchedCards {
    /// Consumes this adapter and returns the underlying [`Watcher`].
    pub fn into_inner(self) -> Watcher {
        self.0
    }
}

impl Iterator for TouchedCards {
    type Item = Result<Card, PcscError>;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            match self.0.next_event()? {
                Ok(CardEvent::Touched { card, .. }) => return Some(Ok(card)),
                Ok(_) => continue,
                Err(e) => return Some(Err(e)),
            }
        }
    }
}

impl Iterator for Watcher {
    type Item = Result<CardEvent, PcscError>;

    fn next(&mut self) -> Option<Self::Item> {
        self.next_event()
    }
}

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

fn run_watch_loop<F>(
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
        let mut sm = WatcherStateMachine::new();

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

            let wait_timeout = sm.next_wait_timeout(Instant::now());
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
                        target: "nfctap_pcsc::watcher",
                        reader = %name,
                        state = ?event_state,
                        atr_len = atr.len(),
                        "reader status changed"
                    );

                    let is_present = event_state.contains(pcsc::State::PRESENT)
                        && !event_state.contains(pcsc::State::MUTE);
                    let is_empty = event_state.contains(pcsc::State::EMPTY);

                    if is_present {
                        let (decision, recovered) = sm.on_present(&name, !atr.is_empty());
                        if recovered {
                            let mut guard =
                                session_tracker.lock().unwrap_or_else(|e| e.into_inner());
                            if matches!(guard.get(&name), Some(SessionState::Ended(_))) {
                                guard.remove(&name);
                            }
                        }
                        if decision == PresentDecision::ShouldConnect {
                            match connect_reader_with_context(
                                &ctx,
                                &name,
                                options.card,
                                Some(Arc::clone(&session_tracker)),
                            ) {
                                Ok(card) => {
                                    #[cfg(feature = "tracing")]
                                    tracing::debug!(
                                        target: "nfctap_pcsc::watcher",
                                        reader = %name,
                                        atr_len = atr.len(),
                                        "card touched"
                                    );
                                    sm.mark_present(name.clone());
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
                                )) => {}
                                Err(e) => {
                                    sm.mark_present(name);
                                    pending_events.push(Err(e));
                                }
                            }
                        }
                    } else if is_empty {
                        let session_state = session_tracker
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .get(&name)
                            .copied();
                        if sm.on_empty(&name, session_state, options.post_session_grace, now)
                            == EmptyDecision::RemovedImmediately
                        {
                            #[cfg(feature = "tracing")]
                            tracing::debug!(
                                target: "nfctap_pcsc::watcher",
                                reader = %name,
                                "card removed (immediate)"
                            );
                            pending_events.push(Ok(CardEvent::Removed { reader: name }));
                        }
                    }
                    rs.sync_current_state();
                }
            }

            let now = Instant::now();
            let expired = {
                let guard = session_tracker.lock().unwrap_or_else(|e| e.into_inner());
                sm.poll_expired_removals(now, options.post_session_grace, |r| guard.get(r).copied())
            };
            for reader in expired {
                session_tracker
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(&reader);
                #[cfg(feature = "tracing")]
                tracing::debug!(
                    target: "nfctap_pcsc::watcher",
                    reader = %reader,
                    "card removed (after post-session grace)"
                );
                pending_events.push(Ok(CardEvent::Removed { reader }));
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
                            session_tracker
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .remove(removed);
                            if sm.on_reader_removed(removed)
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

        // Inner loop exited (e.g. PC/SC service stopped): flush all state and notify callers.
        session_tracker
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        for reader in sm.drain_all() {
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
