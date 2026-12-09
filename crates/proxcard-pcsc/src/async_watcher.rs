//! `tokio` / `futures_core::Stream` asynchronous multi-reader card watcher.

use std::pin::Pin;
use std::task::{Context, Poll};

use futures_core::Stream;
use tokio::sync::mpsc;

use crate::error::PcscError;
use crate::transparent::CardOptions;
use crate::watcher::{CardEvent, WatcherHandle, WatcherOptions};

/// Default bounded channel capacity for [`AsyncWatcher`], preventing unbounded accumulation
/// of live `pcsc::Card` handles if the consumer stops polling.
const ASYNC_WATCHER_CHANNEL_CAPACITY: usize = 64;

/// Asynchronous PC/SC card watcher implementing [`futures_core::Stream`] and [`Self::next_event`].
///
/// Blocking PC/SC calls (`SCardGetStatusChange`) run on a dedicated OS thread so Tokio worker
/// threads are never blocked. Dropping `AsyncWatcher` signals cancellation without blocking
/// the Tokio runtime; call [`Self::shutdown`] to asynchronously await background thread exit.
pub struct AsyncWatcher {
    rx: mpsc::Receiver<Result<CardEvent, PcscError>>,
    handle: WatcherHandle,
}

impl AsyncWatcher {
    /// Starts an asynchronous watcher with default [`WatcherOptions`].
    ///
    /// # Errors
    /// Returns [`PcscError`] if establishing the PC/SC context or spawning the watcher thread fails.
    pub fn start() -> Result<Self, PcscError> {
        Self::with_options(WatcherOptions::default())
    }

    /// Starts an asynchronous watcher with the given [`CardOptions`].
    ///
    /// # Errors
    /// Returns [`PcscError`] if establishing the PC/SC context or spawning the watcher thread fails.
    pub fn start_with_options(options: CardOptions) -> Result<Self, PcscError> {
        Self::with_options(WatcherOptions::from(options))
    }

    /// Starts an asynchronous watcher with full [`WatcherOptions`].
    ///
    /// # Errors
    /// Returns [`PcscError`] if establishing the PC/SC context or spawning the watcher thread fails.
    pub fn with_options(options: WatcherOptions) -> Result<Self, PcscError> {
        let (tx, rx) = mpsc::channel(ASYNC_WATCHER_CHANNEL_CAPACITY);
        let handle =
            WatcherHandle::spawn("proxcard-pcsc-async-watcher", options, false, move |ev| {
                tx.blocking_send(ev).is_ok()
            })?;
        Ok(Self { rx, handle })
    }

    /// Asynchronously waits for the next card or reader event.
    pub async fn next_event(&mut self) -> Option<Result<CardEvent, PcscError>> {
        self.rx.recv().await
    }

    /// Cancels the watcher and asynchronously awaits background thread termination without
    /// blocking Tokio worker threads.
    pub async fn shutdown(mut self) {
        self.rx.close();
        while self.rx.try_recv().is_ok() {}
        if let Some(join_handle) = self.handle.cancel_and_take_join_handle() {
            let _ = tokio::task::spawn_blocking(move || {
                let _ = join_handle.join();
            })
            .await;
        }
    }
}

impl Stream for AsyncWatcher {
    type Item = Result<CardEvent, PcscError>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.rx.poll_recv(cx)
    }
}
