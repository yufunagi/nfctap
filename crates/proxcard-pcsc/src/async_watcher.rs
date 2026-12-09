//! `tokio` / `futures_core::Stream` 対応の非同期カード監視（`AsyncWatcher`）。

use std::pin::Pin;
use std::task::{Context, Poll};

use futures_core::Stream;
use tokio::sync::mpsc;

use crate::error::PcscError;
use crate::transparent::CardOptions;
use crate::watcher::{CardEvent, WatcherHandle, WatcherOptions};

/// 非同期カード監視ハンドル（`futures_core::Stream` 実装＋`next_event().await`）。
///
/// PC/SC のブロッキング呼び出し（`SCardGetStatusChange`）を専用 OS スレッドへ隔離し、
/// `tokio` ランタイムのスレッドをブロックせずにカードタッチ／離脱・リーダー挿抜・`SCardSvr` 復帰を通知します。
pub struct AsyncWatcher {
    rx: mpsc::UnboundedReceiver<Result<CardEvent, PcscError>>,
    _handle: WatcherHandle,
}

impl AsyncWatcher {
    /// デフォルト設定（[`WatcherOptions::default()`]）で非同期監視を開始する。
    pub fn start() -> Result<Self, PcscError> {
        Self::with_options(WatcherOptions::default())
    }

    /// 接続共有モードや透過通信方式を指定して非同期監視を開始する。
    pub fn start_with_options(options: CardOptions) -> Result<Self, PcscError> {
        Self::with_options(WatcherOptions::from(options))
    }

    /// [`WatcherOptions`]（セッション終了猶予時間・カード接続設定等）を指定して非同期監視を開始する。
    pub fn with_options(options: WatcherOptions) -> Result<Self, PcscError> {
        let (tx, rx) = mpsc::unbounded_channel();
        let handle = WatcherHandle::spawn("proxcard-pcsc-async-watcher", options, move |ev| {
            tx.send(ev).is_ok()
        })?;
        Ok(Self {
            rx,
            _handle: handle,
        })
    }

    /// 次のカードイベントを非同期に待機する。
    pub async fn next_event(&mut self) -> Option<Result<CardEvent, PcscError>> {
        self.rx.recv().await
    }
}

impl Stream for AsyncWatcher {
    type Item = Result<CardEvent, PcscError>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.rx.poll_recv(cx)
    }
}
