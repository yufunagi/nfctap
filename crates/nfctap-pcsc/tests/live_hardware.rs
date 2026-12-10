//! 実機 PC/SC リーダー（RC-S300 等）＋ Type F カードを用いた結合テスト。
//!
//! リーダー上に Type F カードを置いた状態で以下を実行してください:
//! ```bash
//! cargo test -- --ignored --nocapture
//! # 詳細な CCID/APDU トレース付き:
//! NFCTAP_TRACE=1 cargo test -p nfctap-pcsc --test live_hardware -- --ignored --nocapture
//! ```

#[cfg(feature = "tokio")]
use std::time::Duration;

use nfctap_core::type_f::{RequestCode, RequestData, SystemCode, TimeSlot};
use nfctap_pcsc::{Card, CardOptions, ShareMode, TypeFTransportMode, connect_reader, list_readers};

const TRANSIT_SYSTEM_CODE: SystemCode = SystemCode(0x0003);
const TRANSIT_HISTORY_SERVICE: u16 = 0x090F;

/// リーダー上に置かれた Type F カードに対して、固定 sleep なしで 3 回連続の再接続・
/// `begin_session`・`poll`・`current_mode`・`read`・`Drop` が成功することを検証する。
#[test]
#[ignore = "requires a physical PC/SC reader with a Type F card placed on it"]
fn live_type_f_consecutive_reopen() {
    let readers = list_readers().expect("list_readers failed");
    let reader = readers
        .first()
        .expect("no PC/SC reader found for live_hardware test");
    println!("=== live_type_f_consecutive_reopen (reader: {reader}) ===");

    let options = CardOptions::new()
        .with_share_mode(ShareMode::Exclusive)
        .with_type_f_transport(TypeFTransportMode::Auto)
        .with_retry_on_removed_card(true)
        .with_connect_retries(12, 50);

    for round in 1..=3 {
        println!("\n--- Round {round}/3 ---");
        let card = connect_reader(reader, options).expect("connect_reader failed");
        match card {
            Card::TypeF(mut fcard) => {
                let mut session = fcard.begin_session().expect("begin_session failed");
                let poll = session
                    .poll(
                        SystemCode::WILDCARD,
                        RequestCode::SystemCode,
                        TimeSlot::Slots1,
                    )
                    .expect("REQ poll failed");
                let mode = session.current_mode().expect("RequestResponse failed");
                println!(
                    "  [Round {round}] OK: PICC={}, RTD={}, ReqData={:?}, Mode={:?}",
                    poll.picc_id, poll.response_time, poll.request_data, mode
                );
                if poll.request_data == Some(RequestData::SystemCode(TRANSIT_SYSTEM_CODE)) {
                    let vers = session
                        .exists_services(&[TRANSIT_HISTORY_SERVICE])
                        .expect("RequestService failed");
                    if vers.first().copied().flatten().is_some() {
                        let blocks = session
                            .read(TRANSIT_HISTORY_SERVICE, &[0])
                            .expect("Read 0x090F block 0 failed");
                        assert_eq!(blocks.len(), 1);
                        println!("  0x090F block 0: {:02X?}", blocks[0]);
                    }
                }
            }
            _ => panic!("expected Type F card on reader '{reader}'"),
        }
    }
}

/// `AsyncWatcher` 経由で Type F カードを検知・読み出し後、カードを置いたまま 1.5 秒待機して
/// `Removed` や重複 `Touched` が誤発火しないことを検証する（`post_session_grace` 検証）。
#[cfg(feature = "tokio")]
#[tokio::test]
#[ignore = "requires a physical PC/SC reader with a Type F card placed on it"]
async fn live_async_watcher_post_session_stability() {
    use nfctap_pcsc::{AsyncWatcher, CardEvent, WatcherOptions};

    let options = WatcherOptions::new().with_card_options(
        CardOptions::new()
            .with_share_mode(ShareMode::Exclusive)
            .with_type_f_transport(TypeFTransportMode::Auto),
    );

    let mut watcher = AsyncWatcher::with_options(options).expect("AsyncWatcher::with_options");
    let ev = tokio::time::timeout(Duration::from_secs(5), watcher.next_event())
        .await
        .expect("timed out waiting for CardEvent::Touched")
        .expect("watcher stream closed")
        .expect("watcher returned error");

    match ev {
        CardEvent::Touched {
            reader,
            card: Card::TypeF(mut fcard),
            ..
        } => {
            let mut session = fcard.begin_session().expect("begin_session failed");
            let poll = session
                .poll(
                    SystemCode::WILDCARD,
                    RequestCode::SystemCode,
                    TimeSlot::Slots1,
                )
                .expect("REQ poll failed");
            println!(
                "  [AsyncWatcher] OK on {reader}: PICC={}, ReqData={:?}",
                poll.picc_id, poll.request_data
            );
            if poll.request_data == Some(RequestData::SystemCode(TRANSIT_SYSTEM_CODE)) {
                let vers = session
                    .exists_services(&[TRANSIT_HISTORY_SERVICE])
                    .expect("RequestService failed");
                if vers.first().copied().flatten().is_some() {
                    let blocks = session
                        .read(TRANSIT_HISTORY_SERVICE, &[0])
                        .expect("Read 0x090F block 0 failed");
                    assert_eq!(blocks.len(), 1);
                    println!("  0x090F block 0: {:02X?}", blocks[0]);
                }
            }
            drop(session);
            drop(fcard);

            // カードを置いたまま 1.5 秒待機し、誤発火がないことを検証
            match tokio::time::timeout(Duration::from_millis(1500), watcher.next_event()).await {
                Err(_) => println!("  [AsyncWatcher] OK: 誤発火なし（post_session_grace 正常）"),
                Ok(Some(Ok(CardEvent::Removed { reader }))) => {
                    panic!("unexpected Removed event while card stayed on {reader}");
                }
                Ok(Some(Ok(CardEvent::Touched { reader, .. }))) => {
                    panic!("unexpected duplicate Touched event on {reader}");
                }
                Ok(Some(Err(e))) => panic!("unexpected watcher error: {e}"),
                Ok(_) => {}
            }
        }
        other => panic!(
            "expected Type F Touched event, got {}",
            match other {
                CardEvent::Removed { .. } => "Removed",
                CardEvent::ReaderAdded { .. } => "ReaderAdded",
                CardEvent::ReaderRemoved { .. } => "ReaderRemoved",
                CardEvent::Touched { .. } => "Touched (non-TypeF)",
                _ => "Other",
            }
        ),
    }
}
