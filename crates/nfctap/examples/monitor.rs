//! 実機 PC/SC リーダーでのカード検知・自動判別モニター CLI サンプル。
//!
//! 実行方法:
//! ```bash
//! cargo run -p nfctap --example monitor
//! ```

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use nfctap::prelude::*;
use tokio::sync::Notify;

/// 交通系 IC カード（Suica / PASMO / ICOCA 等）の共通システムコード。
const TRANSIT_SYSTEM_CODE: SystemCode = SystemCode(0x0003);
/// 交通系 IC カードの利用履歴サービス（相互認証不要・循環リードオンリ）。
const TRANSIT_HISTORY_SERVICE: u16 = 0x090F;

#[tokio::main]
async fn main() -> Result<(), nfctap::Error> {
    // Ctrl+C シグナルでグレースフルに終了し、Card / Watcher の Drop（End Transparent Session）を確実に実行する
    let shutdown_flag = Arc::new(AtomicBool::new(false));
    let shutdown_notify = Arc::new(Notify::new());
    {
        let flag = Arc::clone(&shutdown_flag);
        let notify = Arc::clone(&shutdown_notify);
        ctrlc::set_handler(move || {
            flag.store(true, Ordering::SeqCst);
            notify.notify_waiters();
        })
        .expect("Ctrl+C ハンドラの登録に失敗しました");
    }

    match list_readers() {
        Ok(readers) => {
            println!("検出された PC/SC リーダー ({} 台):", readers.len());
            for r in &readers {
                println!("  - {r}");
            }
        }
        Err(e) => {
            println!("初期リーダー列挙待機中（USB リーダー接続で自動復帰します）: {e}");
        }
    }
    println!("カードをリーダーにタッチしてください (Ctrl+C で安全に終了)...");

    let options = WatcherOptions::new().with_card_options(
        CardOptions::new()
            .with_share_mode(ShareMode::Exclusive)
            .with_type_f_transport(TypeFTransportMode::Auto),
    );

    let mut watcher = AsyncWatcher::with_options(options)?;

    loop {
        if shutdown_flag.load(Ordering::SeqCst) {
            break;
        }

        let event = tokio::select! {
            _ = shutdown_notify.notified() => break,
            ev = watcher.next_event() => match ev {
                Some(ev) => ev,
                None => break,
            },
        };

        match event {
            Ok(CardEvent::ReaderAdded { reader }) => {
                println!("[+] リーダー接続: {reader}");
            }
            Ok(CardEvent::ReaderRemoved { reader }) => {
                println!("[-] リーダー切断: {reader}");
            }
            Ok(CardEvent::Touched { reader, atr, card }) => {
                let atr_info = parse_atr(&atr);
                println!(
                    "\n[{reader}] カード検知 (ATR: {:02X?}, 判別: {:?})",
                    atr, atr_info
                );

                // スコープを抜けた瞬間に `card` / `session` が Drop され、
                // `End Transparent Session` (`82 00`) が自動送信される
                match card {
                    Card::TypeF(mut fcard) => {
                        match fcard.begin_session() {
                            Ok(mut session) => {
                                println!(
                                    "  種別: Type F (透過戦略: {:?})",
                                    session.active_strategy()
                                );
                                match session.poll(
                                    SystemCode::WILDCARD,
                                    RequestCode::SystemCode,
                                    TimeSlot::Slots1,
                                ) {
                                    Ok(poll) => {
                                        println!("  PICC 識別子: {}", poll.picc_id);
                                        println!("  応答時間記述子: {}", poll.response_time);
                                        if let Some(req_data) = poll.request_data {
                                            match req_data {
                                                RequestData::SystemCode(sc) => {
                                                    println!("  システムコード: {sc}");
                                                }
                                                other => {
                                                    println!("  リクエストデータ: {other:?}");
                                                }
                                            }
                                        }
                                        if let Ok(mode) = session.current_mode() {
                                            println!("  現在モード: {mode:?}");
                                        }

                                        // 交通系 IC カード (0x0003) なら共通非暗号サービス 0x090F の最新履歴を読み出し
                                        if poll.request_data
                                            == Some(RequestData::SystemCode(TRANSIT_SYSTEM_CODE))
                                        {
                                            read_transit_latest_history(&mut session);
                                        }
                                    }
                                    Err(e) => eprintln!("  REQ ポーリング失敗: {e}"),
                                }
                            }
                            Err(e) => eprintln!("  透過セッション開始失敗: {e}"),
                        }
                    }
                    Card::TypeAMemory(mut mem) => {
                        println!("  種別: Type A Memory (NTAG / MIFARE)");
                        match mem.uid() {
                            Ok(uid) => println!("  UID: {:02X?}", uid),
                            Err(e) => eprintln!("  UID 取得失敗: {e}"),
                        }
                    }
                    Card::Type5(mut tag) => {
                        println!("  種別: Type 5 (ISO/IEC 15693)");
                        match tag.uid() {
                            Ok(uid) => println!("  UID: {:02X?}", uid),
                            Err(e) => eprintln!("  UID 取得失敗: {e}"),
                        }
                        if let Ok(cc) = tag.read_cc() {
                            println!(
                                "  CC: {} B (writable={}, magic=0x{:02X})",
                                cc.user_memory_bytes,
                                cc.is_writable(),
                                cc.magic
                            );
                        }
                        if let Ok(ndef) = tag.read_ndef() {
                            println!(
                                "  NDEF ({} B, order={:?}): {:02X?}",
                                ndef.len(),
                                tag.active_block_order(),
                                ndef
                            );
                        }
                    }
                    Card::Iso7816(_iso) => {
                        println!("  種別: ISO/IEC 7816-4 (Type A / Type B T=CL)");
                    }
                    _ => {
                        println!("  種別: その他");
                    }
                }
            }
            Ok(CardEvent::Removed { reader }) => {
                println!("[{reader}] カード離脱");
            }
            Ok(_) => {}
            Err(e) => {
                eprintln!("[エラー] {e}");
            }
        }
    }

    println!("\n終了処理中（リーダーセッションを解放しています）...");
    watcher.shutdown().await;
    println!("正常終了しました。");
    Ok(())
}

fn read_transit_latest_history(session: &mut TypeFSession<'_>) {
    match session.exists_services(&[TRANSIT_HISTORY_SERVICE]) {
        Ok(vers) if vers.first().copied().flatten().is_some() => {
            match session.read(TRANSIT_HISTORY_SERVICE, &[0]) {
                Ok(blocks) if !blocks.is_empty() => {
                    let b = blocks[0];
                    // 交通系 IC 履歴ブロックのバイト 10..12 が残高（リトルエンディアン円）
                    let balance = u16::from_le_bytes([b[10], b[11]]);
                    println!("  利用履歴 (0x090F block 0): {:02X?}", b);
                    println!("  推定残高: {balance} 円");
                }
                Ok(_) => {}
                Err(e) => eprintln!("  履歴読み出し失敗: {e}"),
            }
        }
        Ok(_) => println!("  利用履歴サービス (0x090F) は存在しません"),
        Err(e) => eprintln!("  サービス確認失敗: {e}"),
    }
}
