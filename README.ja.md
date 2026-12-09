# proxcard

[![CI](https://github.com/yufunagi/proxcard/actions/workflows/ci.yml/badge.svg)](https://github.com/yufunagi/proxcard/actions/workflows/ci.yml)
[![Crates.io](https://img.shields.io/crates/v/proxcard.svg)](https://crates.io/crates/proxcard)
[![docs.rs](https://docs.rs/proxcard/badge.svg)](https://docs.rs/proxcard)
[![License](https://img.shields.io/crates/l/proxcard.svg)](./LICENSE-MIT)

[English README](./README.md)

**JIS X 6319-4:2026（Type F / FeliCa）完全準拠**＋ **ISO/IEC 7816-4（Type A / Type B）** ＋ **Type A メモリカード（NTAG / MIFARE）** を統一的に扱える、クロスプラットフォーム高水準 Rust NFC ライブラリです。

利用者はコマンドバイト・リトルエンディアン変換・ブロックリストのビット構成・PC/SC 透過セッションの BER-TLV を一切意識せずに、システムコード／サービスコード／ブロック番号（または AID / EF）を指定するだけで安全に読み書きできます。

## 主な特徴

- **ゼロ・コマンド知識の高水準 API**: コマンドコードやバイトオーダーを完全に抽象化。
- **JIS X 6319-4:2026（Type F）の完全網羅**:
  - 捕捉・状態制御（`REQ`, `WUP`, `HLT`, `ATTR`）
  - サービス存在確認（`RequestService`）、モード確認（`RequestResponse`）、非暗号 `Read` / `Write`
  - 加減算アクセス専用ヘルパー（`read_purse`, `decrement`, `cashback`）
  - プラグイン型相互認証・暗号通信（`CipherProvider` トレイトにより従来版 `Mode 2` および AES-128 `Mode 2 New` 双方に対応）
  - 附属書 G リレー攻撃対策機構（**TNE 法**。正誤票準拠の固定 `65,535 µs` タイムアウト対応）
  - 2 バイト／3 バイト（LE）ブロックエレメント自動選択、応答時間記述子からの動的タイムアウト算出、ステータスフラグ 1（ビットマスク）・2 の構造化エラー解析
- **Type A / Type B / Type F 統一ハンドリング**: PC/SC Part 3 ATR 解析により `Card::TypeF`、`Card::Iso7816`（`6C XX` / `61 XX` 自動処理付き）、`Card::TypeAMemory` へ自動振り分け。
- **同期・非同期（`tokio` / `futures_core::Stream`）カード監視**: 複数リーダーのホットプラグ、Windows `SCardSvr` 停止からの自動復帰、通常時 **0ms 即時離脱検知** ＋ 透過セッション終了直後のみのピンポイント RF 再確立猶予。
- **`#![no_std]` コアクレート**: `proxcard-core` は `#![forbid(unsafe_code)]` かつ `default-features = false` で `alloc` なしの組み込み環境や FFI バインディングへ転用可能。

## クレート構成

| クレート | 役割 |
|---|---|
| `proxcard-core` | `#![no_std]`（`alloc` 任意）の Pure Rust プロトコル層（フレーム構築・解析・状態機械・ATR 解析・タイムアウト計算） |
| `proxcard-pcsc` | クロスプラットフォーム PC/SC トランスポート層（`winscard.dll` / `libpcsclite` / `PCSC.framework`）、Transparent Session（`FF C2`）＋リーダー方言フォールバック、同期 `Watcher` / 非同期 `AsyncWatcher` |
| `proxcard` | 上記を統合し `proxcard::prelude::*` を提供するファサードクレート |

## クイックスタート

`Cargo.toml` に追加します：

```toml
[dependencies]
proxcard = "0.1"
tokio = { version = "1", features = ["rt-multi-thread", "macros"] }
```

非同期監視で Type F カードを読み取る例：

```rust,no_run
use proxcard::prelude::*;

#[tokio::main]
async fn main() -> Result<(), proxcard::Error> {
    let options = WatcherOptions::new().with_card_options(
        CardOptions::new()
            .with_share_mode(ShareMode::Exclusive)
            .with_type_f_transport(TypeFTransportMode::Auto),
    );
    let mut watcher = AsyncWatcher::with_options(options)?;

    while let Some(event) = watcher.next_event().await {
        match event? {
            CardEvent::Touched { reader, card, .. } => {
                println!("[{reader}] カード検知");
                if let Card::TypeF(mut fcard) = card {
                    let mut session = fcard.begin_session()?;
                    let poll = session.poll(
                        SystemCode::WILDCARD,
                        RequestCode::SystemCode,
                        TimeSlot::Slots1,
                    )?;
                    println!("PICC 識別子: {}", poll.picc_id);
                    println!("現在モード: {:?}", session.current_mode()?);
                }
            }
            CardEvent::Removed { reader } => println!("[{reader}] カード離脱"),
            CardEvent::ReaderAdded { reader } => println!("[+] リーダー接続: {reader}"),
            CardEvent::ReaderRemoved { reader } => println!("[-] リーダー切断: {reader}"),
        }
    }
    Ok(())
}
```

同梱のサンプル CLI を実行：

```bash
cargo run -p proxcard --example monitor
```

環境変数 `PROXCARD_TRACE=1` を設定すると、送受信した生の CCID / APDU 16 進フレームおよび `Watcher` 状態遷移を `stderr` へダンプできます。

## OS 別セットアップ手順

### Windows

- OS 標準の `winscard.dll` を利用するため追加インストールは不要です。
- **SONY FeliCa Port/PaSoRi 4.0（RC-S300）** 実機で動作確認済みです。

### Linux（`pcscd` + `libpcsclite`）

`pkg-config`・`libpcsclite-dev`・`pcscd`・`libccid` を導入します：

```bash
sudo apt update
sudo apt install -y pkg-config libpcsclite-dev pcscd libccid
sudo systemctl enable --now pcscd.socket pcscd.service
```

> **Linux で Sony RC-S300 等の CCID Transparent Session を安定動作させるための設定:**
> RC-S300 は PC/SC 2.01 Transparent Session（`FF C2 00 00 02 81 00`）開始後に自動カードポーリングを停止してスロット離脱を通知するため、通常の `SCardTransmit` 経由では約 19ms を超えるセッション中に `pcscd` から `RemovedCard` が返ります。
> `proxcard` は `CM_IOCTL_GET_FEATURE_REQUEST` 経由で `FEATURE_CCID_ESC_COMMAND` を自動取得し `ShareMode::Direct` で回避しますが、`libccid` のデフォルト設定では CCID Escape が無効化されているため、`/etc/libccid_Info.plist` の `ifdDriverOptions` に `0x0001`（`DRIVER_OPTION_CCID_EXCHANGE_AUTHORIZED`）を設定してください：
>
> ```xml
> <key>ifdDriverOptions</key>
> <string>0x0001</string>
> ```
>
> 設定後、`pcscd` を再起動します：
>
> ```bash
> sudo systemctl restart pcscd.service
> ```

### macOS

- OS 標準の `PCSC.framework`（`CryptoTokenKit`）を利用するため追加インストールは不要です。
- macOS では自動的に `SCardBeginTransaction` + `SCardTransmit` 経路を優先し、`\\?PnP?\Notification` 非対応環境でもタイムアウトごとのリーダー再列挙により挿抜を検知します。

## テストの実行

単体テスト・JIS X 6319-4 テストベクタ検証（実機リーダー不要）：

```bash
cargo test --workspace --all-features
```

実機統合テスト（PC/SC リーダー上に Type F カードを置いた状態で実行）：

```bash
cargo test -- --ignored --nocapture --test-threads=1
```

## ライセンス

以下のいずれかのライセンス（デュアルライセンス）の下で公開されています：

- Apache License, Version 2.0（[LICENSE-APACHE](./LICENSE-APACHE)）
- MIT License（[LICENSE-MIT](./LICENSE-MIT)）

## 商標・免責事項

- **FeliCa** および **PaSoRi** は、ソニーグループ株式会社またはその関連会社の登録商標または商標です。
- **MIFARE** および **NTAG** は、NXP B.V. の登録商標です。
- **Suica** は東日本旅客鉄道株式会社、**PASMO** は株式会社パスモ、**ICOCA** は西日本旅客鉄道株式会社の登録商標です。
- **Windows** は Microsoft Corporation、**macOS** は Apple Inc.、**Linux** は Linus Torvalds 氏の登録商標または商標です。
- その他記載されている製品名・会社名等は各社の商標または登録商標です。

本ライブラリ（`proxcard`）は独立した非公式のオープンソースプロジェクトであり、ソニーグループ株式会社、NXP B.V.、日本産業標準調査会（JISC）、その他記載の各社・標準化団体とは一切関係なく、公式の製品・承認を受けたものではありません。

