# proxcard

[![CI](https://github.com/yufunagi/proxcard/actions/workflows/ci.yml/badge.svg)](https://github.com/yufunagi/proxcard/actions/workflows/ci.yml)
[![Crates.io](https://img.shields.io/crates/v/proxcard.svg)](https://crates.io/crates/proxcard)
[![docs.rs](https://docs.rs/proxcard/badge.svg)](https://docs.rs/proxcard)
[![License](https://img.shields.io/crates/l/proxcard.svg)](./LICENSE-MIT)

[English README](./README.md)

PC/SC 経由で JIS X 6319-4:2026（Type F / FeliCa）、ISO/IEC 7816-4（Type A / Type B）、および PC/SC Type A メモリタグ（NTAG / MIFARE）を扱う Rust ライブラリです。

## 対応範囲

- JIS X 6319-4:2026（Type F / FeliCa）
  - 捕捉・制御: `REQ`, `WUP`, `HLT`, `ATTR`
  - サービス・システム確認: `RequestService`, `RequestResponse`, `SearchServiceCode`（`0x0A`）, `RequestSystemCode`（`0x0C`）
  - 非暗号読み書き（`read`, 自動チャンク分割付き `read_blocks`, `write`）、加減算アクセス（`read_purse`, `decrement`, `cashback`）
  - `CipherProvider` トレイトによる相互認証・暗号通信（従来 Mode 2 / AES-128 Mode 2 New）
  - 附属書 G リレー攻撃対策（TNE 法、`TNE_NonceExchange` は正誤票に従い固定 65,535 µs タイムアウト）
  - 2 バイト／3 バイト（LE）ブロックエレメント自動選択、応答時間記述子からのタイムアウト算出、ステータスフラグ 1・2 の型付きエラー
- ISO/IEC 7816-4（Type A / Type B）
  - `SELECT`（AID / EF）、`READ BINARY`、`GET DATA`、`VERIFY`、生 APDU 送受信
  - `6C XX` 自動再送および `61 XX` `GET RESPONSE` 自動連結
- PC/SC Part 3 Type A メモリタグ（NTAG213 / 215 / 216, MIFARE Ultralight / Classic）: `FF CA`, `FF B0`, `FF D6`, `FF 82`, `FF 86`
- PC/SC Part 3 ATR による自動判別（`Card::TypeF`, `Card::Iso7816`, `Card::TypeAMemory`）
- 同期（`Watcher`）および `tokio` 非同期（`AsyncWatcher` / `futures_core::Stream`）の複数リーダー監視

## 対応リーダー

- **実機検証済み**: Sony FeliCa Port/PaSoRi 4.0（**RC-S300**）— Windows および Linux（`pcscd` / `libccid`）
- **仮想リーダー E2E 検証済み（`vsmartcard-vpcd`）**:
  - ACS ACR122U / PN532 疑似 APDU（`FF 00 ... D4 42`）自動フォールバックによる Type F（FeliCa）通信
  - 標準 PC/SC Part 3 ストレージカード読み出し（Type A メモリ: NTAG / MIFARE Ultralight）
  - ISO/IEC 7816-4 Type 4 NDEF Tag 読み出し
- **その他の PC/SC リーダー**: PC/SC 2.01 Transparent Session（`FF C2`）準拠の CCID リーダー（ACS ACR1252U、Identiv uTrust 3700 F 等）、および `FF C2` 非対応時の Sony PaSoRi 透過 APDU（`FF FE`）フォールバックに対応しています。

## クレート構成

| クレート | 内容 |
|---|---|
| `proxcard-core` | `#![no_std]`（`alloc` 任意、`#![forbid(unsafe_code)]`）プロトコルエンコーダ／デコーダ、ATR パーサ、タイムアウト計算、カード状態機械 |
| `proxcard-pcsc` | PC/SC トランスポート（`winscard.dll` / `libpcsclite` / `PCSC.framework`）、CCID Transparent Session（`FF C2`）とリーダー方言フォールバック、`Watcher` / `AsyncWatcher` |
| `proxcard` | `proxcard-core` と `proxcard-pcsc` をまとめたファサードクレート（`proxcard::prelude::*`） |

## 使い方

```toml
[dependencies]
proxcard = "0.2"
tokio = { version = "1", features = ["rt-multi-thread", "macros"] }
```

Type F（FeliCa）と Type A メモリタグ（NTAG / MIFARE）を同一の監視ループで扱う例：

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
                match card {
                    Card::TypeF(mut fcard) => {
                        let mut session = fcard.begin_session()?;
                        let poll = session.poll(
                            SystemCode::WILDCARD,
                            RequestCode::SystemCode,
                            TimeSlot::Slots1,
                        )?;
                        println!("  Type F PICC ID: {}", poll.picc_id);
                        println!("  現在モード: {:?}", session.current_mode()?);
                    }
                    Card::TypeAMemory(mut tag) => {
                        println!("  Type A UID: {:02X?}", tag.uid()?);
                        println!("  Page 4:     {:02X?}", tag.read_blocks(4, 4)?);
                    }
                    Card::Iso7816(_) => println!("  ISO/IEC 7816-4 カード"),
                    _ => {}
                }
            }
            CardEvent::Removed { reader } => println!("[{reader}] カード離脱"),
            CardEvent::ReaderAdded { reader } => println!("[+] リーダー接続: {reader}"),
            CardEvent::ReaderRemoved { reader } => println!("[-] リーダー切断: {reader}"),
            _ => {}
        }
    }
    Ok(())
}
```

## サンプル

カード検知・種別判別モニター：

```bash
cargo run -p proxcard --example monitor
```

全カードタイプ対応の読み取り専用ダンプ（Type A メモリ全ページ、Type F 全システム・認証不要サービス、ISO/IEC 7816-4 UID/ATS・公開 AID・NDEF Type 4）：

```bash
cargo run -p proxcard --example dump
```

環境変数 `PROXCARD_TRACE=1` を指定すると、生の CCID / APDU 16 進フレームおよび `Watcher` の状態遷移を `stderr` へ出力します。構造化ログが必要な場合はオプショナルな `tracing` feature を有効にしてください。

## OS 別セットアップ

### Windows

- 標準の `winscard.dll` を使用するため追加インストールは不要です。
- SONY FeliCa Port/PaSoRi 4.0（RC-S300）で動作確認済みです。

### Linux（`pcscd` / `libpcsclite`）

`pkg-config`・`libpcsclite-dev`・`pcscd`・`libccid` をインストールします：

```bash
sudo apt update
sudo apt install -y pkg-config libpcsclite-dev pcscd libccid
sudo systemctl enable --now pcscd.socket pcscd.service
```

#### Sony RC-S300 と `libccid` の Transparent Session について

RC-S300 は `Start Transparent Session`（`FF C2 00 00 02 81 00`）受信後に自動ポーリングを停止してスロット離脱を通知するため、通常の `SCardTransmit` ハンドルでは約 19ms を超えるセッションで `pcscd` から `RemovedCard` が返ります。

`proxcard` は `CM_IOCTL_GET_FEATURE_REQUEST` で `FEATURE_CCID_ESC_COMMAND`（`0x13`）を取得し `ShareMode::Direct` 経由で通信することでこれを回避しますが、`libccid` は既定で CCID Escape を無効化しています。`/etc/libccid_Info.plist` の `ifdDriverOptions` に `0x0001`（`DRIVER_OPTION_CCID_EXCHANGE_AUTHORIZED`）を設定してください：

```xml
<key>ifdDriverOptions</key>
<string>0x0001</string>
```

設定後、`pcscd` を再起動します：

```bash
sudo systemctl restart pcscd.service
```

### macOS

- 標準の `PCSC.framework` を使用するため追加インストールは不要です。
- 既存ハンドル上の `SCardBeginTransaction` + `SCardTransmit` を既定とし、`\\?PnP?\Notification` 非対応時はタイムアウトごとのリーダー再列挙へフォールバックします。

## テスト

単体テストおよび JIS X 6319-4 テストベクタ（リーダー不要）：

```bash
cargo test --workspace --all-features
```

実機統合テスト（PC/SC リーダー上に Type F カードを置いた状態で実行）：

```bash
cargo test -- --ignored --nocapture --test-threads=1
```

Linux 環境では、`vsmartcard-vpcd`（Virtual Smart Card Reader）を導入して `pcscd` に仮想カードを接続することで、物理リーダーなしでも PC/SC 経由の E2E 動作確認を行えます。

## ロードマップ

- `proxcard-usb`: PC/SC 2.01 CCID Transparent Session 非対応のリーダー（Sony RC-S380 等）向けに、`nusb` を用いたドライバレス USB 直接通信クレートを将来追加予定です。

## ライセンス

Apache-2.0（[LICENSE-APACHE](./LICENSE-APACHE)）または MIT（[LICENSE-MIT](./LICENSE-MIT)）のデュアルライセンスです。

## 商標について

`proxcard` は独立したオープンソースソフトウェアプロジェクトであり、ASSA ABLOY AB、HID Global Corporation、ソニーグループ株式会社、NXP B.V.、日本産業標準調査会（JISC）をはじめとするカード・リーダー製造各社および標準化団体とは一切関係がなく、公式に承認・後援されたものではありません。「PROXCARD」は ASSA ABLOY AB の登録商標です。その他記載されている製品名および商標は、各権利者に帰属します。

- **FeliCa** および **PaSoRi** は、ソニーグループ株式会社またはその関連会社の登録商標または商標です。
- **MIFARE** および **NTAG** は、NXP B.V. の登録商標です。
- **Suica** は東日本旅客鉄道株式会社、**PASMO** は株式会社パスモ、**ICOCA** は西日本旅客鉄道株式会社の登録商標です。
- **Windows** は Microsoft Corporation、**macOS** は Apple Inc.、**Linux** は Linus Torvalds 氏の登録商標または商標です。
