# nfctap

[![CI](https://github.com/yufunagi/nfctap/actions/workflows/ci.yml/badge.svg)](https://github.com/yufunagi/nfctap/actions/workflows/ci.yml)
[![Crates.io](https://img.shields.io/crates/v/nfctap.svg)](https://crates.io/crates/nfctap)
[![docs.rs](https://docs.rs/nfctap/badge.svg)](https://docs.rs/nfctap)
[![License](https://img.shields.io/crates/l/nfctap.svg)](./LICENSE-MIT)

[English README](./README.md)

PC/SC 経由で JIS X 6319-4:2026（Type F / FeliCa）、ISO/IEC 7816-4（Type A / Type B）、PC/SC Type A メモリタグ（NTAG / MIFARE / Topaz）、および ISO/IEC 15693（Type 5 / ICODE）を扱う Rust ライブラリです。

## 対応範囲

- JIS X 6319-4:2026（Type F / FeliCa）
  - 捕捉・制御: `REQ`, `WUP`, `HLT`, `ATTR`
  - サービス・システム確認: `RequestService`, `RequestResponse`, `SearchServiceCode`（`0x0A`）, `RequestSystemCode`（`0x0C`）
  - 非暗号読み書き（`read`, 自動チャンク分割付き `read_blocks`, `write`）、加減算アクセス（`read_purse`, `decrement`, `cashback`）、Type 3 Tag NDEF 読み取り（`read_type3_ndef`）
  - `CipherProvider` トレイトによる相互認証・暗号通信（従来 Mode 2 / AES-128 Mode 2 New）
  - 附属書 G リレー攻撃対策（TNE 法、`TNE_NonceExchange` は正誤票に従い固定 65,535 µs タイムアウト）
  - 2 バイト／3 バイト（LE）ブロックエレメント自動選択、応答時間記述子からのタイムアウト算出、ステータスフラグ 1・2 の型付きエラー
- ISO/IEC 7816-4（Type A / Type B）
  - `SELECT`（AID / EF）、`READ BINARY`、`GET DATA`、`VERIFY`、生 APDU 送受信
  - `6C XX` 自動再送および `61 XX` `GET RESPONSE` 自動連結
  - Type 4 Tag NDEF 読み取り（`read_type4_ndef`）、MIFARE DESFire `91 AF` 自動連結（`transmit_desfire`）
- PC/SC Part 3 Type A メモリタグ（NTAG213 / 215 / 216, MIFARE Ultralight / Classic, Topaz / Jewel）: `FF CA`, `FF B0`, `FF D6`, `FF 82`, `FF 86`、Capability Container による NTAG213/215/216 容量自動判別（`read_cc`）、Type 2 Tag NDEF TLV 読み書き（`read_ndef` / `write_ndef`）、および Type 1 Tag NDEF 読み取り（`read_type1_ndef`）
- ISO/IEC 15693（Type 5 / ICODE SLIX / ST25TV）: `FF CA`, `FF B0`, `FF D6`、4 バイト／8 バイト Capability Container 解析（`read_cc`）、Type 5 NDEF TLV 読み書き（`read_ndef` / `write_ndef`）、およびリーダーごとの P1/P2 ブロック番号順序の自動判別（`P1BlockP2Zero` / `P1ZeroP2Block`）
- 完全 `#![no_std]`（非 `alloc`）ゼロアロケーション高レベル API（`nfctap-core`）: 呼び出し側スタックバッファ上で動作する `RawTypeFCard` / `RawIso7816Card` / `RawTypeAMemoryCard` / `RawType5Card`（`RawTypeFTransport` / `RawApduTransport`）
- PC/SC Part 3 ATR による自動判別（`Card::TypeF`, `Card::Iso7816`, `Card::TypeAMemory`, `Card::Type5`）
- 同期（`Watcher`）および `tokio` 非同期（`AsyncWatcher` / `futures_core::Stream`）の複数リーダー監視

## 対応リーダー

- **実機検証済み**: Sony FeliCa Port/PaSoRi 4.0（**RC-S300**）— Windows および Linux（`pcscd` / `libccid`）
- **仮想リーダー E2E 検証済み（`vsmartcard-vpcd`）**:
  - ACS ACR122U / PN532 疑似 APDU（`FF 00 ... D4 42`）自動フォールバックによる Type F（FeliCa）通信および Type 3 NDEF（FeliCa Lite-S）読み出し
  - 標準 PC/SC Part 3 ストレージカード読み出し（Type 1 Topaz / Jewel、Type 2 NTAG / MIFARE Ultralight）
  - ISO/IEC 7816-4 Type 4 NDEF Tag 読み出しおよび MIFARE DESFire（`91 AF`）連結
  - ISO/IEC 15693 Type 5 NDEF 読み書き（Sony RC-S300 の P1/P2 順序）
- **その他の PC/SC リーダー**: PC/SC 2.01 Transparent Session（`FF C2`）準拠の CCID リーダー（ACS ACR1252U、Identiv uTrust 3700 F 等）、および `FF C2` 非対応時の Sony PaSoRi 透過 APDU（`FF FE`）フォールバックに対応しています。

## クレート構成

| クレート | 内容 |
|---|---|
| `nfctap-core` | `#![no_std]`（`alloc`/`std` 任意、`#![forbid(unsafe_code)]`）プロトコルエンコーダ／デコーダ、ゼロアロケーションカード API、ATR パーサ、NTAG NDEF ヘルパー、タイムアウト計算 |
| `nfctap-pcsc` | PC/SC トランスポート（`winscard.dll` / `libpcsclite` / `PCSC.framework`）、CCID Transparent Session（`FF C2`）とリーダー方言フォールバック、`Watcher` / `AsyncWatcher` |
| `nfctap` | `#![no_std]` 対応ファサードクレート（`nfctap-core` およびオプショナルな `nfctap-pcsc` を `nfctap::prelude::*` で再エクスポート） |

### Feature Flags（`nfctap`）

| フィーチャ | デフォルト | 依存展開 | 内容 |
|---|---|---|---|
| `alloc` | `std` 経由 | `nfctap-core/alloc` | ヒープ所有型ハンドル（`TypeFCard`, `Iso7816Card`, `TypeAMemoryCard`, `Type5Card`） |
| `std` | 有効 | `alloc`, `nfctap-core/std` | `nfctap-core` の標準ライブラリ対応 |
| `pcsc` | 有効 | `std`, `dep:nfctap-pcsc` | OS PC/SC トランスポートおよび同期 `Watcher` |
| `tokio` | 有効 | `pcsc`, `nfctap-pcsc/tokio` | 非同期 `AsyncWatcher`（`tokio` + `futures_core::Stream`） |
| `tracing` | 無効 | `pcsc`, `nfctap-pcsc/tracing` | APDU/CCID フレームおよび `Watcher` の構造化 `tracing` ログ |

完全 `#![no_std]` ゼロアロケーション環境では `nfctap`（または `nfctap-core`）を `default-features = false` で導入してください。

## 使い方

```toml
[dependencies]
nfctap = "0.2"
tokio = { version = "1", features = ["rt-multi-thread", "macros"] }
```

Type F（FeliCa）と Type A メモリタグ（NTAG / MIFARE）を同一の監視ループで扱う例：

```rust,no_run
use nfctap::prelude::*;

#[tokio::main]
async fn main() -> Result<(), nfctap::Error> {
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

### 完全 `#![no_std]`（非 `alloc`）ゼロアロケーション API & NTAG NDEF 読み書き

組込みマイコン（`embassy` / `RTIC` 等）では `nfctap-core` を `default-features = false` で導入し、スタックバッファ上の `RawTypeFCard` / `RawIso7816Card` / `RawTypeAMemoryCard` を利用できます：

```rust,ignore
use nfctap_core::type_a::RawTypeAMemoryCard;

let mut tx_buf = [0u8; 64];
let mut rx_buf = [0u8; 64];
let mut tag = RawTypeAMemoryCard::new(my_raw_apdu_transport, &mut tx_buf, &mut rx_buf);

let cc = tag.read_cc()?; // NTAG213 (144B) / NTAG215 (504B) / NTAG216 (888B) を自動判別
let ndef_uri = b"\xD1\x01\x0A\x55\x04nfctap.rs";
tag.write_ndef(ndef_uri)?; // CC の書き込み保護・容量を事前検証してページ単位書き込み

let mut out = [0u8; 64];
let len = tag.read_ndef_into(&mut out)?;
assert_eq!(&out[..len], ndef_uri);
```

## サンプル

カード検知・種別判別モニター：

```bash
cargo run -p nfctap --example monitor
```

全カードタイプ対応の読み取り専用ダンプ（Type A メモリ全ページ、Type F 全システム・認証不要サービス、ISO/IEC 7816-4 UID/ATS・公開 AID・NDEF Type 4）：

```bash
cargo run -p nfctap --example dump
```

環境変数 `NFCTAP_TRACE=1` を指定すると、生の CCID / APDU 16 進フレームおよび `Watcher` の状態遷移を `stderr` へ出力します。構造化ログが必要な場合はオプショナルな `tracing` feature を有効にしてください。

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

`nfctap` は `CM_IOCTL_GET_FEATURE_REQUEST` で `FEATURE_CCID_ESC_COMMAND`（`0x13`）を取得し `ShareMode::Direct` 経由で通信することでこれを回避しますが、`libccid` は既定で CCID Escape を無効化しています。`/etc/libccid_Info.plist` の `ifdDriverOptions` に `0x0001`（`DRIVER_OPTION_CCID_EXCHANGE_AUTHORIZED`）を設定してください：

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

- `nfctap-usb`: PC/SC 2.01 CCID Transparent Session 非対応のリーダー（Sony RC-S380 等）向けに、`nusb` を用いたドライバレス USB 直接通信クレートを将来追加予定です。

## ライセンス

Apache-2.0（[LICENSE-APACHE](./LICENSE-APACHE)）または MIT（[LICENSE-MIT](./LICENSE-MIT)）のデュアルライセンスです。
