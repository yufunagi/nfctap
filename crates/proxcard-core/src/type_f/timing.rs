//! JIS X 6319-4:2026 動的タイムアウト算出（6.4 / 8.6.3 / 表 4 / 表 10 / 附属書 G 正誤票）。

use super::types::{ResponseTimeDescriptor, TimeSlot};

/// 搬送波周波数 $f_c = 13.56\text{ MHz}$。
pub const CARRIER_FREQ_HZ: u64 = 13_560_000;

/// 令和 8 年 11 月 15 日付正誤票に基づく `TNE_NonceExchange` 最大応答時間（固定 65,535 µs）。
///
/// 応答時間決定の計算式は用いない。
pub const TNE_NONCE_EXCHANGE_TIMEOUT_US: u64 = 65_535;

/// 拡張コマンド（10.11）で特に指定がない場合の応答時間算出パラメタ（`0xFF`）。
pub const EXTENDED_COMMAND_DEFAULT_PARAM: u8 = 0xFF;

/// 応答時間算出パラメタ 1 バイト（E: b8..b7, B: b6..b4, A: b3..b1）と個数 `n` から
/// 最大応答時間（マイクロ秒、切り上げ）を算出する。
///
/// 計算式（8.6.3）:
/// $$T \times [(B + 1) \times n + (A + 1)] \times 4^E$$
/// ここで $T = 256 \times 16 / 13.56\text{ MHz} = 102400 / 339\ \mu\text{s} \approx 302.065\ \mu\text{s}$。
pub const fn max_response_time_us(param: u8, n: usize) -> u64 {
    let e = ((param >> 6) & 0x03) as u32;
    let b = ((param >> 3) & 0x07) as u64;
    let a = (param & 0x07) as u64;

    let base = (b + 1) * (n as u64) + (a + 1);
    let factor = base << (2 * e); // * 4^E
    // T_us = 256 * 16 * 1_000_000 / 13_560_000 = 102_400 / 339
    (factor * 102_400).div_ceil(339)
}

/// 衝突防止コマンド（`REQ` / `WUP`）の最大待ち時間（µs、切り上げ）。
///
/// 6.4.2: 第 1 タイムスロット開始 `512 × 64 / fc`（約 2.417 ms）＋
/// タイムスロット幅 `256 × 64 / fc`（約 1.208 ms）× スロット数。
pub const fn anticollision_timeout_us(time_slot: TimeSlot) -> u64 {
    let slots = time_slot.slot_count() as u64;
    // (512 + 256 * slots) * 64 / 13.56MHz
    // = (2 + slots) * 256 * 64 * 1_000_000 / 13_560_000
    // = (2 + slots) * 409_600 / 339
    ((2 + slots) * 409_600).div_ceil(339)
}

/// コマンド種別に応じたタイムアウト計算対象。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommandTiming {
    /// `REQ` / `WUP`
    Anticollision(TimeSlot),
    /// `RequestService`（B3, `n = ファイル数`）
    RequestService { file_count: usize },
    /// `RequestResponse`（B4, `n = 0`）
    RequestResponse,
    /// `Authentication1` / `NewAuthentication1`（B5, `n = ファイル数`）
    Authentication1 { file_count: usize },
    /// `Authentication2` / `NewAuthentication2`（B5, `n = 0`）
    Authentication2,
    /// `Read` / `SecureRead` / `NewSecureRead`（B6, `n = ブロック数`）
    Read { block_count: usize },
    /// `Write` / `SecureWrite` / `NewSecureWrite`（B7, `n = ブロック数`）
    Write { block_count: usize },
    /// 拡張コマンド（`ATTR`, `HLT`, `TNE_Capability`, `TNE_Activation`, `TNE_TimingExchange` 等: `0xFF`, `n = 0`）
    ExtendedDefault,
    /// `TNE_NonceExchange`（正誤票準拠: 固定 `65_535 µs`）
    TneNonceExchange,
}

impl ResponseTimeDescriptor {
    /// コマンド種別に応じた最大応答時間（µs）を算出する。
    pub const fn timeout_us(&self, timing: CommandTiming) -> u64 {
        match timing {
            CommandTiming::Anticollision(ts) => anticollision_timeout_us(ts),
            CommandTiming::RequestService { file_count } => {
                max_response_time_us(self.request_service_param(), file_count)
            }
            CommandTiming::RequestResponse => {
                max_response_time_us(self.request_response_param(), 0)
            }
            CommandTiming::Authentication1 { file_count } => {
                max_response_time_us(self.authentication_param(), file_count)
            }
            CommandTiming::Authentication2 => max_response_time_us(self.authentication_param(), 0),
            CommandTiming::Read { block_count } => {
                max_response_time_us(self.read_param(), block_count)
            }
            CommandTiming::Write { block_count } => {
                max_response_time_us(self.write_param(), block_count)
            }
            CommandTiming::ExtendedDefault => {
                max_response_time_us(EXTENDED_COMMAND_DEFAULT_PARAM, 0)
            }
            CommandTiming::TneNonceExchange => TNE_NONCE_EXCHANGE_TIMEOUT_US,
        }
    }
}
