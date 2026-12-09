//! JIS X 6319-4:2026 dynamic response timeout calculation (Sections 6.4, 8.6.3, Annex G errata).

use super::types::{ResponseTimeDescriptor, TimeSlot};

/// Carrier frequency `fc = 13.56 MHz`.
pub const CARRIER_FREQ_HZ: u64 = 13_560_000;

/// Fixed maximum response time for `TNE_NonceExchange` per the JIS X 6319-4:2026 errata (65,535 µs).
pub const TNE_NONCE_EXCHANGE_TIMEOUT_US: u64 = 65_535;

/// Default response-time parameter byte (`0xFF`) for extended commands without a dedicated slot.
pub const EXTENDED_COMMAND_DEFAULT_PARAM: u8 = 0xFF;

/// Computes the maximum response time in microseconds (rounded up) from a 1-byte
/// Response Time Descriptor parameter (`E: b8..b7`, `B: b6..b4`, `A: b3..b1`) and item count `n`.
///
/// Formula (Section 8.6.3): `T * [(B + 1) * n + (A + 1)] * 4^E`, where
/// `T = 256 * 16 / 13.56 MHz = 102_400 / 339 µs`.
///
/// Uses saturating arithmetic so arbitrarily large `n` never overflows or panics.
pub const fn max_response_time_us(param: u8, n: usize) -> u64 {
    let e = ((param >> 6) & 0x03) as u32;
    let b = ((param >> 3) & 0x07) as u64;
    let a = (param & 0x07) as u64;

    let base = (b + 1).saturating_mul(n as u64).saturating_add(a + 1);
    let shift = 2 * e;
    let factor = base.saturating_mul(1u64 << shift);
    // T_us = 256 * 16 * 1_000_000 / 13_560_000 = 102_400 / 339
    factor.saturating_mul(102_400).div_ceil(339)
}

/// Computes the maximum anticollision wait time (`REQ` / `WUP`) in microseconds (rounded up).
///
/// Section 6.4.2: initial slot delay `512 * 64 / fc` (~2.417 ms) plus
/// slot width `256 * 64 / fc` (~1.208 ms) times the number of slots.
pub const fn anticollision_timeout_us(time_slot: TimeSlot) -> u64 {
    let slots = time_slot.slot_count() as u64;
    // (512 + 256 * slots) * 64 / 13.56MHz = (2 + slots) * 409_600 / 339
    (2 + slots).saturating_mul(409_600).div_ceil(339)
}

/// Command category used to compute a dynamic response timeout.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommandTiming {
    /// `REQ` / `WUP`.
    Anticollision(TimeSlot),
    /// `RequestService` (B3, `n = file_count`).
    RequestService { file_count: usize },
    /// `RequestResponse` (B4, `n = 0`).
    RequestResponse,
    /// `Authentication1` / `NewAuthentication1` (B5, `n = file_count`).
    Authentication1 { file_count: usize },
    /// `Authentication2` / `NewAuthentication2` (B5, `n = 0`).
    Authentication2,
    /// `Read` / `SecureRead` / `NewSecureRead` (B6, `n = block_count`).
    Read { block_count: usize },
    /// `Write` / `SecureWrite` / `NewSecureWrite` (B7, `n = block_count`).
    Write { block_count: usize },
    /// Extended commands (`ATTR`, `HLT`, `TNE_Capability`, `TNE_Activation`, `TNE_TimingExchange`: `0xFF`, `n = 0`).
    ExtendedDefault,
    /// `TNE_NonceExchange` (fixed `65_535 µs` per errata).
    TneNonceExchange,
}

impl ResponseTimeDescriptor {
    /// Calculates the maximum response timeout in microseconds for `timing`.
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
