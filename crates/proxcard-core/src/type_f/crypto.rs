//! Pluggable mutual authentication and encrypted channel traits (JIS X 6319-4:2026 Annex A).

use crate::error::CoreError;

use super::commands::{
    CMD_AUTHENTICATION1, CMD_AUTHENTICATION2, CMD_NEW_AUTHENTICATION1, CMD_NEW_AUTHENTICATION2,
    CMD_NEW_SECURE_READ, CMD_NEW_SECURE_WRITE, CMD_SECURE_READ, CMD_SECURE_WRITE,
    RSP_AUTHENTICATION1, RSP_AUTHENTICATION2, RSP_NEW_AUTHENTICATION1, RSP_NEW_AUTHENTICATION2,
    RSP_NEW_SECURE_READ, RSP_NEW_SECURE_WRITE, RSP_SECURE_READ, RSP_SECURE_WRITE,
};
use super::frame::MAX_MESSAGE_LEN;
use super::types::{FileId, PiccId};

/// Type-level marker distinguishing legacy Mode 2 from AES-128 Mode 2 New.
pub trait AuthScheme {
    const CMD_AUTH1: u8;
    const RSP_AUTH1: u8;
    const CMD_AUTH2: u8;
    const RSP_AUTH2: u8;
    const CMD_SECURE_READ: u8;
    const RSP_SECURE_READ: u8;
    const CMD_SECURE_WRITE: u8;
    const RSP_SECURE_WRITE: u8;
    /// Authentication descriptor byte for `NewAuthentication1` (Section 10.12: `0x00` = AES-128).
    /// `None` for legacy authentication.
    const AUTH_DESCRIPTOR: Option<u8>;
}

/// Legacy mutual authentication and encrypted channel scheme (`0x10`/`0x12`/`0x14`/`0x16` -> Mode 2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LegacyAuth;

impl AuthScheme for LegacyAuth {
    const CMD_AUTH1: u8 = CMD_AUTHENTICATION1;
    const RSP_AUTH1: u8 = RSP_AUTHENTICATION1;
    const CMD_AUTH2: u8 = CMD_AUTHENTICATION2;
    const RSP_AUTH2: u8 = RSP_AUTHENTICATION2;
    const CMD_SECURE_READ: u8 = CMD_SECURE_READ;
    const RSP_SECURE_READ: u8 = RSP_SECURE_READ;
    const CMD_SECURE_WRITE: u8 = CMD_SECURE_WRITE;
    const RSP_SECURE_WRITE: u8 = RSP_SECURE_WRITE;
    const AUTH_DESCRIPTOR: Option<u8> = None;
}

/// AES-128 mutual authentication and encrypted channel scheme (`0x40`/`0x42`/`0x44`/`0x46` -> Mode 2 New).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Aes128Auth;

impl AuthScheme for Aes128Auth {
    const CMD_AUTH1: u8 = CMD_NEW_AUTHENTICATION1;
    const RSP_AUTH1: u8 = RSP_NEW_AUTHENTICATION1;
    const CMD_AUTH2: u8 = CMD_NEW_AUTHENTICATION2;
    const RSP_AUTH2: u8 = RSP_NEW_AUTHENTICATION2;
    const CMD_SECURE_READ: u8 = CMD_NEW_SECURE_READ;
    const RSP_SECURE_READ: u8 = RSP_NEW_SECURE_READ;
    const CMD_SECURE_WRITE: u8 = CMD_NEW_SECURE_WRITE;
    const RSP_SECURE_WRITE: u8 = RSP_NEW_SECURE_WRITE;
    const AUTH_DESCRIPTOR: Option<u8> = Some(0x00);
}

/// Issuance metadata returned by the PICC upon completing `Authentication2` / `NewAuthentication2`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Auth2Info {
    /// Issuance identifier (`IDi`, 8 bytes), if provided by the cipher implementation.
    pub issue_id: Option<[u8; 8]>,
    /// Issuance parameter (`PMi`, 8 bytes), if provided by the cipher implementation.
    pub issue_param: Option<[u8; 8]>,
}

/// External cryptographic provider trait for JIS X 6319-4:2026 mutual authentication (Annex A).
///
/// `proxcard-core` handles framing, block-list encoding, and service index resolution;
/// the provider supplies challenge generation/verification and channel encryption/decryption.
pub trait CipherProvider {
    /// Builds the `Authentication1` / `NewAuthentication1` parameter payload.
    fn build_auth1_params(
        &mut self,
        picc_id: PiccId,
        files: &[FileId],
        out: &mut [u8],
    ) -> Result<usize, CoreError>;

    /// Verifies the `Authentication1` / `NewAuthentication1` response parameters and writes
    /// the `Authentication2` / `NewAuthentication2` request parameters into `out`.
    fn verify_auth1_and_build_auth2(
        &mut self,
        picc_id: PiccId,
        auth1_response_params: &[u8],
        out: &mut [u8],
    ) -> Result<usize, CoreError>;

    /// Verifies and decrypts the `Authentication2` / `NewAuthentication2` response parameters.
    fn verify_auth2(
        &mut self,
        picc_id: PiccId,
        auth2_response_params: &[u8],
    ) -> Result<Auth2Info, CoreError>;

    /// Encrypts plaintext `SecureRead` / `SecureWrite` parameters into `out`.
    fn encrypt_command_params(
        &mut self,
        plaintext: &[u8],
        out: &mut [u8],
    ) -> Result<usize, CoreError>;

    /// Decrypts `SecureRead` / `SecureWrite` response ciphertext into `out`.
    fn decrypt_response_params(
        &mut self,
        ciphertext: &[u8],
        out: &mut [u8],
    ) -> Result<usize, CoreError>;
}

// ============================================================================
// Annex B.3 helper adapter (AnnexBCipherCore + AnnexBCipherAdapter)
// ============================================================================

/// Simplified cryptographic core trait for Annex B.3 parameter layouts.
///
/// Wrap an implementation in [`AnnexBCipherAdapter`] to use it as a [`CipherProvider`].
pub trait AnnexBCipherCore {
    /// Writes challenge 1A into `out`.
    fn generate_challenge_1a(
        &mut self,
        picc_id: PiccId,
        files: &[FileId],
        out: &mut [u8],
    ) -> Result<usize, CoreError>;

    /// Verifies challenge 1B / 2A from `auth1_response_params` and writes challenge 2B into `out`.
    fn verify_1b_and_build_2b(
        &mut self,
        picc_id: PiccId,
        auth1_response_params: &[u8],
        out: &mut [u8],
    ) -> Result<usize, CoreError>;

    /// Returns the established communication identifier (`comm_id`).
    fn comm_id(&self) -> &[u8];

    /// Encrypts `[comm_id || plaintext]` into `out`.
    fn encrypt_channel(&mut self, plaintext: &[u8], out: &mut [u8]) -> Result<usize, CoreError>;

    /// Decrypts `ciphertext` into `out` as `[comm_id || plaintext]`.
    fn decrypt_channel(&mut self, ciphertext: &[u8], out: &mut [u8]) -> Result<usize, CoreError>;
}

/// [`CipherProvider`] adapter implementing the Annex B.3 parameter layout
/// (file count, little-endian file list, challenge 1A, and automatic `comm_id` prefixing/checking).
#[derive(Debug)]
pub struct AnnexBCipherAdapter<C> {
    core: C,
    file_count_override: Option<u8>,
}

impl<C> AnnexBCipherAdapter<C> {
    /// Wraps an [`AnnexBCipherCore`] implementation.
    pub const fn new(core: C) -> Self {
        Self {
            core,
            file_count_override: None,
        }
    }

    #[doc(hidden)]
    pub const fn with_file_count_override(mut self, count: u8) -> Self {
        self.file_count_override = Some(count);
        self
    }

    /// Consumes the adapter and returns the inner cipher core.
    pub fn into_inner(self) -> C {
        self.core
    }
}

impl<C: AnnexBCipherCore> CipherProvider for AnnexBCipherAdapter<C> {
    fn build_auth1_params(
        &mut self,
        picc_id: PiccId,
        files: &[FileId],
        out: &mut [u8],
    ) -> Result<usize, CoreError> {
        let file_count = u8::try_from(files.len()).map_err(|_| {
            CoreError::InvalidParameter("Authentication1 file list exceeds 255 entries")
        })?;
        let header_len = 1 + files.len() * 2;
        if out.len() < header_len {
            return Err(CoreError::BufferTooSmall {
                needed: header_len,
                available: out.len(),
            });
        }
        out[0] = self.file_count_override.unwrap_or(file_count);
        let mut pos = 1;
        for &fid in files {
            let le = fid.to_le_bytes();
            out[pos] = le[0];
            out[pos + 1] = le[1];
            pos += 2;
        }
        let ch_len = self
            .core
            .generate_challenge_1a(picc_id, files, &mut out[pos..])?;
        Ok(pos + ch_len)
    }

    fn verify_auth1_and_build_auth2(
        &mut self,
        picc_id: PiccId,
        auth1_response_params: &[u8],
        out: &mut [u8],
    ) -> Result<usize, CoreError> {
        self.core
            .verify_1b_and_build_2b(picc_id, auth1_response_params, out)
    }

    fn verify_auth2(
        &mut self,
        _picc_id: PiccId,
        auth2_response_params: &[u8],
    ) -> Result<Auth2Info, CoreError> {
        let mut plain = [0u8; MAX_MESSAGE_LEN];
        let plain_len = self
            .core
            .decrypt_channel(auth2_response_params, &mut plain)?;
        if plain_len > plain.len() {
            return Err(CoreError::Crypto(
                "decrypt_channel returned length exceeding output buffer",
            ));
        }
        let comm_id = self.core.comm_id();
        let min_len = comm_id
            .len()
            .checked_add(16)
            .ok_or(CoreError::Crypto("comm_id length overflow"))?;
        if plain_len < min_len || &plain[..comm_id.len()] != comm_id {
            return Err(CoreError::Crypto(
                "Authentication2 comm_id verification failed",
            ));
        }
        let rest = &plain[comm_id.len()..plain_len];
        let mut idi = [0u8; 8];
        let mut pmi = [0u8; 8];
        idi.copy_from_slice(&rest[..8]);
        pmi.copy_from_slice(&rest[8..16]);
        Ok(Auth2Info {
            issue_id: Some(idi),
            issue_param: Some(pmi),
        })
    }

    fn encrypt_command_params(
        &mut self,
        plaintext: &[u8],
        out: &mut [u8],
    ) -> Result<usize, CoreError> {
        let comm_id = self.core.comm_id();
        let combined_len = comm_id
            .len()
            .checked_add(plaintext.len())
            .ok_or(CoreError::FrameTooLarge { len: usize::MAX })?;
        if combined_len > MAX_MESSAGE_LEN {
            return Err(CoreError::FrameTooLarge { len: combined_len });
        }
        let mut buf = [0u8; MAX_MESSAGE_LEN];
        buf[..comm_id.len()].copy_from_slice(comm_id);
        buf[comm_id.len()..combined_len].copy_from_slice(plaintext);
        self.core.encrypt_channel(&buf[..combined_len], out)
    }

    fn decrypt_response_params(
        &mut self,
        ciphertext: &[u8],
        out: &mut [u8],
    ) -> Result<usize, CoreError> {
        let mut buf = [0u8; MAX_MESSAGE_LEN];
        let plain_len = self.core.decrypt_channel(ciphertext, &mut buf)?;
        if plain_len > buf.len() {
            return Err(CoreError::Crypto(
                "decrypt_channel returned length exceeding output buffer",
            ));
        }
        let comm_id = self.core.comm_id();
        if plain_len < comm_id.len() || &buf[..comm_id.len()] != comm_id {
            return Err(CoreError::Crypto("secure response comm_id mismatch"));
        }
        let payload_len = plain_len - comm_id.len();
        if out.len() < payload_len {
            return Err(CoreError::BufferTooSmall {
                needed: payload_len,
                available: out.len(),
            });
        }
        out[..payload_len].copy_from_slice(&buf[comm_id.len()..plain_len]);
        Ok(payload_len)
    }
}
