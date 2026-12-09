//! JIS X 6319-4:2026 附属書 A に基づく相互認証・暗号通信プラグイン設計（`CipherProvider`）。

use crate::error::CoreError;

use super::commands::{
    CMD_AUTHENTICATION1, CMD_AUTHENTICATION2, CMD_NEW_AUTHENTICATION1, CMD_NEW_AUTHENTICATION2,
    CMD_NEW_SECURE_READ, CMD_NEW_SECURE_WRITE, CMD_SECURE_READ, CMD_SECURE_WRITE,
    RSP_AUTHENTICATION1, RSP_AUTHENTICATION2, RSP_NEW_AUTHENTICATION1, RSP_NEW_AUTHENTICATION2,
    RSP_NEW_SECURE_READ, RSP_NEW_SECURE_WRITE, RSP_SECURE_READ, RSP_SECURE_WRITE,
};
use super::types::{FileId, PiccId};

/// 認証スキーム（従来版 `Mode 2` vs AES-128 新版 `Mode 2 New`）を型レベルで区別するトレイト。
pub trait AuthScheme {
    const CMD_AUTH1: u8;
    const RSP_AUTH1: u8;
    const CMD_AUTH2: u8;
    const RSP_AUTH2: u8;
    const CMD_SECURE_READ: u8;
    const RSP_SECURE_READ: u8;
    const CMD_SECURE_WRITE: u8;
    const RSP_SECURE_WRITE: u8;
    /// `NewAuthentication1` の認証記述子（10.12: `0x00` = AES-128）。従来版は `None`。
    const AUTH_DESCRIPTOR: Option<u8>;
}

/// 従来の相互認証・暗号通信スキーム（`0x10`/`0x12`/`0x14`/`0x16` → モード 2）。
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

/// AES-128 新相互認証・暗号通信スキーム（`0x40`/`0x42`/`0x44`/`0x46` → モード 2 New）。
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
    /// 10.12: 下位 4 ビット `b"0000"` = AES-128、上位 4 ビット `b"0000"`。
    const AUTH_DESCRIPTOR: Option<u8> = Some(0x00);
}

/// `Authentication2` / `NewAuthentication2` 完了時に PICC から返却される発行情報（附属書 A.3 e）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Auth2Info {
    /// 発行識別子（IDi、8 バイト）。実装が返さない場合は `None`。
    pub issue_id: Option<[u8; 8]>,
    /// 発行パラメタ（PMi、8 バイト）。実装が返さない場合は `None`。
    pub issue_param: Option<[u8; 8]>,
}

/// JIS X 6319-4:2026 附属書 A に基づく暗号プロバイダトレイト（構造化フック型）。
///
/// `proxcard-core` 側がフレーム構築・ブロックリスト生成・サービスインデックス解決を担い、
/// 暗号実装側は「認証パラメタ生成／検証」および「通信路平文パラメタの暗号化／復号」のみを提供する。
pub trait CipherProvider {
    /// `Authentication1` / `NewAuthentication1` のパラメタ部（対象ファイル指定＋チャレンジ 1A 等）を構築する。
    fn build_auth1_params(
        &mut self,
        picc_id: PiccId,
        files: &[FileId],
        out: &mut [u8],
    ) -> Result<usize, CoreError>;

    /// `Authentication1` / `NewAuthentication1` レスポンスのパラメタ部を検証し、
    /// `Authentication2` / `NewAuthentication2` のパラメタ部（チャレンジ 2B 等）を構築する。
    fn verify_auth1_and_build_auth2(
        &mut self,
        picc_id: PiccId,
        auth1_response_params: &[u8],
        out: &mut [u8],
    ) -> Result<usize, CoreError>;

    /// `Authentication2` / `NewAuthentication2` レスポンスの暗号化パラメタ部を検証・復号する。
    fn verify_auth2(
        &mut self,
        picc_id: PiccId,
        auth2_response_params: &[u8],
    ) -> Result<Auth2Info, CoreError>;

    /// `SecureRead` / `SecureWrite` 系コマンドの平文パラメタ（ブロック数＋ブロックリスト[＋ブロックデータ]）を暗号化する。
    ///
    /// 必要に応じて通信識別子やパディング・MAC を付与した暗号化バイト列を `out` に書き込む。
    fn encrypt_command_params(
        &mut self,
        plaintext: &[u8],
        out: &mut [u8],
    ) -> Result<usize, CoreError>;

    /// `SecureRead` / `SecureWrite` 系レスポンスの暗号化パラメタ部を復号し、
    /// 平文パラメタ（SF1＋SF2[＋ブロック数＋ブロックデータ]）を `out` に書き込む。
    fn decrypt_response_params(
        &mut self,
        ciphertext: &[u8],
        out: &mut [u8],
    ) -> Result<usize, CoreError>;
}

// ============================================================================
// 附属書 B.3 準拠ヘルパーアダプタ（AnnexBCipherCore + AnnexBCipherAdapter）
// ============================================================================

/// 附属書 B.3（図 B.21〜B.30）の標準パラメタ形式を利用するための簡潔な暗号コアトレイト。
///
/// [`AnnexBCipherAdapter`] でラップすることで [`CipherProvider`] として使用できる。
pub trait AnnexBCipherCore {
    /// 相互認証アルゴリズム A: チャレンジデータ 1A を `out` に書き込む。
    fn generate_challenge_1a(
        &mut self,
        picc_id: PiccId,
        files: &[FileId],
        out: &mut [u8],
    ) -> Result<usize, CoreError>;

    /// 正当性検証アルゴリズム A + 相互認証アルゴリズム D + 通信鍵・通信識別子生成:
    /// チャレンジ 1B・2A を含むレスポンスを検証し、チャレンジ 2B を `out` に書き込む。
    /// 戻り値は `out` へ書き込んだ `challenge_2b` のバイト数（確立された通信識別子は [`Self::comm_id`] で取得する）。
    fn verify_1b_and_build_2b(
        &mut self,
        picc_id: PiccId,
        auth1_response_params: &[u8],
        out: &mut [u8],
    ) -> Result<usize, CoreError>;

    /// 確立された通信識別子（図 B.24 / B.27 / B.29）を返す。
    fn comm_id(&self) -> &[u8];

    /// 通信鍵による暗号化（入力は `[通信識別子 || 平文パラメタ]`）。
    fn encrypt_channel(&mut self, plaintext: &[u8], out: &mut [u8]) -> Result<usize, CoreError>;

    /// 通信鍵による復号（出力は `[通信識別子 || 平文パラメタ]`）。
    fn decrypt_channel(&mut self, ciphertext: &[u8], out: &mut [u8]) -> Result<usize, CoreError>;
}

/// 附属書 B.3 形式（ファイル数 + ファイル識別子 LE リスト + チャレンジ 1A、通信識別子自動付与・検証）を
/// 自動処理する [`CipherProvider`] アダプタ。
#[derive(Debug)]
pub struct AnnexBCipherAdapter<C> {
    core: C,
    /// `Authentication1` のファイル数フィールドを明示指定する場合の上書き値（附属書 B.3 図 B.21 互換試験用）。
    file_count_override: Option<u8>,
}

impl<C> AnnexBCipherAdapter<C> {
    pub const fn new(core: C) -> Self {
        Self {
            core,
            file_count_override: None,
        }
    }

    /// テストベクタ再現等のためにファイル数バイトを上書き設定する。
    pub const fn with_file_count_override(mut self, count: u8) -> Self {
        self.file_count_override = Some(count);
        self
    }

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
        let header_len = 1 + files.len() * 2;
        if out.len() < header_len {
            return Err(CoreError::BufferTooSmall {
                needed: header_len,
                available: out.len(),
            });
        }
        out[0] = self.file_count_override.unwrap_or(files.len() as u8);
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
        let mut plain = [0u8; 254];
        let plain_len = self
            .core
            .decrypt_channel(auth2_response_params, &mut plain)?;
        let comm_id = self.core.comm_id();
        if plain_len < comm_id.len() + 16 || &plain[..comm_id.len()] != comm_id {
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
        let combined_len = comm_id.len() + plaintext.len();
        if combined_len > 254 {
            return Err(CoreError::FrameTooLarge { len: combined_len });
        }
        let mut buf = [0u8; 254];
        buf[..comm_id.len()].copy_from_slice(comm_id);
        buf[comm_id.len()..combined_len].copy_from_slice(plaintext);
        self.core.encrypt_channel(&buf[..combined_len], out)
    }

    fn decrypt_response_params(
        &mut self,
        ciphertext: &[u8],
        out: &mut [u8],
    ) -> Result<usize, CoreError> {
        let mut buf = [0u8; 254];
        let plain_len = self.core.decrypt_channel(ciphertext, &mut buf)?;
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
