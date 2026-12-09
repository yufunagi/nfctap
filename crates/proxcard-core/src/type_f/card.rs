//! 高レベル Type F（JIS X 6319-4:2026）カード API および Typestate 暗号セッション。
//!
//! `alloc` feature が有効な場合に提供されます。

use alloc::vec;
use alloc::vec::Vec;
use core::marker::PhantomData;

use thiserror::Error;

use crate::error::CoreError;

use super::commands::{
    decode_attr_response, decode_authentication1_response, decode_authentication2_response,
    decode_extended_response, decode_hlt_response, decode_read_response, decode_req_response,
    decode_request_response, decode_request_service_response, decode_request_system_code_response,
    decode_search_service_code_response, decode_secure_read_plaintext,
    decode_secure_response_frame, decode_secure_write_plaintext, decode_tne_activation_response,
    decode_tne_capability_response, decode_tne_nonce_exchange_response,
    decode_tne_timing_exchange_response, decode_vendor_response, decode_write_response,
    decode_wup_response, encode_attr, encode_authentication1, encode_authentication2,
    encode_extended_command, encode_hlt, encode_read, encode_req, encode_request_response,
    encode_request_service, encode_request_system_code, encode_search_service_code,
    encode_secure_command_frame, encode_secure_read_plaintext, encode_secure_write_plaintext,
    encode_tne_activation, encode_tne_capability, encode_tne_nonce_exchange,
    encode_tne_timing_exchange, encode_vendor_command, encode_write, encode_wup,
};
use super::crypto::{Aes128Auth, Auth2Info, AuthScheme, CipherProvider, LegacyAuth};
use super::frame::MAX_INFO_FIELD_LEN;
use super::timing::CommandTiming;
use super::types::{
    AccessMode, AttrParams, AttrResponseHeader, BlockElement, CashbackBlock, DecrementBlock,
    FileId, PiccId, PiccMode, PollResponse, PurseBlock, RequestCode, ResponseTimeDescriptor,
    SearchServiceEntry, ServiceCode, SystemCode, TimeSlot, TneActivation, TneCapability, TneResult,
    WakeupResponse,
};

/// `TypeFCard::read_blocks` が 1 回の `Read` コマンドで読み出すデフォルトの安全なブロック数上限。
///
/// 多くの実機 Type F カード（交通系 IC カード等）で 1 回あたり 4 ブロックまでが保証されているため、
/// 4 ブロックを安全な既定値としています。
pub const DEFAULT_READ_CHUNK_SIZE: usize = 4;

/// Type F 高レベル操作のエラー型（プロトコルエラー + 下位トランスポートエラー）。
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum TypeFError<E> {
    #[error(transparent)]
    Core(#[from] CoreError),
    #[error("transport error: {0}")]
    Transport(E),
}

/// Type F 透過フレーム送受信トランスポートトレイト。
///
/// `frame` は先頭 `LEN` を含む JIS X 6319-4 情報フィールド（最大 255 バイト）。
/// `timeout_us` は応答時間記述子または規格固定値から算出された最大応答時間（µs）。
pub trait TypeFTransport {
    type Error;

    fn transceive(&mut self, frame: &[u8], timeout_us: u64) -> Result<Vec<u8>, Self::Error>;
}

/// `ATTR` レスポンス（所有権付き）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttrResponse {
    pub header: AttrResponseHeader,
    pub infr: Vec<u8>,
}

/// TNE 近接検証の実行オプション。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TneOptions {
    /// G.2.6 ステップ a (`TNE_Capability`) を実行するか（デフォルト: `true`）。
    pub check_capability: bool,
    /// G.2.6 ステップ d (`TNE_TimingExchange`) を実行するか（デフォルト: `true`）。
    pub exchange_timing: bool,
}

impl Default for TneOptions {
    fn default() -> Self {
        Self {
            check_capability: true,
            exchange_timing: true,
        }
    }
}

/// JIS X 6319-4:2026 高レベル Type F カードハンドル（モード 0）。
///
/// 相互認証を行うと借用ベースの [`SecureTypeFCard`]（モード 2 / モード 2 New）へ遷移し、
/// 暗号セッション中に平文 `Read` / `Write` が誤って呼ばれることをコンパイル時に防止します。
#[derive(Debug)]
pub struct TypeFCard<T> {
    transport: T,
    picc_id: Option<PiccId>,
    response_time: ResponseTimeDescriptor,
}

impl<T> TypeFCard<T> {
    /// 未捕捉状態のカードハンドルを作成する（`poll` または `wakeup` で PICC 識別子を取得する）。
    pub const fn new(transport: T) -> Self {
        Self {
            transport,
            picc_id: None,
            response_time: ResponseTimeDescriptor::DEFAULT_SAFE,
        }
    }

    /// 既知の PICC 識別子・応答時間記述子でカードハンドルを作成する。
    pub const fn with_identity(
        transport: T,
        picc_id: PiccId,
        response_time: ResponseTimeDescriptor,
    ) -> Self {
        Self {
            transport,
            picc_id: Some(picc_id),
            response_time,
        }
    }

    pub const fn picc_id(&self) -> Option<PiccId> {
        self.picc_id
    }

    pub const fn response_time(&self) -> ResponseTimeDescriptor {
        self.response_time
    }

    pub fn transport(&self) -> &T {
        &self.transport
    }

    pub fn transport_mut(&mut self) -> &mut T {
        &mut self.transport
    }

    pub fn into_inner(self) -> T {
        self.transport
    }

    fn require_picc_id(&self) -> Result<PiccId, CoreError> {
        self.picc_id.ok_or(CoreError::InvalidParameter(
            "PICC not polled yet; call poll() or wakeup() first",
        ))
    }
}

impl<T: TypeFTransport> TypeFCard<T> {
    fn send(
        &mut self,
        frame: &[u8],
        timing: CommandTiming,
    ) -> Result<Vec<u8>, TypeFError<T::Error>> {
        let timeout_us = self.response_time.timeout_us(timing);
        self.transport
            .transceive(frame, timeout_us)
            .map_err(TypeFError::Transport)
    }

    // ------------------------------------------------------------------------
    // 捕捉・状態遷移制御（REQ / WUP / HLT / ATTR）
    // ------------------------------------------------------------------------

    /// `REQ` コマンド（`0x00`）で PICC を捕捉し、PICC 識別子と応答時間記述子を内部保持する。
    pub fn poll(
        &mut self,
        system_code: impl Into<SystemCode>,
        request_code: RequestCode,
        time_slot: TimeSlot,
    ) -> Result<PollResponse, TypeFError<T::Error>> {
        let mut buf = [0u8; 16];
        let len = encode_req(system_code.into(), request_code, time_slot, &mut buf)?;
        let rsp = self.send(&buf[..len], CommandTiming::Anticollision(time_slot))?;
        let parsed = decode_req_response(&rsp, request_code)?;
        self.picc_id = Some(parsed.picc_id);
        self.response_time = parsed.response_time;
        Ok(parsed)
    }

    /// `WUP` コマンド（`0xD604`）で HALT 状態の PICC を復帰させる。
    pub fn wakeup(
        &mut self,
        system_code: impl Into<SystemCode>,
    ) -> Result<WakeupResponse, TypeFError<T::Error>> {
        self.wakeup_with_slot(system_code, TimeSlot::Slots1)
    }

    /// タイムスロット数を指定して `WUP` コマンド（`0xD604`）を実行する。
    pub fn wakeup_with_slot(
        &mut self,
        system_code: impl Into<SystemCode>,
        time_slot: TimeSlot,
    ) -> Result<WakeupResponse, TypeFError<T::Error>> {
        let mut buf = [0u8; 16];
        let len = encode_wup(system_code.into(), time_slot, &mut buf)?;
        let rsp = self.send(&buf[..len], CommandTiming::Anticollision(time_slot))?;
        let parsed = decode_wup_response(&rsp)?;
        self.picc_id = Some(parsed.picc_id);
        self.response_time = parsed.response_time;
        Ok(parsed)
    }

    /// `HLT` コマンド（`0xD602`）で PICC を HALT 状態へ遷移させる。
    pub fn halt(&mut self) -> Result<(), TypeFError<T::Error>> {
        let picc_id = self.require_picc_id()?;
        let mut buf = [0u8; 16];
        let len = encode_hlt(picc_id, &mut buf)?;
        let rsp = self.send(&buf[..len], CommandTiming::ExtendedDefault)?;
        decode_hlt_response(&rsp, Some(picc_id))?;
        Ok(())
    }

    /// `ATTR` コマンド（`0xD600`）で ISO/IEC 14443-4 上位層プロトコルを活性化する。
    pub fn activate_iso14443_4(
        &mut self,
        params: &AttrParams<'_>,
    ) -> Result<AttrResponse, TypeFError<T::Error>> {
        let picc_id = self.require_picc_id()?;
        let mut buf = [0u8; MAX_INFO_FIELD_LEN];
        let len = encode_attr(picc_id, params, &mut buf)?;
        let rsp = self.send(&buf[..len], CommandTiming::ExtendedDefault)?;
        let (header, infr) = decode_attr_response(&rsp)?;
        Ok(AttrResponse {
            header,
            infr: infr.to_vec(),
        })
    }

    // ------------------------------------------------------------------------
    // 状態確認（RequestService / RequestResponse）
    // ------------------------------------------------------------------------

    /// `RequestService` コマンド（`0x02`）でエリア／サービスの存在と鍵バージョンを取得する。
    ///
    /// 存在しないファイル（応答 `0xFFFF`）は `None` として返される。
    pub fn exists_services(
        &mut self,
        files: &[u16],
    ) -> Result<Vec<Option<u16>>, TypeFError<T::Error>> {
        let picc_id = self.require_picc_id()?;
        let file_ids: Vec<FileId> = files.iter().copied().map(FileId).collect();
        let mut buf = [0u8; MAX_INFO_FIELD_LEN];
        let len = encode_request_service(picc_id, &file_ids, &mut buf)?;
        let rsp = self.send(
            &buf[..len],
            CommandTiming::RequestService {
                file_count: file_ids.len(),
            },
        )?;
        let mut out = vec![None; file_ids.len()];
        let count = decode_request_service_response(&rsp, Some(picc_id), &mut out)?;
        out.truncate(count);
        Ok(out)
    }

    /// `RequestResponse` コマンド（`0x04`）で PICC の現在モード（Mode 0 / 1 / 2）を取得する。
    pub fn current_mode(&mut self) -> Result<PiccMode, TypeFError<T::Error>> {
        let picc_id = self.require_picc_id()?;
        let mut buf = [0u8; 16];
        let len = encode_request_response(picc_id, &mut buf)?;
        let rsp = self.send(&buf[..len], CommandTiming::RequestResponse)?;
        Ok(decode_request_response(&rsp, Some(picc_id))?)
    }

    /// `Search Service Code` コマンド（`0x0A`）で指定インデックスのエリア／サービスコードを取得する。
    ///
    /// カードが終端（`0xFFFF`）を返した場合は `Ok(None)` を返します。
    ///
    /// # Errors
    /// - 事前に [`Self::poll`] 等で PICC 識別子が捕捉されていない場合（`CoreError::NotPolled`）
    /// - レスポンス形式不正またはトランスポートエラー時
    pub fn search_service_code(
        &mut self,
        index: u16,
    ) -> Result<Option<SearchServiceEntry>, TypeFError<T::Error>> {
        let picc_id = self.require_picc_id()?;
        let mut buf = [0u8; 16];
        let len = encode_search_service_code(picc_id, index, &mut buf)?;
        let rsp = self.send(&buf[..len], CommandTiming::RequestService { file_count: 1 })?;
        Ok(decode_search_service_code_response(&rsp, Some(picc_id))?)
    }

    /// `Search Service Code`（`0x0A`）をインデックス `0` から終端（`0xFFFF`）まで繰り返し実行し、
    /// カード内の全エリア・サービスコードを列挙する。
    ///
    /// 無限ループ防止のため最大 1024 エントリで打ち切ります。
    ///
    /// # Errors
    /// - 事前に [`Self::poll`] 等で PICC 識別子が捕捉されていない場合（`CoreError::NotPolled`）
    /// - 通信途中でトランスポートエラーまたは不正レスポンスが発生した場合
    pub fn list_services(&mut self) -> Result<Vec<SearchServiceEntry>, TypeFError<T::Error>> {
        const MAX_ENTRIES: u16 = 1024;
        let mut entries = Vec::new();
        for index in 0..MAX_ENTRIES {
            match self.search_service_code(index)? {
                Some(entry) => entries.push(entry),
                None => break,
            }
        }
        Ok(entries)
    }

    /// `Request System Code` コマンド（`0x0C`）でカード内の全システムコード一覧を取得する。
    ///
    /// # Errors
    /// - 事前に [`Self::poll`] 等で PICC 識別子が捕捉されていない場合（`CoreError::NotPolled`）
    /// - カードが `0x0C` 非対応またはトランスポートエラー時
    pub fn request_system_codes(&mut self) -> Result<Vec<SystemCode>, TypeFError<T::Error>> {
        let picc_id = self.require_picc_id()?;
        let mut buf = [0u8; 16];
        let len = encode_request_system_code(picc_id, &mut buf)?;
        let rsp = self.send(&buf[..len], CommandTiming::RequestResponse)?;
        let mut out = [SystemCode(0); 32];
        let count = decode_request_system_code_response(&rsp, Some(picc_id), &mut out)?;
        Ok(out[..count].to_vec())
    }

    // ------------------------------------------------------------------------
    // 非暗号読み書き（Read / Write）＋加減算ヘルパー
    // ------------------------------------------------------------------------

    /// 単一サービスから指定ブロック番号群を 1 回の `Read` コマンドで読み出す（送信前アクセス制御バリデーションあり）。
    ///
    /// 多数のブロックを安全に分割読出ししたい場合は [`Self::read_blocks`] または
    /// [`Self::read_blocks_chunked`] を使用してください。
    ///
    /// # Errors
    /// - 事前に [`Self::poll`] 等で PICC 識別子が捕捉されていない場合（`CoreError::NotPolled`）
    /// - 指定サービスが非暗号読出し不可の場合（`CoreError::AccessDenied`）
    /// - PICC がステータスエラーを返した場合（`CoreError::PiccStatus`）やトランスポートエラー時
    pub fn read(
        &mut self,
        service_code: impl Into<ServiceCode>,
        blocks: &[u16],
    ) -> Result<Vec<[u8; 16]>, TypeFError<T::Error>> {
        let svc = service_code.into();
        svc.validate_plain_read()?;
        self.read_unchecked(svc, blocks)
    }

    /// 単一サービスから任意個数のブロックを安全なチャンクサイズ（[`DEFAULT_READ_CHUNK_SIZE`] = 4 ブロック）へ
    /// 自動分割して読み出し、結果を連結して返す。
    ///
    /// `blocks` が空の場合はコマンドを送信せず空の `Vec` を返します。
    ///
    /// # Errors
    /// - 事前に PICC 識別子が捕捉されていない場合（`CoreError::NotPolled`）
    /// - 指定サービスが非暗号読出し不可の場合（`CoreError::AccessDenied`）
    /// - 分割送信中のいずれかで PICC ステータスエラーまたはトランスポートエラーが発生した場合
    pub fn read_blocks(
        &mut self,
        service_code: impl Into<ServiceCode>,
        blocks: &[u16],
    ) -> Result<Vec<[u8; 16]>, TypeFError<T::Error>> {
        self.read_blocks_chunked(service_code, blocks, DEFAULT_READ_CHUNK_SIZE)
    }

    /// 1 回の `Read` コマンドあたりの最大ブロック数 `chunk_size` を指定して、
    /// 任意個数のブロックを自動分割読出しして連結する。
    ///
    /// # Errors
    /// - `chunk_size == 0` の場合（`CoreError::InvalidParameter`）
    /// - その他 [`Self::read_blocks`] と同様のプロトコル／トランスポートエラー時
    pub fn read_blocks_chunked(
        &mut self,
        service_code: impl Into<ServiceCode>,
        blocks: &[u16],
        chunk_size: usize,
    ) -> Result<Vec<[u8; 16]>, TypeFError<T::Error>> {
        if chunk_size == 0 {
            return Err(CoreError::InvalidParameter("chunk_size must be >= 1").into());
        }
        let svc = service_code.into();
        svc.validate_plain_read()?;
        if blocks.is_empty() {
            return Ok(Vec::new());
        }
        let mut out = Vec::with_capacity(blocks.len());
        for chunk in blocks.chunks(chunk_size) {
            let part = self.read_unchecked(svc, chunk)?;
            out.extend_from_slice(&part);
        }
        Ok(out)
    }

    /// 事前アクセス制御バリデーションを省略して単一サービスから読み出す（試験・特殊カード向け）。
    pub fn read_unchecked(
        &mut self,
        service_code: impl Into<ServiceCode>,
        blocks: &[u16],
    ) -> Result<Vec<[u8; 16]>, TypeFError<T::Error>> {
        let svc = service_code.into();
        let elems: Vec<BlockElement> = blocks
            .iter()
            .copied()
            .map(|b| BlockElement::new(0, b))
            .collect();
        self.read_raw(&[svc], &elems)
    }

    /// 複数サービス横断の `Read` バッチビルダーを開始する。
    pub fn read_batch(&mut self) -> ReadBatch<'_, T> {
        ReadBatch {
            card: self,
            services: Vec::new(),
            blocks: Vec::new(),
            validate: true,
        }
    }

    pub(crate) fn read_raw(
        &mut self,
        services: &[ServiceCode],
        blocks: &[BlockElement],
    ) -> Result<Vec<[u8; 16]>, TypeFError<T::Error>> {
        let picc_id = self.require_picc_id()?;
        let mut buf = [0u8; MAX_INFO_FIELD_LEN];
        let len = encode_read(picc_id, services, blocks, &mut buf)?;
        let rsp = self.send(
            &buf[..len],
            CommandTiming::Read {
                block_count: blocks.len(),
            },
        )?;
        let mut out = vec![[0u8; 16]; blocks.len()];
        let count = decode_read_response(&rsp, Some(picc_id), &mut out)?;
        out.truncate(count);
        Ok(out)
    }

    /// 単一サービスへ指定ブロック群を書き込む（送信前アクセス制御バリデーションあり）。
    pub fn write(
        &mut self,
        service_code: impl Into<ServiceCode>,
        blocks: &[(u16, [u8; 16])],
    ) -> Result<(), TypeFError<T::Error>> {
        let svc = service_code.into();
        for &(blk, _) in blocks {
            svc.validate_plain_write(blk)?;
        }
        self.write_unchecked(svc, blocks)
    }

    /// 事前アクセス制御バリデーションを省略して単一サービスへ書き込む（試験・特殊カード向け）。
    pub fn write_unchecked(
        &mut self,
        service_code: impl Into<ServiceCode>,
        blocks: &[(u16, [u8; 16])],
    ) -> Result<(), TypeFError<T::Error>> {
        let svc = service_code.into();
        let elems: Vec<BlockElement> = blocks
            .iter()
            .map(|&(b, _)| BlockElement::new(0, b))
            .collect();
        let data: Vec<[u8; 16]> = blocks.iter().map(|&(_, d)| d).collect();
        self.write_raw(&[svc], &elems, &data)
    }

    /// 複数サービス横断・同時性保証付き `Write` バッチビルダーを開始する。
    pub fn write_batch(&mut self) -> WriteBatch<'_, T> {
        WriteBatch {
            card: self,
            services: Vec::new(),
            blocks: Vec::new(),
            data: Vec::new(),
            validate: true,
        }
    }

    pub(crate) fn write_raw(
        &mut self,
        services: &[ServiceCode],
        blocks: &[BlockElement],
        data: &[[u8; 16]],
    ) -> Result<(), TypeFError<T::Error>> {
        let picc_id = self.require_picc_id()?;
        let mut buf = [0u8; MAX_INFO_FIELD_LEN];
        let len = encode_write(picc_id, services, blocks, data, &mut buf)?;
        let rsp = self.send(
            &buf[..len],
            CommandTiming::Write {
                block_count: blocks.len(),
            },
        )?;
        decode_write_response(&rsp, Some(picc_id))?;
        Ok(())
    }

    /// 加減算アクセスブロック（16 バイト）を読み出し、型安全な [`PurseBlock`] へデコードする。
    pub fn read_purse(
        &mut self,
        service_code: impl Into<ServiceCode>,
        block: u16,
    ) -> Result<PurseBlock, TypeFError<T::Error>> {
        let svc = service_code.into();
        if let Some(ac) = svc.access_control() {
            if !ac.is_purse() {
                return Err(CoreError::InvalidAccessControl {
                    service: svc.raw(),
                    reason: "service is not a purse (add-subtract) service",
                }
                .into());
            }
        }
        let blocks = self.read(svc, &[block])?;
        Ok(PurseBlock::from_bytes(blocks[0]))
    }

    /// 加減算サービスの指定ブロックから `amount` を減算する（9.5.4.3）。
    pub fn decrement(
        &mut self,
        service_code: impl Into<ServiceCode>,
        block: u16,
        amount: u32,
        exec_id: [u8; 2],
    ) -> Result<(), TypeFError<T::Error>> {
        let svc = service_code.into();
        svc.validate_decrement(false)?;
        let payload = DecrementBlock::new(amount, exec_id).to_bytes();
        self.write_raw(&[svc], &[BlockElement::new(0, block)], &[payload])
    }

    /// 戻入れ及び減算サービスの指定ブロックに対し、直前の減算額の範囲内で `amount` を戻入れ（加算）する（9.5.4.4）。
    ///
    /// ブロックエレメントのアクセスモード `b"001"`（戻入れ）を自動設定する。
    pub fn cashback(
        &mut self,
        service_code: impl Into<ServiceCode>,
        block: u16,
        amount: u32,
        exec_id: [u8; 2],
    ) -> Result<(), TypeFError<T::Error>> {
        let svc = service_code.into();
        svc.validate_cashback(false)?;
        let payload = CashbackBlock::new(amount, exec_id).to_bytes();
        let elem = BlockElement::with_access_mode(0, AccessMode::Cashback, block);
        self.write_raw(&[svc], &[elem], &[payload])
    }

    // ------------------------------------------------------------------------
    // 相互認証（Mode 0 -> Mode 2 / Mode 2 New）
    // ------------------------------------------------------------------------

    /// 従来方式（`Authentication1` `0x10` + `Authentication2` `0x12`）で相互認証を行い、
    /// Mode 2 セッションハンドルを返す。
    pub fn authenticate<'a, C: CipherProvider>(
        &'a mut self,
        services: &[u16],
        cipher: &'a mut C,
    ) -> Result<SecureTypeFCard<'a, T, LegacyAuth, C>, TypeFError<T::Error>> {
        self.authenticate_impl::<LegacyAuth, C>(&[], services, cipher)
    }

    /// エリアファイル識別子も含めて従来方式で相互認証を行う。
    pub fn authenticate_with_areas<'a, C: CipherProvider>(
        &'a mut self,
        areas: &[u16],
        services: &[u16],
        cipher: &'a mut C,
    ) -> Result<SecureTypeFCard<'a, T, LegacyAuth, C>, TypeFError<T::Error>> {
        self.authenticate_impl::<LegacyAuth, C>(areas, services, cipher)
    }

    /// AES-128 新方式（`NewAuthentication1` `0x40` + `NewAuthentication2` `0x42`）で相互認証を行い、
    /// Mode 2 New セッションハンドルを返す。
    pub fn authenticate_aes<'a, C: CipherProvider>(
        &'a mut self,
        services: &[u16],
        cipher: &'a mut C,
    ) -> Result<SecureTypeFCard<'a, T, Aes128Auth, C>, TypeFError<T::Error>> {
        self.authenticate_impl::<Aes128Auth, C>(&[], services, cipher)
    }

    /// エリアファイル識別子も含めて AES-128 新方式で相互認証を行う。
    pub fn authenticate_aes_with_areas<'a, C: CipherProvider>(
        &'a mut self,
        areas: &[u16],
        services: &[u16],
        cipher: &'a mut C,
    ) -> Result<SecureTypeFCard<'a, T, Aes128Auth, C>, TypeFError<T::Error>> {
        self.authenticate_impl::<Aes128Auth, C>(areas, services, cipher)
    }

    fn authenticate_impl<'a, S: AuthScheme, C: CipherProvider>(
        &'a mut self,
        areas: &[u16],
        services: &[u16],
        cipher: &'a mut C,
    ) -> Result<SecureTypeFCard<'a, T, S, C>, TypeFError<T::Error>> {
        if services.is_empty() || services.len() > 16 {
            return Err(CoreError::InvalidParameter(
                "authentication requires 1..=16 service identifiers",
            )
            .into());
        }
        let picc_id = self.require_picc_id()?;

        let mut all_files = Vec::with_capacity(areas.len() + services.len());
        for &a in areas {
            all_files.push(FileId(a));
        }
        let service_codes: Vec<ServiceCode> = services.iter().copied().map(ServiceCode).collect();
        for &s in &service_codes {
            all_files.push(FileId::from(s));
        }

        // Step 1: Authentication1 / NewAuthentication1
        let mut auth1_params = [0u8; MAX_INFO_FIELD_LEN];
        let auth1_params_len = cipher.build_auth1_params(picc_id, &all_files, &mut auth1_params)?;
        let mut frame = [0u8; MAX_INFO_FIELD_LEN];
        let frame_len = encode_authentication1(
            S::CMD_AUTH1,
            picc_id,
            S::AUTH_DESCRIPTOR,
            &auth1_params[..auth1_params_len],
            &mut frame,
        )?;
        let rsp1 = self.send(
            &frame[..frame_len],
            CommandTiming::Authentication1 {
                file_count: all_files.len(),
            },
        )?;
        let rsp1_params = decode_authentication1_response(&rsp1, S::RSP_AUTH1, Some(picc_id))?;

        // Step 2: Authentication2 / NewAuthentication2
        let mut auth2_params = [0u8; MAX_INFO_FIELD_LEN];
        let auth2_params_len =
            cipher.verify_auth1_and_build_auth2(picc_id, rsp1_params, &mut auth2_params)?;
        let frame2_len = encode_authentication2(
            S::CMD_AUTH2,
            picc_id,
            &auth2_params[..auth2_params_len],
            &mut frame,
        )?;
        let rsp2 = self.send(&frame[..frame2_len], CommandTiming::Authentication2)?;
        let rsp2_params = decode_authentication2_response(&rsp2, S::RSP_AUTH2)?;
        let auth2_info = cipher.verify_auth2(picc_id, rsp2_params)?;

        Ok(SecureTypeFCard {
            card: self,
            cipher,
            authenticated_services: service_codes,
            auth2_info,
            _scheme: PhantomData,
        })
    }

    // ------------------------------------------------------------------------
    // リレー攻撃対策機構（附属書 G: TNE 法）
    // ------------------------------------------------------------------------

    /// `TNE_Capability` (`0xD610`) を実行し、TNE 対応状況を確認する。
    pub fn tne_capability(&mut self) -> Result<TneCapability, TypeFError<T::Error>> {
        let picc_id = self.require_picc_id()?;
        let mut buf = [0u8; 16];
        let len = encode_tne_capability(picc_id, &mut buf)?;
        let rsp = self.send(&buf[..len], CommandTiming::ExtendedDefault)?;
        Ok(decode_tne_capability_response(&rsp, Some(picc_id))?)
    }

    /// `TNE_Activation` (`0xD612`) を実行し、PICC の TNE 機能を活性化する。
    pub fn tne_activation(&mut self) -> Result<TneActivation, TypeFError<T::Error>> {
        let picc_id = self.require_picc_id()?;
        let mut buf = [0u8; 16];
        let len = encode_tne_activation(picc_id, &mut buf)?;
        let rsp = self.send(&buf[..len], CommandTiming::ExtendedDefault)?;
        Ok(decode_tne_activation_response(&rsp, Some(picc_id))?)
    }

    /// `TNE_NonceExchange` (`0xD614`) を実行する（最大応答時間は正誤票に基づき固定 `65,535 µs`）。
    pub fn tne_nonce_exchange(
        &mut self,
        pcd_nonce: [u8; 4],
    ) -> Result<[u8; 4], TypeFError<T::Error>> {
        let picc_id = self.require_picc_id()?;
        let mut buf = [0u8; 20];
        let len = encode_tne_nonce_exchange(picc_id, pcd_nonce, &mut buf)?;
        let rsp = self.send(&buf[..len], CommandTiming::TneNonceExchange)?;
        Ok(decode_tne_nonce_exchange_response(&rsp, Some(picc_id))?)
    }

    /// `TNE_TimingExchange` (`0xD616`) を実行し、PICC 応答時間（µs）を取得する。
    pub fn tne_timing_exchange(
        &mut self,
        pcd_response_time_us: u16,
    ) -> Result<u16, TypeFError<T::Error>> {
        let picc_id = self.require_picc_id()?;
        let mut buf = [0u8; 16];
        let len = encode_tne_timing_exchange(picc_id, pcd_response_time_us, &mut buf)?;
        let rsp = self.send(&buf[..len], CommandTiming::ExtendedDefault)?;
        Ok(decode_tne_timing_exchange_response(&rsp, Some(picc_id))?)
    }

    /// 附属書 G.2.6 の TNE 手順を一括実行する（`#![no_std]` 対応：ノンスおよび時間計測クロージャを外部注入）。
    ///
    /// `measure_nonce_exchange` は `TNE_NonceExchange` を実行するクロージャを受け取り、
    /// その所要時間（µs）と戻り値 `(elapsed_us, Result<[u8; 4], TypeFError<T::Error>>)` を返す。
    pub fn verify_proximity_with<F>(
        &mut self,
        pcd_nonce: [u8; 4],
        options: TneOptions,
        measure_nonce_exchange: F,
    ) -> Result<TneResult, TypeFError<T::Error>>
    where
        F: FnOnce(&mut Self, [u8; 4]) -> (u16, Result<[u8; 4], TypeFError<T::Error>>),
    {
        if options.check_capability {
            let cap = self.tne_capability()?;
            if !cap.supported {
                return Err(CoreError::TneNotActivated(cap.raw).into());
            }
        }
        let act = self.tne_activation()?;
        if !act.can_proceed() {
            return Err(CoreError::TneNotActivated(act.raw).into());
        }
        let (pcd_response_time_us, nonce_res) = measure_nonce_exchange(self, pcd_nonce);
        let picc_nonce = nonce_res?;
        let picc_response_time_us = if options.exchange_timing {
            self.tne_timing_exchange(pcd_response_time_us)?
        } else {
            0
        };
        Ok(TneResult {
            pcd_nonce,
            picc_nonce,
            pcd_response_time_us,
            picc_response_time_us,
        })
    }

    // ------------------------------------------------------------------------
    // 独自コマンド (`0xCA XX`) / 拡張コマンド (`0xD6 XX`)
    // ------------------------------------------------------------------------

    /// 独自コマンド（`0xCA XX`）を生送受信する（10.10）。
    pub fn vendor_command(
        &mut self,
        sub_cmd: u8,
        params: &[u8],
    ) -> Result<Vec<u8>, TypeFError<T::Error>> {
        let mut buf = [0u8; MAX_INFO_FIELD_LEN];
        let len = encode_vendor_command(sub_cmd, params, &mut buf)?;
        let rsp = self.send(&buf[..len], CommandTiming::ExtendedDefault)?;
        Ok(decode_vendor_response(&rsp, sub_cmd)?.to_vec())
    }

    /// 拡張コマンド（`0xD6 XX`）を生送受信する（10.11）。
    pub fn extended_command(
        &mut self,
        sub_cmd: u8,
        params: &[u8],
    ) -> Result<Vec<u8>, TypeFError<T::Error>> {
        let mut buf = [0u8; MAX_INFO_FIELD_LEN];
        let len = encode_extended_command(sub_cmd, params, &mut buf)?;
        let rsp = self.send(&buf[..len], CommandTiming::ExtendedDefault)?;
        Ok(decode_extended_response(&rsp, sub_cmd)?.to_vec())
    }
}

// ============================================================================
// 複数サービス横断バッチビルダー（非暗号 Read / Write）
// ============================================================================

fn intern_service(services: &mut Vec<ServiceCode>, svc: ServiceCode) -> Result<u8, CoreError> {
    if let Some(idx) = services.iter().position(|&s| s == svc) {
        return Ok(idx as u8);
    }
    if services.len() >= 16 {
        return Err(CoreError::InvalidParameter(
            "a single command can reference at most 16 services",
        ));
    }
    let idx = services.len() as u8;
    services.push(svc);
    Ok(idx)
}

/// 複数サービスを横断して 1 回の `Read` コマンドで読み出すビルダー。
pub struct ReadBatch<'a, T> {
    card: &'a mut TypeFCard<T>,
    services: Vec<ServiceCode>,
    blocks: Vec<BlockElement>,
    validate: bool,
}

impl<'a, T: TypeFTransport> ReadBatch<'a, T> {
    /// 送信前のアクセス制御バリデーションを無効化する（試験・特殊カード向け）。
    pub fn unchecked(mut self) -> Self {
        self.validate = false;
        self
    }

    /// 読出し対象のサービスとブロック番号群を追加する。
    pub fn service(
        mut self,
        service_code: impl Into<ServiceCode>,
        blocks: &[u16],
    ) -> Result<Self, CoreError> {
        let svc = service_code.into();
        if self.validate {
            svc.validate_plain_read()?;
        }
        let idx = intern_service(&mut self.services, svc)?;
        for &b in blocks {
            self.blocks.push(BlockElement::new(idx, b));
        }
        Ok(self)
    }

    /// 登録した全ブロックを 1 回の `Read` コマンドで読み出す。
    pub fn execute(self) -> Result<Vec<[u8; 16]>, TypeFError<T::Error>> {
        self.card.read_raw(&self.services, &self.blocks)
    }
}

/// 複数サービスを横断して 1 回の `Write` コマンド（同時性保証）で書き込むビルダー。
pub struct WriteBatch<'a, T> {
    card: &'a mut TypeFCard<T>,
    services: Vec<ServiceCode>,
    blocks: Vec<BlockElement>,
    data: Vec<[u8; 16]>,
    validate: bool,
}

impl<'a, T: TypeFTransport> WriteBatch<'a, T> {
    /// 送信前のアクセス制御バリデーションを無効化する（試験・特殊カード向け）。
    pub fn unchecked(mut self) -> Self {
        self.validate = false;
        self
    }

    /// ブロック書込み操作をバッチに追加する。
    pub fn write(
        mut self,
        service_code: impl Into<ServiceCode>,
        block: u16,
        data: [u8; 16],
    ) -> Result<Self, CoreError> {
        let svc = service_code.into();
        if self.validate {
            svc.validate_plain_write(block)?;
        }
        let idx = intern_service(&mut self.services, svc)?;
        self.blocks.push(BlockElement::new(idx, block));
        self.data.push(data);
        Ok(self)
    }

    /// サービス識別子リストにのみサービスを登録する（ブロック操作なしで順番を維持したい場合向け）。
    pub fn declare_service(
        mut self,
        service_code: impl Into<ServiceCode>,
    ) -> Result<Self, CoreError> {
        let svc = service_code.into();
        intern_service(&mut self.services, svc)?;
        Ok(self)
    }

    /// 加減算サービスへの減算アクセスをバッチに追加する。
    pub fn decrement(
        mut self,
        service_code: impl Into<ServiceCode>,
        block: u16,
        amount: u32,
        exec_id: [u8; 2],
    ) -> Result<Self, CoreError> {
        let svc = service_code.into();
        if self.validate {
            svc.validate_decrement(false)?;
        }
        let idx = intern_service(&mut self.services, svc)?;
        self.blocks.push(BlockElement::new(idx, block));
        self.data
            .push(DecrementBlock::new(amount, exec_id).to_bytes());
        Ok(self)
    }

    /// 加減算サービスへの戻入れアクセスをバッチに追加する（アクセスモード `b"001"` 自動設定）。
    pub fn cashback(
        mut self,
        service_code: impl Into<ServiceCode>,
        block: u16,
        amount: u32,
        exec_id: [u8; 2],
    ) -> Result<Self, CoreError> {
        let svc = service_code.into();
        if self.validate {
            svc.validate_cashback(false)?;
        }
        let idx = intern_service(&mut self.services, svc)?;
        self.blocks.push(BlockElement::with_access_mode(
            idx,
            AccessMode::Cashback,
            block,
        ));
        self.data
            .push(CashbackBlock::new(amount, exec_id).to_bytes());
        Ok(self)
    }

    /// 登録した全操作を 1 回の `Write` コマンドで同時実行する。
    pub fn execute(self) -> Result<(), TypeFError<T::Error>> {
        self.card
            .write_raw(&self.services, &self.blocks, &self.data)
    }
}

// ============================================================================
// Typestate 暗号セッションハンドル（Mode 2 / Mode 2 New）
// ============================================================================

/// 相互認証完了後の暗号通信セッション（Mode 2 / Mode 2 New）。
///
/// `Authentication1` / `NewAuthentication1` 時に渡したサービスリストを保持し、
/// `SecureRead` / `SecureWrite` / `NewSecureRead` / `NewSecureWrite` のブロックリスト内
/// サービス順番（0..N）を自動解決する。
pub struct SecureTypeFCard<'a, T, S: AuthScheme, C: CipherProvider> {
    card: &'a mut TypeFCard<T>,
    cipher: &'a mut C,
    authenticated_services: Vec<ServiceCode>,
    auth2_info: Auth2Info,
    _scheme: PhantomData<S>,
}

impl<'a, T, S: AuthScheme, C: CipherProvider> SecureTypeFCard<'a, T, S, C> {
    /// 相互認証時に PICC から返却された発行情報（IDi / PMi）。
    pub const fn auth2_info(&self) -> Auth2Info {
        self.auth2_info
    }

    /// このセッションで認証済みのサービスファイル識別子一覧（順番＝ブロックリストのサービス順番）。
    pub fn authenticated_services(&self) -> &[ServiceCode] {
        &self.authenticated_services
    }

    fn resolve_service_index(&self, svc: ServiceCode) -> Result<u8, CoreError> {
        self.authenticated_services
            .iter()
            .position(|&s| s == svc)
            .map(|idx| idx as u8)
            .ok_or(CoreError::UnauthenticatedService { service: svc.raw() })
    }
}

impl<'a, T: TypeFTransport, S: AuthScheme, C: CipherProvider> SecureTypeFCard<'a, T, S, C> {
    /// 全モード共通コマンド: `RequestService` (`0x02`)。
    pub fn exists_services(
        &mut self,
        files: &[u16],
    ) -> Result<Vec<Option<u16>>, TypeFError<T::Error>> {
        self.card.exists_services(files)
    }

    /// 全モード共通コマンド: `RequestResponse` (`0x04`)。
    pub fn current_mode(&mut self) -> Result<PiccMode, TypeFError<T::Error>> {
        self.card.current_mode()
    }

    /// 全モード共通コマンド: TNE 近接検証。
    pub fn verify_proximity_with<F>(
        &mut self,
        pcd_nonce: [u8; 4],
        options: TneOptions,
        measure_nonce_exchange: F,
    ) -> Result<TneResult, TypeFError<T::Error>>
    where
        F: FnOnce(&mut TypeFCard<T>, [u8; 4]) -> (u16, Result<[u8; 4], TypeFError<T::Error>>),
    {
        self.card
            .verify_proximity_with(pcd_nonce, options, measure_nonce_exchange)
    }

    /// 単一サービスから暗号化読出し（`SecureRead` / `NewSecureRead`）を行う。
    pub fn secure_read(
        &mut self,
        service_code: impl Into<ServiceCode>,
        blocks: &[u16],
    ) -> Result<Vec<[u8; 16]>, TypeFError<T::Error>> {
        let svc = service_code.into();
        svc.validate_secure_read()?;
        let idx = self.resolve_service_index(svc)?;
        let elems: Vec<BlockElement> = blocks
            .iter()
            .copied()
            .map(|b| BlockElement::new(idx, b))
            .collect();
        self.secure_read_raw(&elems)
    }

    /// 複数サービス横断の `SecureRead` / `NewSecureRead` バッチビルダーを開始する。
    pub fn secure_read_batch(&mut self) -> SecureReadBatch<'_, 'a, T, S, C> {
        SecureReadBatch {
            session: self,
            blocks: Vec::new(),
            validate: true,
        }
    }

    pub(crate) fn secure_read_raw(
        &mut self,
        blocks: &[BlockElement],
    ) -> Result<Vec<[u8; 16]>, TypeFError<T::Error>> {
        let mut plain_req = [0u8; MAX_INFO_FIELD_LEN];
        let plain_len = encode_secure_read_plaintext(blocks, &mut plain_req)?;
        let mut cipher_req = [0u8; MAX_INFO_FIELD_LEN];
        let cipher_len = self
            .cipher
            .encrypt_command_params(&plain_req[..plain_len], &mut cipher_req)?;
        let mut frame = [0u8; MAX_INFO_FIELD_LEN];
        let frame_len =
            encode_secure_command_frame(S::CMD_SECURE_READ, &cipher_req[..cipher_len], &mut frame)?;

        let rsp = self.card.send(
            &frame[..frame_len],
            CommandTiming::Read {
                block_count: blocks.len(),
            },
        )?;
        let cipher_rsp = decode_secure_response_frame(&rsp, S::RSP_SECURE_READ)?;
        let mut plain_rsp = [0u8; MAX_INFO_FIELD_LEN];
        let plain_rsp_len = self
            .cipher
            .decrypt_response_params(cipher_rsp, &mut plain_rsp)?;
        let mut out = vec![[0u8; 16]; blocks.len()];
        let count = decode_secure_read_plaintext(&plain_rsp[..plain_rsp_len], &mut out)?;
        out.truncate(count);
        Ok(out)
    }

    /// 単一サービスへ暗号化書込み（`SecureWrite` / `NewSecureWrite`）を行う。
    pub fn secure_write(
        &mut self,
        service_code: impl Into<ServiceCode>,
        blocks: &[(u16, [u8; 16])],
    ) -> Result<(), TypeFError<T::Error>> {
        let svc = service_code.into();
        for &(blk, _) in blocks {
            svc.validate_secure_write(blk)?;
        }
        let idx = self.resolve_service_index(svc)?;
        let elems: Vec<BlockElement> = blocks
            .iter()
            .map(|&(b, _)| BlockElement::new(idx, b))
            .collect();
        let data: Vec<[u8; 16]> = blocks.iter().map(|&(_, d)| d).collect();
        self.secure_write_raw(&elems, &data)
    }

    /// 複数サービス横断・同時性保証付き `SecureWrite` / `NewSecureWrite` バッチビルダーを開始する。
    pub fn secure_write_batch(&mut self) -> SecureWriteBatch<'_, 'a, T, S, C> {
        SecureWriteBatch {
            session: self,
            blocks: Vec::new(),
            data: Vec::new(),
            validate: true,
        }
    }

    pub(crate) fn secure_write_raw(
        &mut self,
        blocks: &[BlockElement],
        data: &[[u8; 16]],
    ) -> Result<(), TypeFError<T::Error>> {
        let mut plain_req = [0u8; MAX_INFO_FIELD_LEN];
        let plain_len = encode_secure_write_plaintext(blocks, data, &mut plain_req)?;
        let mut cipher_req = [0u8; MAX_INFO_FIELD_LEN];
        let cipher_len = self
            .cipher
            .encrypt_command_params(&plain_req[..plain_len], &mut cipher_req)?;
        let mut frame = [0u8; MAX_INFO_FIELD_LEN];
        let frame_len = encode_secure_command_frame(
            S::CMD_SECURE_WRITE,
            &cipher_req[..cipher_len],
            &mut frame,
        )?;

        let rsp = self.card.send(
            &frame[..frame_len],
            CommandTiming::Write {
                block_count: blocks.len(),
            },
        )?;
        let cipher_rsp = decode_secure_response_frame(&rsp, S::RSP_SECURE_WRITE)?;
        let mut plain_rsp = [0u8; MAX_INFO_FIELD_LEN];
        let plain_rsp_len = self
            .cipher
            .decrypt_response_params(cipher_rsp, &mut plain_rsp)?;
        decode_secure_write_plaintext(&plain_rsp[..plain_rsp_len])?;
        Ok(())
    }

    /// 暗号通信経由で加減算アクセスブロックを読み出す。
    pub fn secure_read_purse(
        &mut self,
        service_code: impl Into<ServiceCode>,
        block: u16,
    ) -> Result<PurseBlock, TypeFError<T::Error>> {
        let svc = service_code.into();
        let blocks = self.secure_read(svc, &[block])?;
        Ok(PurseBlock::from_bytes(blocks[0]))
    }

    /// 暗号通信経由で減算アクセスを実行する。
    pub fn secure_decrement(
        &mut self,
        service_code: impl Into<ServiceCode>,
        block: u16,
        amount: u32,
        exec_id: [u8; 2],
    ) -> Result<(), TypeFError<T::Error>> {
        let svc = service_code.into();
        svc.validate_decrement(true)?;
        let idx = self.resolve_service_index(svc)?;
        let payload = DecrementBlock::new(amount, exec_id).to_bytes();
        self.secure_write_raw(&[BlockElement::new(idx, block)], &[payload])
    }

    /// 暗号通信経由で戻入れアクセスを実行する。
    pub fn secure_cashback(
        &mut self,
        service_code: impl Into<ServiceCode>,
        block: u16,
        amount: u32,
        exec_id: [u8; 2],
    ) -> Result<(), TypeFError<T::Error>> {
        let svc = service_code.into();
        svc.validate_cashback(true)?;
        let idx = self.resolve_service_index(svc)?;
        let payload = CashbackBlock::new(amount, exec_id).to_bytes();
        let elem = BlockElement::with_access_mode(idx, AccessMode::Cashback, block);
        self.secure_write_raw(&[elem], &[payload])
    }
}

/// 暗号化 `SecureRead` / `NewSecureRead` 用バッチビルダー。
pub struct SecureReadBatch<'s, 'a, T, S: AuthScheme, C: CipherProvider> {
    session: &'s mut SecureTypeFCard<'a, T, S, C>,
    blocks: Vec<BlockElement>,
    validate: bool,
}

impl<'s, 'a, T: TypeFTransport, S: AuthScheme, C: CipherProvider> SecureReadBatch<'s, 'a, T, S, C> {
    pub fn unchecked(mut self) -> Self {
        self.validate = false;
        self
    }

    pub fn service(
        mut self,
        service_code: impl Into<ServiceCode>,
        blocks: &[u16],
    ) -> Result<Self, CoreError> {
        let svc = service_code.into();
        if self.validate {
            svc.validate_secure_read()?;
        }
        let idx = self.session.resolve_service_index(svc)?;
        for &b in blocks {
            self.blocks.push(BlockElement::new(idx, b));
        }
        Ok(self)
    }

    pub fn execute(self) -> Result<Vec<[u8; 16]>, TypeFError<T::Error>> {
        self.session.secure_read_raw(&self.blocks)
    }
}

/// 暗号化 `SecureWrite` / `NewSecureWrite` 用バッチビルダー。
pub struct SecureWriteBatch<'s, 'a, T, S: AuthScheme, C: CipherProvider> {
    session: &'s mut SecureTypeFCard<'a, T, S, C>,
    blocks: Vec<BlockElement>,
    data: Vec<[u8; 16]>,
    validate: bool,
}

impl<'s, 'a, T: TypeFTransport, S: AuthScheme, C: CipherProvider>
    SecureWriteBatch<'s, 'a, T, S, C>
{
    pub fn unchecked(mut self) -> Self {
        self.validate = false;
        self
    }

    pub fn write(
        mut self,
        service_code: impl Into<ServiceCode>,
        block: u16,
        data: [u8; 16],
    ) -> Result<Self, CoreError> {
        let svc = service_code.into();
        if self.validate {
            svc.validate_secure_write(block)?;
        }
        let idx = self.session.resolve_service_index(svc)?;
        self.blocks.push(BlockElement::new(idx, block));
        self.data.push(data);
        Ok(self)
    }

    pub fn decrement(
        mut self,
        service_code: impl Into<ServiceCode>,
        block: u16,
        amount: u32,
        exec_id: [u8; 2],
    ) -> Result<Self, CoreError> {
        let svc = service_code.into();
        if self.validate {
            svc.validate_decrement(true)?;
        }
        let idx = self.session.resolve_service_index(svc)?;
        self.blocks.push(BlockElement::new(idx, block));
        self.data
            .push(DecrementBlock::new(amount, exec_id).to_bytes());
        Ok(self)
    }

    pub fn cashback(
        mut self,
        service_code: impl Into<ServiceCode>,
        block: u16,
        amount: u32,
        exec_id: [u8; 2],
    ) -> Result<Self, CoreError> {
        let svc = service_code.into();
        if self.validate {
            svc.validate_cashback(true)?;
        }
        let idx = self.session.resolve_service_index(svc)?;
        self.blocks.push(BlockElement::with_access_mode(
            idx,
            AccessMode::Cashback,
            block,
        ));
        self.data
            .push(CashbackBlock::new(amount, exec_id).to_bytes());
        Ok(self)
    }

    pub fn execute(self) -> Result<(), TypeFError<T::Error>> {
        self.session.secure_write_raw(&self.blocks, &self.data)
    }
}
