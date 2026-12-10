//! JIS X 6319-4:2026 (Type F / FeliCa) contactless smart card protocol implementation.

#[cfg(feature = "alloc")]
pub mod card;
pub mod commands;
pub mod crypto;
pub mod frame;
pub mod raw;
pub mod timing;
pub mod types;

#[cfg(feature = "alloc")]
pub use card::{
    AttrResponse, DEFAULT_READ_CHUNK_SIZE, ReadBatch, SecureReadBatch, SecureTypeFCard,
    SecureWriteBatch, TneOptions, TypeFCard, TypeFTransport, WriteBatch,
};
pub use crypto::{
    Aes128Auth, AnnexBCipherAdapter, AnnexBCipherCore, Auth2Info, AuthScheme, CipherProvider,
    LegacyAuth,
};
pub use frame::{
    MAX_INFO_FIELD_LEN, MAX_MESSAGE_LEN, crc16_jis6319, decode_len_frame,
    decode_len_frame_with_crc, encode_len_frame,
};
#[cfg(feature = "alloc")]
pub use raw::TypeFTransportAdapter;
pub use raw::{RawTypeFCard, RawTypeFTransport, TypeFError};
pub use timing::{
    CARRIER_FREQ_HZ, CommandTiming, EXTENDED_COMMAND_DEFAULT_PARAM, TNE_NONCE_EXCHANGE_TIMEOUT_US,
    anticollision_timeout_us, max_response_time_us,
};
pub use types::{
    AccessControl, AccessMode, AttrBitRate, AttrParams, AttrResponseHeader, BlockElement,
    CashbackBlock, DecrementBlock, EdcMode, FileId, FrameSizeCode, PiccId, PiccMode, PollResponse,
    ProtocolCapability, PurseBlock, RequestCode, RequestData, ResponseTimeDescriptor,
    SearchServiceEntry, ServiceCode, SystemCode, TimeSlot, TneActivation, TneCapability, TneResult,
    WakeupResponse,
};
