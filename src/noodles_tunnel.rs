//! # Simple Noodles OTP-UDP Core Module (`noodles_tunnel.rs`)
//!
//! File: `src/noodles_tunnel.rs`
//!
//! Reusable, zero-dependency (Rust standard library only), `#![forbid(unsafe_code)]`
//! core for `simple_noodles`, 100 percent wire-compatible and profile-compatible with
//! `ramen`:
//! - Part 1: Protocol constants & compile-time layout assertions.
//! - Part 2: Single 2-byte fieldless `NoodlesError` enum (`NDL-<code>`).
//! - Part 3: Enforced, bitwise-complement-rechecked custom types (private fields),
//!   including `NoodlesTerminalDimensions`.
//! - Part 4: Zero-heap single-field TOML scanner (512-byte read chunk, duplicate-key
//!   rejection) & `ramen.toml` config loader/writer.
//! - Part 5: Bottom's Up 32 KiB page-file OTP padset generator & asymmetric line I/O.
//! - Part 6: Pure-Rust RFC 8439 Poly1305, 118-byte OTP-UDP codec, circular 12-bit
//!   timestamp filter, and commutative Pearson rolling check-byte.
//! - Part 7: Per-peer session state machine (64-slot confirmation ring, 8-slot delay
//!   escrow, stop-light broken-packet-chain status, two-party reset handshake).
//! - Part 8: Unit test suite (`cargo test`).

#![forbid(unsafe_code)]

use std::fs::{self, File, OpenOptions, ReadDir};
use std::io::{ErrorKind, Read, Seek, SeekFrom, Write};
use std::net::SocketAddr;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

// =============================================================================
// PART 1: CONSTANTS & COMPILE-TIME CONSISTENCY CHECKS
// =============================================================================

/// Exact size of every OTP pad line (`96 B XOR + 32 B Poly1305`).
pub const NOODLES_PAD_LINE_SIZE: usize = 128;
/// Bytes from each pad line used as the one-time XOR pad.
pub const NOODLES_PAD_XOR_LEN: usize = 96;
/// Byte offset where the 32-byte one-time Poly1305 key starts inside a pad line.
pub const NOODLES_PAD_MAC_KEY_OFFSET: usize = 96;
/// Length of a one-time Poly1305 key (`16 B r || 16 B s`).
pub const NOODLES_PAD_MAC_KEY_LEN: usize = 32;

/// Exact fixed size of every OTP-UDP datagram on the wire (wire-identical to `ramen`).
pub const NOODLES_PACKET_SIZE: usize = 118;

pub const NOODLES_HEADER_INDEX_OFFSET: usize = 0;
pub const NOODLES_HEADER_INDEX_LEN: usize = 4;
pub const NOODLES_HEADER_SENDER_TIME_OFFSET: usize = 4;
pub const NOODLES_HEADER_SENDER_TIME_LEN: usize = 2;
pub const NOODLES_HEADER_LEN: usize = 6;
pub const NOODLES_ENCRYPTED_BODY_OFFSET: usize = 6;
pub const NOODLES_ENCRYPTED_BODY_LEN: usize = 96;
pub const NOODLES_CONFIRM_ACTION_OFFSET: usize = 6;
pub const NOODLES_ROLLING_CHECK_OFFSET: usize = 7;
pub const NOODLES_PAYLOAD_OFFSET: usize = 8;

const NOODLES_BODY_CONFIRM_ACTION_INDEX: usize =
    NOODLES_CONFIRM_ACTION_OFFSET - NOODLES_ENCRYPTED_BODY_OFFSET;
const NOODLES_BODY_ROLLING_CHECK_INDEX: usize =
    NOODLES_ROLLING_CHECK_OFFSET - NOODLES_ENCRYPTED_BODY_OFFSET;
const NOODLES_BODY_PAYLOAD_INDEX: usize = NOODLES_PAYLOAD_OFFSET - NOODLES_ENCRYPTED_BODY_OFFSET;

/// Maximum UTF-8 bytes per packet (31 full 3-byte Japanese characters or 94 ASCII bytes).
pub const NOODLES_PAYLOAD_LEN: usize = 94;
pub const NOODLES_MAC_COVERED_LEN: usize = 102;
pub const NOODLES_TAG_OFFSET: usize = 102;
pub const NOODLES_TAG_LEN: usize = 16;

const NOODLES_SENDER_ID_BIT_SHIFT: u32 = 12;
const NOODLES_TIMESTAMP_12BIT_MASK: u16 = 0x0FFF;
pub const NOODLES_TIMESTAMP_MODULUS_SECS: u64 = 4096;
pub const NOODLES_TIMESTAMP_WINDOW_SECS: u16 = 30;
pub const NOODLES_COLLABORATOR_ID_MIN: u8 = 1;
pub const NOODLES_COLLABORATOR_ID_MAX: u8 = 15;
pub const NOODLES_MAX_PEERS: usize = 8;
pub const NOODLES_MAX_OUT_OF_ORDER_LOOKBACK: u32 = 8;
pub const NOODLES_ESCROW_CAPACITY: usize = 8;
pub const NOODLES_ESCROW_TIMEOUT_MILLIS: u64 = 2_000;
pub const NOODLES_CONFIRMATION_RING_SLOTS: usize = 64;
const NOODLES_INDEX_LOW6_MASK: u8 = 0x3F;
const NOODLES_RESET_ACTION_MASK: u8 = 0x03;
const NOODLES_MAX_SYNCHRONOUS_PRUNE_STEPS: u32 = 64;

const NOODLES_ENTROPY_SOURCE_PATH: &str = "/dev/urandom";
/// Kept as `"ramen.toml"` for direct profile interoperability with `ramen`.
pub const NOODLES_DEFAULT_CONFIG_FILE_NAME: &str = "ramen.toml";
pub const NOODLES_ERROR_LOG_FILE_NAME: &str = "simple_noodles_error.log";
pub const NOODLES_PROFILES_DIR_NAME: &str = "profiles";
pub const NOODLES_LOCAL_USERS_DIR_NAME: &str = "local_users";
pub const NOODLES_REMOTE_COLLAB_DIR_NAME: &str = "remote_collab";
pub const NOODLES_SHARE_DIR_NAME: &str = "share";
pub const NOODLES_ABSOLUTE_PATH_MAX_BYTES: usize = 256;
pub const NOODLES_LINE_FILE_PATH_MAX_BYTES: usize = NOODLES_ABSOLUTE_PATH_MAX_BYTES + 48;
const NOODLES_PROFILE_WALK_MAX_DEPTH: usize = 4;
const NOODLES_PROFILE_WALK_MAX_STEPS: usize = 2_048;
const NOODLES_SHARE_MAX_DIR_DEPTH: usize = 16;
const NOODLES_SHARE_CLEANUP_MAX_OPERATIONS: usize = 100_000_000;
const NOODLES_SHARE_MAX_FILE_BYTES: u64 = 16_777_216;

/// Bottom's Up page-file protocol constants (identical to `ramen`).
pub const NOODLES_PAD_LINES_PER_PAGE: u64 = 256;
pub const NOODLES_PAD_LINES_PER_PAGE_USIZE: usize = 256;
pub const NOODLES_PAD_PAGE_FILE_MAX_BYTES: u64 = 32_768;
const NOODLES_PAGE_IO_CHUNK_LINES: usize = 32;
const NOODLES_PAGE_IO_CHUNK_BYTES: usize = NOODLES_PAD_LINE_SIZE * NOODLES_PAGE_IO_CHUNK_LINES;
const NOODLES_PAGE_IO_CHUNKS_PER_PAGE: usize = 8;
pub const NOODLES_PAD_LINES_PER_PAD: u64 = 65_536;
pub const NOODLES_PAD_LINES_PER_NEST0: u64 = 16_777_216;
pub const NOODLES_PAD_MAX_TOTAL_LINES: u64 = 4_294_967_296;
pub const NOODLES_PAD_TYPICAL_FS_BLOCK_BYTES: u64 = 4_096;
pub const NOODLES_SETUP_WARN_THRESHOLD_LINES: u64 = NOODLES_PAD_LINES_PER_PAD;
pub const NOODLES_SETUP_MAX_LINES_PER_PEER: u64 = 1_048_576;

pub const NOODLES_IDENTITY_NAME_MAX_BYTES: usize = 32;
pub const NOODLES_DISPLAY_NAME_MAX_BYTES: usize = 48;
const NOODLES_TOML_KEY_MAX_BYTES: usize = 48;
const NOODLES_TOML_READ_CHUNK_BYTES: usize = 512;
const NOODLES_TOML_MAX_BYTES_SCANNED: u64 = 1_048_576;
const NOODLES_TOML_MAX_LOOP_ITERATIONS: u64 = 1_048_592;
pub const NOODLES_ERROR_CODE_MAX_DIGITS: usize = 5;
const NOODLES_DECIMAL_DIGITS: [u8; 10] = *b"0123456789";

pub const NOODLES_SOCKET_RECV_BUFFER_BYTES: usize = 256;
pub const NOODLES_SOCKET_SEND_MAX_ATTEMPTS: u32 = 3;
pub const NOODLES_SOCKET_SEND_BACKOFF_MILLIS: u64 = 5;

/// Validated terminal dimension bounds for `simple_noodles`.
pub const NOODLES_TERM_MIN_COLS: u16 = 40;
pub const NOODLES_TERM_MAX_COLS: u16 = 320;
pub const NOODLES_TERM_MIN_ROWS: u16 = 16;
pub const NOODLES_TERM_MAX_ROWS: u16 = 120;
pub const NOODLES_TERM_DEFAULT_COLS: u16 = 80;
pub const NOODLES_TERM_DEFAULT_ROWS: u16 = 24;

/// Default TUI color palette RGB values (shared with `ramen.toml`).
pub const NOODLES_DEFAULT_TUI_INFO_RGB: (u8, u8, u8) = (28, 130, 42);
pub const NOODLES_DEFAULT_TUI_INFO_BG_RGB: (u8, u8, u8) = (24, 8, 80);
pub const NOODLES_DEFAULT_TUI_TEXT_RGB: (u8, u8, u8) = (68, 183, 81);
pub const NOODLES_DEFAULT_TUI_INPUT_RGB: (u8, u8, u8) = (195, 130, 60);

/// Compile-time bijective Pearson permutation table (`gcd(167, 256) == 1`).
/// Byte-identical to `ramen` so rolling check-bytes interoperate seamlessly.
#[allow(
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation
)]
const fn build_noodles_pearson_table() -> [u8; 256] {
    let mut table: [u8; 256] = [0u8; 256];
    let mut index: usize = 0;
    while index < 256 {
        let mixed: usize = (index * 167 + 13) & 0xFF;
        table[index] = mixed as u8;
        index += 1;
    }
    table
}

const NOODLES_PEARSON_TABLE: [u8; 256] = build_noodles_pearson_table();

const _: () = {
    assert!(NOODLES_PAD_XOR_LEN + NOODLES_PAD_MAC_KEY_LEN == NOODLES_PAD_LINE_SIZE);
    assert!(NOODLES_PAD_MAC_KEY_OFFSET == NOODLES_PAD_XOR_LEN);
    assert!(NOODLES_HEADER_INDEX_OFFSET == 0);
    assert!(NOODLES_HEADER_SENDER_TIME_OFFSET == NOODLES_HEADER_INDEX_LEN);
    assert!(NOODLES_HEADER_LEN == NOODLES_HEADER_INDEX_LEN + NOODLES_HEADER_SENDER_TIME_LEN);
    assert!(NOODLES_ENCRYPTED_BODY_OFFSET == NOODLES_HEADER_LEN);
    assert!(NOODLES_CONFIRM_ACTION_OFFSET == NOODLES_ENCRYPTED_BODY_OFFSET);
    assert!(NOODLES_ROLLING_CHECK_OFFSET == NOODLES_CONFIRM_ACTION_OFFSET + 1);
    assert!(NOODLES_PAYLOAD_OFFSET == NOODLES_ROLLING_CHECK_OFFSET + 1);
    assert!(NOODLES_ENCRYPTED_BODY_LEN == NOODLES_PAD_XOR_LEN);
    assert!(NOODLES_PAYLOAD_LEN + 2 == NOODLES_ENCRYPTED_BODY_LEN);
    assert!(NOODLES_MAC_COVERED_LEN == NOODLES_HEADER_LEN + NOODLES_ENCRYPTED_BODY_LEN);
    assert!(NOODLES_TAG_OFFSET == NOODLES_MAC_COVERED_LEN);
    assert!(NOODLES_PACKET_SIZE == NOODLES_TAG_OFFSET + NOODLES_TAG_LEN);
    assert!(NOODLES_SOCKET_RECV_BUFFER_BYTES > NOODLES_PACKET_SIZE);
    assert!(NOODLES_TIMESTAMP_MODULUS_SECS == 4096);
    assert!(NOODLES_CONFIRMATION_RING_SLOTS == 64);
    assert!(NOODLES_ABSOLUTE_PATH_MAX_BYTES + 48 <= NOODLES_LINE_FILE_PATH_MAX_BYTES);
    assert!(NOODLES_TOML_MAX_LOOP_ITERATIONS == NOODLES_TOML_MAX_BYTES_SCANNED + 16);
    assert!(NOODLES_DISPLAY_NAME_MAX_BYTES >= NOODLES_IDENTITY_NAME_MAX_BYTES);
    assert!(NOODLES_PAD_LINES_PER_PAGE == 256);
    assert!(NOODLES_PAD_LINES_PER_PAGE_USIZE == 256);
    assert!(NOODLES_PAD_PAGE_FILE_MAX_BYTES == NOODLES_PAD_LINES_PER_PAGE * 128);
    assert!(NOODLES_PAD_PAGE_FILE_MAX_BYTES.is_multiple_of(NOODLES_PAD_TYPICAL_FS_BLOCK_BYTES));
    assert!(NOODLES_PAGE_IO_CHUNK_BYTES == 4_096);
    assert!(NOODLES_PAGE_IO_CHUNK_BYTES * NOODLES_PAGE_IO_CHUNKS_PER_PAGE == 32_768);
    assert!(NOODLES_PAD_LINES_PER_PAD == NOODLES_PAD_LINES_PER_PAGE * 256);
    assert!(NOODLES_PAD_LINES_PER_NEST0 == NOODLES_PAD_LINES_PER_PAD * 256);
    assert!(NOODLES_PAD_MAX_TOTAL_LINES == NOODLES_PAD_LINES_PER_NEST0 * 256);
    assert!(NOODLES_SETUP_WARN_THRESHOLD_LINES <= NOODLES_SETUP_MAX_LINES_PER_PEER);
    assert!(NOODLES_SETUP_MAX_LINES_PER_PEER <= NOODLES_PAD_MAX_TOTAL_LINES);
    assert!(NOODLES_TERM_MIN_COLS <= NOODLES_TERM_DEFAULT_COLS);
    assert!(NOODLES_TERM_DEFAULT_COLS <= NOODLES_TERM_MAX_COLS);
    assert!(NOODLES_TERM_MIN_ROWS <= NOODLES_TERM_DEFAULT_ROWS);
    assert!(NOODLES_TERM_DEFAULT_ROWS <= NOODLES_TERM_MAX_ROWS);
};

// =============================================================================
// PART 2: SINGLE PROJECT-WIDE ERROR ENUM (`NoodlesError`, `NDL-<code>`)
// =============================================================================

/// Single 2-byte fieldless error code enum for `simple_noodles` (`NDL-<code>`).
///
/// Append-only permanent discriminants; zero heap; `Debug`/`Display` compiled
/// strictly in test/debug builds; exhaustive retryability in `is_noodles_error_retryable`.
///
/// Code blocks:
/// - `1..=29`:    UDP socket & network I/O
/// - `30..=59`:   Packet framing, timestamp, Poly1305 & payload validation
/// - `60..=89`:   OS entropy & system clock
/// - `100..=129`: Config value validation & profile discovery
/// - `130..=159`: Single-field zero-heap TOML scanner & config file I/O (143 = duplicate key)
/// - `160..=199`: Bottom's Up OTP padset filesystem operations
/// - `200..=239`: Session state machine, escrow & reset
/// - `300..=339`: Linux `x86_64` raw terminal, TUI, threads, setup & logging
/// - `400..=449`: Internal invariants (should-not-happen checks)
#[cfg_attr(any(test, debug_assertions), derive(Debug))]
#[derive(Copy, Clone, PartialEq, Eq)]
#[repr(u16)]
pub enum NoodlesError {
    SocketBindFailed = 1,
    SocketCloneFailed = 2,
    SocketReadFailed = 3,
    SocketWriteFailed = 4,
    SocketSendIncomplete = 5,
    SocketSetTimeoutFailed = 6,

    PacketWrongLength = 30,
    PacketUnknownSenderId = 31,
    PacketTimestampOutsideWindow = 32,
    PacketIndexOlderThanLookback = 33,
    PacketPoly1305AuthFailed = 34,
    PacketPayloadInvalidUtf8 = 35,
    PacketPayloadNonZeroAfterPadding = 36,
    PacketPayloadTooLong = 37,
    PacketPayloadContainsNulByte = 38,
    PacketResetActionInvalid = 39,
    PacketPayloadContainsControlChar = 40,

    EntropySourceOpenFailed = 60,
    EntropySourceReadFailed = 61,
    ClockBeforeUnixEpoch = 62,

    ConfigInvalidPort = 100,
    ConfigInvalidIpChar = 101,
    ConfigIpv4OctetEmpty = 102,
    ConfigIpv4OctetLeadingZero = 103,
    ConfigIpv4OctetOutOfRange = 104,
    ConfigIpv4WrongOctetCount = 105,
    ConfigIdentityNameEmpty = 106,
    ConfigIdentityNameInvalidChar = 107,
    ConfigIdentityNameTooLong = 108,
    ConfigPathTooLong = 109,
    ConfigPathNotAbsolute = 110,
    ConfigCollaboratorIdInvalid = 111,
    ConfigPeerCountInvalid = 112,
    ConfigDuplicateCollaboratorId = 113,
    ConfigTxAndRxPadPathsIdentical = 114,
    ConfigExePathFailed = 115,
    ConfigInvalidUtf8Value = 116,
    ConfigCliArgumentInvalid = 117,
    ConfigPathInvalidComponent = 118,
    ProfileNotFound = 119,
    ProfileAlreadyExists = 120,
    ProfileDirectoryReadFailed = 121,
    ProfileSelectionInvalid = 122,
    ConfigPeerIpCannotBeUnspecified = 123,
    ConfigIpTypeInvalid = 124,
    ConfigIpv6InvalidFormat = 125,
    ConfigMixedIpFamiliesNotAllowed = 126,
    ConfigDisplayNameInvalid = 127,
    ConfigColorRgbInvalid = 128,

    TomlEmptyKey = 130,
    TomlOutputBufferZeroSized = 131,
    TomlFileOpenFailed = 132,
    TomlFileReadFailed = 133,
    TomlFieldNotFound = 134,
    TomlValueExceedsOutputBuffer = 135,
    TomlValueUnterminatedAtEof = 136,
    TomlSafetyBudgetExhausted = 137,
    TomlScannedValueCorrupt = 138,
    TomlQuotedValueContainsLineBreak = 139,
    TomlUnexpectedTextAfterValue = 140,
    TomlReadCountExceedsChunk = 141,
    TomlScannerCounterOverflow = 142,
    TomlDuplicateKeyDetected = 143,
    TomlFileWriteFailed = 144,

    PadDirectoryCreateFailed = 160,
    PadLineFileCreateFailed = 161,
    PadDirectoryReadFailed = 162,
    PadExhausted = 163,
    PadLineNotFound = 164,
    PadLineReadFailed = 165,
    PadLineWrongByteLength = 166,
    PadLineSecureDeleteFailed = 167,
    PadLinePathBuildFailed = 168,
    PadLineSymlinkRejected = 170,
    PadShareSymlinkDetected = 171,
    PadShareCleanupFailed = 172,
    PadSizeSpecInvalid = 173,
    PadSizeExceedsSetupLimit = 174,

    SessionPadIndexOverflow = 201,
    SessionPeerSlotNotFound = 202,

    TtyOpenFailed = 300,
    TtyInvalidFileDescriptor = 301,
    TtyIoctlGetAttrFailed = 302,
    TtyIoctlSetAttrFailed = 303,
    TtyKernelTermiosInvalid = 304,
    TtyRawModeVerifyFailed = 305,
    TtyWinsizeQueryFailed = 306,
    TtyDimensionsOutOfRange = 307,
    TtyReadFailed = 308,
    TtyWriteFailed = 309,
    TtyFlushFailed = 310,
    #[allow(dead_code)]
    TtyRestoreFailed = 311,
    ThreadSpawnFailed = 312,
    SetupStdinReadFailed = 313,
    SetupStdoutWriteFailed = 314,
    ErrorLogWriteFailed = 315,
    SetupPadSizeRetryBudgetExhausted = 316,

    InternalErrorCodeRenderFailed = 400,
    InternalPortIntegrityFailed = 401,
    InternalIpv4IntegrityFailed = 402,
    InternalIdentityNameIntegrityFailed = 403,
    InternalAbsolutePathIntegrityFailed = 404,
    InternalCollaboratorIdIntegrityFailed = 405,
    InternalPadIndexIntegrityFailed = 406,
    InternalPeerRosterIntegrityFailed = 407,
    InternalPeerRosterFull = 408,
    InternalTomlKeyBuildFailed = 409,
    InternalPoly1305ArithmeticFailed = 410,
    InternalIpAddressIntegrityFailed = 411,
    InternalDisplayNameIntegrityFailed = 412,
    InternalColorRgbIntegrityFailed = 413,
    InternalPadSizeSpecIntegrityFailed = 414,
    InternalTermDimensionsIntegrityFailed = 415,
}

impl NoodlesError {
    /// Returns the permanent numeric error code (`u16`). Zero heap.
    pub const fn noodles_error_code(self) -> u16 {
        self as u16
    }

    /// Exhaustive per-code retryability policy (no wildcard arm).
    pub const fn is_noodles_error_retryable(self) -> bool {
        match self {
            NoodlesError::SocketReadFailed
            | NoodlesError::SocketWriteFailed
            | NoodlesError::SocketSendIncomplete
            | NoodlesError::TtyReadFailed
            | NoodlesError::TtyWriteFailed
            | NoodlesError::TtyFlushFailed => true,

            NoodlesError::SocketBindFailed
            | NoodlesError::SocketCloneFailed
            | NoodlesError::SocketSetTimeoutFailed
            | NoodlesError::PacketWrongLength
            | NoodlesError::PacketUnknownSenderId
            | NoodlesError::PacketTimestampOutsideWindow
            | NoodlesError::PacketIndexOlderThanLookback
            | NoodlesError::PacketPoly1305AuthFailed
            | NoodlesError::PacketPayloadInvalidUtf8
            | NoodlesError::PacketPayloadNonZeroAfterPadding
            | NoodlesError::PacketPayloadTooLong
            | NoodlesError::PacketPayloadContainsNulByte
            | NoodlesError::PacketResetActionInvalid
            | NoodlesError::PacketPayloadContainsControlChar
            | NoodlesError::EntropySourceOpenFailed
            | NoodlesError::EntropySourceReadFailed
            | NoodlesError::ClockBeforeUnixEpoch
            | NoodlesError::ConfigInvalidPort
            | NoodlesError::ConfigInvalidIpChar
            | NoodlesError::ConfigIpv4OctetEmpty
            | NoodlesError::ConfigIpv4OctetLeadingZero
            | NoodlesError::ConfigIpv4OctetOutOfRange
            | NoodlesError::ConfigIpv4WrongOctetCount
            | NoodlesError::ConfigIdentityNameEmpty
            | NoodlesError::ConfigIdentityNameInvalidChar
            | NoodlesError::ConfigIdentityNameTooLong
            | NoodlesError::ConfigPathTooLong
            | NoodlesError::ConfigPathNotAbsolute
            | NoodlesError::ConfigCollaboratorIdInvalid
            | NoodlesError::ConfigPeerCountInvalid
            | NoodlesError::ConfigDuplicateCollaboratorId
            | NoodlesError::ConfigTxAndRxPadPathsIdentical
            | NoodlesError::ConfigExePathFailed
            | NoodlesError::ConfigInvalidUtf8Value
            | NoodlesError::ConfigCliArgumentInvalid
            | NoodlesError::ConfigPathInvalidComponent
            | NoodlesError::ProfileNotFound
            | NoodlesError::ProfileAlreadyExists
            | NoodlesError::ProfileDirectoryReadFailed
            | NoodlesError::ProfileSelectionInvalid
            | NoodlesError::ConfigPeerIpCannotBeUnspecified
            | NoodlesError::ConfigIpTypeInvalid
            | NoodlesError::ConfigIpv6InvalidFormat
            | NoodlesError::ConfigMixedIpFamiliesNotAllowed
            | NoodlesError::ConfigDisplayNameInvalid
            | NoodlesError::ConfigColorRgbInvalid
            | NoodlesError::TomlEmptyKey
            | NoodlesError::TomlOutputBufferZeroSized
            | NoodlesError::TomlFileOpenFailed
            | NoodlesError::TomlFileReadFailed
            | NoodlesError::TomlFieldNotFound
            | NoodlesError::TomlValueExceedsOutputBuffer
            | NoodlesError::TomlValueUnterminatedAtEof
            | NoodlesError::TomlSafetyBudgetExhausted
            | NoodlesError::TomlScannedValueCorrupt
            | NoodlesError::TomlQuotedValueContainsLineBreak
            | NoodlesError::TomlUnexpectedTextAfterValue
            | NoodlesError::TomlReadCountExceedsChunk
            | NoodlesError::TomlScannerCounterOverflow
            | NoodlesError::TomlDuplicateKeyDetected
            | NoodlesError::TomlFileWriteFailed
            | NoodlesError::PadDirectoryCreateFailed
            | NoodlesError::PadLineFileCreateFailed
            | NoodlesError::PadDirectoryReadFailed
            | NoodlesError::PadExhausted
            | NoodlesError::PadLineNotFound
            | NoodlesError::PadLineReadFailed
            | NoodlesError::PadLineWrongByteLength
            | NoodlesError::PadLineSecureDeleteFailed
            | NoodlesError::PadLinePathBuildFailed
            | NoodlesError::PadLineSymlinkRejected
            | NoodlesError::PadShareSymlinkDetected
            | NoodlesError::PadShareCleanupFailed
            | NoodlesError::PadSizeSpecInvalid
            | NoodlesError::PadSizeExceedsSetupLimit
            | NoodlesError::SessionPadIndexOverflow
            | NoodlesError::SessionPeerSlotNotFound
            | NoodlesError::TtyOpenFailed
            | NoodlesError::TtyInvalidFileDescriptor
            | NoodlesError::TtyIoctlGetAttrFailed
            | NoodlesError::TtyIoctlSetAttrFailed
            | NoodlesError::TtyKernelTermiosInvalid
            | NoodlesError::TtyRawModeVerifyFailed
            | NoodlesError::TtyWinsizeQueryFailed
            | NoodlesError::TtyDimensionsOutOfRange
            | NoodlesError::TtyRestoreFailed
            | NoodlesError::ThreadSpawnFailed
            | NoodlesError::SetupStdinReadFailed
            | NoodlesError::SetupStdoutWriteFailed
            | NoodlesError::ErrorLogWriteFailed
            | NoodlesError::SetupPadSizeRetryBudgetExhausted
            | NoodlesError::InternalErrorCodeRenderFailed
            | NoodlesError::InternalPortIntegrityFailed
            | NoodlesError::InternalIpv4IntegrityFailed
            | NoodlesError::InternalIdentityNameIntegrityFailed
            | NoodlesError::InternalAbsolutePathIntegrityFailed
            | NoodlesError::InternalCollaboratorIdIntegrityFailed
            | NoodlesError::InternalPadIndexIntegrityFailed
            | NoodlesError::InternalPeerRosterIntegrityFailed
            | NoodlesError::InternalPeerRosterFull
            | NoodlesError::InternalTomlKeyBuildFailed
            | NoodlesError::InternalPoly1305ArithmeticFailed
            | NoodlesError::InternalIpAddressIntegrityFailed
            | NoodlesError::InternalDisplayNameIntegrityFailed
            | NoodlesError::InternalColorRgbIntegrityFailed
            | NoodlesError::InternalPadSizeSpecIntegrityFailed
            | NoodlesError::InternalTermDimensionsIntegrityFailed => false,
        }
    }

    /// Renders this error's numeric code as decimal ASCII in a 5-byte stack buffer.
    pub fn render_noodles_error_code_decimal(
        self,
        digit_buffer: &mut [u8; NOODLES_ERROR_CODE_MAX_DIGITS],
    ) -> Result<&str, NoodlesError> {
        let mut remaining_value: u16 = self.noodles_error_code();
        let mut write_start_index: usize = NOODLES_ERROR_CODE_MAX_DIGITS;

        for _slot in 0..NOODLES_ERROR_CODE_MAX_DIGITS {
            let digit: u16 = match remaining_value.checked_rem(10) {
                Some(d) => d,
                None => return Err(NoodlesError::InternalErrorCodeRenderFailed),
            };
            remaining_value = match remaining_value.checked_div(10) {
                Some(q) => q,
                None => return Err(NoodlesError::InternalErrorCodeRenderFailed),
            };
            write_start_index = match write_start_index.checked_sub(1) {
                Some(next_idx) => next_idx,
                None => return Err(NoodlesError::InternalErrorCodeRenderFailed),
            };
            let ascii_digit: u8 = match NOODLES_DECIMAL_DIGITS.get(usize::from(digit)) {
                Some(&b) => b,
                None => return Err(NoodlesError::InternalErrorCodeRenderFailed),
            };
            match digit_buffer.get_mut(write_start_index) {
                Some(slot) => *slot = ascii_digit,
                None => return Err(NoodlesError::InternalErrorCodeRenderFailed),
            }
            if remaining_value == 0 {
                break;
            }
        }

        let digit_slice: &[u8] = match digit_buffer.get(write_start_index..) {
            Some(bytes) => bytes,
            None => return Err(NoodlesError::InternalErrorCodeRenderFailed),
        };
        std::str::from_utf8(digit_slice).map_err(|_| NoodlesError::InternalErrorCodeRenderFailed)
    }
}

#[cfg(debug_assertions)]
impl std::fmt::Display for NoodlesError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "NDL-{}: {:?}", self.noodles_error_code(), self)
    }
}

/// Returns `true` if `ch` is a non-printable control character or terminal-spoofing
/// format character that must be blocked across raw keyboard input, wire payloads,
/// display names, and cell rendering.
pub fn is_noodles_forbidden_terminal_char(ch: char) -> bool {
    ch.is_control()
        || matches!(
            ch,
            '\u{061C}'
                | '\u{200E}'
                | '\u{200F}'
                | '\u{2028}'
                | '\u{2029}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2066}'..='\u{2069}'
                | '\u{FEFF}'
        )
}

// =============================================================================
// PART 3: ENFORCED CUSTOM TYPES (Private Fields + Complement Rechecks)
// =============================================================================

mod noodles_validated_types {
    use super::{
        NOODLES_ABSOLUTE_PATH_MAX_BYTES, NOODLES_COLLABORATOR_ID_MAX, NOODLES_COLLABORATOR_ID_MIN,
        NOODLES_DEFAULT_TUI_INFO_BG_RGB, NOODLES_DEFAULT_TUI_INFO_RGB,
        NOODLES_DEFAULT_TUI_INPUT_RGB, NOODLES_DEFAULT_TUI_TEXT_RGB,
        NOODLES_DISPLAY_NAME_MAX_BYTES, NOODLES_IDENTITY_NAME_MAX_BYTES, NOODLES_INDEX_LOW6_MASK,
        NOODLES_MAX_PEERS, NOODLES_PAD_LINE_SIZE, NOODLES_PAD_LINES_PER_NEST0,
        NOODLES_PAD_LINES_PER_PAD, NOODLES_PAD_LINES_PER_PAGE, NOODLES_PAD_PAGE_FILE_MAX_BYTES,
        NOODLES_SETUP_MAX_LINES_PER_PEER, NOODLES_TERM_DEFAULT_COLS, NOODLES_TERM_DEFAULT_ROWS,
        NOODLES_TERM_MAX_COLS, NOODLES_TERM_MAX_ROWS, NOODLES_TERM_MIN_COLS, NOODLES_TERM_MIN_ROWS,
        NoodlesError, is_noodles_forbidden_terminal_char,
    };

    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

    /// Complement-rechecked terminal dimensions (`cols x rows`) bounded within
    /// `[40..=320] x [16..=120]`. Stored as raw `u16` fields + bitwise complements.
    #[cfg_attr(any(test, debug_assertions), derive(Debug))]
    #[derive(Copy, Clone, PartialEq, Eq)]
    pub struct NoodlesTerminalDimensions {
        term_cols: u16,
        term_cols_complement: u16,
        term_rows: u16,
        term_rows_complement: u16,
    }

    impl NoodlesTerminalDimensions {
        /// Standard fallback dimensions (`80 x 24`).
        pub const fn default_terminal_dimensions() -> NoodlesTerminalDimensions {
            NoodlesTerminalDimensions {
                term_cols: NOODLES_TERM_DEFAULT_COLS,
                term_cols_complement: !NOODLES_TERM_DEFAULT_COLS,
                term_rows: NOODLES_TERM_DEFAULT_ROWS,
                term_rows_complement: !NOODLES_TERM_DEFAULT_ROWS,
            }
        }

        /// Strictly validates manual dimensions within allowed bounds (`RMN/NDL-307` on reject).
        pub fn assemble_strict_terminal_dimensions(
            cols: u16,
            rows: u16,
        ) -> Result<NoodlesTerminalDimensions, NoodlesError> {
            let cols_ok: bool = (NOODLES_TERM_MIN_COLS..=NOODLES_TERM_MAX_COLS).contains(&cols);
            let rows_ok: bool = (NOODLES_TERM_MIN_ROWS..=NOODLES_TERM_MAX_ROWS).contains(&rows);
            if !(cols_ok && rows_ok) {
                #[cfg(debug_assertions)]
                eprintln!(
                    "NDL-{}: assemble_strict_terminal_dimensions rejected {}x{}",
                    NoodlesError::TtyDimensionsOutOfRange.noodles_error_code(),
                    cols,
                    rows
                );
                return Err(NoodlesError::TtyDimensionsOutOfRange);
            }
            Ok(NoodlesTerminalDimensions {
                term_cols: cols,
                term_cols_complement: !cols,
                term_rows: rows,
                term_rows_complement: !rows,
            })
        }

        /// Clamps kernel-reported `TIOCGWINSZ` dimensions into safe display bounds so
        /// unusually small or ultrawide windows render cleanly without failing.
        pub fn assemble_clamped_terminal_dimensions(
            raw_cols: u16,
            raw_rows: u16,
        ) -> Result<NoodlesTerminalDimensions, NoodlesError> {
            let clamped_cols: u16 = raw_cols.clamp(NOODLES_TERM_MIN_COLS, NOODLES_TERM_MAX_COLS);
            let clamped_rows: u16 = raw_rows.clamp(NOODLES_TERM_MIN_ROWS, NOODLES_TERM_MAX_ROWS);
            Self::assemble_strict_terminal_dimensions(clamped_cols, clamped_rows)
        }

        pub fn recheck_terminal_dimensions_integrity(&self) -> Result<(), NoodlesError> {
            let intact: bool = (self.term_cols == !self.term_cols_complement)
                && (self.term_rows == !self.term_rows_complement)
                && (NOODLES_TERM_MIN_COLS..=NOODLES_TERM_MAX_COLS).contains(&self.term_cols)
                && (NOODLES_TERM_MIN_ROWS..=NOODLES_TERM_MAX_ROWS).contains(&self.term_rows);
            #[cfg(all(debug_assertions, not(test)))]
            debug_assert!(
                intact,
                "NDL-{}: recheck_terminal_dimensions_integrity failed",
                NoodlesError::InternalTermDimensionsIntegrityFailed.noodles_error_code()
            );
            if !intact {
                return Err(NoodlesError::InternalTermDimensionsIntegrityFailed);
            }
            Ok(())
        }

        pub fn read_terminal_cols_rows(&self) -> Result<(u16, u16), NoodlesError> {
            self.recheck_terminal_dimensions_integrity()?;
            Ok((self.term_cols, self.term_rows))
        }
    }

    #[cfg_attr(any(test, debug_assertions), derive(Debug))]
    #[derive(Copy, Clone, PartialEq, Eq)]
    #[repr(u8)]
    pub enum NoodlesIpProtocolFamily {
        Ipv4 = 4,
        Ipv6 = 6,
    }

    impl NoodlesIpProtocolFamily {
        pub fn parse_ip_type_text(
            ip_type_text: &str,
        ) -> Result<NoodlesIpProtocolFamily, NoodlesError> {
            match ip_type_text {
                "ipv4" => Ok(NoodlesIpProtocolFamily::Ipv4),
                "ipv6" => Ok(NoodlesIpProtocolFamily::Ipv6),
                _ => Err(NoodlesError::ConfigIpTypeInvalid),
            }
        }

        pub const fn read_ip_type_toml_str(self) -> &'static str {
            match self {
                NoodlesIpProtocolFamily::Ipv4 => "ipv4",
                NoodlesIpProtocolFamily::Ipv6 => "ipv6",
            }
        }
    }

    #[cfg_attr(any(test, debug_assertions), derive(Debug))]
    #[derive(Copy, Clone, PartialEq, Eq)]
    pub struct NoodlesCollaboratorId {
        collaborator_id_byte: u8,
        collaborator_id_complement: u8,
    }

    impl NoodlesCollaboratorId {
        pub fn parse_collaborator_id_u8(raw_id: u8) -> Result<NoodlesCollaboratorId, NoodlesError> {
            if !(NOODLES_COLLABORATOR_ID_MIN..=NOODLES_COLLABORATOR_ID_MAX).contains(&raw_id) {
                #[cfg(debug_assertions)]
                eprintln!(
                    "NDL-{}: parse_collaborator_id_u8: {} out of 1..=15",
                    NoodlesError::ConfigCollaboratorIdInvalid.noodles_error_code(),
                    raw_id
                );
                return Err(NoodlesError::ConfigCollaboratorIdInvalid);
            }
            Ok(NoodlesCollaboratorId {
                collaborator_id_byte: raw_id,
                collaborator_id_complement: !raw_id,
            })
        }

        pub fn parse_collaborator_id_decimal_text(
            id_text: &str,
        ) -> Result<NoodlesCollaboratorId, NoodlesError> {
            let bytes: &[u8] = id_text.as_bytes();
            if bytes.is_empty() || (bytes.len() > 1 && bytes.first() == Some(&b'0')) {
                return Err(NoodlesError::ConfigCollaboratorIdInvalid);
            }
            let mut acc: u16 = 0;
            for &b in bytes.iter() {
                let d: u16 = match char::from(b)
                    .to_digit(10)
                    .and_then(|v| u16::try_from(v).ok())
                {
                    Some(digit) => digit,
                    None => return Err(NoodlesError::ConfigCollaboratorIdInvalid),
                };
                acc = match acc.checked_mul(10).and_then(|s| s.checked_add(d)) {
                    Some(next) if next <= u16::from(NOODLES_COLLABORATOR_ID_MAX) => next,
                    _ => return Err(NoodlesError::ConfigCollaboratorIdInvalid),
                };
            }
            let id_byte: u8 =
                u8::try_from(acc).map_err(|_| NoodlesError::ConfigCollaboratorIdInvalid)?;
            Self::parse_collaborator_id_u8(id_byte)
        }

        pub fn recheck_collaborator_id_integrity(&self) -> Result<(), NoodlesError> {
            let intact: bool = (self.collaborator_id_byte == !self.collaborator_id_complement)
                && (NOODLES_COLLABORATOR_ID_MIN..=NOODLES_COLLABORATOR_ID_MAX)
                    .contains(&self.collaborator_id_byte);
            #[cfg(all(debug_assertions, not(test)))]
            debug_assert!(
                intact,
                "NDL-{}: recheck_collaborator_id_integrity failed",
                NoodlesError::InternalCollaboratorIdIntegrityFailed.noodles_error_code()
            );
            if !intact {
                return Err(NoodlesError::InternalCollaboratorIdIntegrityFailed);
            }
            Ok(())
        }

        pub fn read_collaborator_id_u8(&self) -> Result<u8, NoodlesError> {
            self.recheck_collaborator_id_integrity()?;
            Ok(self.collaborator_id_byte)
        }
    }

    #[cfg_attr(any(test, debug_assertions), derive(Debug))]
    #[derive(Copy, Clone, PartialEq, Eq)]
    pub struct NoodlesUdpPort {
        udp_port_value: u16,
        udp_port_complement: u16,
    }

    impl NoodlesUdpPort {
        pub fn parse_udp_port_decimal_text(
            port_text: &str,
        ) -> Result<NoodlesUdpPort, NoodlesError> {
            let bytes: &[u8] = port_text.as_bytes();
            if bytes.is_empty() || (bytes.len() > 1 && bytes.first() == Some(&b'0')) {
                return Err(NoodlesError::ConfigInvalidPort);
            }
            let mut acc: u32 = 0;
            for &b in bytes.iter() {
                let d: u32 = match char::from(b).to_digit(10) {
                    Some(digit) => digit,
                    None => return Err(NoodlesError::ConfigInvalidPort),
                };
                acc = match acc.checked_mul(10).and_then(|s| s.checked_add(d)) {
                    Some(next) if next <= u32::from(u16::MAX) => next,
                    _ => return Err(NoodlesError::ConfigInvalidPort),
                };
            }
            let port_u16: u16 = match u16::try_from(acc) {
                Ok(v) if v != 0 => v,
                _ => return Err(NoodlesError::ConfigInvalidPort),
            };
            Ok(NoodlesUdpPort {
                udp_port_value: port_u16,
                udp_port_complement: !port_u16,
            })
        }

        pub fn recheck_udp_port_integrity(&self) -> Result<(), NoodlesError> {
            let intact: bool =
                (self.udp_port_value == !self.udp_port_complement) && (self.udp_port_value != 0);
            #[cfg(all(debug_assertions, not(test)))]
            debug_assert!(
                intact,
                "NDL-{}: recheck_udp_port_integrity failed",
                NoodlesError::InternalPortIntegrityFailed.noodles_error_code()
            );
            if !intact {
                return Err(NoodlesError::InternalPortIntegrityFailed);
            }
            Ok(())
        }

        pub fn read_udp_port_u16(&self) -> Result<u16, NoodlesError> {
            self.recheck_udp_port_integrity()?;
            Ok(self.udp_port_value)
        }
    }

    #[cfg_attr(any(test, debug_assertions), derive(Debug))]
    #[derive(Copy, Clone, PartialEq, Eq)]
    pub struct NoodlesIpv4Address {
        ipv4_bits_be: u32,
        ipv4_bits_be_complement: u32,
    }

    impl NoodlesIpv4Address {
        pub fn parse_ipv4_dotted_quad_text(
            address_text: &str,
        ) -> Result<NoodlesIpv4Address, NoodlesError> {
            let mut octets: [u8; 4] = [0u8; 4];
            let mut completed_count: usize = 0;
            let mut current_val: u32 = 0;
            let mut current_digits: usize = 0;

            for &b in address_text.as_bytes().iter() {
                if b == b'.' {
                    if current_digits == 0 {
                        return Err(NoodlesError::ConfigIpv4OctetEmpty);
                    }
                    let slot: &mut u8 = match octets.get_mut(completed_count) {
                        Some(s) => s,
                        None => return Err(NoodlesError::ConfigIpv4WrongOctetCount),
                    };
                    *slot = u8::try_from(current_val)
                        .map_err(|_| NoodlesError::ConfigIpv4OctetOutOfRange)?;
                    completed_count = match completed_count.checked_add(1) {
                        Some(next) if next < 4 => next,
                        _ => return Err(NoodlesError::ConfigIpv4WrongOctetCount),
                    };
                    current_val = 0;
                    current_digits = 0;
                    continue;
                }
                let digit: u32 = match char::from(b).to_digit(10) {
                    Some(d) => d,
                    None => return Err(NoodlesError::ConfigInvalidIpChar),
                };
                if current_digits == 1 && current_val == 0 {
                    return Err(NoodlesError::ConfigIpv4OctetLeadingZero);
                }
                if current_digits >= 3 {
                    return Err(NoodlesError::ConfigIpv4OctetOutOfRange);
                }
                current_val = match current_val
                    .checked_mul(10)
                    .and_then(|s| s.checked_add(digit))
                {
                    Some(v) if v <= u32::from(u8::MAX) => v,
                    _ => return Err(NoodlesError::ConfigIpv4OctetOutOfRange),
                };
                current_digits = match current_digits.checked_add(1) {
                    Some(next) => next,
                    None => return Err(NoodlesError::ConfigIpv4OctetOutOfRange),
                };
            }

            if current_digits == 0 {
                return Err(NoodlesError::ConfigIpv4OctetEmpty);
            }
            let last_slot: &mut u8 = match octets.get_mut(completed_count) {
                Some(s) => s,
                None => return Err(NoodlesError::ConfigIpv4WrongOctetCount),
            };
            *last_slot =
                u8::try_from(current_val).map_err(|_| NoodlesError::ConfigIpv4OctetOutOfRange)?;
            let total: usize = match completed_count.checked_add(1) {
                Some(t) => t,
                None => return Err(NoodlesError::ConfigIpv4WrongOctetCount),
            };
            if total != 4 {
                return Err(NoodlesError::ConfigIpv4WrongOctetCount);
            }
            let bits: u32 = u32::from_be_bytes(octets);
            Ok(NoodlesIpv4Address {
                ipv4_bits_be: bits,
                ipv4_bits_be_complement: !bits,
            })
        }

        pub fn recheck_ipv4_address_integrity(&self) -> Result<(), NoodlesError> {
            let intact: bool = self.ipv4_bits_be == !self.ipv4_bits_be_complement;
            #[cfg(all(debug_assertions, not(test)))]
            debug_assert!(
                intact,
                "NDL-{}: recheck_ipv4_address_integrity failed",
                NoodlesError::InternalIpv4IntegrityFailed.noodles_error_code()
            );
            if !intact {
                return Err(NoodlesError::InternalIpv4IntegrityFailed);
            }
            Ok(())
        }

        pub fn read_ipv4_addr(&self) -> Result<Ipv4Addr, NoodlesError> {
            self.recheck_ipv4_address_integrity()?;
            Ok(Ipv4Addr::from(self.ipv4_bits_be))
        }
    }

    #[cfg_attr(any(test, debug_assertions), derive(Debug))]
    #[derive(Copy, Clone, PartialEq, Eq)]
    pub struct NoodlesIdentityName {
        name_bytes: [u8; NOODLES_IDENTITY_NAME_MAX_BYTES],
        name_bytes_complement: [u8; NOODLES_IDENTITY_NAME_MAX_BYTES],
        name_len: usize,
        name_len_complement: usize,
    }

    impl NoodlesIdentityName {
        pub fn parse_identity_name_text(
            name_text: &str,
        ) -> Result<NoodlesIdentityName, NoodlesError> {
            let bytes: &[u8] = name_text.as_bytes();
            if bytes.is_empty() {
                return Err(NoodlesError::ConfigIdentityNameEmpty);
            }
            if bytes.len() > NOODLES_IDENTITY_NAME_MAX_BYTES {
                return Err(NoodlesError::ConfigIdentityNameTooLong);
            }
            if !bytes
                .iter()
                .all(|&b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
            {
                return Err(NoodlesError::ConfigIdentityNameInvalidChar);
            }
            let mut name_bytes = [0u8; NOODLES_IDENTITY_NAME_MAX_BYTES];
            for (dst, &src) in name_bytes.iter_mut().zip(bytes.iter()) {
                *dst = src;
            }
            let mut name_bytes_complement = [0u8; NOODLES_IDENTITY_NAME_MAX_BYTES];
            for (cmp_slot, &b) in name_bytes_complement.iter_mut().zip(name_bytes.iter()) {
                *cmp_slot = !b;
            }
            let name_len: usize = bytes.len();
            Ok(NoodlesIdentityName {
                name_bytes,
                name_bytes_complement,
                name_len,
                name_len_complement: !name_len,
            })
        }

        pub fn recheck_identity_name_integrity(&self) -> Result<(), NoodlesError> {
            let len_ok: bool = (self.name_len == !self.name_len_complement)
                && (1..=NOODLES_IDENTITY_NAME_MAX_BYTES).contains(&self.name_len);
            let cmp_ok: bool = self
                .name_bytes
                .iter()
                .zip(self.name_bytes_complement.iter())
                .all(|(&b, &c)| b == !c);
            let content_ok: bool = self.name_bytes.iter().enumerate().all(|(idx, &b)| {
                if idx < self.name_len {
                    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
                } else {
                    b == 0
                }
            });
            let intact: bool = len_ok && cmp_ok && content_ok;
            #[cfg(all(debug_assertions, not(test)))]
            debug_assert!(
                intact,
                "NDL-{}: recheck_identity_name_integrity failed",
                NoodlesError::InternalIdentityNameIntegrityFailed.noodles_error_code()
            );
            if !intact {
                return Err(NoodlesError::InternalIdentityNameIntegrityFailed);
            }
            Ok(())
        }

        pub fn read_identity_name_str(&self) -> Result<&str, NoodlesError> {
            self.recheck_identity_name_integrity()?;
            let slice: &[u8] = match self.name_bytes.get(..self.name_len) {
                Some(s) => s,
                None => return Err(NoodlesError::InternalIdentityNameIntegrityFailed),
            };
            std::str::from_utf8(slice)
                .map_err(|_| NoodlesError::InternalIdentityNameIntegrityFailed)
        }
    }

    #[cfg_attr(any(test, debug_assertions), derive(Debug))]
    #[derive(Copy, Clone, PartialEq, Eq)]
    pub struct NoodlesDisplayName {
        display_bytes: [u8; NOODLES_DISPLAY_NAME_MAX_BYTES],
        display_bytes_complement: [u8; NOODLES_DISPLAY_NAME_MAX_BYTES],
        display_len: usize,
        display_len_complement: usize,
    }

    impl NoodlesDisplayName {
        pub fn parse_display_name_text(
            name_text: &str,
        ) -> Result<NoodlesDisplayName, NoodlesError> {
            let trimmed: &str = name_text.trim();
            let bytes: &[u8] = trimmed.as_bytes();
            if bytes.is_empty()
                || bytes.len() > NOODLES_DISPLAY_NAME_MAX_BYTES
                || trimmed
                    .chars()
                    .any(|ch| is_noodles_forbidden_terminal_char(ch) || ch == '"')
            {
                #[cfg(debug_assertions)]
                eprintln!(
                    "NDL-{}: parse_display_name_text rejected display name",
                    NoodlesError::ConfigDisplayNameInvalid.noodles_error_code()
                );
                return Err(NoodlesError::ConfigDisplayNameInvalid);
            }
            let mut display_bytes = [0u8; NOODLES_DISPLAY_NAME_MAX_BYTES];
            for (dst, &src) in display_bytes.iter_mut().zip(bytes.iter()) {
                *dst = src;
            }
            let mut display_bytes_complement = [0u8; NOODLES_DISPLAY_NAME_MAX_BYTES];
            for (cmp_slot, &b) in display_bytes_complement
                .iter_mut()
                .zip(display_bytes.iter())
            {
                *cmp_slot = !b;
            }
            let display_len: usize = bytes.len();
            Ok(NoodlesDisplayName {
                display_bytes,
                display_bytes_complement,
                display_len,
                display_len_complement: !display_len,
            })
        }

        pub fn from_identity_name(
            identity: &NoodlesIdentityName,
        ) -> Result<NoodlesDisplayName, NoodlesError> {
            Self::parse_display_name_text(identity.read_identity_name_str()?)
        }

        pub fn recheck_display_name_integrity(&self) -> Result<(), NoodlesError> {
            let len_ok: bool = (self.display_len == !self.display_len_complement)
                && (1..=NOODLES_DISPLAY_NAME_MAX_BYTES).contains(&self.display_len);
            let cmp_ok: bool = self
                .display_bytes
                .iter()
                .zip(self.display_bytes_complement.iter())
                .all(|(&b, &c)| b == !c);
            let tail_ok: bool = self
                .display_bytes
                .iter()
                .skip(self.display_len)
                .all(|&b| b == 0);
            let content_ok: bool = match self.display_bytes.get(..self.display_len) {
                Some(active) => match std::str::from_utf8(active) {
                    Ok(s) => s
                        .chars()
                        .all(|ch| !is_noodles_forbidden_terminal_char(ch) && ch != '"'),
                    Err(_) => false,
                },
                None => false,
            };
            let intact: bool = len_ok && cmp_ok && tail_ok && content_ok;
            #[cfg(all(debug_assertions, not(test)))]
            debug_assert!(
                intact,
                "NDL-{}: recheck_display_name_integrity failed",
                NoodlesError::InternalDisplayNameIntegrityFailed.noodles_error_code()
            );
            if !intact {
                return Err(NoodlesError::InternalDisplayNameIntegrityFailed);
            }
            Ok(())
        }

        pub fn read_display_name_str(&self) -> Result<&str, NoodlesError> {
            self.recheck_display_name_integrity()?;
            let slice: &[u8] = match self.display_bytes.get(..self.display_len) {
                Some(s) => s,
                None => return Err(NoodlesError::InternalDisplayNameIntegrityFailed),
            };
            std::str::from_utf8(slice).map_err(|_| NoodlesError::InternalDisplayNameIntegrityFailed)
        }
    }

    #[cfg_attr(any(test, debug_assertions), derive(Debug))]
    #[derive(Copy, Clone, PartialEq, Eq)]
    pub struct NoodlesRgbColor {
        red_channel: u8,
        green_channel: u8,
        blue_channel: u8,
        red_channel_complement: u8,
        green_channel_complement: u8,
        blue_channel_complement: u8,
    }

    impl NoodlesRgbColor {
        pub const fn from_rgb_channels(
            red_channel: u8,
            green_channel: u8,
            blue_channel: u8,
        ) -> NoodlesRgbColor {
            NoodlesRgbColor {
                red_channel,
                green_channel,
                blue_channel,
                red_channel_complement: !red_channel,
                green_channel_complement: !green_channel,
                blue_channel_complement: !blue_channel,
            }
        }

        pub fn parse_rgb_triplet_text(rgb_text: &str) -> Result<NoodlesRgbColor, NoodlesError> {
            let mut channels: [u8; 3] = [0u8; 3];
            let mut count: usize = 0;

            for part in rgb_text.split(',') {
                let bytes: &[u8] = part.trim().as_bytes();
                if bytes.is_empty() || (bytes.len() > 1 && bytes.first() == Some(&b'0')) {
                    #[cfg(debug_assertions)]
                    eprintln!(
                        "NDL-{}: parse_rgb_triplet_text invalid channel in {:?}",
                        NoodlesError::ConfigColorRgbInvalid.noodles_error_code(),
                        rgb_text
                    );
                    return Err(NoodlesError::ConfigColorRgbInvalid);
                }
                let mut acc: u16 = 0;
                for &b in bytes.iter() {
                    let digit: u16 = match char::from(b)
                        .to_digit(10)
                        .and_then(|v| u16::try_from(v).ok())
                    {
                        Some(d) => d,
                        None => return Err(NoodlesError::ConfigColorRgbInvalid),
                    };
                    acc = match acc.checked_mul(10).and_then(|s| s.checked_add(digit)) {
                        Some(next) if next <= u16::from(u8::MAX) => next,
                        _ => return Err(NoodlesError::ConfigColorRgbInvalid),
                    };
                }
                let slot: &mut u8 = match channels.get_mut(count) {
                    Some(s) => s,
                    None => return Err(NoodlesError::ConfigColorRgbInvalid),
                };
                *slot = u8::try_from(acc).map_err(|_| NoodlesError::ConfigColorRgbInvalid)?;
                count = match count.checked_add(1) {
                    Some(next) => next,
                    None => return Err(NoodlesError::ConfigColorRgbInvalid),
                };
            }

            if count != 3 {
                return Err(NoodlesError::ConfigColorRgbInvalid);
            }
            let [r, g, b] = channels;
            Ok(Self::from_rgb_channels(r, g, b))
        }

        pub fn recheck_rgb_color_integrity(&self) -> Result<(), NoodlesError> {
            let intact: bool = (self.red_channel == !self.red_channel_complement)
                && (self.green_channel == !self.green_channel_complement)
                && (self.blue_channel == !self.blue_channel_complement);
            #[cfg(all(debug_assertions, not(test)))]
            debug_assert!(
                intact,
                "NDL-{}: recheck_rgb_color_integrity failed",
                NoodlesError::InternalColorRgbIntegrityFailed.noodles_error_code()
            );
            if !intact {
                return Err(NoodlesError::InternalColorRgbIntegrityFailed);
            }
            Ok(())
        }

        pub fn read_rgb_channels(&self) -> Result<(u8, u8, u8), NoodlesError> {
            self.recheck_rgb_color_integrity()?;
            Ok((self.red_channel, self.green_channel, self.blue_channel))
        }
    }

    #[cfg_attr(any(test, debug_assertions), derive(Debug))]
    #[derive(Copy, Clone, PartialEq, Eq)]
    pub struct NoodlesTuiColorPalette {
        info_bar_fg_rgb: NoodlesRgbColor,
        info_bar_bg_rgb: NoodlesRgbColor,
        lane_text_settled_rgb: NoodlesRgbColor,
        input_bar_fg_rgb: NoodlesRgbColor,
    }

    impl NoodlesTuiColorPalette {
        pub const fn default_noodles_tui_palette() -> NoodlesTuiColorPalette {
            NoodlesTuiColorPalette {
                info_bar_fg_rgb: NoodlesRgbColor::from_rgb_channels(
                    NOODLES_DEFAULT_TUI_INFO_RGB.0,
                    NOODLES_DEFAULT_TUI_INFO_RGB.1,
                    NOODLES_DEFAULT_TUI_INFO_RGB.2,
                ),
                info_bar_bg_rgb: NoodlesRgbColor::from_rgb_channels(
                    NOODLES_DEFAULT_TUI_INFO_BG_RGB.0,
                    NOODLES_DEFAULT_TUI_INFO_BG_RGB.1,
                    NOODLES_DEFAULT_TUI_INFO_BG_RGB.2,
                ),
                lane_text_settled_rgb: NoodlesRgbColor::from_rgb_channels(
                    NOODLES_DEFAULT_TUI_TEXT_RGB.0,
                    NOODLES_DEFAULT_TUI_TEXT_RGB.1,
                    NOODLES_DEFAULT_TUI_TEXT_RGB.2,
                ),
                input_bar_fg_rgb: NoodlesRgbColor::from_rgb_channels(
                    NOODLES_DEFAULT_TUI_INPUT_RGB.0,
                    NOODLES_DEFAULT_TUI_INPUT_RGB.1,
                    NOODLES_DEFAULT_TUI_INPUT_RGB.2,
                ),
            }
        }

        pub fn assemble_validated_tui_palette(
            info_bar_fg_rgb: NoodlesRgbColor,
            info_bar_bg_rgb: NoodlesRgbColor,
            lane_text_settled_rgb: NoodlesRgbColor,
            input_bar_fg_rgb: NoodlesRgbColor,
        ) -> Result<NoodlesTuiColorPalette, NoodlesError> {
            info_bar_fg_rgb.recheck_rgb_color_integrity()?;
            info_bar_bg_rgb.recheck_rgb_color_integrity()?;
            lane_text_settled_rgb.recheck_rgb_color_integrity()?;
            input_bar_fg_rgb.recheck_rgb_color_integrity()?;
            Ok(NoodlesTuiColorPalette {
                info_bar_fg_rgb,
                info_bar_bg_rgb,
                lane_text_settled_rgb,
                input_bar_fg_rgb,
            })
        }

        pub fn read_info_bar_fg_rgb(&self) -> Result<NoodlesRgbColor, NoodlesError> {
            self.info_bar_fg_rgb.recheck_rgb_color_integrity()?;
            Ok(self.info_bar_fg_rgb)
        }

        pub fn read_info_bar_bg_rgb(&self) -> Result<NoodlesRgbColor, NoodlesError> {
            self.info_bar_bg_rgb.recheck_rgb_color_integrity()?;
            Ok(self.info_bar_bg_rgb)
        }

        pub fn read_lane_text_settled_rgb(&self) -> Result<NoodlesRgbColor, NoodlesError> {
            self.lane_text_settled_rgb.recheck_rgb_color_integrity()?;
            Ok(self.lane_text_settled_rgb)
        }

        pub fn read_input_bar_fg_rgb(&self) -> Result<NoodlesRgbColor, NoodlesError> {
            self.input_bar_fg_rgb.recheck_rgb_color_integrity()?;
            Ok(self.input_bar_fg_rgb)
        }
    }

    #[cfg_attr(any(test, debug_assertions), derive(Debug))]
    #[derive(Clone, PartialEq, Eq)]
    pub struct NoodlesAbsolutePath {
        path_bytes: [u8; NOODLES_ABSOLUTE_PATH_MAX_BYTES],
        path_bytes_complement: [u8; NOODLES_ABSOLUTE_PATH_MAX_BYTES],
        path_len: usize,
        path_len_complement: usize,
    }

    fn absolute_path_bytes_have_forbidden_content(bytes: &[u8]) -> bool {
        if bytes.iter().any(|&b| b == 0x00 || b == b'\r' || b == b'\n') {
            return true;
        }
        for segment in bytes.split(|&b| b == b'/') {
            if segment == b".." {
                return true;
            }
        }
        false
    }

    impl NoodlesAbsolutePath {
        pub fn parse_absolute_path_text(
            path_text: &str,
        ) -> Result<NoodlesAbsolutePath, NoodlesError> {
            let bytes: &[u8] = path_text.as_bytes();
            if bytes.len() > NOODLES_ABSOLUTE_PATH_MAX_BYTES {
                return Err(NoodlesError::ConfigPathTooLong);
            }
            if bytes.first() != Some(&b'/') {
                return Err(NoodlesError::ConfigPathNotAbsolute);
            }
            if absolute_path_bytes_have_forbidden_content(bytes) {
                return Err(NoodlesError::ConfigPathInvalidComponent);
            }
            let mut path_bytes = [0u8; NOODLES_ABSOLUTE_PATH_MAX_BYTES];
            for (dst, &src) in path_bytes.iter_mut().zip(bytes.iter()) {
                *dst = src;
            }
            let mut path_bytes_complement = [0u8; NOODLES_ABSOLUTE_PATH_MAX_BYTES];
            for (cmp_slot, &b) in path_bytes_complement.iter_mut().zip(path_bytes.iter()) {
                *cmp_slot = !b;
            }
            let path_len: usize = bytes.len();
            Ok(NoodlesAbsolutePath {
                path_bytes,
                path_bytes_complement,
                path_len,
                path_len_complement: !path_len,
            })
        }

        pub fn recheck_absolute_path_integrity(&self) -> Result<(), NoodlesError> {
            let len_ok: bool = (self.path_len == !self.path_len_complement)
                && (1..=NOODLES_ABSOLUTE_PATH_MAX_BYTES).contains(&self.path_len);
            let cmp_ok: bool = self
                .path_bytes
                .iter()
                .zip(self.path_bytes_complement.iter())
                .all(|(&b, &c)| b == !c);
            let slash_ok: bool = self.path_bytes.first() == Some(&b'/');
            let tail_ok: bool = self.path_bytes.iter().skip(self.path_len).all(|&b| b == 0);
            let content_ok: bool = match self.path_bytes.get(..self.path_len) {
                Some(active) => !absolute_path_bytes_have_forbidden_content(active),
                None => false,
            };
            let intact: bool = len_ok && cmp_ok && slash_ok && tail_ok && content_ok;
            #[cfg(all(debug_assertions, not(test)))]
            debug_assert!(
                intact,
                "NDL-{}: recheck_absolute_path_integrity failed",
                NoodlesError::InternalAbsolutePathIntegrityFailed.noodles_error_code()
            );
            if !intact {
                return Err(NoodlesError::InternalAbsolutePathIntegrityFailed);
            }
            Ok(())
        }

        pub fn read_absolute_path_str(&self) -> Result<&str, NoodlesError> {
            self.recheck_absolute_path_integrity()?;
            let slice: &[u8] = match self.path_bytes.get(..self.path_len) {
                Some(s) => s,
                None => return Err(NoodlesError::InternalAbsolutePathIntegrityFailed),
            };
            std::str::from_utf8(slice)
                .map_err(|_| NoodlesError::InternalAbsolutePathIntegrityFailed)
        }
    }

    #[cfg_attr(any(test, debug_assertions), derive(Debug))]
    #[derive(Copy, Clone, PartialEq, Eq)]
    pub struct NoodlesPadLineIndex {
        pad_index_bytes: [u8; 4],
        pad_index_bytes_complement: [u8; 4],
    }

    impl NoodlesPadLineIndex {
        pub fn from_pad_index_bytes(index_bytes: [u8; 4]) -> NoodlesPadLineIndex {
            NoodlesPadLineIndex {
                pad_index_bytes: index_bytes,
                pad_index_bytes_complement: [
                    !index_bytes[0],
                    !index_bytes[1],
                    !index_bytes[2],
                    !index_bytes[3],
                ],
            }
        }

        pub fn from_pad_index_u32(sequence_number: u32) -> NoodlesPadLineIndex {
            Self::from_pad_index_bytes(sequence_number.to_be_bytes())
        }

        pub fn recheck_pad_index_integrity(&self) -> Result<(), NoodlesError> {
            let intact: bool = self
                .pad_index_bytes
                .iter()
                .zip(self.pad_index_bytes_complement.iter())
                .all(|(&b, &c)| b == !c);
            #[cfg(all(debug_assertions, not(test)))]
            debug_assert!(
                intact,
                "NDL-{}: recheck_pad_index_integrity failed",
                NoodlesError::InternalPadIndexIntegrityFailed.noodles_error_code()
            );
            if !intact {
                return Err(NoodlesError::InternalPadIndexIntegrityFailed);
            }
            Ok(())
        }

        pub fn read_pad_index_bytes(&self) -> Result<[u8; 4], NoodlesError> {
            self.recheck_pad_index_integrity()?;
            Ok(self.pad_index_bytes)
        }

        pub fn read_pad_index_u32(&self) -> Result<u32, NoodlesError> {
            let bytes: [u8; 4] = self.read_pad_index_bytes()?;
            Ok(u32::from_be_bytes(bytes))
        }

        pub fn read_pad_index_low6(&self) -> Result<u8, NoodlesError> {
            let bytes: [u8; 4] = self.read_pad_index_bytes()?;
            Ok(bytes[3] & NOODLES_INDEX_LOW6_MASK)
        }
    }

    #[cfg_attr(any(test, debug_assertions), derive(Debug))]
    #[derive(Copy, Clone, PartialEq, Eq)]
    pub struct NoodlesPadSizeSpec {
        total_lines_u64: u64,
        total_lines_u64_complement: u64,
    }

    impl NoodlesPadSizeSpec {
        pub fn assemble_pad_size_from_hierarchy_counts(
            nest0_count: u64,
            pad_count: u64,
            page_count: u64,
        ) -> Result<NoodlesPadSizeSpec, NoodlesError> {
            let nest0_lines: u64 = nest0_count
                .checked_mul(NOODLES_PAD_LINES_PER_NEST0)
                .ok_or(NoodlesError::PadSizeExceedsSetupLimit)?;
            let pad_lines: u64 = pad_count
                .checked_mul(NOODLES_PAD_LINES_PER_PAD)
                .ok_or(NoodlesError::PadSizeExceedsSetupLimit)?;
            let page_lines: u64 = page_count
                .checked_mul(NOODLES_PAD_LINES_PER_PAGE)
                .ok_or(NoodlesError::PadSizeExceedsSetupLimit)?;
            let total_lines_u64: u64 = nest0_lines
                .checked_add(pad_lines)
                .and_then(|s| s.checked_add(page_lines))
                .ok_or(NoodlesError::PadSizeExceedsSetupLimit)?;

            if total_lines_u64 == 0 {
                return Err(NoodlesError::PadSizeSpecInvalid);
            }
            if total_lines_u64 > NOODLES_SETUP_MAX_LINES_PER_PEER {
                return Err(NoodlesError::PadSizeExceedsSetupLimit);
            }
            Ok(NoodlesPadSizeSpec {
                total_lines_u64,
                total_lines_u64_complement: !total_lines_u64,
            })
        }

        pub fn recheck_pad_size_spec_integrity(&self) -> Result<(), NoodlesError> {
            let multiple_of_page: bool =
                self.total_lines_u64.checked_rem(NOODLES_PAD_LINES_PER_PAGE) == Some(0);
            let intact: bool = (self.total_lines_u64 == !self.total_lines_u64_complement)
                && multiple_of_page
                && (NOODLES_PAD_LINES_PER_PAGE..=NOODLES_SETUP_MAX_LINES_PER_PEER)
                    .contains(&self.total_lines_u64);
            #[cfg(all(debug_assertions, not(test)))]
            debug_assert!(
                intact,
                "NDL-{}: recheck_pad_size_spec_integrity failed",
                NoodlesError::InternalPadSizeSpecIntegrityFailed.noodles_error_code()
            );
            if !intact {
                return Err(NoodlesError::InternalPadSizeSpecIntegrityFailed);
            }
            Ok(())
        }

        pub fn read_pad_size_total_lines(&self) -> Result<u64, NoodlesError> {
            self.recheck_pad_size_spec_integrity()?;
            Ok(self.total_lines_u64)
        }

        pub fn read_pad_size_total_pages(&self) -> Result<u64, NoodlesError> {
            self.recheck_pad_size_spec_integrity()?;
            self.total_lines_u64
                .checked_div(NOODLES_PAD_LINES_PER_PAGE)
                .ok_or(NoodlesError::InternalPadSizeSpecIntegrityFailed)
        }

        pub fn read_pad_size_last_inclusive_index(
            &self,
        ) -> Result<NoodlesPadLineIndex, NoodlesError> {
            self.recheck_pad_size_spec_integrity()?;
            let last_u64: u64 = self
                .total_lines_u64
                .checked_sub(1)
                .ok_or(NoodlesError::InternalPadSizeSpecIntegrityFailed)?;
            let last_u32: u32 = u32::try_from(last_u64)
                .map_err(|_| NoodlesError::InternalPadSizeSpecIntegrityFailed)?;
            Ok(NoodlesPadLineIndex::from_pad_index_u32(last_u32))
        }

        pub fn read_pad_size_total_files_with_share_copy(&self) -> Result<u64, NoodlesError> {
            self.read_pad_size_total_pages()?
                .checked_mul(2)
                .ok_or(NoodlesError::InternalPadSizeSpecIntegrityFailed)
        }

        #[allow(dead_code)]
        pub fn read_pad_size_logical_bytes_single_copy(&self) -> Result<u64, NoodlesError> {
            self.recheck_pad_size_spec_integrity()?;
            let line_size_u64: u64 = u64::try_from(NOODLES_PAD_LINE_SIZE)
                .map_err(|_| NoodlesError::InternalPadSizeSpecIntegrityFailed)?;
            self.total_lines_u64
                .checked_mul(line_size_u64)
                .ok_or(NoodlesError::InternalPadSizeSpecIntegrityFailed)
        }

        #[allow(dead_code)]
        pub fn read_pad_size_logical_bytes_with_share_copy(&self) -> Result<u64, NoodlesError> {
            self.read_pad_size_logical_bytes_single_copy()?
                .checked_mul(2)
                .ok_or(NoodlesError::InternalPadSizeSpecIntegrityFailed)
        }

        pub fn read_pad_size_typical_disk_bytes_single_copy(&self) -> Result<u64, NoodlesError> {
            self.read_pad_size_total_pages()?
                .checked_mul(NOODLES_PAD_PAGE_FILE_MAX_BYTES)
                .ok_or(NoodlesError::InternalPadSizeSpecIntegrityFailed)
        }

        pub fn read_pad_size_typical_disk_bytes_with_share_copy(
            &self,
        ) -> Result<u64, NoodlesError> {
            self.read_pad_size_typical_disk_bytes_single_copy()?
                .checked_mul(2)
                .ok_or(NoodlesError::InternalPadSizeSpecIntegrityFailed)
        }
    }

    #[cfg_attr(any(test, debug_assertions), derive(Debug))]
    #[derive(Copy, Clone, PartialEq, Eq)]
    pub struct NoodlesIpAddress {
        ip_family_byte: u8,
        ip_family_byte_complement: u8,
        ip_octets: [u8; 16],
        ip_octets_complement: [u8; 16],
    }

    impl NoodlesIpAddress {
        pub fn parse_ipv4_dotted_quad_text(
            address_text: &str,
        ) -> Result<NoodlesIpAddress, NoodlesError> {
            let v4 = NoodlesIpv4Address::parse_ipv4_dotted_quad_text(address_text)?;
            let octets4: [u8; 4] = v4.read_ipv4_addr()?.octets();
            let mut ip_octets: [u8; 16] = [0u8; 16];
            for (dst, &src) in ip_octets.iter_mut().zip(octets4.iter()) {
                *dst = src;
            }
            let mut ip_octets_complement: [u8; 16] = [0u8; 16];
            for (cmp_slot, &b) in ip_octets_complement.iter_mut().zip(ip_octets.iter()) {
                *cmp_slot = !b;
            }
            Ok(NoodlesIpAddress {
                ip_family_byte: 4,
                ip_family_byte_complement: !4u8,
                ip_octets,
                ip_octets_complement,
            })
        }

        pub fn parse_ipv6_text(address_text: &str) -> Result<NoodlesIpAddress, NoodlesError> {
            let bytes: &[u8] = address_text.as_bytes();
            if bytes.is_empty() || bytes.len() > 45 {
                return Err(NoodlesError::ConfigIpv6InvalidFormat);
            }
            if !bytes
                .iter()
                .all(|&b| b.is_ascii_hexdigit() || b == b':' || b == b'.')
            {
                return Err(NoodlesError::ConfigIpv6InvalidFormat);
            }
            let parsed_v6: Ipv6Addr = address_text
                .parse::<Ipv6Addr>()
                .map_err(|_| NoodlesError::ConfigIpv6InvalidFormat)?;
            let ip_octets: [u8; 16] = parsed_v6.octets();
            let mut ip_octets_complement: [u8; 16] = [0u8; 16];
            for (cmp_slot, &b) in ip_octets_complement.iter_mut().zip(ip_octets.iter()) {
                *cmp_slot = !b;
            }
            Ok(NoodlesIpAddress {
                ip_family_byte: 6,
                ip_family_byte_complement: !6u8,
                ip_octets,
                ip_octets_complement,
            })
        }

        pub fn parse_ip_text_for_family(
            ip_family: NoodlesIpProtocolFamily,
            address_text: &str,
        ) -> Result<NoodlesIpAddress, NoodlesError> {
            match ip_family {
                NoodlesIpProtocolFamily::Ipv4 => Self::parse_ipv4_dotted_quad_text(address_text),
                NoodlesIpProtocolFamily::Ipv6 => Self::parse_ipv6_text(address_text),
            }
        }

        pub fn recheck_ip_address_integrity(&self) -> Result<(), NoodlesError> {
            let family_ok: bool = (self.ip_family_byte == !self.ip_family_byte_complement)
                && (self.ip_family_byte == 4 || self.ip_family_byte == 6);
            let octets_ok: bool = self
                .ip_octets
                .iter()
                .zip(self.ip_octets_complement.iter())
                .all(|(&b, &c)| b == !c);
            let v4_tail_ok: bool = if self.ip_family_byte == 4 {
                self.ip_octets.iter().skip(4).all(|&b| b == 0)
            } else {
                true
            };
            let intact: bool = family_ok && octets_ok && v4_tail_ok;
            #[cfg(all(debug_assertions, not(test)))]
            debug_assert!(
                intact,
                "NDL-{}: recheck_ip_address_integrity failed",
                NoodlesError::InternalIpAddressIntegrityFailed.noodles_error_code()
            );
            if !intact {
                return Err(NoodlesError::InternalIpAddressIntegrityFailed);
            }
            Ok(())
        }

        pub fn read_ip_protocol_family(&self) -> Result<NoodlesIpProtocolFamily, NoodlesError> {
            self.recheck_ip_address_integrity()?;
            match self.ip_family_byte {
                4 => Ok(NoodlesIpProtocolFamily::Ipv4),
                6 => Ok(NoodlesIpProtocolFamily::Ipv6),
                _ => Err(NoodlesError::InternalIpAddressIntegrityFailed),
            }
        }

        pub fn read_ip_addr(&self) -> Result<IpAddr, NoodlesError> {
            self.recheck_ip_address_integrity()?;
            match self.ip_family_byte {
                4 => {
                    let [b0, b1, b2, b3, ..] = self.ip_octets;
                    Ok(IpAddr::V4(Ipv4Addr::new(b0, b1, b2, b3)))
                }
                6 => Ok(IpAddr::V6(Ipv6Addr::from(self.ip_octets))),
                _ => Err(NoodlesError::InternalIpAddressIntegrityFailed),
            }
        }
    }

    #[cfg_attr(any(test, debug_assertions), derive(Debug))]
    #[derive(Copy, Clone, PartialEq, Eq)]
    pub struct NoodlesEndpoint {
        endpoint_ip: NoodlesIpAddress,
        endpoint_port: NoodlesUdpPort,
    }

    impl NoodlesEndpoint {
        pub fn assemble_validated_endpoint(
            endpoint_ip: NoodlesIpAddress,
            endpoint_port: NoodlesUdpPort,
        ) -> Result<NoodlesEndpoint, NoodlesError> {
            endpoint_ip.recheck_ip_address_integrity()?;
            endpoint_port.recheck_udp_port_integrity()?;
            Ok(NoodlesEndpoint {
                endpoint_ip,
                endpoint_port,
            })
        }

        pub fn read_endpoint_ip_family(&self) -> Result<NoodlesIpProtocolFamily, NoodlesError> {
            self.endpoint_ip.read_ip_protocol_family()
        }

        pub fn read_endpoint_socket_addr(&self) -> Result<SocketAddr, NoodlesError> {
            let ip: IpAddr = self.endpoint_ip.read_ip_addr()?;
            let port: u16 = self.endpoint_port.read_udp_port_u16()?;
            Ok(SocketAddr::new(ip, port))
        }
    }

    #[cfg_attr(any(test, debug_assertions), derive(Debug))]
    #[derive(Clone, PartialEq, Eq)]
    pub struct NoodlesPeerConfigRecord {
        peer_name: NoodlesIdentityName,
        peer_display_name: NoodlesDisplayName,
        peer_collaborator_id: NoodlesCollaboratorId,
        peer_endpoint: NoodlesEndpoint,
        peer_send_pad_root: NoodlesAbsolutePath,
        peer_receive_pad_root: NoodlesAbsolutePath,
    }

    impl NoodlesPeerConfigRecord {
        pub fn assemble_validated_peer_record(
            peer_name: NoodlesIdentityName,
            peer_display_name: NoodlesDisplayName,
            peer_collaborator_id: NoodlesCollaboratorId,
            peer_endpoint: NoodlesEndpoint,
            peer_send_pad_root: NoodlesAbsolutePath,
            peer_receive_pad_root: NoodlesAbsolutePath,
        ) -> Result<NoodlesPeerConfigRecord, NoodlesError> {
            peer_name.recheck_identity_name_integrity()?;
            peer_display_name.recheck_display_name_integrity()?;
            peer_collaborator_id.recheck_collaborator_id_integrity()?;
            let peer_addr = peer_endpoint.read_endpoint_socket_addr()?;
            if peer_addr.ip().is_unspecified() {
                return Err(NoodlesError::ConfigPeerIpCannotBeUnspecified);
            }
            if peer_send_pad_root.read_absolute_path_str()?
                == peer_receive_pad_root.read_absolute_path_str()?
            {
                return Err(NoodlesError::ConfigTxAndRxPadPathsIdentical);
            }
            Ok(NoodlesPeerConfigRecord {
                peer_name,
                peer_display_name,
                peer_collaborator_id,
                peer_endpoint,
                peer_send_pad_root,
                peer_receive_pad_root,
            })
        }

        pub fn borrow_peer_name(&self) -> &NoodlesIdentityName {
            &self.peer_name
        }

        pub fn borrow_peer_display_name(&self) -> &NoodlesDisplayName {
            &self.peer_display_name
        }

        pub fn read_peer_collaborator_id(&self) -> Result<NoodlesCollaboratorId, NoodlesError> {
            self.peer_collaborator_id
                .recheck_collaborator_id_integrity()?;
            Ok(self.peer_collaborator_id)
        }

        pub fn borrow_peer_endpoint(&self) -> &NoodlesEndpoint {
            &self.peer_endpoint
        }

        pub fn borrow_peer_tx_pad_root(&self) -> &NoodlesAbsolutePath {
            &self.peer_send_pad_root
        }

        pub fn borrow_peer_rx_pad_root(&self) -> &NoodlesAbsolutePath {
            &self.peer_receive_pad_root
        }
    }

    #[cfg_attr(any(test, debug_assertions), derive(Debug))]
    #[derive(Clone)]
    pub struct NoodlesPeerRoster {
        peer_slots: [Option<NoodlesPeerConfigRecord>; NOODLES_MAX_PEERS],
        peer_count: usize,
        peer_count_complement: usize,
    }

    impl NoodlesPeerRoster {
        pub fn create_empty_noodles_peer_roster() -> NoodlesPeerRoster {
            NoodlesPeerRoster {
                peer_slots: [const { None }; NOODLES_MAX_PEERS],
                peer_count: 0,
                peer_count_complement: !0usize,
            }
        }

        pub fn recheck_peer_roster_integrity(&self) -> Result<(), NoodlesError> {
            let count_ok: bool = (self.peer_count == !self.peer_count_complement)
                && self.peer_count <= NOODLES_MAX_PEERS;
            let slots_ok: bool = self
                .peer_slots
                .iter()
                .enumerate()
                .all(|(idx, slot)| (idx < self.peer_count) == slot.is_some());
            let intact: bool = count_ok && slots_ok;
            #[cfg(all(debug_assertions, not(test)))]
            debug_assert!(
                intact,
                "NDL-{}: recheck_peer_roster_integrity failed",
                NoodlesError::InternalPeerRosterIntegrityFailed.noodles_error_code()
            );
            if !intact {
                return Err(NoodlesError::InternalPeerRosterIntegrityFailed);
            }
            Ok(())
        }

        pub fn append_noodles_peer_record(
            &mut self,
            new_peer: NoodlesPeerConfigRecord,
        ) -> Result<(), NoodlesError> {
            self.recheck_peer_roster_integrity()?;
            let new_id: u8 = new_peer
                .read_peer_collaborator_id()?
                .read_collaborator_id_u8()?;
            for existing in self.peer_slots.iter().flatten() {
                if existing
                    .read_peer_collaborator_id()?
                    .read_collaborator_id_u8()?
                    == new_id
                {
                    return Err(NoodlesError::ConfigDuplicateCollaboratorId);
                }
            }
            let next_count: usize = self
                .peer_count
                .checked_add(1)
                .ok_or(NoodlesError::InternalPeerRosterFull)?;
            let target_slot: &mut Option<NoodlesPeerConfigRecord> = self
                .peer_slots
                .get_mut(self.peer_count)
                .ok_or(NoodlesError::InternalPeerRosterFull)?;
            *target_slot = Some(new_peer);
            self.peer_count = next_count;
            self.peer_count_complement = !next_count;
            Ok(())
        }

        pub fn read_noodles_peer_count(&self) -> Result<usize, NoodlesError> {
            self.recheck_peer_roster_integrity()?;
            Ok(self.peer_count)
        }

        pub fn borrow_peer_record_at_slot(
            &self,
            slot_index: usize,
        ) -> Result<&NoodlesPeerConfigRecord, NoodlesError> {
            self.recheck_peer_roster_integrity()?;
            self.peer_slots
                .get(slot_index)
                .and_then(|s| s.as_ref())
                .ok_or(NoodlesError::SessionPeerSlotNotFound)
        }

        pub fn find_peer_slot_by_collaborator_id(
            &self,
            sender_id: NoodlesCollaboratorId,
        ) -> Result<usize, NoodlesError> {
            self.recheck_peer_roster_integrity()?;
            let target_u8: u8 = sender_id.read_collaborator_id_u8()?;
            for (slot_index, slot) in self.peer_slots.iter().enumerate() {
                if let Some(peer) = slot
                    && peer
                        .read_peer_collaborator_id()?
                        .read_collaborator_id_u8()?
                        == target_u8
                {
                    return Ok(slot_index);
                }
            }
            Err(NoodlesError::PacketUnknownSenderId)
        }
    }

    #[cfg_attr(any(test, debug_assertions), derive(Debug))]
    #[derive(Clone)]
    pub struct NoodlesAppConfig {
        local_self_name: NoodlesIdentityName,
        local_self_display_name: NoodlesDisplayName,
        local_self_id: NoodlesCollaboratorId,
        local_self_endpoint: NoodlesEndpoint,
        tui_color_palette: NoodlesTuiColorPalette,
        remote_peer_roster: NoodlesPeerRoster,
    }

    impl NoodlesAppConfig {
        pub fn assemble_validated_app_config(
            local_self_name: NoodlesIdentityName,
            local_self_display_name: NoodlesDisplayName,
            local_self_id: NoodlesCollaboratorId,
            local_self_endpoint: NoodlesEndpoint,
            tui_color_palette: NoodlesTuiColorPalette,
            remote_peer_roster: NoodlesPeerRoster,
        ) -> Result<NoodlesAppConfig, NoodlesError> {
            local_self_name.recheck_identity_name_integrity()?;
            local_self_display_name.recheck_display_name_integrity()?;
            let _info_rgb = tui_color_palette.read_info_bar_fg_rgb()?;
            let _info_bg_rgb = tui_color_palette.read_info_bar_bg_rgb()?;
            let _text_rgb = tui_color_palette.read_lane_text_settled_rgb()?;
            let _input_rgb = tui_color_palette.read_input_bar_fg_rgb()?;
            let self_id_u8: u8 = local_self_id.read_collaborator_id_u8()?;
            let _addr = local_self_endpoint.read_endpoint_socket_addr()?;
            let local_family = local_self_endpoint.read_endpoint_ip_family()?;
            let peer_count: usize = remote_peer_roster.read_noodles_peer_count()?;
            if peer_count == 0 {
                return Err(NoodlesError::ConfigPeerCountInvalid);
            }
            for slot_index in 0..peer_count {
                let peer = remote_peer_roster.borrow_peer_record_at_slot(slot_index)?;
                if peer
                    .read_peer_collaborator_id()?
                    .read_collaborator_id_u8()?
                    == self_id_u8
                {
                    return Err(NoodlesError::ConfigDuplicateCollaboratorId);
                }
                if peer.borrow_peer_endpoint().read_endpoint_ip_family()? != local_family {
                    return Err(NoodlesError::ConfigMixedIpFamiliesNotAllowed);
                }
            }
            Ok(NoodlesAppConfig {
                local_self_name,
                local_self_display_name,
                local_self_id,
                local_self_endpoint,
                tui_color_palette,
                remote_peer_roster,
            })
        }

        pub fn borrow_local_self_name(&self) -> &NoodlesIdentityName {
            &self.local_self_name
        }

        pub fn borrow_local_self_display_name(&self) -> &NoodlesDisplayName {
            &self.local_self_display_name
        }

        pub fn read_local_self_id(&self) -> Result<NoodlesCollaboratorId, NoodlesError> {
            self.local_self_id.recheck_collaborator_id_integrity()?;
            Ok(self.local_self_id)
        }

        pub fn borrow_local_self_endpoint(&self) -> &NoodlesEndpoint {
            &self.local_self_endpoint
        }

        pub fn read_local_ip_protocol_family(
            &self,
        ) -> Result<NoodlesIpProtocolFamily, NoodlesError> {
            self.local_self_endpoint.read_endpoint_ip_family()
        }

        pub fn read_tui_color_palette(&self) -> Result<NoodlesTuiColorPalette, NoodlesError> {
            let info_c = self.tui_color_palette.read_info_bar_fg_rgb()?;
            let info_bg_c = self.tui_color_palette.read_info_bar_bg_rgb()?;
            let text_c = self.tui_color_palette.read_lane_text_settled_rgb()?;
            let input_c = self.tui_color_palette.read_input_bar_fg_rgb()?;
            NoodlesTuiColorPalette::assemble_validated_tui_palette(
                info_c, info_bg_c, text_c, input_c,
            )
        }

        pub fn borrow_remote_peer_roster(&self) -> &NoodlesPeerRoster {
            &self.remote_peer_roster
        }
    }

    #[cfg(test)]
    #[allow(clippy::unwrap_used, clippy::indexing_slicing)]
    mod noodles_validated_types_corruption_tests {
        use super::*;

        #[test]
        fn ndl_read_terminal_dimensions_catches_bitflip_with_code_415() {
            let mut corrupt = NoodlesTerminalDimensions::default_terminal_dimensions();
            corrupt.term_cols ^= 0x01;
            let err = corrupt.read_terminal_cols_rows().unwrap_err();
            assert_eq!(err, NoodlesError::InternalTermDimensionsIntegrityFailed);
            assert_eq!(err.noodles_error_code(), 415);

            let out_of_range =
                NoodlesTerminalDimensions::assemble_strict_terminal_dimensions(10, 10).unwrap_err();
            assert_eq!(out_of_range, NoodlesError::TtyDimensionsOutOfRange);
            assert_eq!(out_of_range.noodles_error_code(), 307);
        }

        #[test]
        fn ndl_read_collaborator_id_u8_catches_corrupt_complement_with_code_405() {
            let corrupt = NoodlesCollaboratorId {
                collaborator_id_byte: 3,
                collaborator_id_complement: 0,
            };
            let err = corrupt.read_collaborator_id_u8().unwrap_err();
            assert_eq!(err, NoodlesError::InternalCollaboratorIdIntegrityFailed);
            assert_eq!(err.noodles_error_code(), 405);
        }

        #[test]
        fn ndl_read_udp_port_u16_catches_zero_port_with_code_401() {
            let corrupt = NoodlesUdpPort {
                udp_port_value: 0,
                udp_port_complement: !0u16,
            };
            let err = corrupt.read_udp_port_u16().unwrap_err();
            assert_eq!(err, NoodlesError::InternalPortIntegrityFailed);
            assert_eq!(err.noodles_error_code(), 401);
        }

        #[test]
        fn ndl_read_ip_addr_catches_ipv6_bitflip_with_code_411() {
            let mut corrupt = NoodlesIpAddress::parse_ipv6_text("2001:db8::1").unwrap();
            corrupt.ip_octets[15] ^= 0x01;
            let err = corrupt.read_ip_addr().unwrap_err();
            assert_eq!(err, NoodlesError::InternalIpAddressIntegrityFailed);
            assert_eq!(err.noodles_error_code(), 411);
        }

        #[test]
        fn ndl_read_pad_size_spec_catches_corrupt_complement_with_code_414() {
            let mut corrupt =
                NoodlesPadSizeSpec::assemble_pad_size_from_hierarchy_counts(0, 0, 1).unwrap();
            corrupt.total_lines_u64 ^= 0x01;
            let err = corrupt.read_pad_size_total_lines().unwrap_err();
            assert_eq!(err, NoodlesError::InternalPadSizeSpecIntegrityFailed);
            assert_eq!(err.noodles_error_code(), 414);
        }
    }

    #[test]
    fn ndl_read_ipv4_addr_catches_bitflip_with_code_402() {
        let valid = NoodlesIpv4Address::parse_ipv4_dotted_quad_text("127.0.0.1").unwrap();
        let corrupt = NoodlesIpv4Address {
            ipv4_bits_be: valid.ipv4_bits_be ^ 0x0000_0001,
            ipv4_bits_be_complement: valid.ipv4_bits_be_complement,
        };
        let err = corrupt.read_ipv4_addr().unwrap_err();
        assert_eq!(err, NoodlesError::InternalIpv4IntegrityFailed);
        assert_eq!(err.noodles_error_code(), 402);
    }

    #[test]
    fn ndl_read_identity_name_str_catches_corrupt_complement_with_code_403() {
        let mut corrupt = NoodlesIdentityName::parse_identity_name_text("alice").unwrap();
        corrupt.name_bytes[0] ^= 0x01;
        let err = corrupt.read_identity_name_str().unwrap_err();
        assert_eq!(err, NoodlesError::InternalIdentityNameIntegrityFailed);
        assert_eq!(err.noodles_error_code(), 403);
    }

    #[test]
    fn ndl_read_absolute_path_str_catches_corrupt_complement_with_code_404() {
        let mut corrupt =
            NoodlesAbsolutePath::parse_absolute_path_text("/tmp/simple_noodles").unwrap();
        corrupt.path_len = 2;
        let err = corrupt.read_absolute_path_str().unwrap_err();
        assert_eq!(err, NoodlesError::InternalAbsolutePathIntegrityFailed);
        assert_eq!(err.noodles_error_code(), 404);
    }

    #[test]
    fn ndl_read_pad_index_bytes_catches_bitflip_with_code_406() {
        let mut corrupt = NoodlesPadLineIndex::from_pad_index_bytes([0, 0, 1, 2]);
        corrupt.pad_index_bytes[3] ^= 0x04;
        let err = corrupt.read_pad_index_bytes().unwrap_err();
        assert_eq!(err, NoodlesError::InternalPadIndexIntegrityFailed);
        assert_eq!(err.noodles_error_code(), 406);
    }

    #[test]
    fn ndl_read_peer_roster_catches_corrupt_count_with_code_407() {
        let mut corrupt = NoodlesPeerRoster::create_empty_noodles_peer_roster();
        corrupt.peer_count = 3;
        let err = corrupt.read_noodles_peer_count().unwrap_err();
        assert_eq!(err, NoodlesError::InternalPeerRosterIntegrityFailed);
        assert_eq!(err.noodles_error_code(), 407);
    }

    #[test]
    fn ndl_read_display_name_and_rgb_catch_corrupt_complements_with_codes_412_413() {
        let mut corrupt_disp = NoodlesDisplayName::parse_display_name_text("麺").unwrap();
        corrupt_disp.display_bytes[0] ^= 0x01;
        let err_disp = corrupt_disp.read_display_name_str().unwrap_err();
        assert_eq!(err_disp, NoodlesError::InternalDisplayNameIntegrityFailed);
        assert_eq!(err_disp.noodles_error_code(), 412);

        let mut corrupt_rgb = NoodlesRgbColor::from_rgb_channels(68, 183, 81);
        corrupt_rgb.green_channel ^= 0x01;
        let err_rgb = corrupt_rgb.read_rgb_channels().unwrap_err();
        assert_eq!(err_rgb, NoodlesError::InternalColorRgbIntegrityFailed);
        assert_eq!(err_rgb.noodles_error_code(), 413);
    }
}

pub use noodles_validated_types::{
    NoodlesAbsolutePath, NoodlesAppConfig, NoodlesCollaboratorId, NoodlesDisplayName,
    NoodlesEndpoint, NoodlesIdentityName, NoodlesIpAddress, NoodlesIpProtocolFamily,
    NoodlesPadLineIndex, NoodlesPadSizeSpec, NoodlesPeerConfigRecord, NoodlesPeerRoster,
    NoodlesRgbColor, NoodlesTerminalDimensions, NoodlesTuiColorPalette, NoodlesUdpPort,
};

// =============================================================================
// PART 4: ZERO-HEAP SINGLE-FIELD TOML SCANNER & CONFIG LOADER
// =============================================================================

fn append_stack_bytes_checked(
    destination_buffer: &mut [u8],
    write_cursor: usize,
    source_bytes: &[u8],
    overflow_error: NoodlesError,
) -> Result<usize, NoodlesError> {
    let end_cursor: usize = write_cursor
        .checked_add(source_bytes.len())
        .ok_or(overflow_error)?;
    let window: &mut [u8] = destination_buffer
        .get_mut(write_cursor..end_cursor)
        .ok_or(overflow_error)?;
    for (dst, &src) in window.iter_mut().zip(source_bytes.iter()) {
        *dst = src;
    }
    Ok(end_cursor)
}

mod noodles_toml_scanner {
    use super::{
        NOODLES_TOML_MAX_BYTES_SCANNED, NOODLES_TOML_MAX_LOOP_ITERATIONS,
        NOODLES_TOML_READ_CHUNK_BYTES, NoodlesAbsolutePath, NoodlesError,
    };
    use std::fs::File;
    use std::io::{ErrorKind, Read};

    #[derive(Copy, Clone, PartialEq, Eq)]
    enum NoodlesTomlScanState {
        AtLineStart,
        MatchingKey { matched_count: usize },
        AwaitingEquals,
        AwaitingValueStart,
        CopyingUnquotedValue,
        CopyingQuotedValue,
        AfterValue,
        SkippingToEndOfLine,
    }

    pub struct ScannedTomlFieldValue<const BUF_LEN: usize> {
        value_bytes: [u8; BUF_LEN],
        value_len: usize,
    }

    impl<const BUF_LEN: usize> ScannedTomlFieldValue<BUF_LEN> {
        pub fn read_scanned_toml_str(&self) -> Result<&str, NoodlesError> {
            let len_ok: bool = self.value_len <= BUF_LEN;
            let tail_ok: bool = self
                .value_bytes
                .iter()
                .skip(self.value_len)
                .all(|&b| b == 0);
            if !len_ok || !tail_ok {
                return Err(NoodlesError::TomlScannedValueCorrupt);
            }
            let slice: &[u8] = self
                .value_bytes
                .get(..self.value_len)
                .ok_or(NoodlesError::TomlScannedValueCorrupt)?;
            std::str::from_utf8(slice).map_err(|_| NoodlesError::ConfigInvalidUtf8Value)
        }
    }

    /// Zero-heap, single-field-at-a-time streaming TOML scanner.
    /// Reads in 512-byte stack chunks and scans to End of File to catch duplicate keys (`NDL-143`).
    fn scan_toml_field_internal_no_heap<const BUF_LEN: usize>(
        config_path: &NoodlesAbsolutePath,
        target_key: &str,
        key_is_required: bool,
    ) -> Result<Option<ScannedTomlFieldValue<BUF_LEN>>, NoodlesError> {
        if BUF_LEN == 0 {
            return Err(NoodlesError::TomlOutputBufferZeroSized);
        }
        let key_bytes: &[u8] = target_key.as_bytes();
        if key_bytes.is_empty() {
            return Err(NoodlesError::TomlEmptyKey);
        }

        let path_str: &str = config_path.read_absolute_path_str()?;
        let mut file: File = match File::open(path_str) {
            Ok(f) => f,
            Err(_open_detail) => {
                #[cfg(debug_assertions)]
                eprintln!(
                    "NDL-{}: open config failed: {:?}",
                    NoodlesError::TomlFileOpenFailed.noodles_error_code(),
                    _open_detail.kind()
                );
                return Err(NoodlesError::TomlFileOpenFailed);
            }
        };

        let mut chunk_buf = [0u8; NOODLES_TOML_READ_CHUNK_BYTES];
        let mut out_buf = [0u8; BUF_LEN];
        let mut out_len: usize = 0;
        let mut found_first: bool = false;
        let mut state = NoodlesTomlScanState::AtLineStart;
        let mut total_bytes_scanned: u64 = 0;

        for _read_iter in 0..NOODLES_TOML_MAX_LOOP_ITERATIONS {
            let bytes_read: usize = match file.read(&mut chunk_buf) {
                Ok(n) => n,
                Err(io_err) if io_err.kind() == ErrorKind::Interrupted => continue,
                Err(_) => return Err(NoodlesError::TomlFileReadFailed),
            };

            if bytes_read == 0 {
                return match state {
                    NoodlesTomlScanState::CopyingQuotedValue => {
                        Err(NoodlesError::TomlValueUnterminatedAtEof)
                    }
                    NoodlesTomlScanState::CopyingUnquotedValue
                    | NoodlesTomlScanState::AfterValue
                    | NoodlesTomlScanState::AwaitingValueStart => Ok(Some(ScannedTomlFieldValue {
                        value_bytes: out_buf,
                        value_len: out_len,
                    })),
                    NoodlesTomlScanState::AtLineStart
                    | NoodlesTomlScanState::MatchingKey { .. }
                    | NoodlesTomlScanState::AwaitingEquals
                    | NoodlesTomlScanState::SkippingToEndOfLine => {
                        if found_first {
                            Ok(Some(ScannedTomlFieldValue {
                                value_bytes: out_buf,
                                value_len: out_len,
                            }))
                        } else if key_is_required {
                            #[cfg(debug_assertions)]
                            eprintln!(
                                "NDL-{}: required key {:?} not found",
                                NoodlesError::TomlFieldNotFound.noodles_error_code(),
                                target_key
                            );
                            Err(NoodlesError::TomlFieldNotFound)
                        } else {
                            Ok(None)
                        }
                    }
                };
            }

            let read_u64: u64 =
                u64::try_from(bytes_read).map_err(|_| NoodlesError::TomlSafetyBudgetExhausted)?;
            total_bytes_scanned = match total_bytes_scanned.checked_add(read_u64) {
                Some(total) if total <= NOODLES_TOML_MAX_BYTES_SCANNED => total,
                _ => return Err(NoodlesError::TomlSafetyBudgetExhausted),
            };

            let chunk_slice: &[u8] = chunk_buf
                .get(..bytes_read)
                .ok_or(NoodlesError::TomlReadCountExceedsChunk)?;

            for &byte in chunk_slice.iter() {
                let mut store_byte: bool = false;
                match state {
                    NoodlesTomlScanState::AtLineStart => match byte {
                        b' ' | b'\t' | b'\r' | b'\n' => {}
                        b'#' => state = NoodlesTomlScanState::SkippingToEndOfLine,
                        first => {
                            if key_bytes.first() == Some(&first) {
                                state = if key_bytes.len() == 1 {
                                    NoodlesTomlScanState::AwaitingEquals
                                } else {
                                    NoodlesTomlScanState::MatchingKey { matched_count: 1 }
                                };
                            } else {
                                state = NoodlesTomlScanState::SkippingToEndOfLine;
                            }
                        }
                    },
                    NoodlesTomlScanState::MatchingKey { matched_count } => {
                        match key_bytes.get(matched_count) {
                            Some(&expected) if byte == expected => {
                                let next_matched: usize = matched_count
                                    .checked_add(1)
                                    .ok_or(NoodlesError::TomlScannerCounterOverflow)?;
                                state = if next_matched == key_bytes.len() {
                                    NoodlesTomlScanState::AwaitingEquals
                                } else {
                                    NoodlesTomlScanState::MatchingKey {
                                        matched_count: next_matched,
                                    }
                                };
                            }
                            _ => {
                                state = if byte == b'\n' {
                                    NoodlesTomlScanState::AtLineStart
                                } else {
                                    NoodlesTomlScanState::SkippingToEndOfLine
                                };
                            }
                        }
                    }
                    NoodlesTomlScanState::AwaitingEquals => match byte {
                        b' ' | b'\t' => {}
                        b'=' => {
                            if found_first {
                                return Err(NoodlesError::TomlDuplicateKeyDetected);
                            }
                            state = NoodlesTomlScanState::AwaitingValueStart;
                        }
                        b'\n' => state = NoodlesTomlScanState::AtLineStart,
                        _ => state = NoodlesTomlScanState::SkippingToEndOfLine,
                    },
                    NoodlesTomlScanState::AwaitingValueStart => match byte {
                        b' ' | b'\t' => {}
                        b'"' => state = NoodlesTomlScanState::CopyingQuotedValue,
                        b'\n' => {
                            found_first = true;
                            state = NoodlesTomlScanState::AtLineStart;
                        }
                        b'\r' | b'#' => {
                            found_first = true;
                            state = NoodlesTomlScanState::SkippingToEndOfLine;
                        }
                        _ => {
                            store_byte = true;
                            state = NoodlesTomlScanState::CopyingUnquotedValue;
                        }
                    },
                    NoodlesTomlScanState::CopyingUnquotedValue => match byte {
                        b'\n' => {
                            found_first = true;
                            state = NoodlesTomlScanState::AtLineStart;
                        }
                        b'\r' | b'#' => {
                            found_first = true;
                            state = NoodlesTomlScanState::SkippingToEndOfLine;
                        }
                        b' ' | b'\t' => state = NoodlesTomlScanState::AfterValue,
                        _ => store_byte = true,
                    },
                    NoodlesTomlScanState::CopyingQuotedValue => match byte {
                        b'"' => state = NoodlesTomlScanState::AfterValue,
                        b'\n' | b'\r' => {
                            return Err(NoodlesError::TomlQuotedValueContainsLineBreak);
                        }
                        _ => store_byte = true,
                    },
                    NoodlesTomlScanState::AfterValue => match byte {
                        b' ' | b'\t' => {}
                        b'\n' => {
                            found_first = true;
                            state = NoodlesTomlScanState::AtLineStart;
                        }
                        b'\r' | b'#' => {
                            found_first = true;
                            state = NoodlesTomlScanState::SkippingToEndOfLine;
                        }
                        _ => return Err(NoodlesError::TomlUnexpectedTextAfterValue),
                    },
                    NoodlesTomlScanState::SkippingToEndOfLine => {
                        if byte == b'\n' {
                            state = NoodlesTomlScanState::AtLineStart;
                        }
                    }
                }

                if store_byte {
                    let slot = out_buf
                        .get_mut(out_len)
                        .ok_or(NoodlesError::TomlValueExceedsOutputBuffer)?;
                    *slot = byte;
                    out_len = out_len
                        .checked_add(1)
                        .ok_or(NoodlesError::TomlValueExceedsOutputBuffer)?;
                }
            }
        }

        Err(NoodlesError::TomlSafetyBudgetExhausted)
    }

    pub fn scan_unique_toml_field_no_heap<const BUF_LEN: usize>(
        config_path: &NoodlesAbsolutePath,
        target_key: &str,
    ) -> Result<ScannedTomlFieldValue<BUF_LEN>, NoodlesError> {
        scan_toml_field_internal_no_heap(config_path, target_key, true)?
            .ok_or(NoodlesError::TomlFieldNotFound)
    }

    pub fn scan_optional_unique_toml_field_no_heap<const BUF_LEN: usize>(
        config_path: &NoodlesAbsolutePath,
        target_key: &str,
    ) -> Result<Option<ScannedTomlFieldValue<BUF_LEN>>, NoodlesError> {
        scan_toml_field_internal_no_heap(config_path, target_key, false)
    }
}

use noodles_toml_scanner::{
    ScannedTomlFieldValue, scan_optional_unique_toml_field_no_heap, scan_unique_toml_field_no_heap,
};

fn join_absolute_path_segments_no_heap(
    base_path_str: &str,
    segments: &[&str],
) -> Result<NoodlesAbsolutePath, NoodlesError> {
    let trimmed_base: &str = if base_path_str == "/" {
        "/"
    } else {
        base_path_str.trim_end_matches('/')
    };
    let base_bytes: &[u8] = trimmed_base.as_bytes();
    if base_bytes.first() != Some(&b'/') {
        return Err(NoodlesError::ConfigPathNotAbsolute);
    }

    let mut path_buf = [0u8; NOODLES_ABSOLUTE_PATH_MAX_BYTES];
    let mut cursor: usize = append_stack_bytes_checked(
        &mut path_buf,
        0,
        base_bytes,
        NoodlesError::ConfigPathTooLong,
    )?;

    for &segment in segments.iter() {
        if segment.is_empty() {
            continue;
        }
        let needs_slash: bool =
            cursor == 0 || path_buf.get(cursor.saturating_sub(1)) != Some(&b'/');
        if needs_slash {
            cursor = append_stack_bytes_checked(
                &mut path_buf,
                cursor,
                b"/",
                NoodlesError::ConfigPathTooLong,
            )?;
        }
        cursor = append_stack_bytes_checked(
            &mut path_buf,
            cursor,
            segment.as_bytes(),
            NoodlesError::ConfigPathTooLong,
        )?;
    }

    let joined_str: &str = path_buf
        .get(..cursor)
        .and_then(|s| std::str::from_utf8(s).ok())
        .ok_or(NoodlesError::ConfigInvalidUtf8Value)?;
    NoodlesAbsolutePath::parse_absolute_path_text(joined_str)
}

fn build_directional_pad_folder_name<'a>(
    sender_name: &str,
    receiver_name: &str,
    name_buf: &'a mut [u8; NOODLES_IDENTITY_NAME_MAX_BYTES * 2 + 8],
) -> Result<&'a str, NoodlesError> {
    let c = append_stack_bytes_checked(
        name_buf,
        0,
        sender_name.as_bytes(),
        NoodlesError::ConfigPathTooLong,
    )?;
    let c = append_stack_bytes_checked(name_buf, c, b"_to_", NoodlesError::ConfigPathTooLong)?;
    let c = append_stack_bytes_checked(
        name_buf,
        c,
        receiver_name.as_bytes(),
        NoodlesError::ConfigPathTooLong,
    )?;
    let c = append_stack_bytes_checked(name_buf, c, b"_pad", NoodlesError::ConfigPathTooLong)?;
    name_buf
        .get(..c)
        .and_then(|s| std::str::from_utf8(s).ok())
        .ok_or(NoodlesError::ConfigInvalidUtf8Value)
}

pub fn resolve_executable_parent_directory() -> Result<NoodlesAbsolutePath, NoodlesError> {
    let exe_path = std::env::current_exe().map_err(|_| NoodlesError::ConfigExePathFailed)?;
    let parent_str: &str = exe_path
        .parent()
        .and_then(|p| p.to_str())
        .ok_or(NoodlesError::ConfigExePathFailed)?;
    NoodlesAbsolutePath::parse_absolute_path_text(parent_str)
}

pub fn resolve_current_working_directory() -> Result<NoodlesAbsolutePath, NoodlesError> {
    let cwd_path = std::env::current_dir().map_err(|_| NoodlesError::ConfigExePathFailed)?;
    let cwd_str: &str = cwd_path.to_str().ok_or(NoodlesError::ConfigExePathFailed)?;
    NoodlesAbsolutePath::parse_absolute_path_text(cwd_str)
}

pub fn build_profile_config_toml_path(
    profile_dir: &NoodlesAbsolutePath,
) -> Result<NoodlesAbsolutePath, NoodlesError> {
    join_absolute_path_segments_no_heap(
        profile_dir.read_absolute_path_str()?,
        &[NOODLES_DEFAULT_CONFIG_FILE_NAME],
    )
}

pub fn build_canonical_send_pad_path(
    profile_dir: &NoodlesAbsolutePath,
    self_name: &NoodlesIdentityName,
    peer_name: &NoodlesIdentityName,
) -> Result<NoodlesAbsolutePath, NoodlesError> {
    let mut folder_buf = [0u8; NOODLES_IDENTITY_NAME_MAX_BYTES * 2 + 8];
    let folder = build_directional_pad_folder_name(
        self_name.read_identity_name_str()?,
        peer_name.read_identity_name_str()?,
        &mut folder_buf,
    )?;
    join_absolute_path_segments_no_heap(profile_dir.read_absolute_path_str()?, &[folder])
}

pub fn build_canonical_receive_pad_path(
    profile_dir: &NoodlesAbsolutePath,
    self_name: &NoodlesIdentityName,
    peer_name: &NoodlesIdentityName,
) -> Result<NoodlesAbsolutePath, NoodlesError> {
    let peer_str = peer_name.read_identity_name_str()?;
    let mut folder_buf = [0u8; NOODLES_IDENTITY_NAME_MAX_BYTES * 2 + 8];
    let folder = build_directional_pad_folder_name(
        peer_str,
        self_name.read_identity_name_str()?,
        &mut folder_buf,
    )?;
    join_absolute_path_segments_no_heap(
        profile_dir.read_absolute_path_str()?,
        &[NOODLES_REMOTE_COLLAB_DIR_NAME, peer_str, folder],
    )
}

pub fn build_canonical_share_pad_path(
    profile_dir: &NoodlesAbsolutePath,
    self_name: &NoodlesIdentityName,
    peer_name: &NoodlesIdentityName,
) -> Result<NoodlesAbsolutePath, NoodlesError> {
    let self_str = self_name.read_identity_name_str()?;
    let peer_str = peer_name.read_identity_name_str()?;
    let mut folder_buf = [0u8; NOODLES_IDENTITY_NAME_MAX_BYTES * 2 + 8];
    let folder = build_directional_pad_folder_name(self_str, peer_str, &mut folder_buf)?;
    join_absolute_path_segments_no_heap(
        profile_dir.read_absolute_path_str()?,
        &[
            NOODLES_SHARE_DIR_NAME,
            peer_str,
            NOODLES_REMOTE_COLLAB_DIR_NAME,
            self_str,
            folder,
        ],
    )
}

#[cfg_attr(any(test, debug_assertions), derive(Debug))]
#[derive(Copy, Clone, PartialEq, Eq)]
pub enum NoodlesProfileWalkAction {
    ContinueWalk,
    StopWalk,
}

#[cfg_attr(any(test, debug_assertions), derive(Debug))]
#[derive(Clone, PartialEq, Eq)]
pub struct NoodlesProfileWalkSummary {
    discovered_profile_count: usize,
    first_discovered_profile_dir: Option<NoodlesAbsolutePath>,
}

impl NoodlesProfileWalkSummary {
    pub fn read_walk_discovered_profile_count(&self) -> usize {
        self.discovered_profile_count
    }

    pub fn borrow_first_discovered_profile_dir(&self) -> Option<&NoodlesAbsolutePath> {
        self.first_discovered_profile_dir.as_ref()
    }
}

fn should_skip_profile_walk_directory_name(dir_name: &str) -> bool {
    dir_name.starts_with('.')
        || dir_name == NOODLES_REMOTE_COLLAB_DIR_NAME
        || dir_name == NOODLES_SHARE_DIR_NAME
        || dir_name == "target"
        || dir_name.ends_with("_pad")
        || dir_name.starts_with("padnest_")
}

fn directory_contains_regular_ramen_toml(
    candidate_dir: &NoodlesAbsolutePath,
) -> Result<bool, NoodlesError> {
    let toml_path = build_profile_config_toml_path(candidate_dir)?;
    let toml_str = toml_path.read_absolute_path_str()?;
    match fs::symlink_metadata(toml_str) {
        Ok(meta) => Ok(!meta.file_type().is_symlink() && meta.file_type().is_file()),
        Err(_) => Ok(false),
    }
}

pub fn walk_profile_directories_streaming<F>(
    search_root: &NoodlesAbsolutePath,
    mut on_profile_found: F,
) -> Result<NoodlesProfileWalkSummary, NoodlesError>
where
    F: FnMut(usize, &NoodlesAbsolutePath) -> Result<NoodlesProfileWalkAction, NoodlesError>,
{
    struct ProfileWalkStackFrame {
        dir_entries: ReadDir,
        dir_path_bytes: [u8; NOODLES_ABSOLUTE_PATH_MAX_BYTES],
        dir_path_len: usize,
    }

    let root_str = search_root.read_absolute_path_str()?;
    match fs::symlink_metadata(root_str) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(NoodlesError::ProfileNotFound);
            }
        }
        Err(io_err) if io_err.kind() == ErrorKind::NotFound => {
            return Err(NoodlesError::ProfileNotFound);
        }
        Err(_) => return Err(NoodlesError::ProfileDirectoryReadFailed),
    }

    if directory_contains_regular_ramen_toml(search_root)? {
        let _action = on_profile_found(1, search_root)?;
        return Ok(NoodlesProfileWalkSummary {
            discovered_profile_count: 1,
            first_discovered_profile_dir: Some(search_root.clone()),
        });
    }

    let root_rd = fs::read_dir(root_str).map_err(|_| NoodlesError::ProfileDirectoryReadFailed)?;
    let mut root_buf = [0u8; NOODLES_ABSOLUTE_PATH_MAX_BYTES];
    let root_len = append_stack_bytes_checked(
        &mut root_buf,
        0,
        root_str.as_bytes(),
        NoodlesError::ConfigPathTooLong,
    )?;

    let mut dir_stack: [Option<ProfileWalkStackFrame>; NOODLES_PROFILE_WALK_MAX_DEPTH] =
        [const { None }; NOODLES_PROFILE_WALK_MAX_DEPTH];
    if let Some(slot0) = dir_stack.get_mut(0) {
        *slot0 = Some(ProfileWalkStackFrame {
            dir_entries: root_rd,
            dir_path_bytes: root_buf,
            dir_path_len: root_len,
        });
    }
    let mut stack_depth: usize = 1;
    let mut discovered_count: usize = 0;
    let mut first_discovered: Option<NoodlesAbsolutePath> = None;

    for _step in 0..NOODLES_PROFILE_WALK_MAX_STEPS {
        if stack_depth == 0 {
            return Ok(NoodlesProfileWalkSummary {
                discovered_profile_count: discovered_count,
                first_discovered_profile_dir: first_discovered,
            });
        }

        let top_idx = stack_depth
            .checked_sub(1)
            .ok_or(NoodlesError::ProfileDirectoryReadFailed)?;
        let (next_entry_opt, parent_buf, parent_len) = {
            let frame = dir_stack
                .get_mut(top_idx)
                .and_then(|s| s.as_mut())
                .ok_or(NoodlesError::ProfileDirectoryReadFailed)?;
            (
                frame.dir_entries.next(),
                frame.dir_path_bytes,
                frame.dir_path_len,
            )
        };

        let Some(entry_res) = next_entry_opt else {
            if let Some(slot) = dir_stack.get_mut(top_idx) {
                *slot = None;
            }
            stack_depth = top_idx;
            continue;
        };

        let Ok(entry) = entry_res else { continue };
        let Ok(entry_ft) = entry.file_type() else {
            continue;
        };
        if entry_ft.is_symlink() || !entry_ft.is_dir() {
            continue;
        }
        let file_name = entry.file_name();
        let Some(name_str) = file_name.to_str() else {
            continue;
        };
        if should_skip_profile_walk_directory_name(name_str) {
            continue;
        }
        let Some(parent_str) = parent_buf
            .get(..parent_len)
            .and_then(|bytes| std::str::from_utf8(bytes).ok())
        else {
            continue;
        };
        let Ok(child_dir) = join_absolute_path_segments_no_heap(parent_str, &[name_str]) else {
            continue;
        };
        let Ok(child_str) = child_dir.read_absolute_path_str() else {
            continue;
        };
        let Ok(child_meta) = fs::symlink_metadata(child_str) else {
            continue;
        };
        if child_meta.file_type().is_symlink() || !child_meta.file_type().is_dir() {
            continue;
        }

        if matches!(directory_contains_regular_ramen_toml(&child_dir), Ok(true)) {
            discovered_count = discovered_count
                .checked_add(1)
                .ok_or(NoodlesError::ProfileDirectoryReadFailed)?;
            if discovered_count == 1 {
                first_discovered = Some(child_dir.clone());
            }
            match on_profile_found(discovered_count, &child_dir)? {
                NoodlesProfileWalkAction::ContinueWalk => continue,
                NoodlesProfileWalkAction::StopWalk => {
                    return Ok(NoodlesProfileWalkSummary {
                        discovered_profile_count: discovered_count,
                        first_discovered_profile_dir: first_discovered,
                    });
                }
            }
        }

        if stack_depth < NOODLES_PROFILE_WALK_MAX_DEPTH {
            let Ok(child_rd) = fs::read_dir(child_str) else {
                continue;
            };
            let mut child_buf = [0u8; NOODLES_ABSOLUTE_PATH_MAX_BYTES];
            let Ok(child_len) = append_stack_bytes_checked(
                &mut child_buf,
                0,
                child_str.as_bytes(),
                NoodlesError::ConfigPathTooLong,
            ) else {
                continue;
            };
            if let Some(next_slot) = dir_stack.get_mut(stack_depth) {
                *next_slot = Some(ProfileWalkStackFrame {
                    dir_entries: child_rd,
                    dir_path_bytes: child_buf,
                    dir_path_len: child_len,
                });
                stack_depth = stack_depth
                    .checked_add(1)
                    .ok_or(NoodlesError::ProfileDirectoryReadFailed)?;
            }
        }
    }

    Err(NoodlesError::ProfileDirectoryReadFailed)
}

pub fn select_nth_profile_directory_from_walk(
    search_root: &NoodlesAbsolutePath,
    one_based_selection: usize,
) -> Result<NoodlesAbsolutePath, NoodlesError> {
    if one_based_selection == 0 {
        return Err(NoodlesError::ProfileSelectionInvalid);
    }
    let mut selected_profile_dir: Option<NoodlesAbsolutePath> = None;
    let _summary =
        walk_profile_directories_streaming(search_root, |one_based_idx, profile_dir| {
            if one_based_idx == one_based_selection {
                selected_profile_dir = Some(profile_dir.clone());
                return Ok(NoodlesProfileWalkAction::StopWalk);
            }
            Ok(NoodlesProfileWalkAction::ContinueWalk)
        })?;
    selected_profile_dir.ok_or(NoodlesError::ProfileSelectionInvalid)
}

fn build_peer_toml_key_in_buffer<'a>(
    peer_num_1based: usize,
    suffix_bytes: &[u8],
    key_buffer: &'a mut [u8; NOODLES_TOML_KEY_MAX_BYTES],
) -> Result<&'a str, NoodlesError> {
    if !(1..=NOODLES_MAX_PEERS).contains(&peer_num_1based) {
        return Err(NoodlesError::InternalTomlKeyBuildFailed);
    }
    let digit_byte: &u8 = NOODLES_DECIMAL_DIGITS
        .get(peer_num_1based)
        .ok_or(NoodlesError::InternalTomlKeyBuildFailed)?;
    let c = append_stack_bytes_checked(
        key_buffer,
        0,
        b"peer_",
        NoodlesError::InternalTomlKeyBuildFailed,
    )?;
    let c = append_stack_bytes_checked(
        key_buffer,
        c,
        std::slice::from_ref(digit_byte),
        NoodlesError::InternalTomlKeyBuildFailed,
    )?;
    let c = append_stack_bytes_checked(
        key_buffer,
        c,
        b"_",
        NoodlesError::InternalTomlKeyBuildFailed,
    )?;
    let c = append_stack_bytes_checked(
        key_buffer,
        c,
        suffix_bytes,
        NoodlesError::InternalTomlKeyBuildFailed,
    )?;
    key_buffer
        .get(..c)
        .and_then(|s| std::str::from_utf8(s).ok())
        .ok_or(NoodlesError::InternalTomlKeyBuildFailed)
}

pub fn build_default_error_log_path() -> Result<NoodlesAbsolutePath, NoodlesError> {
    let exe_parent = resolve_executable_parent_directory()?;
    join_absolute_path_segments_no_heap(
        exe_parent.read_absolute_path_str()?,
        &[NOODLES_ERROR_LOG_FILE_NAME],
    )
}

fn format_u64_decimal_no_heap(
    value: u64,
    digit_buffer: &mut [u8; 20],
) -> Result<&str, NoodlesError> {
    let mut remaining: u64 = value;
    let mut write_start: usize = 20;
    for _slot in 0..20 {
        let digit_u64: u64 = remaining
            .checked_rem(10)
            .ok_or(NoodlesError::InternalErrorCodeRenderFailed)?;
        remaining = remaining
            .checked_div(10)
            .ok_or(NoodlesError::InternalErrorCodeRenderFailed)?;
        write_start = write_start
            .checked_sub(1)
            .ok_or(NoodlesError::InternalErrorCodeRenderFailed)?;
        let digit_idx: usize =
            usize::try_from(digit_u64).map_err(|_| NoodlesError::InternalErrorCodeRenderFailed)?;
        let ascii_digit: u8 = *NOODLES_DECIMAL_DIGITS
            .get(digit_idx)
            .ok_or(NoodlesError::InternalErrorCodeRenderFailed)?;
        let slot = digit_buffer
            .get_mut(write_start)
            .ok_or(NoodlesError::InternalErrorCodeRenderFailed)?;
        *slot = ascii_digit;
        if remaining == 0 {
            break;
        }
    }
    let slice: &[u8] = digit_buffer
        .get(write_start..)
        .ok_or(NoodlesError::InternalErrorCodeRenderFailed)?;
    std::str::from_utf8(slice).map_err(|_| NoodlesError::InternalErrorCodeRenderFailed)
}

/// Appends one zero-heap entry to `simple_noodles_error.log`.
/// Production-release writes strictly `<unix_secs> NDL-<code>\n`.
pub fn append_noodles_error_log_entry(
    log_path: &NoodlesAbsolutePath,
    error: NoodlesError,
    _debug_context: &str,
) -> Result<(), NoodlesError> {
    let path_str: &str = log_path.read_absolute_path_str()?;
    match fs::symlink_metadata(path_str) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(NoodlesError::ErrorLogWriteFailed);
            }
        }
        Err(io_err) if io_err.kind() == ErrorKind::NotFound => {}
        Err(_) => return Err(NoodlesError::ErrorLogWriteFailed),
    }

    let unix_secs: u64 = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let mut ts_buf: [u8; 20] = [0u8; 20];
    let ts_str: &str = format_u64_decimal_no_heap(unix_secs, &mut ts_buf)?;
    let mut code_buf: [u8; NOODLES_ERROR_CODE_MAX_DIGITS] = [0u8; NOODLES_ERROR_CODE_MAX_DIGITS];
    let code_str: &str = error.render_noodles_error_code_decimal(&mut code_buf)?;

    let mut line_buf: [u8; 256] = [0u8; 256];
    let mut cursor: usize = append_stack_bytes_checked(
        &mut line_buf,
        0,
        ts_str.as_bytes(),
        NoodlesError::ErrorLogWriteFailed,
    )?;
    cursor = append_stack_bytes_checked(
        &mut line_buf,
        cursor,
        b" NDL-",
        NoodlesError::ErrorLogWriteFailed,
    )?;
    cursor = append_stack_bytes_checked(
        &mut line_buf,
        cursor,
        code_str.as_bytes(),
        NoodlesError::ErrorLogWriteFailed,
    )?;

    #[cfg(debug_assertions)]
    if !_debug_context.is_empty()
        && let Ok(next_c) = append_stack_bytes_checked(
            &mut line_buf,
            cursor,
            b" ",
            NoodlesError::ErrorLogWriteFailed,
        )
    {
        cursor = next_c;
        for &b in _debug_context.as_bytes().iter() {
            if cursor >= 255 {
                break;
            }
            let safe_byte: u8 = if b == b'\r' || b == b'\n' { b' ' } else { b };
            if let Some(slot) = line_buf.get_mut(cursor) {
                *slot = safe_byte;
                cursor = cursor.saturating_add(1);
            } else {
                break;
            }
        }
    }

    cursor = append_stack_bytes_checked(
        &mut line_buf,
        cursor,
        b"\n",
        NoodlesError::ErrorLogWriteFailed,
    )?;
    let line_slice: &[u8] = line_buf
        .get(..cursor)
        .ok_or(NoodlesError::ErrorLogWriteFailed)?;

    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(path_str)
        .map_err(|_| NoodlesError::ErrorLogWriteFailed)?;
    if file.write_all(line_slice).is_err() {
        return Err(NoodlesError::ErrorLogWriteFailed);
    }
    Ok(())
}

pub fn load_noodles_app_config_from_toml(
    config_path: &NoodlesAbsolutePath,
) -> Result<NoodlesAppConfig, NoodlesError> {
    let profile_dir_str: &str = Path::new(config_path.read_absolute_path_str()?)
        .parent()
        .and_then(|p| p.to_str())
        .ok_or(NoodlesError::ConfigPathNotAbsolute)?;
    let profile_dir = NoodlesAbsolutePath::parse_absolute_path_text(profile_dir_str)?;

    let ip_family: NoodlesIpProtocolFamily =
        match scan_optional_unique_toml_field_no_heap::<16>(config_path, "ip_type")? {
            Some(raw_type) => {
                NoodlesIpProtocolFamily::parse_ip_type_text(raw_type.read_scanned_toml_str()?)?
            }
            None => NoodlesIpProtocolFamily::Ipv4,
        };
    let (self_ip_key, peer_ip_suffix): (&str, &[u8]) = match ip_family {
        NoodlesIpProtocolFamily::Ipv4 => ("self_ip4", b"ip4"),
        NoodlesIpProtocolFamily::Ipv6 => ("self_ip6", b"ip6"),
    };

    let self_name_raw: ScannedTomlFieldValue<NOODLES_IDENTITY_NAME_MAX_BYTES> =
        scan_unique_toml_field_no_heap(config_path, "self_name")?;
    let self_name =
        NoodlesIdentityName::parse_identity_name_text(self_name_raw.read_scanned_toml_str()?)?;

    let self_display_name: NoodlesDisplayName = match scan_optional_unique_toml_field_no_heap::<
        NOODLES_DISPLAY_NAME_MAX_BYTES,
    >(config_path, "self_display_name")?
    {
        Some(raw_display) => {
            NoodlesDisplayName::parse_display_name_text(raw_display.read_scanned_toml_str()?)?
        }
        None => NoodlesDisplayName::from_identity_name(&self_name)?,
    };

    let self_id_raw: ScannedTomlFieldValue<8> =
        scan_unique_toml_field_no_heap(config_path, "self_id")?;
    let self_id = NoodlesCollaboratorId::parse_collaborator_id_decimal_text(
        self_id_raw.read_scanned_toml_str()?,
    )?;

    let self_ip_raw: ScannedTomlFieldValue<64> =
        scan_unique_toml_field_no_heap(config_path, self_ip_key)?;
    let self_ip = NoodlesIpAddress::parse_ip_text_for_family(
        ip_family,
        self_ip_raw.read_scanned_toml_str()?,
    )?;

    let self_port_raw: ScannedTomlFieldValue<16> =
        scan_unique_toml_field_no_heap(config_path, "self_port")?;
    let self_port =
        NoodlesUdpPort::parse_udp_port_decimal_text(self_port_raw.read_scanned_toml_str()?)?;
    let self_endpoint = NoodlesEndpoint::assemble_validated_endpoint(self_ip, self_port)?;

    let default_palette = NoodlesTuiColorPalette::default_noodles_tui_palette();
    let tui_info_rgb: NoodlesRgbColor =
        match scan_optional_unique_toml_field_no_heap::<24>(config_path, "tui_info_rgb")? {
            Some(raw_rgb) => {
                NoodlesRgbColor::parse_rgb_triplet_text(raw_rgb.read_scanned_toml_str()?)?
            }
            None => default_palette.read_info_bar_fg_rgb()?,
        };
    let tui_info_bg_rgb: NoodlesRgbColor =
        match scan_optional_unique_toml_field_no_heap::<24>(config_path, "tui_info_bg_rgb")? {
            Some(raw_rgb) => {
                NoodlesRgbColor::parse_rgb_triplet_text(raw_rgb.read_scanned_toml_str()?)?
            }
            None => default_palette.read_info_bar_bg_rgb()?,
        };
    let tui_text_rgb: NoodlesRgbColor =
        match scan_optional_unique_toml_field_no_heap::<24>(config_path, "tui_text_rgb")? {
            Some(raw_rgb) => {
                NoodlesRgbColor::parse_rgb_triplet_text(raw_rgb.read_scanned_toml_str()?)?
            }
            None => default_palette.read_lane_text_settled_rgb()?,
        };
    let tui_input_rgb: NoodlesRgbColor =
        match scan_optional_unique_toml_field_no_heap::<24>(config_path, "tui_input_rgb")? {
            Some(raw_rgb) => {
                NoodlesRgbColor::parse_rgb_triplet_text(raw_rgb.read_scanned_toml_str()?)?
            }
            None => default_palette.read_input_bar_fg_rgb()?,
        };
    let tui_color_palette = NoodlesTuiColorPalette::assemble_validated_tui_palette(
        tui_info_rgb,
        tui_info_bg_rgb,
        tui_text_rgb,
        tui_input_rgb,
    )?;

    let peer_count_raw: ScannedTomlFieldValue<8> =
        scan_unique_toml_field_no_heap(config_path, "peer_count")?;
    let peer_count: usize = match peer_count_raw.read_scanned_toml_str()?.parse::<usize>() {
        Ok(n) if (1..=NOODLES_MAX_PEERS).contains(&n) => n,
        _ => return Err(NoodlesError::ConfigPeerCountInvalid),
    };

    let mut peer_roster = NoodlesPeerRoster::create_empty_noodles_peer_roster();
    let mut key_buf = [0u8; NOODLES_TOML_KEY_MAX_BYTES];

    for peer_num in 1..=peer_count {
        let k = build_peer_toml_key_in_buffer(peer_num, b"name", &mut key_buf)?;
        let raw_name: ScannedTomlFieldValue<NOODLES_IDENTITY_NAME_MAX_BYTES> =
            scan_unique_toml_field_no_heap(config_path, k)?;
        let peer_name =
            NoodlesIdentityName::parse_identity_name_text(raw_name.read_scanned_toml_str()?)?;

        let k = build_peer_toml_key_in_buffer(peer_num, b"display_name", &mut key_buf)?;
        let peer_display_name: NoodlesDisplayName = match scan_optional_unique_toml_field_no_heap::<
            NOODLES_DISPLAY_NAME_MAX_BYTES,
        >(config_path, k)?
        {
            Some(raw_display) => {
                NoodlesDisplayName::parse_display_name_text(raw_display.read_scanned_toml_str()?)?
            }
            None => NoodlesDisplayName::from_identity_name(&peer_name)?,
        };

        let k = build_peer_toml_key_in_buffer(peer_num, b"id", &mut key_buf)?;
        let raw_id: ScannedTomlFieldValue<8> = scan_unique_toml_field_no_heap(config_path, k)?;
        let peer_id = NoodlesCollaboratorId::parse_collaborator_id_decimal_text(
            raw_id.read_scanned_toml_str()?,
        )?;

        let k = build_peer_toml_key_in_buffer(peer_num, peer_ip_suffix, &mut key_buf)?;
        let raw_ip: ScannedTomlFieldValue<64> = scan_unique_toml_field_no_heap(config_path, k)?;
        let peer_ip =
            NoodlesIpAddress::parse_ip_text_for_family(ip_family, raw_ip.read_scanned_toml_str()?)?;

        let k = build_peer_toml_key_in_buffer(peer_num, b"port", &mut key_buf)?;
        let raw_port: ScannedTomlFieldValue<16> = scan_unique_toml_field_no_heap(config_path, k)?;
        let peer_port =
            NoodlesUdpPort::parse_udp_port_decimal_text(raw_port.read_scanned_toml_str()?)?;

        let k = build_peer_toml_key_in_buffer(peer_num, b"send_pad", &mut key_buf)?;
        let peer_send_pad = match scan_optional_unique_toml_field_no_heap::<
            NOODLES_ABSOLUTE_PATH_MAX_BYTES,
        >(config_path, k)?
        {
            Some(raw_send) => {
                NoodlesAbsolutePath::parse_absolute_path_text(raw_send.read_scanned_toml_str()?)?
            }
            None => build_canonical_send_pad_path(&profile_dir, &self_name, &peer_name)?,
        };

        let k = build_peer_toml_key_in_buffer(peer_num, b"receive_pad", &mut key_buf)?;
        let peer_receive_pad = match scan_optional_unique_toml_field_no_heap::<
            NOODLES_ABSOLUTE_PATH_MAX_BYTES,
        >(config_path, k)?
        {
            Some(raw_recv) => {
                NoodlesAbsolutePath::parse_absolute_path_text(raw_recv.read_scanned_toml_str()?)?
            }
            None => build_canonical_receive_pad_path(&profile_dir, &self_name, &peer_name)?,
        };

        let peer_endpoint = NoodlesEndpoint::assemble_validated_endpoint(peer_ip, peer_port)?;
        let peer_record = NoodlesPeerConfigRecord::assemble_validated_peer_record(
            peer_name,
            peer_display_name,
            peer_id,
            peer_endpoint,
            peer_send_pad,
            peer_receive_pad,
        )?;
        peer_roster.append_noodles_peer_record(peer_record)?;
    }

    NoodlesAppConfig::assemble_validated_app_config(
        self_name,
        self_display_name,
        self_id,
        self_endpoint,
        tui_color_palette,
        peer_roster,
    )
}

pub fn write_noodles_app_config_to_toml(
    config_path: &NoodlesAbsolutePath,
    app_config: &NoodlesAppConfig,
) -> Result<(), NoodlesError> {
    let mut file = File::create(config_path.read_absolute_path_str()?)
        .map_err(|_| NoodlesError::TomlFileWriteFailed)?;

    let ip_family: NoodlesIpProtocolFamily = app_config.read_local_ip_protocol_family()?;
    let (self_ip_key, peer_ip_key_suffix): (&str, &str) = match ip_family {
        NoodlesIpProtocolFamily::Ipv4 => ("self_ip4", "ip4"),
        NoodlesIpProtocolFamily::Ipv6 => ("self_ip6", "ip6"),
    };

    let self_name = app_config
        .borrow_local_self_name()
        .read_identity_name_str()?;
    let self_display_name = app_config
        .borrow_local_self_display_name()
        .read_display_name_str()?;
    let self_id = app_config.read_local_self_id()?.read_collaborator_id_u8()?;
    let self_addr: SocketAddr = app_config
        .borrow_local_self_endpoint()
        .read_endpoint_socket_addr()?;

    let palette = app_config.read_tui_color_palette()?;
    let (info_r, info_g, info_b) = palette.read_info_bar_fg_rgb()?.read_rgb_channels()?;
    let (info_bg_r, info_bg_g, info_bg_b) = palette.read_info_bar_bg_rgb()?.read_rgb_channels()?;
    let (text_r, text_g, text_b) = palette.read_lane_text_settled_rgb()?.read_rgb_channels()?;
    let (input_r, input_g, input_b) = palette.read_input_bar_fg_rgb()?.read_rgb_channels()?;
    let roster = app_config.borrow_remote_peer_roster();
    let peer_count = roster.read_noodles_peer_count()?;

    if writeln!(
        file,
        "# Simple Noodles / Ramen Interoperable Local-User Profile Configuration\n\
         # Pad directories are resolved canonically relative to this profile directory:\n\
         #   send pad:    <profile_dir>/{self_name}_to_<peer>_pad/\n\
         #   receive pad: <profile_dir>/remote_collab/<peer>/<peer>_to_{self_name}_pad/\n\
         ip_type = \"{ip_type}\"\n\
         self_name = \"{self_name}\"\n\
         self_display_name = \"{self_display_name}\"\n\
         self_id = {self_id}\n\
         {self_ip_key} = \"{self_ip}\"\n\
         self_port = {self_port}\n\
         \n\
         # Optional TUI colors (R,G,B each 0..=255):\n\
         tui_info_rgb = \"{info_r},{info_g},{info_b}\"\n\
         tui_info_bg_rgb = \"{info_bg_r},{info_bg_g},{info_bg_b}\"\n\
         tui_text_rgb = \"{text_r},{text_g},{text_b}\"\n\
         tui_input_rgb = \"{input_r},{input_g},{input_b}\"\n\
         \n\
         peer_count = {peer_count}\n",
        ip_type = ip_family.read_ip_type_toml_str(),
        self_name = self_name,
        self_display_name = self_display_name,
        self_id = self_id,
        self_ip_key = self_ip_key,
        self_ip = self_addr.ip(),
        self_port = self_addr.port(),
        info_r = info_r,
        info_g = info_g,
        info_b = info_b,
        info_bg_r = info_bg_r,
        info_bg_g = info_bg_g,
        info_bg_b = info_bg_b,
        text_r = text_r,
        text_g = text_g,
        text_b = text_b,
        input_r = input_r,
        input_g = input_g,
        input_b = input_b,
        peer_count = peer_count
    )
    .is_err()
    {
        return Err(NoodlesError::TomlFileWriteFailed);
    }

    for slot_idx in 0..peer_count {
        let peer_num = slot_idx
            .checked_add(1)
            .ok_or(NoodlesError::TomlFileWriteFailed)?;
        let peer = roster.borrow_peer_record_at_slot(slot_idx)?;
        let peer_addr = peer.borrow_peer_endpoint().read_endpoint_socket_addr()?;
        if writeln!(
            file,
            "peer_{n}_name = \"{name}\"\n\
             peer_{n}_display_name = \"{display_name}\"\n\
             peer_{n}_id = {id}\n\
             peer_{n}_{ip_suffix} = \"{ip}\"\n\
             peer_{n}_port = {port}\n",
            n = peer_num,
            name = peer.borrow_peer_name().read_identity_name_str()?,
            display_name = peer.borrow_peer_display_name().read_display_name_str()?,
            id = peer
                .read_peer_collaborator_id()?
                .read_collaborator_id_u8()?,
            ip_suffix = peer_ip_key_suffix,
            ip = peer_addr.ip(),
            port = peer_addr.port(),
        )
        .is_err()
        {
            return Err(NoodlesError::TomlFileWriteFailed);
        }
    }

    if file.sync_all().is_err() {
        return Err(NoodlesError::TomlFileWriteFailed);
    }
    Ok(())
}

// =============================================================================
// PART 5: BOTTOM'S UP PAGE-FILE OTP PADSET MANAGER (ASYMMETRIC DESTRUCTION)
// =============================================================================

fn format_u8_three_digits(value: u8) -> Result<[u8; 3], NoodlesError> {
    let hundreds = usize::from(value.checked_div(100).unwrap_or(0));
    let rem = value.checked_rem(100).unwrap_or(0);
    let tens = usize::from(rem.checked_div(10).unwrap_or(0));
    let ones = usize::from(rem.checked_rem(10).unwrap_or(0));
    match (
        NOODLES_DECIMAL_DIGITS.get(hundreds),
        NOODLES_DECIMAL_DIGITS.get(tens),
        NOODLES_DECIMAL_DIGITS.get(ones),
    ) {
        (Some(&d0), Some(&d1), Some(&d2)) => Ok([d0, d1, d2]),
        _ => Err(NoodlesError::PadLinePathBuildFailed),
    }
}

fn map_logical_line_to_reverse_byte_offset(line_index: u8) -> Result<u64, NoodlesError> {
    let slot_from_head: u8 = u8::MAX
        .checked_sub(line_index)
        .ok_or(NoodlesError::InternalPadIndexIntegrityFailed)?;
    let line_size_u64: u64 = u64::try_from(NOODLES_PAD_LINE_SIZE)
        .map_err(|_| NoodlesError::InternalPadIndexIntegrityFailed)?;
    u64::from(slot_from_head)
        .checked_mul(line_size_u64)
        .ok_or(NoodlesError::InternalPadIndexIntegrityFailed)
}

fn is_pad_line_all_zeros(pad_line: &[u8; NOODLES_PAD_LINE_SIZE]) -> bool {
    pad_line.iter().all(|&b| b == 0)
}

fn build_pad_page_file_path_in_buffer<'a>(
    padset_root: &NoodlesAbsolutePath,
    pad_index: NoodlesPadLineIndex,
    path_buffer: &'a mut [u8; NOODLES_LINE_FILE_PATH_MAX_BYTES],
) -> Result<&'a str, NoodlesError> {
    let root_bytes = padset_root.read_absolute_path_str()?.as_bytes();
    let [nest0, pad, page, _line] = pad_index.read_pad_index_bytes()?;
    let d_nest0 = format_u8_three_digits(nest0)?;
    let d_pad = format_u8_three_digits(pad)?;
    let d_page = format_u8_three_digits(page)?;

    let mut c = append_stack_bytes_checked(
        path_buffer,
        0,
        root_bytes,
        NoodlesError::PadLinePathBuildFailed,
    )?;
    if root_bytes.last() != Some(&b'/') {
        c = append_stack_bytes_checked(path_buffer, c, b"/", NoodlesError::PadLinePathBuildFailed)?;
    }
    c = append_stack_bytes_checked(
        path_buffer,
        c,
        b"padnest_0_",
        NoodlesError::PadLinePathBuildFailed,
    )?;
    c = append_stack_bytes_checked(
        path_buffer,
        c,
        &d_nest0,
        NoodlesError::PadLinePathBuildFailed,
    )?;
    c = append_stack_bytes_checked(
        path_buffer,
        c,
        b"/pad_",
        NoodlesError::PadLinePathBuildFailed,
    )?;
    c = append_stack_bytes_checked(path_buffer, c, &d_pad, NoodlesError::PadLinePathBuildFailed)?;
    c = append_stack_bytes_checked(
        path_buffer,
        c,
        b"/page_",
        NoodlesError::PadLinePathBuildFailed,
    )?;
    c = append_stack_bytes_checked(
        path_buffer,
        c,
        &d_page,
        NoodlesError::PadLinePathBuildFailed,
    )?;

    path_buffer
        .get(..c)
        .and_then(|s| std::str::from_utf8(s).ok())
        .ok_or(NoodlesError::PadLinePathBuildFailed)
}

fn validate_page_file_metadata_non_symlink(page_path: &str) -> Result<u64, NoodlesError> {
    let meta = match fs::symlink_metadata(page_path) {
        Ok(m) => m,
        Err(io_err) if io_err.kind() == ErrorKind::NotFound => {
            return Err(NoodlesError::PadLineNotFound);
        }
        Err(_) => return Err(NoodlesError::PadLineReadFailed),
    };
    if meta.file_type().is_symlink() {
        return Err(NoodlesError::PadLineSymlinkRejected);
    }
    if !meta.file_type().is_file() {
        return Err(NoodlesError::PadLineReadFailed);
    }
    let file_len: u64 = meta.len();
    let line_size_u64: u64 =
        u64::try_from(NOODLES_PAD_LINE_SIZE).map_err(|_| NoodlesError::PadLineWrongByteLength)?;
    if file_len.checked_rem(line_size_u64) != Some(0) || file_len > NOODLES_PAD_PAGE_FILE_MAX_BYTES
    {
        return Err(NoodlesError::PadLineWrongByteLength);
    }
    Ok(file_len)
}

fn read_os_entropy_pad_line(
    entropy_file: &mut File,
    out_line: &mut [u8; NOODLES_PAD_LINE_SIZE],
) -> Result<(), NoodlesError> {
    if entropy_file.read_exact(out_line).is_err() || is_pad_line_all_zeros(out_line) {
        return Err(NoodlesError::EntropySourceReadFailed);
    }
    Ok(())
}

pub fn generate_noodles_otp_padset_with_share_copy(
    send_pad_root: &NoodlesAbsolutePath,
    share_pad_root: &NoodlesAbsolutePath,
    last_inclusive_index: NoodlesPadLineIndex,
) -> Result<u64, NoodlesError> {
    let send_str = send_pad_root.read_absolute_path_str()?;
    let share_str = share_pad_root.read_absolute_path_str()?;
    if send_str == share_str {
        return Err(NoodlesError::ConfigTxAndRxPadPathsIdentical);
    }
    let [_n0, _pd, _pg, last_line_byte] = last_inclusive_index.read_pad_index_bytes()?;
    if last_line_byte != u8::MAX {
        return Err(NoodlesError::PadSizeSpecInvalid);
    }

    let last_index_u32: u32 = last_inclusive_index.read_pad_index_u32()?;
    let total_lines_u64: u64 = u64::from(last_index_u32)
        .checked_add(1)
        .ok_or(NoodlesError::SessionPadIndexOverflow)?;
    let total_pages_u64: u64 = total_lines_u64
        .checked_div(NOODLES_PAD_LINES_PER_PAGE)
        .ok_or(NoodlesError::SessionPadIndexOverflow)?;

    let mut entropy_file = File::open(NOODLES_ENTROPY_SOURCE_PATH)
        .map_err(|_| NoodlesError::EntropySourceOpenFailed)?;
    if fs::create_dir_all(send_str).is_err() || fs::create_dir_all(share_str).is_err() {
        return Err(NoodlesError::PadDirectoryCreateFailed);
    }

    let mut send_path_buf = [0u8; NOODLES_LINE_FILE_PATH_MAX_BYTES];
    let mut share_path_buf = [0u8; NOODLES_LINE_FILE_PATH_MAX_BYTES];
    let mut page_chunk_buf = [0u8; NOODLES_PAGE_IO_CHUNK_BYTES];
    let mut lines_created: u64 = 0;

    for page_seq_u64 in 0..total_pages_u64 {
        let first_line_seq_u64: u64 = page_seq_u64
            .checked_mul(NOODLES_PAD_LINES_PER_PAGE)
            .ok_or(NoodlesError::SessionPadIndexOverflow)?;
        let first_line_seq_u32: u32 =
            u32::try_from(first_line_seq_u64).map_err(|_| NoodlesError::SessionPadIndexOverflow)?;
        let page_base_idx = NoodlesPadLineIndex::from_pad_index_u32(first_line_seq_u32);
        let [_nest0, _pad, page_byte, _line] = page_base_idx.read_pad_index_bytes()?;

        let send_page_str =
            build_pad_page_file_path_in_buffer(send_pad_root, page_base_idx, &mut send_path_buf)?;
        let share_page_str =
            build_pad_page_file_path_in_buffer(share_pad_root, page_base_idx, &mut share_path_buf)?;

        if page_byte == 0 {
            let send_pad_dir = Path::new(send_page_str)
                .parent()
                .ok_or(NoodlesError::PadDirectoryCreateFailed)?;
            if fs::create_dir_all(send_pad_dir).is_err() {
                return Err(NoodlesError::PadDirectoryCreateFailed);
            }
            let share_pad_dir = Path::new(share_page_str)
                .parent()
                .ok_or(NoodlesError::PadDirectoryCreateFailed)?;
            if fs::create_dir_all(share_pad_dir).is_err() {
                return Err(NoodlesError::PadDirectoryCreateFailed);
            }
        }

        let mut send_file =
            File::create(send_page_str).map_err(|_| NoodlesError::PadLineFileCreateFailed)?;
        let mut share_file =
            File::create(share_page_str).map_err(|_| NoodlesError::PadLineFileCreateFailed)?;

        for _chunk_idx in 0..NOODLES_PAGE_IO_CHUNKS_PER_PAGE {
            for line_slot in page_chunk_buf.as_chunks_mut::<NOODLES_PAD_LINE_SIZE>().0 {
                read_os_entropy_pad_line(&mut entropy_file, line_slot)?;
            }
            if send_file.write_all(&page_chunk_buf).is_err()
                || share_file.write_all(&page_chunk_buf).is_err()
            {
                return Err(NoodlesError::PadLineFileCreateFailed);
            }
        }
        if send_file.sync_all().is_err() || share_file.sync_all().is_err() {
            return Err(NoodlesError::PadLineFileCreateFailed);
        }

        lines_created = lines_created
            .checked_add(NOODLES_PAD_LINES_PER_PAGE)
            .ok_or(NoodlesError::SessionPadIndexOverflow)?;
    }

    Ok(lines_created)
}

fn find_lowest_numbered_entry_in_dir(
    dir_path: &Path,
    prefix: &str,
) -> Result<Option<u8>, NoodlesError> {
    let entries = match fs::read_dir(dir_path) {
        Ok(e) => e,
        Err(io_err) if io_err.kind() == ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(NoodlesError::PadDirectoryReadFailed),
    };
    let mut lowest: Option<u8> = None;
    for entry_res in entries {
        let Ok(entry) = entry_res else { continue };
        let file_name = entry.file_name();
        if let Some(name_str) = file_name.to_str()
            && let Some(suffix) = name_str.strip_prefix(prefix)
            && let Ok(num) = suffix.parse::<u8>()
        {
            lowest = match lowest {
                Some(cur) if cur <= num => Some(cur),
                _ => Some(num),
            };
        }
    }
    Ok(lowest)
}

fn find_first_available_line_in_page_file(page_path: &str) -> Result<Option<u8>, NoodlesError> {
    let file_len: u64 = validate_page_file_metadata_non_symlink(page_path)?;
    if file_len == 0 {
        return Ok(None);
    }

    let line_size_u64: u64 =
        u64::try_from(NOODLES_PAD_LINE_SIZE).map_err(|_| NoodlesError::PadLineWrongByteLength)?;
    let slot_count_u64: u64 = file_len
        .checked_div(line_size_u64)
        .ok_or(NoodlesError::PadLineWrongByteLength)?;
    if slot_count_u64 == 0 || slot_count_u64 > NOODLES_PAD_LINES_PER_PAGE {
        return Err(NoodlesError::PadLineWrongByteLength);
    }

    let mut file = match File::open(page_path) {
        Ok(f) => f,
        Err(io_err) if io_err.kind() == ErrorKind::NotFound => {
            return Err(NoodlesError::PadLineNotFound);
        }
        Err(_) => return Err(NoodlesError::PadLineReadFailed),
    };

    let mut current_slot_opt: Option<u64> = slot_count_u64.checked_sub(1);
    let mut slot_buf = [0u8; NOODLES_PAD_LINE_SIZE];

    for _step in 0..NOODLES_PAD_LINES_PER_PAGE_USIZE {
        let Some(slot_idx_u64) = current_slot_opt else {
            break;
        };
        let byte_offset: u64 = slot_idx_u64
            .checked_mul(line_size_u64)
            .ok_or(NoodlesError::PadLineReadFailed)?;
        if file.seek(SeekFrom::Start(byte_offset)).is_err()
            || file.read_exact(&mut slot_buf).is_err()
        {
            return Err(NoodlesError::PadLineReadFailed);
        }
        if !is_pad_line_all_zeros(&slot_buf) {
            let slot_u8: u8 =
                u8::try_from(slot_idx_u64).map_err(|_| NoodlesError::PadLineWrongByteLength)?;
            let logical_line: u8 = u8::MAX
                .checked_sub(slot_u8)
                .ok_or(NoodlesError::PadLineWrongByteLength)?;
            return Ok(Some(logical_line));
        }
        current_slot_opt = slot_idx_u64.checked_sub(1);
    }

    Ok(None)
}

pub fn find_first_available_noodles_pad_index(
    padset_root: &NoodlesAbsolutePath,
) -> Result<Option<NoodlesPadLineIndex>, NoodlesError> {
    let root_path = Path::new(padset_root.read_absolute_path_str()?);
    let mut name_buf = [0u8; 32];
    let mut page_path_buf = [0u8; NOODLES_LINE_FILE_PATH_MAX_BYTES];

    for nest0 in 0u8..=255u8 {
        let d_nest0 = format_u8_three_digits(nest0)?;
        let c = append_stack_bytes_checked(
            &mut name_buf,
            0,
            b"padnest_0_",
            NoodlesError::PadLinePathBuildFailed,
        )?;
        let c = append_stack_bytes_checked(
            &mut name_buf,
            c,
            &d_nest0,
            NoodlesError::PadLinePathBuildFailed,
        )?;
        let nest_name = name_buf
            .get(..c)
            .and_then(|s| std::str::from_utf8(s).ok())
            .ok_or(NoodlesError::PadLinePathBuildFailed)?;
        let nest_dir = root_path.join(nest_name);
        if !nest_dir.is_dir() {
            continue;
        }
        let Some(first_pad) = find_lowest_numbered_entry_in_dir(&nest_dir, "pad_")? else {
            continue;
        };
        for pad in first_pad..=255u8 {
            let d_pad = format_u8_three_digits(pad)?;
            let c = append_stack_bytes_checked(
                &mut name_buf,
                0,
                b"pad_",
                NoodlesError::PadLinePathBuildFailed,
            )?;
            let c = append_stack_bytes_checked(
                &mut name_buf,
                c,
                &d_pad,
                NoodlesError::PadLinePathBuildFailed,
            )?;
            let pad_name = name_buf
                .get(..c)
                .and_then(|s| std::str::from_utf8(s).ok())
                .ok_or(NoodlesError::PadLinePathBuildFailed)?;
            let pad_dir = nest_dir.join(pad_name);
            if !pad_dir.is_dir() {
                continue;
            }
            let Some(first_page) = find_lowest_numbered_entry_in_dir(&pad_dir, "page_")? else {
                continue;
            };
            for page in first_page..=255u8 {
                let candidate_page_idx =
                    NoodlesPadLineIndex::from_pad_index_bytes([nest0, pad, page, 0]);
                let page_path_str = build_pad_page_file_path_in_buffer(
                    padset_root,
                    candidate_page_idx,
                    &mut page_path_buf,
                )?;
                match find_first_available_line_in_page_file(page_path_str) {
                    Ok(Some(first_line)) => {
                        return Ok(Some(NoodlesPadLineIndex::from_pad_index_bytes([
                            nest0, pad, page, first_line,
                        ])));
                    }
                    Ok(None) | Err(NoodlesError::PadLineNotFound) => continue,
                    Err(other_err) => return Err(other_err),
                }
            }
        }
    }
    Ok(None)
}

fn securely_burn_slot_and_trim_page_file(
    page_path: &str,
    line_byte: u8,
) -> Result<(), NoodlesError> {
    let file_len: u64 = validate_page_file_metadata_non_symlink(page_path)?;
    let byte_offset: u64 = map_logical_line_to_reverse_byte_offset(line_byte)?;
    let line_size_u64: u64 = u64::try_from(NOODLES_PAD_LINE_SIZE)
        .map_err(|_| NoodlesError::PadLineSecureDeleteFailed)?;
    let byte_end: u64 = byte_offset
        .checked_add(line_size_u64)
        .ok_or(NoodlesError::PadLineSecureDeleteFailed)?;
    if byte_end > file_len {
        return Err(NoodlesError::PadLineNotFound);
    }

    let zero_block = [0u8; NOODLES_PAD_LINE_SIZE];
    let mut should_remove_file: bool = false;
    {
        let mut file = match OpenOptions::new().read(true).write(true).open(page_path) {
            Ok(f) => f,
            Err(io_err) if io_err.kind() == ErrorKind::NotFound => {
                return Err(NoodlesError::PadLineNotFound);
            }
            Err(_) => return Err(NoodlesError::PadLineSecureDeleteFailed),
        };

        if file.seek(SeekFrom::Start(byte_offset)).is_err()
            || file.write_all(&zero_block).is_err()
            || file.sync_all().is_err()
        {
            return Err(NoodlesError::PadLineSecureDeleteFailed);
        }

        let mut new_len: u64 = file_len;
        let mut tail_buf = [0u8; NOODLES_PAD_LINE_SIZE];
        for _step in 0..NOODLES_PAD_LINES_PER_PAGE_USIZE {
            if new_len == 0 {
                break;
            }
            let tail_offset: u64 = new_len
                .checked_sub(line_size_u64)
                .ok_or(NoodlesError::PadLineSecureDeleteFailed)?;
            if file.seek(SeekFrom::Start(tail_offset)).is_err()
                || file.read_exact(&mut tail_buf).is_err()
            {
                return Err(NoodlesError::PadLineSecureDeleteFailed);
            }
            if is_pad_line_all_zeros(&tail_buf) {
                new_len = tail_offset;
            } else {
                break;
            }
        }

        if new_len < file_len && (file.set_len(new_len).is_err() || file.sync_all().is_err()) {
            return Err(NoodlesError::PadLineSecureDeleteFailed);
        }
        if new_len == 0 {
            should_remove_file = true;
        }
    }

    if should_remove_file {
        match fs::remove_file(page_path) {
            Ok(()) => {}
            Err(io_err) if io_err.kind() == ErrorKind::NotFound => {}
            Err(_) => return Err(NoodlesError::PadLineSecureDeleteFailed),
        }
    }
    Ok(())
}

fn securely_delete_regular_file_any_size(
    file_path: &str,
    file_len: u64,
) -> Result<(), NoodlesError> {
    let meta = fs::symlink_metadata(file_path).map_err(|_| NoodlesError::PadShareCleanupFailed)?;
    if meta.file_type().is_symlink() {
        return Err(NoodlesError::PadShareSymlinkDetected);
    }
    if !meta.file_type().is_file() || file_len > NOODLES_SHARE_MAX_FILE_BYTES {
        return Err(NoodlesError::PadShareCleanupFailed);
    }

    let zero_chunk = [0u8; NOODLES_PAGE_IO_CHUNK_BYTES];
    let chunk_u64 = u64::try_from(NOODLES_PAGE_IO_CHUNK_BYTES)
        .map_err(|_| NoodlesError::PadShareCleanupFailed)?;
    {
        let mut file = OpenOptions::new()
            .write(true)
            .open(file_path)
            .map_err(|_| NoodlesError::PadShareCleanupFailed)?;
        let mut remaining: u64 = file_len;
        let max_chunks: u64 = NOODLES_SHARE_MAX_FILE_BYTES
            .checked_div(chunk_u64)
            .unwrap_or(0)
            .saturating_add(1);
        for _step in 0..max_chunks {
            if remaining == 0 {
                break;
            }
            let write_u64: u64 = remaining.min(chunk_u64);
            let write_len: usize =
                usize::try_from(write_u64).map_err(|_| NoodlesError::PadShareCleanupFailed)?;
            let slice = zero_chunk
                .get(..write_len)
                .ok_or(NoodlesError::PadShareCleanupFailed)?;
            if file.write_all(slice).is_err() {
                return Err(NoodlesError::PadShareCleanupFailed);
            }
            remaining = remaining.saturating_sub(write_u64);
        }
        if file.sync_all().is_err() {
            return Err(NoodlesError::PadShareCleanupFailed);
        }
    }
    fs::remove_file(file_path).map_err(|_| NoodlesError::PadShareCleanupFailed)
}

pub fn securely_wipe_and_remove_profile_share_directory(
    profile_dir: &NoodlesAbsolutePath,
) -> Result<bool, NoodlesError> {
    struct ShareDirStackFrame {
        dir_entries: ReadDir,
        dir_path_bytes: [u8; NOODLES_LINE_FILE_PATH_MAX_BYTES],
        dir_path_len: usize,
    }

    let share_root = join_absolute_path_segments_no_heap(
        profile_dir.read_absolute_path_str()?,
        &[NOODLES_SHARE_DIR_NAME],
    )?;
    let share_root_str = share_root.read_absolute_path_str()?;

    match fs::symlink_metadata(share_root_str) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(NoodlesError::PadShareSymlinkDetected);
            }
            if !meta.file_type().is_dir() {
                return Err(NoodlesError::PadShareCleanupFailed);
            }
        }
        Err(io_err) if io_err.kind() == ErrorKind::NotFound => return Ok(false),
        Err(_) => return Err(NoodlesError::PadShareCleanupFailed),
    }

    let root_rd = fs::read_dir(share_root_str).map_err(|_| NoodlesError::PadShareCleanupFailed)?;
    let mut root_buf = [0u8; NOODLES_LINE_FILE_PATH_MAX_BYTES];
    let root_len = append_stack_bytes_checked(
        &mut root_buf,
        0,
        share_root_str.as_bytes(),
        NoodlesError::PadShareCleanupFailed,
    )?;

    let mut dir_stack: [Option<ShareDirStackFrame>; NOODLES_SHARE_MAX_DIR_DEPTH] =
        [const { None }; NOODLES_SHARE_MAX_DIR_DEPTH];
    if let Some(slot0) = dir_stack.get_mut(0) {
        *slot0 = Some(ShareDirStackFrame {
            dir_entries: root_rd,
            dir_path_bytes: root_buf,
            dir_path_len: root_len,
        });
    }
    let mut stack_depth: usize = 1;

    for _op in 0..NOODLES_SHARE_CLEANUP_MAX_OPERATIONS {
        if stack_depth == 0 {
            return Ok(true);
        }
        let top_idx = stack_depth
            .checked_sub(1)
            .ok_or(NoodlesError::PadShareCleanupFailed)?;

        let (next_entry_opt, parent_buf, parent_len) = {
            let frame = dir_stack
                .get_mut(top_idx)
                .and_then(|s| s.as_mut())
                .ok_or(NoodlesError::PadShareCleanupFailed)?;
            (
                frame.dir_entries.next(),
                frame.dir_path_bytes,
                frame.dir_path_len,
            )
        };

        let Some(entry_res) = next_entry_opt else {
            if let Some(slot) = dir_stack.get_mut(top_idx) {
                *slot = None;
            }
            let dir_str = parent_buf
                .get(..parent_len)
                .and_then(|b| std::str::from_utf8(b).ok())
                .ok_or(NoodlesError::PadShareCleanupFailed)?;
            if fs::remove_dir(dir_str).is_err() {
                return Err(NoodlesError::PadShareCleanupFailed);
            }
            stack_depth = top_idx;
            continue;
        };

        let entry = entry_res.map_err(|_| NoodlesError::PadShareCleanupFailed)?;
        let entry_ft = entry
            .file_type()
            .map_err(|_| NoodlesError::PadShareCleanupFailed)?;
        if entry_ft.is_symlink() {
            return Err(NoodlesError::PadShareSymlinkDetected);
        }

        let file_name = entry.file_name();
        let name_str = file_name
            .to_str()
            .ok_or(NoodlesError::PadShareCleanupFailed)?;
        let parent_slice = parent_buf
            .get(..parent_len)
            .ok_or(NoodlesError::PadShareCleanupFailed)?;
        let mut child_buf = [0u8; NOODLES_LINE_FILE_PATH_MAX_BYTES];
        let c = append_stack_bytes_checked(
            &mut child_buf,
            0,
            parent_slice,
            NoodlesError::PadShareCleanupFailed,
        )?;
        let c = append_stack_bytes_checked(
            &mut child_buf,
            c,
            b"/",
            NoodlesError::PadShareCleanupFailed,
        )?;
        let child_len = append_stack_bytes_checked(
            &mut child_buf,
            c,
            name_str.as_bytes(),
            NoodlesError::PadShareCleanupFailed,
        )?;
        let child_str = child_buf
            .get(..child_len)
            .and_then(|b| std::str::from_utf8(b).ok())
            .ok_or(NoodlesError::PadShareCleanupFailed)?;

        let child_meta =
            fs::symlink_metadata(child_str).map_err(|_| NoodlesError::PadShareCleanupFailed)?;
        if child_meta.file_type().is_symlink() {
            return Err(NoodlesError::PadShareSymlinkDetected);
        }

        if child_meta.file_type().is_dir() {
            if stack_depth >= NOODLES_SHARE_MAX_DIR_DEPTH {
                return Err(NoodlesError::PadShareCleanupFailed);
            }
            let child_rd =
                fs::read_dir(child_str).map_err(|_| NoodlesError::PadShareCleanupFailed)?;
            if let Some(next_slot) = dir_stack.get_mut(stack_depth) {
                *next_slot = Some(ShareDirStackFrame {
                    dir_entries: child_rd,
                    dir_path_bytes: child_buf,
                    dir_path_len: child_len,
                });
            }
            stack_depth = stack_depth
                .checked_add(1)
                .ok_or(NoodlesError::PadShareCleanupFailed)?;
        } else if child_meta.file_type().is_file() {
            securely_delete_regular_file_any_size(child_str, child_meta.len())?;
        } else {
            return Err(NoodlesError::PadShareCleanupFailed);
        }
    }

    Err(NoodlesError::PadShareCleanupFailed)
}

pub fn read_rx_pad_line_nondestructive(
    rx_pad_root: &NoodlesAbsolutePath,
    pad_index: NoodlesPadLineIndex,
    out_pad_line: &mut [u8; NOODLES_PAD_LINE_SIZE],
) -> Result<(), NoodlesError> {
    let mut path_buf = [0u8; NOODLES_LINE_FILE_PATH_MAX_BYTES];
    let page_path_str = build_pad_page_file_path_in_buffer(rx_pad_root, pad_index, &mut path_buf)?;
    let file_len: u64 = validate_page_file_metadata_non_symlink(page_path_str)?;

    let [_nest0, _pad, _page, line_byte] = pad_index.read_pad_index_bytes()?;
    let byte_offset: u64 = map_logical_line_to_reverse_byte_offset(line_byte)?;
    let line_size_u64: u64 =
        u64::try_from(NOODLES_PAD_LINE_SIZE).map_err(|_| NoodlesError::PadLineWrongByteLength)?;
    let byte_end: u64 = byte_offset
        .checked_add(line_size_u64)
        .ok_or(NoodlesError::PadLineWrongByteLength)?;
    if byte_end > file_len {
        return Err(NoodlesError::PadLineNotFound);
    }

    let mut file = match File::open(page_path_str) {
        Ok(f) => f,
        Err(io_err) if io_err.kind() == ErrorKind::NotFound => {
            return Err(NoodlesError::PadLineNotFound);
        }
        Err(_) => return Err(NoodlesError::PadLineReadFailed),
    };
    if file.seek(SeekFrom::Start(byte_offset)).is_err() || file.read_exact(out_pad_line).is_err() {
        return Err(NoodlesError::PadLineReadFailed);
    }
    if is_pad_line_all_zeros(out_pad_line) {
        return Err(NoodlesError::PadLineNotFound);
    }
    Ok(())
}

pub fn consume_next_tx_pad_line_destructive(
    tx_pad_root: &NoodlesAbsolutePath,
    out_pad_line: &mut [u8; NOODLES_PAD_LINE_SIZE],
) -> Result<NoodlesPadLineIndex, NoodlesError> {
    let next_index =
        find_first_available_noodles_pad_index(tx_pad_root)?.ok_or(NoodlesError::PadExhausted)?;
    read_rx_pad_line_nondestructive(tx_pad_root, next_index, out_pad_line)?;
    let [_nest0, _pad, _page, line_byte] = next_index.read_pad_index_bytes()?;
    let mut path_buf = [0u8; NOODLES_LINE_FILE_PATH_MAX_BYTES];
    let page_path_str = build_pad_page_file_path_in_buffer(tx_pad_root, next_index, &mut path_buf)?;
    securely_burn_slot_and_trim_page_file(page_path_str, line_byte)?;
    Ok(next_index)
}

pub fn burn_authenticated_rx_pad_line_and_prune(
    rx_pad_root: &NoodlesAbsolutePath,
    authenticated_index: NoodlesPadLineIndex,
    highest_authenticated_u32: u32,
    prune_cursor_u32: &mut u32,
) -> Result<(), NoodlesError> {
    let mut path_buf = [0u8; NOODLES_LINE_FILE_PATH_MAX_BYTES];
    let [_nest0, _pad, _page, auth_line_byte] = authenticated_index.read_pad_index_bytes()?;
    let auth_page_str =
        build_pad_page_file_path_in_buffer(rx_pad_root, authenticated_index, &mut path_buf)?;
    securely_burn_slot_and_trim_page_file(auth_page_str, auth_line_byte)?;

    let prune_cutoff = highest_authenticated_u32.saturating_sub(NOODLES_MAX_OUT_OF_ORDER_LOOKBACK);
    let mut steps: u32 = 0;
    while *prune_cursor_u32 < prune_cutoff && steps < NOODLES_MAX_SYNCHRONOUS_PRUNE_STEPS {
        let stale_idx = NoodlesPadLineIndex::from_pad_index_u32(*prune_cursor_u32);
        let [_sn0, _spd, _spg, stale_line_byte] = stale_idx.read_pad_index_bytes()?;
        let stale_page_str =
            build_pad_page_file_path_in_buffer(rx_pad_root, stale_idx, &mut path_buf)?;
        match securely_burn_slot_and_trim_page_file(stale_page_str, stale_line_byte) {
            Ok(()) | Err(NoodlesError::PadLineNotFound) => {}
            Err(_prune_err) => {
                #[cfg(debug_assertions)]
                eprintln!(
                    "NDL-{}: lookback prune step failed",
                    _prune_err.noodles_error_code()
                );
            }
        }
        *prune_cursor_u32 = prune_cursor_u32.saturating_add(1);
        steps = steps.saturating_add(1);
    }
    Ok(())
}

// =============================================================================
// PART 6: PURE-RUST RFC 8439 POLY1305, OTP-UDP CODEC & ROLLING FINGERPRINT
// =============================================================================

fn read_le_u32_checked(slice: &[u8], offset: usize) -> Result<u32, NoodlesError> {
    let end = offset
        .checked_add(4)
        .ok_or(NoodlesError::InternalPoly1305ArithmeticFailed)?;
    match slice.get(offset..end) {
        Some([b0, b1, b2, b3]) => Ok(u32::from_le_bytes([*b0, *b1, *b2, *b3])),
        _ => Err(NoodlesError::InternalPoly1305ArithmeticFailed),
    }
}

pub fn compute_poly1305_tag_rfc8439(
    one_time_key: &[u8; NOODLES_PAD_MAC_KEY_LEN],
    message: &[u8],
) -> Result<[u8; NOODLES_TAG_LEN], NoodlesError> {
    const LIMB_MASK: u64 = 0x03FF_FFFF;
    const LIMB_MASK_U128: u128 = 0x03FF_FFFF;

    let r0: u64 = u64::from(read_le_u32_checked(one_time_key, 0)?) & 0x03FF_FFFF;
    let r1: u64 = (u64::from(read_le_u32_checked(one_time_key, 3)?).wrapping_shr(2)) & 0x03FF_FF03;
    let r2: u64 = (u64::from(read_le_u32_checked(one_time_key, 6)?).wrapping_shr(4)) & 0x03FF_C0FF;
    let r3: u64 = (u64::from(read_le_u32_checked(one_time_key, 9)?).wrapping_shr(6)) & 0x03F0_3FFF;
    let r4: u64 = (u64::from(read_le_u32_checked(one_time_key, 12)?).wrapping_shr(8)) & 0x000F_FFFF;

    let s1 = r1.wrapping_mul(5);
    let s2 = r2.wrapping_mul(5);
    let s3 = r3.wrapping_mul(5);
    let s4 = r4.wrapping_mul(5);

    let (mut h0, mut h1, mut h2, mut h3, mut h4): (u64, u64, u64, u64, u64) = (0, 0, 0, 0, 0);

    for raw_block in message.chunks(16) {
        let mut block = [0u8; 16];
        for (dst, &src) in block.iter_mut().zip(raw_block.iter()) {
            *dst = src;
        }
        let hibit: u64 = if raw_block.len() == 16 {
            1u64.wrapping_shl(24)
        } else {
            if let Some(pad_slot) = block.get_mut(raw_block.len()) {
                *pad_slot = 0x01;
            }
            0
        };

        h0 = h0.wrapping_add(u64::from(read_le_u32_checked(&block, 0)?) & LIMB_MASK);
        h1 = h1
            .wrapping_add((u64::from(read_le_u32_checked(&block, 3)?).wrapping_shr(2)) & LIMB_MASK);
        h2 = h2
            .wrapping_add((u64::from(read_le_u32_checked(&block, 6)?).wrapping_shr(4)) & LIMB_MASK);
        h3 = h3
            .wrapping_add((u64::from(read_le_u32_checked(&block, 9)?).wrapping_shr(6)) & LIMB_MASK);
        h4 = h4.wrapping_add((u64::from(read_le_u32_checked(&block, 12)?).wrapping_shr(8)) | hibit);

        let (h0_w, h1_w, h2_w, h3_w, h4_w) = (
            u128::from(h0),
            u128::from(h1),
            u128::from(h2),
            u128::from(h3),
            u128::from(h4),
        );

        let d0 = h0_w
            .wrapping_mul(u128::from(r0))
            .wrapping_add(h1_w.wrapping_mul(u128::from(s4)))
            .wrapping_add(h2_w.wrapping_mul(u128::from(s3)))
            .wrapping_add(h3_w.wrapping_mul(u128::from(s2)))
            .wrapping_add(h4_w.wrapping_mul(u128::from(s1)));
        let mut d1 = h0_w
            .wrapping_mul(u128::from(r1))
            .wrapping_add(h1_w.wrapping_mul(u128::from(r0)))
            .wrapping_add(h2_w.wrapping_mul(u128::from(s4)))
            .wrapping_add(h3_w.wrapping_mul(u128::from(s3)))
            .wrapping_add(h4_w.wrapping_mul(u128::from(s2)));
        let mut d2 = h0_w
            .wrapping_mul(u128::from(r2))
            .wrapping_add(h1_w.wrapping_mul(u128::from(r1)))
            .wrapping_add(h2_w.wrapping_mul(u128::from(r0)))
            .wrapping_add(h3_w.wrapping_mul(u128::from(s4)))
            .wrapping_add(h4_w.wrapping_mul(u128::from(s3)));
        let mut d3 = h0_w
            .wrapping_mul(u128::from(r3))
            .wrapping_add(h1_w.wrapping_mul(u128::from(r2)))
            .wrapping_add(h2_w.wrapping_mul(u128::from(r1)))
            .wrapping_add(h3_w.wrapping_mul(u128::from(r0)))
            .wrapping_add(h4_w.wrapping_mul(u128::from(s4)));
        let mut d4 = h0_w
            .wrapping_mul(u128::from(r4))
            .wrapping_add(h1_w.wrapping_mul(u128::from(r3)))
            .wrapping_add(h2_w.wrapping_mul(u128::from(r2)))
            .wrapping_add(h3_w.wrapping_mul(u128::from(r1)))
            .wrapping_add(h4_w.wrapping_mul(u128::from(r0)));

        let c0 = d0.wrapping_shr(26);
        h0 = u64::try_from(d0 & LIMB_MASK_U128).unwrap_or(0);
        d1 = d1.wrapping_add(c0);

        let c1 = d1.wrapping_shr(26);
        h1 = u64::try_from(d1 & LIMB_MASK_U128).unwrap_or(0);
        d2 = d2.wrapping_add(c1);

        let c2 = d2.wrapping_shr(26);
        h2 = u64::try_from(d2 & LIMB_MASK_U128).unwrap_or(0);
        d3 = d3.wrapping_add(c2);

        let c3 = d3.wrapping_shr(26);
        h3 = u64::try_from(d3 & LIMB_MASK_U128).unwrap_or(0);
        d4 = d4.wrapping_add(c3);

        let c4 = d4.wrapping_shr(26);
        h4 = u64::try_from(d4 & LIMB_MASK_U128).unwrap_or(0);
        h0 = h0.wrapping_add(u64::try_from(c4.wrapping_mul(5)).unwrap_or(0));

        let cf = h0.wrapping_shr(26);
        h0 &= LIMB_MASK;
        h1 = h1.wrapping_add(cf);
    }

    let c = h1.wrapping_shr(26);
    h1 &= LIMB_MASK;
    h2 = h2.wrapping_add(c);
    let c = h2.wrapping_shr(26);
    h2 &= LIMB_MASK;
    h3 = h3.wrapping_add(c);
    let c = h3.wrapping_shr(26);
    h3 &= LIMB_MASK;
    h4 = h4.wrapping_add(c);
    let c = h4.wrapping_shr(26);
    h4 &= LIMB_MASK;
    h0 = h0.wrapping_add(c.wrapping_mul(5));
    let c = h0.wrapping_shr(26);
    h0 &= LIMB_MASK;
    h1 = h1.wrapping_add(c);

    let mut g0 = h0.wrapping_add(5);
    let cg0 = g0.wrapping_shr(26);
    g0 &= LIMB_MASK;
    let mut g1 = h1.wrapping_add(cg0);
    let cg1 = g1.wrapping_shr(26);
    g1 &= LIMB_MASK;
    let mut g2 = h2.wrapping_add(cg1);
    let cg2 = g2.wrapping_shr(26);
    g2 &= LIMB_MASK;
    let mut g3 = h3.wrapping_add(cg2);
    let cg3 = g3.wrapping_shr(26);
    g3 &= LIMB_MASK;
    let g4 = h4.wrapping_add(cg3).wrapping_sub(1u64.wrapping_shl(26));

    let select_g_mask = (g4.wrapping_shr(63)).wrapping_sub(1);
    let keep_h_mask = !select_g_mask;
    h0 = (h0 & keep_h_mask) | (g0 & select_g_mask);
    h1 = (h1 & keep_h_mask) | (g1 & select_g_mask);
    h2 = (h2 & keep_h_mask) | (g2 & select_g_mask);
    h3 = (h3 & keep_h_mask) | (g3 & select_g_mask);
    h4 = (h4 & keep_h_mask) | (g4 & select_g_mask);

    let mut f0 = (h0 | h1.wrapping_shl(26)) & 0xFFFF_FFFF;
    let mut f1 = (h1.wrapping_shr(6) | h2.wrapping_shl(20)) & 0xFFFF_FFFF;
    let mut f2 = (h2.wrapping_shr(12) | h3.wrapping_shl(14)) & 0xFFFF_FFFF;
    let mut f3 = (h3.wrapping_shr(18) | h4.wrapping_shl(8)) & 0xFFFF_FFFF;

    f0 = f0.wrapping_add(u64::from(read_le_u32_checked(one_time_key, 16)?));
    f1 = f1
        .wrapping_add(u64::from(read_le_u32_checked(one_time_key, 20)?))
        .wrapping_add(f0.wrapping_shr(32));
    f2 = f2
        .wrapping_add(u64::from(read_le_u32_checked(one_time_key, 24)?))
        .wrapping_add(f1.wrapping_shr(32));
    f3 = f3
        .wrapping_add(u64::from(read_le_u32_checked(one_time_key, 28)?))
        .wrapping_add(f2.wrapping_shr(32));

    let (w0, w1, w2, w3) = (
        f0.to_le_bytes(),
        f1.to_le_bytes(),
        f2.to_le_bytes(),
        f3.to_le_bytes(),
    );
    Ok([
        w0[0], w0[1], w0[2], w0[3], w1[0], w1[1], w1[2], w1[3], w2[0], w2[1], w2[2], w2[3], w3[0],
        w3[1], w3[2], w3[3],
    ])
}

pub fn verify_poly1305_tag_constant_time(
    expected_tag: &[u8; NOODLES_TAG_LEN],
    received_tag: &[u8; NOODLES_TAG_LEN],
) -> bool {
    let mut diff: u8 = 0;
    for (&a, &b) in expected_tag.iter().zip(received_tag.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

#[cfg_attr(any(test, debug_assertions), derive(Debug))]
#[derive(Copy, Clone, PartialEq, Eq)]
pub enum NoodlesResetAction {
    NoPeerPacketYet = 0,
    NormalConfirmation = 1,
    RequestTrafficLightReset = 2,
    ConfirmTrafficLightReset = 3,
}

impl NoodlesResetAction {
    pub fn from_wire_bits(raw_bits: u8) -> Result<NoodlesResetAction, NoodlesError> {
        match raw_bits {
            0 => Ok(NoodlesResetAction::NoPeerPacketYet),
            1 => Ok(NoodlesResetAction::NormalConfirmation),
            2 => Ok(NoodlesResetAction::RequestTrafficLightReset),
            3 => Ok(NoodlesResetAction::ConfirmTrafficLightReset),
            _ => Err(NoodlesError::PacketResetActionInvalid),
        }
    }

    pub const fn to_wire_bits(self) -> u8 {
        self as u8
    }
}

#[cfg_attr(any(test, debug_assertions), derive(Debug))]
#[derive(Copy, Clone, PartialEq, Eq)]
pub struct NoodlesOutboundFrameMeta {
    pub frame_pad_index: NoodlesPadLineIndex,
    pub frame_sender_id: NoodlesCollaboratorId,
    pub frame_timestamp_mod_4096: u16,
    pub frame_confirmed_index_low6: u8,
    pub frame_reset_action: NoodlesResetAction,
    pub frame_confirmed_rolling_byte: u8,
}

#[cfg_attr(any(test, debug_assertions), derive(Debug))]
#[derive(Copy, Clone, PartialEq, Eq)]
pub struct NoodlesPacketHeader {
    pub header_pad_index: NoodlesPadLineIndex,
    pub header_sender_id: NoodlesCollaboratorId,
    pub header_timestamp_mod_4096: u16,
}

#[cfg_attr(any(test, debug_assertions), derive(Debug))]
#[derive(Copy, Clone, PartialEq, Eq)]
pub struct NoodlesDecodedPacket {
    pub decoded_pad_index: NoodlesPadLineIndex,
    pub decoded_sender_id: NoodlesCollaboratorId,
    pub decoded_timestamp_mod_4096: u16,
    pub decoded_confirmed_index_low6: u8,
    pub decoded_reset_action: NoodlesResetAction,
    pub decoded_confirmed_rolling_byte: u8,
    pub decoded_payload_bytes: [u8; NOODLES_PAYLOAD_LEN],
    pub decoded_payload_len: usize,
}

impl NoodlesDecodedPacket {
    pub fn read_decoded_message_str(&self) -> Result<&str, NoodlesError> {
        let slice = self
            .decoded_payload_bytes
            .get(..self.decoded_payload_len)
            .ok_or(NoodlesError::PacketPayloadInvalidUtf8)?;
        std::str::from_utf8(slice).map_err(|_| NoodlesError::PacketPayloadInvalidUtf8)
    }
}

pub fn read_current_timestamp_mod_4096_secs() -> Result<u16, NoodlesError> {
    let duration = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| NoodlesError::ClockBeforeUnixEpoch)?;
    let rem = duration
        .as_secs()
        .checked_rem(NOODLES_TIMESTAMP_MODULUS_SECS)
        .ok_or(NoodlesError::ClockBeforeUnixEpoch)?;
    u16::try_from(rem).map_err(|_| NoodlesError::ClockBeforeUnixEpoch)
}

pub fn check_timestamp_mod_4096_within_window(
    local_now_mod_4096: u16,
    packet_ts_mod_4096: u16,
) -> Result<(), NoodlesError> {
    let now_m = local_now_mod_4096 & NOODLES_TIMESTAMP_12BIT_MASK;
    let pkt_m = packet_ts_mod_4096 & NOODLES_TIMESTAMP_12BIT_MASK;
    let fwd = now_m.wrapping_sub(pkt_m) & NOODLES_TIMESTAMP_12BIT_MASK;
    let bwd = pkt_m.wrapping_sub(now_m) & NOODLES_TIMESTAMP_12BIT_MASK;
    if fwd.min(bwd) > NOODLES_TIMESTAMP_WINDOW_SECS {
        return Err(NoodlesError::PacketTimestampOutsideWindow);
    }
    Ok(())
}

pub fn compute_packet_rolling_fingerprint(
    pad_index: NoodlesPadLineIndex,
    zero_padded_payload: &[u8; NOODLES_PAYLOAD_LEN],
) -> Result<u8, NoodlesError> {
    let idx_bytes = pad_index.read_pad_index_bytes()?;
    let mut state: u8 = 0xA5;
    for &b in idx_bytes.iter() {
        state = NOODLES_PEARSON_TABLE
            .get(usize::from(state ^ b))
            .copied()
            .unwrap_or(0);
    }
    for &b in zero_padded_payload.iter() {
        state = NOODLES_PEARSON_TABLE
            .get(usize::from(state ^ b))
            .copied()
            .unwrap_or(0);
    }
    Ok(state)
}

pub fn parse_noodles_packet_header_fail_fast(
    raw_datagram: &[u8],
    local_now_mod_4096: u16,
) -> Result<NoodlesPacketHeader, NoodlesError> {
    if raw_datagram.len() != NOODLES_PACKET_SIZE {
        return Err(NoodlesError::PacketWrongLength);
    }
    let (idx_bytes, packed_u16) = match raw_datagram.get(0..NOODLES_HEADER_LEN) {
        Some([i0, i1, i2, i3, s0, s1]) => ([*i0, *i1, *i2, *i3], u16::from_be_bytes([*s0, *s1])),
        _ => return Err(NoodlesError::PacketWrongLength),
    };
    let raw_sender = u8::try_from(packed_u16.wrapping_shr(NOODLES_SENDER_ID_BIT_SHIFT))
        .map_err(|_| NoodlesError::PacketUnknownSenderId)?;
    let sender_id = NoodlesCollaboratorId::parse_collaborator_id_u8(raw_sender)
        .map_err(|_| NoodlesError::PacketUnknownSenderId)?;
    let pkt_ts = packed_u16 & NOODLES_TIMESTAMP_12BIT_MASK;
    check_timestamp_mod_4096_within_window(local_now_mod_4096, pkt_ts)?;
    Ok(NoodlesPacketHeader {
        header_pad_index: NoodlesPadLineIndex::from_pad_index_bytes(idx_bytes),
        header_sender_id: sender_id,
        header_timestamp_mod_4096: pkt_ts,
    })
}

pub fn encode_noodles_otp_packet(
    frame_meta: &NoodlesOutboundFrameMeta,
    utf8_message_text: &str,
    pad_line: &[u8; NOODLES_PAD_LINE_SIZE],
    out_packet: &mut [u8; NOODLES_PACKET_SIZE],
) -> Result<[u8; NOODLES_PAYLOAD_LEN], NoodlesError> {
    let msg_bytes = utf8_message_text.as_bytes();
    if msg_bytes.len() > NOODLES_PAYLOAD_LEN {
        return Err(NoodlesError::PacketPayloadTooLong);
    }
    if msg_bytes.contains(&0x00) {
        return Err(NoodlesError::PacketPayloadContainsNulByte);
    }
    if utf8_message_text
        .chars()
        .any(is_noodles_forbidden_terminal_char)
    {
        return Err(NoodlesError::PacketPayloadContainsControlChar);
    }

    let idx_bytes = frame_meta.frame_pad_index.read_pad_index_bytes()?;
    let sender_u8 = frame_meta.frame_sender_id.read_collaborator_id_u8()?;
    let packed_st = (u16::from(sender_u8).wrapping_shl(NOODLES_SENDER_ID_BIT_SHIFT))
        | (frame_meta.frame_timestamp_mod_4096 & NOODLES_TIMESTAMP_12BIT_MASK);
    let st_bytes = packed_st.to_be_bytes();

    let mut plaintext_payload = [0u8; NOODLES_PAYLOAD_LEN];
    for (dst, &src) in plaintext_payload.iter_mut().zip(msg_bytes.iter()) {
        *dst = src;
    }

    let mut plaintext_body = [0u8; NOODLES_ENCRYPTED_BODY_LEN];
    let packed_ca = ((frame_meta.frame_confirmed_index_low6 & NOODLES_INDEX_LOW6_MASK)
        .wrapping_shl(2))
        | (frame_meta.frame_reset_action.to_wire_bits() & NOODLES_RESET_ACTION_MASK);
    if let Some(slot) = plaintext_body.get_mut(NOODLES_BODY_CONFIRM_ACTION_INDEX) {
        *slot = packed_ca;
    }
    if let Some(slot) = plaintext_body.get_mut(NOODLES_BODY_ROLLING_CHECK_INDEX) {
        *slot = frame_meta.frame_confirmed_rolling_byte;
    }
    if let Some(dst_slice) =
        plaintext_body.get_mut(NOODLES_BODY_PAYLOAD_INDEX..NOODLES_ENCRYPTED_BODY_LEN)
    {
        for (dst, &src) in dst_slice.iter_mut().zip(plaintext_payload.iter()) {
            *dst = src;
        }
    }

    if let Some(hdr_dst) = out_packet.get_mut(NOODLES_HEADER_INDEX_OFFSET..NOODLES_HEADER_INDEX_LEN)
    {
        for (dst, &src) in hdr_dst.iter_mut().zip(idx_bytes.iter()) {
            *dst = src;
        }
    }
    if let Some(st_dst) = out_packet.get_mut(NOODLES_HEADER_SENDER_TIME_OFFSET..NOODLES_HEADER_LEN)
    {
        for (dst, &src) in st_dst.iter_mut().zip(st_bytes.iter()) {
            *dst = src;
        }
    }

    let pad_xor = pad_line
        .get(0..NOODLES_PAD_XOR_LEN)
        .ok_or(NoodlesError::InternalPoly1305ArithmeticFailed)?;
    let cipher_dst = out_packet
        .get_mut(NOODLES_ENCRYPTED_BODY_OFFSET..NOODLES_MAC_COVERED_LEN)
        .ok_or(NoodlesError::InternalPoly1305ArithmeticFailed)?;
    for ((dst, &plain), &pad_byte) in cipher_dst
        .iter_mut()
        .zip(plaintext_body.iter())
        .zip(pad_xor.iter())
    {
        *dst = plain ^ pad_byte;
    }

    let mac_key_slice = pad_line
        .get(NOODLES_PAD_MAC_KEY_OFFSET..NOODLES_PAD_LINE_SIZE)
        .ok_or(NoodlesError::InternalPoly1305ArithmeticFailed)?;
    let mut mac_key = [0u8; NOODLES_PAD_MAC_KEY_LEN];
    for (dst, &src) in mac_key.iter_mut().zip(mac_key_slice.iter()) {
        *dst = src;
    }
    let mac_input = out_packet
        .get(0..NOODLES_MAC_COVERED_LEN)
        .ok_or(NoodlesError::InternalPoly1305ArithmeticFailed)?;
    let tag = compute_poly1305_tag_rfc8439(&mac_key, mac_input)?;
    if let Some(tag_dst) = out_packet.get_mut(NOODLES_TAG_OFFSET..NOODLES_PACKET_SIZE) {
        for (dst, &src) in tag_dst.iter_mut().zip(tag.iter()) {
            *dst = src;
        }
    }
    Ok(plaintext_payload)
}

pub fn authenticate_and_decode_noodles_packet(
    raw_datagram: &[u8],
    header: NoodlesPacketHeader,
    pad_line: &[u8; NOODLES_PAD_LINE_SIZE],
) -> Result<NoodlesDecodedPacket, NoodlesError> {
    if raw_datagram.len() != NOODLES_PACKET_SIZE {
        return Err(NoodlesError::PacketWrongLength);
    }

    let mac_key_slice = pad_line
        .get(NOODLES_PAD_MAC_KEY_OFFSET..NOODLES_PAD_LINE_SIZE)
        .ok_or(NoodlesError::InternalPoly1305ArithmeticFailed)?;
    let mut mac_key = [0u8; NOODLES_PAD_MAC_KEY_LEN];
    for (dst, &src) in mac_key.iter_mut().zip(mac_key_slice.iter()) {
        *dst = src;
    }
    let mac_input = raw_datagram
        .get(0..NOODLES_MAC_COVERED_LEN)
        .ok_or(NoodlesError::PacketWrongLength)?;
    let expected_tag = compute_poly1305_tag_rfc8439(&mac_key, mac_input)?;

    let wire_tag_slice = raw_datagram
        .get(NOODLES_TAG_OFFSET..NOODLES_PACKET_SIZE)
        .ok_or(NoodlesError::PacketWrongLength)?;
    let mut received_tag = [0u8; NOODLES_TAG_LEN];
    for (dst, &src) in received_tag.iter_mut().zip(wire_tag_slice.iter()) {
        *dst = src;
    }
    if !verify_poly1305_tag_constant_time(&expected_tag, &received_tag) {
        return Err(NoodlesError::PacketPoly1305AuthFailed);
    }

    let cipher_slice = raw_datagram
        .get(NOODLES_ENCRYPTED_BODY_OFFSET..NOODLES_MAC_COVERED_LEN)
        .ok_or(NoodlesError::PacketWrongLength)?;
    let pad_xor = pad_line
        .get(0..NOODLES_PAD_XOR_LEN)
        .ok_or(NoodlesError::InternalPoly1305ArithmeticFailed)?;
    let mut decrypted = [0u8; NOODLES_ENCRYPTED_BODY_LEN];
    for ((dst, &c), &p) in decrypted
        .iter_mut()
        .zip(cipher_slice.iter())
        .zip(pad_xor.iter())
    {
        *dst = c ^ p;
    }

    let confirm_action_byte = *decrypted
        .get(NOODLES_BODY_CONFIRM_ACTION_INDEX)
        .ok_or(NoodlesError::PacketResetActionInvalid)?;
    let confirmed_low6 = confirm_action_byte.wrapping_shr(2) & NOODLES_INDEX_LOW6_MASK;
    let reset_action =
        NoodlesResetAction::from_wire_bits(confirm_action_byte & NOODLES_RESET_ACTION_MASK)?;
    let confirmed_rolling_byte = *decrypted
        .get(NOODLES_BODY_ROLLING_CHECK_INDEX)
        .ok_or(NoodlesError::PacketResetActionInvalid)?;

    let mut payload_bytes = [0u8; NOODLES_PAYLOAD_LEN];
    if let Some(src_payload) = decrypted.get(NOODLES_BODY_PAYLOAD_INDEX..NOODLES_ENCRYPTED_BODY_LEN)
    {
        for (dst, &src) in payload_bytes.iter_mut().zip(src_payload.iter()) {
            *dst = src;
        }
    }

    let mut payload_len: usize = NOODLES_PAYLOAD_LEN;
    let mut seen_zero: bool = false;
    for (idx, &b) in payload_bytes.iter().enumerate() {
        if b == 0x00 {
            if !seen_zero {
                seen_zero = true;
                payload_len = idx;
            }
        } else if seen_zero {
            return Err(NoodlesError::PacketPayloadNonZeroAfterPadding);
        }
    }

    let text_slice = payload_bytes
        .get(..payload_len)
        .ok_or(NoodlesError::PacketPayloadInvalidUtf8)?;
    let decoded_text: &str =
        std::str::from_utf8(text_slice).map_err(|_| NoodlesError::PacketPayloadInvalidUtf8)?;
    if decoded_text.chars().any(is_noodles_forbidden_terminal_char) {
        return Err(NoodlesError::PacketPayloadContainsControlChar);
    }

    Ok(NoodlesDecodedPacket {
        decoded_pad_index: header.header_pad_index,
        decoded_sender_id: header.header_sender_id,
        decoded_timestamp_mod_4096: header.header_timestamp_mod_4096,
        decoded_confirmed_index_low6: confirmed_low6,
        decoded_reset_action: reset_action,
        decoded_confirmed_rolling_byte: confirmed_rolling_byte,
        decoded_payload_bytes: payload_bytes,
        decoded_payload_len: payload_len,
    })
}

// =============================================================================
// PART 7: PER-PEER SESSION STATE MACHINE (STOP-LIGHT, ESCROW & TWO-PARTY RESET)
// =============================================================================

#[cfg_attr(any(test, debug_assertions), derive(Debug))]
#[derive(Copy, Clone, PartialEq, Eq)]
pub enum NoodlesTrafficLightState {
    Untested,
    Healthy,
    Broken,
    ResetRequestedBySelf,
    ResetRequestedByPeer,
}

#[cfg_attr(any(test, debug_assertions), derive(Debug))]
#[derive(Copy, Clone, PartialEq, Eq)]
pub enum NoodlesResetControlDirective {
    SendResetRequest,
    SendResetConfirmAndAnnounce,
}

#[cfg_attr(any(test, debug_assertions), derive(Debug))]
#[derive(Copy, Clone, PartialEq, Eq)]
pub enum NoodlesSessionDeliveryEvent {
    ChatMessage(NoodlesDecodedPacket),
    PeerRequestedReset,
    ResetCompleted,
    ResetCompletedSendConfirm,
}

pub const NOODLES_DELIVERY_BATCH_CAPACITY: usize = NOODLES_ESCROW_CAPACITY + 1;

#[cfg_attr(any(test, debug_assertions), derive(Debug))]
#[derive(Copy, Clone)]
pub struct NoodlesDeliveryBatch {
    batch_events: [Option<NoodlesSessionDeliveryEvent>; NOODLES_DELIVERY_BATCH_CAPACITY],
    batch_len: usize,
}

impl NoodlesDeliveryBatch {
    pub fn create_empty_delivery_batch() -> NoodlesDeliveryBatch {
        NoodlesDeliveryBatch {
            batch_events: [None; NOODLES_DELIVERY_BATCH_CAPACITY],
            batch_len: 0,
        }
    }

    fn push_delivery_event(&mut self, event: NoodlesSessionDeliveryEvent) {
        if let Some(slot) = self.batch_events.get_mut(self.batch_len) {
            *slot = Some(event);
            self.batch_len = self.batch_len.saturating_add(1);
        }
    }

    pub fn read_delivery_batch_len(&self) -> usize {
        self.batch_len
    }

    pub fn read_delivery_event_at(&self, index: usize) -> Option<NoodlesSessionDeliveryEvent> {
        if index >= self.batch_len {
            return None;
        }
        self.batch_events.get(index).copied().flatten()
    }
}

#[derive(Copy, Clone)]
struct EscrowedInboundPacket {
    escrowed_packet: NoodlesDecodedPacket,
    escrowed_index_u32: u32,
    escrowed_arrived_millis: u64,
}

pub struct NoodlesPeerSessionState {
    traffic_light_state: NoodlesTrafficLightState,
    has_received_any_rx_packet: bool,
    has_authenticated_any_rx_packet: bool,
    highest_authenticated_rx_u32: u32,
    rx_prune_cursor_u32: u32,
    expected_next_rx_u32: u32,
    last_confirmed_rx_index_low6: u8,
    rx_rolling_check_byte: u8,
    tx_rolling_check_byte: u8,
    inbound_gap_detected: bool,
    outbound_chain_mismatch: bool,
    outbound_confirmation_ring: [Option<u8>; NOODLES_CONFIRMATION_RING_SLOTS],
    escrow_slots: [Option<EscrowedInboundPacket>; NOODLES_ESCROW_CAPACITY],
}

impl NoodlesPeerSessionState {
    pub fn create_initial_peer_session_state(
        initial_rx_prune_cursor_u32: u32,
    ) -> NoodlesPeerSessionState {
        NoodlesPeerSessionState {
            traffic_light_state: NoodlesTrafficLightState::Untested,
            has_received_any_rx_packet: false,
            has_authenticated_any_rx_packet: false,
            highest_authenticated_rx_u32: 0,
            rx_prune_cursor_u32: initial_rx_prune_cursor_u32,
            expected_next_rx_u32: 0,
            last_confirmed_rx_index_low6: 0,
            rx_rolling_check_byte: 0,
            tx_rolling_check_byte: 0,
            inbound_gap_detected: false,
            outbound_chain_mismatch: false,
            outbound_confirmation_ring: [None; NOODLES_CONFIRMATION_RING_SLOTS],
            escrow_slots: [None; NOODLES_ESCROW_CAPACITY],
        }
    }

    pub fn read_peer_traffic_light_state(&self) -> NoodlesTrafficLightState {
        self.traffic_light_state
    }

    pub fn read_highest_authenticated_rx_u32(&self) -> u32 {
        self.highest_authenticated_rx_u32
    }

    pub fn borrow_rx_prune_cursor_mut(&mut self) -> &mut u32 {
        &mut self.rx_prune_cursor_u32
    }

    pub fn check_inbound_index_within_lookback(
        &self,
        candidate_index: NoodlesPadLineIndex,
    ) -> Result<(), NoodlesError> {
        if !self.has_authenticated_any_rx_packet {
            return Ok(());
        }
        let candidate_u32 = candidate_index.read_pad_index_u32()?;
        let min_allowed = self
            .highest_authenticated_rx_u32
            .saturating_sub(NOODLES_MAX_OUT_OF_ORDER_LOOKBACK);
        if candidate_u32 < min_allowed {
            return Err(NoodlesError::PacketIndexOlderThanLookback);
        }
        Ok(())
    }

    pub fn read_outbound_confirmation_fields(
        &self,
        explicit_control_action: Option<NoodlesResetAction>,
    ) -> (u8, NoodlesResetAction, u8) {
        if let Some(control_action) = explicit_control_action {
            return (
                self.last_confirmed_rx_index_low6,
                control_action,
                self.rx_rolling_check_byte,
            );
        }
        if self.has_received_any_rx_packet {
            (
                self.last_confirmed_rx_index_low6,
                NoodlesResetAction::NormalConfirmation,
                self.rx_rolling_check_byte,
            )
        } else {
            (0, NoodlesResetAction::NoPeerPacketYet, 0)
        }
    }

    pub fn record_outbound_sent_packet(
        &mut self,
        sent_pad_index: NoodlesPadLineIndex,
        zero_padded_payload: &[u8; NOODLES_PAYLOAD_LEN],
        sent_reset_action: NoodlesResetAction,
    ) -> Result<(), NoodlesError> {
        if matches!(
            sent_reset_action,
            NoodlesResetAction::RequestTrafficLightReset
                | NoodlesResetAction::ConfirmTrafficLightReset
        ) {
            return Ok(());
        }
        let fp = compute_packet_rolling_fingerprint(sent_pad_index, zero_padded_payload)?;
        self.tx_rolling_check_byte ^= fp;
        let low6 = usize::from(sent_pad_index.read_pad_index_low6()?);
        if let Some(ring_slot) = self.outbound_confirmation_ring.get_mut(low6) {
            *ring_slot = Some(self.tx_rolling_check_byte);
        }
        Ok(())
    }

    pub fn initiate_or_confirm_local_reset(&mut self) -> NoodlesResetControlDirective {
        if self.traffic_light_state == NoodlesTrafficLightState::ResetRequestedByPeer {
            self.reset_rolling_chain_to_healthy();
            NoodlesResetControlDirective::SendResetConfirmAndAnnounce
        } else {
            self.traffic_light_state = NoodlesTrafficLightState::ResetRequestedBySelf;
            NoodlesResetControlDirective::SendResetRequest
        }
    }

    fn reset_rolling_chain_to_healthy(&mut self) {
        self.tx_rolling_check_byte = 0;
        self.rx_rolling_check_byte = 0;
        self.last_confirmed_rx_index_low6 = 0;
        self.has_received_any_rx_packet = false;
        self.inbound_gap_detected = false;
        self.outbound_chain_mismatch = false;
        self.outbound_confirmation_ring = [None; NOODLES_CONFIRMATION_RING_SLOTS];
        self.traffic_light_state = NoodlesTrafficLightState::Healthy;
    }

    fn apply_delivered_packet_to_state(
        &mut self,
        packet: NoodlesDecodedPacket,
        batch: &mut NoodlesDeliveryBatch,
    ) -> Result<(), NoodlesError> {
        match packet.decoded_reset_action {
            NoodlesResetAction::NoPeerPacketYet => {
                let fp = compute_packet_rolling_fingerprint(
                    packet.decoded_pad_index,
                    &packet.decoded_payload_bytes,
                )?;
                self.rx_rolling_check_byte ^= fp;
                self.last_confirmed_rx_index_low6 =
                    packet.decoded_pad_index.read_pad_index_low6()?;
                self.has_received_any_rx_packet = true;
                if packet.decoded_payload_len > 0 {
                    batch.push_delivery_event(NoodlesSessionDeliveryEvent::ChatMessage(packet));
                }
            }
            NoodlesResetAction::NormalConfirmation => {
                let ring_idx = usize::from(packet.decoded_confirmed_index_low6);
                let ring_matches = matches!(
                    self.outbound_confirmation_ring.get(ring_idx),
                    Some(Some(expected)) if *expected == packet.decoded_confirmed_rolling_byte
                );
                if ring_matches {
                    self.outbound_chain_mismatch = false;
                    if !self.inbound_gap_detected
                        && matches!(
                            self.traffic_light_state,
                            NoodlesTrafficLightState::Untested | NoodlesTrafficLightState::Healthy
                        )
                    {
                        self.traffic_light_state = NoodlesTrafficLightState::Healthy;
                    }
                } else {
                    self.outbound_chain_mismatch = true;
                    if matches!(
                        self.traffic_light_state,
                        NoodlesTrafficLightState::Untested | NoodlesTrafficLightState::Healthy
                    ) {
                        self.traffic_light_state = NoodlesTrafficLightState::Broken;
                    }
                }
                let fp = compute_packet_rolling_fingerprint(
                    packet.decoded_pad_index,
                    &packet.decoded_payload_bytes,
                )?;
                self.rx_rolling_check_byte ^= fp;
                self.last_confirmed_rx_index_low6 =
                    packet.decoded_pad_index.read_pad_index_low6()?;
                self.has_received_any_rx_packet = true;
                if packet.decoded_payload_len > 0 {
                    batch.push_delivery_event(NoodlesSessionDeliveryEvent::ChatMessage(packet));
                }
            }
            NoodlesResetAction::RequestTrafficLightReset => {
                if self.traffic_light_state == NoodlesTrafficLightState::ResetRequestedBySelf {
                    self.reset_rolling_chain_to_healthy();
                    batch.push_delivery_event(
                        NoodlesSessionDeliveryEvent::ResetCompletedSendConfirm,
                    );
                } else {
                    self.traffic_light_state = NoodlesTrafficLightState::ResetRequestedByPeer;
                    batch.push_delivery_event(NoodlesSessionDeliveryEvent::PeerRequestedReset);
                }
            }
            NoodlesResetAction::ConfirmTrafficLightReset => {
                if self.traffic_light_state == NoodlesTrafficLightState::ResetRequestedBySelf {
                    self.reset_rolling_chain_to_healthy();
                    batch.push_delivery_event(NoodlesSessionDeliveryEvent::ResetCompleted);
                }
            }
        }
        Ok(())
    }

    fn take_escrowed_packet_by_index(
        &mut self,
        target_index_u32: u32,
    ) -> Option<NoodlesDecodedPacket> {
        for slot in self.escrow_slots.iter_mut() {
            if let Some(entry) = slot
                && entry.escrowed_index_u32 == target_index_u32
            {
                let pkt = entry.escrowed_packet;
                *slot = None;
                return Some(pkt);
            }
        }
        None
    }

    fn take_lowest_escrowed_packet(&mut self) -> Option<(u32, NoodlesDecodedPacket)> {
        let mut best_slot_idx: Option<usize> = None;
        let mut best_index_u32: u32 = u32::MAX;
        for (slot_idx, slot) in self.escrow_slots.iter().enumerate() {
            if let Some(entry) = slot
                && (best_slot_idx.is_none() || entry.escrowed_index_u32 < best_index_u32)
            {
                best_slot_idx = Some(slot_idx);
                best_index_u32 = entry.escrowed_index_u32;
            }
        }
        if let Some(idx) = best_slot_idx
            && let Some(slot_ref) = self.escrow_slots.get_mut(idx)
            && let Some(entry) = slot_ref.take()
        {
            return Some((entry.escrowed_index_u32, entry.escrowed_packet));
        }
        None
    }

    fn drain_consecutive_escrow(
        &mut self,
        batch: &mut NoodlesDeliveryBatch,
    ) -> Result<(), NoodlesError> {
        for _step in 0..NOODLES_ESCROW_CAPACITY {
            let next_expected = self.expected_next_rx_u32;
            match self.take_escrowed_packet_by_index(next_expected) {
                Some(escrowed_pkt) => {
                    self.expected_next_rx_u32 = next_expected.saturating_add(1);
                    self.apply_delivered_packet_to_state(escrowed_pkt, batch)?;
                }
                None => break,
            }
        }
        Ok(())
    }

    fn mark_inbound_gap_broken(&mut self) {
        self.inbound_gap_detected = true;
        if matches!(
            self.traffic_light_state,
            NoodlesTrafficLightState::Untested | NoodlesTrafficLightState::Healthy
        ) {
            self.traffic_light_state = NoodlesTrafficLightState::Broken;
        }
    }

    pub fn evaluate_authenticated_inbound_packet(
        &mut self,
        packet: NoodlesDecodedPacket,
        now_monotonic_millis: u64,
    ) -> Result<NoodlesDeliveryBatch, NoodlesError> {
        let mut batch = NoodlesDeliveryBatch::create_empty_delivery_batch();
        let pkt_u32 = packet.decoded_pad_index.read_pad_index_u32()?;

        if !self.has_authenticated_any_rx_packet {
            self.has_authenticated_any_rx_packet = true;
            self.highest_authenticated_rx_u32 = pkt_u32;
            self.expected_next_rx_u32 = pkt_u32.saturating_add(1);
            self.apply_delivered_packet_to_state(packet, &mut batch)?;
            return Ok(batch);
        }

        if pkt_u32 > self.highest_authenticated_rx_u32 {
            self.highest_authenticated_rx_u32 = pkt_u32;
        }

        if pkt_u32 == self.expected_next_rx_u32 {
            self.expected_next_rx_u32 = pkt_u32.saturating_add(1);
            self.apply_delivered_packet_to_state(packet, &mut batch)?;
            self.drain_consecutive_escrow(&mut batch)?;
            return Ok(batch);
        }

        if pkt_u32 < self.expected_next_rx_u32 {
            self.apply_delivered_packet_to_state(packet, &mut batch)?;
            return Ok(batch);
        }

        let gap_size = pkt_u32.saturating_sub(self.expected_next_rx_u32);
        let free_slot_idx = self.escrow_slots.iter().position(|s| s.is_none());

        if gap_size <= NOODLES_MAX_OUT_OF_ORDER_LOOKBACK
            && let Some(slot_idx) = free_slot_idx
        {
            if let Some(slot_ref) = self.escrow_slots.get_mut(slot_idx) {
                *slot_ref = Some(EscrowedInboundPacket {
                    escrowed_packet: packet,
                    escrowed_index_u32: pkt_u32,
                    escrowed_arrived_millis: now_monotonic_millis,
                });
            }
            return Ok(batch);
        }

        self.mark_inbound_gap_broken();
        for _step in 0..NOODLES_ESCROW_CAPACITY {
            match self.take_lowest_escrowed_packet() {
                Some((esc_idx, esc_pkt)) => {
                    self.expected_next_rx_u32 = esc_idx.saturating_add(1);
                    self.apply_delivered_packet_to_state(esc_pkt, &mut batch)?;
                }
                None => break,
            }
        }
        self.expected_next_rx_u32 = pkt_u32.saturating_add(1);
        self.apply_delivered_packet_to_state(packet, &mut batch)?;
        Ok(batch)
    }

    pub fn poll_expired_escrow_packets(
        &mut self,
        now_monotonic_millis: u64,
    ) -> Result<NoodlesDeliveryBatch, NoodlesError> {
        let mut batch = NoodlesDeliveryBatch::create_empty_delivery_batch();
        let mut any_expired = false;
        for entry in self.escrow_slots.iter().flatten() {
            if now_monotonic_millis.saturating_sub(entry.escrowed_arrived_millis)
                >= NOODLES_ESCROW_TIMEOUT_MILLIS
            {
                any_expired = true;
                break;
            }
        }
        if !any_expired {
            return Ok(batch);
        }
        self.mark_inbound_gap_broken();
        if let Some((lowest_idx, lowest_pkt)) = self.take_lowest_escrowed_packet() {
            self.expected_next_rx_u32 = lowest_idx.saturating_add(1);
            self.apply_delivered_packet_to_state(lowest_pkt, &mut batch)?;
            self.drain_consecutive_escrow(&mut batch)?;
        }
        Ok(batch)
    }
}

pub fn split_next_utf8_packet_chunk(input_text: &str) -> (&str, &str) {
    if input_text.len() <= NOODLES_PAYLOAD_LEN {
        return (input_text, "");
    }
    let mut split_byte_index: usize = 0;
    for (byte_idx, ch) in input_text.char_indices() {
        let next_end = match byte_idx.checked_add(ch.len_utf8()) {
            Some(end) => end,
            None => break,
        };
        if next_end > NOODLES_PAYLOAD_LEN {
            break;
        }
        split_byte_index = next_end;
    }
    match (
        input_text.get(..split_byte_index),
        input_text.get(split_byte_index..),
    ) {
        (Some(head), Some(tail)) => (head, tail),
        _ => ("", ""),
    }
}

// =============================================================================
// PART 8: CORE UNIT TESTS (TEST MODE ONLY)
// =============================================================================

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation
)]
mod noodles_otp_tests {
    use super::*;
    use std::path::PathBuf;

    struct TempDirGuardForTests {
        dir_path: PathBuf,
    }

    impl TempDirGuardForTests {
        fn create_temp_dir(stem: &str) -> Self {
            let dir_path = std::env::temp_dir().join(format!(
                "simple_noodles_test_{}_{}",
                std::process::id(),
                stem
            ));
            let _ = fs::remove_dir_all(&dir_path);
            fs::create_dir_all(&dir_path).unwrap();
            TempDirGuardForTests { dir_path }
        }
    }

    impl Drop for TempDirGuardForTests {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.dir_path);
        }
    }

    #[test]
    fn ndl_error_enum_is_two_bytes_and_renders_decimal() {
        assert_eq!(std::mem::size_of::<NoodlesError>(), 2);
        let mut buf = [0u8; NOODLES_ERROR_CODE_MAX_DIGITS];
        assert_eq!(
            NoodlesError::PacketPoly1305AuthFailed
                .render_noodles_error_code_decimal(&mut buf)
                .unwrap(),
            "34"
        );
        assert_eq!(
            NoodlesError::TtyRawModeVerifyFailed
                .render_noodles_error_code_decimal(&mut buf)
                .unwrap(),
            "305"
        );
        assert!(NoodlesError::SocketWriteFailed.is_noodles_error_retryable());
        assert!(NoodlesError::TtyReadFailed.is_noodles_error_retryable());
        assert!(!NoodlesError::PacketPoly1305AuthFailed.is_noodles_error_retryable());
    }

    #[test]
    fn ndl_poly1305_matches_rfc8439_section_2_5_2_vector() {
        let key: [u8; 32] = [
            0x85, 0xd6, 0xbe, 0x78, 0x57, 0x55, 0x6d, 0x33, 0x7f, 0x44, 0x52, 0xfe, 0x42, 0xd5,
            0x06, 0xa8, 0x01, 0x03, 0x80, 0x8a, 0xfb, 0x0d, 0xb2, 0xfd, 0x4a, 0xbf, 0xf6, 0xaf,
            0x41, 0x49, 0xf5, 0x1b,
        ];
        let msg = b"Cryptographic Forum Research Group";
        let expected_tag: [u8; 16] = [
            0xa8, 0x06, 0x1d, 0xc1, 0x30, 0x51, 0x36, 0xc6, 0xc2, 0x2b, 0x8b, 0xaf, 0x0c, 0x01,
            0x27, 0xa9,
        ];
        let computed = compute_poly1305_tag_rfc8439(&key, msg).unwrap();
        assert_eq!(computed, expected_tag);
        assert!(verify_poly1305_tag_constant_time(&expected_tag, &computed));
    }

    #[test]
    fn ndl_packet_roundtrip_and_tamper_rejected_with_code_34() {
        let mut pad_line = [0u8; NOODLES_PAD_LINE_SIZE];
        for (i, slot) in pad_line.iter_mut().enumerate() {
            *slot = ((i * 73 + 19) & 0xFF) as u8;
        }
        let meta = NoodlesOutboundFrameMeta {
            frame_pad_index: NoodlesPadLineIndex::from_pad_index_bytes([0, 0, 0, 7]),
            frame_sender_id: NoodlesCollaboratorId::parse_collaborator_id_u8(5).unwrap(),
            frame_timestamp_mod_4096: 1234,
            frame_confirmed_index_low6: 42,
            frame_reset_action: NoodlesResetAction::NormalConfirmation,
            frame_confirmed_rolling_byte: 0x7E,
        };
        let mut wire = [0u8; NOODLES_PACKET_SIZE];
        encode_noodles_otp_packet(&meta, "麺二杯ください！", &pad_line, &mut wire).unwrap();

        let hdr = parse_noodles_packet_header_fail_fast(&wire, 1240).unwrap();
        let decoded = authenticate_and_decode_noodles_packet(&wire, hdr, &pad_line).unwrap();
        assert_eq!(
            decoded.read_decoded_message_str().unwrap(),
            "麺二杯ください！"
        );

        let mut tampered = wire;
        tampered[5] ^= 0x01;
        let hdr_t = parse_noodles_packet_header_fail_fast(&tampered, 1240).unwrap();
        let err = authenticate_and_decode_noodles_packet(&tampered, hdr_t, &pad_line).unwrap_err();
        assert_eq!(err, NoodlesError::PacketPoly1305AuthFailed);
        assert_eq!(err.noodles_error_code(), 34);
    }

    #[test]
    fn ndl_toml_single_field_loader_roundtrip_and_duplicate_key_code_143() {
        let tmp = TempDirGuardForTests::create_temp_dir("toml_dup");
        let cfg_file = tmp.dir_path.join("ramen.toml");
        let cfg_abs =
            NoodlesAbsolutePath::parse_absolute_path_text(cfg_file.to_str().unwrap()).unwrap();
        let send_abs = NoodlesAbsolutePath::parse_absolute_path_text(
            tmp.dir_path.join("alice_to_bob_pad").to_str().unwrap(),
        )
        .unwrap();
        let recv_abs = NoodlesAbsolutePath::parse_absolute_path_text(
            tmp.dir_path.join("bob_to_alice_pad").to_str().unwrap(),
        )
        .unwrap();

        let peer = NoodlesPeerConfigRecord::assemble_validated_peer_record(
            NoodlesIdentityName::parse_identity_name_text("bob").unwrap(),
            NoodlesDisplayName::parse_display_name_text("麺客").unwrap(),
            NoodlesCollaboratorId::parse_collaborator_id_u8(2).unwrap(),
            NoodlesEndpoint::assemble_validated_endpoint(
                NoodlesIpAddress::parse_ipv6_text("2001:db8::2").unwrap(),
                NoodlesUdpPort::parse_udp_port_decimal_text("41002").unwrap(),
            )
            .unwrap(),
            send_abs,
            recv_abs,
        )
        .unwrap();
        let mut roster = NoodlesPeerRoster::create_empty_noodles_peer_roster();
        roster.append_noodles_peer_record(peer).unwrap();
        let cfg = NoodlesAppConfig::assemble_validated_app_config(
            NoodlesIdentityName::parse_identity_name_text("alice").unwrap(),
            NoodlesDisplayName::parse_display_name_text("店主").unwrap(),
            NoodlesCollaboratorId::parse_collaborator_id_u8(1).unwrap(),
            NoodlesEndpoint::assemble_validated_endpoint(
                NoodlesIpAddress::parse_ipv6_text("::").unwrap(),
                NoodlesUdpPort::parse_udp_port_decimal_text("41001").unwrap(),
            )
            .unwrap(),
            NoodlesTuiColorPalette::default_noodles_tui_palette(),
            roster,
        )
        .unwrap();

        write_noodles_app_config_to_toml(&cfg_abs, &cfg).unwrap();
        let loaded = load_noodles_app_config_from_toml(&cfg_abs).unwrap();
        assert_eq!(
            loaded
                .borrow_local_self_display_name()
                .read_display_name_str()
                .unwrap(),
            "店主"
        );

        let mut raw = fs::read_to_string(&cfg_file).unwrap();
        raw.push_str("\nself_port = 49999\n");
        fs::write(&cfg_file, raw).unwrap();
        let err = load_noodles_app_config_from_toml(&cfg_abs).unwrap_err();
        assert_eq!(err, NoodlesError::TomlDuplicateKeyDetected);
        assert_eq!(err.noodles_error_code(), 143);
    }

    #[test]
    fn ndl_bottoms_up_pad_asymmetric_burn_and_replay_rejection_code_164() {
        let tmp = TempDirGuardForTests::create_temp_dir("pad_asym");
        let send_abs = NoodlesAbsolutePath::parse_absolute_path_text(
            tmp.dir_path.join("send_pad").to_str().unwrap(),
        )
        .unwrap();
        let recv_abs = NoodlesAbsolutePath::parse_absolute_path_text(
            tmp.dir_path.join("recv_pad").to_str().unwrap(),
        )
        .unwrap();
        let created = generate_noodles_otp_padset_with_share_copy(
            &send_abs,
            &recv_abs,
            NoodlesPadLineIndex::from_pad_index_bytes([0, 0, 0, 255]),
        )
        .unwrap();
        assert_eq!(created, 256);

        let mut tx_line = [0u8; NOODLES_PAD_LINE_SIZE];
        let idx0 = consume_next_tx_pad_line_destructive(&send_abs, &mut tx_line).unwrap();
        assert_eq!(
            idx0,
            NoodlesPadLineIndex::from_pad_index_bytes([0, 0, 0, 0])
        );

        let mut rx_line = [0u8; NOODLES_PAD_LINE_SIZE];
        read_rx_pad_line_nondestructive(&recv_abs, idx0, &mut rx_line).unwrap();
        assert_eq!(tx_line, rx_line);

        let mut prune_cursor: u32 = 0;
        burn_authenticated_rx_pad_line_and_prune(&recv_abs, idx0, 0, &mut prune_cursor).unwrap();
        let replay = read_rx_pad_line_nondestructive(&recv_abs, idx0, &mut rx_line).unwrap_err();
        assert_eq!(replay, NoodlesError::PadLineNotFound);
        assert_eq!(replay.noodles_error_code(), 164);
    }

    #[test]
    fn ndl_stop_light_gap_turns_broken_and_two_party_reset_restores_healthy() {
        let mut alice = NoodlesPeerSessionState::create_initial_peer_session_state(0);
        let mut bob = NoodlesPeerSessionState::create_initial_peer_session_state(0);
        let alice_id = NoodlesCollaboratorId::parse_collaborator_id_u8(1).unwrap();
        let bob_id = NoodlesCollaboratorId::parse_collaborator_id_u8(2).unwrap();
        let pad = [0x5Au8; NOODLES_PAD_LINE_SIZE];

        let make_pkt = |idx_u32: u32,
                        sender: NoodlesCollaboratorId,
                        text: &str,
                        conf_low6: u8,
                        action: NoodlesResetAction,
                        conf_roll: u8| {
            let meta = NoodlesOutboundFrameMeta {
                frame_pad_index: NoodlesPadLineIndex::from_pad_index_u32(idx_u32),
                frame_sender_id: sender,
                frame_timestamp_mod_4096: 100,
                frame_confirmed_index_low6: conf_low6,
                frame_reset_action: action,
                frame_confirmed_rolling_byte: conf_roll,
            };
            let mut wire = [0u8; NOODLES_PACKET_SIZE];
            let payload = encode_noodles_otp_packet(&meta, text, &pad, &mut wire).unwrap();
            let hdr = parse_noodles_packet_header_fail_fast(&wire, 100).unwrap();
            let dec = authenticate_and_decode_noodles_packet(&wire, hdr, &pad).unwrap();
            (dec, payload)
        };

        let (p0, pl0) = make_pkt(0, alice_id, "m0", 0, NoodlesResetAction::NoPeerPacketYet, 0);
        alice
            .record_outbound_sent_packet(
                NoodlesPadLineIndex::from_pad_index_u32(0),
                &pl0,
                NoodlesResetAction::NoPeerPacketYet,
            )
            .unwrap();
        bob.evaluate_authenticated_inbound_packet(p0, 1000).unwrap();

        let (p2, pl2) = make_pkt(2, alice_id, "m2", 0, NoodlesResetAction::NoPeerPacketYet, 0);
        alice
            .record_outbound_sent_packet(
                NoodlesPadLineIndex::from_pad_index_u32(2),
                &pl2,
                NoodlesResetAction::NoPeerPacketYet,
            )
            .unwrap();
        bob.evaluate_authenticated_inbound_packet(p2, 1100).unwrap();
        bob.poll_expired_escrow_packets(3200).unwrap();
        assert_eq!(
            bob.read_peer_traffic_light_state(),
            NoodlesTrafficLightState::Broken
        );

        assert_eq!(
            bob.initiate_or_confirm_local_reset(),
            NoodlesResetControlDirective::SendResetRequest
        );
        let (ci, ca, cr) = bob
            .read_outbound_confirmation_fields(Some(NoodlesResetAction::RequestTrafficLightReset));
        let (req, _) = make_pkt(0, bob_id, "", ci, ca, cr);
        assert_eq!(
            alice
                .evaluate_authenticated_inbound_packet(req, 3300)
                .unwrap()
                .read_delivery_event_at(0),
            Some(NoodlesSessionDeliveryEvent::PeerRequestedReset)
        );
        assert_eq!(
            alice.initiate_or_confirm_local_reset(),
            NoodlesResetControlDirective::SendResetConfirmAndAnnounce
        );
        let (ai, aa, ar) = alice
            .read_outbound_confirmation_fields(Some(NoodlesResetAction::ConfirmTrafficLightReset));
        let (ok, _) = make_pkt(3, alice_id, "", ai, aa, ar);
        assert_eq!(
            bob.evaluate_authenticated_inbound_packet(ok, 3400)
                .unwrap()
                .read_delivery_event_at(0),
            Some(NoodlesSessionDeliveryEvent::ResetCompleted)
        );
        assert_eq!(
            bob.read_peer_traffic_light_state(),
            NoodlesTrafficLightState::Healthy
        );
    }

    #[test]
    fn ndl_pearson_table_is_strict_bijection() {
        let mut seen = [false; 256];
        for &val in NOODLES_PEARSON_TABLE.iter() {
            assert!(!seen[val as usize]);
            seen[val as usize] = true;
        }
        assert!(seen.iter().all(|&s| s));
    }

    #[test]
    fn ndl_timestamp_mod_4096_handles_wraparound_and_rejects_stale_with_code_32() {
        assert!(check_timestamp_mod_4096_within_window(5, 4090).is_ok());
        assert!(check_timestamp_mod_4096_within_window(4090, 5).is_ok());
        assert!(check_timestamp_mod_4096_within_window(100, 70).is_ok());
        let err = check_timestamp_mod_4096_within_window(100, 69).unwrap_err();
        assert_eq!(err, NoodlesError::PacketTimestampOutsideWindow);
        assert_eq!(err.noodles_error_code(), 32);
    }

    #[test]
    fn ndl_packet_validation_rejects_length_sender_payload_utf8_padding_and_lookback() {
        assert_eq!(
            parse_noodles_packet_header_fail_fast(&[0u8; 10], 100)
                .unwrap_err()
                .noodles_error_code(),
            30
        );

        let mut zero_sender_pkt = [0u8; NOODLES_PACKET_SIZE];
        zero_sender_pkt[5] = 100;
        assert_eq!(
            parse_noodles_packet_header_fail_fast(&zero_sender_pkt, 100)
                .unwrap_err()
                .noodles_error_code(),
            31
        );

        let zero_pad = [0u8; NOODLES_PAD_LINE_SIZE];
        let meta = NoodlesOutboundFrameMeta {
            frame_pad_index: NoodlesPadLineIndex::from_pad_index_u32(1),
            frame_sender_id: NoodlesCollaboratorId::parse_collaborator_id_u8(1).unwrap(),
            frame_timestamp_mod_4096: 100,
            frame_confirmed_index_low6: 0,
            frame_reset_action: NoodlesResetAction::NoPeerPacketYet,
            frame_confirmed_rolling_byte: 0,
        };
        let mut wire = [0u8; NOODLES_PACKET_SIZE];
        assert_eq!(
            encode_noodles_otp_packet(
                &meta,
                &"a".repeat(NOODLES_PAYLOAD_LEN + 1),
                &zero_pad,
                &mut wire
            )
            .unwrap_err()
            .noodles_error_code(),
            37
        );
        assert_eq!(
            encode_noodles_otp_packet(&meta, "ab\0cd", &zero_pad, &mut wire)
                .unwrap_err()
                .noodles_error_code(),
            38
        );

        let packed_st = (1u16 << 12) | 100u16;
        // Non-zero byte after NUL padding -> code 36.
        let mut bad_pad_wire = [0u8; NOODLES_PACKET_SIZE];
        bad_pad_wire[4..6].copy_from_slice(&packed_st.to_be_bytes());
        bad_pad_wire[NOODLES_PAYLOAD_OFFSET] = b'A';
        bad_pad_wire[NOODLES_PAYLOAD_OFFSET + 1] = 0x00;
        bad_pad_wire[NOODLES_PAYLOAD_OFFSET + 2] = b'B';
        let tag_pad = compute_poly1305_tag_rfc8439(
            &[0u8; NOODLES_PAD_MAC_KEY_LEN],
            &bad_pad_wire[0..NOODLES_MAC_COVERED_LEN],
        )
        .unwrap();
        bad_pad_wire[NOODLES_TAG_OFFSET..NOODLES_PACKET_SIZE].copy_from_slice(&tag_pad);
        let hdr_pad = parse_noodles_packet_header_fail_fast(&bad_pad_wire, 100).unwrap();
        assert_eq!(
            authenticate_and_decode_noodles_packet(&bad_pad_wire, hdr_pad, &zero_pad)
                .unwrap_err()
                .noodles_error_code(),
            36
        );

        // Invalid UTF-8 bytes -> code 35.
        let mut bad_utf8_wire = [0u8; NOODLES_PACKET_SIZE];
        bad_utf8_wire[4..6].copy_from_slice(&packed_st.to_be_bytes());
        bad_utf8_wire[NOODLES_PAYLOAD_OFFSET] = 0xFF;
        bad_utf8_wire[NOODLES_PAYLOAD_OFFSET + 1] = 0xFE;
        let tag_utf8 = compute_poly1305_tag_rfc8439(
            &[0u8; NOODLES_PAD_MAC_KEY_LEN],
            &bad_utf8_wire[0..NOODLES_MAC_COVERED_LEN],
        )
        .unwrap();
        bad_utf8_wire[NOODLES_TAG_OFFSET..NOODLES_PACKET_SIZE].copy_from_slice(&tag_utf8);
        let hdr_utf8 = parse_noodles_packet_header_fail_fast(&bad_utf8_wire, 100).unwrap();
        assert_eq!(
            authenticate_and_decode_noodles_packet(&bad_utf8_wire, hdr_utf8, &zero_pad)
                .unwrap_err()
                .noodles_error_code(),
            35
        );

        // Lookback violation (> 8 packets behind highest authenticated) -> code 33.
        let mut session = NoodlesPeerSessionState::create_initial_peer_session_state(0);
        let meta_20 = NoodlesOutboundFrameMeta {
            frame_pad_index: NoodlesPadLineIndex::from_pad_index_u32(20),
            ..meta
        };
        encode_noodles_otp_packet(&meta_20, "hi", &zero_pad, &mut wire).unwrap();
        let hdr_20 = parse_noodles_packet_header_fail_fast(&wire, 100).unwrap();
        let dec_20 = authenticate_and_decode_noodles_packet(&wire, hdr_20, &zero_pad).unwrap();
        session
            .evaluate_authenticated_inbound_packet(dec_20, 1_000)
            .unwrap();
        assert_eq!(
            session
                .check_inbound_index_within_lookback(NoodlesPadLineIndex::from_pad_index_u32(11))
                .unwrap_err()
                .noodles_error_code(),
            33
        );
    }

    #[test]
    fn ndl_forbidden_terminal_char_and_packet_control_chars_rejected_with_code_40() {
        for ch in [
            '\x1b', '\x07', '\t', '\n', '\r', '\x7f', '\u{009B}', '\u{202E}', '\u{FEFF}',
        ] {
            assert!(is_noodles_forbidden_terminal_char(ch));
        }
        for ch in ['a', 'Z', ' ', '　', 'あ', '麺', '１'] {
            assert!(!is_noodles_forbidden_terminal_char(ch));
        }
        assert_eq!(
            NoodlesDisplayName::parse_display_name_text("麺\u{202E}客")
                .unwrap_err()
                .noodles_error_code(),
            127
        );

        let zero_pad = [0u8; NOODLES_PAD_LINE_SIZE];
        let meta = NoodlesOutboundFrameMeta {
            frame_pad_index: NoodlesPadLineIndex::from_pad_index_u32(1),
            frame_sender_id: NoodlesCollaboratorId::parse_collaborator_id_u8(1).unwrap(),
            frame_timestamp_mod_4096: 100,
            frame_confirmed_index_low6: 0,
            frame_reset_action: NoodlesResetAction::NoPeerPacketYet,
            frame_confirmed_rolling_byte: 0,
        };
        let mut wire = [0u8; NOODLES_PACKET_SIZE];
        for hostile in ["\x1b[31mHI", "a\nb", "\u{009B}2J", "ok\u{202E}no"] {
            assert_eq!(
                encode_noodles_otp_packet(&meta, hostile, &zero_pad, &mut wire)
                    .unwrap_err()
                    .noodles_error_code(),
                40
            );
        }

        // Crafted inbound packet with valid Poly1305 tag carrying ESC bytes -> code 40.
        let packed_st = (1u16 << 12) | 100u16;
        let raw_payload = b"\x1b[31mHI";
        let mut crafted = [0u8; NOODLES_PACKET_SIZE];
        crafted[4..6].copy_from_slice(&packed_st.to_be_bytes());
        crafted[NOODLES_PAYLOAD_OFFSET..NOODLES_PAYLOAD_OFFSET + raw_payload.len()]
            .copy_from_slice(raw_payload);
        let tag = compute_poly1305_tag_rfc8439(
            &[0u8; NOODLES_PAD_MAC_KEY_LEN],
            &crafted[0..NOODLES_MAC_COVERED_LEN],
        )
        .unwrap();
        crafted[NOODLES_TAG_OFFSET..NOODLES_PACKET_SIZE].copy_from_slice(&tag);
        let hdr = parse_noodles_packet_header_fail_fast(&crafted, 100).unwrap();
        assert_eq!(
            authenticate_and_decode_noodles_packet(&crafted, hdr, &zero_pad)
                .unwrap_err()
                .noodles_error_code(),
            40
        );
    }

    #[test]
    fn ndl_split_next_utf8_packet_chunk_preserves_multibyte_japanese_boundaries() {
        let long_jp = "麺".repeat(35);
        let (chunk1, rest1) = split_next_utf8_packet_chunk(&long_jp);
        assert_eq!(chunk1.len(), 93);
        assert_eq!(chunk1.chars().count(), 31);
        assert_eq!(rest1.chars().count(), 4);
    }

    #[test]
    fn ndl_config_parsers_reject_malformed_ip_port_name_path_id_and_rgb_codes() {
        assert_eq!(
            NoodlesUdpPort::parse_udp_port_decimal_text("0")
                .unwrap_err()
                .noodles_error_code(),
            100
        );
        assert_eq!(
            NoodlesIpAddress::parse_ipv4_dotted_quad_text("127.0.a.1")
                .unwrap_err()
                .noodles_error_code(),
            101
        );
        assert_eq!(
            NoodlesIpAddress::parse_ipv4_dotted_quad_text("127..0.1")
                .unwrap_err()
                .noodles_error_code(),
            102
        );
        assert_eq!(
            NoodlesIpAddress::parse_ipv4_dotted_quad_text("127.01.0.1")
                .unwrap_err()
                .noodles_error_code(),
            103
        );
        assert_eq!(
            NoodlesIpAddress::parse_ipv4_dotted_quad_text("127.0.0.256")
                .unwrap_err()
                .noodles_error_code(),
            104
        );
        assert_eq!(
            NoodlesIpAddress::parse_ipv4_dotted_quad_text("127.0.0")
                .unwrap_err()
                .noodles_error_code(),
            105
        );
        assert_eq!(
            NoodlesIdentityName::parse_identity_name_text("")
                .unwrap_err()
                .noodles_error_code(),
            106
        );
        assert_eq!(
            NoodlesIdentityName::parse_identity_name_text("bad name!")
                .unwrap_err()
                .noodles_error_code(),
            107
        );
        assert_eq!(
            NoodlesIdentityName::parse_identity_name_text(&"a".repeat(33))
                .unwrap_err()
                .noodles_error_code(),
            108
        );
        let too_long = format!("/{}", "a".repeat(NOODLES_ABSOLUTE_PATH_MAX_BYTES));
        assert_eq!(
            NoodlesAbsolutePath::parse_absolute_path_text(&too_long)
                .unwrap_err()
                .noodles_error_code(),
            109
        );
        assert_eq!(
            NoodlesAbsolutePath::parse_absolute_path_text("relative/path")
                .unwrap_err()
                .noodles_error_code(),
            110
        );
        assert_eq!(
            NoodlesCollaboratorId::parse_collaborator_id_decimal_text("16")
                .unwrap_err()
                .noodles_error_code(),
            111
        );
        assert_eq!(
            NoodlesAbsolutePath::parse_absolute_path_text("/tmp/../etc/passwd")
                .unwrap_err()
                .noodles_error_code(),
            118
        );
        assert_eq!(
            NoodlesIpProtocolFamily::parse_ip_type_text("ipv5")
                .unwrap_err()
                .noodles_error_code(),
            124
        );
        assert_eq!(
            NoodlesIpAddress::parse_ipv6_text("fe80::1%eth0")
                .unwrap_err()
                .noodles_error_code(),
            125
        );
        assert_eq!(
            NoodlesRgbColor::parse_rgb_triplet_text("256,0,0")
                .unwrap_err()
                .noodles_error_code(),
            128
        );
    }

    #[test]
    fn ndl_toml_scanner_rejects_missing_unterminated_newline_and_trailing_text() {
        let tmp = TempDirGuardForTests::create_temp_dir("toml_scan_errs");
        let file = tmp.dir_path.join("ramen.toml");
        let abs = NoodlesAbsolutePath::parse_absolute_path_text(file.to_str().unwrap()).unwrap();

        fs::write(&file, "self_name = \"alice\"\n").unwrap();
        assert_eq!(
            scan_unique_toml_field_no_heap::<32>(&abs, "missing_key")
                .err()
                .unwrap()
                .noodles_error_code(),
            134
        );
        fs::write(&file, "self_name = \"alice").unwrap();
        assert_eq!(
            scan_unique_toml_field_no_heap::<32>(&abs, "self_name")
                .err()
                .unwrap()
                .noodles_error_code(),
            136
        );
        fs::write(&file, "self_name = \"ali\nce\"\n").unwrap();
        assert_eq!(
            scan_unique_toml_field_no_heap::<32>(&abs, "self_name")
                .err()
                .unwrap()
                .noodles_error_code(),
            139
        );
        fs::write(&file, "self_name = \"alice\" extra\n").unwrap();
        assert_eq!(
            scan_unique_toml_field_no_heap::<32>(&abs, "self_name")
                .err()
                .unwrap()
                .noodles_error_code(),
            140
        );
    }

    #[test]
    fn ndl_toml_loader_defaults_missing_display_names_and_palette_cleanly() {
        let tmp = TempDirGuardForTests::create_temp_dir("toml_legacy_defaults");
        let cfg_file = tmp.dir_path.join("ramen.toml");
        fs::write(
            &cfg_file,
            "self_name = \"alice\"\n\
                 self_id = 1\n\
                 self_ip4 = \"127.0.0.1\"\n\
                 self_port = 41001\n\
                 peer_count = 1\n\
                 peer_1_name = \"bob\"\n\
                 peer_1_id = 2\n\
                 peer_1_ip4 = \"127.0.0.1\"\n\
                 peer_1_port = 41002\n",
        )
        .unwrap();
        let cfg_abs =
            NoodlesAbsolutePath::parse_absolute_path_text(cfg_file.to_str().unwrap()).unwrap();
        let loaded = load_noodles_app_config_from_toml(&cfg_abs).unwrap();
        assert_eq!(
            loaded
                .borrow_local_self_display_name()
                .read_display_name_str()
                .unwrap(),
            "alice"
        );
        assert_eq!(
            loaded.read_tui_color_palette().unwrap(),
            NoodlesTuiColorPalette::default_noodles_tui_palette()
        );
    }

    #[test]
    fn ndl_movable_profile_derives_canonical_paths_after_directory_move() {
        let tmp = TempDirGuardForTests::create_temp_dir("movable_profile");
        let dir_a = tmp.dir_path.join("loc_a/profiles/local_users/alice");
        let dir_b = tmp.dir_path.join("loc_b/profiles/local_users/alice");
        fs::create_dir_all(&dir_a).unwrap();
        fs::create_dir_all(dir_b.parent().unwrap()).unwrap();

        let dir_a_abs =
            NoodlesAbsolutePath::parse_absolute_path_text(dir_a.to_str().unwrap()).unwrap();
        let alice = NoodlesIdentityName::parse_identity_name_text("alice").unwrap();
        let bob = NoodlesIdentityName::parse_identity_name_text("bob").unwrap();
        let send_a = build_canonical_send_pad_path(&dir_a_abs, &alice, &bob).unwrap();
        let recv_a = build_canonical_receive_pad_path(&dir_a_abs, &alice, &bob).unwrap();
        let peer = NoodlesPeerConfigRecord::assemble_validated_peer_record(
            bob,
            NoodlesDisplayName::from_identity_name(&bob).unwrap(),
            NoodlesCollaboratorId::parse_collaborator_id_u8(2).unwrap(),
            NoodlesEndpoint::assemble_validated_endpoint(
                NoodlesIpAddress::parse_ipv4_dotted_quad_text("127.0.0.1").unwrap(),
                NoodlesUdpPort::parse_udp_port_decimal_text("41002").unwrap(),
            )
            .unwrap(),
            send_a,
            recv_a,
        )
        .unwrap();
        let mut roster = NoodlesPeerRoster::create_empty_noodles_peer_roster();
        roster.append_noodles_peer_record(peer).unwrap();
        let cfg = NoodlesAppConfig::assemble_validated_app_config(
            alice,
            NoodlesDisplayName::from_identity_name(&alice).unwrap(),
            NoodlesCollaboratorId::parse_collaborator_id_u8(1).unwrap(),
            NoodlesEndpoint::assemble_validated_endpoint(
                NoodlesIpAddress::parse_ipv4_dotted_quad_text("127.0.0.1").unwrap(),
                NoodlesUdpPort::parse_udp_port_decimal_text("41001").unwrap(),
            )
            .unwrap(),
            NoodlesTuiColorPalette::default_noodles_tui_palette(),
            roster,
        )
        .unwrap();

        let toml_a = build_profile_config_toml_path(&dir_a_abs).unwrap();
        write_noodles_app_config_to_toml(&toml_a, &cfg).unwrap();
        fs::rename(&dir_a, &dir_b).unwrap();

        let dir_b_abs =
            NoodlesAbsolutePath::parse_absolute_path_text(dir_b.to_str().unwrap()).unwrap();
        let loaded =
            load_noodles_app_config_from_toml(&build_profile_config_toml_path(&dir_b_abs).unwrap())
                .unwrap();
        let loaded_peer = loaded
            .borrow_remote_peer_roster()
            .borrow_peer_record_at_slot(0)
            .unwrap();
        assert_eq!(
            loaded_peer
                .borrow_peer_tx_pad_root()
                .read_absolute_path_str()
                .unwrap(),
            format!("{}/alice_to_bob_pad", dir_b.to_str().unwrap())
        );
        assert_eq!(
            loaded_peer
                .borrow_peer_rx_pad_root()
                .read_absolute_path_str()
                .unwrap(),
            format!(
                "{}/remote_collab/bob/bob_to_alice_pad",
                dir_b.to_str().unwrap()
            )
        );
    }

    #[test]
    fn ndl_streaming_profile_walk_finds_prunes_and_selects_nth_profile() {
        let tmp = TempDirGuardForTests::create_temp_dir("stream_walk");
        let base_abs =
            NoodlesAbsolutePath::parse_absolute_path_text(tmp.dir_path.to_str().unwrap()).unwrap();
        let missing_abs = NoodlesAbsolutePath::parse_absolute_path_text(
            tmp.dir_path.join("missing_dir").to_str().unwrap(),
        )
        .unwrap();
        assert_eq!(
            walk_profile_directories_streaming(&missing_abs, |_, _| {
                Ok(NoodlesProfileWalkAction::ContinueWalk)
            })
            .unwrap_err()
            .noodles_error_code(),
            119
        );

        let local_users = tmp.dir_path.join("profiles/local_users");
        let alice_dir = local_users.join("alice");
        let bob_dir = local_users.join("bob");
        fs::create_dir_all(alice_dir.join("nested_sub")).unwrap();
        fs::create_dir_all(&bob_dir).unwrap();
        fs::write(alice_dir.join("ramen.toml"), "self_name = \"alice\"\n").unwrap();
        fs::write(alice_dir.join("nested_sub/ramen.toml"), "# pruned\n").unwrap();
        fs::write(bob_dir.join("ramen.toml"), "self_name = \"bob\"\n").unwrap();

        let mut seen = Vec::new();
        let summary = walk_profile_directories_streaming(&base_abs, |_idx, dir| {
            seen.push(dir.read_absolute_path_str().unwrap().to_string());
            Ok(NoodlesProfileWalkAction::ContinueWalk)
        })
        .unwrap();
        assert_eq!(summary.read_walk_discovered_profile_count(), 2);
        assert_eq!(
            select_nth_profile_directory_from_walk(&base_abs, 2)
                .unwrap()
                .read_absolute_path_str()
                .unwrap(),
            seen[1]
        );
        assert_eq!(
            select_nth_profile_directory_from_walk(&base_abs, 0)
                .unwrap_err()
                .noodles_error_code(),
            122
        );
    }

    #[test]
    fn ndl_share_wipe_leaves_profile_intact_and_rejects_symlinks_with_code_171() {
        let tmp = TempDirGuardForTests::create_temp_dir("share_wipe");
        let profile_path = tmp.dir_path.join("profiles/local_users/alice");
        fs::create_dir_all(&profile_path).unwrap();
        fs::write(profile_path.join("ramen.toml"), "# keep\n").unwrap();
        let profile_abs =
            NoodlesAbsolutePath::parse_absolute_path_text(profile_path.to_str().unwrap()).unwrap();
        let alice = NoodlesIdentityName::parse_identity_name_text("alice").unwrap();
        let bob = NoodlesIdentityName::parse_identity_name_text("bob").unwrap();

        let send_abs = build_canonical_send_pad_path(&profile_abs, &alice, &bob).unwrap();
        let share_abs = build_canonical_share_pad_path(&profile_abs, &alice, &bob).unwrap();
        generate_noodles_otp_padset_with_share_copy(
            &send_abs,
            &share_abs,
            NoodlesPadLineIndex::from_pad_index_bytes([0, 0, 0, 255]),
        )
        .unwrap();

        assert!(securely_wipe_and_remove_profile_share_directory(&profile_abs).unwrap());
        assert!(!profile_path.join("share").exists());
        assert!(profile_path.join("alice_to_bob_pad").exists());

        #[cfg(unix)]
        {
            let outside = tmp.dir_path.join("outside_secret.txt");
            fs::write(&outside, b"KEEP_SAFE").unwrap();
            let share_dir = profile_path.join("share/bob");
            fs::create_dir_all(&share_dir).unwrap();
            std::os::unix::fs::symlink(&outside, share_dir.join("stray_link")).unwrap();
            let err = securely_wipe_and_remove_profile_share_directory(&profile_abs).unwrap_err();
            assert_eq!(err, NoodlesError::PadShareSymlinkDetected);
            assert_eq!(err.noodles_error_code(), 171);
            assert_eq!(fs::read(&outside).unwrap(), b"KEEP_SAFE");
        }
    }

    #[test]
    fn ndl_error_log_appends_terse_code_and_rejects_symlink_with_code_315() {
        let tmp = TempDirGuardForTests::create_temp_dir("err_log");
        let log_file = tmp.dir_path.join("simple_noodles_error.log");
        let log_abs =
            NoodlesAbsolutePath::parse_absolute_path_text(log_file.to_str().unwrap()).unwrap();

        append_noodles_error_log_entry(
            &log_abs,
            NoodlesError::PacketTimestampOutsideWindow,
            "rx_drop",
        )
        .unwrap();
        assert!(fs::read_to_string(&log_file).unwrap().contains("NDL-32"));

        #[cfg(unix)]
        {
            let target = tmp.dir_path.join("protected.txt");
            fs::write(&target, b"SAFE").unwrap();
            let link_path = tmp.dir_path.join("link_log.log");
            std::os::unix::fs::symlink(&target, &link_path).unwrap();
            let link_abs =
                NoodlesAbsolutePath::parse_absolute_path_text(link_path.to_str().unwrap()).unwrap();
            let err =
                append_noodles_error_log_entry(&link_abs, NoodlesError::SocketWriteFailed, "test")
                    .unwrap_err();
            assert_eq!(err, NoodlesError::ErrorLogWriteFailed);
            assert_eq!(err.noodles_error_code(), 315);
            assert_eq!(fs::read(&target).unwrap(), b"SAFE");
        }
    }

    #[test]
    fn ndl_pad_manager_rejects_exhausted_wrong_len_and_symlink_with_exact_codes() {
        let tmp = TempDirGuardForTests::create_temp_dir("pad_errs");
        let root_abs =
            NoodlesAbsolutePath::parse_absolute_path_text(tmp.dir_path.to_str().unwrap()).unwrap();
        let mut buf = [0u8; NOODLES_PAD_LINE_SIZE];
        assert_eq!(
            consume_next_tx_pad_line_destructive(&root_abs, &mut buf)
                .unwrap_err()
                .noodles_error_code(),
            163
        );

        let pad_dir = tmp.dir_path.join("padnest_0_000/pad_000");
        fs::create_dir_all(&pad_dir).unwrap();
        let page0 = pad_dir.join("page_000");
        fs::write(&page0, b"too_short").unwrap();
        assert_eq!(
            read_rx_pad_line_nondestructive(
                &root_abs,
                NoodlesPadLineIndex::from_pad_index_bytes([0, 0, 0, 0]),
                &mut buf,
            )
            .unwrap_err()
            .noodles_error_code(),
            166
        );

        #[cfg(unix)]
        {
            fs::remove_file(&page0).unwrap();
            let outside = tmp.dir_path.join("outside_pad");
            fs::write(&outside, vec![0x42u8; 32_768]).unwrap();
            std::os::unix::fs::symlink(&outside, &page0).unwrap();
            assert_eq!(
                consume_next_tx_pad_line_destructive(&root_abs, &mut buf)
                    .unwrap_err()
                    .noodles_error_code(),
                170
            );
            assert_eq!(fs::read(&outside).unwrap(), vec![0x42u8; 32_768]);
        }
    }

    #[test]
    fn ndl_pad_size_spec_computes_contiguous_totals_and_rejects_zero_and_oversized() {
        let spec = NoodlesPadSizeSpec::assemble_pad_size_from_hierarchy_counts(0, 1, 10).unwrap();
        assert_eq!(spec.read_pad_size_total_lines().unwrap(), 68_096);
        assert_eq!(spec.read_pad_size_total_pages().unwrap(), 266);
        assert_eq!(
            spec.read_pad_size_total_files_with_share_copy().unwrap(),
            532
        );
        assert_eq!(
            spec.read_pad_size_logical_bytes_single_copy().unwrap(),
            68_096 * 128
        );
        assert_eq!(
            spec.read_pad_size_logical_bytes_with_share_copy().unwrap(),
            68_096 * 256
        );
        assert_eq!(
            spec.read_pad_size_typical_disk_bytes_single_copy().unwrap(),
            266 * 32_768
        );
        assert_eq!(
            NoodlesPadSizeSpec::assemble_pad_size_from_hierarchy_counts(0, 0, 0)
                .unwrap_err()
                .noodles_error_code(),
            173
        );
        assert_eq!(
            NoodlesPadSizeSpec::assemble_pad_size_from_hierarchy_counts(1, 0, 0)
                .unwrap_err()
                .noodles_error_code(),
            174
        );
    }

    #[test]
    fn ndl_bottoms_up_tx_truncates_deletes_empty_page_and_rolls_to_page_001() {
        let tmp = TempDirGuardForTests::create_temp_dir("tx_rollover");
        let send_abs = NoodlesAbsolutePath::parse_absolute_path_text(
            tmp.dir_path.join("send_pad").to_str().unwrap(),
        )
        .unwrap();
        let share_abs = NoodlesAbsolutePath::parse_absolute_path_text(
            tmp.dir_path.join("share_pad").to_str().unwrap(),
        )
        .unwrap();
        assert_eq!(
            generate_noodles_otp_padset_with_share_copy(
                &send_abs,
                &share_abs,
                NoodlesPadLineIndex::from_pad_index_bytes([0, 0, 1, 255]),
            )
            .unwrap(),
            512
        );

        let page0 = tmp.dir_path.join("send_pad/padnest_0_000/pad_000/page_000");
        let page1 = tmp.dir_path.join("send_pad/padnest_0_000/pad_000/page_001");
        let mut line_buf = [0u8; NOODLES_PAD_LINE_SIZE];
        for expected_line in 0u8..=255u8 {
            let used = consume_next_tx_pad_line_destructive(&send_abs, &mut line_buf).unwrap();
            assert_eq!(
                used.read_pad_index_bytes().unwrap(),
                [0, 0, 0, expected_line]
            );
            assert!(!is_pad_line_all_zeros(&line_buf));
        }
        assert!(!page0.exists());

        let rolled = consume_next_tx_pad_line_destructive(&send_abs, &mut line_buf).unwrap();
        assert_eq!(rolled.read_pad_index_bytes().unwrap(), [0, 0, 1, 0]);
        assert_eq!(fs::metadata(&page1).unwrap().len(), 32_640);
    }

    #[test]
    fn ndl_bottoms_up_rx_out_of_order_and_lookback_pruner_trim_tail_cleanly() {
        let tmp = TempDirGuardForTests::create_temp_dir("rx_ooo_prune");
        let send_abs = NoodlesAbsolutePath::parse_absolute_path_text(
            tmp.dir_path.join("send_pad").to_str().unwrap(),
        )
        .unwrap();
        let recv_abs = NoodlesAbsolutePath::parse_absolute_path_text(
            tmp.dir_path.join("recv_pad").to_str().unwrap(),
        )
        .unwrap();
        generate_noodles_otp_padset_with_share_copy(
            &send_abs,
            &recv_abs,
            NoodlesPadLineIndex::from_pad_index_bytes([0, 0, 0, 255]),
        )
        .unwrap();

        let page0 = tmp.dir_path.join("recv_pad/padnest_0_000/pad_000/page_000");
        let mut prune_cursor: u32 = 0;
        let mut buf = [0u8; NOODLES_PAD_LINE_SIZE];

        // Line 0 permanently lost; lines 1..=8 arrive out of order -> file stays 32,768 B.
        for line_u8 in 1u8..=8u8 {
            let idx = NoodlesPadLineIndex::from_pad_index_bytes([0, 0, 0, line_u8]);
            burn_authenticated_rx_pad_line_and_prune(
                &recv_abs,
                idx,
                u32::from(line_u8),
                &mut prune_cursor,
            )
            .unwrap();
        }
        assert_eq!(fs::metadata(&page0).unwrap().len(), 32_768);
        assert_eq!(
            read_rx_pad_line_nondestructive(
                &recv_abs,
                NoodlesPadLineIndex::from_pad_index_bytes([0, 0, 0, 2]),
                &mut buf
            )
            .unwrap_err()
            .noodles_error_code(),
            164
        );

        // Line 9 triggers lookback pruning of stale line 0 and reclaims all 10 trailing slots.
        let idx9 = NoodlesPadLineIndex::from_pad_index_bytes([0, 0, 0, 9]);
        burn_authenticated_rx_pad_line_and_prune(&recv_abs, idx9, 9, &mut prune_cursor).unwrap();
        assert_eq!(fs::metadata(&page0).unwrap().len(), 32_768 - 10 * 128);
    }

    #[test]
    fn ndl_bottoms_up_crash_recovery_skips_trailing_zeroed_slot_without_reuse() {
        let tmp = TempDirGuardForTests::create_temp_dir("crash_recovery");
        let send_abs = NoodlesAbsolutePath::parse_absolute_path_text(
            tmp.dir_path.join("send_pad").to_str().unwrap(),
        )
        .unwrap();
        let share_abs = NoodlesAbsolutePath::parse_absolute_path_text(
            tmp.dir_path.join("share_pad").to_str().unwrap(),
        )
        .unwrap();
        generate_noodles_otp_padset_with_share_copy(
            &send_abs,
            &share_abs,
            NoodlesPadLineIndex::from_pad_index_bytes([0, 0, 0, 255]),
        )
        .unwrap();

        let page0 = tmp.dir_path.join("send_pad/padnest_0_000/pad_000/page_000");
        {
            let mut f = OpenOptions::new().write(true).open(&page0).unwrap();
            f.seek(SeekFrom::Start(32_640)).unwrap();
            f.write_all(&[0u8; NOODLES_PAD_LINE_SIZE]).unwrap();
            f.sync_all().unwrap();
        }

        assert_eq!(
            find_first_available_noodles_pad_index(&send_abs).unwrap(),
            Some(NoodlesPadLineIndex::from_pad_index_bytes([0, 0, 0, 1]))
        );
        let mut line_buf = [0u8; NOODLES_PAD_LINE_SIZE];
        let consumed = consume_next_tx_pad_line_destructive(&send_abs, &mut line_buf).unwrap();
        assert_eq!(consumed.read_pad_index_bytes().unwrap(), [0, 0, 0, 1]);
        assert_eq!(fs::metadata(&page0).unwrap().len(), 32_768 - 2 * 128);
    }
}
