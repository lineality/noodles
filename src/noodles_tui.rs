//! # Simple Noodles Zero-Dependency Horizontal TUI & Runtime (`noodles_tui.rs`)
//!
//! File: `src/noodles_tui.rs`
//!
//! `#![forbid(unsafe_code)]`, zero-third-party-dependency frontend for `simple_noodles`:
//! - Horizontal left-to-right "Odds and Evens" grid layout with subtle black versus
//!   dark-grey checkerboard cell contrast and wrap-over-greyed-text state per cell.
//! - Wide-character (`Kanji` / `Kana`) column-boundary protection (`WideLead` / `WideTrail`).
//! - Configurable RGB color palette from `ramen.toml` (`tui_info_rgb`, `tui_info_bg_rgb`,
//!   `tui_text_rgb`, `tui_input_rgb`) rendered with direct ANSI SGR escape sequences.
//! - Full stop-light broken-packet-chain indicators (`·`, `■`, `▲`, `✕`) and two-party
//!   reset handshake via `Esc -> [1..8]`.
//! - `Esc` menu with `[H]` Help overlay and `[D]` Auto (`TIOCGWINSZ`) / Manual terminal
//!   dimension fallback.
//! - 100-millisecond kernel read timeout (`VMIN = 0, VTIME = 1`) in a single-threaded
//!   TUI loop with dirty-flag rendering (zero idle terminal writes) plus background UDP
//!   receive thread.

#![forbid(unsafe_code)]

use crate::noodles_tunnel::{
    NOODLES_ABSOLUTE_PATH_MAX_BYTES, NOODLES_DEFAULT_TUI_INFO_BG_RGB, NOODLES_DEFAULT_TUI_INFO_RGB,
    NOODLES_DEFAULT_TUI_INPUT_RGB, NOODLES_DEFAULT_TUI_TEXT_RGB, NOODLES_ERROR_CODE_MAX_DIGITS,
    NOODLES_LOCAL_USERS_DIR_NAME, NOODLES_MAX_PEERS, NOODLES_PACKET_SIZE, NOODLES_PAD_LINE_SIZE,
    NOODLES_PAD_LINES_PER_NEST0, NOODLES_PAD_LINES_PER_PAD, NOODLES_PAD_LINES_PER_PAGE,
    NOODLES_PAD_PAGE_FILE_MAX_BYTES, NOODLES_PAD_TYPICAL_FS_BLOCK_BYTES, NOODLES_PROFILES_DIR_NAME,
    NOODLES_REMOTE_COLLAB_DIR_NAME, NOODLES_SETUP_MAX_LINES_PER_PEER,
    NOODLES_SETUP_WARN_THRESHOLD_LINES, NOODLES_SHARE_DIR_NAME, NOODLES_SOCKET_RECV_BUFFER_BYTES,
    NOODLES_SOCKET_SEND_BACKOFF_MILLIS, NOODLES_SOCKET_SEND_MAX_ATTEMPTS, NOODLES_TERM_MAX_COLS,
    NOODLES_TERM_MAX_ROWS, NOODLES_TERM_MIN_COLS, NOODLES_TERM_MIN_ROWS, NoodlesAbsolutePath,
    NoodlesAppConfig, NoodlesCollaboratorId, NoodlesDeliveryBatch, NoodlesDisplayName,
    NoodlesEndpoint, NoodlesError, NoodlesIdentityName, NoodlesIpAddress, NoodlesIpProtocolFamily,
    NoodlesOutboundFrameMeta, NoodlesPadSizeSpec, NoodlesPeerConfigRecord, NoodlesPeerRoster,
    NoodlesPeerSessionState, NoodlesProfileWalkAction, NoodlesResetAction,
    NoodlesResetControlDirective, NoodlesSessionDeliveryEvent, NoodlesTerminalDimensions,
    NoodlesTrafficLightState, NoodlesTuiColorPalette, NoodlesUdpPort,
    append_noodles_error_log_entry, authenticate_and_decode_noodles_packet,
    build_canonical_receive_pad_path, build_canonical_send_pad_path,
    build_canonical_share_pad_path, build_default_error_log_path, build_profile_config_toml_path,
    burn_authenticated_rx_pad_line_and_prune, consume_next_tx_pad_line_destructive,
    encode_noodles_otp_packet, find_first_available_noodles_pad_index,
    generate_noodles_otp_padset_with_share_copy, is_noodles_forbidden_terminal_char,
    load_noodles_app_config_from_toml, parse_noodles_packet_header_fail_fast,
    read_current_timestamp_mod_4096_secs, read_rx_pad_line_nondestructive,
    resolve_current_working_directory, resolve_executable_parent_directory,
    securely_wipe_and_remove_profile_share_directory, select_nth_profile_directory_from_walk,
    split_next_utf8_packet_chunk, walk_profile_directories_streaming,
    write_noodles_app_config_to_toml,
};
use crate::raw_terminal_x86::RawTerminalX86;

use std::io::{self, Write};
use std::net::{SocketAddr, UdpSocket};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
    mpsc::{self, Receiver, SyncSender, TryRecvError, TrySendError},
};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

// =============================================================================
// PART 1: CONSTANTS, ANSI HELPERS & CHARACTER WIDTHS
// =============================================================================

const NOODLES_ERROR_LOG_MAX_ENTRIES_PER_SESSION: u32 = 1_024;
const NOODLES_RX_SOCKET_TIMEOUT_MILLIS: u64 = 100;
const NOODLES_RX_CHANNEL_CAPACITY: usize = 64;
const NOODLES_INPUT_MAX_CHARS: usize = 200;
const NOODLES_MAX_CHUNKS_PER_MESSAGE: usize = 16;
const NOODLES_RAW_READ_BUF_BYTES: usize = 32;
const NOODLES_MAX_CONSECUTIVE_TTY_ERRORS: u8 = 5;
const NOODLES_WINSIZE_POLL_TICKS: u8 = 10;
const NOODLES_SETUP_CLEAR_BLANK_LINES: &str = "\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n";
const NOODLES_SETUP_PAD_SIZE_MAX_ATTEMPTS: usize = 8;
const NOODLES_INITIAL_FRAME_BUF_CAPACITY: usize = 16_384;

/// Subtle checkerboard cell backgrounds (black versus very dark grey).
const NOODLES_CELL_BG_DARK_RGB: (u8, u8, u8) = (0, 0, 0);
const NOODLES_CELL_BG_ALT_RGB: (u8, u8, u8) = (22, 22, 26);
const NOODLES_CELL_HDR_BG_DARK_RGB: (u8, u8, u8) = (10, 22, 12);
const NOODLES_CELL_HDR_BG_ALT_RGB: (u8, u8, u8) = (26, 34, 30);
const NOODLES_SELF_BAR_BG_RGB: (u8, u8, u8) = (12, 18, 14);
const NOODLES_OVERLAY_BG_RGB: (u8, u8, u8) = (8, 12, 10);
const NOODLES_OVERLAY_FG_RGB: (u8, u8, u8) = (190, 255, 190);
const NOODLES_OVERLAY_TITLE_RGB: (u8, u8, u8) = (240, 215, 90);

#[cfg(debug_assertions)]
const NOODLES_DEBUG_MODE_BANNER_TEXT: &str =
    "This is DEBUG Binary! Use cargo build --release, --profile release-performance, etc.";

fn is_double_width_cjk_char(ch: char) -> bool {
    let cp: u32 = u32::from(ch);
    (0x1100..=0x115F).contains(&cp)
        || (0x2E80..=0x303E).contains(&cp)
        || (0x3040..=0xA4CF).contains(&cp)
        || (0xAC00..=0xD7A3).contains(&cp)
        || (0xF900..=0xFAFF).contains(&cp)
        || (0xFE10..=0xFE6F).contains(&cp)
        || (0xFF00..=0xFF60).contains(&cp)
        || (0xFFE0..=0xFFE6).contains(&cp)
        || (0x20000..=0x2FFFD).contains(&cp)
        || (0x30000..=0x3FFFD).contains(&cp)
}

fn char_display_width(ch: char) -> usize {
    if is_double_width_cjk_char(ch) { 2 } else { 1 }
}

fn map_esc_menu_peer_digit_to_slot(ch: char) -> Option<usize> {
    match ch {
        '1' | '１' => Some(0),
        '2' | '２' => Some(1),
        '3' | '３' => Some(2),
        '4' | '４' => Some(3),
        '5' | '５' => Some(4),
        '6' | '６' => Some(5),
        '7' | '７' => Some(6),
        '8' | '８' => Some(7),
        _ => None,
    }
}

fn format_terse_noodles_error_badge(error: NoodlesError) -> String {
    let mut digit_buf = [0u8; NOODLES_ERROR_CODE_MAX_DIGITS];
    match error.render_noodles_error_code_decimal(&mut digit_buf) {
        Ok(digits) => {
            let mut out = String::with_capacity(10);
            out.push_str("NDL-");
            out.push_str(digits);
            out
        }
        Err(_) => String::from("NDL-?"),
    }
}

fn read_monotonic_millis_since(origin: Instant) -> u64 {
    u64::try_from(origin.elapsed().as_millis()).unwrap_or(u64::MAX)
}

/// Appends decimal ASCII digits for `value` directly into `out` without heap allocation.
fn push_decimal_u16_ansi(out: &mut Vec<u8>, value: u16) {
    let mut digits = [0u8; 5];
    let mut rem: u16 = value;
    let mut start: usize = 5;
    for _ in 0..5 {
        let d: u8 = u8::try_from(rem.checked_rem(10).unwrap_or(0)).unwrap_or(0);
        rem = rem.checked_div(10).unwrap_or(0);
        start = start.saturating_sub(1);
        if let Some(slot) = digits.get_mut(start) {
            *slot = b'0'.wrapping_add(d);
        }
        if rem == 0 {
            break;
        }
    }
    if let Some(slice) = digits.get(start..) {
        out.extend_from_slice(slice);
    }
}

fn push_ansi_move_cursor(out: &mut Vec<u8>, row_1based: u16, col_1based: u16) {
    out.extend_from_slice(b"\x1b[");
    push_decimal_u16_ansi(out, row_1based.max(1));
    out.push(b';');
    push_decimal_u16_ansi(out, col_1based.max(1));
    out.push(b'H');
}

fn push_ansi_fg_rgb(out: &mut Vec<u8>, rgb: (u8, u8, u8)) {
    out.extend_from_slice(b"\x1b[38;2;");
    push_decimal_u16_ansi(out, u16::from(rgb.0));
    out.push(b';');
    push_decimal_u16_ansi(out, u16::from(rgb.1));
    out.push(b';');
    push_decimal_u16_ansi(out, u16::from(rgb.2));
    out.push(b'm');
}

fn push_ansi_bg_rgb(out: &mut Vec<u8>, rgb: (u8, u8, u8)) {
    out.extend_from_slice(b"\x1b[48;2;");
    push_decimal_u16_ansi(out, u16::from(rgb.0));
    out.push(b';');
    push_decimal_u16_ansi(out, u16::from(rgb.1));
    out.push(b';');
    push_decimal_u16_ansi(out, u16::from(rgb.2));
    out.push(b'm');
}

fn push_ansi_bold(out: &mut Vec<u8>) {
    out.extend_from_slice(b"\x1b[1m");
}

fn push_ansi_reset(out: &mut Vec<u8>) {
    out.extend_from_slice(b"\x1b[0m");
}

fn push_spaces(out: &mut Vec<u8>, count: usize) {
    for _ in 0..count {
        out.push(b' ');
    }
}

/// Appends `text` clamped strictly to `max_cols` terminal display columns and returns
/// the exact display width written.
fn push_str_clamped_to_display_cols(out: &mut Vec<u8>, text: &str, max_cols: usize) -> usize {
    let mut used_cols: usize = 0;
    let mut utf8_tmp = [0u8; 4];
    for ch in text.chars() {
        if is_noodles_forbidden_terminal_char(ch) {
            continue;
        }
        let w: usize = char_display_width(ch);
        if used_cols.saturating_add(w) > max_cols {
            break;
        }
        let encoded: &str = ch.encode_utf8(&mut utf8_tmp);
        out.extend_from_slice(encoded.as_bytes());
        used_cols = used_cols.saturating_add(w);
    }
    used_cols
}

/// Returns the longest suffix of `text` fitting within `max_cols` display columns,
/// along with that suffix's exact display width.
fn select_tail_slice_for_display_cols(text: &str, max_cols: usize) -> (&str, usize) {
    let mut used_cols: usize = 0;
    let mut start_byte: usize = text.len();
    for (byte_idx, ch) in text.char_indices().rev() {
        let w: usize = char_display_width(ch);
        if used_cols.saturating_add(w) > max_cols {
            break;
        }
        used_cols = used_cols.saturating_add(w);
        start_byte = byte_idx;
    }
    match text.get(start_byte..) {
        Some(slice) => (slice, used_cols),
        None => ("", 0),
    }
}

fn print_noodles_help_menu() -> Result<(), NoodlesError> {
    let help_text = "\
Simple Noodles (simple_noodles) — Zero-Dependency OTP-UDP Horizontal Text Tunnel

USAGE:
  simple_noodles [OPTIONS]

OPTIONS:
  -h, --help                       Show this help message and exit
      --setup                      Run interactive setup wizard (creates ramen.toml,
                                   Bottom's Up send pads, and share/ handoff copies)
      --user-profile <ABS_PATH>    Absolute path to a local-user profile directory
                                   (containing ramen.toml) or a base directory containing
                                   profiles/local_users/

INTEROPERABILITY:
  Wire-compatible and profile-compatible with `ramen` (118-byte Poly1305 OTP-UDP
  frames, Bottom's Up 32 KiB page files, and ramen.toml configuration).

TUI CONTROLS:
  Type text + Enter                Broadcast UTF-8 (Japanese / ASCII) to all peers
  Backspace                        Delete one character in input bar
  Esc                              Open/close Command Menu:
                                     [1..8] Request or confirm stop-light reset
                                     [H]    In-TUI Help screen
                                     [D]    Terminal Dimensions (Auto TIOCGWINSZ / Manual)
                                     [R]    Redraw / Re-detect terminal size
                                     [Q]    Quit cleanly
                                     [Enter]/[Esc] Return to tunnel

STOP-LIGHT STATUS (top-left of each collaborator cell):
  · (dim)     Untested — no confirmation exchanged yet
  ■ (green)   Healthy  — rolling chain confirmed, no missed packets
  ▲ (amber)   Reset requested by you or peer (confirm via Esc -> [peer #])
  ✕ (red)     Broken   — missed packet gap or rolling check-byte mismatch
";
    let mut out = io::stdout();
    if write!(out, "{}", help_text).is_err() || out.flush().is_err() {
        return Err(NoodlesError::SetupStdoutWriteFailed);
    }
    Ok(())
}

// =============================================================================
// PART 2: ZERO-HEAP RAW BYTE INPUT DECODER (UTF-8 + ESCAPE SEQUENCE GUARD)
// =============================================================================

#[cfg_attr(any(test, debug_assertions), derive(Debug))]
#[derive(Copy, Clone, PartialEq, Eq)]
enum NoodlesKeyEvent {
    Escape,
    Enter,
    Backspace,
    Char(char),
}

#[derive(Copy, Clone, PartialEq, Eq)]
enum EscapeSkipState {
    Idle,
    SkippingCsi { bytes_seen: u8 },
    SkippingSs3,
}

/// Zero-heap stateful decoder turning raw `/dev/tty` byte chunks into sanitized
/// `NoodlesKeyEvent` values:
/// - Assembles split 1-to-4-byte UTF-8 sequences (Japanese Input Method Editor friendly).
/// - Distinguishes lone `0x1B` (`Escape` menu) from multi-byte CSI/SS3/Alt sequences
///   (arrow and function keys are silently discarded so no stray text enters input).
/// - Suppresses control bytes (`Ctrl+C`, `Tab`, `Bell`, C1 controls, BiDi overrides).
struct NoodlesRawInputDecoder {
    escape_state: EscapeSkipState,
    utf8_buf: [u8; 4],
    utf8_len: usize,
    utf8_expected: usize,
}

impl NoodlesRawInputDecoder {
    fn create_raw_input_decoder() -> NoodlesRawInputDecoder {
        NoodlesRawInputDecoder {
            escape_state: EscapeSkipState::Idle,
            utf8_buf: [0u8; 4],
            utf8_len: 0,
            utf8_expected: 0,
        }
    }

    fn reset_utf8_accumulator(&mut self) {
        self.utf8_len = 0;
        self.utf8_expected = 0;
    }

    fn decode_raw_tty_chunk(
        &mut self,
        raw_bytes: &[u8],
        out_events: &mut [Option<NoodlesKeyEvent>; NOODLES_RAW_READ_BUF_BYTES],
    ) -> usize {
        let mut emitted: usize = 0;
        let mut idx: usize = 0;
        let total: usize = raw_bytes.len();

        while idx < total {
            let byte: u8 = match raw_bytes.get(idx) {
                Some(&b) => b,
                None => break,
            };
            idx = idx.saturating_add(1);

            match self.escape_state {
                EscapeSkipState::SkippingCsi { bytes_seen } => {
                    // CSI ends at final byte 0x40..=0x7E or after bounded safety cap (16).
                    let next_seen: u8 = bytes_seen.saturating_add(1);
                    if (0x40..=0x7E).contains(&byte) || next_seen >= 16 {
                        self.escape_state = EscapeSkipState::Idle;
                    } else {
                        self.escape_state = EscapeSkipState::SkippingCsi {
                            bytes_seen: next_seen,
                        };
                    }
                    continue;
                }
                EscapeSkipState::SkippingSs3 => {
                    self.escape_state = EscapeSkipState::Idle;
                    continue;
                }
                EscapeSkipState::Idle => {}
            }

            // If we are mid multi-byte UTF-8 sequence, expect a continuation byte 0x80..=0xBF.
            if self.utf8_expected > 0 {
                if (0x80..=0xBF).contains(&byte) {
                    if let Some(slot) = self.utf8_buf.get_mut(self.utf8_len) {
                        *slot = byte;
                        self.utf8_len = self.utf8_len.saturating_add(1);
                    } else {
                        self.reset_utf8_accumulator();
                        continue;
                    }
                    if self.utf8_len == self.utf8_expected {
                        if let Some(valid_slice) = self.utf8_buf.get(..self.utf8_len)
                            && let Ok(s) = std::str::from_utf8(valid_slice)
                            && let Some(ch) = s.chars().next()
                            && !is_noodles_forbidden_terminal_char(ch)
                            && let Some(ev_slot) = out_events.get_mut(emitted)
                        {
                            *ev_slot = Some(NoodlesKeyEvent::Char(ch));
                            emitted = emitted.saturating_add(1);
                        }
                        self.reset_utf8_accumulator();
                    }
                    continue;
                } else {
                    // Broken UTF-8 sequence: drop partial bytes and re-process `byte` normally.
                    self.reset_utf8_accumulator();
                }
            }

            if byte == 0x1B {
                // Inspect next byte in this read burst to separate lone Esc from CSI/SS3/Alt.
                match raw_bytes.get(idx) {
                    None => {
                        if let Some(ev_slot) = out_events.get_mut(emitted) {
                            *ev_slot = Some(NoodlesKeyEvent::Escape);
                            emitted = emitted.saturating_add(1);
                        }
                    }
                    Some(&b'[') => {
                        idx = idx.saturating_add(1);
                        self.escape_state = EscapeSkipState::SkippingCsi { bytes_seen: 0 };
                    }
                    Some(&b'O') => {
                        idx = idx.saturating_add(1);
                        self.escape_state = EscapeSkipState::SkippingSs3;
                    }
                    Some(_) => {
                        // Alt+key chord: discard companion byte cleanly.
                        idx = idx.saturating_add(1);
                    }
                }
                continue;
            }

            match byte {
                b'\r' | b'\n' => {
                    if let Some(ev_slot) = out_events.get_mut(emitted) {
                        *ev_slot = Some(NoodlesKeyEvent::Enter);
                        emitted = emitted.saturating_add(1);
                    }
                }
                0x7F | 0x08 => {
                    if let Some(ev_slot) = out_events.get_mut(emitted) {
                        *ev_slot = Some(NoodlesKeyEvent::Backspace);
                        emitted = emitted.saturating_add(1);
                    }
                }
                0x20..=0x7E => {
                    if let Some(ev_slot) = out_events.get_mut(emitted) {
                        *ev_slot = Some(NoodlesKeyEvent::Char(char::from(byte)));
                        emitted = emitted.saturating_add(1);
                    }
                }
                0xC2..=0xDF => {
                    self.utf8_buf[0] = byte;
                    self.utf8_len = 1;
                    self.utf8_expected = 2;
                }
                0xE0..=0xEF => {
                    self.utf8_buf[0] = byte;
                    self.utf8_len = 1;
                    self.utf8_expected = 3;
                }
                0xF0..=0xF4 => {
                    self.utf8_buf[0] = byte;
                    self.utf8_len = 1;
                    self.utf8_expected = 4;
                }
                _ => {
                    // C0 controls (including Ctrl+C = 0x03) and invalid UTF-8 lead bytes ignored.
                }
            }
        }

        emitted
    }
}

// =============================================================================
// PART 3: HORIZONTAL WRAP-OVER-GREYED-TEXT CELL MODEL ("ODDS AND EVENS")
// =============================================================================

#[cfg_attr(any(test, debug_assertions), derive(Debug))]
#[derive(Copy, Clone, PartialEq, Eq)]
enum NoodlesCellGlyphKind {
    Empty,
    HalfWidth(char),
    WideLead(char),
    WideTrail,
}

#[derive(Copy, Clone)]
struct NoodlesCellSlot {
    glyph_kind: NoodlesCellGlyphKind,
    is_wrapped_old: bool,
}

impl NoodlesCellSlot {
    const fn create_empty_slot() -> NoodlesCellSlot {
        NoodlesCellSlot {
            glyph_kind: NoodlesCellGlyphKind::Empty,
            is_wrapped_old: false,
        }
    }
}

/// Horizontal left-to-right text cell storing its grid, wrap state, and
/// `last_written_row` / `last_written_col` coordinate.
struct NoodlesHorizontalCell {
    cell_label: String,
    peer_slot_index: Option<usize>,
    grid_rows_vec: Vec<Vec<NoodlesCellSlot>>,
    grid_cols: usize,
    grid_rows: usize,
    cursor_row: usize,
    cursor_col: usize,
    #[allow(dead_code)]
    last_written_row: usize,
    #[allow(dead_code)]
    last_written_col: usize,
}

impl NoodlesHorizontalCell {
    fn create_horizontal_cell(
        cell_label: String,
        peer_slot_index: Option<usize>,
    ) -> NoodlesHorizontalCell {
        let mut cell = NoodlesHorizontalCell {
            cell_label,
            peer_slot_index,
            grid_rows_vec: Vec::new(),
            grid_cols: 0,
            grid_rows: 0,
            cursor_row: 0,
            cursor_col: 0,
            last_written_row: 0,
            last_written_col: 0,
        };
        cell.ensure_cell_grid_dimensions(38, 8);
        cell
    }

    fn ensure_cell_grid_dimensions(&mut self, new_cols: usize, new_rows: usize) {
        let safe_cols: usize = new_cols.max(2);
        let safe_rows: usize = new_rows.max(1);
        if self.grid_cols == safe_cols && self.grid_rows == safe_rows {
            return;
        }
        let mut new_grid: Vec<Vec<NoodlesCellSlot>> =
            vec![vec![NoodlesCellSlot::create_empty_slot(); safe_cols]; safe_rows];
        let copy_rows: usize = self.grid_rows.min(safe_rows);
        let copy_cols: usize = self.grid_cols.min(safe_cols);
        for r in 0..copy_rows {
            if let (Some(old_r), Some(new_r)) = (self.grid_rows_vec.get(r), new_grid.get_mut(r)) {
                for c in 0..copy_cols {
                    if let (Some(&old_slot), Some(new_slot)) = (old_r.get(c), new_r.get_mut(c)) {
                        *new_slot = old_slot;
                    }
                }
                // Guard: if a wide glyph was clipped right on the new right edge, clear its lead.
                let last_c: usize = safe_cols.saturating_sub(1);
                if let Some(last_slot) = new_r.get_mut(last_c)
                    && matches!(last_slot.glyph_kind, NoodlesCellGlyphKind::WideLead(_))
                {
                    *last_slot = NoodlesCellSlot::create_empty_slot();
                }
            }
        }
        self.grid_rows_vec = new_grid;
        self.grid_cols = safe_cols;
        self.grid_rows = safe_rows;
        self.cursor_row = self.cursor_row.min(safe_rows.saturating_sub(1));
        self.cursor_col = self.cursor_col.min(safe_cols.saturating_sub(1));
        self.last_written_row = self.last_written_row.min(safe_rows.saturating_sub(1));
        self.last_written_col = self.last_written_col.min(safe_cols.saturating_sub(1));
    }

    fn append_message_text(&mut self, text: &str) {
        if text.is_empty() {
            return;
        }
        let mut wrote_any: bool = false;
        for ch in text.chars() {
            if !is_noodles_forbidden_terminal_char(ch) {
                self.place_char_left_to_right(ch);
                wrote_any = true;
            }
        }
        if wrote_any {
            // Two-space separator clears stale grey glyphs cleanly between messages.
            self.place_char_left_to_right(' ');
            self.place_char_left_to_right(' ');
        }
    }

    fn clear_overlapping_wide_pair_at(&mut self, row: usize, col: usize) {
        if let Some(row_vec) = self.grid_rows_vec.get_mut(row) {
            let current_kind = row_vec.get(col).map(|s| s.glyph_kind);
            match current_kind {
                Some(NoodlesCellGlyphKind::WideLead(_)) => {
                    if let Some(trail) = row_vec.get_mut(col.saturating_add(1)) {
                        *trail = NoodlesCellSlot::create_empty_slot();
                    }
                }
                Some(NoodlesCellGlyphKind::WideTrail) => {
                    if col > 0
                        && let Some(lead) = row_vec.get_mut(col.saturating_sub(1))
                    {
                        *lead = NoodlesCellSlot::create_empty_slot();
                    }
                }
                _ => {}
            }
        }
    }

    fn advance_cursor_to_next_row(&mut self) {
        self.cursor_col = 0;
        let next_row: usize = self.cursor_row.saturating_add(1);
        if next_row >= self.grid_rows {
            self.cursor_row = 0;
            for row_vec in self.grid_rows_vec.iter_mut() {
                for slot in row_vec.iter_mut() {
                    if slot.glyph_kind != NoodlesCellGlyphKind::Empty {
                        slot.is_wrapped_old = true;
                    }
                }
            }
        } else {
            self.cursor_row = next_row;
        }
    }

    fn place_char_left_to_right(&mut self, ch: char) {
        if is_noodles_forbidden_terminal_char(ch) {
            return;
        }
        let mut glyph_ch: char = ch;
        let mut width: usize = char_display_width(glyph_ch);
        if width == 2 && self.grid_cols < 2 {
            glyph_ch = '?';
            width = 1;
        }

        // If a 2-column CJK character cannot fit at the last column of the row,
        // clear that 1-column stub and wrap to column 0 of the next row.
        if width == 2 && self.cursor_col.saturating_add(1) >= self.grid_cols {
            self.clear_overlapping_wide_pair_at(self.cursor_row, self.cursor_col);
            if let Some(row_vec) = self.grid_rows_vec.get_mut(self.cursor_row)
                && let Some(stub) = row_vec.get_mut(self.cursor_col)
            {
                *stub = NoodlesCellSlot::create_empty_slot();
            }
            self.advance_cursor_to_next_row();
        }

        let target_row: usize = self.cursor_row;
        let target_col: usize = self.cursor_col;

        self.clear_overlapping_wide_pair_at(target_row, target_col);
        if width == 2 {
            self.clear_overlapping_wide_pair_at(target_row, target_col.saturating_add(1));
        }

        if let Some(row_vec) = self.grid_rows_vec.get_mut(target_row) {
            if width == 2 {
                if let Some(lead) = row_vec.get_mut(target_col) {
                    *lead = NoodlesCellSlot {
                        glyph_kind: NoodlesCellGlyphKind::WideLead(glyph_ch),
                        is_wrapped_old: false,
                    };
                }
                if let Some(trail) = row_vec.get_mut(target_col.saturating_add(1)) {
                    *trail = NoodlesCellSlot {
                        glyph_kind: NoodlesCellGlyphKind::WideTrail,
                        is_wrapped_old: false,
                    };
                }
            } else if let Some(slot) = row_vec.get_mut(target_col) {
                *slot = NoodlesCellSlot {
                    glyph_kind: NoodlesCellGlyphKind::HalfWidth(glyph_ch),
                    is_wrapped_old: false,
                };
            }
        }

        self.last_written_row = target_row;
        self.last_written_col = target_col;

        let next_col: usize = target_col.saturating_add(width);
        if next_col >= self.grid_cols {
            self.advance_cursor_to_next_row();
        } else {
            self.cursor_col = next_col;
        }
    }
}

// =============================================================================
// PART 4: CLI PARSER, PROFILE RESOLUTION, SHARE WIPE & `--setup` WIZARD
// =============================================================================

struct NoodlesCliOptions {
    explicit_user_profile_path: Option<NoodlesAbsolutePath>,
    show_help_menu: bool,
    run_setup_wizard: bool,
}

fn parse_noodles_cli_arguments() -> Result<NoodlesCliOptions, NoodlesError> {
    let mut explicit_user_profile_path: Option<NoodlesAbsolutePath> = None;
    let mut show_help_menu: bool = false;
    let mut run_setup_wizard: bool = false;

    let mut args_iter = std::env::args_os();
    let _program_name = args_iter.next();

    let mut expecting_profile_value: bool = false;
    for os_arg in args_iter {
        let arg_str: &str = match os_arg.to_str() {
            Some(s) => s,
            None => return Err(NoodlesError::ConfigCliArgumentInvalid),
        };

        if expecting_profile_value {
            if explicit_user_profile_path.is_some() {
                return Err(NoodlesError::ConfigCliArgumentInvalid);
            }
            explicit_user_profile_path = Some(validate_setup_path_or_explain_constant(
                "--user-profile",
                arg_str,
            )?);
            expecting_profile_value = false;
            continue;
        }

        match arg_str {
            "-h" | "--help" => show_help_menu = true,
            "--user-profile" => {
                if explicit_user_profile_path.is_some() {
                    return Err(NoodlesError::ConfigCliArgumentInvalid);
                }
                expecting_profile_value = true;
            }
            "--setup" => run_setup_wizard = true,
            _ => {
                #[cfg(debug_assertions)]
                eprintln!(
                    "NDL-{}: unknown CLI arg {:?} (try --help)",
                    NoodlesError::ConfigCliArgumentInvalid.noodles_error_code(),
                    arg_str
                );
                return Err(NoodlesError::ConfigCliArgumentInvalid);
            }
        }
    }

    if expecting_profile_value {
        return Err(NoodlesError::ConfigCliArgumentInvalid);
    }

    Ok(NoodlesCliOptions {
        explicit_user_profile_path,
        show_help_menu,
        run_setup_wizard,
    })
}

fn validate_setup_path_or_explain_constant(
    variable_name: &str,
    candidate_path: &str,
) -> Result<NoodlesAbsolutePath, NoodlesError> {
    let trimmed: &str = if candidate_path == "/" {
        "/"
    } else {
        candidate_path.trim_end_matches('/')
    };
    let path_len: usize = trimmed.len();
    if path_len > NOODLES_ABSOLUTE_PATH_MAX_BYTES {
        let mut out = io::stdout();
        if writeln!(
            out,
            "\nFor {}, the path-string {} is {} bytes long; \
             NOODLES_ABSOLUTE_PATH_MAX_BYTES is {}. Increase that constant in \
             src/noodles_tunnel.rs to {} and rebuild, or use a shorter path.\n",
            variable_name, trimmed, path_len, NOODLES_ABSOLUTE_PATH_MAX_BYTES, path_len
        )
        .is_err()
        {
            return Err(NoodlesError::SetupStdoutWriteFailed);
        }
        return Err(NoodlesError::ConfigPathTooLong);
    }
    NoodlesAbsolutePath::parse_absolute_path_text(trimmed)
}

fn prompt_setup_line(prompt_label: &str, default_value: &str) -> Result<String, NoodlesError> {
    let mut out = io::stdout();
    let write_res = if default_value.is_empty() {
        write!(out, "{}: ", prompt_label)
    } else {
        write!(out, "{} [{}]: ", prompt_label, default_value)
    };
    if write_res.is_err() || out.flush().is_err() {
        return Err(NoodlesError::SetupStdoutWriteFailed);
    }
    let mut line_buf = String::new();
    match io::stdin().read_line(&mut line_buf) {
        Ok(0) => Err(NoodlesError::SetupStdinReadFailed),
        Ok(_) => {
            let trimmed = line_buf.trim();
            if trimmed.is_empty() {
                Ok(String::from(default_value))
            } else {
                Ok(String::from(trimmed))
            }
        }
        Err(_) => Err(NoodlesError::SetupStdinReadFailed),
    }
}

fn print_no_user_profile_found_message() -> Result<(), NoodlesError> {
    let mut out = io::stdout();
    if writeln!(
        out,
        "\nNo local-user profile was found.\n\
         - By default, simple_noodles searches <executable_dir>/{}/{}/ for ramen.toml.\n\
         - Use `--setup` to create a profile, `--user-profile <ABS_PATH>` to load an\n\
           existing profile (including any `ramen` profile), or `--help` for details.\n",
        NOODLES_PROFILES_DIR_NAME, NOODLES_LOCAL_USERS_DIR_NAME
    )
    .is_err()
    {
        return Err(NoodlesError::SetupStdoutWriteFailed);
    }
    Ok(())
}

fn write_discovered_profile_choice_line(
    out: &mut io::Stdout,
    one_based_index: usize,
    profile_dir: &NoodlesAbsolutePath,
) -> Result<(), NoodlesError> {
    let dir_str: &str = profile_dir.read_absolute_path_str()?;
    let leaf_name: Option<&str> = std::path::Path::new(dir_str)
        .file_name()
        .and_then(|name| name.to_str());
    let write_res = match leaf_name {
        Some(name) => writeln!(out, "  [{}] {}  ({})", one_based_index, name, dir_str),
        None => writeln!(out, "  [{}] {}", one_based_index, dir_str),
    };
    if write_res.is_err() {
        return Err(NoodlesError::SetupStdoutWriteFailed);
    }
    Ok(())
}

fn select_local_user_profile_via_streaming_walk(
    search_root: &NoodlesAbsolutePath,
) -> Result<NoodlesAbsolutePath, NoodlesError> {
    let mut deferred_first_profile: Option<NoodlesAbsolutePath> = None;

    let walk_summary =
        match walk_profile_directories_streaming(search_root, |one_based_index, profile_dir| {
            if one_based_index == 1 {
                deferred_first_profile = Some(profile_dir.clone());
                return Ok(NoodlesProfileWalkAction::ContinueWalk);
            }
            let mut out = io::stdout();
            if one_based_index == 2 {
                if writeln!(out, "\nMultiple local-user profiles were found:").is_err() {
                    return Err(NoodlesError::SetupStdoutWriteFailed);
                }
                if let Some(ref first_dir) = deferred_first_profile {
                    write_discovered_profile_choice_line(&mut out, 1, first_dir)?;
                }
            }
            write_discovered_profile_choice_line(&mut out, one_based_index, profile_dir)?;
            Ok(NoodlesProfileWalkAction::ContinueWalk)
        }) {
            Ok(summary) => summary,
            Err(NoodlesError::ProfileNotFound) => {
                print_no_user_profile_found_message()?;
                return Err(NoodlesError::ProfileNotFound);
            }
            Err(other_err) => return Err(other_err),
        };

    let count: usize = walk_summary.read_walk_discovered_profile_count();
    if count == 0 {
        print_no_user_profile_found_message()?;
        return Err(NoodlesError::ProfileNotFound);
    }
    if count == 1 {
        return match walk_summary.borrow_first_discovered_profile_dir() {
            Some(only_dir) => Ok(only_dir.clone()),
            None => Err(NoodlesError::ProfileNotFound),
        };
    }

    let prompt_label = format!("Choose local-user profile (1 to {})", count);
    let choice_str = prompt_setup_line(&prompt_label, "1")?;
    let chosen_1based: usize = match choice_str.parse::<usize>() {
        Ok(n) if (1..=count).contains(&n) => n,
        _ => return Err(NoodlesError::ProfileSelectionInvalid),
    };
    select_nth_profile_directory_from_walk(search_root, chosen_1based)
}

fn resolve_active_local_user_profile_directory(
    explicit_arg: Option<NoodlesAbsolutePath>,
) -> Result<NoodlesAbsolutePath, NoodlesError> {
    if let Some(arg_path) = explicit_arg {
        return select_local_user_profile_via_streaming_walk(&arg_path);
    }
    let exe_parent = resolve_executable_parent_directory()?;
    let exe_str: &str = exe_parent.read_absolute_path_str()?;
    let exe_clean: &str = if exe_str == "/" {
        ""
    } else {
        exe_str.trim_end_matches('/')
    };
    let default_profiles_candidate = format!("{}/{}", exe_clean, NOODLES_PROFILES_DIR_NAME);
    let default_profiles_root = validate_setup_path_or_explain_constant(
        "default_profiles_dir",
        &default_profiles_candidate,
    )?;
    select_local_user_profile_via_streaming_walk(&default_profiles_root)
}

fn clean_profile_share_directory_or_prompt_on_error(
    profile_dir: &NoodlesAbsolutePath,
) -> Result<(), NoodlesError> {
    match securely_wipe_and_remove_profile_share_directory(profile_dir) {
        Ok(_existed) => Ok(()),
        Err(clean_err) => {
            let mut out = io::stdout();
            let err_badge = format_terse_noodles_error_badge(clean_err);
            if writeln!(
                out,
                "\nWARNING ({}): Could not cleanly zero-overwrite and delete {}/{}/.",
                err_badge,
                profile_dir.read_absolute_path_str()?,
                NOODLES_SHARE_DIR_NAME
            )
            .is_err()
            {
                return Err(NoodlesError::SetupStdoutWriteFailed);
            }
            let answer = prompt_setup_line(
                "Do you want to exit now or proceed anyway? (exit/proceed)",
                "exit",
            )?;
            if answer.eq_ignore_ascii_case("proceed") {
                Ok(())
            } else {
                Err(clean_err)
            }
        }
    }
}

fn format_noodles_u64_with_commas(value: u64) -> String {
    let digits = value.to_string();
    let total_len: usize = digits.len();
    let extra_commas: usize = total_len.checked_div(3).unwrap_or(0);
    let mut formatted = String::with_capacity(total_len.saturating_add(extra_commas));
    for (idx, ch) in digits.chars().enumerate() {
        if idx > 0 && total_len.saturating_sub(idx).checked_rem(3) == Some(0) {
            formatted.push(',');
        }
        formatted.push(ch);
    }
    formatted
}

fn format_noodles_byte_size_estimate(byte_count: u64) -> String {
    const ONE_KIB: u64 = 1_024;
    const ONE_MIB: u64 = 1_048_576;
    const ONE_GIB: u64 = 1_073_741_824;

    if byte_count < ONE_KIB {
        return format!("{} B", format_noodles_u64_with_commas(byte_count));
    }
    if byte_count < ONE_MIB {
        let whole = byte_count.checked_div(ONE_KIB).unwrap_or(0);
        let tenths = byte_count
            .checked_rem(ONE_KIB)
            .and_then(|r| r.checked_mul(10))
            .and_then(|v| v.checked_div(ONE_KIB))
            .unwrap_or(0);
        return format!("{}.{} KiB", format_noodles_u64_with_commas(whole), tenths);
    }
    if byte_count < ONE_GIB {
        let whole = byte_count.checked_div(ONE_MIB).unwrap_or(0);
        let tenths = byte_count
            .checked_rem(ONE_MIB)
            .and_then(|r| r.checked_mul(10))
            .and_then(|v| v.checked_div(ONE_MIB))
            .unwrap_or(0);
        return format!("{}.{} MiB", format_noodles_u64_with_commas(whole), tenths);
    }
    let whole = byte_count.checked_div(ONE_GIB).unwrap_or(0);
    let tenths = byte_count
        .checked_rem(ONE_GIB)
        .and_then(|r| r.checked_mul(10))
        .and_then(|v| v.checked_div(ONE_GIB))
        .unwrap_or(0);
    format!("{}.{} GiB", format_noodles_u64_with_commas(whole), tenths)
}

fn parse_setup_u64_non_negative(raw_text: &str) -> Result<u64, NoodlesError> {
    let trimmed: &str = raw_text.trim();
    let bytes: &[u8] = trimmed.as_bytes();
    if bytes.is_empty() || !bytes.iter().all(|b| b.is_ascii_digit()) {
        return Err(NoodlesError::PadSizeSpecInvalid);
    }
    trimmed
        .parse::<u64>()
        .map_err(|_| NoodlesError::PadSizeExceedsSetupLimit)
}

fn prompt_and_confirm_peer_pad_size_spec(
    out: &mut io::Stdout,
    peer_name_str: &str,
) -> Result<NoodlesPadSizeSpec, NoodlesError> {
    let page_bytes_label = format_noodles_byte_size_estimate(NOODLES_PAD_PAGE_FILE_MAX_BYTES);
    let block_label = format_noodles_byte_size_estimate(NOODLES_PAD_TYPICAL_FS_BLOCK_BYTES);

    for _attempt in 0..NOODLES_SETUP_PAD_SIZE_MAX_ATTEMPTS {
        if out
            .write_all(NOODLES_SETUP_CLEAR_BLANK_LINES.as_bytes())
            .is_err()
            || writeln!(
                out,
                "=== Outbound One-Time Pad Size (messages to {peer}) ===\n\
                 1 packet burns 1 line ({line_b} B) from a {page_sz} page file (256 lines/page).\n\
                 Recommended defaults: 1 page = 256 lines (test), 64 pages = 16,384 lines (~1 yr).\n",
                peer = peer_name_str,
                line_b = NOODLES_PAD_LINE_SIZE,
                page_sz = page_bytes_label,
            )
            .is_err()
        {
            return Err(NoodlesError::SetupStdoutWriteFailed);
        }

        let nest0_str = prompt_setup_line(
            &format!(
                "Full padnest_0 units ({} lines each)",
                format_noodles_u64_with_commas(NOODLES_PAD_LINES_PER_NEST0)
            ),
            "0",
        )?;
        let pad_str = prompt_setup_line(
            &format!(
                "Full pads ({} lines = 256 pages each)",
                format_noodles_u64_with_commas(NOODLES_PAD_LINES_PER_PAD)
            ),
            "0",
        )?;
        let page_str = prompt_setup_line(
            &format!(
                "Full pages ({} lines = {} each; 64 default, 1 quick test)",
                format_noodles_u64_with_commas(NOODLES_PAD_LINES_PER_PAGE),
                page_bytes_label
            ),
            "64",
        )?;

        let (nest0_count, pad_count, page_count) = match (
            parse_setup_u64_non_negative(&nest0_str),
            parse_setup_u64_non_negative(&pad_str),
            parse_setup_u64_non_negative(&page_str),
        ) {
            (Ok(n0), Ok(pd), Ok(pg)) => (n0, pd, pg),
            _ => {
                if writeln!(out, "\nPlease enter non-negative whole numbers.").is_err() {
                    return Err(NoodlesError::SetupStdoutWriteFailed);
                }
                let _ack = prompt_setup_line("Press Enter to re-enter", "")?;
                continue;
            }
        };

        let spec = match NoodlesPadSizeSpec::assemble_pad_size_from_hierarchy_counts(
            nest0_count,
            pad_count,
            page_count,
        ) {
            Ok(valid) => valid,
            Err(NoodlesError::PadSizeSpecInvalid) => {
                if writeln!(out, "\nTotal pad size must be at least 1 page.").is_err() {
                    return Err(NoodlesError::SetupStdoutWriteFailed);
                }
                let _ack = prompt_setup_line("Press Enter to re-enter", "")?;
                continue;
            }
            Err(NoodlesError::PadSizeExceedsSetupLimit) => {
                if writeln!(
                    out,
                    "\nExceeds safety limit of {} lines per peer.",
                    format_noodles_u64_with_commas(NOODLES_SETUP_MAX_LINES_PER_PEER)
                )
                .is_err()
                {
                    return Err(NoodlesError::SetupStdoutWriteFailed);
                }
                let _ack = prompt_setup_line("Press Enter to re-enter", "")?;
                continue;
            }
            Err(other_err) => return Err(other_err),
        };

        let total_lines = spec.read_pad_size_total_lines()?;
        let total_pages = spec.read_pad_size_total_pages()?;
        let total_files = spec.read_pad_size_total_files_with_share_copy()?;
        let disk_one = spec.read_pad_size_typical_disk_bytes_single_copy()?;
        let disk_both = spec.read_pad_size_typical_disk_bytes_with_share_copy()?;
        let is_large: bool = total_lines > NOODLES_SETUP_WARN_THRESHOLD_LINES;

        if writeln!(
            out,
            "\nConfirm for {peer}: {lines} lines ({pages} local + {pages} share = {files} files, \
             ~{d1} per copy / ~{d2} while share/ exists; {blk} blocks).",
            peer = peer_name_str,
            lines = format_noodles_u64_with_commas(total_lines),
            pages = format_noodles_u64_with_commas(total_pages),
            files = format_noodles_u64_with_commas(total_files),
            d1 = format_noodles_byte_size_estimate(disk_one),
            d2 = format_noodles_byte_size_estimate(disk_both),
            blk = block_label,
        )
        .is_err()
        {
            return Err(NoodlesError::SetupStdoutWriteFailed);
        }

        let confirm_default = if is_large { "no" } else { "yes" };
        let ans = prompt_setup_line("Proceed? (yes / no to re-enter)", confirm_default)?;
        if ans.eq_ignore_ascii_case("yes") || ans.eq_ignore_ascii_case("y") {
            return Ok(spec);
        }
    }

    Err(NoodlesError::SetupPadSizeRetryBudgetExhausted)
}

fn run_noodles_interactive_setup_wizard() -> Result<(), NoodlesError> {
    let mut out = io::stdout();
    let exe_parent = resolve_executable_parent_directory()?;
    let exe_parent_str: &str = exe_parent.read_absolute_path_str()?;
    let cwd_opt = resolve_current_working_directory().ok();
    let cwd_display: &str = cwd_opt
        .as_ref()
        .and_then(|p| p.read_absolute_path_str().ok())
        .unwrap_or("(unavailable)");

    if out
        .write_all(NOODLES_SETUP_CLEAR_BLANK_LINES.as_bytes())
        .is_err()
        || writeln!(
            out,
            "=== Setup: Simple Noodles (OTP-UDP, Ramen-Interoperable) ===\n\
             Profile storage location:\n\
               [1] Executable parent directory (auto-discovered): {exe}\n\
               [2] Current working directory: {cwd}\n\
               [3] Custom absolute path\n",
            exe = exe_parent_str,
            cwd = cwd_display
        )
        .is_err()
    {
        return Err(NoodlesError::SetupStdoutWriteFailed);
    }

    let loc_choice = prompt_setup_line("Choose base location (1, 2, or 3)", "1")?;
    let (base_dir_str, is_exe_default): (String, bool) = match loc_choice.as_str() {
        "1" => (String::from(exe_parent_str), true),
        "2" => match cwd_opt {
            Some(p) => (String::from(p.read_absolute_path_str()?), false),
            None => return Err(NoodlesError::ConfigExePathFailed),
        },
        "3" => {
            let custom = prompt_setup_line("Custom absolute base directory", exe_parent_str)?;
            let validated = validate_setup_path_or_explain_constant("profile_base_dir", &custom)?;
            (String::from(validated.read_absolute_path_str()?), false)
        }
        _ => return Err(NoodlesError::ProfileSelectionInvalid),
    };
    let base_clean: &str = if base_dir_str == "/" {
        ""
    } else {
        base_dir_str.trim_end_matches('/')
    };

    let self_name_str = prompt_setup_line("Your short ASCII identity name [A-Za-z0-9_-]", "alice")?;
    let self_name = NoodlesIdentityName::parse_identity_name_text(&self_name_str)?;
    let self_display_str = prompt_setup_line(
        "Your TUI display name (UTF-8 / Kanji allowed)",
        &self_name_str,
    )?;
    let self_display_name = NoodlesDisplayName::parse_display_name_text(&self_display_str)?;

    let profile_dir = validate_setup_path_or_explain_constant(
        "local_user_profile_dir",
        &format!(
            "{}/{}/{}/{}",
            base_clean, NOODLES_PROFILES_DIR_NAME, NOODLES_LOCAL_USERS_DIR_NAME, self_name_str
        ),
    )?;
    let target_cfg_path = validate_setup_path_or_explain_constant(
        "ramen_toml_path",
        &format!("{}/ramen.toml", profile_dir.read_absolute_path_str()?),
    )?;
    if std::path::Path::new(target_cfg_path.read_absolute_path_str()?).exists() {
        return Err(NoodlesError::ProfileAlreadyExists);
    }

    let self_id_str = prompt_setup_line("Your unique synchronized collaborator ID (1 to 15)", "1")?;
    let self_id = NoodlesCollaboratorId::parse_collaborator_id_decimal_text(&self_id_str)?;

    let ip_type_str = prompt_setup_line("IP version for this profile (ipv6 or ipv4)", "ipv6")?;
    let ip_family = NoodlesIpProtocolFamily::parse_ip_type_text(&ip_type_str)?;
    let (self_ip_prompt, self_ip_default) = match ip_family {
        NoodlesIpProtocolFamily::Ipv6 => ("Local listen IPv6 on THIS machine", "::"),
        NoodlesIpProtocolFamily::Ipv4 => ("Local listen IPv4 on THIS machine", "0.0.0.0"),
    };
    let self_ip_str = prompt_setup_line(self_ip_prompt, self_ip_default)?;
    let self_ip = NoodlesIpAddress::parse_ip_text_for_family(ip_family, &self_ip_str)?;
    let self_port_str = prompt_setup_line("Local UDP port THIS machine listens on", "41001")?;
    let self_port = NoodlesUdpPort::parse_udp_port_decimal_text(&self_port_str)?;
    let self_endpoint = NoodlesEndpoint::assemble_validated_endpoint(self_ip, self_port)?;

    let peer_count_str = prompt_setup_line("Number of remote collaborators (1 to 8)", "1")?;
    let peer_count: usize = match peer_count_str.parse::<usize>() {
        Ok(n) if (1..=NOODLES_MAX_PEERS).contains(&n) => n,
        _ => return Err(NoodlesError::ConfigPeerCountInvalid),
    };

    let mut roster = NoodlesPeerRoster::create_empty_noodles_peer_roster();
    let mut handoff_notes: Vec<(String, String, String)> = Vec::with_capacity(peer_count);

    for peer_idx in 1..=peer_count {
        if writeln!(
            out,
            "\n=== Remote Collaborator #{} of {} ===",
            peer_idx, peer_count
        )
        .is_err()
        {
            return Err(NoodlesError::SetupStdoutWriteFailed);
        }
        let default_name = format!("peer{}", peer_idx);
        let peer_name_str = prompt_setup_line("Collaborator ASCII name", &default_name)?;
        let peer_name = NoodlesIdentityName::parse_identity_name_text(&peer_name_str)?;
        let peer_display_str = prompt_setup_line("Collaborator display name", &peer_name_str)?;
        let peer_display_name = NoodlesDisplayName::parse_display_name_text(&peer_display_str)?;
        let peer_id_str = prompt_setup_line(
            "Collaborator synchronized ID (1 to 15)",
            &format!("{}", peer_idx.saturating_add(1)),
        )?;
        let peer_id = NoodlesCollaboratorId::parse_collaborator_id_decimal_text(&peer_id_str)?;
        let peer_ip_str = prompt_setup_line("Collaborator remote IP", "")?;
        let peer_ip = NoodlesIpAddress::parse_ip_text_for_family(ip_family, &peer_ip_str)?;
        let peer_port_str = prompt_setup_line(
            "Collaborator remote UDP port",
            &format!("{}", 41001usize.saturating_add(peer_idx)),
        )?;
        let peer_port = NoodlesUdpPort::parse_udp_port_decimal_text(&peer_port_str)?;
        let peer_endpoint = NoodlesEndpoint::assemble_validated_endpoint(peer_ip, peer_port)?;

        let send_pad_path = build_canonical_send_pad_path(&profile_dir, &self_name, &peer_name)?;
        let recv_pad_path = build_canonical_receive_pad_path(&profile_dir, &self_name, &peer_name)?;
        let share_pad_path = build_canonical_share_pad_path(&profile_dir, &self_name, &peer_name)?;

        let pad_spec = prompt_and_confirm_peer_pad_size_spec(&mut out, &peer_name_str)?;
        let bounds = pad_spec.read_pad_size_last_inclusive_index()?;
        let lines =
            generate_noodles_otp_padset_with_share_copy(&send_pad_path, &share_pad_path, bounds)?;
        if writeln!(
            out,
            "  Created {} lines in send + share/.",
            format_noodles_u64_with_commas(lines)
        )
        .is_err()
        {
            return Err(NoodlesError::SetupStdoutWriteFailed);
        }

        let recv_parent = format!(
            "{}/{}/{}",
            profile_dir.read_absolute_path_str()?,
            NOODLES_REMOTE_COLLAB_DIR_NAME,
            peer_name_str
        );
        if std::fs::create_dir_all(&recv_parent).is_err() {
            return Err(NoodlesError::PadDirectoryCreateFailed);
        }

        handoff_notes.push((
            peer_name_str,
            String::from(share_pad_path.read_absolute_path_str()?),
            String::from(recv_pad_path.read_absolute_path_str()?),
        ));

        let peer_rec = NoodlesPeerConfigRecord::assemble_validated_peer_record(
            peer_name,
            peer_display_name,
            peer_id,
            peer_endpoint,
            send_pad_path,
            recv_pad_path,
        )?;
        roster.append_noodles_peer_record(peer_rec)?;
    }

    let app_config = NoodlesAppConfig::assemble_validated_app_config(
        self_name,
        self_display_name,
        self_id,
        self_endpoint,
        NoodlesTuiColorPalette::default_noodles_tui_palette(),
        roster,
    )?;
    write_noodles_app_config_to_toml(&target_cfg_path, &app_config)?;

    if writeln!(
        out,
        "\n=== Saved {} ===\n\
         IMPORTANT: Share files in {}/{}/ BEFORE booting simple_noodles\n\
         (share/ is automatically zero-overwritten and deleted on startup).\n",
        target_cfg_path.read_absolute_path_str()?,
        profile_dir.read_absolute_path_str()?,
        NOODLES_SHARE_DIR_NAME
    )
    .is_err()
    {
        return Err(NoodlesError::SetupStdoutWriteFailed);
    }
    for (peer_name, share_path, recv_path) in handoff_notes.iter() {
        if writeln!(
            out,
            "With {}:\n  Give share copy: {}\n  Place peer pad:  {}",
            peer_name, share_path, recv_path
        )
        .is_err()
        {
            return Err(NoodlesError::SetupStdoutWriteFailed);
        }
    }
    if is_exe_default {
        if writeln!(out, "\nLaunch after pad exchange with:\n  simple_noodles").is_err() {
            return Err(NoodlesError::SetupStdoutWriteFailed);
        }
    } else if writeln!(
        out,
        "\nLaunch after pad exchange with:\n  simple_noodles --user-profile {}",
        profile_dir.read_absolute_path_str()?
    )
    .is_err()
    {
        return Err(NoodlesError::SetupStdoutWriteFailed);
    }

    Ok(())
}

// =============================================================================
// PART 5: UDP NETWORKING (BACKGROUND RX THREAD + BOUNDED TX RETRY)
// =============================================================================

enum NoodlesRxThreadEvent {
    Datagram {
        datagram_bytes: [u8; NOODLES_PACKET_SIZE],
        remote_addr: SocketAddr,
    },
    WrongLength {
        #[cfg(debug_assertions)]
        received_bytes: usize,
        #[cfg(debug_assertions)]
        remote_addr: SocketAddr,
    },
    SocketReadError {
        #[cfg(debug_assertions)]
        error_kind: io::ErrorKind,
    },
}

fn spawn_noodles_udp_receive_thread(
    rx_socket: UdpSocket,
    rx_sender: SyncSender<NoodlesRxThreadEvent>,
    shutdown_flag: Arc<AtomicBool>,
) -> Result<JoinHandle<()>, NoodlesError> {
    let builder = thread::Builder::new().name(String::from("noodles_udp_rx"));
    match builder.spawn(move || {
        let mut recv_buf = [0u8; NOODLES_SOCKET_RECV_BUFFER_BYTES];
        while !shutdown_flag.load(Ordering::Relaxed) {
            match rx_socket.recv_from(&mut recv_buf) {
                Ok((byte_count, remote_addr)) => {
                    if byte_count != NOODLES_PACKET_SIZE {
                        let ev = NoodlesRxThreadEvent::WrongLength {
                            #[cfg(debug_assertions)]
                            received_bytes: byte_count,
                            #[cfg(debug_assertions)]
                            remote_addr,
                        };
                        if let Err(TrySendError::Disconnected(_)) = rx_sender.try_send(ev) {
                            break;
                        }
                        continue;
                    }
                    let mut exact_pkt = [0u8; NOODLES_PACKET_SIZE];
                    if let Some(src) = recv_buf.get(0..NOODLES_PACKET_SIZE) {
                        for (dst, &b) in exact_pkt.iter_mut().zip(src.iter()) {
                            *dst = b;
                        }
                    }
                    match rx_sender.try_send(NoodlesRxThreadEvent::Datagram {
                        datagram_bytes: exact_pkt,
                        remote_addr,
                    }) {
                        Ok(()) | Err(TrySendError::Full(_)) => {}
                        Err(TrySendError::Disconnected(_)) => break,
                    }
                }
                Err(io_err) => {
                    if matches!(
                        io_err.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) {
                        continue;
                    }
                    let ev = NoodlesRxThreadEvent::SocketReadError {
                        #[cfg(debug_assertions)]
                        error_kind: io_err.kind(),
                    };
                    if let Err(TrySendError::Disconnected(_)) = rx_sender.try_send(ev) {
                        break;
                    }
                    thread::sleep(Duration::from_millis(10));
                }
            }
        }
    }) {
        Ok(handle) => Ok(handle),
        Err(_) => Err(NoodlesError::ThreadSpawnFailed),
    }
}

fn send_noodles_datagram_with_retry(
    tx_socket: &UdpSocket,
    destination: SocketAddr,
    packet: &[u8; NOODLES_PACKET_SIZE],
) -> Result<(), NoodlesError> {
    let mut last_err: NoodlesError = NoodlesError::SocketWriteFailed;
    for attempt in 1..=NOODLES_SOCKET_SEND_MAX_ATTEMPTS {
        match tx_socket.send_to(packet, destination) {
            Ok(written) if written == NOODLES_PACKET_SIZE => return Ok(()),
            Ok(_) => last_err = NoodlesError::SocketSendIncomplete,
            Err(_) => last_err = NoodlesError::SocketWriteFailed,
        }
        if attempt < NOODLES_SOCKET_SEND_MAX_ATTEMPTS && last_err.is_noodles_error_retryable() {
            thread::sleep(Duration::from_millis(NOODLES_SOCKET_SEND_BACKOFF_MILLIS));
        } else {
            break;
        }
    }
    Err(last_err)
}

// =============================================================================
// PART 6: RUNTIME STATE, OVERLAY MENUS & DIRECT ANSI RENDERER
// =============================================================================

#[derive(Copy, Clone, PartialEq, Eq)]
enum NoodlesOverlayMode {
    Closed,
    CommandMenu,
    HelpScreen,
    DimensionsMenu,
}

#[derive(Copy, Clone, PartialEq, Eq)]
enum NoodlesDimensionSourceMode {
    AutoDetectKernel,
    ManualOverride,
}

struct NoodlesTuiRuntime {
    app_config: NoodlesAppConfig,
    local_ip_family: NoodlesIpProtocolFamily,
    tui_color_palette: NoodlesTuiColorPalette,
    tx_socket: UdpSocket,
    rx_receiver: Receiver<NoodlesRxThreadEvent>,
    peer_active_endpoints: Vec<SocketAddr>,
    peer_sessions: Vec<NoodlesPeerSessionState>,
    grid_cells: Vec<NoodlesHorizontalCell>,
    self_grid_cell_index: Option<usize>,
    self_display_label: String,
    self_bar_last_line: String,
    error_log_path: Option<NoodlesAbsolutePath>,
    error_log_entries_written: u32,
    input_buffer: String,
    info_bar_message: String,
    overlay_mode: NoodlesOverlayMode,
    dimension_mode: NoodlesDimensionSourceMode,
    active_dimensions: NoodlesTerminalDimensions,
    needs_redraw: bool,
    render_frame_bytes: Vec<u8>,
    origin_instant: Instant,
}

impl NoodlesTuiRuntime {
    fn record_runtime_error(&mut self, error: NoodlesError, debug_context: &str) {
        if self.error_log_entries_written >= NOODLES_ERROR_LOG_MAX_ENTRIES_PER_SESSION {
            return;
        }
        if let Some(ref log_path) = self.error_log_path
            && append_noodles_error_log_entry(log_path, error, debug_context).is_ok()
        {
            self.error_log_entries_written = self.error_log_entries_written.saturating_add(1);
        }
    }

    fn send_one_packet_to_peer_slot(
        &mut self,
        peer_slot: usize,
        utf8_chunk: &str,
        explicit_control_action: Option<NoodlesResetAction>,
    ) -> Result<(), NoodlesError> {
        let self_id = self.app_config.read_local_self_id()?;
        let peer_record = self
            .app_config
            .borrow_remote_peer_roster()
            .borrow_peer_record_at_slot(peer_slot)?;
        let destination: SocketAddr = match self.peer_active_endpoints.get(peer_slot) {
            Some(&addr) => addr,
            None => peer_record
                .borrow_peer_endpoint()
                .read_endpoint_socket_addr()?,
        };
        let send_pad_root = peer_record.borrow_peer_tx_pad_root();

        let (conf_low6, reset_action, conf_rolling) = match self.peer_sessions.get(peer_slot) {
            Some(session) => session.read_outbound_confirmation_fields(explicit_control_action),
            None => return Err(NoodlesError::SessionPeerSlotNotFound),
        };
        let ts_mod_4096: u16 = read_current_timestamp_mod_4096_secs()?;

        let mut pad_line = [0u8; NOODLES_PAD_LINE_SIZE];
        let used_pad_index = consume_next_tx_pad_line_destructive(send_pad_root, &mut pad_line)?;

        let frame_meta = NoodlesOutboundFrameMeta {
            frame_pad_index: used_pad_index,
            frame_sender_id: self_id,
            frame_timestamp_mod_4096: ts_mod_4096,
            frame_confirmed_index_low6: conf_low6,
            frame_reset_action: reset_action,
            frame_confirmed_rolling_byte: conf_rolling,
        };
        let mut wire_packet = [0u8; NOODLES_PACKET_SIZE];
        let zero_padded_payload =
            encode_noodles_otp_packet(&frame_meta, utf8_chunk, &pad_line, &mut wire_packet)?;

        if let Some(session) = self.peer_sessions.get_mut(peer_slot) {
            session.record_outbound_sent_packet(
                used_pad_index,
                &zero_padded_payload,
                reset_action,
            )?;
        }

        send_noodles_datagram_with_retry(&self.tx_socket, destination, &wire_packet)
    }

    fn broadcast_user_input_line(&mut self) {
        let message_text = self.input_buffer.trim().to_string();
        self.input_buffer.clear();
        self.needs_redraw = true;
        if message_text.is_empty() {
            return;
        }

        // Odds and Evens: odd peer count shows self in a full grid cell;
        // even peer count shows self's latest line in the 1-row [my text] bar.
        if let Some(self_idx) = self.self_grid_cell_index {
            if let Some(self_cell) = self.grid_cells.get_mut(self_idx) {
                self_cell.append_message_text(&message_text);
            }
        } else {
            self.self_bar_last_line = message_text.clone();
        }

        let peer_count: usize = match self
            .app_config
            .borrow_remote_peer_roster()
            .read_noodles_peer_count()
        {
            Ok(n) => n,
            Err(err) => {
                self.record_runtime_error(err, "tx_peer_count");
                self.info_bar_message = format_terse_noodles_error_badge(err);
                return;
            }
        };

        let mut remaining: &str = message_text.as_str();
        for _chunk_num in 0..NOODLES_MAX_CHUNKS_PER_MESSAGE {
            if remaining.is_empty() {
                break;
            }
            let (chunk, tail) = split_next_utf8_packet_chunk(remaining);
            if chunk.is_empty() {
                break;
            }
            for peer_slot in 0..peer_count {
                if let Err(send_err) = self.send_one_packet_to_peer_slot(peer_slot, chunk, None) {
                    #[cfg(debug_assertions)]
                    {
                        let ctx = format!("tx_send peer={}", peer_slot);
                        self.record_runtime_error(send_err, &ctx);
                    }
                    #[cfg(not(debug_assertions))]
                    {
                        self.record_runtime_error(send_err, "");
                    }
                    self.info_bar_message = format_terse_noodles_error_badge(send_err);
                }
            }
            remaining = tail;
        }
    }

    fn drain_inbound_datagrams(&mut self, now_millis: u64) {
        for _step in 0..NOODLES_RX_CHANNEL_CAPACITY {
            match self.rx_receiver.try_recv() {
                Ok(NoodlesRxThreadEvent::Datagram {
                    datagram_bytes,
                    remote_addr,
                }) => {
                    if let Err(drop_err) =
                        self.process_one_inbound_datagram(&datagram_bytes, remote_addr, now_millis)
                    {
                        #[cfg(debug_assertions)]
                        {
                            let ctx = format!("rx_drop src={}", remote_addr);
                            self.record_runtime_error(drop_err, &ctx);
                        }
                        #[cfg(not(debug_assertions))]
                        {
                            self.record_runtime_error(drop_err, "");
                        }
                    }
                }
                Ok(NoodlesRxThreadEvent::WrongLength {
                    #[cfg(debug_assertions)]
                    received_bytes,
                    #[cfg(debug_assertions)]
                    remote_addr,
                }) => {
                    #[cfg(debug_assertions)]
                    {
                        let ctx = format!("rx_len src={} bytes={}", remote_addr, received_bytes);
                        self.record_runtime_error(NoodlesError::PacketWrongLength, &ctx);
                    }
                    #[cfg(not(debug_assertions))]
                    {
                        self.record_runtime_error(NoodlesError::PacketWrongLength, "");
                    }
                }
                Ok(NoodlesRxThreadEvent::SocketReadError {
                    #[cfg(debug_assertions)]
                    error_kind,
                }) => {
                    #[cfg(debug_assertions)]
                    {
                        let ctx = format!("rx_sock kind={:?}", error_kind);
                        self.record_runtime_error(NoodlesError::SocketReadFailed, &ctx);
                    }
                    #[cfg(not(debug_assertions))]
                    {
                        self.record_runtime_error(NoodlesError::SocketReadFailed, "");
                    }
                }
                Err(TryRecvError::Empty) | Err(TryRecvError::Disconnected) => break,
            }
        }
    }

    fn process_one_inbound_datagram(
        &mut self,
        datagram: &[u8; NOODLES_PACKET_SIZE],
        remote_addr: SocketAddr,
        now_millis: u64,
    ) -> Result<(), NoodlesError> {
        let local_now_mod_4096 = read_current_timestamp_mod_4096_secs()?;
        let header = parse_noodles_packet_header_fail_fast(datagram, local_now_mod_4096)?;
        let peer_slot = self
            .app_config
            .borrow_remote_peer_roster()
            .find_peer_slot_by_collaborator_id(header.header_sender_id)?;

        match self.peer_sessions.get(peer_slot) {
            Some(session) => {
                session.check_inbound_index_within_lookback(header.header_pad_index)?
            }
            None => return Err(NoodlesError::SessionPeerSlotNotFound),
        }

        let recv_pad_root = self
            .app_config
            .borrow_remote_peer_roster()
            .borrow_peer_record_at_slot(peer_slot)?
            .borrow_peer_rx_pad_root()
            .clone();
        let mut recv_pad_line = [0u8; NOODLES_PAD_LINE_SIZE];
        read_rx_pad_line_nondestructive(
            &recv_pad_root,
            header.header_pad_index,
            &mut recv_pad_line,
        )?;

        let decoded = authenticate_and_decode_noodles_packet(datagram, header, &recv_pad_line)?;

        let family_matches = match self.local_ip_family {
            NoodlesIpProtocolFamily::Ipv4 => remote_addr.is_ipv4(),
            NoodlesIpProtocolFamily::Ipv6 => remote_addr.is_ipv6(),
        };
        if family_matches && let Some(active_ep) = self.peer_active_endpoints.get_mut(peer_slot) {
            *active_ep = remote_addr;
        }

        let prev_light = self
            .peer_sessions
            .get(peer_slot)
            .map(|s| s.read_peer_traffic_light_state());
        let delivery_batch = {
            let session = self
                .peer_sessions
                .get_mut(peer_slot)
                .ok_or(NoodlesError::SessionPeerSlotNotFound)?;
            let batch = session.evaluate_authenticated_inbound_packet(decoded, now_millis)?;
            let highest_u32 = session.read_highest_authenticated_rx_u32();
            burn_authenticated_rx_pad_line_and_prune(
                &recv_pad_root,
                header.header_pad_index,
                highest_u32,
                session.borrow_rx_prune_cursor_mut(),
            )?;
            batch
        };
        let new_light = self
            .peer_sessions
            .get(peer_slot)
            .map(|s| s.read_peer_traffic_light_state());
        if prev_light != new_light {
            self.needs_redraw = true;
        }

        self.apply_delivery_batch_to_tui(peer_slot, delivery_batch);
        Ok(())
    }

    fn poll_all_peer_escrows(&mut self, now_millis: u64) {
        let peer_count = self.peer_sessions.len();
        for peer_slot in 0..peer_count {
            let prev_light = self
                .peer_sessions
                .get(peer_slot)
                .map(|s| s.read_peer_traffic_light_state());
            let poll_res = self
                .peer_sessions
                .get_mut(peer_slot)
                .map(|s| s.poll_expired_escrow_packets(now_millis));
            let new_light = self
                .peer_sessions
                .get(peer_slot)
                .map(|s| s.read_peer_traffic_light_state());
            if prev_light != new_light {
                self.needs_redraw = true;
            }
            match poll_res {
                Some(Ok(batch)) => {
                    if batch.read_delivery_batch_len() > 0 {
                        self.apply_delivery_batch_to_tui(peer_slot, batch);
                    }
                }
                Some(Err(err)) => {
                    self.record_runtime_error(err, "rx_escrow_poll");
                    self.info_bar_message = format_terse_noodles_error_badge(err);
                    self.needs_redraw = true;
                }
                None => {}
            }
        }
    }

    fn apply_delivery_batch_to_tui(&mut self, peer_slot: usize, batch: NoodlesDeliveryBatch) {
        let peer_name: String = self
            .grid_cells
            .get(peer_slot)
            .map(|c| c.cell_label.clone())
            .unwrap_or_else(|| String::from("peer"));

        let mut need_send_confirm: bool = false;
        let event_count: usize = batch.read_delivery_batch_len();
        if event_count > 0 {
            self.needs_redraw = true;
        }
        for idx in 0..event_count {
            if let Some(event) = batch.read_delivery_event_at(idx) {
                match event {
                    NoodlesSessionDeliveryEvent::ChatMessage(pkt) => {
                        match pkt.read_decoded_message_str() {
                            Ok(text) => {
                                if let Some(cell) = self.grid_cells.get_mut(peer_slot) {
                                    cell.append_message_text(text);
                                }
                            }
                            Err(err) => {
                                self.record_runtime_error(err, "rx_decode_str");
                                self.info_bar_message = format_terse_noodles_error_badge(err);
                            }
                        }
                    }
                    NoodlesSessionDeliveryEvent::PeerRequestedReset => {
                        if let Some(cell) = self.grid_cells.get_mut(peer_slot) {
                            cell.append_message_text("[RESET REQ]");
                        }
                        self.info_bar_message = format!(
                            "{} requests reset; confirm via Esc -> [{}].",
                            peer_name,
                            peer_slot.saturating_add(1)
                        );
                    }
                    NoodlesSessionDeliveryEvent::ResetCompleted => {
                        if let Some(cell) = self.grid_cells.get_mut(peer_slot) {
                            cell.append_message_text("[RESET OK]");
                        }
                        self.info_bar_message =
                            format!("{} stop-light reset confirmed: OK.", peer_name);
                    }
                    NoodlesSessionDeliveryEvent::ResetCompletedSendConfirm => {
                        if let Some(cell) = self.grid_cells.get_mut(peer_slot) {
                            cell.append_message_text("[RESET OK]");
                        }
                        self.info_bar_message =
                            format!("{} mutual reset complete (Green).", peer_name);
                        need_send_confirm = true;
                    }
                }
            }
        }

        if need_send_confirm
            && let Err(err) = self.send_one_packet_to_peer_slot(
                peer_slot,
                "",
                Some(NoodlesResetAction::ConfirmTrafficLightReset),
            )
        {
            self.record_runtime_error(err, "tx_reset_confirm");
            self.info_bar_message = format_terse_noodles_error_badge(err);
        }
    }

    fn trigger_peer_reset_from_menu(&mut self, peer_slot: usize) {
        let directive = match self.peer_sessions.get_mut(peer_slot) {
            Some(s) => s.initiate_or_confirm_local_reset(),
            None => return,
        };
        let peer_name: String = self
            .grid_cells
            .get(peer_slot)
            .map(|c| c.cell_label.clone())
            .unwrap_or_else(|| String::from("peer"));

        let action = match directive {
            NoodlesResetControlDirective::SendResetRequest => {
                self.info_bar_message = format!("Reset requested for {} (Amber).", peer_name);
                NoodlesResetAction::RequestTrafficLightReset
            }
            NoodlesResetControlDirective::SendResetConfirmAndAnnounce => {
                if let Some(cell) = self.grid_cells.get_mut(peer_slot) {
                    cell.append_message_text("[RESET OK]");
                }
                self.info_bar_message =
                    format!("Stop-light reset confirmed for {} (OK).", peer_name);
                NoodlesResetAction::ConfirmTrafficLightReset
            }
        };

        if let Err(err) = self.send_one_packet_to_peer_slot(peer_slot, "", Some(action)) {
            self.record_runtime_error(err, "tx_reset_menu");
            self.info_bar_message = format_terse_noodles_error_badge(err);
        }
        self.needs_redraw = true;
    }

    fn apply_manual_dimensions(&mut self, cols: u16, rows: u16) {
        let clamped_c = cols.clamp(NOODLES_TERM_MIN_COLS, NOODLES_TERM_MAX_COLS);
        let clamped_r = rows.clamp(NOODLES_TERM_MIN_ROWS, NOODLES_TERM_MAX_ROWS);
        if let Ok(dims) =
            NoodlesTerminalDimensions::assemble_strict_terminal_dimensions(clamped_c, clamped_r)
        {
            self.dimension_mode = NoodlesDimensionSourceMode::ManualOverride;
            self.active_dimensions = dims;
            self.info_bar_message = format!("Manual size: {}x{}.", clamped_c, clamped_r);
            self.needs_redraw = true;
        }
    }

    fn refresh_auto_dimensions_if_enabled(&mut self, terminal: &RawTerminalX86) {
        if self.dimension_mode != NoodlesDimensionSourceMode::AutoDetectKernel {
            return;
        }
        if let Ok(detected) = terminal.query_terminal_dimensions_x86()
            && detected != self.active_dimensions
        {
            self.active_dimensions = detected;
            self.needs_redraw = true;
        }
    }

    /// Handles one decoded key event; returns `true` if the application should exit cleanly.
    fn handle_decoded_key_event(
        &mut self,
        key_ev: NoodlesKeyEvent,
        terminal: &RawTerminalX86,
    ) -> bool {
        match self.overlay_mode {
            NoodlesOverlayMode::Closed => match key_ev {
                NoodlesKeyEvent::Escape => {
                    self.overlay_mode = NoodlesOverlayMode::CommandMenu;
                    self.needs_redraw = true;
                }
                NoodlesKeyEvent::Enter => {
                    self.broadcast_user_input_line();
                }
                NoodlesKeyEvent::Backspace => {
                    if self.input_buffer.pop().is_some() {
                        self.needs_redraw = true;
                    }
                }
                NoodlesKeyEvent::Char(ch) => {
                    if !is_noodles_forbidden_terminal_char(ch)
                        && self.input_buffer.chars().count() < NOODLES_INPUT_MAX_CHARS
                    {
                        self.input_buffer.push(ch);
                        self.needs_redraw = true;
                    }
                }
            },
            NoodlesOverlayMode::CommandMenu => match key_ev {
                NoodlesKeyEvent::Escape | NoodlesKeyEvent::Enter => {
                    self.overlay_mode = NoodlesOverlayMode::Closed;
                    self.needs_redraw = true;
                }
                NoodlesKeyEvent::Char('q' | 'Q' | 'ｑ' | 'Ｑ') => return true,
                NoodlesKeyEvent::Char('h' | 'H' | 'ｈ' | 'Ｈ') => {
                    self.overlay_mode = NoodlesOverlayMode::HelpScreen;
                    self.needs_redraw = true;
                }
                NoodlesKeyEvent::Char('d' | 'D' | 'ｄ' | 'Ｄ') => {
                    self.overlay_mode = NoodlesOverlayMode::DimensionsMenu;
                    self.needs_redraw = true;
                }
                NoodlesKeyEvent::Char('r' | 'R' | 'ｒ' | 'Ｒ') => {
                    self.overlay_mode = NoodlesOverlayMode::Closed;
                    if self.dimension_mode == NoodlesDimensionSourceMode::AutoDetectKernel
                        && let Ok(detected) = terminal.query_terminal_dimensions_x86()
                    {
                        self.active_dimensions = detected;
                    }
                    self.info_bar_message = String::from("Screen redrawn.");
                    self.needs_redraw = true;
                }
                NoodlesKeyEvent::Char(digit_ch) => {
                    if let Some(slot_idx) = map_esc_menu_peer_digit_to_slot(digit_ch)
                        && slot_idx < self.peer_sessions.len()
                    {
                        self.trigger_peer_reset_from_menu(slot_idx);
                        self.overlay_mode = NoodlesOverlayMode::Closed;
                    }
                }
                NoodlesKeyEvent::Backspace => {}
            },
            NoodlesOverlayMode::HelpScreen => match key_ev {
                NoodlesKeyEvent::Escape
                | NoodlesKeyEvent::Enter
                | NoodlesKeyEvent::Char('h' | 'H' | 'ｈ' | 'Ｈ') => {
                    self.overlay_mode = NoodlesOverlayMode::CommandMenu;
                    self.needs_redraw = true;
                }
                NoodlesKeyEvent::Char('q' | 'Q' | 'ｑ' | 'Ｑ') => return true,
                _ => {}
            },
            NoodlesOverlayMode::DimensionsMenu => {
                let (cur_c, cur_r) = self
                    .active_dimensions
                    .read_terminal_cols_rows()
                    .unwrap_or((80, 24));
                match key_ev {
                    NoodlesKeyEvent::Escape | NoodlesKeyEvent::Enter => {
                        self.overlay_mode = NoodlesOverlayMode::CommandMenu;
                        self.needs_redraw = true;
                    }
                    NoodlesKeyEvent::Char('a' | 'A' | 'ａ' | 'Ａ') => {
                        self.dimension_mode = NoodlesDimensionSourceMode::AutoDetectKernel;
                        match terminal.query_terminal_dimensions_x86() {
                            Ok(dims) => {
                                self.active_dimensions = dims;
                                self.info_bar_message = String::from("Size: Auto (TIOCGWINSZ).");
                            }
                            Err(err) => {
                                self.record_runtime_error(err, "menu_winsize");
                                self.info_bar_message = format_terse_noodles_error_badge(err);
                            }
                        }
                        self.needs_redraw = true;
                    }
                    NoodlesKeyEvent::Char('1' | '１') => self.apply_manual_dimensions(80, 24),
                    NoodlesKeyEvent::Char('2' | '２') => self.apply_manual_dimensions(100, 30),
                    NoodlesKeyEvent::Char('3' | '３') => self.apply_manual_dimensions(120, 36),
                    NoodlesKeyEvent::Char('4' | '４') => self.apply_manual_dimensions(160, 45),
                    NoodlesKeyEvent::Char('+' | '=') => {
                        self.apply_manual_dimensions(cur_c.saturating_add(4), cur_r)
                    }
                    NoodlesKeyEvent::Char('-') => {
                        self.apply_manual_dimensions(cur_c.saturating_sub(4), cur_r)
                    }
                    NoodlesKeyEvent::Char(']') => {
                        self.apply_manual_dimensions(cur_c, cur_r.saturating_add(2))
                    }
                    NoodlesKeyEvent::Char('[') => {
                        self.apply_manual_dimensions(cur_c, cur_r.saturating_sub(2))
                    }
                    _ => {}
                }
            }
        }
        false
    }

    /// Renders the entire Odds-and-Evens horizontal grid, stop-lights, info/input bars,
    /// and any open overlay into the reusable byte buffer and flushes in one write.
    fn render_full_frame_to_tty(
        &mut self,
        terminal: &mut RawTerminalX86,
    ) -> Result<(), NoodlesError> {
        let (total_cols_u16, total_rows_u16) =
            match self.active_dimensions.read_terminal_cols_rows() {
                Ok(pair) => pair,
                Err(err) => {
                    self.record_runtime_error(err, "render_dims");
                    (80, 24)
                }
            };
        let total_cols: usize = usize::from(total_cols_u16);

        let text_rgb = self
            .tui_color_palette
            .read_lane_text_settled_rgb()
            .and_then(|c| c.read_rgb_channels())
            .unwrap_or(NOODLES_DEFAULT_TUI_TEXT_RGB);
        let old_text_rgb: (u8, u8, u8) = (
            text_rgb.0.checked_div(3).unwrap_or(20).max(55),
            text_rgb.1.checked_div(3).unwrap_or(20).max(55),
            text_rgb.2.checked_div(3).unwrap_or(20).max(55),
        );
        let info_fg = self
            .tui_color_palette
            .read_info_bar_fg_rgb()
            .and_then(|c| c.read_rgb_channels())
            .unwrap_or(NOODLES_DEFAULT_TUI_INFO_RGB);
        let info_bg = self
            .tui_color_palette
            .read_info_bar_bg_rgb()
            .and_then(|c| c.read_rgb_channels())
            .unwrap_or(NOODLES_DEFAULT_TUI_INFO_BG_RGB);
        let input_fg = self
            .tui_color_palette
            .read_input_bar_fg_rgb()
            .and_then(|c| c.read_rgb_channels())
            .unwrap_or(NOODLES_DEFAULT_TUI_INPUT_RGB);

        let mut frame = std::mem::take(&mut self.render_frame_bytes);
        frame.clear();

        // Hide cursor and clear screen cleanly on each dirty redraw.
        frame.extend_from_slice(b"\x1b[?25l\x1b[0m");

        // Row 1 (Debug builds only): high-visibility orange warning banner.
        #[cfg(debug_assertions)]
        let grid_start_row: u16 = {
            push_ansi_move_cursor(&mut frame, 1, 1);
            push_ansi_bold(&mut frame);
            push_ansi_fg_rgb(&mut frame, (0, 0, 0));
            push_ansi_bg_rgb(&mut frame, (235, 125, 0));
            let wrote = push_str_clamped_to_display_cols(
                &mut frame,
                NOODLES_DEBUG_MODE_BANNER_TEXT,
                total_cols,
            );
            push_spaces(&mut frame, total_cols.saturating_sub(wrote));
            push_ansi_reset(&mut frame);
            2
        };
        #[cfg(not(debug_assertions))]
        let grid_start_row: u16 = 1;

        let input_row: u16 = total_rows_u16;
        let info_row: u16 = total_rows_u16.saturating_sub(1);
        let has_even_self_bar: bool = self.self_grid_cell_index.is_none();
        let grid_end_row_exclusive: u16 = if has_even_self_bar {
            total_rows_u16.saturating_sub(2)
        } else {
            info_row
        };
        let grid_total_rows: u16 = grid_end_row_exclusive.saturating_sub(grid_start_row);

        // --- Odds and Evens 2-column grid ---
        let cell_count: usize = self.grid_cells.len();
        let row_bands: usize = cell_count
            .checked_add(1)
            .and_then(|v| v.checked_div(2))
            .unwrap_or(1)
            .max(1);
        let row_bands_u16: u16 = u16::try_from(row_bands).unwrap_or(1).max(1);
        let left_w_u16: u16 = total_cols_u16.checked_div(2).unwrap_or(20).max(4);
        let right_w_u16: u16 = total_cols_u16.saturating_sub(left_w_u16).max(4);
        let base_band_h: u16 = grid_total_rows
            .checked_div(row_bands_u16)
            .unwrap_or(2)
            .max(2);
        let rem_rows: u16 = grid_total_rows.checked_rem(row_bands_u16).unwrap_or(0);

        let mut cur_y: u16 = grid_start_row;
        for band_r in 0..row_bands {
            let band_r_u16: u16 = u16::try_from(band_r).unwrap_or(0);
            let band_h: u16 = if band_r_u16 < rem_rows {
                base_band_h.saturating_add(1)
            } else {
                base_band_h
            };

            for band_c in 0usize..2usize {
                let cell_idx: usize = band_r.saturating_mul(2).saturating_add(band_c);
                if cell_idx >= cell_count {
                    continue;
                }
                let cell_x: u16 = if band_c == 0 {
                    1
                } else {
                    1u16.saturating_add(left_w_u16)
                };
                let cell_w_u16: u16 = if band_c == 0 { left_w_u16 } else { right_w_u16 };
                let cell_w: usize = usize::from(cell_w_u16);
                let is_alt_bg: bool = band_r.saturating_add(band_c).checked_rem(2) == Some(1);
                let cell_bg = if is_alt_bg {
                    NOODLES_CELL_BG_ALT_RGB
                } else {
                    NOODLES_CELL_BG_DARK_RGB
                };
                let hdr_bg = if is_alt_bg {
                    NOODLES_CELL_HDR_BG_ALT_RGB
                } else {
                    NOODLES_CELL_HDR_BG_DARK_RGB
                };

                // Cell Row 0: Stop-light + collaborator/self display name.
                let peer_slot_opt = self
                    .grid_cells
                    .get(cell_idx)
                    .and_then(|c| c.peer_slot_index);
                let (light_sym, light_rgb): (&str, (u8, u8, u8)) = match peer_slot_opt {
                    Some(peer_slot) => {
                        let st = self
                            .peer_sessions
                            .get(peer_slot)
                            .map(|s| s.read_peer_traffic_light_state())
                            .unwrap_or(NoodlesTrafficLightState::Untested);
                        match st {
                            NoodlesTrafficLightState::Untested => ("·", (130, 130, 130)),
                            NoodlesTrafficLightState::Healthy => ("■", (60, 235, 90)),
                            NoodlesTrafficLightState::Broken => ("✕", (245, 70, 70)),
                            NoodlesTrafficLightState::ResetRequestedBySelf
                            | NoodlesTrafficLightState::ResetRequestedByPeer => {
                                ("▲", (245, 205, 50))
                            }
                        }
                    }
                    None => ("[ME]", (110, 210, 120)),
                };

                push_ansi_move_cursor(&mut frame, cur_y, cell_x);
                push_ansi_bg_rgb(&mut frame, hdr_bg);
                push_ansi_bold(&mut frame);
                push_ansi_fg_rgb(&mut frame, light_rgb);
                let mut hdr_used = push_str_clamped_to_display_cols(&mut frame, light_sym, cell_w);
                if hdr_used < cell_w {
                    frame.push(b' ');
                    hdr_used = hdr_used.saturating_add(1);
                }
                push_ansi_fg_rgb(&mut frame, (165, 225, 165));
                if let Some(cell) = self.grid_cells.get(cell_idx) {
                    let rem_w = cell_w.saturating_sub(hdr_used);
                    hdr_used = hdr_used.saturating_add(push_str_clamped_to_display_cols(
                        &mut frame,
                        &cell.cell_label,
                        rem_w,
                    ));
                }
                push_spaces(&mut frame, cell_w.saturating_sub(hdr_used));
                push_ansi_reset(&mut frame);

                // Cell Rows 1..band_h: Horizontal wrap-over-greyed-text body.
                let body_rows_u16: u16 = band_h.saturating_sub(1);
                let body_rows: usize = usize::from(body_rows_u16);
                if let Some(cell) = self.grid_cells.get_mut(cell_idx) {
                    cell.ensure_cell_grid_dimensions(cell_w, body_rows.max(1));
                    let mut utf8_tmp = [0u8; 4];

                    for r in 0..body_rows {
                        let screen_row = cur_y
                            .saturating_add(1)
                            .saturating_add(u16::try_from(r).unwrap_or(0));
                        if screen_row >= grid_end_row_exclusive {
                            break;
                        }
                        push_ansi_move_cursor(&mut frame, screen_row, cell_x);
                        push_ansi_bg_rgb(&mut frame, cell_bg);
                        let mut current_old_flag: Option<bool> = None;

                        if let Some(row_vec) = cell.grid_rows_vec.get(r) {
                            for slot in row_vec.iter().take(cell_w) {
                                match slot.glyph_kind {
                                    NoodlesCellGlyphKind::WideTrail => {}
                                    NoodlesCellGlyphKind::Empty => {
                                        frame.push(b' ');
                                    }
                                    NoodlesCellGlyphKind::HalfWidth(ch)
                                    | NoodlesCellGlyphKind::WideLead(ch) => {
                                        if current_old_flag != Some(slot.is_wrapped_old) {
                                            push_ansi_fg_rgb(
                                                &mut frame,
                                                if slot.is_wrapped_old {
                                                    old_text_rgb
                                                } else {
                                                    text_rgb
                                                },
                                            );
                                            current_old_flag = Some(slot.is_wrapped_old);
                                        }
                                        let encoded = ch.encode_utf8(&mut utf8_tmp);
                                        frame.extend_from_slice(encoded.as_bytes());
                                    }
                                }
                            }
                        }
                        push_ansi_reset(&mut frame);
                    }
                }
            }

            cur_y = cur_y.saturating_add(band_h);
        }

        // Even peer count: 1-row [my text] bar directly above info bar.
        if has_even_self_bar {
            let self_bar_row = total_rows_u16.saturating_sub(2);
            push_ansi_move_cursor(&mut frame, self_bar_row, 1);
            push_ansi_bg_rgb(&mut frame, NOODLES_SELF_BAR_BG_RGB);
            push_ansi_bold(&mut frame);
            push_ansi_fg_rgb(&mut frame, (130, 210, 130));
            let prefix = format!("[{}] ", self.self_display_label);
            let mut used = push_str_clamped_to_display_cols(&mut frame, &prefix, total_cols);
            push_ansi_reset(&mut frame);
            push_ansi_bg_rgb(&mut frame, NOODLES_SELF_BAR_BG_RGB);
            push_ansi_fg_rgb(&mut frame, text_rgb);
            let rem_w = total_cols.saturating_sub(used);
            let (tail_str, tail_w) =
                select_tail_slice_for_display_cols(&self.self_bar_last_line, rem_w);
            let _ = push_str_clamped_to_display_cols(&mut frame, tail_str, rem_w);
            used = used.saturating_add(tail_w);
            push_spaces(&mut frame, total_cols.saturating_sub(used));
            push_ansi_reset(&mut frame);
        }

        // Info bar (1 row).
        push_ansi_move_cursor(&mut frame, info_row, 1);
        push_ansi_fg_rgb(&mut frame, info_fg);
        push_ansi_bg_rgb(&mut frame, info_bg);
        let info_text = format!("(Esc->Menu) {}", self.info_bar_message);
        let info_used = push_str_clamped_to_display_cols(&mut frame, &info_text, total_cols);
        push_spaces(&mut frame, total_cols.saturating_sub(info_used));
        push_ansi_reset(&mut frame);

        // Input bar (bottom row) with tail scroll and anchored Input Method Editor caret.
        push_ansi_move_cursor(&mut frame, input_row, 1);
        push_ansi_bg_rgb(&mut frame, NOODLES_CELL_BG_DARK_RGB);
        push_ansi_fg_rgb(&mut frame, input_fg);
        let prompt_used = push_str_clamped_to_display_cols(&mut frame, "麺> ", total_cols);
        let avail_input_cols = total_cols.saturating_sub(prompt_used).saturating_sub(1);
        let (visible_input, visible_w) =
            select_tail_slice_for_display_cols(&self.input_buffer, avail_input_cols);
        let _ = push_str_clamped_to_display_cols(&mut frame, visible_input, avail_input_cols);
        let total_input_used = prompt_used.saturating_add(visible_w);
        push_spaces(&mut frame, total_cols.saturating_sub(total_input_used));
        push_ansi_reset(&mut frame);

        // Optional centered overlay (CommandMenu / HelpScreen / DimensionsMenu).
        match self.overlay_mode {
            NoodlesOverlayMode::Closed => {
                let cursor_col_1based: u16 = u16::try_from(total_input_used.saturating_add(1))
                    .unwrap_or(total_cols_u16)
                    .min(total_cols_u16);
                push_ansi_move_cursor(&mut frame, input_row, cursor_col_1based);
                frame.extend_from_slice(b"\x1b[?25h");
            }
            NoodlesOverlayMode::CommandMenu => {
                self.append_command_menu_overlay(&mut frame, total_cols_u16, total_rows_u16);
            }
            NoodlesOverlayMode::HelpScreen => {
                self.append_help_screen_overlay(&mut frame, total_cols_u16, total_rows_u16);
            }
            NoodlesOverlayMode::DimensionsMenu => {
                self.append_dimensions_menu_overlay(&mut frame, total_cols_u16, total_rows_u16);
            }
        }

        let write_result = terminal
            .write_all_raw_tty_bytes(&frame)
            .and_then(|()| terminal.flush_raw_tty());

        self.render_frame_bytes = frame;
        self.needs_redraw = false;
        write_result
    }

    fn append_centered_box_overlay(
        &self,
        frame: &mut Vec<u8>,
        total_cols: u16,
        total_rows: u16,
        title: &str,
        body_lines: &[String],
    ) {
        let box_w_u16: u16 = total_cols.saturating_sub(2).clamp(34, 58);
        let desired_h: u16 = u16::try_from(body_lines.len())
            .unwrap_or(10)
            .saturating_add(2);
        let box_h_u16: u16 = total_rows.saturating_sub(2).min(desired_h).max(4);
        let start_col: u16 = 1u16.saturating_add(
            total_cols
                .saturating_sub(box_w_u16)
                .checked_div(2)
                .unwrap_or(0),
        );
        let start_row: u16 = 1u16.saturating_add(
            total_rows
                .saturating_sub(box_h_u16)
                .checked_div(2)
                .unwrap_or(0),
        );
        let box_w: usize = usize::from(box_w_u16);
        let inner_w: usize = box_w.saturating_sub(2);

        // Top border + title.
        push_ansi_move_cursor(frame, start_row, start_col);
        push_ansi_bg_rgb(frame, NOODLES_OVERLAY_BG_RGB);
        push_ansi_bold(frame);
        push_ansi_fg_rgb(frame, NOODLES_OVERLAY_TITLE_RGB);
        frame.extend_from_slice("┌".as_bytes());
        let title_used = push_str_clamped_to_display_cols(frame, title, inner_w);
        for _ in 0..inner_w.saturating_sub(title_used) {
            frame.extend_from_slice("─".as_bytes());
        }
        frame.extend_from_slice("┐".as_bytes());
        push_ansi_reset(frame);

        let visible_body_rows: usize = usize::from(box_h_u16.saturating_sub(2));
        for row_idx in 0..visible_body_rows {
            let y = start_row
                .saturating_add(1)
                .saturating_add(u16::try_from(row_idx).unwrap_or(0));
            push_ansi_move_cursor(frame, y, start_col);
            push_ansi_bg_rgb(frame, NOODLES_OVERLAY_BG_RGB);
            push_ansi_fg_rgb(frame, NOODLES_OVERLAY_FG_RGB);
            frame.extend_from_slice("│".as_bytes());
            let line_str: &str = body_lines.get(row_idx).map(|s| s.as_str()).unwrap_or("");
            let used = push_str_clamped_to_display_cols(frame, line_str, inner_w);
            push_spaces(frame, inner_w.saturating_sub(used));
            frame.extend_from_slice("│".as_bytes());
            push_ansi_reset(frame);
        }

        // Bottom border.
        let bottom_y = start_row.saturating_add(box_h_u16.saturating_sub(1));
        push_ansi_move_cursor(frame, bottom_y, start_col);
        push_ansi_bg_rgb(frame, NOODLES_OVERLAY_BG_RGB);
        push_ansi_fg_rgb(frame, NOODLES_OVERLAY_TITLE_RGB);
        frame.extend_from_slice("└".as_bytes());
        for _ in 0..inner_w {
            frame.extend_from_slice("─".as_bytes());
        }
        frame.extend_from_slice("┘".as_bytes());
        push_ansi_reset(frame);
    }

    fn append_command_menu_overlay(&self, frame: &mut Vec<u8>, total_cols: u16, total_rows: u16) {
        let mut lines: Vec<String> = vec![
            String::from(" [Enter] / [Esc]  Return to Simple Noodles"),
            String::from(" [H]              Help & Controls Guide"),
            String::from(" [D]              Terminal Dimensions (Auto / Manual)"),
            String::from(" [R]              Redraw / Re-detect size"),
            String::from(" [Q]              Quit cleanly"),
            String::from(""),
            String::from(" Stop-Light Reset (press peer #):"),
        ];
        for (slot_idx, session) in self.peer_sessions.iter().enumerate() {
            let num = slot_idx.saturating_add(1);
            let name = self
                .grid_cells
                .get(slot_idx)
                .map(|c| c.cell_label.as_str())
                .unwrap_or("peer");
            let status = match session.read_peer_traffic_light_state() {
                NoodlesTrafficLightState::Untested => "· Untested",
                NoodlesTrafficLightState::Healthy => "■ Green (OK)",
                NoodlesTrafficLightState::Broken => "✕ Red (Request Reset)",
                NoodlesTrafficLightState::ResetRequestedBySelf => "▲ Amber (Waiting)",
                NoodlesTrafficLightState::ResetRequestedByPeer => "▲ Amber (PRESS TO CONFIRM)",
            };
            lines.push(format!("   [{}] {:<12} {}", num, name, status));
        }
        self.append_centered_box_overlay(
            frame,
            total_cols,
            total_rows,
            " SIMPLE NOODLES MENU ",
            &lines,
        );
    }

    fn append_help_screen_overlay(&self, frame: &mut Vec<u8>, total_cols: u16, total_rows: u16) {
        let lines: Vec<String> = vec![
            String::from(" Type UTF-8 (ASCII / Kana / Kanji) + Enter to send."),
            String::from(" Backspace deletes; Esc opens/closes Menu; no arrow keys."),
            String::from(""),
            String::from(" STOP-LIGHT PACKET CHAIN (top-left of each peer cell):"),
            String::from("   · Untested   ■ Green OK   ▲ Reset Req   ✕ Broken"),
            String::from("   If red, discuss with peer; both confirm via Esc->[#]."),
            String::from(""),
            String::from(" LAYOUT: Horizontal wrap-over-greyed-text (Odds & Evens)."),
            String::from(" SIZE:   Auto TIOCGWINSZ on Linux x86_64; [D] for manual."),
            String::from(""),
            String::from(" Press [Enter] or [Esc] to return to Menu."),
        ];
        self.append_centered_box_overlay(
            frame,
            total_cols,
            total_rows,
            " SIMPLE NOODLES HELP ",
            &lines,
        );
    }

    fn append_dimensions_menu_overlay(
        &self,
        frame: &mut Vec<u8>,
        total_cols: u16,
        total_rows: u16,
    ) {
        let (c, r) = self
            .active_dimensions
            .read_terminal_cols_rows()
            .unwrap_or((80, 24));
        let mode_label = match self.dimension_mode {
            NoodlesDimensionSourceMode::AutoDetectKernel => "Auto (TIOCGWINSZ)",
            NoodlesDimensionSourceMode::ManualOverride => "Manual Override",
        };
        let lines: Vec<String> = vec![
            format!(" Current: {}x{}  Mode: {}", c, r, mode_label),
            String::from(""),
            String::from(" [A]      Auto-detect via Linux TIOCGWINSZ"),
            String::from(" [1]      Manual  80 x 24   [2]  Manual 100 x 30"),
            String::from(" [3]      Manual 120 x 36   [4]  Manual 160 x 45"),
            String::from(" [+] / [-] Width  +/- 4 columns"),
            String::from(" []] / [[] Height +/- 2 rows"),
            String::from(""),
            String::from(" Press [Enter] or [Esc] to return to Menu."),
        ];
        self.append_centered_box_overlay(
            frame,
            total_cols,
            total_rows,
            " TERMINAL DIMENSIONS ",
            &lines,
        );
    }
}

// =============================================================================
// PART 7: TOP-LEVEL ENTRY POINT CALLED BY `main.rs`
// =============================================================================

pub fn run_noodles_tunnel_application() -> Result<(), NoodlesError> {
    let cli_options = parse_noodles_cli_arguments()?;
    if cli_options.show_help_menu {
        return print_noodles_help_menu();
    }
    if cli_options.run_setup_wizard {
        return run_noodles_interactive_setup_wizard();
    }

    let active_profile_dir =
        resolve_active_local_user_profile_directory(cli_options.explicit_user_profile_path)?;
    let config_path = build_profile_config_toml_path(&active_profile_dir)?;
    let app_config = load_noodles_app_config_from_toml(&config_path)?;

    clean_profile_share_directory_or_prompt_on_error(&active_profile_dir)?;

    let error_log_path = build_default_error_log_path().ok();
    let local_ip_family = app_config.read_local_ip_protocol_family()?;
    let tui_color_palette = app_config.read_tui_color_palette()?;
    let self_addr = app_config
        .borrow_local_self_endpoint()
        .read_endpoint_socket_addr()?;

    let tx_socket = match UdpSocket::bind(self_addr) {
        Ok(sock) => sock,
        Err(_bind_err) => {
            if let Some(ref log_path) = error_log_path {
                #[cfg(debug_assertions)]
                let ctx = format!(
                    "startup_bind addr={} kind={:?}",
                    self_addr,
                    _bind_err.kind()
                );
                #[cfg(not(debug_assertions))]
                let ctx = "";
                if let Err(_log_err) =
                    append_noodles_error_log_entry(log_path, NoodlesError::SocketBindFailed, &ctx)
                {
                    #[cfg(debug_assertions)]
                    eprintln!(
                        "NDL-{}: startup_bind failed to append error log",
                        _log_err.noodles_error_code()
                    );
                }
            }
            return Err(NoodlesError::SocketBindFailed);
        }
    };
    let rx_socket = tx_socket
        .try_clone()
        .map_err(|_| NoodlesError::SocketCloneFailed)?;
    if rx_socket
        .set_read_timeout(Some(Duration::from_millis(
            NOODLES_RX_SOCKET_TIMEOUT_MILLIS,
        )))
        .is_err()
    {
        return Err(NoodlesError::SocketSetTimeoutFailed);
    }

    let roster = app_config.borrow_remote_peer_roster();
    let peer_count: usize = roster.read_noodles_peer_count()?;
    let mut peer_active_endpoints = Vec::with_capacity(peer_count);
    let mut peer_sessions = Vec::with_capacity(peer_count);
    let mut grid_cells = Vec::with_capacity(peer_count.saturating_add(1));
    let mut missing_rx_pad_detected: bool = false;

    for slot_idx in 0..peer_count {
        let peer_rec = roster.borrow_peer_record_at_slot(slot_idx)?;
        peer_active_endpoints.push(
            peer_rec
                .borrow_peer_endpoint()
                .read_endpoint_socket_addr()?,
        );
        let initial_rx_cursor: u32 =
            match find_first_available_noodles_pad_index(peer_rec.borrow_peer_rx_pad_root())? {
                Some(idx) => idx.read_pad_index_u32()?,
                None => {
                    missing_rx_pad_detected = true;
                    0
                }
            };
        peer_sessions.push(NoodlesPeerSessionState::create_initial_peer_session_state(
            initial_rx_cursor,
        ));
        let peer_label = String::from(
            peer_rec
                .borrow_peer_display_name()
                .read_display_name_str()?,
        );
        grid_cells.push(NoodlesHorizontalCell::create_horizontal_cell(
            peer_label,
            Some(slot_idx),
        ));
    }

    let self_display_label = String::from(
        app_config
            .borrow_local_self_display_name()
            .read_display_name_str()?,
    );

    // Odds and Evens rule:
    // - Odd remote peer count (1, 3, 5, 7) -> local user fills the extra grid cell.
    // - Even remote peer count (2, 4, 6, 8) -> dedicated 1-row [my text] bar above info bar.
    let self_grid_cell_index: Option<usize> = if peer_count.checked_rem(2) == Some(1) {
        let idx = grid_cells.len();
        grid_cells.push(NoodlesHorizontalCell::create_horizontal_cell(
            self_display_label.clone(),
            None,
        ));
        Some(idx)
    } else {
        None
    };

    let shutdown_flag = Arc::new(AtomicBool::new(false));
    let (rx_sender, rx_receiver) =
        mpsc::sync_channel::<NoodlesRxThreadEvent>(NOODLES_RX_CHANNEL_CAPACITY);
    let rx_thread_handle =
        spawn_noodles_udp_receive_thread(rx_socket, rx_sender, Arc::clone(&shutdown_flag))?;

    let mut raw_terminal = RawTerminalX86::enter_raw_terminal_x86()?;
    let (dimension_mode, active_dimensions) = match raw_terminal.query_terminal_dimensions_x86() {
        Ok(dims) => (NoodlesDimensionSourceMode::AutoDetectKernel, dims),
        Err(_) => (
            NoodlesDimensionSourceMode::ManualOverride,
            NoodlesTerminalDimensions::default_terminal_dimensions(),
        ),
    };

    let initial_info = if missing_rx_pad_detected {
        format!(
            "{} (receive pad empty)",
            format_terse_noodles_error_badge(NoodlesError::PadLineNotFound)
        )
    } else {
        String::from("Ready.")
    };

    let mut runtime = NoodlesTuiRuntime {
        app_config,
        local_ip_family,
        tui_color_palette,
        tx_socket,
        rx_receiver,
        peer_active_endpoints,
        peer_sessions,
        grid_cells,
        self_grid_cell_index,
        self_display_label,
        self_bar_last_line: String::new(),
        error_log_path,
        error_log_entries_written: 0,
        input_buffer: String::new(),
        info_bar_message: initial_info,
        overlay_mode: NoodlesOverlayMode::Closed,
        dimension_mode,
        active_dimensions,
        needs_redraw: true,
        render_frame_bytes: Vec::with_capacity(NOODLES_INITIAL_FRAME_BUF_CAPACITY),
        origin_instant: Instant::now(),
    };

    if missing_rx_pad_detected {
        runtime.record_runtime_error(NoodlesError::PadLineNotFound, "startup_rx_pad_empty");
    }

    let mut input_decoder = NoodlesRawInputDecoder::create_raw_input_decoder();
    let mut raw_read_buf = [0u8; NOODLES_RAW_READ_BUF_BYTES];
    let mut decoded_events: [Option<NoodlesKeyEvent>; NOODLES_RAW_READ_BUF_BYTES] =
        [None; NOODLES_RAW_READ_BUF_BYTES];
    let mut consecutive_tty_errors: u8 = 0;
    let mut winsize_tick_counter: u8 = 0;
    let mut should_exit: bool = false;

    // Interactive always-loop paced cleanly by the kernel's 100 ms VTIME=1 read timeout.
    while !should_exit {
        let now_millis: u64 = read_monotonic_millis_since(runtime.origin_instant);

        runtime.drain_inbound_datagrams(now_millis);
        runtime.poll_all_peer_escrows(now_millis);

        winsize_tick_counter = winsize_tick_counter.saturating_add(1);
        if winsize_tick_counter >= NOODLES_WINSIZE_POLL_TICKS {
            winsize_tick_counter = 0;
            runtime.refresh_auto_dimensions_if_enabled(&raw_terminal);
        }

        if runtime.needs_redraw
            && let Err(render_err) = runtime.render_full_frame_to_tty(&mut raw_terminal)
        {
            runtime.record_runtime_error(render_err, "tui_render");
            runtime.info_bar_message = format_terse_noodles_error_badge(render_err);
        }

        match raw_terminal.read_raw_tty_bytes_with_timeout(&mut raw_read_buf) {
            Ok(0) => {
                // 100-millisecond idle timeout expired with no key pressed.
                consecutive_tty_errors = 0;
            }
            Ok(bytes_read) => {
                consecutive_tty_errors = 0;
                if let Some(chunk) = raw_read_buf.get(..bytes_read) {
                    let count = input_decoder.decode_raw_tty_chunk(chunk, &mut decoded_events);
                    for ev_slot in decoded_events.iter_mut().take(count) {
                        if let Some(key_ev) = ev_slot.take()
                            && runtime.handle_decoded_key_event(key_ev, &raw_terminal)
                        {
                            should_exit = true;
                            break;
                        }
                    }
                }
            }
            Err(read_err) => {
                runtime.record_runtime_error(read_err, "tty_read");
                consecutive_tty_errors = consecutive_tty_errors.saturating_add(1);
                if consecutive_tty_errors >= NOODLES_MAX_CONSECUTIVE_TTY_ERRORS {
                    // Controlling terminal disconnected or unreadable: exit cleanly.
                    break;
                }
            }
        }
    }

    shutdown_flag.store(true, Ordering::Relaxed);
    drop(raw_terminal);
    if rx_thread_handle.join().is_err() {
        #[cfg(debug_assertions)]
        eprintln!("NDL: RX thread join returned Err on shutdown");
    }
    Ok(())
}

// =============================================================================
// PART 8: TUI UNIT TESTS (TEST MODE ONLY)
// =============================================================================

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]
mod noodles_tui_tests {
    use super::*;

    #[test]
    fn ndl_horizontal_cell_wraps_over_greyed_text_and_tracks_last_coordinate() {
        let mut cell = NoodlesHorizontalCell::create_horizontal_cell(String::from("bob"), Some(0));
        cell.ensure_cell_grid_dimensions(4, 2);

        // Fill all 8 columns (2 rows x 4 cols) so cursor wraps back to (0, 0).
        for ch in "ABCDEFGH".chars() {
            cell.place_char_left_to_right(ch);
        }
        assert_eq!(cell.last_written_row, 1);
        assert_eq!(cell.last_written_col, 3);
        assert_eq!(cell.cursor_row, 0);
        assert_eq!(cell.cursor_col, 0);
        assert!(cell.grid_rows_vec[0][0].is_wrapped_old);
        assert!(cell.grid_rows_vec[1][3].is_wrapped_old);

        // Next character overwrites (0, 0) as fresh (not old).
        cell.place_char_left_to_right('Z');
        assert_eq!(cell.last_written_row, 0);
        assert_eq!(cell.last_written_col, 0);
        assert!(!cell.grid_rows_vec[0][0].is_wrapped_old);
        assert_eq!(
            cell.grid_rows_vec[0][0].glyph_kind,
            NoodlesCellGlyphKind::HalfWidth('Z')
        );
        assert!(cell.grid_rows_vec[0][1].is_wrapped_old);
    }

    #[test]
    fn ndl_horizontal_cell_handles_wide_kanji_right_edge_wrap_and_overwrite_cleanly() {
        let mut cell = NoodlesHorizontalCell::create_horizontal_cell(String::from("麺客"), Some(0));
        cell.ensure_cell_grid_dimensions(5, 2);

        // 'あ'(0..2), 'い'(2..4), 'う' cannot fit at col 4 -> clears col 4 and wraps to row 1 col 0.
        for ch in "あいう".chars() {
            cell.place_char_left_to_right(ch);
        }
        assert_eq!(
            cell.grid_rows_vec[0][0].glyph_kind,
            NoodlesCellGlyphKind::WideLead('あ')
        );
        assert_eq!(
            cell.grid_rows_vec[0][1].glyph_kind,
            NoodlesCellGlyphKind::WideTrail
        );
        assert_eq!(
            cell.grid_rows_vec[0][4].glyph_kind,
            NoodlesCellGlyphKind::Empty
        );
        assert_eq!(
            cell.grid_rows_vec[1][0].glyph_kind,
            NoodlesCellGlyphKind::WideLead('う')
        );

        // Overwriting a WideLead at (0, 0) with half-width 'A' must clear its WideTrail at (0, 1).
        cell.cursor_row = 0;
        cell.cursor_col = 0;
        cell.place_char_left_to_right('A');
        assert_eq!(
            cell.grid_rows_vec[0][0].glyph_kind,
            NoodlesCellGlyphKind::HalfWidth('A')
        );
        assert_eq!(
            cell.grid_rows_vec[0][1].glyph_kind,
            NoodlesCellGlyphKind::Empty
        );
    }

    #[test]
    fn ndl_raw_input_decoder_handles_esc_csi_split_utf8_and_blocks_controls() {
        let mut decoder = NoodlesRawInputDecoder::create_raw_input_decoder();
        let mut events = [None; NOODLES_RAW_READ_BUF_BYTES];

        // Lone Escape toggles menu.
        assert_eq!(decoder.decode_raw_tty_chunk(&[0x1B], &mut events), 1);
        assert_eq!(events[0], Some(NoodlesKeyEvent::Escape));

        // Arrow Up (ESC [ A) and Delete (ESC [ 3 ~) are silently discarded.
        assert_eq!(
            decoder.decode_raw_tty_chunk(b"\x1b[A\x1b[3~", &mut events),
            0
        );

        // Ctrl+C (0x03) and Alt+X are blocked.
        assert_eq!(decoder.decode_raw_tty_chunk(b"\x03\x1bx", &mut events), 0);

        // Split 3-byte Japanese Kanji '麺' (E9 BA BA) across two reads decodes intact.
        let kanji_bytes = "麺".as_bytes();
        assert_eq!(kanji_bytes.len(), 3);
        assert_eq!(
            decoder.decode_raw_tty_chunk(&kanji_bytes[0..2], &mut events),
            0
        );
        assert_eq!(
            decoder.decode_raw_tty_chunk(&kanji_bytes[2..3], &mut events),
            1
        );
        assert_eq!(events[0], Some(NoodlesKeyEvent::Char('麺')));

        // Enter & Backspace.
        assert_eq!(decoder.decode_raw_tty_chunk(b"\r\x7f", &mut events), 2);
        assert_eq!(events[0], Some(NoodlesKeyEvent::Enter));
        assert_eq!(events[1], Some(NoodlesKeyEvent::Backspace));
    }

    #[test]
    fn ndl_tail_slice_selector_respects_double_width_cjk_boundaries() {
        let (tail, width) = select_tail_slice_for_display_cols("a麺b麺", 5);
        assert_eq!(tail, "麺b麺");
        assert_eq!(width, 5);

        let (tail2, width2) = select_tail_slice_for_display_cols("a麺b麺", 4);
        assert_eq!(tail2, "b麺");
        assert_eq!(width2, 3);
    }

    #[test]
    fn ndl_esc_menu_digits_map_ascii_and_fullwidth_to_peer_slots() {
        let ascii = ['1', '2', '3', '4', '5', '6', '7', '8'];
        let fullwidth = ['１', '２', '３', '４', '５', '６', '７', '８'];
        for (slot, (&a, &fw)) in ascii.iter().zip(fullwidth.iter()).enumerate() {
            assert_eq!(map_esc_menu_peer_digit_to_slot(a), Some(slot));
            assert_eq!(map_esc_menu_peer_digit_to_slot(fw), Some(slot));
        }
        for bad in ['0', '０', '9', '９', 'q', 'h', 'd', '麺'] {
            assert_eq!(map_esc_menu_peer_digit_to_slot(bad), None);
        }
    }

    #[test]
    fn ndl_terse_error_badge_formats_code_without_leaking_details() {
        assert_eq!(
            format_terse_noodles_error_badge(NoodlesError::PacketPoly1305AuthFailed),
            "NDL-34"
        );
        assert_eq!(
            format_terse_noodles_error_badge(NoodlesError::TtyRawModeVerifyFailed),
            "NDL-305"
        );
    }

    #[test]
    fn ndl_horizontal_cell_resize_preserves_cells_and_clears_clipped_wide_lead() {
        let mut cell = NoodlesHorizontalCell::create_horizontal_cell(String::from("麺"), Some(0));
        cell.ensure_cell_grid_dimensions(6, 2);
        for ch in "あいう".chars() {
            cell.place_char_left_to_right(ch);
        }
        // Shrink width from 6 to 5: 'う' originally occupied cols 4..6, so col 4 must be cleared.
        cell.ensure_cell_grid_dimensions(5, 2);
        assert_eq!(
            cell.grid_rows_vec[0][0].glyph_kind,
            NoodlesCellGlyphKind::WideLead('あ')
        );
        assert_eq!(
            cell.grid_rows_vec[0][2].glyph_kind,
            NoodlesCellGlyphKind::WideLead('い')
        );
        assert_eq!(
            cell.grid_rows_vec[0][4].glyph_kind,
            NoodlesCellGlyphKind::Empty
        );
    }

    #[test]
    fn ndl_horizontal_cell_append_strips_forbidden_control_and_bidi_chars() {
        let mut cell = NoodlesHorizontalCell::create_horizontal_cell(String::from("bob"), Some(0));
        cell.ensure_cell_grid_dimensions(12, 2);
        cell.append_message_text("\x1b[31mA\u{202E}B\x07");
        assert_eq!(
            cell.grid_rows_vec[0][0].glyph_kind,
            NoodlesCellGlyphKind::HalfWidth('[')
        );
        assert_eq!(
            cell.grid_rows_vec[0][4].glyph_kind,
            NoodlesCellGlyphKind::HalfWidth('A')
        );
        assert_eq!(
            cell.grid_rows_vec[0][5].glyph_kind,
            NoodlesCellGlyphKind::HalfWidth('B')
        );
    }

    #[test]
    fn ndl_raw_input_decoder_handles_ss3_overlong_csi_and_broken_utf8_recovery() {
        let mut decoder = NoodlesRawInputDecoder::create_raw_input_decoder();
        let mut events = [None; NOODLES_RAW_READ_BUF_BYTES];

        // SS3 function key (F1 = ESC O P) discarded cleanly.
        assert_eq!(decoder.decode_raw_tty_chunk(b"\x1bOP", &mut events), 0);

        // Overlong malformed CSI (>16 non-final bytes) resets safely and accepts subsequent ASCII.
        let mut noisy = b"\x1b[012345678901234567".to_vec();
        noisy.push(b'K');
        let n = decoder.decode_raw_tty_chunk(&noisy, &mut events);
        assert!(n >= 1);
        assert_eq!(events[n - 1], Some(NoodlesKeyEvent::Char('K')));

        // Truncated 3-byte UTF-8 sequence followed immediately by ASCII 'a' recovers cleanly.
        assert_eq!(
            decoder.decode_raw_tty_chunk(&[0xE9, 0xBA, b'a'], &mut events),
            1
        );
        assert_eq!(events[0], Some(NoodlesKeyEvent::Char('a')));

        // 4-byte UTF-8 scalar decodes intact.
        let bowl = "🍜".as_bytes();
        assert_eq!(bowl.len(), 4);
        assert_eq!(decoder.decode_raw_tty_chunk(bowl, &mut events), 1);
        assert_eq!(events[0], Some(NoodlesKeyEvent::Char('🍜')));
    }

    #[test]
    fn ndl_ansi_escape_helpers_emit_exact_cursor_and_rgb_sequences() {
        let mut buf = Vec::new();
        push_ansi_move_cursor(&mut buf, 12, 34);
        push_ansi_fg_rgb(&mut buf, (68, 183, 81));
        push_ansi_bg_rgb(&mut buf, (22, 22, 26));
        assert_eq!(
            std::str::from_utf8(&buf).unwrap(),
            "\x1b[12;34H\x1b[38;2;68;183;81m\x1b[48;2;22;22;26m"
        );

        let mut text_buf = Vec::new();
        let used = push_str_clamped_to_display_cols(&mut text_buf, "麺AB", 3);
        assert_eq!(used, 3);
        assert_eq!(std::str::from_utf8(&text_buf).unwrap(), "麺A");
    }

    #[test]
    fn ndl_setup_formatters_and_u64_parser_handle_valid_and_invalid_inputs() {
        assert_eq!(format_noodles_u64_with_commas(65_536), "65,536");
        assert_eq!(format_noodles_byte_size_estimate(32_768), "32.0 KiB");
        assert_eq!(format_noodles_byte_size_estimate(8 * 1_048_576), "8.0 MiB");
        assert_eq!(parse_setup_u64_non_negative(" 64 ").unwrap(), 64);
        assert_eq!(
            parse_setup_u64_non_negative("-5")
                .unwrap_err()
                .noodles_error_code(),
            173
        );
        assert_eq!(
            parse_setup_u64_non_negative("99999999999999999999999999")
                .unwrap_err()
                .noodles_error_code(),
            174
        );
    }

    #[test]
    fn ndl_odds_and_evens_grid_geometry_matches_1_through_8_peers() {
        for peer_count in 1usize..=NOODLES_MAX_PEERS {
            let is_odd = peer_count % 2 == 1;
            let total_cells = if is_odd { peer_count + 1 } else { peer_count };
            let row_bands = total_cells / 2;
            assert_eq!(total_cells % 2, 0);
            assert!((2..=8).contains(&total_cells));
            assert!((1..=4).contains(&row_bands));
        }
    }

    #[cfg(debug_assertions)]
    #[test]
    fn ndl_debug_mode_banner_text_present_in_debug_builds() {
        assert!(NOODLES_DEBUG_MODE_BANNER_TEXT.contains("DEBUG"));
    }
}
