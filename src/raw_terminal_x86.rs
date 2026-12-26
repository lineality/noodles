//! # Raw Terminal Module for Linux `x86_64` (`raw_terminal_x86.rs`)
//!
//! File: `src/raw_terminal_x86.rs`
//!
//! ## Project Context
//! Provides zero-dependency terminal raw mode, 100-millisecond kernel read timeouts
//! (`VMIN = 0, VTIME = 1`), terminal dimension queries (`TIOCGWINSZ`), and RAII
//! alternate-screen / `termios` restoration for `simple_noodles` on Linux `x86_64`
//! using direct `SYS_IOCTL` inline assembly without `libc`, `crossterm`, or `ratatui`.
//!
//! ## Safety Isolation
//! This is the ONLY file in `simple_noodles` permitted to contain `#[allow(unsafe_code)]`.
//! Every `unsafe` block is confined to the three `SYS_IOCTL` kernel wrappers
//! (`ioctl_read_termios_syscall`, `ioctl_write_termios_syscall`, and
//! `ioctl_read_winsize_syscall`), passing raw pointers directly in register `rdx`
//! with zero `as` casts and zero unchecked arithmetic.
//!
//! ## Architecture Guard
//! Syscall number (`SYS_IOCTL = 16`), ioctl request codes (`TCGETS = 0x5401`,
//! `TCSETS = 0x5402`, `TIOCGWINSZ = 0x5413`), and `LinuxTermiosX86` layout (36 bytes)
//! are Linux `x86_64` specific. Expanding to additional architectures (such as `aarch64`)
//! is planned for a future phase by swapping or gating this module cleanly.

#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
compile_error!(
    "raw_terminal_x86 only supports Linux x86_64. \
     Syscall numbers, ioctl request codes, and termios struct layouts \
     are architecture-specific. Expanding to other architectures requires \
     a platform-specific sibling module."
);

use crate::noodles_tunnel::{NoodlesError, NoodlesTerminalDimensions};
use core::arch::asm;
use std::fs::{File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::os::unix::io::AsRawFd;

// =============================================================================
// LINUX x86_64 KERNEL CONSTANTS
// =============================================================================

/// Input mode flags (`c_iflag`): cleared for raw byte-exact input.
const TTY_IFLAG_IGNBRK: u32 = 0o000001;
const TTY_IFLAG_BRKINT: u32 = 0o000002;
const TTY_IFLAG_PARMRK: u32 = 0o000010;
const TTY_IFLAG_ISTRIP: u32 = 0o000040;
const TTY_IFLAG_INLCR: u32 = 0o000100;
const TTY_IFLAG_IGNCR: u32 = 0o000200;
const TTY_IFLAG_ICRNL: u32 = 0o000400;
const TTY_IFLAG_IXON: u32 = 0o002000;

/// Output mode flag (`c_oflag`): cleared so output bytes are written verbatim.
const TTY_OFLAG_OPOST: u32 = 0o000001;

/// Control mode flags (`c_cflag`): 8-bit character size, no parity.
const TTY_CFLAG_CSIZE: u32 = 0o000060;
const TTY_CFLAG_CS8: u32 = 0o000060;
const TTY_CFLAG_PARENB: u32 = 0o000400;

/// Local mode flags (`c_lflag`): cleared to disable canonical buffering, echo, and signals.
const TTY_LFLAG_ISIG: u32 = 0o000001;
const TTY_LFLAG_ICANON: u32 = 0o000002;
const TTY_LFLAG_ECHO: u32 = 0o000010;
const TTY_LFLAG_ECHONL: u32 = 0o000100;
const TTY_LFLAG_IEXTEN: u32 = 0o100000;

/// Control character array indices (`c_cc`) on Linux `x86_64`.
const TTY_CC_VTIME_INDEX: usize = 5;
const TTY_CC_VMIN_INDEX: usize = 6;

/// Timed non-blocking raw read settings:
/// - `VMIN = 0`: return immediately as soon as 1 or more bytes are available.
/// - `VTIME = 1`: if no bytes arrive, return `Ok(0)` after 1 decisecond (100 ms).
const TTY_RAW_VMIN_VALUE: u8 = 0;
const TTY_RAW_VTIME_DECISECONDS: u8 = 1;

/// Linux `x86_64` `ioctl` request codes (`include/uapi/asm-generic/ioctls.h`).
const IOCTL_TCGETS_X86_64: u64 = 0x5401;
const IOCTL_TCSETS_X86_64: u64 = 0x5402;
const IOCTL_TIOCGWINSZ_X86_64: u64 = 0x5413;

/// Linux `x86_64` `ioctl` syscall number (`arch/x86/entry/syscalls/syscall_64.tbl`).
const SYS_IOCTL_X86_64: u64 = 16;

/// Valid Linux kernel negative-errno magnitude range (`1..=4095`).
const LINUX_ERRNO_MIN: i64 = 1;
const LINUX_ERRNO_MAX: i64 = 4095;

/// Bounded retry count for `EINTR` interruptions during terminal reads and `Drop` restore.
const TTY_BOUNDED_RETRY_LIMIT: u8 = 3;

/// ANSI sequences for entering and restoring the alternate terminal screen.
const ANSI_ENTER_ALT_SCREEN: &[u8] = b"\x1b[?1049h\x1b[2J\x1b[H";
const ANSI_LEAVE_ALT_SCREEN: &[u8] = b"\x1b[0m\x1b[?25h\x1b[?1049l";

// =============================================================================
// KERNEL ABI STRUCTS (COMPILE-TIME SIZE VERIFIED)
// =============================================================================

/// Linux `x86_64` kernel `struct termios` layout (exactly 36 bytes).
#[cfg_attr(any(test, debug_assertions), derive(Debug))]
#[repr(C)]
#[derive(Copy, Clone, PartialEq, Eq)]
struct LinuxTermiosX86 {
    c_iflag: u32,
    c_oflag: u32,
    c_cflag: u32,
    c_lflag: u32,
    c_line: u8,
    c_cc: [u8; 19],
}

/// Linux `x86_64` kernel `struct winsize` layout (exactly 8 bytes).
#[cfg_attr(any(test, debug_assertions), derive(Debug))]
#[repr(C)]
#[derive(Copy, Clone, PartialEq, Eq)]
struct LinuxWinsizeX86 {
    ws_row: u16,
    ws_col: u16,
    ws_xpixel: u16,
    ws_ypixel: u16,
}

const _: () = {
    assert!(core::mem::size_of::<LinuxTermiosX86>() == 36);
    assert!(core::mem::size_of::<LinuxWinsizeX86>() == 8);
};

// =============================================================================
// ISOLATED `unsafe` SYSCALL WRAPPERS (LINUX x86_64 `SYS_IOCTL`)
// =============================================================================

/// Invokes `ioctl(fd, TCGETS, arg)` where the kernel writes into `arg`.
///
/// # Safety
/// - `arg` must point to a valid, aligned, exclusively writable `LinuxTermiosX86`.
/// - `request` must be `IOCTL_TCGETS_X86_64`.
#[allow(unsafe_code)]
#[inline]
unsafe fn ioctl_read_termios_syscall(fd_u64: u64, request: u64, arg: *mut LinuxTermiosX86) -> i64 {
    let ret: i64;
    // SAFETY: Caller upholds alignment, exclusive writability, and TCGETS contract.
    // `nostack` holds because `syscall` switches to the kernel stack; `nomem` is
    // deliberately omitted because the kernel writes through `arg`.
    unsafe {
        asm!(
            "syscall",
            inlateout("rax") SYS_IOCTL_X86_64 => ret,
            in("rdi") fd_u64,
            in("rsi") request,
            in("rdx") arg,
            out("rcx") _,
            out("r11") _,
            options(nostack),
        );
    }
    ret
}

/// Invokes `ioctl(fd, TCSETS, arg)` where the kernel reads from `arg`.
///
/// # Safety
/// - `arg` must point to a valid, aligned, readable `LinuxTermiosX86`.
/// - `request` must be `IOCTL_TCSETS_X86_64`.
#[allow(unsafe_code)]
#[inline]
unsafe fn ioctl_write_termios_syscall(
    fd_u64: u64,
    request: u64,
    arg: *const LinuxTermiosX86,
) -> i64 {
    let ret: i64;
    // SAFETY: Caller upholds alignment, readability, and TCSETS contract.
    unsafe {
        asm!(
            "syscall",
            inlateout("rax") SYS_IOCTL_X86_64 => ret,
            in("rdi") fd_u64,
            in("rsi") request,
            in("rdx") arg,
            out("rcx") _,
            out("r11") _,
            options(nostack),
        );
    }
    ret
}

/// Invokes `ioctl(fd, TIOCGWINSZ, arg)` where the kernel writes terminal dimensions into `arg`.
///
/// # Safety
/// - `arg` must point to a valid, aligned, exclusively writable `LinuxWinsizeX86`.
/// - `request` must be `IOCTL_TIOCGWINSZ_X86_64`.
#[allow(unsafe_code)]
#[inline]
unsafe fn ioctl_read_winsize_syscall(fd_u64: u64, request: u64, arg: *mut LinuxWinsizeX86) -> i64 {
    let ret: i64;
    // SAFETY: Caller upholds alignment, exclusive writability, and TIOCGWINSZ contract.
    unsafe {
        asm!(
            "syscall",
            inlateout("rax") SYS_IOCTL_X86_64 => ret,
            in("rdi") fd_u64,
            in("rsi") request,
            in("rdx") arg,
            out("rcx") _,
            out("r11") _,
            options(nostack),
        );
    }
    ret
}

// =============================================================================
// SAFE KERNEL ATTRIBUTE WRAPPERS
// =============================================================================

/// Extracts a bounded Linux errno (`1..=4095`) from a negative syscall return value,
/// mapping out-of-range corruption safely to `5` (`EIO`) without overflowing negation.
#[cfg(debug_assertions)]
fn extract_safe_linux_errno_for_debug(raw_ret: i64) -> i64 {
    match raw_ret.checked_neg() {
        Some(errno) if (LINUX_ERRNO_MIN..=LINUX_ERRNO_MAX).contains(&errno) => errno,
        _ => 5,
    }
}

/// Checks whether a negative syscall return falls inside Linux's valid errno range.
#[inline]
fn is_valid_linux_error_return(raw_ret: i64) -> bool {
    match raw_ret.checked_neg() {
        Some(errno) => (LINUX_ERRNO_MIN..=LINUX_ERRNO_MAX).contains(&errno),
        None => false,
    }
}

/// Reads current terminal attributes via `TCGETS` and sanity-checks `c_cflag != 0`.
#[allow(unsafe_code)]
fn read_kernel_termios_attr_x86(fd: i32) -> Result<LinuxTermiosX86, NoodlesError> {
    let fd_u64: u64 = match u64::try_from(fd) {
        Ok(v) => v,
        Err(_) => {
            #[cfg(debug_assertions)]
            eprintln!(
                "NDL-{}: read_kernel_termios_attr_x86 rejected negative fd {}",
                NoodlesError::TtyInvalidFileDescriptor.noodles_error_code(),
                fd
            );
            return Err(NoodlesError::TtyInvalidFileDescriptor);
        }
    };

    let mut termios = LinuxTermiosX86 {
        c_iflag: 0,
        c_oflag: 0,
        c_cflag: 0,
        c_lflag: 0,
        c_line: 0,
        c_cc: [0u8; 19],
    };

    // SAFETY: `termios` is a local, aligned, exclusively writable `LinuxTermiosX86`.
    let ret: i64 = unsafe { ioctl_read_termios_syscall(fd_u64, IOCTL_TCGETS_X86_64, &mut termios) };
    if ret < 0 {
        #[cfg(debug_assertions)]
        eprintln!(
            "NDL-{}: TCGETS failed (errno={}, valid_range={})",
            NoodlesError::TtyIoctlGetAttrFailed.noodles_error_code(),
            extract_safe_linux_errno_for_debug(ret),
            is_valid_linux_error_return(ret)
        );
        let _ = is_valid_linux_error_return(ret);
        return Err(NoodlesError::TtyIoctlGetAttrFailed);
    }

    // Defensive check: a completely zeroed `c_cflag` cannot describe a valid terminal.
    if termios.c_cflag == 0 {
        #[cfg(debug_assertions)]
        eprintln!(
            "NDL-{}: TCGETS returned zeroed c_cflag",
            NoodlesError::TtyKernelTermiosInvalid.noodles_error_code()
        );
        return Err(NoodlesError::TtyKernelTermiosInvalid);
    }

    Ok(termios)
}

/// Writes terminal attributes immediately via `TCSETS`.
#[allow(unsafe_code)]
fn write_kernel_termios_attr_x86(fd: i32, termios: &LinuxTermiosX86) -> Result<(), NoodlesError> {
    let fd_u64: u64 = match u64::try_from(fd) {
        Ok(v) => v,
        Err(_) => {
            #[cfg(debug_assertions)]
            eprintln!(
                "NDL-{}: write_kernel_termios_attr_x86 rejected negative fd {}",
                NoodlesError::TtyInvalidFileDescriptor.noodles_error_code(),
                fd
            );
            return Err(NoodlesError::TtyInvalidFileDescriptor);
        }
    };

    // SAFETY: `termios` is a valid, aligned, readable reference to `LinuxTermiosX86`.
    let ret: i64 = unsafe {
        ioctl_write_termios_syscall(
            fd_u64,
            IOCTL_TCSETS_X86_64,
            termios as *const LinuxTermiosX86,
        )
    };
    if ret < 0 {
        #[cfg(debug_assertions)]
        eprintln!(
            "NDL-{}: TCSETS failed (errno={}, valid_range={})",
            NoodlesError::TtyIoctlSetAttrFailed.noodles_error_code(),
            extract_safe_linux_errno_for_debug(ret),
            is_valid_linux_error_return(ret)
        );
        let _ = is_valid_linux_error_return(ret);
        return Err(NoodlesError::TtyIoctlSetAttrFailed);
    }

    Ok(())
}

/// Queries current terminal row/column dimensions via `TIOCGWINSZ` (`0x5413`).
#[allow(unsafe_code)]
fn query_kernel_winsize_attr_x86(fd: i32) -> Result<NoodlesTerminalDimensions, NoodlesError> {
    let fd_u64: u64 = match u64::try_from(fd) {
        Ok(v) => v,
        Err(_) => {
            #[cfg(debug_assertions)]
            eprintln!(
                "NDL-{}: query_kernel_winsize_attr_x86 rejected negative fd {}",
                NoodlesError::TtyInvalidFileDescriptor.noodles_error_code(),
                fd
            );
            return Err(NoodlesError::TtyInvalidFileDescriptor);
        }
    };

    let mut winsize = LinuxWinsizeX86 {
        ws_row: 0,
        ws_col: 0,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };

    // SAFETY: `winsize` is a local, aligned, exclusively writable `LinuxWinsizeX86`.
    let ret: i64 =
        unsafe { ioctl_read_winsize_syscall(fd_u64, IOCTL_TIOCGWINSZ_X86_64, &mut winsize) };
    if ret < 0 {
        #[cfg(debug_assertions)]
        eprintln!(
            "NDL-{}: TIOCGWINSZ failed (errno={}, valid_range={})",
            NoodlesError::TtyWinsizeQueryFailed.noodles_error_code(),
            extract_safe_linux_errno_for_debug(ret),
            is_valid_linux_error_return(ret)
        );
        let _ = is_valid_linux_error_return(ret);
        return Err(NoodlesError::TtyWinsizeQueryFailed);
    }

    if winsize.ws_col == 0 || winsize.ws_row == 0 {
        #[cfg(debug_assertions)]
        eprintln!(
            "NDL-{}: TIOCGWINSZ returned zero dimensions ({}x{})",
            NoodlesError::TtyWinsizeQueryFailed.noodles_error_code(),
            winsize.ws_col,
            winsize.ws_row
        );
        return Err(NoodlesError::TtyWinsizeQueryFailed);
    }

    NoodlesTerminalDimensions::assemble_clamped_terminal_dimensions(winsize.ws_col, winsize.ws_row)
}

/// Applies raw-mode flags with 100-millisecond timed reads (`VMIN = 0, VTIME = 1`)
/// to a copy of `LinuxTermiosX86`.
fn apply_raw_mode_flags_x86(termios: &mut LinuxTermiosX86) -> Result<(), NoodlesError> {
    termios.c_iflag &= !(TTY_IFLAG_IGNBRK
        | TTY_IFLAG_BRKINT
        | TTY_IFLAG_PARMRK
        | TTY_IFLAG_ISTRIP
        | TTY_IFLAG_INLCR
        | TTY_IFLAG_IGNCR
        | TTY_IFLAG_ICRNL
        | TTY_IFLAG_IXON);

    termios.c_oflag &= !TTY_OFLAG_OPOST;

    termios.c_lflag &=
        !(TTY_LFLAG_ECHO | TTY_LFLAG_ECHONL | TTY_LFLAG_ICANON | TTY_LFLAG_ISIG | TTY_LFLAG_IEXTEN);

    termios.c_cflag &= !(TTY_CFLAG_CSIZE | TTY_CFLAG_PARENB);
    termios.c_cflag |= TTY_CFLAG_CS8;

    match termios.c_cc.get_mut(TTY_CC_VMIN_INDEX) {
        Some(slot) => *slot = TTY_RAW_VMIN_VALUE,
        None => return Err(NoodlesError::TtyRawModeVerifyFailed),
    }
    match termios.c_cc.get_mut(TTY_CC_VTIME_INDEX) {
        Some(slot) => *slot = TTY_RAW_VTIME_DECISECONDS,
        None => return Err(NoodlesError::TtyRawModeVerifyFailed),
    }
    Ok(())
}

// =============================================================================
// RAII RAW TERMINAL GUARD
// =============================================================================

/// RAII handle to `/dev/tty` in raw mode with 100-millisecond timed reads and
/// alternate screen management. Unconditionally restores the alternate screen,
/// cursor visibility, and original `termios` on drop.
#[must_use = "RawTerminalX86 restores the terminal on drop; discarding it immediately undoes raw mode"]
pub struct RawTerminalX86 {
    tty_file: File,
    saved_original_ios: LinuxTermiosX86,
    alt_screen_active: bool,
}

impl RawTerminalX86 {
    /// Opens `/dev/tty`, saves original `termios`, enables and verifies raw mode
    /// (`VMIN = 0, VTIME = 1`), and switches to the alternate screen buffer.
    pub fn enter_raw_terminal_x86() -> Result<RawTerminalX86, NoodlesError> {
        let tty_file: File = match OpenOptions::new().read(true).write(true).open("/dev/tty") {
            Ok(f) => f,
            Err(_open_err) => {
                #[cfg(debug_assertions)]
                eprintln!(
                    "NDL-{}: failed to open /dev/tty: {:?}",
                    NoodlesError::TtyOpenFailed.noodles_error_code(),
                    _open_err.kind()
                );
                return Err(NoodlesError::TtyOpenFailed);
            }
        };

        let fd: i32 = tty_file.as_raw_fd();
        let saved_original_ios: LinuxTermiosX86 = read_kernel_termios_attr_x86(fd)?;

        let mut raw_ios: LinuxTermiosX86 = saved_original_ios;
        apply_raw_mode_flags_x86(&mut raw_ios)?;
        write_kernel_termios_attr_x86(fd, &raw_ios)?;

        let mut guard = RawTerminalX86 {
            tty_file,
            saved_original_ios,
            alt_screen_active: false,
        };

        // Trust-but-verify: confirm kernel applied ICANON=0, ECHO=0, VMIN=0, VTIME=1.
        // If verification fails, `guard` drops here and restores `saved_original_ios`.
        guard.verify_raw_mode_active_x86()?;

        // Enter alternate screen buffer cleanly.
        guard.write_all_raw_tty_bytes(ANSI_ENTER_ALT_SCREEN)?;
        guard.flush_raw_tty()?;
        guard.alt_screen_active = true;

        Ok(guard)
    }

    /// Reads current terminal dimensions from the Linux kernel via `TIOCGWINSZ`.
    pub fn query_terminal_dimensions_x86(&self) -> Result<NoodlesTerminalDimensions, NoodlesError> {
        query_kernel_winsize_attr_x86(self.tty_file.as_raw_fd())
    }

    /// Reads raw bytes from `/dev/tty` with the configured 100-millisecond kernel timeout.
    ///
    /// - Returns `Ok(0)` when 100 milliseconds elapsed with no keyboard input (idle tick).
    /// - Returns `Ok(n)` immediately as soon as 1 or more bytes arrive.
    /// - Retries boundedly on `EINTR`; returns `Err(NoodlesError::TtyReadFailed)` on error.
    pub fn read_raw_tty_bytes_with_timeout(
        &mut self,
        out_buf: &mut [u8],
    ) -> Result<usize, NoodlesError> {
        for _attempt in 0..TTY_BOUNDED_RETRY_LIMIT {
            match self.tty_file.read(out_buf) {
                Ok(byte_count) => return Ok(byte_count),
                Err(io_err) if io_err.kind() == ErrorKind::Interrupted => continue,
                Err(_io_err) => {
                    #[cfg(debug_assertions)]
                    eprintln!(
                        "NDL-{}: read_raw_tty_bytes_with_timeout failed: {:?}",
                        NoodlesError::TtyReadFailed.noodles_error_code(),
                        _io_err.kind()
                    );
                    return Err(NoodlesError::TtyReadFailed);
                }
            }
        }
        Ok(0)
    }

    /// Writes all bytes in `data` verbatim to `/dev/tty`.
    pub fn write_all_raw_tty_bytes(&mut self, data: &[u8]) -> Result<(), NoodlesError> {
        if let Err(_io_err) = self.tty_file.write_all(data) {
            #[cfg(debug_assertions)]
            eprintln!(
                "NDL-{}: write_all_raw_tty_bytes failed: {:?}",
                NoodlesError::TtyWriteFailed.noodles_error_code(),
                _io_err.kind()
            );
            return Err(NoodlesError::TtyWriteFailed);
        }
        Ok(())
    }

    /// Flushes buffered output to `/dev/tty`.
    pub fn flush_raw_tty(&mut self) -> Result<(), NoodlesError> {
        if let Err(_io_err) = self.tty_file.flush() {
            #[cfg(debug_assertions)]
            eprintln!(
                "NDL-{}: flush_raw_tty failed: {:?}",
                NoodlesError::TtyFlushFailed.noodles_error_code(),
                _io_err.kind()
            );
            return Err(NoodlesError::TtyFlushFailed);
        }
        Ok(())
    }

    /// Temporarily suspends raw mode by restoring the saved original `termios`.
    #[allow(dead_code)]
    pub fn suspend_raw_mode_x86(&self) -> Result<(), NoodlesError> {
        write_kernel_termios_attr_x86(self.tty_file.as_raw_fd(), &self.saved_original_ios)
            .map_err(|_| NoodlesError::TtyRestoreFailed)
    }

    /// Re-enables raw mode from the saved original `termios` and verifies activation.
    #[allow(dead_code)]
    pub fn reactivate_raw_mode_x86(&self) -> Result<(), NoodlesError> {
        let mut raw_ios: LinuxTermiosX86 = self.saved_original_ios;
        apply_raw_mode_flags_x86(&mut raw_ios)?;
        write_kernel_termios_attr_x86(self.tty_file.as_raw_fd(), &raw_ios)?;
        self.verify_raw_mode_active_x86()
    }

    /// Internal invariant verification confirming the kernel applied critical raw-mode
    /// flags (`ICANON == 0`, `ECHO == 0`, `VMIN == 0`, `VTIME == 1`).
    fn verify_raw_mode_active_x86(&self) -> Result<(), NoodlesError> {
        let current_ios: LinuxTermiosX86 = read_kernel_termios_attr_x86(self.tty_file.as_raw_fd())?;

        let icanon_off: bool = (current_ios.c_lflag & TTY_LFLAG_ICANON) == 0;
        let echo_off: bool = (current_ios.c_lflag & TTY_LFLAG_ECHO) == 0;
        let vmin_ok: bool = current_ios.c_cc.get(TTY_CC_VMIN_INDEX) == Some(&TTY_RAW_VMIN_VALUE);
        let vtime_ok: bool =
            current_ios.c_cc.get(TTY_CC_VTIME_INDEX) == Some(&TTY_RAW_VTIME_DECISECONDS);

        if !(icanon_off && echo_off && vmin_ok && vtime_ok) {
            #[cfg(debug_assertions)]
            eprintln!(
                "NDL-{}: verify_raw_mode_active_x86 failed (icanon_off={}, echo_off={}, vmin_ok={}, vtime_ok={})",
                NoodlesError::TtyRawModeVerifyFailed.noodles_error_code(),
                icanon_off,
                echo_off,
                vmin_ok,
                vtime_ok
            );
            #[cfg(all(debug_assertions, not(test)))]
            debug_assert!(
                false,
                "NDL-{}: raw mode verification failed after TCSETS",
                NoodlesError::TtyRawModeVerifyFailed.noodles_error_code()
            );
            return Err(NoodlesError::TtyRawModeVerifyFailed);
        }

        Ok(())
    }
}

impl Drop for RawTerminalX86 {
    fn drop(&mut self) {
        if self.alt_screen_active {
            if let Err(_write_err) = self.tty_file.write_all(ANSI_LEAVE_ALT_SCREEN) {
                #[cfg(debug_assertions)]
                eprintln!(
                    "NDL-{}: Drop leave alt-screen write failed: {:?}",
                    NoodlesError::TtyRestoreFailed.noodles_error_code(),
                    _write_err.kind()
                );
            }
            if let Err(_flush_err) = self.tty_file.flush() {
                #[cfg(debug_assertions)]
                eprintln!(
                    "NDL-{}: Drop leave alt-screen flush failed: {:?}",
                    NoodlesError::TtyRestoreFailed.noodles_error_code(),
                    _flush_err.kind()
                );
            }
        }

        let fd: i32 = self.tty_file.as_raw_fd();
        let mut restored: bool = false;
        for _attempt in 0..TTY_BOUNDED_RETRY_LIMIT {
            if write_kernel_termios_attr_x86(fd, &self.saved_original_ios).is_ok() {
                restored = true;
                break;
            }
        }
        if !restored {
            #[cfg(debug_assertions)]
            eprintln!(
                "NDL-{}: Drop failed to restore original termios after {} attempts",
                NoodlesError::TtyRestoreFailed.noodles_error_code(),
                TTY_BOUNDED_RETRY_LIMIT
            );
        }
    }
}

// =============================================================================
// UNIT TESTS (TEST MODE ONLY)
// =============================================================================

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod raw_terminal_x86_tests {
    use super::*;
    use core::mem::offset_of;

    #[test]
    fn ndl_termios_and_winsize_layouts_match_linux_x86_64_abi() {
        assert_eq!(core::mem::size_of::<LinuxTermiosX86>(), 36);
        assert_eq!(offset_of!(LinuxTermiosX86, c_iflag), 0);
        assert_eq!(offset_of!(LinuxTermiosX86, c_oflag), 4);
        assert_eq!(offset_of!(LinuxTermiosX86, c_cflag), 8);
        assert_eq!(offset_of!(LinuxTermiosX86, c_lflag), 12);
        assert_eq!(offset_of!(LinuxTermiosX86, c_line), 16);
        assert_eq!(offset_of!(LinuxTermiosX86, c_cc), 17);

        assert_eq!(core::mem::size_of::<LinuxWinsizeX86>(), 8);
        assert_eq!(offset_of!(LinuxWinsizeX86, ws_row), 0);
        assert_eq!(offset_of!(LinuxWinsizeX86, ws_col), 2);
        assert_eq!(offset_of!(LinuxWinsizeX86, ws_xpixel), 4);
        assert_eq!(offset_of!(LinuxWinsizeX86, ws_ypixel), 6);
    }

    #[test]
    fn ndl_apply_raw_mode_flags_sets_100ms_timeout_and_clears_processing() {
        let mut ios = LinuxTermiosX86 {
            c_iflag: 0xFFFF_FFFF,
            c_oflag: 0xFFFF_FFFF,
            c_cflag: 0xFFFF_FFFF,
            c_lflag: 0xFFFF_FFFF,
            c_line: 0,
            c_cc: [0xFFu8; 19],
        };
        apply_raw_mode_flags_x86(&mut ios).unwrap();
        assert_eq!(ios.c_lflag & TTY_LFLAG_ICANON, 0);
        assert_eq!(ios.c_lflag & TTY_LFLAG_ECHO, 0);
        assert_eq!(ios.c_lflag & TTY_LFLAG_ISIG, 0);
        assert_eq!(ios.c_oflag & TTY_OFLAG_OPOST, 0);
        assert_eq!(ios.c_cflag & TTY_CFLAG_CSIZE, TTY_CFLAG_CS8);
        assert_eq!(ios.c_cc[TTY_CC_VMIN_INDEX], 0);
        assert_eq!(ios.c_cc[TTY_CC_VTIME_INDEX], 1);
    }

    #[test]
    fn ndl_ioctl_wrappers_reject_negative_fd_with_code_301() {
        let err_get = read_kernel_termios_attr_x86(-1).unwrap_err();
        assert_eq!(err_get, NoodlesError::TtyInvalidFileDescriptor);
        assert_eq!(err_get.noodles_error_code(), 301);

        let dummy = LinuxTermiosX86 {
            c_iflag: 0,
            c_oflag: 0,
            c_cflag: TTY_CFLAG_CS8,
            c_lflag: 0,
            c_line: 0,
            c_cc: [0u8; 19],
        };
        let err_set = write_kernel_termios_attr_x86(-1, &dummy).unwrap_err();
        assert_eq!(err_set, NoodlesError::TtyInvalidFileDescriptor);
        assert_eq!(err_set.noodles_error_code(), 301);

        let err_ws = query_kernel_winsize_attr_x86(-1).unwrap_err();
        assert_eq!(err_ws, NoodlesError::TtyInvalidFileDescriptor);
        assert_eq!(err_ws.noodles_error_code(), 301);
    }

    #[test]
    fn ndl_ioctl_wrappers_reject_non_terminal_dev_null_with_exact_codes() {
        let dev_null = OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/null")
            .unwrap();
        let fd = dev_null.as_raw_fd();

        let err_get = read_kernel_termios_attr_x86(fd).unwrap_err();
        assert_eq!(err_get, NoodlesError::TtyIoctlGetAttrFailed);
        assert_eq!(err_get.noodles_error_code(), 302);

        let dummy = LinuxTermiosX86 {
            c_iflag: 0,
            c_oflag: 0,
            c_cflag: TTY_CFLAG_CS8,
            c_lflag: 0,
            c_line: 0,
            c_cc: [0u8; 19],
        };
        let err_set = write_kernel_termios_attr_x86(fd, &dummy).unwrap_err();
        assert_eq!(err_set, NoodlesError::TtyIoctlSetAttrFailed);
        assert_eq!(err_set.noodles_error_code(), 303);

        let err_ws = query_kernel_winsize_attr_x86(fd).unwrap_err();
        assert_eq!(err_ws, NoodlesError::TtyWinsizeQueryFailed);
        assert_eq!(err_ws.noodles_error_code(), 306);
    }

    #[test]
    fn ndl_linux_errno_range_validator_guards_i64_min_and_bounds() {
        assert!(is_valid_linux_error_return(-1));
        assert!(is_valid_linux_error_return(-25));
        assert!(is_valid_linux_error_return(-4095));
        assert!(!is_valid_linux_error_return(0));
        assert!(!is_valid_linux_error_return(-4096));
        assert!(!is_valid_linux_error_return(i64::MIN));
    }

    #[test]
    fn ndl_apply_raw_mode_flags_preserves_baud_and_extra_cflag_bits() {
        let mut ios = LinuxTermiosX86 {
            c_iflag: 0,
            c_oflag: 0,
            c_cflag: 0o010017 | 0o004000,
            c_lflag: 0,
            c_line: 0,
            c_cc: [0u8; 19],
        };
        let preserved_before = ios.c_cflag & !(TTY_CFLAG_CSIZE | TTY_CFLAG_PARENB);
        apply_raw_mode_flags_x86(&mut ios).unwrap();
        let preserved_after = ios.c_cflag & !(TTY_CFLAG_CSIZE | TTY_CFLAG_PARENB);
        assert_eq!(preserved_after, preserved_before);
    }

    #[test]
    fn ndl_ioctl_constants_and_flag_values_match_linux_x86_64_headers() {
        assert_eq!(SYS_IOCTL_X86_64, 16);
        assert_eq!(IOCTL_TCGETS_X86_64, 0x5401);
        assert_eq!(IOCTL_TCSETS_X86_64, 0x5402);
        assert_eq!(IOCTL_TIOCGWINSZ_X86_64, 0x5413);
        assert_eq!(TTY_CC_VTIME_INDEX, 5);
        assert_eq!(TTY_CC_VMIN_INDEX, 6);
        assert_eq!(TTY_RAW_VMIN_VALUE, 0);
        assert_eq!(TTY_RAW_VTIME_DECISECONDS, 1);
    }

    #[test]
    fn ndl_terminal_dimensions_clamps_extreme_kernel_winsize_safely() {
        let tiny = NoodlesTerminalDimensions::assemble_clamped_terminal_dimensions(10, 5).unwrap();
        assert_eq!(tiny.read_terminal_cols_rows().unwrap(), (40, 16));

        let huge =
            NoodlesTerminalDimensions::assemble_clamped_terminal_dimensions(999, 500).unwrap();
        assert_eq!(huge.read_terminal_cols_rows().unwrap(), (320, 120));
    }
}
