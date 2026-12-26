//! # Simple Noodles (`simple_noodles`) — Process Entry & Error Boundary (`main.rs`)
//!
//! File: `src/main.rs`
//!
//! Zero-dependency, three-module standalone crate interoperable with `ramen`:
//! - `noodles_tunnel`: `#![forbid(unsafe_code)]`, standard-library-only OTP-UDP core,
//!   Poly1305, zero-heap single-field TOML scanner, Bottom's Up page-file padset manager,
//!   delay escrow, and stop-light two-party reset state machine.
//! - `raw_terminal_x86`: isolated Linux `x86_64` inline-assembly `SYS_IOCTL` raw terminal
//!   module (`TCGETS`, `TCSETS`, `TIOCGWINSZ`, `VMIN = 0`, `VTIME = 1` 100 ms read timeout).
//! - `noodles_tui`: `#![forbid(unsafe_code)]`, zero-dependency horizontal "Odds and Evens"
//!   Text User Interface, `--help`, `--setup`, profile discovery, and UDP thread wiring.
//!
//! ## Safety Boundary Policy
//! The crate root uses `#![deny(unsafe_code)]` rather than `#![forbid(unsafe_code)]`
//! strictly so `raw_terminal_x86` may opt in with searchable `#[allow(unsafe_code)]`
//! on its three `SYS_IOCTL` wrappers. Both `noodles_tunnel` and `noodles_tui` enforce
//! `#![forbid(unsafe_code)]` internally.

#![deny(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::todo,
        clippy::unimplemented,
        clippy::unreachable,
        clippy::exit,
        clippy::indexing_slicing,
        clippy::string_slice,
        clippy::arithmetic_side_effects,
        clippy::cast_possible_truncation,
        clippy::let_underscore_must_use,
        unused_must_use,
    )
)]

mod noodles_tui;
mod noodles_tunnel;
mod raw_terminal_x86;

#[cfg(not(debug_assertions))]
use crate::noodles_tunnel::NOODLES_ERROR_CODE_MAX_DIGITS;
use crate::noodles_tunnel::NoodlesError;
#[cfg(not(debug_assertions))]
use std::io::Write;
use std::process::ExitCode;

/// Process boundary: installs a silent panic hook in production-release builds,
/// runs the Simple Noodles application, and renders any fatal startup error as
/// terse `NDL-<code>` (zero heap, zero personal data) before returning failure.
fn main() -> ExitCode {
    #[cfg(not(debug_assertions))]
    std::panic::set_hook(Box::new(|_panic_info| {}));

    if let Err(fatal_error) = noodles_tui::run_noodles_tunnel_application() {
        render_fatal_noodles_boundary_error(fatal_error);
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

/// Single stderr boundary renderer for startup/fatal `NoodlesError` values.
fn render_fatal_noodles_boundary_error(fatal_error: NoodlesError) {
    #[cfg(debug_assertions)]
    {
        eprintln!("{}", fatal_error);
    }

    #[cfg(not(debug_assertions))]
    {
        let mut digit_buf: [u8; NOODLES_ERROR_CODE_MAX_DIGITS] =
            [0u8; NOODLES_ERROR_CODE_MAX_DIGITS];
        let code_str: &str = match fatal_error.render_noodles_error_code_decimal(&mut digit_buf) {
            Ok(digits) => digits,
            Err(_) => "?",
        };
        if writeln!(std::io::stderr(), "NDL-{}", code_str).is_err() {
            // Nowhere left to report stderr failure at process exit.
        }
    }
}
