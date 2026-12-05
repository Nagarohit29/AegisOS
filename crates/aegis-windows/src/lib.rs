//! Windows read-only system adapter.
//!
//! This crate deliberately exposes inspection only. It does not open process
//! handles, read command lines, terminate processes, or mutate system state.

#[cfg(windows)]
mod mutation;
#[cfg(windows)]
mod native;

#[cfg(windows)]
pub use mutation::*;
#[cfg(windows)]
pub use native::*;

#[cfg(not(windows))]
pub fn windows_adapter_unavailable() -> &'static str {
    "The Windows adapter is available only when compiled for a Windows target."
}
