//! Windows inspection and explicitly constructed development mutation adapters.
//! The default gateway uses only the inspection functionality.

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
