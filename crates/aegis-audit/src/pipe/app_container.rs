//! Identify the current process's AppContainer for container-local IPC.
use std::io;
use std::os::windows::io::{AsHandle, AsRawHandle, BorrowedHandle, FromRawHandle, OwnedHandle};
use std::ptr::null_mut;
use windows_sys::Win32::Foundation::LocalFree;
use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
use windows_sys::Win32::Security::{
    GetTokenInformation, PSID, SECURITY_MAX_SID_SIZE, TOKEN_APPCONTAINER_INFORMATION, TOKEN_QUERY,
    TokenAppContainerSid,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

/// A normal desktop token has no package SID. Errors must not select a less
/// restrictive identity or fall back to an all-packages grant.
pub fn current_app_container_sid() -> io::Result<Option<String>> {
    let mut token = null_mut();
    // SAFETY: the process pseudo-handle is valid and the output is writable.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the successful call transferred a new handle to this function.
    let token = unsafe { OwnedHandle::from_raw_handle(token) };
    token_app_container_sid(token.as_handle())
}

fn token_app_container_sid(token: BorrowedHandle<'_>) -> io::Result<Option<String>> {
    #[repr(C)]
    struct TokenInfo {
        info: TOKEN_APPCONTAINER_INFORMATION,
        sid: [u8; SECURITY_MAX_SID_SIZE as usize],
    }
    let mut buffer = TokenInfo {
        info: TOKEN_APPCONTAINER_INFORMATION::default(),
        sid: [0; SECURITY_MAX_SID_SIZE as usize],
    };
    let mut returned = 0;
    // SAFETY: the aligned buffer holds the header and one maximum-size SID.
    if unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenAppContainerSid,
            std::ptr::from_mut(&mut buffer).cast(),
            size_of::<TokenInfo>() as u32,
            &mut returned,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: on success Windows returns null or a SID in the still-live buffer.
    unsafe { package_sid_text(buffer.info.TokenAppContainer) }
}

/// # Safety
/// `sid` must be null or point to a valid SID that stays live through this call.
unsafe fn package_sid_text(sid: PSID) -> io::Result<Option<String>> {
    if sid.is_null() {
        return Ok(None);
    }
    let mut text = null_mut();
    // SAFETY: the caller guarantees a valid SID and the output pointer is writable.
    if unsafe { ConvertSidToStringSidW(sid, &mut text) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: conversion returns a null-terminated string owned by LocalFree.
    let value = unsafe {
        let mut len = 0;
        while *text.add(len) != 0 {
            len += 1;
        }
        let result = String::from_utf16(std::slice::from_raw_parts(text, len));
        LocalFree(text.cast());
        result.map_err(io::Error::other)?
    };
    Ok(Some(value))
}

#[cfg(test)]
#[path = "../../tests/support/app_container.rs"]
mod tests;
