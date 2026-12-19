//! Windows process identities shared by local control and the mutation broker.
use std::io;
use std::os::windows::io::{AsHandle, AsRawHandle, BorrowedHandle, FromRawHandle, OwnedHandle};
use std::ptr::null_mut;
use windows_sys::Win32::Foundation::{HANDLE, LocalFree};
use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
use windows_sys::Win32::Security::{GetTokenInformation, TOKEN_QUERY, TOKEN_USER, TokenUser};
use windows_sys::Win32::System::Pipes::GetNamedPipeClientProcessId;
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION,
};

pub fn current_process_sid() -> io::Result<String> {
    // GetCurrentProcess returns a pseudo-handle. It must not be closed.
    process_sid(unsafe { GetCurrentProcess() })
}

pub fn named_pipe_client_sid(pipe: BorrowedHandle<'_>) -> io::Result<String> {
    let mut process_id = 0;
    if unsafe { GetNamedPipeClientProcessId(pipe.as_raw_handle(), &mut process_id) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, process_id) };
    if process.is_null() {
        return Err(io::Error::last_os_error());
    }
    // OpenProcess transferred ownership of this handle to us.
    let process = unsafe { OwnedHandle::from_raw_handle(process) };
    process_sid(process.as_raw_handle())
}

/// Identify the sender of the last read on a connected local server pipe.
/// Call on the broker's own thread, after reading a frame. Do not run any
/// request processing or allocate while the thread has the client's identity.
pub fn named_pipe_message_sid(pipe: BorrowedHandle<'_>) -> io::Result<String> {
    use windows_sys::Win32::Foundation::GetLastError;
    use windows_sys::Win32::Security::RevertToSelf;
    use windows_sys::Win32::System::Pipes::ImpersonateNamedPipeClient;
    use windows_sys::Win32::System::Threading::{GetCurrentThread, OpenThreadToken};

    let mut token = null_mut();
    // SAFETY: the caller holds the connected pipe. The thread pseudo-handle
    // is borrowed. OpenAsSelf supports clients limited to identification.
    let (opened, error) = unsafe {
        if ImpersonateNamedPipeClient(pipe.as_raw_handle()) == 0 {
            return Err(io::Error::last_os_error());
        }
        let opened = OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &mut token);
        let error = GetLastError();
        if RevertToSelf() == 0 {
            // Continuing could run the next request under the previous client.
            std::process::abort();
        }
        (opened, error)
    };
    if opened == 0 {
        return Err(io::Error::from_raw_os_error(error as i32));
    }
    // SAFETY: a successful OpenThreadToken returned an owned handle.
    let token = unsafe { OwnedHandle::from_raw_handle(token) };
    token_to_sid(token.as_handle())
}

fn process_sid(process: HANDLE) -> io::Result<String> {
    let mut token = null_mut();
    if unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut token) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // Close the token on all return paths, including conversion failures.
    let token = unsafe { OwnedHandle::from_raw_handle(token) };
    token_to_sid(token.as_handle())
}

fn token_to_sid(token: BorrowedHandle<'_>) -> io::Result<String> {
    let token = token.as_raw_handle();
    let mut required = 0_u32;
    unsafe {
        GetTokenInformation(token, TokenUser, null_mut(), 0, &mut required);
    }
    if (required as usize) < size_of::<TOKEN_USER>() {
        return Err(io::Error::last_os_error());
    }
    // TOKEN_USER contains a pointer. Keep the variable-sized token buffer
    // pointer-aligned and alive while converting the SID it references.
    let mut buffer = vec![0_usize; (required as usize).div_ceil(size_of::<usize>())];
    if unsafe {
        GetTokenInformation(
            token,
            TokenUser,
            buffer.as_mut_ptr().cast(),
            required,
            &mut required,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let token_user = unsafe { &*buffer.as_ptr().cast::<TOKEN_USER>() };
    let mut sid_text = null_mut();
    if unsafe { ConvertSidToStringSidW(token_user.User.Sid, &mut sid_text) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let result = unsafe {
        let mut length = 0;
        while *sid_text.add(length) != 0 {
            length += 1;
        }
        String::from_utf16(std::slice::from_raw_parts(sid_text, length))
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid SID text"))
    };
    unsafe {
        LocalFree(sid_text.cast());
    }
    result
}

#[cfg(test)]
mod tests {
    use super::{AsHandle, current_process_sid, named_pipe_client_sid};

    #[test]
    fn caller_sid_is_stable_and_non_pipe_handles_fail_closed() {
        let sid = current_process_sid().unwrap();
        assert!(sid.starts_with("S-1-"));
        assert_eq!(current_process_sid().unwrap(), sid);
        let file = std::fs::File::open(std::env::current_exe().unwrap()).unwrap();
        assert!(named_pipe_client_sid(file.as_handle()).is_err());
        assert!(super::named_pipe_message_sid(file.as_handle()).is_err());
        assert_eq!(current_process_sid().unwrap(), sid);
    }
}
