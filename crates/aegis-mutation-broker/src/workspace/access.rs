//! The parent is trusted local configuration. Create the pilot root with its
//! final DACL, verify it through a directory handle and keep that handle open.
use super::{Error, Result, database_path, redirected};
use std::fs::{self, File};
use std::path::Path;

pub(super) fn provision(root: &Path, create: bool) -> Result<File> {
    database_path(root.parent().ok_or(Error::Invalid)?)?;
    let handle = protect(root, create).map_err(|_| Error::Storage)?;
    database_path(root)?;
    for name in ["data", "approvals", "audit"] {
        let child = root.join(name);
        if create {
            fs::create_dir(&child).map_err(|_| Error::Storage)?;
        }
        let info = fs::symlink_metadata(&child).map_err(|_| Error::Storage)?;
        if !info.is_dir() || redirected(&info) {
            return Err(Error::Invalid);
        }
    }
    Ok(handle)
}

#[cfg(unix)]
fn protect(root: &Path, create: bool) -> std::io::Result<File> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    if create {
        fs::DirBuilder::new().mode(0o700).create(root)?;
    }
    if fs::symlink_metadata(root)?.permissions().mode() & 0o077 != 0 {
        return Err(std::io::Error::other("workspace permissions"));
    }
    File::open(root)
}

#[cfg(windows)]
fn protect(root: &Path, create: bool) -> std::io::Result<File> {
    use std::io;
    use std::os::windows::{ffi::OsStrExt, fs::OpenOptionsExt, io::AsRawHandle};
    use std::ptr::null_mut;
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::{
        ConvertSecurityDescriptorToStringSecurityDescriptorW,
        ConvertStringSecurityDescriptorToSecurityDescriptorW,
    };
    use windows_sys::Win32::Security::{
        DACL_SECURITY_INFORMATION, GetKernelObjectSecurity, SECURITY_ATTRIBUTES,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateDirectoryW, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
        FILE_SHARE_READ, FILE_SHARE_WRITE, GetDriveTypeW, READ_CONTROL,
    };

    let path: Vec<_> = root.as_os_str().encode_wide().chain(Some(0)).collect();
    if path.len() < 5
        || path[1] != b':' as u16
        || path[2] != b'\\' as u16
        || path[..path.len() - 1].contains(&0)
    {
        return Err(io::Error::other("local directory required"));
    }
    let drive = [path[0], path[1], path[2], 0];
    // SAFETY: terminated drive root, restricted to local fixed volumes.
    if unsafe { GetDriveTypeW(drive.as_ptr()) } != 3 {
        return Err(io::Error::other("fixed volume required"));
    }
    let sid = aegis_audit::identity::current_process_sid()?;
    let rules = format!("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;{sid})");
    if create {
        let sddl: Vec<u16> = rules.encode_utf16().chain(Some(0)).collect();
        let mut sd = null_mut();
        // SAFETY: both strings are terminated. The descriptor remains valid
        // through creation and is released on success and failure.
        unsafe {
            if ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                1,
                &mut sd,
                null_mut(),
            ) == 0
            {
                return Err(io::Error::last_os_error());
            }
            let security = SECURITY_ATTRIBUTES {
                nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: sd,
                bInheritHandle: 0,
            };
            let created = CreateDirectoryW(path.as_ptr(), &security);
            let error = io::Error::last_os_error();
            LocalFree(sd);
            if created == 0 {
                return Err(error);
            }
        }
    }
    let file = fs::OpenOptions::new()
        .access_mode(READ_CONTROL)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(root)?;
    let info = file.metadata()?;
    if !info.is_dir() || redirected(&info) {
        return Err(io::Error::other("invalid root"));
    }
    let mut descriptor = vec![0u32; 16384];
    let mut count = 0;
    let mut text = null_mut();
    let mut len = 0;
    // SAFETY: valid handle, aligned bounded output buffer and a Windows-owned
    // string with its returned length. No user text is interpolated into SDDL.
    let actual = unsafe {
        if GetKernelObjectSecurity(
            file.as_raw_handle(),
            DACL_SECURITY_INFORMATION,
            descriptor.as_mut_ptr().cast(),
            (descriptor.len() * 4) as u32,
            &mut count,
        ) == 0
            || ConvertSecurityDescriptorToStringSecurityDescriptorW(
                descriptor.as_mut_ptr().cast(),
                1,
                DACL_SECURITY_INFORMATION,
                &mut text,
                &mut len,
            ) == 0
        {
            return Err(io::Error::last_os_error());
        }
        let actual = String::from_utf16_lossy(std::slice::from_raw_parts(text, len as usize));
        LocalFree(text.cast());
        actual
    };
    if actual.trim_end_matches('\0') != rules {
        return Err(io::Error::other("workspace DACL mismatch"));
    }
    Ok(file)
}
