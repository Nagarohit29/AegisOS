//! The parent is trusted local configuration. Create the pilot root with its
//! final DACL, verify it through a directory handle and keep that handle open.
use super::{Error, Result, database_path, redirected};
use std::fs::{self, File};
use std::path::Path;

pub(super) fn provision(root: &Path, create: bool) -> Result<File> {
    database_path(root.parent().ok_or(Error::Invalid)?)?;
    let handle = protect(root, create)
        .inspect_err(|_e| {
            #[cfg(test)]
            eprintln!("workspace_directory_check={_e}");
        })
        .map_err(|_| Error::Storage)?;
    database_path(root)?;
    for name in ["data", "approvals", "audit", "inbox", "outbox", "staging"] {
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
pub(super) fn protect(root: &Path, create: bool) -> std::io::Result<File> {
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
pub(super) fn protect(root: &Path, create: bool) -> std::io::Result<File> {
    use std::io;
    use std::os::windows::{ffi::OsStrExt, fs::OpenOptionsExt, io::AsRawHandle};
    use std::ptr::{NonNull, null_mut};
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW;
    use windows_sys::Win32::Security::{
        ACE_HEADER, ACL, DACL_SECURITY_INFORMATION, GetAce, GetKernelObjectSecurity,
        GetSecurityDescriptorControl, GetSecurityDescriptorDacl, IsValidAcl, PSECURITY_DESCRIPTOR,
        SE_DACL_PROTECTED, SECURITY_ATTRIBUTES,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateDirectoryW, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
        FILE_READ_ATTRIBUTES, FILE_SHARE_READ, FILE_SHARE_WRITE, GetDriveTypeW, READ_CONTROL,
    };

    // Only called with an owned descriptor returned by Windows. Require a
    // protected, present, non-null DACL. Compare full binary ACEs so account
    // aliases and descriptor bookkeeping flags do not affect the decision.
    unsafe fn permissions(sd: PSECURITY_DESCRIPTOR) -> io::Result<Vec<Vec<u8>>> {
        let (mut control, mut revision) = (0, 0);
        let (mut present, mut defaulted, mut acl) = (0, 0, null_mut());
        // SAFETY: Windows validates the ACL before any ACE pointer is used.
        // Each ACE is copied while the original descriptor is alive.
        unsafe {
            if GetSecurityDescriptorControl(sd, &mut control, &mut revision) == 0
                || GetSecurityDescriptorDacl(sd, &mut present, &mut acl, &mut defaulted) == 0
            {
                return Err(io::Error::last_os_error());
            }
            let acl = NonNull::new(acl).ok_or_else(|| io::Error::other("missing DACL"))?;
            if control & SE_DACL_PROTECTED == 0
                || present == 0
                || IsValidAcl(acl.as_ptr()) == 0
                || acl.as_ref().AceCount != 2
            {
                return Err(io::Error::other("invalid protected DACL"));
            }
            let extent = usize::from(acl.as_ref().AclSize);
            let mut entries = Vec::new();
            for index in 0..2 {
                let mut ptr = null_mut();
                if GetAce(acl.as_ptr(), index, &mut ptr) == 0 {
                    return Err(io::Error::last_os_error());
                }
                let ace = NonNull::new(ptr.cast::<ACE_HEADER>())
                    .ok_or_else(|| io::Error::other("missing ACE"))?;
                // GetAce borrows the descriptor. Check the header and the full
                // entry against the validated ACL before reading either one.
                let offset = (ace.as_ptr() as usize)
                    .checked_sub(acl.as_ptr() as usize)
                    .filter(|&n| n >= size_of::<ACL>())
                    .ok_or_else(|| io::Error::other("ACE outside ACL"))?;
                let remaining = extent.saturating_sub(offset);
                if remaining < size_of::<ACE_HEADER>() {
                    return Err(io::Error::other("truncated ACE header"));
                }
                let len = usize::from(ace.read_unaligned().AceSize);
                if !(size_of::<ACE_HEADER>()..=remaining).contains(&len) {
                    return Err(io::Error::other("invalid ACE size"));
                }
                entries.push(std::slice::from_raw_parts(ace.cast::<u8>().as_ptr(), len).to_vec());
            }
            Ok(entries)
        }
    }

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
    let sddl: Vec<u16> = rules.encode_utf16().chain(Some(0)).collect();
    let mut sd = null_mut();
    // SAFETY: terminated strings and a Windows-owned reference descriptor.
    // Release the descriptor on both success and error.
    let expected = unsafe {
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
        let result = if create && CreateDirectoryW(path.as_ptr(), &security) == 0 {
            Err(io::Error::last_os_error())
        } else {
            permissions(sd)
        };
        LocalFree(sd);
        result?
    };
    let file = fs::OpenOptions::new()
        .access_mode(READ_CONTROL | FILE_READ_ATTRIBUTES)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(root)?;
    let info = file.metadata()?;
    if !info.is_dir() || redirected(&info) {
        return Err(io::Error::other("invalid root"));
    }
    let mut descriptor = vec![0u32; 16384];
    let mut count = 0;
    // SAFETY: the handle and the aligned descriptor buffer stay alive
    // throughout the access check.
    let actual = unsafe {
        if GetKernelObjectSecurity(
            file.as_raw_handle(),
            DACL_SECURITY_INFORMATION,
            descriptor.as_mut_ptr().cast(),
            (descriptor.len() * 4) as u32,
            &mut count,
        ) == 0
        {
            return Err(io::Error::last_os_error());
        }
        permissions(descriptor.as_mut_ptr().cast())?
    };
    if actual != expected {
        return Err(io::Error::other("workspace ACE mismatch"));
    }
    Ok(file)
}

#[cfg(all(test, windows))]
#[test]
fn workspace_requires_its_protected_access_list_on_reopen() {
    let fixture = super::tests::Fixture::new();
    let protected = fixture.0.join("protected");
    let ordinary = fixture.0.join("ordinary");
    drop(protect(&protected, true).unwrap());
    drop(protect(&protected, false).unwrap());
    fs::create_dir(&ordinary).unwrap();
    assert!(protect(&ordinary, false).is_err());
    assert!(protect(&ordinary, true).is_err());
}
