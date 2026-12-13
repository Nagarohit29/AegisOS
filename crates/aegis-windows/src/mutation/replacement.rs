//! Experimental, local NTFS only. Preserve the destination object rather than
//! publishing a staged object with different permissions. A missing transaction
//! facility is a refusal, never a reason to fall back to an overwriting rename.
use super::*;
use aegis_core::ReplacementBinding;
use sha2::{Digest, Sha256};
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, Write};
use std::mem::size_of;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::ptr::null;
use windows_sys::Win32::Foundation::{
    ERROR_INSUFFICIENT_BUFFER, ERROR_SHARING_VIOLATION, ERROR_TRANSACTIONAL_CONFLICT,
};
use windows_sys::Win32::Security::{
    DACL_SECURITY_INFORMATION, GROUP_SECURITY_INFORMATION, GetKernelObjectSecurity,
    LABEL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION,
};
use windows_sys::Win32::Storage::FileSystem::{
    CommitTransaction, CreateFileTransactedW, CreateTransaction, FILE_DISPOSITION_INFO,
    FILE_GENERIC_WRITE, FileDispositionInfo, RollbackTransaction,
};

const MAX_BYTES: u64 = 256 * 1024 * 1024;
const MAX_SECURITY_BYTES: u32 = 128 * 1024;
type Result<T> = std::result::Result<T, WindowsMutationError>;

struct Transaction(OwnedHandle);

impl Transaction {
    fn begin() -> Result<Self> {
        // SAFETY: No optional attributes, identifier or description. The
        // returned transaction handle is owned exactly once on success.
        let handle = unsafe { CreateTransaction(null_mut(), null_mut(), 0, 0, 0, 25_000, null()) };
        if handle == INVALID_HANDLE_VALUE || handle.is_null() {
            return Err(last_error("replacement_unavailable"));
        }
        Ok(Self(unsafe { OwnedHandle::from_raw_handle(handle) }))
    }

    fn open(&self, path: &Path, access: u32) -> Result<File> {
        check_path(path)?;
        let wide: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
        // SAFETY: The path is terminated, the transaction is live and the
        // resulting synchronous file handle is transferred to File.
        let handle = unsafe {
            CreateFileTransactedW(
                wide.as_ptr(),
                FILE_GENERIC_READ | access,
                0,
                null(),
                OPEN_EXISTING,
                FILE_FLAG_OPEN_REPARSE_POINT,
                null_mut(),
                self.0.as_raw_handle(),
                null(),
                null(),
            )
        };
        if handle == INVALID_HANDLE_VALUE || handle.is_null() {
            return Err(open_error(std::io::Error::last_os_error()));
        }
        Ok(unsafe { File::from_raw_handle(handle) })
    }

    fn commit(self) -> Result<()> {
        // SAFETY: Both file handles have closed. Wait for a synchronous result.
        if unsafe { CommitTransaction(self.0.as_raw_handle()) } == 0 {
            return Err(last_error("mutation_recovery_needed"));
        }
        Ok(())
    }
}

fn open_error(err: std::io::Error) -> WindowsMutationError {
    let win32_code = err.raw_os_error().unwrap_or_default() as u32;
    let code = match win32_code {
        ERROR_SHARING_VIOLATION
        | ERROR_TRANSACTIONAL_CONFLICT
        | ERROR_FILE_NOT_FOUND
        | ERROR_PATH_NOT_FOUND => "destination_conflict",
        _ => "replacement_unavailable",
    };
    WindowsMutationError { code, win32_code }
}

fn check_path(path: &Path) -> Result<()> {
    validate_path(path)?;
    // Local drive paths only. Disallow named streams, including :$DATA.
    let bytes = path.as_os_str().as_encoded_bytes();
    if bytes.get(1) != Some(&b':')
        || bytes[2..].contains(&b':')
        || path
            .components()
            .any(|c| c == std::path::Component::ParentDir)
    {
        return Err(error("invalid_path"));
    }
    Ok(())
}

fn inspect(file: &File, root: &PathObservation) -> Result<PathObservation> {
    let item = observe_raw_handle(file.as_raw_handle())?;
    validate_observation(&item, root)?;
    Ok(item)
}

fn validate_observation(item: &PathObservation, root: &PathObservation) -> Result<()> {
    let id = &item.identity;
    if id.is_directory || id.is_reparse || item.links != 1 || id.byte_length > MAX_BYTES {
        return Err(error("replacement_unsupported_file"));
    }
    if id.volume_serial != root.identity.volume_serial
        || !is_within_root(&item.final_path, &root.final_path)
        || crate::native::is_protected_final_path(&item.final_path)
    {
        return Err(error("approved_root_violation"));
    }
    Ok(())
}

fn access_rules(file: &File) -> Result<Vec<u8>> {
    // Query owner, group, ordered DACL and the mandatory label on this handle.
    // Keep the original security descriptor attached to the original file.
    let fields = OWNER_SECURITY_INFORMATION
        | GROUP_SECURITY_INFORMATION
        | DACL_SECURITY_INFORMATION
        | LABEL_SECURITY_INFORMATION;
    let mut size = 0;
    let handle = file.as_raw_handle();
    // SAFETY: The first request only queries the buffer size. The second uses
    // a bounded writable buffer and an independent actual length.
    let ok = unsafe { GetKernelObjectSecurity(handle, fields, null_mut(), 0, &mut size) };
    if ok != 0
        || unsafe { GetLastError() } != ERROR_INSUFFICIENT_BUFFER
        || !(1..=MAX_SECURITY_BYTES).contains(&size)
    {
        return Err(error("replacement_permissions_unavailable"));
    }
    let mut bytes = vec![0u8; size as usize];
    let mut actual = 0;
    let ok = unsafe {
        GetKernelObjectSecurity(handle, fields, bytes.as_mut_ptr().cast(), size, &mut actual)
    };
    if ok == 0 || actual != size {
        return Err(error("replacement_permissions_unavailable"));
    }
    Ok(bytes)
}

fn digest(file: &mut File, length: u64) -> Result<[u8; 32]> {
    file.rewind()
        .map_err(|_| error("replacement_read_failed"))?;
    let mut hash = Sha256::new();
    let count = std::io::copy(&mut file.take(length + 1), &mut hash)
        .map_err(|_| error("replacement_read_failed"))?;
    if count != length {
        return Err(error("identity_changed"));
    }
    Ok(hash.finalize().into())
}

fn version(file: &mut File, expected: &MutationPathIdentity, rules: &[u8]) -> Result<[u8; 32]> {
    let mut hash = Sha256::new();
    hash.update(b"AegisOS/replacement/v1");
    hash.update(expected.volume_serial.to_le_bytes());
    hash.update(expected.file_index.to_le_bytes());
    hash.update(expected.byte_length.to_le_bytes());
    // A content-preserving save can still invalidate an outstanding approval.
    // Keep the digest too, since timestamp resolution is not a write lock.
    let metadata = file
        .metadata()
        .map_err(|_| error("replacement_read_failed"))?;
    hash.update(metadata.last_write_time().to_le_bytes());
    hash.update(digest(file, expected.byte_length)?);
    hash.update(rules);
    Ok(hash.finalize().into())
}

fn read_locked(path: &Path) -> Result<File> {
    check_path(path)?;
    OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
        .map_err(open_error)
}

fn approved_root(path: &Path) -> Result<PathObservation> {
    check_path(path)?;
    let root = observe_path(path)?.ok_or_else(|| error("approved_root_missing"))?;
    if root.identity.is_reparse
        || !root.identity.is_directory
        || crate::native::is_protected_final_path(&root.final_path)
    {
        return Err(error("approved_root_invalid"));
    }
    Ok(root)
}

// Keep the approved directory entries stable even after both transacted
// file handles have closed. Reject junctions and other reparse points on
// either path below the root instead of following them during commit.
fn pin_directories(
    root: &PathObservation,
    plan: &MutationPlan,
    destination: &Path,
) -> Result<Vec<FileHandle>> {
    let mut guards = Vec::new();
    let mut pinned = std::collections::HashSet::new();
    for file in [Some(destination), plan.staged_artifact_path.as_deref()]
        .into_iter()
        .flatten()
    {
        check_path(file)?;
        let parent = file.parent().ok_or_else(|| error("parent_missing"))?;
        if !parent.starts_with(&plan.approved_root) {
            return Err(error("approved_root_violation"));
        }
        let dirs: Vec<_> = parent
            .ancestors()
            .take_while(|dir| dir.starts_with(&plan.approved_root))
            .collect();
        for dir in dirs.into_iter().rev() {
            if !pinned.insert(dir) {
                continue;
            }
            let handle = open_handle_with_access(
                dir,
                FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
            )
            .map_err(|_| error("destination_conflict"))?;
            let item = observe_handle(&handle)?;
            if !item.identity.is_directory
                || item.identity.is_reparse
                || item.identity.volume_serial != root.identity.volume_serial
                || !is_within_root(&item.final_path, &root.final_path)
                || (dir == plan.approved_root
                    && item.identity.file_index != root.identity.file_index)
            {
                return Err(error("approved_root_violation"));
            }
            guards.push(handle);
        }
    }
    Ok(guards)
}

impl WindowsMutationAdapter {
    /// For trusted local approval only. Never disclose a digest of file
    /// contents through the metadata-only agent preview.
    pub fn replacement_version(
        &self,
        root: &Path,
        path: &Path,
        expected: &MutationPathIdentity,
    ) -> Result<[u8; 32]> {
        let root = approved_root(root)?;
        let mut file = read_locked(path)?;
        if &inspect(&file, &root)?.identity != expected || expected.readonly {
            return Err(error("identity_changed"));
        }
        let rules = access_rules(&file)?;
        version(&mut file, expected, &rules)
    }
}

fn prepare(
    transaction: &Transaction,
    plan: &MutationPlan,
    destination: &Path,
    root: &PathObservation,
    expected: &MutationPathIdentity,
    binding: &ReplacementBinding,
) -> Result<Vec<u8>> {
    let mut target = transaction.open(destination, FILE_GENERIC_WRITE)?;
    if &inspect(&target, root)?.identity != expected {
        return Err(error("identity_changed"));
    }
    let original = access_rules(&target)?;
    if version(&mut target, expected, &original)? != binding.destination_version {
        return Err(error("identity_changed"));
    }
    let path = plan
        .staged_artifact_path
        .as_deref()
        .ok_or_else(|| error("staged_artifact_required"))?;
    let mut staged = transaction.open(path, DELETE)?;
    let payload = inspect(&staged, root)?;
    if payload.identity.file_index != binding.staged_file_index
        || payload.identity.byte_length != binding.staged_len
        || digest(&mut staged, binding.staged_len)? != binding.staged_sha256
    {
        return Err(error("identity_changed"));
    }

    // Only the unnamed data stream changes. No ACL writes and no window in
    // which a staged file is published under the destination name.
    let write_failed = |_| error("replacement_write_failed");
    staged.rewind().map_err(write_failed)?;
    target.rewind().map_err(write_failed)?;
    let copied = std::io::copy(&mut (&mut staged).take(binding.staged_len), &mut target)
        .map_err(write_failed)?;
    target.set_len(copied).map_err(write_failed)?;
    target.flush().map_err(write_failed)?;
    if copied != binding.staged_len
        || digest(&mut target, copied)? != binding.staged_sha256
        || access_rules(&target)? != original
    {
        return Err(error("replacement_verification_failed"));
    }
    let info = FILE_DISPOSITION_INFO { DeleteFile: true };
    // SAFETY: Mark only the open, hash-verified payload for transactional
    // deletion. An unrelated file at a subsequently reused name is untouched.
    if unsafe {
        SetFileInformationByHandle(
            staged.as_raw_handle(),
            FileDispositionInfo,
            (&info as *const FILE_DISPOSITION_INFO).cast(),
            size_of::<FILE_DISPOSITION_INFO>() as u32,
        )
    } == 0
    {
        return Err(last_error("staged_retirement_failed"));
    }
    Ok(original)
}

pub(super) fn commit(
    plan: &MutationPlan,
    path: &Path,
    expected: &MutationPathIdentity,
) -> Result<()> {
    run(plan, path, expected, || Ok(()))
}

fn run(
    plan: &MutationPlan,
    path: &Path,
    expected: &MutationPathIdentity,
    before_commit: impl FnOnce() -> Result<()>,
) -> Result<()> {
    let binding = plan
        .replacement
        .as_ref()
        .ok_or_else(|| error("approval_binding_mismatch"))?;
    let root = approved_root(&plan.approved_root)?;
    let _directories = pin_directories(&root, plan, path)?;
    let transaction = Transaction::begin()?;
    // All transacted file handles must close before commit. NTFS retains the
    // write conflict until the transaction finishes, even after handle close.
    let prepared = prepare(&transaction, plan, path, &root, expected, binding)
        .and_then(|rules| before_commit().map(|()| rules));
    let rules = match prepared {
        Ok(rules) => rules,
        Err(reason) => {
            // SAFETY: This transaction still owns its live handle.
            if unsafe { RollbackTransaction(transaction.0.as_raw_handle()) } == 0 {
                return Err(last_error("mutation_recovery_needed"));
            }
            return Err(reason);
        }
    };
    transaction.commit()?;
    // An observation failure after commit is ambiguous. Never retry the write.
    let verified = (|| -> Result<bool> {
        let mut file = read_locked(path)?;
        let actual = inspect(&file, &root)?.identity;
        Ok(actual.file_index == expected.file_index
            && actual.volume_serial == expected.volume_serial
            && actual.byte_length == binding.staged_len
            && access_rules(&file)? == rules
            && digest(&mut file, binding.staged_len)? == binding.staged_sha256)
    })();
    if !matches!(verified, Ok(true)) {
        return Err(error("mutation_recovery_needed"));
    }
    Ok(())
}

#[cfg(test)]
mod tests;
