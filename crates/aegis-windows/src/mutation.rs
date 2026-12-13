use aegis_core::{FilesystemMutationAction, MutationPathIdentity, MutationPlan, MutationPlatform};
use std::ffi::OsStr;
use std::fs;
use std::path::Path;
use std::ptr::null_mut;
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_ALREADY_EXISTS, ERROR_FILE_EXISTS, ERROR_FILE_NOT_FOUND,
    ERROR_PATH_NOT_FOUND, GetLastError, HANDLE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, CreateFileW, DELETE, FILE_ADD_FILE, FILE_ATTRIBUTE_DIRECTORY,
    FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_READONLY, FILE_ATTRIBUTE_REPARSE_POINT,
    FILE_DELETE_CHILD, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_READ,
    FILE_LIST_DIRECTORY, FILE_READ_ATTRIBUTES, FILE_RENAME_INFO, FILE_SHARE_DELETE,
    FILE_SHARE_READ, FILE_SHARE_WRITE, FileRenameInfo, GetFileInformationByHandle,
    GetFinalPathNameByHandleW, OPEN_EXISTING, SetFileInformationByHandle, VOLUME_NAME_DOS,
};

const MAX_PATH_BYTES: usize = 32 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowsMutationError {
    pub code: &'static str,
    pub win32_code: u32,
}

impl std::fmt::Display for WindowsMutationError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "{} failed with Win32 error {}",
            self.code, self.win32_code
        )
    }
}

impl std::error::Error for WindowsMutationError {}

struct FileHandle(HANDLE);

impl Drop for FileHandle {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            unsafe { CloseHandle(self.0) };
        }
    }
}

#[derive(Debug, Clone)]
struct PathObservation {
    identity: MutationPathIdentity,
    final_path: String,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct WindowsMutationAdapter;

impl WindowsMutationAdapter {
    pub const fn new() -> Self {
        Self
    }

    /// Apply one already-authorized plan through the handle-pinned adapter.
    /// Policy, approval, audit intent, and transaction recovery remain outside
    /// this low-level OS adapter.
    pub fn apply(&self, plan: &MutationPlan) -> Result<(), WindowsMutationError> {
        match plan.action {
            FilesystemMutationAction::Create => self.create(plan),
            FilesystemMutationAction::Replace => self.replace(plan),
            FilesystemMutationAction::Move => self.move_same_volume(plan),
            FilesystemMutationAction::Delete => self.quarantine_delete(plan),
        }
    }

    pub fn inspect_path(
        &self,
        path: &Path,
    ) -> Result<Option<MutationPathIdentity>, WindowsMutationError> {
        Ok(observe_path(path)?.map(|observation| observation.identity))
    }

    fn validate_scope(&self, plan: &MutationPlan) -> Result<(), WindowsMutationError> {
        validate_path(&plan.approved_root)?;
        let root =
            observe_path(&plan.approved_root)?.ok_or_else(|| error("approved_root_missing"))?;
        if !root.identity.is_directory || root.identity.is_reparse {
            return Err(error("approved_root_invalid"));
        }
        if crate::native::is_protected_final_path(&root.final_path) {
            return Err(error("protected_path"));
        }

        for path in [
            Some(&plan.approved_root),
            plan.source_path.as_ref(),
            plan.destination_path.as_ref(),
            plan.staged_artifact_path.as_ref(),
            plan.quarantine_path.as_ref(),
        ]
        .into_iter()
        .flatten()
        {
            validate_path(path)?;
            let observation = observe_path(path)?;
            let (final_path, is_reparse) = if let Some(observation) = observation {
                (observation.final_path, observation.identity.is_reparse)
            } else {
                let parent = path.parent().ok_or_else(|| error("parent_missing"))?;
                let parent_observation =
                    observe_path(parent)?.ok_or_else(|| error("parent_missing"))?;
                if !parent_observation.identity.is_directory
                    || parent_observation.identity.is_reparse
                {
                    return Err(error("reparse_path"));
                }
                let leaf = path
                    .file_name()
                    .and_then(OsStr::to_str)
                    .ok_or_else(|| error("invalid_path"))?;
                (
                    format!("{}\\{}", parent_observation.final_path, leaf),
                    false,
                )
            };
            if is_reparse {
                return Err(error("reparse_path"));
            }
            if !is_within_root(&final_path, &root.final_path) {
                return Err(error("approved_root_violation"));
            }
            if crate::native::is_protected_final_path(&final_path) {
                return Err(error("protected_path"));
            }
        }
        Ok(())
    }

    fn require_existing(
        &self,
        path: &Path,
        expected: Option<&MutationPathIdentity>,
        missing_code: &'static str,
    ) -> Result<PathObservation, WindowsMutationError> {
        let observation = observe_path(path)?.ok_or_else(|| error(missing_code))?;
        if observation.identity.is_directory || observation.identity.is_reparse {
            return Err(error("regular_file_required"));
        }
        if let Some(expected) = expected {
            if &observation.identity != expected {
                return Err(error("identity_changed"));
            }
        }
        Ok(observation)
    }

    fn require_absent(&self, path: &Path) -> Result<(), WindowsMutationError> {
        if observe_path(path)?.is_some() {
            return Err(error("destination_conflict"));
        }
        Ok(())
    }

    fn require_parent(&self, path: &Path) -> Result<PathObservation, WindowsMutationError> {
        let parent = path.parent().ok_or_else(|| error("parent_missing"))?;
        let observation = observe_path(parent)?.ok_or_else(|| error("parent_missing"))?;
        if !observation.identity.is_directory || observation.identity.is_reparse {
            return Err(error("reparse_path"));
        }
        Ok(observation)
    }

    fn require_staged(
        &self,
        plan: &MutationPlan,
        destination_parent: &PathObservation,
    ) -> Result<PathObservation, WindowsMutationError> {
        let staged_path = plan
            .staged_artifact_path
            .as_deref()
            .ok_or_else(|| error("staged_artifact_required"))?;
        let staged = self.require_existing(staged_path, None, "staged_artifact_missing")?;
        let staged_parent = self.require_parent(staged_path)?;
        if staged.identity.volume_serial != destination_parent.identity.volume_serial
            || staged_parent.identity.volume_serial != destination_parent.identity.volume_serial
        {
            return Err(error("cross_volume"));
        }
        Ok(staged)
    }

    fn finish_staged(&self, plan: &MutationPlan) {
        if let Some(staged) = plan.staged_artifact_path.as_deref() {
            let _ = fs::remove_file(staged);
        }
    }
}

impl MutationPlatform for WindowsMutationAdapter {
    type Error = WindowsMutationError;

    fn create(&self, plan: &MutationPlan) -> Result<(), Self::Error> {
        if plan.action != FilesystemMutationAction::Create {
            return Err(error("action_mismatch"));
        }
        self.validate_scope(plan)?;
        let destination = plan
            .destination_path
            .as_deref()
            .ok_or_else(|| error("destination_required"))?;
        let destination_parent_observation = self.require_parent(destination)?;
        self.require_absent(destination)?;
        let staged = self.require_staged(plan, &destination_parent_observation)?;
        let destination_parent = destination
            .parent()
            .ok_or_else(|| error("parent_missing"))?;
        let destination_name = destination
            .file_name()
            .ok_or_else(|| error("invalid_path"))?;
        rename_handle_pinned(
            plan.staged_artifact_path.as_deref().unwrap(),
            destination_parent,
            destination_name,
            Some(&staged.identity),
            Some(&destination_parent_observation.identity),
            None,
            false,
        )?;
        self.finish_staged(plan);
        Ok(())
    }

    fn replace(&self, plan: &MutationPlan) -> Result<(), Self::Error> {
        if plan.action != FilesystemMutationAction::Replace {
            return Err(error("action_mismatch"));
        }
        self.validate_scope(plan)?;
        let destination = plan
            .destination_path
            .as_deref()
            .ok_or_else(|| error("destination_required"))?;
        let destination_parent_observation = self.require_parent(destination)?;
        let approved = plan
            .expected_destination
            .as_ref()
            .ok_or_else(|| error("destination_identity_required"))?;
        let existing = self.require_existing(destination, Some(approved), "destination_missing")?;
        if existing.identity.readonly {
            return Err(error("readonly_denied"));
        }
        let staged = self.require_staged(plan, &destination_parent_observation)?;
        let destination_parent = destination
            .parent()
            .ok_or_else(|| error("parent_missing"))?;
        let destination_name = destination
            .file_name()
            .ok_or_else(|| error("invalid_path"))?;
        rename_handle_pinned(
            plan.staged_artifact_path.as_deref().unwrap(),
            destination_parent,
            destination_name,
            Some(&staged.identity),
            Some(&destination_parent_observation.identity),
            Some(approved),
            true,
        )?;
        self.finish_staged(plan);
        Ok(())
    }

    fn move_same_volume(&self, plan: &MutationPlan) -> Result<(), Self::Error> {
        if plan.action != FilesystemMutationAction::Move {
            return Err(error("action_mismatch"));
        }
        self.validate_scope(plan)?;
        let source = plan
            .source_path
            .as_deref()
            .ok_or_else(|| error("source_required"))?;
        let destination = plan
            .destination_path
            .as_deref()
            .ok_or_else(|| error("destination_required"))?;
        let source_observation =
            self.require_existing(source, plan.expected_source.as_ref(), "source_missing")?;
        let destination_parent_observation = self.require_parent(destination)?;
        self.require_absent(destination)?;
        if source_observation.identity.volume_serial
            != destination_parent_observation.identity.volume_serial
        {
            return Err(error("cross_volume"));
        }
        let destination_parent = destination
            .parent()
            .ok_or_else(|| error("parent_missing"))?;
        let destination_name = destination
            .file_name()
            .ok_or_else(|| error("invalid_path"))?;
        rename_handle_pinned(
            source,
            destination_parent,
            destination_name,
            Some(&source_observation.identity),
            Some(&destination_parent_observation.identity),
            None,
            false,
        )?;
        Ok(())
    }

    fn quarantine_delete(&self, plan: &MutationPlan) -> Result<(), Self::Error> {
        if plan.action != FilesystemMutationAction::Delete {
            return Err(error("action_mismatch"));
        }
        self.validate_scope(plan)?;
        let source = plan
            .source_path
            .as_deref()
            .ok_or_else(|| error("source_required"))?;
        let quarantine = plan
            .quarantine_path
            .as_deref()
            .ok_or_else(|| error("quarantine_path_required"))?;
        let source_observation =
            self.require_existing(source, plan.expected_source.as_ref(), "source_missing")?;
        let quarantine_parent_observation = self.require_parent(quarantine)?;
        self.require_absent(quarantine)?;
        if source_observation.identity.volume_serial
            != quarantine_parent_observation.identity.volume_serial
        {
            return Err(error("cross_volume"));
        }
        let quarantine_parent = quarantine.parent().ok_or_else(|| error("parent_missing"))?;
        let quarantine_name = quarantine
            .file_name()
            .ok_or_else(|| error("invalid_path"))?;
        rename_handle_pinned(
            source,
            quarantine_parent,
            quarantine_name,
            Some(&source_observation.identity),
            Some(&quarantine_parent_observation.identity),
            None,
            false,
        )?;
        Ok(())
    }
}

pub fn rename_handle_pinned(
    source_path: &Path,
    destination_parent: &Path,
    destination_name: &OsStr,
    expected_source: Option<&MutationPathIdentity>,
    expected_parent: Option<&MutationPathIdentity>,
    expected_destination: Option<&MutationPathIdentity>,
    replace: bool,
) -> Result<(), WindowsMutationError> {
    use std::mem::size_of;
    use std::os::windows::ffi::OsStrExt;

    validate_path(source_path)?;
    validate_path(destination_parent)?;

    validate_destination_name(destination_name)?;

    let source_handle = open_handle_with_access(
        source_path,
        DELETE | FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
    )?;
    let source_observation = observe_handle(&source_handle)?;
    if source_observation.identity.is_directory || source_observation.identity.is_reparse {
        return Err(error("regular_file_required"));
    }
    if let Some(expected_source) = expected_source {
        if &source_observation.identity != expected_source {
            return Err(error("identity_changed"));
        }
    }

    let parent_handle = open_handle_with_access(
        destination_parent,
        FILE_LIST_DIRECTORY | FILE_ADD_FILE | FILE_DELETE_CHILD | FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
    )?;
    let parent_observation = observe_handle(&parent_handle)?;
    if !parent_observation.identity.is_directory || parent_observation.identity.is_reparse {
        return Err(error("reparse_path"));
    }
    if let Some(expected_parent) = expected_parent {
        if &parent_observation.identity != expected_parent {
            return Err(error("identity_changed"));
        }
    }
    if source_observation.identity.volume_serial != parent_observation.identity.volume_serial {
        return Err(error("cross_volume"));
    }

    let destination_path = destination_parent.join(destination_name);
    validate_path(&destination_path)?;
    let rename_name_wide = destination_path
        .as_os_str()
        .encode_wide()
        .collect::<Vec<_>>();
    validate_rename_destination(&destination_path, expected_destination, replace)?;

    let file_name_size = rename_name_wide
        .len()
        .checked_mul(size_of::<u16>())
        .ok_or_else(|| error("invalid_destination_name"))?;
    let buffer_size = size_of::<FILE_RENAME_INFO>()
        .checked_add(file_name_size)
        .ok_or_else(|| error("invalid_destination_name"))?;
    let mut buffer = vec![0_u8; buffer_size];
    let rename_info = buffer.as_mut_ptr() as *mut FILE_RENAME_INFO;
    unsafe {
        (*rename_info).Anonymous.ReplaceIfExists = replace;
        (*rename_info).RootDirectory = null_mut();
        (*rename_info).FileNameLength = file_name_size as u32;
        std::ptr::copy_nonoverlapping(
            rename_name_wide.as_ptr(),
            (*rename_info).FileName.as_mut_ptr(),
            rename_name_wide.len(),
        );
        if SetFileInformationByHandle(
            source_handle.0,
            FileRenameInfo,
            rename_info as *const _,
            buffer_size as u32,
        ) == 0
        {
            let win32_code = GetLastError();
            if win32_code == ERROR_ALREADY_EXISTS || win32_code == ERROR_FILE_EXISTS {
                return Err(WindowsMutationError {
                    code: "destination_conflict",
                    win32_code,
                });
            }
            return Err(WindowsMutationError {
                code: "handle_relative_rename_failed",
                win32_code,
            });
        }
    }

    Ok(())
}

fn validate_destination_name(destination_name: &OsStr) -> Result<(), WindowsMutationError> {
    use std::os::windows::ffi::OsStrExt;

    let destination_name_text = destination_name
        .to_str()
        .ok_or_else(|| error("invalid_destination_name"))?;
    if destination_name_text.is_empty()
        || destination_name_text == "."
        || destination_name_text == ".."
        || destination_name_text
            .chars()
            .any(|character| character.is_control() || matches!(character, '/' | '\\' | ':'))
    {
        return Err(error("invalid_destination_name"));
    }
    let units = destination_name.encode_wide().count();
    if units == 0 || units > (u32::MAX as usize / size_of::<u16>()) {
        return Err(error("invalid_destination_name"));
    }

    Ok(())
}

// Release the inspection handle before SetFileInformationByHandle. The caller
// keeps the source and parent handles open throughout the rename.
fn validate_rename_destination(
    destination_path: &Path,
    expected_destination: Option<&MutationPathIdentity>,
    replace: bool,
) -> Result<(), WindowsMutationError> {
    if let Some(expected_destination) = expected_destination {
        let destination_handle = open_handle_with_access(
            destination_path,
            FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
        )
        .map_err(|open_error| {
            if open_error.win32_code == ERROR_FILE_NOT_FOUND
                || open_error.win32_code == ERROR_PATH_NOT_FOUND
            {
                error("destination_missing")
            } else {
                open_error
            }
        })?;
        let destination_observation = observe_handle(&destination_handle)?;
        if destination_observation.identity.is_directory
            || destination_observation.identity.is_reparse
        {
            return Err(error("regular_file_required"));
        }
        if &destination_observation.identity != expected_destination {
            return Err(error("identity_changed"));
        }
        if destination_observation.identity.readonly {
            return Err(error("readonly_denied"));
        }
    } else {
        if replace {
            return Err(error("destination_missing"));
        }
        if observe_path(destination_path)?.is_some() {
            return Err(error("destination_conflict"));
        }
    }

    Ok(())
}

fn observe_path(path: &Path) -> Result<Option<PathObservation>, WindowsMutationError> {
    validate_path(path)?;
    let handle = match open_handle(path) {
        Ok(handle) => handle,
        Err(error)
            if error.win32_code == ERROR_FILE_NOT_FOUND
                || error.win32_code == ERROR_PATH_NOT_FOUND =>
        {
            return Ok(None);
        }
        Err(error) => return Err(error),
    };
    Ok(Some(observe_handle(&handle)?))
}

fn open_handle(path: &Path) -> Result<FileHandle, WindowsMutationError> {
    open_handle_with_access(
        path,
        FILE_READ_ATTRIBUTES | FILE_GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
    )
}

fn open_handle_with_access(
    path: &Path,
    desired_access: u32,
    share_mode: u32,
) -> Result<FileHandle, WindowsMutationError> {
    use std::os::windows::ffi::OsStrExt;
    let wide = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect::<Vec<_>>();
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            desired_access,
            share_mode,
            null_mut(),
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            null_mut(),
        )
    };
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        return Err(last_error("CreateFileW"));
    }
    Ok(FileHandle(handle))
}

fn observe_handle(handle: &FileHandle) -> Result<PathObservation, WindowsMutationError> {
    let mut information = BY_HANDLE_FILE_INFORMATION::default();
    if unsafe { GetFileInformationByHandle(handle.0, &mut information) } == 0 {
        return Err(last_error("GetFileInformationByHandle"));
    }
    let final_path = final_path_from_handle(handle.0)?;
    let attributes = information.dwFileAttributes;
    Ok(PathObservation {
        identity: MutationPathIdentity {
            volume_serial: information.dwVolumeSerialNumber,
            file_index: (u64::from(information.nFileIndexHigh) << 32)
                | u64::from(information.nFileIndexLow),
            byte_length: (u64::from(information.nFileSizeHigh) << 32)
                | u64::from(information.nFileSizeLow),
            is_directory: attributes & FILE_ATTRIBUTE_DIRECTORY != 0,
            is_reparse: attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0,
            readonly: attributes & FILE_ATTRIBUTE_READONLY != 0,
        },
        final_path,
    })
}

fn final_path_from_handle(handle: HANDLE) -> Result<String, WindowsMutationError> {
    let mut capacity = 512_u32;
    loop {
        let mut buffer = vec![0_u16; capacity as usize];
        let length = unsafe {
            GetFinalPathNameByHandleW(handle, buffer.as_mut_ptr(), capacity, VOLUME_NAME_DOS)
        };
        if length == 0 {
            return Err(last_error("GetFinalPathNameByHandleW"));
        }
        if length < capacity {
            buffer.truncate(length as usize);
            return Ok(normalize_path(String::from_utf16_lossy(&buffer)));
        }
        capacity = length
            .checked_add(1)
            .ok_or_else(|| error("path_too_long"))?;
        if capacity > MAX_PATH_BYTES as u32 {
            return Err(error("path_too_long"));
        }
    }
}

fn validate_path(path: &Path) -> Result<(), WindowsMutationError> {
    let text = path.to_string_lossy();
    if !path.is_absolute()
        || text.len() > MAX_PATH_BYTES
        || text.chars().any(char::is_control)
        || text.starts_with(r"\\")
        || text.starts_with(r"\\.\\")
    {
        return Err(error("invalid_path"));
    }
    Ok(())
}

fn normalize_path(value: String) -> String {
    let mut normalized = value.replace('/', "\\").to_ascii_lowercase();
    while normalized.len() > 3 && normalized.ends_with('\\') {
        normalized.pop();
    }
    normalized
}

fn is_within_root(target: &str, root: &str) -> bool {
    target == root
        || (target.starts_with(root)
            && target
                .as_bytes()
                .get(root.len())
                .is_some_and(|separator| *separator == b'\\'))
}

fn error(code: &'static str) -> WindowsMutationError {
    WindowsMutationError {
        code,
        win32_code: 0,
    }
}

fn last_error(code: &'static str) -> WindowsMutationError {
    WindowsMutationError {
        code,
        win32_code: unsafe { GetLastError() },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsStr;
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir(label: &str) -> PathBuf {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!(
            "aegisos-mutation-{label}-{}-{nonce}",
            std::process::id()
        ))
    }

    fn write_file(root: &Path, name: &str, contents: &[u8]) -> PathBuf {
        let path = root.join(name);
        fs::write(&path, contents).unwrap();
        path
    }

    fn identity(adapter: &WindowsMutationAdapter, path: &Path) -> MutationPathIdentity {
        adapter.inspect_path(path).unwrap().unwrap()
    }

    fn create_plan(
        root: &Path,
        destination: &Path,
        staged: &Path,
        expected_destination: Option<MutationPathIdentity>,
    ) -> MutationPlan {
        MutationPlan {
            action: FilesystemMutationAction::Create,
            approved_root: root.to_owned(),
            source_path: None,
            destination_path: Some(destination.to_owned()),
            expected_source: None,
            expected_destination,
            staged_artifact_path: Some(staged.to_owned()),
            quarantine_path: None,
        }
    }

    #[test]
    fn rename_destination_requires_one_valid_component() {
        for name in ["", ".", "..", "a/b", "a\\b", "file:stream", "a\nb"] {
            let err = validate_destination_name(OsStr::new(name)).unwrap_err();
            assert_eq!(err.code, "invalid_destination_name");
        }
        validate_destination_name(OsStr::new("report 01.txt")).unwrap();
    }

    #[test]
    fn handle_relative_rename_rejects_collision_without_overwrite() {
        let root = temp_dir("handle-collision");
        fs::create_dir_all(&root).unwrap();
        let source = write_file(&root, "source.payload", b"new bytes");
        let destination = write_file(&root, "destination.txt", b"existing");
        let source_identity = identity(&WindowsMutationAdapter::new(), &source);
        let parent_identity = identity(&WindowsMutationAdapter::new(), &root);

        let error = rename_handle_pinned(
            &source,
            &root,
            OsStr::new("destination.txt"),
            Some(&source_identity),
            Some(&parent_identity),
            None,
            false,
        )
        .unwrap_err();

        assert_eq!(error.code, "destination_conflict");
        assert_eq!(fs::read(&source).unwrap(), b"new bytes");
        assert_eq!(fs::read(&destination).unwrap(), b"existing");
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn handle_relative_rename_rejects_replaced_parent_identity() {
        let root = temp_dir("handle-parent");
        fs::create_dir_all(&root).unwrap();
        let parent = root.join("parent");
        fs::create_dir_all(&parent).unwrap();
        let source = write_file(&root, "source.payload", b"new bytes");
        let parent_identity = identity(&WindowsMutationAdapter::new(), &parent);
        fs::rename(&parent, root.join("moved-parent")).unwrap();
        fs::create_dir_all(&parent).unwrap();

        let source_identity = identity(&WindowsMutationAdapter::new(), &source);
        let error = rename_handle_pinned(
            &source,
            &parent,
            OsStr::new("destination.txt"),
            Some(&source_identity),
            Some(&parent_identity),
            None,
            false,
        )
        .unwrap_err();

        assert_eq!(error.code, "identity_changed");
        assert!(source.exists());
        assert!(!parent.join("destination.txt").exists());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn create_commits_staged_regular_file_only_when_destination_is_absent() {
        let root = temp_dir("create");
        fs::create_dir_all(&root).unwrap();
        let staged = write_file(&root, "staged.payload", b"new bytes");
        let destination = root.join("created.txt");
        let adapter = WindowsMutationAdapter::new();

        adapter
            .create(&create_plan(&root, &destination, &staged, None))
            .unwrap();
        assert_eq!(fs::read(&destination).unwrap(), b"new bytes");
        assert!(!staged.exists());

        let conflicting_stage = write_file(&root, "conflicting.payload", b"must not overwrite");
        fs::write(&destination, b"existing").unwrap();
        let error = adapter
            .create(&create_plan(&root, &destination, &conflicting_stage, None))
            .unwrap_err();
        assert_eq!(error.code, "destination_conflict");
        assert_eq!(fs::read(&destination).unwrap(), b"existing");
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn replace_requires_matching_destination_identity_and_consumes_staged_file() {
        let root = temp_dir("replace");
        fs::create_dir_all(&root).unwrap();
        let destination = write_file(&root, "replace.txt", b"old");
        let staged = write_file(&root, "replacement.payload", b"new");
        let adapter = WindowsMutationAdapter::new();
        let expected = identity(&adapter, &destination);

        let plan = MutationPlan {
            action: FilesystemMutationAction::Replace,
            approved_root: root.clone(),
            source_path: None,
            destination_path: Some(destination.clone()),
            expected_source: None,
            expected_destination: Some(expected),
            staged_artifact_path: Some(staged.clone()),
            quarantine_path: None,
        };
        let unbound = MutationPlan {
            expected_destination: None,
            ..plan.clone()
        };
        assert_eq!(
            adapter.replace(&unbound).unwrap_err().code,
            "destination_identity_required"
        );
        assert_eq!(fs::read(&destination).unwrap(), b"old");
        assert_eq!(fs::read(&staged).unwrap(), b"new");

        adapter.replace(&plan).unwrap();
        assert_eq!(fs::read(&destination).unwrap(), b"new");
        assert!(!staged.exists());

        fs::write(&destination, b"changed after preview").unwrap();
        let staged_again = write_file(&root, "replacement-again.payload", b"must not commit");
        let conflict = MutationPlan {
            staged_artifact_path: Some(staged_again.clone()),
            expected_destination: Some(identity(&adapter, &destination)),
            ..plan
        };
        fs::write(&destination, b"changed again").unwrap();
        assert_eq!(
            adapter.replace(&conflict).unwrap_err().code,
            "identity_changed"
        );
        assert_eq!(fs::read(&destination).unwrap(), b"changed again");
        assert_eq!(fs::read(&staged_again).unwrap(), b"must not commit");
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn replace_preserves_readonly_destination_and_staging() {
        let root = temp_dir("replace-readonly");
        fs::create_dir_all(&root).unwrap();
        let destination = write_file(&root, "original.txt", b"original");
        let staged = write_file(&root, "new.payload", b"replacement");
        let original = fs::metadata(&destination).unwrap().permissions();
        let mut readonly = original.clone();
        readonly.set_readonly(true);
        fs::set_permissions(&destination, readonly).unwrap();
        let adapter = WindowsMutationAdapter::new();
        let plan = MutationPlan {
            action: FilesystemMutationAction::Replace,
            approved_root: root.clone(),
            source_path: None,
            destination_path: Some(destination.clone()),
            expected_source: None,
            expected_destination: Some(identity(&adapter, &destination)),
            staged_artifact_path: Some(staged.clone()),
            quarantine_path: None,
        };
        let result = adapter.replace(&plan);
        fs::set_permissions(&destination, original).unwrap();
        assert_eq!(result.unwrap_err().code, "readonly_denied");
        assert_eq!(fs::read(destination).unwrap(), b"original");
        assert_eq!(fs::read(staged).unwrap(), b"replacement");
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn move_requires_same_volume_regular_source_and_absent_destination() {
        let root = temp_dir("move");
        fs::create_dir_all(&root).unwrap();
        let source = write_file(&root, "source.txt", b"move me");
        let destination = root.join("destination.txt");
        let adapter = WindowsMutationAdapter::new();
        let plan = MutationPlan {
            action: FilesystemMutationAction::Move,
            approved_root: root.clone(),
            source_path: Some(source.clone()),
            destination_path: Some(destination.clone()),
            expected_source: Some(identity(&adapter, &source)),
            expected_destination: None,
            staged_artifact_path: None,
            quarantine_path: None,
        };

        adapter.move_same_volume(&plan).unwrap();
        assert!(!source.exists());
        assert_eq!(fs::read(&destination).unwrap(), b"move me");
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn delete_quarantines_without_permanent_removal_and_rejects_tampering() {
        let root = temp_dir("delete");
        fs::create_dir_all(&root).unwrap();
        let source = write_file(&root, "delete.txt", b"recover me");
        let quarantine_dir = root.join(".quarantine");
        fs::create_dir_all(&quarantine_dir).unwrap();
        let quarantine_path = quarantine_dir.join("operation.payload");
        let adapter = WindowsMutationAdapter::new();
        let plan = MutationPlan {
            action: FilesystemMutationAction::Delete,
            approved_root: root.clone(),
            source_path: Some(source.clone()),
            destination_path: None,
            expected_source: Some(identity(&adapter, &source)),
            expected_destination: None,
            staged_artifact_path: None,
            quarantine_path: Some(quarantine_path.clone()),
        };

        adapter.quarantine_delete(&plan).unwrap();
        assert!(!source.exists());
        assert_eq!(fs::read(&quarantine_path).unwrap(), b"recover me");

        let changed = write_file(&root, "changed.txt", b"changed");
        let tampered_plan = MutationPlan {
            source_path: Some(changed.clone()),
            expected_source: Some(identity(&adapter, &changed)),
            quarantine_path: Some(quarantine_dir.join("changed.payload")),
            ..plan
        };
        fs::write(&changed, b"changed after preview").unwrap();
        assert_eq!(
            adapter.quarantine_delete(&tampered_plan).unwrap_err().code,
            "identity_changed"
        );
        assert!(changed.exists());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn adapter_rejects_paths_outside_approved_root() {
        let root = temp_dir("boundary");
        let outside = temp_dir("outside");
        fs::create_dir_all(&root).unwrap();
        fs::create_dir_all(&outside).unwrap();
        let staged = write_file(&outside, "staged.payload", b"outside");
        let destination = root.join("destination.txt");
        let adapter = WindowsMutationAdapter::new();

        let error = adapter
            .create(&create_plan(&outside, &destination, &staged, None))
            .unwrap_err();
        assert_eq!(error.code, "approved_root_violation");
        fs::remove_dir_all(root).unwrap();
        fs::remove_dir_all(outside).unwrap();
    }
}
