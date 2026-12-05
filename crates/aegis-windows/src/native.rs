use serde::Serialize;
use std::mem::size_of;
use std::path::{Path, PathBuf};
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_NO_MORE_FILES, GetLastError, HANDLE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::SystemInformation::{
    GetNativeSystemInfo, GetTickCount64, GlobalMemoryStatusEx, MEMORYSTATUSEX, SYSTEM_INFO,
};

const MAX_PROCESS_ENTRIES: usize = 4096;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowsAdapterError {
    pub operation: &'static str,
    pub win32_code: u32,
}

impl std::fmt::Display for WindowsAdapterError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} failed with Win32 error {}",
            self.operation, self.win32_code
        )
    }
}

impl std::error::Error for WindowsAdapterError {}

fn last_error(operation: &'static str) -> WindowsAdapterError {
    // GetLastError is thread-local; capture it immediately after the failing API.
    WindowsAdapterError {
        operation,
        win32_code: unsafe { GetLastError() },
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FileMetadataSnapshot {
    pub size_bytes: u64,
    pub is_directory: bool,
    pub readonly: bool,
}

struct FileHandle(HANDLE);

impl Drop for FileHandle {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            unsafe { CloseHandle(self.0) };
        }
    }
}

fn open_metadata_handle(path: &Path) -> Result<FileHandle, WindowsAdapterError> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_FLAG_BACKUP_SEMANTICS, FILE_GENERIC_READ,
        FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
    };

    let wide = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect::<Vec<_>>();
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            FILE_GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_BACKUP_SEMANTICS,
            std::ptr::null_mut(),
        )
    };
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        return Err(last_error("CreateFileW"));
    }
    Ok(FileHandle(handle))
}

fn final_path_from_handle(handle: HANDLE) -> Result<String, WindowsAdapterError> {
    use windows_sys::Win32::Storage::FileSystem::{GetFinalPathNameByHandleW, VOLUME_NAME_DOS};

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
            return Ok(String::from_utf16_lossy(&buffer));
        }
        capacity = length.checked_add(1).ok_or(WindowsAdapterError {
            operation: "GetFinalPathNameByHandleW",
            win32_code: 0,
        })?;
        if capacity > 32 * 1024 {
            return Err(WindowsAdapterError {
                operation: "GetFinalPathNameByHandleW",
                win32_code: 0,
            });
        }
    }
}

fn normalize_final_path(path: String) -> String {
    let mut normalized = path.replace('/', "\\").to_ascii_lowercase();
    while normalized.len() > 3 && normalized.ends_with('\\') {
        normalized.pop();
    }
    normalized
}

fn is_within_final_root(target: &str, root: &str) -> bool {
    target == root
        || (target.starts_with(root)
            && target
                .as_bytes()
                .get(root.len())
                .is_some_and(|separator| *separator == b'\\'))
}

pub fn file_metadata(
    path: &Path,
    approved_roots: &[PathBuf],
) -> Result<FileMetadataSnapshot, WindowsAdapterError> {
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_READONLY,
        GetFileInformationByHandle,
    };

    if approved_roots.is_empty() {
        return Err(WindowsAdapterError {
            operation: "no_approved_roots",
            win32_code: 0,
        });
    }

    let target_handle = open_metadata_handle(path)?;
    let target_final_path = normalize_final_path(final_path_from_handle(target_handle.0)?);

    let mut target_info = BY_HANDLE_FILE_INFORMATION::default();
    if unsafe { GetFileInformationByHandle(target_handle.0, &mut target_info) } == 0 {
        return Err(last_error("GetFileInformationByHandle"));
    }

    let mut within_root = false;
    for root in approved_roots {
        let root_handle = open_metadata_handle(root)?;
        let mut root_info = BY_HANDLE_FILE_INFORMATION::default();
        if unsafe { GetFileInformationByHandle(root_handle.0, &mut root_info) } == 0 {
            return Err(last_error("GetFileInformationByHandle"));
        }
        if root_info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY == 0 {
            return Err(WindowsAdapterError {
                operation: "approved_root_not_directory",
                win32_code: 0,
            });
        }
        let root_final_path = normalize_final_path(final_path_from_handle(root_handle.0)?);
        if is_within_final_root(&target_final_path, &root_final_path) {
            within_root = true;
            break;
        }
    }

    if !within_root {
        return Err(WindowsAdapterError {
            operation: "target_outside_approved_root",
            win32_code: 0,
        });
    }

    let size_bytes =
        (u64::from(target_info.nFileSizeHigh) << 32) | u64::from(target_info.nFileSizeLow);
    Ok(FileMetadataSnapshot {
        size_bytes,
        is_directory: target_info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0,
        readonly: target_info.dwFileAttributes & FILE_ATTRIBUTE_READONLY != 0,
    })
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SystemSnapshot {
    pub os_family: &'static str,
    pub architecture: &'static str,
    pub logical_processor_count: u32,
    pub total_physical_memory_bytes: u64,
    pub available_physical_memory_bytes: u64,
    pub memory_load_percent: u32,
    pub uptime_milliseconds: u64,
}

/// Collect a point-in-time snapshot. No polling or background sampling occurs.
pub fn system_snapshot() -> Result<SystemSnapshot, WindowsAdapterError> {
    let mut system_info = SYSTEM_INFO::default();
    unsafe { GetNativeSystemInfo(&mut system_info) };

    let mut memory = MEMORYSTATUSEX {
        dwLength: size_of::<MEMORYSTATUSEX>() as u32,
        ..Default::default()
    };
    if unsafe { GlobalMemoryStatusEx(&mut memory) } == 0 {
        return Err(last_error("GlobalMemoryStatusEx"));
    }

    // SYSTEM_INFO contains an anonymous union; read only the documented
    // processor-architecture field returned by GetNativeSystemInfo.
    let native_architecture = unsafe { system_info.Anonymous.Anonymous.wProcessorArchitecture };
    let architecture = match native_architecture {
        0 => "x86",
        5 => "arm",
        6 => "ia64",
        9 => "x86_64",
        12 => "aarch64",
        _ => "unknown",
    };

    Ok(SystemSnapshot {
        os_family: "windows",
        architecture,
        logical_processor_count: system_info.dwNumberOfProcessors,
        total_physical_memory_bytes: memory.ullTotalPhys,
        available_physical_memory_bytes: memory.ullAvailPhys,
        memory_load_percent: memory.dwMemoryLoad,
        uptime_milliseconds: unsafe { GetTickCount64() },
    })
}

struct SnapshotHandle(HANDLE);

impl Drop for SnapshotHandle {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            // The handle is owned by this wrapper and is closed exactly once.
            unsafe { CloseHandle(self.0) };
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PreviewPathState {
    pub exists: bool,
    pub is_directory: bool,
    pub size_bytes: Option<u64>,
    pub readonly: Option<bool>,
    pub volume_serial: Option<u32>,
    pub file_index: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FilesystemPreviewSnapshot {
    pub action: String,
    pub eligible: bool,
    pub approval_required: String,
    pub protected_os: bool,
    pub source: Option<PreviewPathState>,
    pub destination: Option<PreviewPathState>,
    pub conflict: Option<String>,
}

#[derive(Debug, Clone)]
struct ResolvedPreviewPath {
    final_path: String,
    volume_serial: u32,
    state: PreviewPathState,
}

fn resolved_preview_info(handle: HANDLE) -> Result<(PreviewPathState, u32), WindowsAdapterError> {
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_READONLY,
        GetFileInformationByHandle,
    };

    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    if unsafe { GetFileInformationByHandle(handle, &mut info) } == 0 {
        return Err(last_error("GetFileInformationByHandle"));
    }
    let size_bytes = (u64::from(info.nFileSizeHigh) << 32) | u64::from(info.nFileSizeLow);
    Ok((
        PreviewPathState {
            exists: true,
            is_directory: info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0,
            size_bytes: Some(size_bytes),
            readonly: Some(info.dwFileAttributes & FILE_ATTRIBUTE_READONLY != 0),
            volume_serial: Some(info.dwVolumeSerialNumber),
            file_index: Some(
                (u64::from(info.nFileIndexHigh) << 32) | u64::from(info.nFileIndexLow),
            ),
        },
        info.dwVolumeSerialNumber,
    ))
}

fn resolve_existing_preview_path(
    path: &Path,
) -> Result<Option<ResolvedPreviewPath>, WindowsAdapterError> {
    let handle = match open_metadata_handle(path) {
        Ok(handle) => handle,
        Err(error) if matches!(error.win32_code, 2 | 3) => return Ok(None),
        Err(error) => return Err(error),
    };
    let final_path = normalize_final_path(final_path_from_handle(handle.0)?);
    let (state, volume_serial) = resolved_preview_info(handle.0)?;
    Ok(Some(ResolvedPreviewPath {
        final_path,
        volume_serial,
        state,
    }))
}

fn resolve_preview_path(path: &Path) -> Result<Option<ResolvedPreviewPath>, WindowsAdapterError> {
    if let Some(existing) = resolve_existing_preview_path(path)? {
        return Ok(Some(existing));
    }
    let Some(parent) = path.parent() else {
        return Ok(None);
    };
    let Some(parent_resolved) = resolve_existing_preview_path(parent)? else {
        return Ok(None);
    };
    let Some(name) = path.file_name() else {
        return Ok(None);
    };
    let final_path = normalize_final_path(format!(
        "{}\\\\{}",
        parent_resolved.final_path,
        name.to_string_lossy()
    ));
    Ok(Some(ResolvedPreviewPath {
        final_path,
        volume_serial: parent_resolved.volume_serial,
        state: PreviewPathState {
            exists: false,
            is_directory: false,
            size_bytes: None,
            readonly: None,
            volume_serial: Some(parent_resolved.volume_serial),
            file_index: None,
        },
    }))
}

fn resolved_approved_roots(approved_roots: &[PathBuf]) -> Result<Vec<String>, WindowsAdapterError> {
    if approved_roots.is_empty() {
        return Err(WindowsAdapterError {
            operation: "no_approved_roots",
            win32_code: 0,
        });
    }
    let mut roots = Vec::with_capacity(approved_roots.len());
    for root in approved_roots {
        let Some(resolved) = resolve_existing_preview_path(root)? else {
            return Err(WindowsAdapterError {
                operation: "approved_root_missing",
                win32_code: 0,
            });
        };
        if !resolved.state.is_directory {
            return Err(WindowsAdapterError {
                operation: "approved_root_not_directory",
                win32_code: 0,
            });
        }
        roots.push(resolved.final_path);
    }
    Ok(roots)
}

fn is_remote_or_device_path(path: &Path) -> bool {
    let value = path.to_string_lossy();
    value.starts_with("\\\\")
}

fn protected_roots() -> Vec<String> {
    let mut roots = Vec::new();
    for variable in ["WINDIR", "ProgramFiles", "ProgramFiles(x86)", "ProgramData"] {
        if let Some(value) = std::env::var_os(variable) {
            roots.push(normalize_final_path(value.to_string_lossy().into_owned()));
        }
    }
    if let Some(system_drive) = std::env::var_os("SystemDrive") {
        let drive = system_drive.to_string_lossy();
        for suffix in ["\\Boot", "\\EFI", "\\System Volume Information"] {
            roots.push(normalize_final_path(format!("{drive}{suffix}")));
        }
    }
    roots
}

pub(crate) fn is_protected_final_path(path: &str) -> bool {
    let normalized = normalize_final_path(path.to_owned());
    protected_roots()
        .iter()
        .any(|root| is_within_final_root(&normalized, root))
}

pub fn filesystem_preview(
    action: &str,
    source: Option<&Path>,
    destination: Option<&Path>,
    approved_roots: &[PathBuf],
) -> Result<FilesystemPreviewSnapshot, WindowsAdapterError> {
    if source.is_some_and(is_remote_or_device_path)
        || destination.is_some_and(is_remote_or_device_path)
    {
        return Err(WindowsAdapterError {
            operation: "remote_or_device_path_not_allowed",
            win32_code: 0,
        });
    }

    let root_paths = resolved_approved_roots(approved_roots)?;
    let source_resolved = source.map(resolve_preview_path).transpose()?;
    let destination_resolved = destination.map(resolve_preview_path).transpose()?;
    let source_path = source_resolved.as_ref().and_then(|item| item.as_ref());
    let destination_path = destination_resolved.as_ref().and_then(|item| item.as_ref());
    let source_in_scope = source.is_none()
        || source_path.is_some_and(|item| {
            root_paths
                .iter()
                .any(|root| is_within_final_root(&item.final_path, root))
        });
    let destination_in_scope = destination.is_none()
        || destination_path.is_some_and(|item| {
            root_paths
                .iter()
                .any(|root| is_within_final_root(&item.final_path, root))
        });
    let protected_os = source_path.is_some_and(|item| is_protected_final_path(&item.final_path))
        || destination_path.is_some_and(|item| is_protected_final_path(&item.final_path));
    let approval_required = if protected_os { "protected_os" } else { "user" };
    let source_state = source_path.map(|item| item.state.clone());
    let destination_state = destination_path.map(|item| item.state.clone());
    let mut conflict = None;

    if !source_in_scope || !destination_in_scope {
        conflict = Some("target_outside_approved_root");
    } else if source.is_some() && source_path.is_none() {
        conflict = Some("source_parent_missing");
    } else if destination.is_some() && destination_path.is_none() {
        conflict = Some("destination_parent_missing");
    } else {
        let source_exists = source_path.is_some_and(|item| item.state.exists);
        let destination_exists = destination_path.is_some_and(|item| item.state.exists);
        match action {
            "create" if destination_exists => conflict = Some("destination_exists"),
            "replace" if !source_exists => conflict = Some("source_missing"),
            "replace" if !destination_exists => conflict = Some("destination_missing"),
            "replace" if destination_path.is_some_and(|item| item.state.is_directory) => {
                conflict = Some("destination_is_directory")
            }
            "move" if !source_exists => conflict = Some("source_missing"),
            "move" if destination_exists => conflict = Some("destination_exists"),
            "move"
                if source_path.is_some_and(|source| {
                    destination_path.is_some_and(|destination| {
                        source.volume_serial != destination.volume_serial
                    })
                }) =>
            {
                conflict = Some("cross_volume_move")
            }
            "delete" if !source_exists => conflict = Some("source_missing"),
            "create" | "replace" | "move" | "delete" => {}
            _ => conflict = Some("unsupported_preview_action"),
        }
    }

    Ok(FilesystemPreviewSnapshot {
        action: action.to_owned(),
        eligible: conflict.is_none(),
        approval_required: approval_required.to_owned(),
        protected_os,
        source: source_state,
        destination: destination_state,
        conflict: conflict.map(str::to_owned),
    })
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProcessEntry {
    pub process_id: u32,
    pub parent_process_id: u32,
    pub thread_count: u32,
    pub executable_name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProcessSnapshot {
    pub processes: Vec<ProcessEntry>,
    pub truncated: bool,
}

/// Enumerate process metadata only. No process handles are opened and no
/// command lines, executable paths, memory contents, or credentials are read.
/// The result is capped to bound memory and response size.
pub fn process_snapshot() -> Result<ProcessSnapshot, WindowsAdapterError> {
    let raw = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if raw.is_null() || raw == INVALID_HANDLE_VALUE {
        return Err(last_error("CreateToolhelp32Snapshot"));
    }
    let handle = SnapshotHandle(raw);

    let mut entry = PROCESSENTRY32W {
        dwSize: size_of::<PROCESSENTRY32W>() as u32,
        ..Default::default()
    };

    if unsafe { Process32FirstW(handle.0, &mut entry) } == 0 {
        return Err(last_error("Process32FirstW"));
    }

    let mut processes = Vec::with_capacity(128);
    let mut truncated = false;

    loop {
        if processes.len() == MAX_PROCESS_ENTRIES {
            truncated = true;
            break;
        }

        let name_end = entry
            .szExeFile
            .iter()
            .position(|unit| *unit == 0)
            .unwrap_or(entry.szExeFile.len());
        let executable_name = String::from_utf16_lossy(&entry.szExeFile[..name_end]);

        processes.push(ProcessEntry {
            process_id: entry.th32ProcessID,
            parent_process_id: entry.th32ParentProcessID,
            thread_count: entry.cntThreads,
            executable_name,
        });

        if unsafe { Process32NextW(handle.0, &mut entry) } == 0 {
            let code = unsafe { GetLastError() };
            if code != ERROR_NO_MORE_FILES {
                return Err(WindowsAdapterError {
                    operation: "Process32NextW",
                    win32_code: code,
                });
            }
            break;
        }
    }

    processes.sort_unstable_by_key(|process| process.process_id);
    // The RAII wrapper closes the snapshot handle on every return path.
    Ok(ProcessSnapshot {
        processes,
        truncated,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir(label: &str) -> PathBuf {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!(
            "aegis-windows-{label}-{}-{nonce}",
            std::process::id()
        ))
    }

    #[test]
    fn file_metadata_enforces_handle_resolved_root_boundary() {
        let root = temp_dir("metadata-root");
        let outside = temp_dir("metadata-outside");
        fs::create_dir_all(&root).unwrap();
        fs::create_dir_all(&outside).unwrap();
        let inside_file = root.join("inside.txt");
        let outside_file = outside.join("outside.txt");
        fs::write(&inside_file, b"hello").unwrap();
        fs::write(&outside_file, b"secret").unwrap();

        let metadata = file_metadata(&inside_file, std::slice::from_ref(&root)).unwrap();
        assert_eq!(metadata.size_bytes, 5);
        assert!(!metadata.is_directory);

        let denied = file_metadata(&outside_file, std::slice::from_ref(&root)).unwrap_err();
        assert_eq!(denied.operation, "target_outside_approved_root");

        let link = root.join("escape.txt");
        if std::os::windows::fs::symlink_file(&outside_file, &link).is_ok() {
            let denied_link = file_metadata(&link, std::slice::from_ref(&root)).unwrap_err();
            assert_eq!(denied_link.operation, "target_outside_approved_root");
        }

        fs::remove_dir_all(root).unwrap();
        fs::remove_dir_all(outside).unwrap();
    }

    #[test]
    fn filesystem_preview_reports_conflicts_without_mutating() {
        let root = temp_dir("preview-root");
        fs::create_dir_all(&root).unwrap();
        let source = root.join("source.txt");
        let existing_destination = root.join("existing.txt");
        let missing_destination = root.join("missing.txt");
        fs::write(&source, b"source").unwrap();
        fs::write(&existing_destination, b"existing").unwrap();

        let create = filesystem_preview(
            "create",
            None,
            Some(&missing_destination),
            std::slice::from_ref(&root),
        )
        .unwrap();
        assert!(create.eligible);
        assert_eq!(create.conflict, None);
        assert_eq!(create.approval_required, "user");
        assert!(!missing_destination.exists());

        let conflicting_create = filesystem_preview(
            "create",
            None,
            Some(&existing_destination),
            std::slice::from_ref(&root),
        )
        .unwrap();
        assert!(!conflicting_create.eligible);
        assert_eq!(
            conflicting_create.conflict.as_deref(),
            Some("destination_exists")
        );
        assert!(existing_destination.exists());

        let missing_source = root.join("missing-source.txt");
        let missing_delete = filesystem_preview(
            "delete",
            Some(&missing_source),
            None,
            std::slice::from_ref(&root),
        )
        .unwrap();
        assert!(!missing_delete.eligible);
        assert_eq!(missing_delete.conflict.as_deref(), Some("source_missing"));

        let outside = temp_dir("preview-outside");
        fs::create_dir_all(&outside).unwrap();
        let outside_file = outside.join("secret.txt");
        fs::write(&outside_file, b"secret").unwrap();
        let link = root.join("escape.txt");
        if std::os::windows::fs::symlink_file(&outside_file, &link).is_ok() {
            let escaped =
                filesystem_preview("delete", Some(&link), None, std::slice::from_ref(&root))
                    .unwrap();
            assert!(!escaped.eligible);
            assert_eq!(
                escaped.conflict.as_deref(),
                Some("target_outside_approved_root")
            );
        }

        fs::remove_dir_all(root).unwrap();
        fs::remove_dir_all(outside).unwrap();
    }

    #[test]
    fn protected_path_classification_is_component_bounded() {
        assert!(is_protected_final_path(r"c:\windows\system32\kernel32.dll"));
        assert!(!is_protected_final_path(r"c:\windows-user\file.txt"));
        assert!(!is_protected_final_path(
            r"c:\windowsx\system32\kernel32.dll"
        ));
        assert!(!is_protected_final_path(r"c:\programdatax\state.db"));
        assert!(!is_protected_final_path(r"c:\program filesx\app.exe"));
    }

    #[test]
    fn system_snapshot_contains_sane_readonly_values() {
        let snapshot = system_snapshot().expect("system information should be readable");
        assert!(snapshot.logical_processor_count >= 1);
        assert!(snapshot.total_physical_memory_bytes > 0);
        assert!(snapshot.available_physical_memory_bytes <= snapshot.total_physical_memory_bytes);
        assert!(snapshot.memory_load_percent <= 100);
    }

    #[test]
    fn process_snapshot_is_bounded_and_contains_test_process() {
        let snapshot = process_snapshot().expect("process metadata should be readable");
        assert!(snapshot.processes.len() <= MAX_PROCESS_ENTRIES);
        assert!(
            snapshot
                .processes
                .iter()
                .any(|p| p.process_id == std::process::id())
        );
    }
}
