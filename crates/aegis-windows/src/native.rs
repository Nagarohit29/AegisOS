use serde::Serialize;
use std::mem::size_of;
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
