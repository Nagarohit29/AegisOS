//! Destructive pressure is confined to a newly formatted, small CI virtual disk.
//! No caller-provided path is opened or recursively removed.
#![cfg(windows)]

use aegis_audit::AuditStore;
use aegis_core::{AuditEvent, AuditPhase, Capability, PolicyDecision};
use std::env;
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use windows_sys::Win32::Foundation::{ERROR_DISK_FULL, ERROR_HANDLE_DISK_FULL};
use windows_sys::Win32::Storage::FileSystem::GetVolumeInformationW;

const MIB: u64 = 1024 * 1024;
const KEY: [u8; 32] = [0x5d; 32];
const SEGMENT: u64 = 4;

fn volume_name(drive: &str, label: &str) -> Option<PathBuf> {
    if drive.len() != 1
        || !matches!(drive.as_bytes()[0], b'D'..=b'Z')
        || label.len() != 30
        || !label.starts_with("AEGIS-")
        || !label[6..].bytes().all(|b| b.is_ascii_hexdigit())
    {
        return None;
    }
    Some(PathBuf::from(format!("{drive}:\\")))
}

fn checked_volume() -> PathBuf {
    assert_eq!(env::var("GITHUB_ACTIONS").as_deref(), Ok("true"));
    assert_eq!(
        env::var("RUNNER_ENVIRONMENT").as_deref(),
        Ok("github-hosted")
    );
    let drive = env::var("AEGIS_TEST_VOLUME").unwrap();
    let label = env::var("AEGIS_TEST_LABEL").unwrap();
    let path = volume_name(&drive, &label).expect("expected a disposable test volume");
    assert!(
        !env::var("SystemDrive")
            .unwrap()
            .eq_ignore_ascii_case(&format!("{drive}:"))
    );
    let name: Vec<u16> = path
        .to_str()
        .unwrap()
        .encode_utf16()
        .chain(Some(0))
        .collect();
    let mut actual = [0_u16; 64];
    let mut filesystem = [0_u16; 32];
    // SAFETY: terminated drive root, valid output buffers with sizes in WCHARs.
    let ok = unsafe {
        GetVolumeInformationW(
            name.as_ptr(),
            actual.as_mut_ptr(),
            actual.len() as u32,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            filesystem.as_mut_ptr(),
            filesystem.len() as u32,
        )
    };
    assert_ne!(ok, 0, "{}", io::Error::last_os_error());
    assert_eq!(
        String::from_utf16_lossy(&actual).trim_end_matches('\0'),
        label
    );
    assert_eq!(
        String::from_utf16_lossy(&filesystem).trim_end_matches('\0'),
        "NTFS"
    );
    let total = fs2::total_space(&path).unwrap();
    assert!((32 * MIB..=64 * MIB).contains(&total));
    assert!(fs2::available_space(&path).unwrap() >= 12 * MIB);
    let child = path.join(label);
    // Refuse any pre-existing object, including a directory junction.
    fs::create_dir(&child).unwrap();
    child
}

fn disk_full(error: &io::Error) -> bool {
    matches!(
        error.raw_os_error().map(|code| code as u32),
        Some(ERROR_DISK_FULL | ERROR_HANDLE_DISK_FULL)
    )
}

#[test]
fn rejects_paths_unmarked_volumes_and_unrelated_io_errors() {
    let label = "AEGIS-0123456789abcdef01234567";
    assert!(volume_name("V", label).is_some());
    for bad in [
        "",
        "C",
        "C:\\",
        "D:\\files",
        "..",
        "V:",
        r"\\server\share",
        "ZZ",
    ] {
        assert!(volume_name(bad, label).is_none());
    }
    assert!(volume_name("V", "data").is_none());
    assert!(volume_name("V", "AEGIS-0123456789abcdef0123456/").is_none());
    for code in [5, 32, 38, 1117] {
        assert!(!disk_full(&io::Error::from_raw_os_error(code)));
    }
    assert!(!disk_full(&io::Error::other("generic IO failure")));
    for code in [39, 112] {
        assert!(disk_full(&io::Error::from_raw_os_error(code)));
    }
}

fn event(index: u64) -> AuditEvent {
    AuditEvent {
        timestamp_unix_ms: 1_700_000_000_000_u128 + u128::from(index),
        request_id: format!("disk-full-{index}"),
        agent_id: "disk-full-test-agent".into(),
        capability: Capability::SystemInfoRead,
        phase: AuditPhase::Authorization,
        decision: PolicyDecision::Allow,
        outcome: Some("x".repeat(60_000)),
    }
}

fn verify_events(directory: &Path, store: &AuditStore, expected: &[u64]) {
    let mut seen = 0;
    for id in 1..=store.active_segment() {
        let bytes = fs::read_to_string(directory.join(format!("segment-{id:020}.jsonl"))).unwrap();
        for line in bytes.lines() {
            let entry: serde_json::Value = serde_json::from_str(line).unwrap();
            assert_eq!(entry["sequence"], seen as u64 + 1);
            assert_eq!(
                entry["event"],
                serde_json::to_value(event(expected[seen])).unwrap()
            );
            seen += 1;
        }
    }
    assert_eq!(seen, expected.len());
    assert_eq!(store.sequence(), seen as u64);
}

#[test]
#[ignore = "only scripts/test_storage_recovery.ps1 on a disposable hosted Windows VM"]
fn recovers_after_real_volume_write_failure() {
    let root = checked_volume();
    let directory = root.join("audit");
    // Keep a handle to the reserve. Release it by handle even after a failed append.
    let mut reserve = File::create_new(root.join("reserve.bin")).unwrap();
    let block = vec![0x35; MIB as usize];
    for _ in 0..4 {
        reserve.write_all(&block).unwrap();
    }
    reserve.sync_all().unwrap();
    let mut ballast = File::create_new(root.join("ballast.bin")).unwrap();
    for _ in 0..64 {
        if fs2::available_space(&root).unwrap() <= 5 * MIB {
            break;
        }
        ballast.write_all(&block).unwrap();
    }
    ballast.sync_all().unwrap();
    assert!(fs2::available_space(&root).unwrap() <= 5 * MIB);
    let open = || AuditStore::open_with_segment_limit(&directory, KEY, SEGMENT).unwrap();
    let mut store = open();
    let mut acknowledged = 0;
    let failure = loop {
        assert!(
            acknowledged < 128,
            "bounded volume pressure failed to exhaust disk"
        );
        if let Err(e) = store.append(&event(acknowledged)) {
            break e;
        }
        acknowledged += 1;
    };
    assert!(
        disk_full(&failure),
        "unexpected storage failure: {failure:?}"
    );
    assert!(acknowledged > SEGMENT);
    drop(store);
    reserve.set_len(0).unwrap();
    reserve.sync_all().unwrap();
    drop(reserve);

    // Reopen authenticates every segment. A fully flushed pending event may have
    // committed despite the failed acknowledgement. Never replay that attempt.
    let recovered = open();
    let n = recovered.sequence();
    assert!(n == acknowledged || n == acknowledged + 1);
    let mut expected: Vec<_> = (0..n).collect();
    verify_events(&directory, &recovered, &expected);
    let head = recovered.head_mac().to_owned();
    drop(recovered);
    let mut again = open();
    assert_eq!(again.head_mac(), head);
    verify_events(&directory, &again, &expected);
    let fresh = acknowledged + 1;
    again.append(&event(fresh)).unwrap();
    expected.push(fresh);
    drop(again);
    verify_events(&directory, &open(), &expected);
    println!(
        "storage_recovery=passed os_error={} acknowledged={acknowledged} recovered={n} final={}",
        failure.raw_os_error().unwrap(),
        expected.len()
    );
}
