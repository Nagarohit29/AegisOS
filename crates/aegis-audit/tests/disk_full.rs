use aegis_audit::AuditStore;
use aegis_core::{AuditEvent, AuditPhase, Capability, PolicyDecision};
use std::env;
use std::fs;
use std::path::PathBuf;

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

#[test]
#[ignore = "requires an explicitly supplied dedicated test volume"]
fn recovers_after_real_volume_write_failure() {
    let root = PathBuf::from(
        env::var("AEGIS_DISK_TEST_ROOT")
            .expect("set AEGIS_DISK_TEST_ROOT to an empty dedicated NTFS test volume"),
    );
    fs::create_dir_all(&root).unwrap();
    let directory = root.join("audit");
    let key = [0x5d; 32];
    let mut store = AuditStore::open_with_segment_limit(&directory, key, 4).unwrap();

    let mut successful_appends = 0_u64;
    let failed = loop {
        match store.append(&event(successful_appends)) {
            Ok(()) => successful_appends += 1,
            Err(error) => break error,
        }
        assert!(
            successful_appends < 100_000,
            "the volume did not fail within the bounded test"
        );
    };
    assert!(
        matches!(
            failed.kind(),
            std::io::ErrorKind::WriteZero
                | std::io::ErrorKind::Other
                | std::io::ErrorKind::UnexpectedEof
                | std::io::ErrorKind::StorageFull
        ),
        "unexpected volume failure: {failed:?}"
    );
    drop(store);

    let reopened = AuditStore::open_with_segment_limit(&directory, key, 4).unwrap();
    assert!(
        reopened.sequence() == successful_appends || reopened.sequence() == successful_appends + 1,
        "reopen sequence {} did not match successful append count {}",
        reopened.sequence(),
        successful_appends
    );
    drop(reopened);
    fs::remove_dir_all(root).unwrap();
}
