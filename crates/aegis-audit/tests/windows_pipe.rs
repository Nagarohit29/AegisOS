#![cfg(windows)]

use aegis_audit::pipe::BrokerAuditClient;
use aegis_core::{AuditEvent, AuditPhase, AuditSink, Capability, PolicyDecision};
use std::os::windows::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const BROKER: &str = env!("CARGO_BIN_EXE_aegis-audit-broker");

fn temp_dir(label: &str) -> PathBuf {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    std::env::temp_dir().join(format!(
        "aegis-broker-ipc-{label}-{}-{nonce}",
        std::process::id()
    ))
}

struct ChildGuard(Child);

impl ChildGuard {
    fn try_wait(&mut self) -> std::io::Result<Option<std::process::ExitStatus>> {
        self.0.try_wait()
    }
    fn stop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        self.stop();
    }
}

struct TempCleanup(PathBuf);

impl Drop for TempCleanup {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn current_user_sid() -> String {
    let output = Command::new("whoami")
        .args(["/user", "/fo", "csv", "/nh"])
        .output()
        .expect("whoami must be available on Windows");
    assert!(output.status.success());
    let line = String::from_utf8(output.stdout).unwrap();
    line.split(',')
        .next_back()
        .unwrap()
        .trim()
        .trim_matches('"')
        .to_owned()
}

fn event(id: String) -> AuditEvent {
    AuditEvent {
        timestamp_unix_ms: 1_700_000_000_000,
        request_id: id,
        agent_id: "ipc-test-agent".into(),
        capability: Capability::SystemInfoRead,
        phase: AuditPhase::Authorization,
        decision: PolicyDecision::Allow,
        outcome: None,
    }
}

struct TestBroker {
    // Drop the process before removing its isolated journal.
    child: ChildGuard,
    pipe_name: String,
    directory: TempCleanup,
}

fn start_broker(label: &str, stderr: Stdio) -> TestBroker {
    let directory = temp_dir(label);
    std::fs::create_dir(&directory).unwrap();
    let cleanup = TempCleanup(directory.clone());
    let sid = current_user_sid();
    let prefix = if aegis_audit::pipe::current_app_container_sid()
        .unwrap()
        .is_some()
    {
        r"\\.\pipe\LOCAL\"
    } else {
        r"\\.\pipe\"
    };
    let pipe_name = format!("{prefix}AegisOS.Audit.Test.{label}.{}", std::process::id());
    let child = Command::new(BROKER)
        .args([
            "--console",
            "--data-dir",
            directory.to_str().unwrap(),
            "--client-sid",
            &sid,
            "--pipe-name",
            &pipe_name,
        ])
        .stdout(Stdio::null())
        .stderr(stderr)
        .spawn()
        .unwrap();
    let mut child = ChildGuard(child);

    let client = BrokerAuditClient::new(pipe_name.clone());
    let mut readiness = Err(std::io::Error::other("broker readiness was not checked"));
    for _ in 0..100 {
        readiness = client.check_available();
        if readiness.is_ok() {
            break;
        }
        if let Some(status) = child.try_wait().unwrap() {
            panic!("broker exited before opening pipe: {status}");
        }
        thread::sleep(Duration::from_millis(50));
    }
    readiness.expect("broker named pipe did not become available");

    TestBroker {
        child,
        pipe_name,
        directory: cleanup,
    }
}

fn open_client(name: &str) -> std::fs::File {
    use aegis_audit::pipe::LOCAL_CLIENT_ACCESS;
    use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_PIPE_BUSY};

    // The readiness probe may still own the single instance.
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        match std::fs::OpenOptions::new()
            .access_mode(LOCAL_CLIENT_ACCESS)
            .open(name)
        {
            Ok(pipe) => break pipe,
            Err(error)
                if matches!(
                    error.raw_os_error().map(|code| code as u32),
                    Some(ERROR_PIPE_BUSY | ERROR_FILE_NOT_FOUND)
                ) && Instant::now() < deadline =>
            {
                thread::sleep(Duration::from_millis(10));
            }
            Err(error) => panic!("could not open test pipe: {error}"),
        }
    }
}

#[test]
fn split_frames_and_lost_acknowledgements_never_replay_an_append() {
    use std::io::{Read, Write};

    let mut broker = start_broker("split", Stdio::inherit());
    // Disconnect before a complete request. The next connection must
    // start with an empty frame, even on the same server handle.
    let mut partial = open_client(&broker.pipe_name);
    partial.write_all(&42_u32.to_le_bytes()).unwrap();
    partial.write_all(b"{").unwrap();
    drop(partial);
    for (i, ack) in [None, Some(0), Some(0xA5)].into_iter().enumerate() {
        let mut stream = open_client(&broker.pipe_name);
        let data = serde_json::to_vec(&serde_json::json!({
            "version": 1,
            "event": event(format!("split-{i}")),
        }))
        .unwrap();
        let prefix = (data.len() as u32).to_le_bytes();
        stream.write_all(&prefix[..1]).unwrap();
        stream.write_all(&prefix[1..]).unwrap();
        for part in data.chunks(11) {
            stream.write_all(part).unwrap();
        }
        let mut size = [0; 4];
        stream.read_exact(&mut size).unwrap();
        let n = u32::from_le_bytes(size) as usize;
        assert!((1..=1024).contains(&n));
        let mut bytes = vec![0; n];
        stream.read_exact(&mut bytes).unwrap();
        let response: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(response["ok"], true);
        assert_eq!(response["sequence"], i + 1);
        if let Some(byte) = ack {
            stream.write_all(&[byte]).unwrap();
        }
    }
    BrokerAuditClient::new(&broker.pipe_name)
        .append(&event("final".into()))
        .unwrap();
    broker.child.stop();
    verify_sequence(&broker.directory.0, 4);
}

#[test]
fn stalled_frame_expires_and_the_next_append_is_durable() {
    use std::io::Write;
    use windows_sys::Win32::Foundation::ERROR_PIPE_BUSY;

    let mut broker = start_broker("stalled", Stdio::inherit());
    let mut stalled = open_client(&broker.pipe_name);
    // Leave the length prefix incomplete. Keep the handle open so only
    // the broker's read deadline can free the instance for the next client.
    stalled.write_all(&[1]).unwrap();
    thread::sleep(Duration::from_secs(1));
    // A gateway request must fail while the only instance is occupied.
    // A regular client can still wait for the stalled frame to expire.
    let bounded = BrokerAuditClient::with_connect_timeout(
        broker.pipe_name.clone(),
        Duration::from_millis(100),
    );
    let failure = bounded.append(&event("busy".into())).unwrap_err();
    assert_eq!(failure.raw_os_error(), Some(ERROR_PIPE_BUSY as i32));
    let client = BrokerAuditClient::new(broker.pipe_name.clone());
    client.append(&event("after-timeout".into())).unwrap();
    drop(stalled);
    broker.child.stop();
    verify_sequence(&broker.directory.0, 1);
}

#[test]
fn windows_named_pipe_accepts_concurrent_append_only_clients() {
    let mut broker = start_broker("concurrent", Stdio::inherit());
    let mut workers = Vec::new();
    for worker in 0..4 {
        let client = BrokerAuditClient::new(broker.pipe_name.clone());
        workers.push(thread::spawn(move || {
            for index in 0..20 {
                client
                    .append(&event(format!("worker-{worker}-{index}")))
                    .unwrap();
            }
        }));
    }
    for worker in workers {
        worker.join().unwrap();
    }

    broker.child.stop();
    verify_sequence(&broker.directory.0, 80);
}

fn verify_sequence(directory: &Path, expected: u64) {
    let verification = Command::new(BROKER)
        .args(["--verify", "--data-dir", directory.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        verification.status.success(),
        "{}",
        String::from_utf8_lossy(&verification.stderr)
    );
    let verification_output = String::from_utf8(verification.stdout).unwrap();
    assert!(
        verification_output
            .lines()
            .any(|line| line == "audit_archive_verified=true")
    );
    let sequence = format!("committed_sequence={expected}");
    assert!(
        verification_output.lines().any(|line| line == sequence),
        "{verification_output}"
    );
}

#[test]
fn oversized_event_is_isolated_but_unavailable_storage_stops_the_broker() {
    let mut broker = start_broker("storage", Stdio::piped());
    let client = BrokerAuditClient::new(broker.pipe_name.clone());
    let too_large = event("x".repeat(64 * 1024));
    let rejected = client.append(&too_large).unwrap_err();
    assert_eq!(rejected.kind(), std::io::ErrorKind::InvalidInput);
    client.append(&event("committed".into())).unwrap();

    // Simulate an unavailable segment without changing the journal or its ACLs.
    let segment = broker
        .directory
        .0
        .join("segment-00000000000000000001.jsonl");
    let committed = std::fs::read(&segment).unwrap();
    let exclusive = std::fs::OpenOptions::new()
        .read(true)
        .share_mode(0)
        .open(&segment)
        .unwrap();
    let failure = client.append(&event("must-not-commit".into())).unwrap_err();
    assert_eq!(failure.kind(), std::io::ErrorKind::Other);

    expect_storage_failure(&mut broker.child);
    drop(exclusive);
    assert_eq!(std::fs::read(&segment).unwrap(), committed);
    verify_sequence(&broker.directory.0, 1);
}

fn expect_storage_failure(child: &mut ChildGuard) {
    let deadline = Instant::now() + Duration::from_secs(10);
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        assert!(
            Instant::now() < deadline,
            "broker stayed up after storage failure"
        );
        thread::sleep(Duration::from_millis(20));
    };
    assert_eq!(status.code(), Some(1));
    let stderr = std::io::read_to_string(child.0.stderr.take().unwrap()).unwrap();
    assert!(
        stderr.starts_with("AegisOS audit broker: audit storage append failed:"),
        "{stderr}"
    );
}

#[test]
fn cancelled_service_validates_the_client_identity_and_leaves_the_store_empty() {
    use aegis_audit::{AuditStore, pipe::serve_named_pipe};
    use std::sync::{Arc, Mutex, atomic::AtomicBool};

    let path = temp_dir("cancelled");
    std::fs::create_dir(&path).unwrap();
    let directory = TempCleanup(path);
    let store = Arc::new(Mutex::new(
        AuditStore::open(&directory.0, [0x42; 32]).unwrap(),
    ));
    let name = format!(
        r"\\.\pipe\AegisOS.Audit.Test.cancelled.{}",
        std::process::id()
    );
    // A pending stop must allow a valid configuration to exit without listening.
    let stop = Arc::new(AtomicBool::new(true));
    let error = serve_named_pipe(store.clone(), &name, "invalid", stop.clone()).unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
    serve_named_pipe(store.clone(), &name, &current_user_sid(), stop).unwrap();
    assert_eq!(store.lock().unwrap().sequence(), 0);
}
