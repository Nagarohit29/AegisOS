#![cfg(windows)]

use aegis_audit::pipe::BrokerAuditClient;
use aegis_core::{AuditEvent, AuditPhase, AuditSink, Capability, PolicyDecision};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

fn temp_dir() -> PathBuf {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    std::env::temp_dir().join(format!("aegis-broker-ipc-{}-{nonce}", std::process::id()))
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

#[test]
fn windows_named_pipe_accepts_concurrent_append_only_clients() {
    let directory = temp_dir();
    let _cleanup = TempCleanup(directory.clone());
    std::fs::create_dir_all(&directory).unwrap();
    let sid = current_user_sid();
    let prefix = if aegis_audit::pipe::current_app_container_sid()
        .unwrap()
        .is_some()
    {
        r"\\.\pipe\LOCAL\"
    } else {
        r"\\.\pipe\"
    };
    let pipe_name = format!("{prefix}AegisOS.Audit.Test.{}", std::process::id());
    let broker = env!("CARGO_BIN_EXE_aegis-audit-broker");
    let child = Command::new(broker)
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
        .stderr(Stdio::inherit())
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

    let mut workers = Vec::new();
    for worker in 0..4 {
        let client = BrokerAuditClient::new(pipe_name.clone());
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

    child.stop();

    let verification = Command::new(broker)
        .args(["--verify", "--data-dir", directory.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        verification.status.success(),
        "{}",
        String::from_utf8_lossy(&verification.stderr)
    );
    let verification_output = String::from_utf8(verification.stdout).unwrap();
    assert!(verification_output.contains("audit_archive_verified=true"));
    assert!(verification_output.contains("committed_sequence=80"));
}
