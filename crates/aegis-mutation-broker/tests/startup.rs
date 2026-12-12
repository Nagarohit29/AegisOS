//! Exercise the published CLI without registering a service or using a live pipe.

use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

struct Sandbox(PathBuf);

impl Sandbox {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let nonce = NEXT.fetch_add(1, Ordering::Relaxed);
        let root = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("startup-{}-{nonce}", std::process::id()));
        fs::create_dir(&root).unwrap();
        Self(root)
    }

    fn run(&self, args: &[&str]) -> Output {
        let mut child = Command::new(env!("CARGO_BIN_EXE_aegis-mutation-broker"))
            .current_dir(&self.0)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        while child.try_wait().unwrap().is_none() {
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!("broker did not exit for {args:?}");
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        child.wait_with_output().unwrap()
    }

    fn rejects(&self, args: &[&str], reason: &str) {
        let output = self.run(args);
        let error = String::from_utf8(output.stderr).unwrap();
        assert_eq!(output.status.code(), Some(1), "{args:?}: {error}");
        assert_eq!(error.trim(), format!("AegisOS mutation broker: {reason}"));
        assert!(
            output.stdout.is_empty(),
            "unexpected readiness for {args:?}"
        );
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn help_succeeds_without_creating_broker_state() {
    let sandbox = Sandbox::new();
    for flag in ["-h", "--help"] {
        let output = sandbox.run(&[flag]);
        assert!(output.status.success());
        assert!(output.stderr.is_empty());
        let usage = String::from_utf8(output.stdout).unwrap();
        assert!(usage.contains("--verify --data-dir PATH"));
        assert!(usage.contains("mutation gate is disabled by default"));
    }
    assert!(fs::read_dir(&sandbox.0).unwrap().next().is_none());
}

#[test]
fn missing_and_conflicting_modes_are_refused_before_startup() {
    let sandbox = Sandbox::new();
    for args in [
        &[][..],
        &["--console", "--service"],
        &["--verify", "--console"],
        &["--service", "--verify"],
        &["--console", "--service", "--verify"],
    ] {
        sandbox.rejects(
            args,
            "select exactly one of --service, --console, or --verify",
        );
    }
    sandbox.rejects(&["--unknown"], "unknown argument: --unknown");
    sandbox.rejects(&["--verify"], "--data-dir is required");
    for mode in ["--console", "--service"] {
        sandbox.rejects(&[mode, "--data-dir", "state"], "--client-sid is required");
        sandbox.rejects(
            &[mode, "--data-dir", "state", "--client-sid", "S-1-5-18"],
            "--service-sid is required",
        );
    }
    assert!(!sandbox.0.join("state").exists());
}

#[test]
fn every_value_option_requires_an_argument() {
    let sandbox = Sandbox::new();
    for (flag, kind) in [
        ("--data-dir", "a path"),
        ("--client-sid", "a SID"),
        ("--service-sid", "a SID"),
        ("--pipe-name", "a name"),
        ("--audit-pipe-name", "a name"),
    ] {
        sandbox.rejects(&["--verify", flag], &format!("{flag} requires {kind}"));
    }
}

#[cfg(windows)]
#[test]
fn verification_is_repeatable_and_keeps_the_gate_disabled() {
    let sandbox = Sandbox::new();
    let data = sandbox.0.join("test data");
    for _ in 0..2 {
        let output = sandbox.run(&["--verify", "--data-dir", "test data"]);
        assert!(output.status.success(), "{output:?}");
        assert!(output.stderr.is_empty());
        let report = String::from_utf8(output.stdout).unwrap();
        assert_eq!(
            report.lines().collect::<Vec<_>>(),
            [
                "mutation_broker_data_verified=test data",
                "mutation_gate=disabled_by_default",
                "network_listener=none",
            ]
        );
        assert!(fs::read_dir(&data).unwrap().next().is_none());
    }
}

#[cfg(windows)]
#[test]
fn verification_does_not_replace_a_file_with_a_directory() {
    let sandbox = Sandbox::new();
    let file = sandbox.0.join("existing");
    fs::write(&file, b"keep").unwrap();
    let output = sandbox.run(&["--verify", "--data-dir", "existing"]);
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    assert!(!output.stderr.is_empty());
    assert_eq!(fs::read(file).unwrap(), b"keep");
}

#[cfg(windows)]
#[test]
fn console_rejects_invalid_configuration_and_wrong_service_identity() {
    let sandbox = Sandbox::new();
    let name = format!(r"\\.\pipe\AegisOS.Mutation.Startup.{}", std::process::id());
    let audit = format!("{name}.Audit");
    let other = "S-1-0-0";
    assert_ne!(aegis_mutation_broker::current_process_sid().unwrap(), other);
    for (client, pipe, reason) in [
        (
            "invalid",
            name.as_str(),
            "invalid configured client or service SID",
        ),
        (
            "S-1-5-18",
            "not-a-pipe",
            "invalid mutation broker pipe name",
        ),
        (
            "S-1-5-18",
            name.as_str(),
            "mutation_service_identity_mismatch",
        ),
    ] {
        sandbox.rejects(
            &[
                "--console",
                "--data-dir",
                "state",
                "--client-sid",
                client,
                "--service-sid",
                other,
                "--pipe-name",
                pipe,
                "--audit-pipe-name",
                &audit,
            ],
            reason,
        );
    }
    assert!(
        fs::read_dir(sandbox.0.join("state"))
            .unwrap()
            .next()
            .is_none()
    );
}

#[cfg(not(windows))]
#[test]
fn valid_modes_report_unsupported_without_creating_state() {
    let sandbox = Sandbox::new();
    for mode in ["--console", "--service", "--verify"] {
        sandbox.rejects(
            &[
                mode,
                "--data-dir",
                "state",
                "--client-sid",
                "S-1-5-18",
                "--service-sid",
                "S-1-5-18",
            ],
            "the mutation broker requires Windows",
        );
    }
    assert!(!sandbox.0.join("state").exists());
}
