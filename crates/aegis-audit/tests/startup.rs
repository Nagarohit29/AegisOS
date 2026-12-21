//! Check the broker's public startup contract with a separate directory per test.
use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

struct Broker(PathBuf);

impl Broker {
    fn new(label: &str) -> Self {
        let directory = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("audit-{label}-{}", std::process::id()));
        fs::create_dir(&directory).unwrap();
        Self(directory)
    }

    fn run(&self, args: &[&str]) -> Output {
        let mut child = Command::new(env!("CARGO_BIN_EXE_aegis-audit-broker"))
            .args(args)
            .current_dir(&self.0)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        // An invalid invocation must never leave a long-running broker behind.
        let start = Instant::now();
        while child.try_wait().unwrap().is_none() {
            if start.elapsed() > Duration::from_secs(10) {
                let _ = child.kill();
                let _ = child.wait();
                panic!("audit broker did not exit for {args:?}");
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        child.wait_with_output().unwrap()
    }

    fn expect_error(&self, args: &[&str], reason: &str) {
        let output = self.run(args);
        assert_eq!(output.status.code(), Some(1), "{args:?}");
        assert!(
            output.stdout.is_empty(),
            "unexpected success or readiness for {args:?}"
        );
        assert_eq!(
            String::from_utf8_lossy(&output.stderr).trim(),
            format!("AegisOS audit broker: {reason}"),
            "{args:?}"
        );
    }

    fn assert_empty(&self) {
        assert!(fs::read_dir(&self.0).unwrap().next().is_none());
    }
}

impl Drop for Broker {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn help_describes_modes_without_opening_a_store() {
    let broker = Broker::new("help");
    for option in ["--help", "-h"] {
        let output = broker.run(&[option]);
        assert!(output.status.success() && output.stderr.is_empty());
        let help = String::from_utf8(output.stdout).unwrap();
        assert!(help.contains("--console|--service"));
        assert!(help.contains("--verify --data-dir PATH"));
        assert!(help.contains("--verify-read-only --data-dir PATH"));
    }
    broker.assert_empty();
}

#[test]
fn invalid_modes_and_missing_identity_fail_before_storage() {
    let broker = Broker::new("modes");
    for args in [
        &[][..],
        &["--console", "--service"],
        &["--console", "--verify"],
        &["--verify", "--service"],
        &["--service", "--console", "--verify"],
    ] {
        broker.expect_error(
            args,
            "select exactly one of --service, --console, or --verify",
        );
    }
    for mode in ["--service", "--console"] {
        broker.expect_error(&[mode, "--data-dir", "archive"], "--client-sid is required");
    }
    broker.expect_error(&["--verify"], "--data-dir is required");
    broker.expect_error(&["--verify-read-only"], "--data-dir is required");
    for mode in ["--service", "--console", "--verify"] {
        broker.expect_error(
            &[mode, "--verify-read-only", "--data-dir", "archive"],
            "--verify-read-only cannot be combined with another mode",
        );
    }
    broker.expect_error(&["--unknown"], "unknown argument: --unknown");
    broker.assert_empty();
}

#[test]
fn incomplete_options_identify_the_missing_value() {
    let broker = Broker::new("options");
    for (option, expected) in [
        ("--pipe-name", "a name"),
        ("--client-sid", "a SID"),
        ("--data-dir", "a path"),
    ] {
        broker.expect_error(
            &["--verify", option],
            &format!("{option} requires {expected}"),
        );
    }
    broker.assert_empty();
}

#[cfg(windows)]
#[test]
fn read_only_verification_never_initializes_or_repairs_storage() {
    let broker = Broker::new("inspect");
    let args = ["--verify-read-only", "--data-dir", "test archive"];
    let refused = "archive unavailable or requires recovery";
    broker.expect_error(&args, refused);
    broker.assert_empty();
    let directory = broker.0.join("test archive");
    fs::create_dir(&directory).unwrap();
    broker.expect_error(&args, refused);
    assert!(fs::read_dir(&directory).unwrap().next().is_none());

    let init = broker.run(&["--verify", "--data-dir", "test archive"]);
    assert!(init.status.success());
    let report = broker.run(&args);
    assert!(report.status.success() && report.stderr.is_empty());
    assert_eq!(
        String::from_utf8(report.stdout)
            .unwrap()
            .lines()
            .collect::<Vec<_>>(),
        ["audit_archive_verified=true", "committed_sequence=0"]
    );
    let head = directory.join("head.json");
    let checkpoint = fs::read(&head).unwrap();
    for name in [
        "broker.lock",
        "head.json",
        "audit-key.dpapi",
        "segment-00000000000000000001.jsonl",
    ] {
        let file = directory.join(name);
        let saved = file.with_extension("saved");
        fs::rename(&file, &saved).unwrap();
        broker.expect_error(&args, refused);
        assert!(!file.exists());
        fs::rename(saved, file).unwrap();
    }
    assert_eq!(fs::read(&head).unwrap(), checkpoint);
    fs::write(&head, b"private-log-text").unwrap();
    broker.expect_error(&args, refused);
    assert_eq!(fs::read(head).unwrap(), b"private-log-text");
}

#[cfg(windows)]
#[test]
fn verification_reopens_an_archive_and_refuses_an_altered_checkpoint() {
    let broker = Broker::new("verify");
    let args = ["--verify", "--data-dir", "test archive"];
    let checkpoint = broker.0.join("test archive/head.json");
    let first = broker.run(&args);
    assert!(first.status.success(), "{first:?}");
    assert!(first.stderr.is_empty());
    let report = String::from_utf8_lossy(&first.stdout);
    assert!(report.lines().any(|l| l == "audit_archive_verified=true"));
    assert!(report.lines().any(|l| l == "committed_sequence=0"));
    assert!(report.lines().any(|l| l == "active_segment=1"));
    let original = fs::read(&checkpoint).unwrap();
    let reopened = broker.run(&args);
    assert_eq!(reopened, first);
    assert_eq!(fs::read(&checkpoint).unwrap(), original);

    let mut head: serde_json::Value = serde_json::from_slice(&original).unwrap();
    head["sequence"] = 1.into();
    let altered = serde_json::to_vec(&head).unwrap();
    fs::write(&checkpoint, &altered).unwrap();
    broker.expect_error(&args, "checkpoint authentication failed");
    assert_eq!(fs::read(&checkpoint).unwrap(), altered);
}

#[cfg(windows)]
#[test]
fn unavailable_directory_does_not_report_success_or_replace_existing_data() {
    let broker = Broker::new("unavailable");
    let file = broker.0.join("archive");
    fs::write(&file, b"preserve").unwrap();
    let output = broker.run(&["--verify", "--data-dir", "archive"]);
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    assert!(String::from_utf8_lossy(&output.stderr).starts_with("AegisOS audit broker: "));
    assert_eq!(fs::read(file).unwrap(), b"preserve");
}

#[cfg(not(windows))]
#[test]
fn valid_configuration_requires_windows_and_leaves_no_state() {
    let broker = Broker::new("unsupported");
    for mode in ["--verify", "--verify-read-only", "--service", "--console"] {
        broker.expect_error(
            &[mode, "--data-dir", "archive", "--client-sid", "S-1-5-18"],
            "the audit broker requires Windows",
        );
    }
    broker.assert_empty();
}
