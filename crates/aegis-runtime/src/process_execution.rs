use crate::environment_manager::EnvironmentOverlay;
use std::fmt;
use std::io::{self, Read};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

const DEFAULT_PROCESS_TIMEOUT: Duration = Duration::from_secs(30);
const DEFAULT_OUTPUT_LIMIT_BYTES: usize = 1024 * 1024;

#[derive(Clone, Default)]
pub struct ProcessCancellation {
    cancelled: Arc<AtomicBool>,
}

impl ProcessCancellation {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Acquire)
    }
}

#[derive(Clone)]
pub struct ProcessSpec {
    pub executable: PathBuf,
    pub args: Vec<String>,
    pub working_directory: Option<PathBuf>,
    pub environment: EnvironmentOverlay,
    pub timeout: Duration,
    pub output_limit_bytes: usize,
}

impl fmt::Debug for ProcessSpec {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ProcessSpec")
            .field("executable", &self.executable)
            .field("args", &self.args)
            .field("working_directory", &self.working_directory)
            .field("environment", &self.environment)
            .field("timeout", &self.timeout)
            .field("output_limit_bytes", &self.output_limit_bytes)
            .finish()
    }
}

impl ProcessSpec {
    pub fn new(executable: PathBuf) -> Self {
        Self {
            executable,
            args: Vec::new(),
            working_directory: None,
            environment: EnvironmentOverlay::default(),
            timeout: DEFAULT_PROCESS_TIMEOUT,
            output_limit_bytes: DEFAULT_OUTPUT_LIMIT_BYTES,
        }
    }

    pub fn validate(&self) -> Result<(), ProcessExecutionError> {
        if !self.executable.is_absolute() {
            return Err(ProcessExecutionError::ExecutableMustBeAbsolute);
        }
        if self.executable.to_string_lossy().contains('\0') {
            return Err(ProcessExecutionError::ExecutableContainsNul);
        }
        if let Some(directory) = &self.working_directory {
            if !directory.is_absolute() {
                return Err(ProcessExecutionError::WorkingDirectoryMustBeAbsolute);
            }
        }
        if self.args.iter().any(|arg| arg.contains('\0')) {
            return Err(ProcessExecutionError::ArgumentContainsNul);
        }
        if self.timeout.is_zero() {
            return Err(ProcessExecutionError::TimeoutMustBePositive);
        }
        if self.output_limit_bytes == 0 {
            return Err(ProcessExecutionError::OutputLimitMustBePositive);
        }
        Ok(())
    }

    pub fn run(&self) -> Result<ProcessResult, ProcessExecutionError> {
        self.run_with_cancellation(&ProcessCancellation::default())
    }

    pub fn run_with_cancellation(
        &self,
        cancellation: &ProcessCancellation,
    ) -> Result<ProcessResult, ProcessExecutionError> {
        self.validate()?;

        let secret_values = self
            .environment
            .values()
            .values()
            .filter(|value| value.is_secret())
            .map(|value| value.value().to_owned())
            .collect::<Vec<_>>();
        let mut command = Command::new(&self.executable);
        command
            .args(&self.args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if let Some(directory) = &self.working_directory {
            command.current_dir(directory);
        }
        for (name, value) in self.environment.iter() {
            command.env(name, value.value());
        }
        for name in self.environment.removals() {
            command.env_remove(name);
        }

        let mut child = command
            .spawn()
            .map_err(|error| ProcessExecutionError::Spawn(error.to_string()))?;
        let process_id = child.id();
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| ProcessExecutionError::Io("stdout pipe unavailable".into()))?;
        let stderr = child
            .stderr
            .take()
            .ok_or_else(|| ProcessExecutionError::Io("stderr pipe unavailable".into()))?;
        let limit = self.output_limit_bytes;
        let stdout_thread = thread::spawn(move || read_limited(stdout, limit));
        let stderr_thread = thread::spawn(move || read_limited(stderr, limit));

        let deadline = Instant::now() + self.timeout;
        let mut timed_out = false;
        let mut cancelled = false;
        loop {
            if cancellation.is_cancelled() {
                cancelled = true;
                let _ = child.kill();
                break;
            }
            if child
                .try_wait()
                .map_err(|error| ProcessExecutionError::Io(error.to_string()))?
                .is_some()
            {
                break;
            }
            if Instant::now() >= deadline {
                timed_out = true;
                let _ = child.kill();
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }

        let status = child
            .wait()
            .map_err(|error| ProcessExecutionError::Io(error.to_string()))?;
        let stdout = stdout_thread
            .join()
            .map_err(|_| ProcessExecutionError::Io("stdout reader panicked".into()))?
            .map_err(|error| ProcessExecutionError::Io(error.to_string()))?;
        let stderr = stderr_thread
            .join()
            .map_err(|_| ProcessExecutionError::Io("stderr reader panicked".into()))?
            .map_err(|error| ProcessExecutionError::Io(error.to_string()))?;
        let truncated = stdout.truncated || stderr.truncated;
        Ok(ProcessResult {
            process_id,
            exit_code: status.code(),
            success: !timed_out && !cancelled && status.success(),
            timed_out,
            cancelled,
            output_truncated: truncated,
            stdout: redact_output(&stdout.text, &secret_values),
            stderr: redact_output(&stderr.text, &secret_values),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProcessExecutionError {
    ExecutableMustBeAbsolute,
    ExecutableContainsNul,
    WorkingDirectoryMustBeAbsolute,
    ArgumentContainsNul,
    TimeoutMustBePositive,
    OutputLimitMustBePositive,
    Spawn(String),
    Io(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessResult {
    pub process_id: u32,
    pub exit_code: Option<i32>,
    pub success: bool,
    pub timed_out: bool,
    pub cancelled: bool,
    pub output_truncated: bool,
    pub stdout: String,
    pub stderr: String,
}

struct LimitedOutput {
    text: String,
    truncated: bool,
}

fn read_limited<R: Read>(mut reader: R, limit: usize) -> io::Result<LimitedOutput> {
    let mut output = Vec::with_capacity(limit.min(8192));
    let mut buffer = [0u8; 8192];
    let mut truncated = false;
    loop {
        let read = reader.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        if output.len() < limit {
            let remaining = limit - output.len();
            output.extend_from_slice(&buffer[..read.min(remaining)]);
            if read > remaining {
                truncated = true;
            }
        } else {
            truncated = true;
        }
    }
    Ok(LimitedOutput {
        text: String::from_utf8_lossy(&output).into_owned(),
        truncated,
    })
}

pub(crate) fn redact_output(output: &str, secrets: &[String]) -> String {
    secrets
        .iter()
        .filter(|secret| !secret.is_empty())
        .fold(output.to_owned(), |redacted, secret| {
            redacted.replace(secret, "[REDACTED]")
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::time::Duration;

    #[test]
    fn process_spec_rejects_relative_executable_paths() {
        let spec = ProcessSpec::new(PathBuf::from("relative.exe"));
        assert_eq!(
            spec.validate(),
            Err(ProcessExecutionError::ExecutableMustBeAbsolute)
        );
    }

    #[test]
    fn process_spec_debug_redacts_secret_environment_values() {
        let mut environment = EnvironmentOverlay::default();
        environment
            .insert("AEGIS_SECRET", "sensitive", true)
            .unwrap();
        let spec = ProcessSpec {
            executable: if cfg!(windows) {
                PathBuf::from(r"C:\Windows\System32\cmd.exe")
            } else {
                PathBuf::from("/bin/echo")
            },
            args: vec!["ok".into()],
            working_directory: None,
            environment,
            timeout: Duration::from_secs(1),
            output_limit_bytes: 1024,
        };
        let debug = format!("{spec:?}");
        assert!(!debug.contains("sensitive"));
        assert!(debug.contains("[REDACTED]"));
    }

    #[test]
    fn output_redaction_removes_secret_values() {
        assert_eq!(
            redact_output("prefix sensitive suffix", &["sensitive".to_owned()]),
            "prefix [REDACTED] suffix"
        );
    }

    #[test]
    fn process_overlay_is_child_only_and_secret_output_is_redacted() {
        let executable = if cfg!(windows) {
            PathBuf::from(std::env::var_os("ComSpec").unwrap())
        } else {
            PathBuf::from("/bin/sh")
        };
        let args = if cfg!(windows) {
            vec!["/d".into(), "/c".into(), "echo %AEGIS_SECRET%".into()]
        } else {
            vec!["-c".into(), "printf '%s' \"$AEGIS_SECRET\"".into()]
        };
        let mut environment = EnvironmentOverlay::default();
        environment
            .insert("AEGIS_SECRET", "process-only-secret", true)
            .unwrap();
        let spec = ProcessSpec {
            executable,
            args,
            working_directory: None,
            environment,
            timeout: Duration::from_secs(2),
            output_limit_bytes: 1024,
        };

        assert!(std::env::var_os("AEGIS_SECRET").is_none());
        let result = spec.run().unwrap();
        assert!(result.success);
        assert!(result.stdout.contains("[REDACTED]"));
        assert!(!result.stdout.contains("process-only-secret"));
        assert!(std::env::var_os("AEGIS_SECRET").is_none());
        assert!(result.process_id > 0);
        assert!(!result.cancelled);
    }

    #[test]
    fn cancellation_stops_a_running_child() {
        // Run one child directly. A shell can exit early when ping is unavailable
        // or leave a grandchild holding the output pipes after cancellation.
        const CHILD: &str = "AEGISOS_TEST_CANCEL_CHILD";
        let ready_path =
            |nonce: u64| std::env::temp_dir().join(format!("aegisos-cancel-{nonce:016x}.ready"));
        if let Ok(nonce) = std::env::var(CHILD) {
            std::fs::File::create_new(ready_path(nonce.parse().unwrap())).unwrap();
            thread::sleep(Duration::from_secs(30));
            panic!("test child was never cancelled");
        }

        let nonce = getrandom::u64().unwrap();
        let ready = ready_path(nonce);
        let mut spec = ProcessSpec::new(std::env::current_exe().unwrap());
        spec.args = vec![
            "--exact".into(),
            "process_execution::tests::cancellation_stops_a_running_child".into(),
        ];
        spec.environment
            .insert(CHILD, nonce.to_string(), false)
            .unwrap();
        let cancellation = ProcessCancellation::new();
        let worker_cancellation = cancellation.clone();
        let worker = thread::spawn(move || spec.run_with_cancellation(&worker_cancellation));
        let deadline = Instant::now() + Duration::from_secs(10);
        while !ready.exists() && !worker.is_finished() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(10));
        }
        let started = ready.exists() && !worker.is_finished();
        cancellation.cancel();
        let result = worker.join().unwrap().unwrap();
        std::fs::remove_file(ready).expect("child did not signal readiness");
        assert!(started);
        assert!(result.cancelled);
        assert!(!result.timed_out);
        assert!(!result.success);
    }
}
