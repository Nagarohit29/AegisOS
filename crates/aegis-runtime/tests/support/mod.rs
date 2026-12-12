use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

pub struct Profile(pub PathBuf);

impl Profile {
    pub fn new() -> Self {
        let root = std::env::temp_dir().join(format!(
            "aegisos-cli-{}-{}",
            std::process::id(),
            getrandom::u64().unwrap()
        ));
        fs::create_dir(&root).unwrap();
        Self(root)
    }

    pub fn cli(&self, args: &[&str], input: Option<&str>) -> Output {
        self.run(env!("CARGO_BIN_EXE_aegisctl"), args, input)
    }

    pub fn run(&self, binary: &str, args: &[&str], input: Option<&str>) -> Output {
        let mut child = Command::new(binary)
            .env("LOCALAPPDATA", &self.0)
            .env("XDG_DATA_HOME", &self.0)
            .current_dir(&self.0)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        if let Some(value) = input {
            child
                .stdin
                .take()
                .unwrap()
                .write_all(value.as_bytes())
                .unwrap();
        }
        // A regression in startup must not leave a daemon waiting in CI.
        drop(child.stdin.take());
        let deadline = Instant::now() + Duration::from_secs(10);
        while child.try_wait().unwrap().is_none() {
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!("CLI did not exit");
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        child.wait_with_output().unwrap()
    }
}

impl Drop for Profile {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}
