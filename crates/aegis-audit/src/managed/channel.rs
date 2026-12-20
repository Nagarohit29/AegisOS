//! Framed messages on inherited stdin/stdout. No shared pipe name, RPC
//! listener, fallback to v1, caller-selected event fields or journal reads.
use super::{Ledger, Record, Step};
use crate::{AuditStore, invalid_data, protected_key};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::io::{self, IsTerminal, Read, Write};
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{self, SyncSender};
use std::time::Duration;

const MAX_FRAME: usize = 4096;
const TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Open {
    version: u8,
    directory: PathBuf,
    workspace: [u8; 16],
    create: bool,
}

#[derive(Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Request {
    step: Step,
    record: Record,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Reply {
    request: Request,
    confirmed: bool,
}

fn receive<T: DeserializeOwned>(input: &mut impl Read) -> io::Result<T> {
    let mut length = [0; 4];
    input.read_exact(&mut length)?;
    let len = u32::from_le_bytes(length) as usize;
    if !(1..=MAX_FRAME).contains(&len) {
        return Err(invalid_data("invalid workspace journal frame"));
    }
    let mut bytes = vec![0; len];
    input.read_exact(&mut bytes)?;
    serde_json::from_slice(&bytes).map_err(invalid_data)
}

fn send(output: &mut impl Write, obj: &impl Serialize) -> io::Result<()> {
    let bytes = serde_json::to_vec(obj).map_err(invalid_data)?;
    if bytes.len() > MAX_FRAME {
        return Err(invalid_data("oversized workspace journal frame"));
    }
    output.write_all(&(bytes.len() as u32).to_le_bytes())?;
    output.write_all(&bytes)?;
    output.flush()
}

/// Run only as an explicitly selected console child of the trusted broker.
pub fn serve() -> io::Result<()> {
    let mut input = io::stdin().lock();
    let mut output = io::stdout().lock();
    if input.is_terminal() || output.is_terminal() {
        return Err(invalid_data("private channels required"));
    }
    let open: Open = receive(&mut input)?;
    let dir = &open.directory;
    if open.version != 2 || !dir.is_absolute() || !dir.is_dir() {
        return Err(invalid_data("invalid managed journal configuration"));
    }
    if open.create {
        if std::fs::read_dir(dir)?.next().is_some() {
            return Err(invalid_data("journal already exists"));
        }
    } else if !dir.join("audit-key.dpapi").is_file() || !dir.join("head.json").is_file() {
        return Err(invalid_data("existing managed journal required"));
    }
    let key = protected_key::load_or_create(dir)?;
    let mut ledger = Ledger::open(AuditStore::open(dir, key)?, open.workspace)?;
    send(&mut output, &(open.workspace, ledger.completed_count()))?;
    loop {
        let request: Request = receive(&mut input)?;
        let confirmed = ledger.confirm(request.step, &request.record)?;
        send(&mut output, &Reply { request, confirmed })?;
    }
}

type Exchange = (Request, SyncSender<bool>);

/// The parent owns the child for the lifetime of one pilot. A broken channel
/// or deadline permanently closes the client. Reconnect explicitly on recovery.
pub struct Client {
    child: Child,
    sender: SyncSender<Exchange>,
    initial_completions: usize,
}

impl Client {
    pub fn start(
        executable: &Path,
        directory: &Path,
        workspace: [u8; 16],
        create: bool,
    ) -> io::Result<Self> {
        if !executable.is_absolute() || !directory.is_absolute() {
            return Err(invalid_data("expected absolute broker paths"));
        }
        let mut child = Command::new(executable)
            .arg("--workspace-stdio-v2")
            .creation_flags(windows_sys::Win32::System::Threading::CREATE_NO_WINDOW)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()?;
        let mut input = child.stdout.take().expect("piped stdout");
        let mut output = child.stdin.take().expect("piped stdin");
        let (sender, receiver) = mpsc::sync_channel::<Exchange>(1);
        let mut client = Self {
            child,
            sender,
            initial_completions: 0,
        };
        let (ready, wait) = mpsc::sync_channel(1);
        let hello = Open {
            version: 2,
            directory: directory.to_owned(),
            workspace,
            create,
        };
        std::thread::Builder::new()
            .name("managed-audit".into())
            .spawn(move || {
                if send(&mut output, &hello).is_err() {
                    return;
                }
                let Ok((peer, completed)) = receive::<([u8; 16], usize)>(&mut input) else {
                    return;
                };
                if peer != workspace || ready.send(completed).is_err() {
                    return;
                }
                for (request, respond) in receiver {
                    if send(&mut output, &request).is_err() {
                        break;
                    }
                    let Ok(reply) = receive::<Reply>(&mut input) else {
                        break;
                    };
                    if reply.request != request || respond.send(reply.confirmed).is_err() {
                        break;
                    }
                }
            })?;
        client.initial_completions = wait
            .recv_timeout(TIMEOUT)
            .map_err(|_| io::Error::other("workspace journal unavailable"))?;
        Ok(client)
    }

    pub fn initial_completions(&self) -> usize {
        self.initial_completions
    }

    pub fn confirm(&mut self, step: Step, record: &Record) -> bool {
        let (respond, wait) = mpsc::sync_channel(1);
        let request = Request {
            step,
            record: record.clone(),
        };
        if self.sender.try_send((request, respond)).is_ok() {
            match wait.recv_timeout(TIMEOUT) {
                Ok(confirmed) => return confirmed,
                Err(_) => {
                    self.stop();
                    return false;
                }
            }
        }
        self.stop();
        false
    }

    pub fn stop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        self.stop();
    }
}
