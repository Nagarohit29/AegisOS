//! One dedicated Windows virtual account per role. The administrator pins
//! both accounts and the workspace ID in protected service configuration.
//! No paths, journal credentials or document bytes cross the pipe.
use super::{Anchor, Ledger, Record, Step};
use crate::{AuditStore, identity, invalid_data, pipe, protected_key};
use serde::{Deserialize, Serialize};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::windows::{
    fs::OpenOptionsExt,
    io::{AsHandle, AsRawHandle, FromRawHandle},
};
use std::path::Path;
use std::ptr::null_mut;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::{
    ERROR_FILE_NOT_FOUND, ERROR_NO_DATA, ERROR_PIPE_BUSY, ERROR_PIPE_CONNECTED,
    ERROR_PIPE_LISTENING, INVALID_HANDLE_VALUE, LocalFree,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, ConvertStringSidToSidW, GetSecurityInfo,
    SE_KERNEL_OBJECT,
};
use windows_sys::Win32::Security::{EqualSid, OWNER_SECURITY_INFORMATION, SECURITY_ATTRIBUTES};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_ACCESS_DUPLEX, READ_CONTROL, SECURITY_IDENTIFICATION,
};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, PIPE_NOWAIT,
    PIPE_REJECT_REMOTE_CLIENTS, PeekNamedPipe,
};

const ACCESS: u32 = pipe::LOCAL_CLIENT_ACCESS | READ_CONTROL;
const LIMIT: usize = 4096;
const ACK: u8 = 0xA1;

#[derive(Clone)]
pub struct Pair {
    pub workspace: [u8; 16],
    pub coordinator: String,
    pub auditor: String,
}

fn service_sid(sid: &str) -> bool {
    let Some(suffix) = sid.strip_prefix("S-1-5-80-") else {
        return false;
    };
    suffix.split('-').count() == 5
        && suffix
            .split('-')
            .all(|part| part.parse::<u32>().is_ok_and(|n| n.to_string() == part))
}

impl Pair {
    fn check(&self, server: bool) -> io::Result<()> {
        if self.workspace == [0; 16]
            || !service_sid(&self.coordinator)
            || !service_sid(&self.auditor)
            || self.coordinator == self.auditor
            || identity::current_process_sid()?
                != *if server {
                    &self.auditor
                } else {
                    &self.coordinator
                }
        {
            return Err(invalid_data("invalid managed service identity"));
        }
        Ok(())
    }

    fn name(&self) -> String {
        format!(
            r"\\.\pipe\AegisOS.Managed.v2.{:032x}",
            u128::from_be_bytes(self.workspace)
        )
    }
}

#[derive(Serialize, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
struct Request {
    workspace: [u8; 16],
    operation: Option<(Step, Record)>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Reply {
    request: Request,
    anchor: Anchor,
    confirmed: bool,
}

fn send(file: &mut File, object: &impl Serialize) -> io::Result<()> {
    let frame = serde_json::to_vec(object).map_err(invalid_data)?;
    if frame.is_empty() || frame.len() > LIMIT {
        return Err(invalid_data("invalid managed frame"));
    }
    let mut bytes = (frame.len() as u32).to_le_bytes().to_vec();
    bytes.extend(frame);
    file.write_all(&bytes)
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

fn listener(pair: &Pair) -> io::Result<File> {
    let rules = format!(
        "O:{}D:P(A;;GA;;;{})(A;;0x{ACCESS:08x};;;{})",
        pair.auditor, pair.auditor, pair.coordinator
    );
    let mut sd = null_mut();
    // SAFETY: account strings have been validated and both strings are
    // terminated. Release the descriptor even if pipe creation fails.
    unsafe {
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(
            wide(&rules).as_ptr(),
            1,
            &mut sd,
            null_mut(),
        ) == 0
        {
            return Err(io::Error::last_os_error());
        }
        let sa = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd,
            bInheritHandle: 0,
        };
        let raw = CreateNamedPipeW(
            wide(&pair.name()).as_ptr(),
            PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
            PIPE_NOWAIT | PIPE_REJECT_REMOTE_CLIENTS,
            1,
            8192,
            8192,
            0,
            &sa,
        );
        let error = io::Error::last_os_error();
        LocalFree(sd);
        if raw == INVALID_HANDLE_VALUE {
            return Err(error);
        }
        Ok(File::from_raw_handle(raw))
    }
}

fn check_owner(file: &File, sid: &str) -> io::Result<()> {
    let (mut owner, mut descriptor, mut expected) = (null_mut(), null_mut(), null_mut());
    // SAFETY: owner is borrowed from descriptor. Compare it while both
    // descriptors are live and release Windows-owned storage exactly once.
    let matches = unsafe {
        let code = GetSecurityInfo(
            file.as_raw_handle(),
            SE_KERNEL_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut owner,
            null_mut(),
            null_mut(),
            null_mut(),
            &mut descriptor,
        );
        if code != 0 {
            return Err(io::Error::from_raw_os_error(code as i32));
        }
        let ok = !owner.is_null()
            && ConvertStringSidToSidW(wide(sid).as_ptr(), &mut expected) != 0
            && EqualSid(owner, expected) != 0;
        LocalFree(descriptor);
        if !expected.is_null() {
            LocalFree(expected);
        }
        ok
    };
    if !matches {
        return Err(invalid_data("unexpected audit pipe owner"));
    }
    Ok(())
}

fn delay(deadline: Instant) -> io::Result<()> {
    if Instant::now() >= deadline {
        return Err(io::ErrorKind::TimedOut.into());
    }
    std::thread::sleep(Duration::from_millis(2));
    Ok(())
}

fn receive(file: &mut File, buffer: &mut [u8], deadline: Instant) -> io::Result<()> {
    loop {
        let mut available = 0;
        // SAFETY: single reader, connected handle and live output buffer.
        if unsafe {
            PeekNamedPipe(
                file.as_raw_handle(),
                null_mut(),
                0,
                null_mut(),
                &mut available,
                null_mut(),
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        if available as usize >= buffer.len() {
            return file.read_exact(buffer);
        }
        delay(deadline)?;
    }
}

fn exchange(pair: &Pair, operation: Option<(Step, Record)>) -> io::Result<Reply> {
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut file = loop {
        match OpenOptions::new()
            .access_mode(ACCESS)
            .security_qos_flags(SECURITY_IDENTIFICATION)
            .open(pair.name())
        {
            Ok(file) => break file,
            Err(e)
                if matches!(
                    e.raw_os_error().map(|n| n as u32),
                    Some(ERROR_PIPE_BUSY | ERROR_FILE_NOT_FOUND)
                ) =>
            {
                delay(deadline)?
            }
            Err(e) => return Err(e),
        }
    };
    check_owner(&file, &pair.auditor)?;
    let request = Request {
        workspace: pair.workspace,
        operation,
    };
    send(&mut file, &request)?;
    let mut size = [0; 4];
    receive(&mut file, &mut size, deadline)?;
    let size = u32::from_le_bytes(size) as usize;
    if !(1..=LIMIT).contains(&size) {
        return Err(invalid_data("invalid reply length"));
    }
    let mut body = vec![0; size];
    receive(&mut file, &mut body, deadline)?;
    let reply: Reply = serde_json::from_slice(&body).map_err(invalid_data)?;
    if reply.request != request {
        return Err(invalid_data("wrong audit receipt"));
    }
    file.write_all(&[ACK])?;
    Ok(reply)
}

pub struct Client {
    pair: Pair,
    failed: bool,
}

impl Client {
    pub fn connect(pair: Pair) -> io::Result<Self> {
        pair.check(false)?;
        Ok(Self {
            pair,
            failed: false,
        })
    }
    fn call(&mut self, op: Option<(Step, Record)>) -> io::Result<Reply> {
        if self.failed {
            return Err(invalid_data("reconnect required"));
        }
        self.failed = true;
        let reply = exchange(&self.pair, op)?;
        self.failed = false;
        Ok(reply)
    }
    pub fn anchor(&mut self) -> io::Result<Anchor> {
        self.call(None).map(|r| r.anchor)
    }
    pub fn confirm(&mut self, step: Step, record: &Record) -> bool {
        self.call(Some((step, record.clone())))
            .is_ok_and(|r| r.confirmed)
    }
}

fn serve_one(
    file: &mut File,
    pair: &Pair,
    ledger: &mut Ledger,
    stop: &Arc<AtomicBool>,
) -> io::Result<()> {
    let handle = file.as_raw_handle();
    let mut size = [0; 4];
    if !pipe::pipe_read_exact(handle, &mut size, stop)? {
        return Ok(());
    }
    let size = u32::from_le_bytes(size) as usize;
    if !(1..=LIMIT).contains(&size) {
        return Ok(());
    }
    let mut body = vec![0; size];
    if !pipe::pipe_read_exact(handle, &mut body, stop)?
        || identity::named_pipe_message_sid(file.as_handle())? != pair.coordinator
    {
        return Ok(());
    }
    let request: Request = serde_json::from_slice(&body).map_err(invalid_data)?;
    if request.workspace != pair.workspace {
        return Ok(());
    }
    let confirmed = match &request.operation {
        Some((step, record)) => ledger.confirm(*step, record)?,
        None => true,
    };
    send(
        file,
        &Reply {
            request,
            confirmed,
            anchor: ledger.anchor(),
        },
    )?;
    let mut ack = [0];
    if !pipe::pipe_read_exact(handle, &mut ack, stop)? || ack != [ACK] {
        return Err(invalid_data("unacknowledged response"));
    }
    Ok(())
}

fn listen(
    pair: &Pair,
    ledger: &mut Ledger,
    stop: Arc<AtomicBool>,
    ready: &dyn Fn(),
) -> io::Result<()> {
    let mut file = listener(pair)?;
    let handle = file.as_raw_handle();
    ready();
    while !stop.load(Ordering::SeqCst) {
        // SAFETY: keep the first instance alive across every connection.
        if unsafe { ConnectNamedPipe(handle, null_mut()) } == 0 {
            let err = io::Error::last_os_error();
            match err.raw_os_error().map(|c| c as u32) {
                Some(ERROR_PIPE_LISTENING) => {
                    std::thread::sleep(Duration::from_millis(2));
                    continue;
                }
                Some(ERROR_NO_DATA) => {
                    unsafe { DisconnectNamedPipe(handle) };
                    continue;
                }
                Some(ERROR_PIPE_CONNECTED) => (),
                _ => return Err(err),
            }
        }
        let result = serve_one(&mut file, pair, ledger, &stop);
        unsafe { DisconnectNamedPipe(handle) };
        // A broken connection is local to one request. Any uncertain
        // journal append requires reopening the authenticated store.
        if ledger.failed {
            return result.and(Err(invalid_data("audit store requires restart")));
        }
    }
    Ok(())
}

/// The administrator supplies a private directory accessible only to the
/// audit account and trusted administrators. A restart never provisions it.
pub fn serve(
    pair: &Pair,
    dir: &Path,
    create: bool,
    stop: Arc<AtomicBool>,
    ready: &dyn Fn(),
) -> io::Result<()> {
    use std::os::windows::fs::MetadataExt;
    use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
    pair.check(true)?;
    if !dir.is_absolute()
        || !dir.is_dir()
        || dir.ancestors().any(|p| {
            fs::symlink_metadata(p).map_or(true, |m| {
                m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
            })
        })
    {
        return Err(invalid_data("private journal directory required"));
    }
    if create {
        if fs::read_dir(dir)?.next().is_some() {
            return Err(invalid_data("journal already exists"));
        }
    } else if !dir.join("audit-key.dpapi").is_file() || !dir.join("head.json").is_file() {
        return Err(invalid_data("journal checkpoint required"));
    }
    let key = protected_key::load_or_create(dir)?;
    let mut ledger = Ledger::open(AuditStore::open(dir, key)?, pair.workspace)?;
    listen(pair, &mut ledger, stop, ready)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn distinct_canonical_service_accounts_required() {
        assert!(service_sid("S-1-5-80-123-2-3-4-5"));
        for sid in [
            "S-1-5-18",
            "S-1-5-80-01-2-3-4-5",
            "S-1-5-80-1-2-3-4-5)",
            "S-1-5-80-1",
        ] {
            assert!(!service_sid(sid));
        }
        let same = "S-1-5-80-1-2-3-4-5".to_owned();
        let pair = Pair {
            workspace: [3; 16],
            coordinator: same.clone(),
            auditor: same,
        };
        assert!(Client::connect(pair).is_err());
    }
    #[test]
    fn pipe_checks_owner_and_round_trips_typed_receipts() {
        let sid = identity::current_process_sid().unwrap();
        let mut id = [0; 16];
        getrandom::fill(&mut id).unwrap();
        let dir = std::env::temp_dir().join(format!("aegis-pair-{:032x}", u128::from_le_bytes(id)));
        fs::create_dir(&dir).unwrap();
        let pair = Pair {
            workspace: id,
            coordinator: sid.clone(),
            auditor: sid,
        };
        let stop = Arc::new(AtomicBool::new(false));
        let running = stop.clone();
        let server = pair.clone();
        let root = dir.clone();
        let (tx, rx) = std::sync::mpsc::channel();
        let worker = std::thread::spawn(move || {
            let mut ledger = Ledger::open(AuditStore::open(root, [7; 32]).unwrap(), id).unwrap();
            listen(&server, &mut ledger, running, &|| tx.send(()).unwrap()).unwrap();
        });
        rx.recv_timeout(Duration::from_secs(5)).unwrap();
        let mut other = pair.clone();
        other.auditor = "S-1-5-19".to_owned();
        let wrong = exchange(&other, None);
        let result = (|| -> io::Result<_> {
            let record = Record {
                operation: "export".into(),
                agent: "pilot".into(),
                generation: 1,
                fingerprint: [4; 32],
            };
            let a = exchange(&pair, Some((Step::Intent, record.clone())))?;
            let b = exchange(&pair, Some((Step::Complete, record)))?;
            let c = exchange(&pair, None)?;
            Ok((
                a.confirmed,
                b.confirmed,
                c.anchor.completed,
                c.anchor.sequence,
            ))
        })();
        stop.store(true, Ordering::SeqCst);
        worker.join().unwrap();
        fs::remove_dir_all(dir).unwrap();
        assert_eq!(wrong.err().unwrap().kind(), io::ErrorKind::InvalidData);
        assert_eq!(result.unwrap(), (true, true, 1, 2));
    }
}
