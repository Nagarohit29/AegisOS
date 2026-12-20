//! One local audit pipe, one request and one outstanding I/O at a time.
//! Windows signals completion as soon as the peer is ready. The short wait
//! interval bounds observation of the existing service stop flag only.
use super::IO_DEADLINE;
use std::io;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;
use windows_sys::Win32::Foundation::{
    ERROR_BROKEN_PIPE, ERROR_IO_PENDING, ERROR_NO_DATA, ERROR_PIPE_CONNECTED,
    ERROR_PIPE_NOT_CONNECTED, GetLastError, HANDLE, WAIT_TIMEOUT,
};
use windows_sys::Win32::Storage::FileSystem::{ReadFile, WriteFile};
use windows_sys::Win32::System::IO::{
    CancelIoEx, GetOverlappedResult, GetOverlappedResultEx, OVERLAPPED,
};
use windows_sys::Win32::System::Pipes::{ConnectNamedPipe, DisconnectNamedPipe};
use windows_sys::Win32::System::Threading::CreateEventW;

pub(super) struct Server<'a> {
    pipe: OwnedHandle,
    event: OwnedHandle,
    stop: &'a AtomicBool,
}

enum Operation<'a> {
    Connect,
    Read(&'a mut [u8]),
    Write(&'a [u8]),
}

// If we stop, time out or unwind while I/O is pending, cancellation alone
// does not release the kernel's references. Wait even if CancelIoEx loses
// the race with normal completion. No append is ever resubmitted.
struct Pending {
    pipe: HANDLE,
    op: *mut OVERLAPPED,
    active: bool,
}

impl Drop for Pending {
    fn drop(&mut self) {
        if self.active {
            let mut bytes = 0;
            // SAFETY: constructed only by run(), after the OVERLAPPED and
            // before returning its borrowed buffer to the caller.
            unsafe {
                CancelIoEx(self.pipe, self.op);
                GetOverlappedResult(self.pipe, self.op, &mut bytes, 1);
            }
        }
    }
}

impl<'a> Server<'a> {
    pub(super) fn new(pipe: OwnedHandle, stop: &'a AtomicBool) -> io::Result<Self> {
        // SAFETY: unnamed manual-reset event with no inherited handle.
        let raw = unsafe { CreateEventW(null(), 1, 0, null()) };
        if raw.is_null() {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: the handle was just created and has one owner.
        let event = unsafe { OwnedHandle::from_raw_handle(raw) };
        Ok(Self { pipe, event, stop })
    }

    pub(super) fn connect(&mut self) -> io::Result<bool> {
        match self.run(Operation::Connect, None) {
            Ok(_) => Ok(true),
            Err(e) => match e.raw_os_error().map(|c| c as u32) {
                // A client can arrive or close before ConnectNamedPipe.
                Some(ERROR_PIPE_CONNECTED) => Ok(true),
                Some(ERROR_NO_DATA | ERROR_BROKEN_PIPE) => Ok(false),
                _ if self.stop.load(Ordering::SeqCst) => Ok(false),
                _ => Err(e),
            },
        }
    }

    pub(super) fn disconnect(&mut self) -> io::Result<()> {
        // SAFETY: run() has drained the last operation on this pipe.
        if unsafe { DisconnectNamedPipe(self.pipe.as_raw_handle()) } == 0 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(ERROR_PIPE_NOT_CONNECTED as i32) {
                return Err(error);
            }
        }
        Ok(())
    }

    pub(super) fn read_exact(&mut self, mut data: &mut [u8]) -> io::Result<()> {
        let end = Instant::now() + IO_DEADLINE;
        while !data.is_empty() {
            let n = self.run(Operation::Read(data), Some(end))?;
            if n == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            data = &mut data[n..];
        }
        Ok(())
    }

    pub(super) fn write_all(&mut self, mut data: &[u8]) -> io::Result<()> {
        let end = Instant::now() + IO_DEADLINE;
        while !data.is_empty() {
            let n = self.run(Operation::Write(data), Some(end))?;
            if n == 0 {
                return Err(io::ErrorKind::WriteZero.into());
            }
            data = &data[n..];
        }
        Ok(())
    }

    fn wait_ms(&self, end: Option<Instant>) -> io::Result<u32> {
        if self.stop.load(Ordering::SeqCst) {
            return Err(io::ErrorKind::Interrupted.into());
        }
        let Some(end) = end else { return Ok(50) };
        let remaining = end.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        Ok(remaining.as_millis().clamp(1, 50) as u32)
    }

    fn run(&mut self, mut operation: Operation<'_>, end: Option<Instant>) -> io::Result<usize> {
        self.wait_ms(end)?;
        let pipe = self.pipe.as_raw_handle();
        let mut state = OVERLAPPED {
            hEvent: self.event.as_raw_handle(),
            ..Default::default()
        };
        let op = &raw mut state;
        // SAFETY: all buffers are bounded by the protocol frame limit. We
        // keep them and the unmoved state alive until completion, including
        // on cancellation. Windows resets the event when starting pending I/O.
        let ok = unsafe {
            match &mut operation {
                Operation::Connect => ConnectNamedPipe(pipe, op),
                Operation::Read(buf) => {
                    ReadFile(pipe, buf.as_mut_ptr(), buf.len() as u32, null_mut(), op)
                }
                Operation::Write(buf) => {
                    WriteFile(pipe, buf.as_ptr(), buf.len() as u32, null_mut(), op)
                }
            }
        };
        let mut bytes = 0;
        if ok != 0 {
            // Connect has no byte count. Read/write completed synchronously.
            if matches!(operation, Operation::Connect) {
                return Ok(0);
            }
            // SAFETY: this call completed inline with this OVERLAPPED.
            if unsafe { GetOverlappedResult(pipe, op, &mut bytes, 0) } == 0 {
                return Err(io::Error::last_os_error());
            }
            return Ok(bytes as usize);
        }
        // SAFETY: read the initiating call's error before any other Win32 call.
        let code = unsafe { GetLastError() };
        if code != ERROR_IO_PENDING {
            return Err(io::Error::from_raw_os_error(code as i32));
        }
        let mut pending = Pending {
            pipe,
            op,
            active: true,
        };
        loop {
            let ms = self.wait_ms(end)?;
            // SAFETY: the unique pipe, event, state and buffer are still live.
            if unsafe { GetOverlappedResultEx(pipe, op, &mut bytes, ms, 0) } != 0 {
                pending.active = false;
                return Ok(bytes as usize);
            }
            let err = io::Error::last_os_error();
            if err.raw_os_error() != Some(WAIT_TIMEOUT as i32) {
                return Err(err);
            }
        }
    }
}
