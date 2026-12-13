//! Shared lifecycle for the two single-service broker executables.

use std::ffi::c_void;
use std::io;
use std::sync::atomic::{AtomicBool, AtomicPtr, Ordering};
use std::sync::{Arc, OnceLock};
use windows_sys::Win32::System::Services::{
    RegisterServiceCtrlHandlerExW, SERVICE_ACCEPT_STOP, SERVICE_CONTROL_STOP, SERVICE_RUNNING,
    SERVICE_START_PENDING, SERVICE_STATUS, SERVICE_STOP_PENDING, SERVICE_STOPPED,
    SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS, SetServiceStatus, StartServiceCtrlDispatcherW,
};

type RunBroker = dyn Fn(Arc<AtomicBool>, &dyn Fn()) -> io::Result<()> + Send + Sync;

struct Service {
    name: Vec<u16>,
    run: Box<RunBroker>,
    stop: Arc<AtomicBool>,
}

static SERVICE: OnceLock<Service> = OnceLock::new();
static STATUS_HANDLE: AtomicPtr<c_void> = AtomicPtr::new(std::ptr::null_mut());

/// Register one broker in this process. Signal readiness only after broker
/// initialization and identity checks succeed, then serve until stop is set.
pub fn dispatch(
    name: &'static str,
    run: impl Fn(Arc<AtomicBool>, &dyn Fn()) -> io::Result<()> + Send + Sync + 'static,
) -> io::Result<()> {
    let mut name: Vec<u16> = name.encode_utf16().chain(Some(0)).collect();
    SERVICE
        .set(Service {
            name: name.clone(),
            run: Box::new(run),
            stop: Arc::new(AtomicBool::new(false)),
        })
        .map_err(|_| io::Error::other("service already initialized"))?;
    let table = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: name.as_mut_ptr(),
            lpServiceProc: Some(service_main),
        },
        SERVICE_TABLE_ENTRYW::default(),
    ];
    // The table and terminated name remain alive for the blocking dispatch call.
    if unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn status(state: u32, failed: bool) -> SERVICE_STATUS {
    let pending = matches!(state, SERVICE_START_PENDING | SERVICE_STOP_PENDING);
    SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: state,
        dwControlsAccepted: if state == SERVICE_RUNNING {
            SERVICE_ACCEPT_STOP
        } else {
            0
        },
        dwWin32ExitCode: u32::from(failed),
        dwServiceSpecificExitCode: 0,
        dwCheckPoint: u32::from(pending),
        dwWaitHint: if pending { 10_000 } else { 0 },
    }
}

fn run_service(run: &RunBroker, stop: Arc<AtomicBool>, report: impl Fn(SERVICE_STATUS)) {
    report(status(SERVICE_START_PENDING, false));
    let result = run(stop, &|| report(status(SERVICE_RUNNING, false)));
    report(status(SERVICE_STOPPED, result.is_err()));
}

unsafe extern "system" fn service_main(_argc: u32, _argv: *mut windows_sys::core::PWSTR) {
    let Some(service) = SERVICE.get() else { return };
    let handle = unsafe {
        RegisterServiceCtrlHandlerExW(
            service.name.as_ptr(),
            Some(service_handler),
            std::ptr::null(),
        )
    };
    if handle.is_null() {
        return;
    }
    STATUS_HANDLE.store(handle, Ordering::SeqCst);
    run_service(&*service.run, Arc::clone(&service.stop), |status| unsafe {
        SetServiceStatus(handle, &status);
    });
    STATUS_HANDLE.store(std::ptr::null_mut(), Ordering::SeqCst);
}

unsafe extern "system" fn service_handler(
    control: u32,
    _event_type: u32,
    _event_data: *mut c_void,
    _context: *mut c_void,
) -> u32 {
    if control == SERVICE_CONTROL_STOP {
        if let Some(service) = SERVICE.get() {
            service.stop.store(true, Ordering::SeqCst);
        }
        let handle = STATUS_HANDLE.load(Ordering::SeqCst);
        if !handle.is_null() {
            unsafe { SetServiceStatus(handle, &status(SERVICE_STOP_PENDING, false)) };
        }
    }
    0
}

#[cfg(test)]
#[path = "../tests/support/service_controls.rs"]
mod control_tests;

#[cfg(test)]
mod tests {
    use super::{
        Arc, AtomicBool, Ordering, SERVICE_ACCEPT_STOP, SERVICE_RUNNING, SERVICE_START_PENDING,
        SERVICE_STOP_PENDING, SERVICE_STOPPED, run_service, status,
    };
    use std::cell::RefCell;

    #[test]
    fn initialization_failure_never_reports_running() {
        let events = RefCell::new(Vec::new());
        run_service(
            &|_, _| Err(std::io::Error::other("init failed")),
            Arc::new(AtomicBool::new(false)),
            |s| {
                events.borrow_mut().push((
                    s.dwCurrentState,
                    s.dwControlsAccepted,
                    s.dwWin32ExitCode,
                ))
            },
        );
        assert_eq!(
            events.into_inner(),
            [(SERVICE_START_PENDING, 0, 0), (SERVICE_STOPPED, 0, 1)]
        );
    }

    #[test]
    fn only_running_broker_accepts_stop() {
        let events = RefCell::new(Vec::new());
        let stop = Arc::new(AtomicBool::new(false));
        run_service(
            &|flag, ready| {
                assert!(!flag.load(Ordering::SeqCst));
                ready();
                assert!(flag.load(Ordering::SeqCst));
                Ok(())
            },
            Arc::clone(&stop),
            |s| {
                events.borrow_mut().push((
                    s.dwCurrentState,
                    s.dwControlsAccepted,
                    s.dwWin32ExitCode,
                ));
                if s.dwCurrentState == SERVICE_RUNNING {
                    stop.store(true, Ordering::SeqCst);
                }
            },
        );
        assert_eq!(
            events.into_inner(),
            [
                (SERVICE_START_PENDING, 0, 0),
                (SERVICE_RUNNING, SERVICE_ACCEPT_STOP, 0),
                (SERVICE_STOPPED, 0, 0)
            ]
        );
        let pending = status(SERVICE_STOP_PENDING, false);
        assert_eq!(
            (
                pending.dwControlsAccepted,
                pending.dwCheckPoint,
                pending.dwWaitHint
            ),
            (0, 1, 10_000)
        );
    }
}
