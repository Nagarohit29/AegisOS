use super::*;
use std::cell::RefCell;
use std::ptr::null_mut;
use windows_sys::Win32::Foundation::ERROR_FAILED_SERVICE_CONTROLLER_CONNECT;
use windows_sys::Win32::System::Services::SERVICE_CONTROL_INTERROGATE;

fn send_control(control: u32) {
    // SAFETY: STOP and INTERROGATE have no event data and this callback ignores
    // its context. This calls only the handler in the current test process.
    let result = unsafe { service_handler(control, 0, null_mut(), null_mut()) };
    assert_eq!(result, 0);
}

#[test]
fn console_dispatch_never_starts_a_broker_and_late_stop_is_safe() {
    // Dispatch is process-wide and single-use. Keep all accesses to SERVICE
    // together here. The test runner was not launched by the service manager.
    let started = Arc::new(AtomicBool::new(false));
    let entered = Arc::clone(&started);
    let error = dispatch("AegisTestBroker", move |_, _| {
        entered.store(true, Ordering::SeqCst);
        Ok(())
    })
    .unwrap_err();
    assert_eq!(
        error.raw_os_error(),
        Some(ERROR_FAILED_SERVICE_CONTROLLER_CONNECT as i32)
    );
    assert!(!started.load(Ordering::SeqCst));
    assert!(STATUS_HANDLE.load(Ordering::SeqCst).is_null());

    let service = SERVICE.get().unwrap();
    assert_eq!(
        service.name,
        "AegisTestBroker\0".encode_utf16().collect::<Vec<_>>()
    );
    let duplicate = dispatch("AnotherTestBroker", |_, _| Ok(())).unwrap_err();
    assert_eq!(duplicate.to_string(), "service already initialized");

    send_control(SERVICE_CONTROL_INTERROGATE);
    assert!(!service.stop.load(Ordering::SeqCst));
    send_control(SERVICE_CONTROL_STOP);
    assert!(service.stop.load(Ordering::SeqCst));
    send_control(SERVICE_CONTROL_STOP);
    assert!(service.stop.load(Ordering::SeqCst));
    assert!(STATUS_HANDLE.load(Ordering::SeqCst).is_null());
}

#[test]
fn failure_after_readiness_reports_stopped_with_an_error() {
    let events = RefCell::new(Vec::new());
    run_service(
        &|_, ready| {
            ready();
            Err(io::Error::other("broker stopped unexpectedly"))
        },
        Arc::new(AtomicBool::new(false)),
        |s| {
            assert_eq!(s.dwServiceType, SERVICE_WIN32_OWN_PROCESS);
            assert_eq!(s.dwServiceSpecificExitCode, 0);
            events.borrow_mut().push((
                s.dwCurrentState,
                s.dwControlsAccepted,
                s.dwWin32ExitCode,
                s.dwCheckPoint,
                s.dwWaitHint,
            ));
        },
    );
    assert_eq!(
        events.into_inner(),
        [
            (SERVICE_START_PENDING, 0, 0, 1, 10_000),
            (SERVICE_RUNNING, SERVICE_ACCEPT_STOP, 0, 0, 0),
            (SERVICE_STOPPED, 0, 1, 0, 0),
        ]
    );
}
