#[cfg(windows)]
use aegis_audit::AuditStore;
use aegis_audit::pipe::DEFAULT_PIPE_NAME;
#[cfg(windows)]
use aegis_audit::pipe::serve_named_pipe;
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Clone)]
struct BrokerConfig {
    data_dir: PathBuf,
    client_sid: String,
    pipe_name: String,
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("AegisOS audit broker: {error}");
            ExitCode::FAILURE
        }
    }
}

fn parse_args() -> std::io::Result<(bool, bool, BrokerConfig)> {
    let mut args = std::env::args().skip(1);
    let mut service = false;
    let mut console = false;
    let mut verify = false;
    let mut data_dir: Option<PathBuf> = None;
    let mut client_sid: Option<String> = None;
    let mut pipe_name = DEFAULT_PIPE_NAME.to_owned();

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--service" => service = true,
            "--console" => console = true,
            "--verify" => verify = true,
            "--data-dir" => {
                data_dir = Some(args.next().map(PathBuf::from).ok_or_else(|| {
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "--data-dir requires a path",
                    )
                })?);
            }
            "--client-sid" => {
                client_sid = Some(args.next().ok_or_else(|| {
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "--client-sid requires a SID",
                    )
                })?);
            }
            "--pipe-name" => {
                pipe_name = args.next().ok_or_else(|| {
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "--pipe-name requires a name",
                    )
                })?;
            }
            "--help" | "-h" => {
                println!("AegisOS authenticated audit broker");
                println!(
                    "Usage: aegis-audit-broker --console|--service --data-dir PATH --client-sid SID [--pipe-name NAME] | --verify --data-dir PATH"
                );
                println!(
                    "The broker exposes append-only local IPC; it does not open network listeners."
                );
                return Err(std::io::Error::new(
                    std::io::ErrorKind::Interrupted,
                    "help requested",
                ));
            }
            other => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("unknown argument: {other}"),
                ));
            }
        }
    }

    if service as u8 + console as u8 + verify as u8 != 1 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "select exactly one of --service, --console, or --verify",
        ));
    }
    let data_dir = data_dir.ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "--data-dir is required")
    })?;
    let client_sid = match client_sid {
        Some(sid) => sid,
        None if verify => String::new(),
        None => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "--client-sid is required",
            ));
        }
    };
    Ok((
        service,
        verify,
        BrokerConfig {
            data_dir,
            client_sid,
            pipe_name,
        },
    ))
}

fn run() -> std::io::Result<()> {
    let (service, verify, config) = match parse_args() {
        Ok(value) => value,
        Err(error) if error.kind() == std::io::ErrorKind::Interrupted => return Ok(()),
        Err(error) => return Err(error),
    };

    #[cfg(windows)]
    {
        if service {
            service_dispatcher(config)
        } else if verify {
            verify_store(config)
        } else {
            run_console(config)
        }
    }
    #[cfg(not(windows))]
    {
        let _ = (
            service,
            verify,
            config.data_dir,
            config.client_sid,
            config.pipe_name,
        );
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "the audit broker requires Windows",
        ))
    }
}

#[cfg(windows)]
fn verify_store(config: BrokerConfig) -> std::io::Result<()> {
    let store = open_store(&config)?;
    let guard = store
        .lock()
        .map_err(|_| std::io::Error::other("audit store mutex poisoned"))?;
    println!("audit_archive_verified=true");
    println!("committed_sequence={}", guard.sequence());
    println!("active_segment={}", guard.active_segment());
    println!("head_mac={}", guard.head_mac());
    Ok(())
}

#[cfg(windows)]
fn open_store(
    config: &BrokerConfig,
) -> std::io::Result<std::sync::Arc<std::sync::Mutex<AuditStore>>> {
    use std::sync::{Arc, Mutex};
    std::fs::create_dir_all(&config.data_dir)?;
    let key = aegis_audit::protected_key::load_or_create(&config.data_dir)?;
    let store = AuditStore::open(&config.data_dir, key)?;
    Ok(Arc::new(Mutex::new(store)))
}

#[cfg(windows)]
fn run_console(config: BrokerConfig) -> std::io::Result<()> {
    let store = open_store(&config)?;
    println!("AegisOS audit broker ready on {}", config.pipe_name);
    println!("Console test mode only; client SID: {}", config.client_sid);
    serve_named_pipe(
        store,
        &config.pipe_name,
        &config.client_sid,
        std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
    )
}

#[cfg(windows)]
static SERVICE_CONFIG: std::sync::OnceLock<BrokerConfig> = std::sync::OnceLock::new();
#[cfg(windows)]
static STOP_REQUESTED: std::sync::OnceLock<std::sync::Arc<std::sync::atomic::AtomicBool>> =
    std::sync::OnceLock::new();
#[cfg(windows)]
static STATUS_HANDLE: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

#[cfg(windows)]
fn service_dispatcher(config: BrokerConfig) -> std::io::Result<()> {
    use windows_sys::Win32::System::Services::{SERVICE_TABLE_ENTRYW, StartServiceCtrlDispatcherW};

    SERVICE_CONFIG
        .set(config)
        .map_err(|_| std::io::Error::other("service config already initialized"))?;
    STOP_REQUESTED
        .set(std::sync::Arc::new(std::sync::atomic::AtomicBool::new(
            false,
        )))
        .map_err(|_| std::io::Error::other("service stop state already initialized"))?;

    let mut service_name: Vec<u16> = "AegisAuditBroker".encode_utf16().chain(Some(0)).collect();
    let table = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: service_name.as_mut_ptr(),
            lpServiceProc: Some(service_main),
        },
        SERVICE_TABLE_ENTRYW::default(),
    ];
    let ok = unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) };
    if ok == 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(())
    }
}

#[cfg(windows)]
unsafe extern "system" fn service_main(_argc: u32, _argv: *mut windows_sys::core::PWSTR) {
    use windows_sys::Win32::System::Services::{
        RegisterServiceCtrlHandlerExW, SERVICE_ACCEPT_STOP, SERVICE_RUNNING, SERVICE_START_PENDING,
        SERVICE_STATUS, SERVICE_STOPPED, SERVICE_WIN32_OWN_PROCESS, SetServiceStatus,
    };

    let name: Vec<u16> = "AegisAuditBroker".encode_utf16().chain(Some(0)).collect();
    let status_handle = unsafe {
        RegisterServiceCtrlHandlerExW(name.as_ptr(), Some(service_handler), std::ptr::null())
    };
    if status_handle.is_null() {
        return;
    }
    STATUS_HANDLE.store(status_handle as usize, std::sync::atomic::Ordering::SeqCst);

    let mut status = SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: SERVICE_START_PENDING,
        dwControlsAccepted: 0,
        dwWin32ExitCode: 0,
        dwServiceSpecificExitCode: 0,
        dwCheckPoint: 1,
        dwWaitHint: 10_000,
    };
    unsafe {
        SetServiceStatus(status_handle, &status);
    }

    let result = (|| {
        let config = SERVICE_CONFIG
            .get()
            .cloned()
            .ok_or_else(|| std::io::Error::other("service configuration unavailable"))?;
        let store = open_store(&config)?;
        status.dwCurrentState = SERVICE_RUNNING;
        status.dwControlsAccepted = SERVICE_ACCEPT_STOP;
        status.dwCheckPoint = 0;
        status.dwWaitHint = 0;
        unsafe {
            SetServiceStatus(status_handle, &status);
        }
        let stop = STOP_REQUESTED
            .get()
            .cloned()
            .ok_or_else(|| std::io::Error::other("service stop state unavailable"))?;
        serve_named_pipe(store, &config.pipe_name, &config.client_sid, stop)
    })();

    status.dwCurrentState = SERVICE_STOPPED;
    status.dwControlsAccepted = 0;
    status.dwWin32ExitCode = if result.is_ok() { 0 } else { 1 };
    status.dwCheckPoint = 0;
    status.dwWaitHint = 0;
    unsafe {
        SetServiceStatus(status_handle, &status);
    }
}

#[cfg(windows)]
unsafe extern "system" fn service_handler(
    control: u32,
    _event_type: u32,
    _event_data: *mut core::ffi::c_void,
    _context: *mut core::ffi::c_void,
) -> u32 {
    use windows_sys::Win32::System::Services::{
        SERVICE_CONTROL_STOP, SERVICE_STATUS, SERVICE_STOP_PENDING, SERVICE_WIN32_OWN_PROCESS,
        SetServiceStatus,
    };
    if control == SERVICE_CONTROL_STOP {
        if let Some(stop) = STOP_REQUESTED.get() {
            stop.store(true, std::sync::atomic::Ordering::SeqCst);
        }
        let handle =
            STATUS_HANDLE.load(std::sync::atomic::Ordering::SeqCst) as *mut core::ffi::c_void;
        if !handle.is_null() {
            let status = SERVICE_STATUS {
                dwServiceType: SERVICE_WIN32_OWN_PROCESS,
                dwCurrentState: SERVICE_STOP_PENDING,
                dwControlsAccepted: 0,
                dwWin32ExitCode: 0,
                dwServiceSpecificExitCode: 0,
                dwCheckPoint: 1,
                dwWaitHint: 10_000,
            };
            unsafe {
                SetServiceStatus(handle, &status);
            }
        }
    }
    0
}
