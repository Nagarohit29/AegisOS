#[cfg(windows)]
use aegis_audit::pipe::BrokerAuditClient;
use aegis_audit::pipe::DEFAULT_PIPE_NAME as AUDIT_PIPE_NAME;
use aegis_mutation_broker::DEFAULT_PIPE_NAME;
#[cfg(windows)]
use aegis_mutation_broker::{BrokerConfig, MutationBroker};
use std::path::PathBuf;
use std::process::ExitCode;
#[cfg(windows)]
use std::sync::{Arc, atomic::AtomicBool};

#[derive(Clone)]
#[cfg_attr(not(windows), allow(dead_code))]
struct BrokerArguments {
    data_dir: PathBuf,
    client_sid: String,
    service_sid: String,
    pipe_name: String,
    audit_pipe_name: String,
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("AegisOS mutation broker: {error}");
            ExitCode::FAILURE
        }
    }
}

fn parse_args() -> std::io::Result<(bool, bool, BrokerArguments)> {
    let mut args = std::env::args().skip(1);
    let mut service = false;
    let mut console = false;
    let mut verify = false;
    let mut data_dir = None;
    let mut client_sid = None;
    let mut service_sid = None;
    let mut pipe_name = DEFAULT_PIPE_NAME.to_owned();
    let mut audit_pipe_name = AUDIT_PIPE_NAME.to_owned();

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--service" => service = true,
            "--console" => console = true,
            "--verify" => verify = true,
            "--data-dir" => {
                data_dir = Some(PathBuf::from(args.next().ok_or_else(|| {
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "--data-dir requires a path",
                    )
                })?));
            }
            "--client-sid" => {
                client_sid = Some(args.next().ok_or_else(|| {
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "--client-sid requires a SID",
                    )
                })?);
            }
            "--service-sid" => {
                service_sid = Some(args.next().ok_or_else(|| {
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "--service-sid requires a SID",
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
            "--audit-pipe-name" => {
                audit_pipe_name = args.next().ok_or_else(|| {
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "--audit-pipe-name requires a name",
                    )
                })?;
            }
            "--help" | "-h" => {
                println!("AegisOS isolated mutation broker");
                println!(
                    "Usage: aegis-mutation-broker --console|--service --data-dir PATH --client-sid SID --service-sid SID [--pipe-name NAME] [--audit-pipe-name NAME] | --verify --data-dir PATH"
                );
                println!(
                    "The mutation gate is disabled by default; this service does not enable live-user mutation."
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
        Some(value) => value,
        None if verify => String::new(),
        None => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "--client-sid is required",
            ));
        }
    };
    let service_sid = match service_sid {
        Some(value) => value,
        None if verify => String::new(),
        None => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "--service-sid is required",
            ));
        }
    };
    Ok((
        service,
        verify,
        BrokerArguments {
            data_dir,
            client_sid,
            service_sid,
            pipe_name,
            audit_pipe_name,
        },
    ))
}

fn run() -> std::io::Result<()> {
    let (service, verify, arguments) = match parse_args() {
        Ok(value) => value,
        Err(error) if error.kind() == std::io::ErrorKind::Interrupted => return Ok(()),
        Err(error) => return Err(error),
    };
    #[cfg(windows)]
    {
        if verify {
            std::fs::create_dir_all(&arguments.data_dir)?;
            aegis_mutation_broker::verify_default_gate()?;
            println!(
                "mutation_broker_data_verified={}",
                arguments.data_dir.display()
            );
            println!("mutation_gate=disabled_by_default");
            println!("network_listener=none");
            return Ok(());
        }
        if service {
            return service_dispatcher(arguments);
        }
        run_console(arguments)
    }
    #[cfg(not(windows))]
    {
        let _ = (service, verify, arguments);
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "the mutation broker requires Windows",
        ))
    }
}

#[cfg(windows)]
fn run_console(arguments: BrokerArguments) -> std::io::Result<()> {
    std::fs::create_dir_all(&arguments.data_dir)?;
    let config = BrokerConfig::new(
        false,
        arguments.client_sid,
        arguments.service_sid,
        arguments.pipe_name,
    )?;
    let broker = Arc::new(MutationBroker::new(config));
    let actual_sid = aegis_mutation_broker::current_process_sid()?;
    broker
        .validate_service_identity(&actual_sid)
        .map_err(|error| std::io::Error::new(std::io::ErrorKind::PermissionDenied, error.code()))?;
    let audit = Arc::new(BrokerAuditClient::new(arguments.audit_pipe_name));
    println!(
        "AegisOS mutation broker ready on {}",
        broker.config().pipe_name
    );
    println!("Mutation gate: disabled by default; no live-user mutation is enabled.");
    aegis_mutation_broker::serve_named_pipe(broker, audit, Arc::new(AtomicBool::new(false)))
}

#[cfg(windows)]
static SERVICE_ARGUMENTS: std::sync::OnceLock<BrokerArguments> = std::sync::OnceLock::new();
#[cfg(windows)]
static STOP_REQUESTED: std::sync::OnceLock<Arc<AtomicBool>> = std::sync::OnceLock::new();
#[cfg(windows)]
static STATUS_HANDLE: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

#[cfg(windows)]
fn service_dispatcher(arguments: BrokerArguments) -> std::io::Result<()> {
    use windows_sys::Win32::System::Services::{SERVICE_TABLE_ENTRYW, StartServiceCtrlDispatcherW};
    SERVICE_ARGUMENTS
        .set(arguments)
        .map_err(|_| std::io::Error::other("service arguments already initialized"))?;
    STOP_REQUESTED
        .set(Arc::new(AtomicBool::new(false)))
        .map_err(|_| std::io::Error::other("service stop state already initialized"))?;
    let mut service_name: Vec<u16> = "AegisMutationBroker"
        .encode_utf16()
        .chain(Some(0))
        .collect();
    let table = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: service_name.as_mut_ptr(),
            lpServiceProc: Some(service_main),
        },
        SERVICE_TABLE_ENTRYW::default(),
    ];
    if unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) } == 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(windows)]
unsafe extern "system" fn service_main(_argc: u32, _argv: *mut windows_sys::core::PWSTR) {
    use windows_sys::Win32::System::Services::{
        RegisterServiceCtrlHandlerExW, SERVICE_ACCEPT_STOP, SERVICE_RUNNING, SERVICE_START_PENDING,
        SERVICE_STATUS, SERVICE_STOPPED, SERVICE_WIN32_OWN_PROCESS, SetServiceStatus,
    };
    let name: Vec<u16> = "AegisMutationBroker"
        .encode_utf16()
        .chain(Some(0))
        .collect();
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
        let arguments = SERVICE_ARGUMENTS
            .get()
            .cloned()
            .ok_or_else(|| std::io::Error::other("service arguments unavailable"))?;
        std::fs::create_dir_all(&arguments.data_dir)?;
        let config = BrokerConfig::new(
            false,
            arguments.client_sid,
            arguments.service_sid,
            arguments.pipe_name,
        )?;
        let broker = Arc::new(MutationBroker::new(config));
        let actual_sid = aegis_mutation_broker::current_process_sid()?;
        broker
            .validate_service_identity(&actual_sid)
            .map_err(|error| {
                std::io::Error::new(std::io::ErrorKind::PermissionDenied, error.code())
            })?;
        let audit = Arc::new(BrokerAuditClient::new(arguments.audit_pipe_name));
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
        aegis_mutation_broker::serve_named_pipe(broker, audit, stop)
    })();
    status.dwCurrentState = SERVICE_STOPPED;
    status.dwControlsAccepted = 0;
    status.dwWin32ExitCode = if result.is_ok() { 0 } else { 1 };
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
