#[cfg(windows)]
use aegis_audit::AuditStore;
use aegis_audit::pipe::DEFAULT_PIPE_NAME;
#[cfg(windows)]
use aegis_audit::pipe::serve_named_pipe;
use std::path::PathBuf;
use std::process::ExitCode;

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

enum Mode {
    Console,
    Service,
    Verify,
    VerifyReadOnly,
}

fn parse_args() -> std::io::Result<(Mode, BrokerConfig)> {
    let mut args = std::env::args().skip(1);
    let mut service = false;
    let mut console = false;
    let mut verify = false;
    let mut read_only = false;
    let mut data_dir: Option<PathBuf> = None;
    let mut client_sid: Option<String> = None;
    let mut pipe_name = DEFAULT_PIPE_NAME.to_owned();

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--service" => service = true,
            "--console" => console = true,
            "--verify" => verify = true,
            "--verify-read-only" => read_only = true,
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
                    "Usage: aegis-audit-broker --console|--service --data-dir PATH --client-sid SID [--pipe-name NAME] | --verify --data-dir PATH | --verify-read-only --data-dir PATH"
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

    let mode = match (service, console, verify, read_only) {
        (true, false, false, false) => Mode::Service,
        (false, true, false, false) => Mode::Console,
        (false, false, true, false) => Mode::Verify,
        (false, false, false, true) => Mode::VerifyReadOnly,
        _ => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                if read_only {
                    "--verify-read-only cannot be combined with another mode"
                } else {
                    "select exactly one of --service, --console, or --verify"
                },
            ));
        }
    };
    let data_dir = data_dir.ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "--data-dir is required")
    })?;
    let client_sid = match client_sid {
        Some(sid) => sid,
        None if verify || read_only => String::new(),
        None => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "--client-sid is required",
            ));
        }
    };
    Ok((
        mode,
        BrokerConfig {
            data_dir,
            client_sid,
            pipe_name,
        },
    ))
}

fn run() -> std::io::Result<()> {
    #[cfg(all(windows, feature = "managed-journal"))]
    if std::env::args_os()
        .skip(1)
        .eq([std::ffi::OsString::from("--workspace-stdio-v2")])
    {
        return aegis_audit::managed::serve();
    }
    let (mode, config) = match parse_args() {
        Ok(value) => value,
        Err(error) if error.kind() == std::io::ErrorKind::Interrupted => return Ok(()),
        Err(error) => return Err(error),
    };

    #[cfg(windows)]
    {
        match mode {
            Mode::Service => service_dispatcher(config),
            Mode::Console => run_console(config),
            Mode::Verify => verify_store(config),
            Mode::VerifyReadOnly => {
                let directory = &config.data_dir;
                let sequence = aegis_audit::protected_key::load_existing(directory)
                    .and_then(|key| AuditStore::verify_read_only(directory, key))
                    .map_err(|_| {
                        std::io::Error::other("archive unavailable or requires recovery")
                    })?;
                println!("audit_archive_verified=true");
                println!("committed_sequence={sequence}");
                Ok(())
            }
        }
    }
    #[cfg(not(windows))]
    {
        let _ = (mode, config.data_dir, config.client_sid, config.pipe_name);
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
    aegis_audit::pipe::serve_console_named_pipe(store, &config.pipe_name, &config.client_sid)
}

#[cfg(windows)]
fn service_dispatcher(config: BrokerConfig) -> std::io::Result<()> {
    aegis_audit::service::dispatch("AegisAuditBroker", move |stop, ready| {
        let store = open_store(&config)?;
        ready();
        serve_named_pipe(store, &config.pipe_name, &config.client_sid, stop)
    })
}
