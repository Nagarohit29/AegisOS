use aegis_runtime::http_server::{DEFAULT_LOCAL_PORT, serve_local};
use std::process::ExitCode;

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let mut port = DEFAULT_LOCAL_PORT;

    while let Some(argument) = args.next() {
        match argument.as_str() {
            "--port" => {
                let Some(value) = args.next() else {
                    eprintln!("Missing value after --port");
                    return ExitCode::from(2);
                };
                match value.parse::<u16>() {
                    Ok(value) if value != 0 => port = value,
                    _ => {
                        eprintln!("Port must be an integer between 1 and 65535");
                        return ExitCode::from(2);
                    }
                }
            }
            "--help" | "-h" => {
                println!("AegisOS local agent gateway");
                println!("Usage: aegis-agentd [--port PORT]");
                println!("Binds to 127.0.0.1 only. No service or auto-start is installed.");
                return ExitCode::SUCCESS;
            }
            _ => {
                eprintln!("Unknown argument: {argument}");
                return ExitCode::from(2);
            }
        }
    }

    match serve_local(port) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("AegisOS gateway could not start: {error}");
            ExitCode::FAILURE
        }
    }
}
