//! Disposable hosted-Windows proof. Only this example registers test callbacks.
//! The normal service binaries never accept these arguments or issue grants.
#[cfg(not(windows))]
fn main() {}

#[cfg(windows)]
fn main() -> std::io::Result<()> {
    pilot::run()
}

#[cfg(windows)]
mod pilot {
    use aegis_audit::{
        identity,
        managed::isolated::{self, Pair},
        service,
    };
    use aegis_core::{Capability, now_unix_ms};
    use aegis_mutation_broker::workspace::{Action, CONTRACT, Caller, ManagedBroker};
    use aegis_runtime::{agent_store::AgentStore, session_context::SessionContext};
    use std::{fs, io, path::Path, sync::atomic::Ordering, time::Duration};

    fn check(value: bool) -> io::Result<()> {
        if value {
            Ok(())
        } else {
            Err(io::Error::other("pilot check failed"))
        }
    }
    fn failure(e: impl std::fmt::Debug) -> io::Error {
        io::Error::other(format!("{e:?}"))
    }
    fn exercise(root: &Path, pair: Pair, mode: &str) -> io::Result<()> {
        let agents = root.join("agents");
        let create = mode == "new";
        let mut registry = AgentStore::load(&agents)?;
        let restore = root.join("recovered");
        let active = if mode == "restore" {
            let checkpoint = std::env::current_exe()?.with_file_name("checkpoint.json");
            let trusted = serde_json::from_slice(&fs::read(checkpoint)?).map_err(failure)?;
            fs::create_dir(&restore)?;
            ManagedBroker::restore_isolated(root, &restore, &trusted, pair.clone())
                .map_err(failure)?;
            &restore
        } else {
            root
        };
        let mut broker = ManagedBroker::start_isolated(active, &agents, create, pair.clone())
            .map_err(failure)?;
        if create {
            // A synthetic user session and a disposable agent. No token leaves this process.
            let enrolled = registry
                .create_agent("disposable", &[Capability::SystemInfoRead])
                .map_err(failure)?;
            let session =
                SessionContext::for_process(enrolled.id.clone(), "S-1-5-21-100", 7, "pilot")
                    .map_err(failure)?;
            let caller = Caller {
                token: &enrolled.token,
                session: &session,
                contract: CONTRACT,
            };
            let inbox = root.join("managed-v2/inbox/in-received.bin");
            let outbox = root.join("managed-v2/outbox/out-approved.bin");
            fs::write(&inbox, b"synthetic")?;
            for (action, op, base) in [
                (Action::ImportFile("received".into()), "first", 0),
                (Action::Export("approved".into()), "second", 1),
            ] {
                check(
                    broker
                        .review_transfer(&caller, "report", op, action.clone(), base)
                        .is_err(),
                )?;
                broker
                    .grant(
                        &session,
                        "report",
                        action.clone(),
                        (now_unix_ms() + 120000) as i64,
                    )
                    .map_err(failure)?;
                let review = broker
                    .review_transfer(&caller, "report", op, action, base)
                    .map_err(failure)?;
                let (p, key) = broker
                    .approve(&caller, review, Duration::from_secs(60))
                    .map_err(failure)?;
                check(broker.transfer(&caller, &p, &key.secret).map_err(failure)? == 1)?;
                check(broker.status(&caller, &p).map_err(failure)? == 1)?;
            }
            check(fs::read(inbox)? == b"synthetic" && fs::read(outbox)? == b"synthetic")?;
        }
        broker.reconcile().map_err(failure)?;
        if mode == "open" {
            let checkpoint = broker.backup(root).map_err(failure)?;
            fs::write(
                root.join("checkpoint.json"),
                serde_json::to_vec(&checkpoint).map_err(failure)?,
            )?;
        }
        let anchor = isolated::Client::connect(pair)?.anchor()?;
        if mode == "restore" {
            check(
                fs::read_dir(active.join("managed-v2/outbox"))?
                    .next()
                    .is_none(),
            )?;
        }
        check(anchor.completed == 2 && anchor.sequence == 4)
    }

    pub fn run() -> io::Result<()> {
        let exe = std::env::current_exe()?;
        let bin = exe
            .parent()
            .ok_or_else(|| io::Error::other("missing parent"))?;
        let args = std::env::args().collect::<Vec<_>>();
        check(args.len() == 3 && args[2].len() == 32)?;
        let audit = match args[1].as_str() {
            "audit" => true,
            "coordinator" => false,
            _ => return Err(io::Error::other("unknown test role")),
        };
        let service_name = if audit {
            "AegisManagedPilotAudit"
        } else {
            "AegisManagedPilotCoordinator"
        };
        let id = u128::from_str_radix(&args[2], 16).map_err(failure)?;
        let config = fs::read_to_string(bin.join("identities.txt"))?;
        let (coordinator, auditor) = config
            .trim()
            .split_once(' ')
            .ok_or_else(|| io::Error::other("invalid configuration"))?;
        let pair = Pair {
            workspace: id.to_be_bytes(),
            coordinator: coordinator.to_owned(),
            auditor: auditor.to_owned(),
        };
        let mode = fs::read_to_string(bin.join("mode.txt"))?;
        let mode = mode.trim().to_owned();
        check(matches!(mode.as_str(), "new" | "open" | "restore"))?;
        let parent = std::path::PathBuf::from(
            std::env::var_os("ProgramData")
                .ok_or_else(|| io::Error::other("missing ProgramData"))?,
        )
        .join(format!("AegisManagedPilot-{id:032x}"));
        let root = parent.join(&args[1]);
        let peer = parent.join(if audit { "coordinator" } else { "audit" });
        service::dispatch(service_name, move |stop, ready| {
            let my_sid = identity::current_process_sid()?;
            check(
                my_sid
                    == *if audit {
                        &pair.auditor
                    } else {
                        &pair.coordinator
                    },
            )?;
            let status = root.join("result.txt");
            fs::write(&status, "identity")?;
            check(
                matches!(fs::File::open(peer.join("sentinel")),Err(e) if e.kind()==io::ErrorKind::PermissionDenied),
            )?;
            check(
                matches!(fs::OpenOptions::new().write(true).open(&exe),Err(e) if e.kind()==io::ErrorKind::PermissionDenied),
            )?;
            check(
                matches!(fs::OpenOptions::new().write(true).open(exe.with_file_name("identities.txt")),Err(e) if e.kind()==io::ErrorKind::PermissionDenied),
            )?;
            fs::write(&status, "isolation")?;
            let result = if audit {
                isolated::serve(&pair, &root.join("journal"), mode == "new", stop, &|| {
                    if fs::write(&status, format!("ready-{mode}")).is_ok() {
                        ready()
                    }
                })
            } else {
                exercise(&root, pair.clone(), &mode).and_then(|_| {
                    fs::write(&status, format!("verified-{mode}"))?;
                    ready();
                    while !stop.load(Ordering::SeqCst) {
                        std::thread::sleep(Duration::from_millis(50))
                    }
                    Ok(())
                })
            };
            if let Err(ref error) = result {
                // The launcher reads only fixed diagnostic categories.
                let _ = fs::write(
                    status,
                    format!(
                        "failure-{:?}-{}",
                        error.kind(),
                        error.raw_os_error().unwrap_or_default()
                    ),
                );
            }
            result
        })
    }
}
