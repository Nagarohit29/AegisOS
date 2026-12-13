use super::tests::{config, request, test_root};
use super::*;

#[test]
fn authorization_alone_never_reports_a_committed_change() {
    let broker = MutationBroker::new(config(true));
    let request = request(test_root());
    let peer = PipePeerIdentity::authenticated_local(&request.user_sid);
    assert_eq!(
        broker.validate_service_identity(&broker.config().service_sid),
        Ok(())
    );
    let response = broker.process(&request, &peer, 1_000);
    assert_eq!(response.request_id, request.request_id);
    assert_eq!(response.status, BrokerStatus::Unavailable);
    assert_eq!(response.code, "mutation_execution_unavailable");
    let event = broker.audit_event(&request, &response, 1_001);
    assert_eq!(
        event,
        AuditEvent {
            timestamp_unix_ms: 1_001,
            request_id: request.request_id,
            agent_id: request.agent_id,
            capability: Capability::FileMutation,
            phase: AuditPhase::Execution,
            decision: PolicyDecision::Allow,
            outcome: Some(response.code),
        }
    );
}

#[test]
fn refusals_have_stable_codes_and_bounded_audit_identifiers() {
    let broker = MutationBroker::new(config(true));
    let mut request = request(test_root());
    let peer = PipePeerIdentity::authenticated_local(&request.user_sid);
    request.deadline_unix_ms = 1_000;
    let expired = broker.process(&request, &peer, 1_000);
    assert_eq!(expired.status, BrokerStatus::Rejected);
    assert_eq!(expired.code, "mutation_deadline_expired");

    request.request_id = "x".repeat(MAX_ID_BYTES + 1);
    request.agent_id = "invalid\nagent".into();
    let rejected = broker.process(&request, &peer, 900);
    assert_eq!(rejected.status, BrokerStatus::Rejected);
    assert_eq!(rejected.request_id, "mutation-broker");
    assert_eq!(rejected.code, "mutation_request_invalid");
    let event = broker.audit_event(&request, &rejected, 901);
    assert_eq!(event.request_id, rejected.request_id);
    assert_eq!(event.agent_id, "mutation-broker");
    assert_eq!(event.decision, PolicyDecision::Deny(rejected.code.clone()));
    assert_eq!(event.outcome, Some(rejected.code));
    assert_eq!(
        classify_execution_code("mutation_disabled"),
        BrokerStatus::Disabled
    );
    assert_eq!(classify_execution_code("unknown"), BrokerStatus::Rejected);
}

#[test]
fn staged_and_quarantined_plans_require_the_matching_artifact() {
    let broker = MutationBroker::new(config(true));
    let root = test_root();
    for action in [
        FilesystemMutationAction::Create,
        FilesystemMutationAction::Replace,
        FilesystemMutationAction::Delete,
    ] {
        let mut item = request(root.clone());
        let peer = PipePeerIdentity::authenticated_local(&item.user_sid);
        item.plan.action = action;
        if action == FilesystemMutationAction::Delete {
            item.plan.destination_path = None;
        } else {
            item.plan.source_path = None;
        }
        item.plan_digest = plan_digest(&item.plan).unwrap();
        assert_eq!(
            broker.authorize(&item, &peer, 1_000),
            Err(BrokerError::InvalidRequest)
        );
        if action == FilesystemMutationAction::Delete {
            item.plan.quarantine_path = Some(root.join("quarantine"));
        } else {
            item.plan.staged_artifact_path = Some(root.join("staged"));
        }
        if action == FilesystemMutationAction::Replace {
            item.plan_digest = plan_digest(&item.plan).unwrap();
            assert_eq!(
                broker.authorize(&item, &peer, 1_000),
                Err(BrokerError::InvalidRequest)
            );
            item.plan.expected_destination = Some(aegis_core::MutationPathIdentity {
                volume_serial: 1,
                file_index: 2,
                byte_length: 3,
                is_directory: false,
                is_reparse: false,
                readonly: false,
            });
            item.plan_digest = plan_digest(&item.plan).unwrap();
            assert_eq!(
                broker.authorize(&item, &peer, 1_000),
                Err(BrokerError::InvalidRequest)
            );
            item.plan.replacement = Some(aegis_core::ReplacementBinding {
                destination_version: [1; 32],
                staged_file_index: 7,
                staged_sha256: [2; 32],
                staged_len: 3,
            });
        }
        item.plan_digest = plan_digest(&item.plan).unwrap();
        assert_eq!(
            broker.authorize(&item, &peer, 1_000).unwrap().plan,
            item.plan
        );
    }
}

#[cfg(windows)]
mod windows {
    use super::*;
    use aegis_audit::pipe::{BrokerAuditClient, LOCAL_CLIENT_ACCESS, current_app_container_sid};
    use std::fs::{File, OpenOptions};
    use std::io::{Read, Write};
    use std::os::windows::fs::OpenOptionsExt;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, mpsc};
    use std::thread;
    use std::time::{Duration, Instant};

    fn connect(name: &str) -> File {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            match OpenOptions::new()
                .access_mode(LOCAL_CLIENT_ACCESS)
                .open(name)
            {
                Ok(pipe) => return pipe,
                Err(error)
                    if matches!(error.raw_os_error(), Some(2 | 231))
                        && Instant::now() < deadline =>
                {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(error) => panic!("test pipe did not become available: {error}"),
            }
        }
    }

    fn exchange(name: &str, payload: &[u8]) -> MutationBrokerResponse {
        let mut pipe = connect(name);
        pipe.write_all(&(payload.len() as u32).to_le_bytes())
            .unwrap();
        pipe.write_all(payload).unwrap();
        let mut header = [0; 4];
        pipe.read_exact(&mut header).unwrap();
        let length = u32::from_le_bytes(header) as usize;
        assert!((1..=MAX_FRAME_BYTES).contains(&length));
        let mut bytes = vec![0; length];
        pipe.read_exact(&mut bytes).unwrap();
        pipe.write_all(&[1]).unwrap();
        serde_json::from_slice(&bytes).unwrap()
    }

    #[test]
    fn isolated_pipe_rejects_bad_frames_and_refuses_work_without_audit() {
        let name = format!(
            r"\\.\pipe\LOCAL\AegisOS.Mutation.Test.{}.{}",
            std::process::id(),
            aegis_core::now_unix_ms()
        );
        let user = current_process_sid().unwrap();
        // The temporary listener is scoped to this user and, when present, this
        // test process's own container. Never use either installed endpoint.
        let scope = current_app_container_sid()
            .unwrap()
            .unwrap_or_else(|| user.clone());
        let config = BrokerConfig::new(false, user, scope, &name).unwrap();
        let broker = Arc::new(MutationBroker::new(config));
        let audit = Arc::new(BrokerAuditClient::new(format!("{name}.absent")));
        let stop = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&stop);
        let server = thread::spawn(move || serve_named_pipe(broker, audit, flag));
        let (done, completion) = mpsc::channel();
        let client = thread::spawn(move || {
            for frame in [&[][..], b"invalid JSON"] {
                let response = exchange(&name, frame);
                assert_eq!(response.status, BrokerStatus::Rejected);
                assert_eq!(response.code, "mutation_request_invalid");
                assert_eq!(response.request_id, "mutation-broker");
            }
            let item = request(test_root());
            let response = exchange(&name, &serde_json::to_vec(&item).unwrap());
            assert_eq!(response.request_id, item.request_id);
            assert_eq!(response.status, BrokerStatus::Unavailable);
            assert_eq!(response.code, "audit_unavailable");
            done.send(()).unwrap();
        });
        let result = completion.recv_timeout(Duration::from_secs(20));
        stop.store(true, Ordering::SeqCst);
        server.join().unwrap().unwrap();
        client.join().unwrap();
        result.expect("isolated broker did not respond before the deadline");
    }
}
