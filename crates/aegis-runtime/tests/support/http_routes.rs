//! In-process gateway regressions with a private store and a recording audit sink.
use super::*;
use crate::agent_store::EnrolledAgent;
use aegis_core::{AuditEvent, AuditPhase, Capability};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::{fs, path::PathBuf};

const PORT: u16 = 37652;
const OPERATIONS: &str = "/v1/operations";
const LOOKUP: &str = "/v1/approval-session";
const INFO: &str = r#"{"api_version":1,"request_id":"read-1","operation":"system_info"}"#;

#[derive(Clone, Default)]
struct Audit {
    events: Arc<Mutex<Vec<AuditEvent>>>,
    fail_on: Option<AuditPhase>,
}

impl AuditSink for Audit {
    fn append(&self, event: &AuditEvent) -> io::Result<()> {
        self.events.lock().unwrap().push(event.clone());
        if self.fail_on.as_ref() == Some(&event.phase) {
            return Err(io::Error::other("private audit failure"));
        }
        Ok(())
    }
}

type HttpRequest = Request<Full<Bytes>>;

struct Gateway {
    directory: PathBuf,
    agent: EnrolledAgent,
    limits: Arc<Mutex<RateLimiter>>,
    session: GatewaySession,
    audit: Audit,
}

impl Gateway {
    fn new() -> Self {
        let directory = std::env::temp_dir().join(format!(
            "aegisos-http-{}-{}",
            std::process::id(),
            getrandom::u64().unwrap()
        ));
        fs::create_dir(&directory).unwrap();
        let agent = AgentStore::load(&directory)
            .unwrap()
            .create_agent("reader", &[Capability::SystemInfoRead])
            .unwrap();
        Self {
            directory,
            agent,
            limits: Arc::default(),
            session: GatewaySession {
                lookup: Arc::default(),
                dispatch: Arc::default(),
                sid: "S-1-5-21-100".into(),
                session_id: 1,
            },
            audit: Audit::default(),
        }
    }

    fn request(&self, body: &str) -> HttpRequest {
        Request::post(OPERATIONS)
            .header(HOST, format!("127.0.0.1:{PORT}"))
            .header(AUTHORIZATION, format!("Bearer {}", self.agent.token))
            .header(CONTENT_TYPE, "application/json")
            .header(CONTENT_LENGTH, body.len())
            .body(Full::new(Bytes::copy_from_slice(body.as_bytes())))
            .unwrap()
    }

    fn lookup(&self) -> HttpRequest {
        let mut request = self.request("");
        *request.method_mut() = Method::GET;
        *request.uri_mut() = LOOKUP.parse().unwrap();
        request.headers_mut().remove(CONTENT_TYPE);
        request.headers_mut().remove(CONTENT_LENGTH);
        request
    }

    fn send(&self, request: HttpRequest, expected: StatusCode) -> AgentResponse {
        let runtime = Builder::new_current_thread().enable_time().build().unwrap();
        let response = runtime.block_on(route_request(
            request,
            PORT,
            &self.directory,
            self.audit.clone(),
            &self.session,
            &self.limits,
            Instant::now() + CONNECTION_TIMEOUT,
        ));
        assert_eq!(response.status(), expected);
        assert_eq!(
            response.headers()[CONTENT_TYPE],
            "application/json; charset=utf-8"
        );
        assert_eq!(response.headers()["cache-control"], "no-store");
        assert_eq!(response.headers()["connection"], "close");
        let bytes = runtime
            .block_on(response.into_body().collect())
            .unwrap()
            .to_bytes();
        let text = std::str::from_utf8(&bytes).unwrap();
        assert!(
            !text.contains(&self.agent.token),
            "credential returned in response"
        );
        assert!(
            !text.contains("private audit failure"),
            "audit detail disclosed"
        );
        serde_json::from_slice(&bytes).unwrap()
    }

    fn refused(&self, request: HttpRequest, status: StatusCode, code: &str) {
        let response = self.send(request, status);
        assert!(response.data.is_none());
        assert_eq!(response.error.unwrap().code, code);
    }
}

impl Drop for Gateway {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.directory).unwrap();
    }
}

fn with_listener(check: impl FnOnce(Gateway, SocketAddr) + Send + 'static) {
    let gateway = Gateway::new();
    let runtime = Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
        .unwrap();
    runtime.block_on(async move {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let audit = gateway.audit.clone();
        let server = tokio::spawn(serve_connections(
            listener,
            gateway.directory.clone(),
            gateway.session.clone(),
            move || audit.clone(),
        ));
        tokio::task::spawn_blocking(move || check(gateway, addr))
            .await
            .unwrap();
        server.abort();
    });
}

// HTTP 100 Continue lets the test pause after admission without guessing when
// the server has handled the headers.
fn begin_read(addr: SocketAddr, token: &str) -> TcpStream {
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(3)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    write!(
        stream,
        "POST {OPERATIONS} HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {token}\r\n\
        Content-Type: application/json\r\nContent-Length: {}\r\nExpect: 100-continue\r\n\r\n",
        INFO.len()
    )
    .unwrap();
    stream
}

fn wait_for_continue(stream: &mut TcpStream) {
    const EXPECTED: &[u8] = b"HTTP/1.1 100 Continue\r\n\r\n";
    let mut bytes = [0; EXPECTED.len()];
    stream.read_exact(&mut bytes).unwrap();
    assert_eq!(&bytes, EXPECTED);
}

fn finish_read(stream: TcpStream, request_id: &str) -> AgentResponse {
    let body = INFO.replace("read-1", request_id);
    assert_eq!(body.len(), INFO.len());
    send_remainder(stream, body.as_bytes())
}

fn send_remainder(mut stream: TcpStream, bytes: &[u8]) -> AgentResponse {
    stream.write_all(bytes).unwrap();
    let mut reply = String::new();
    stream.read_to_string(&mut reply).unwrap();
    serde_json::from_str(reply.split_once("\r\n\r\n").unwrap().1).unwrap()
}

#[test]
fn denial_survives_a_late_request_body_without_dispatching_it() {
    with_listener(|gateway, addr| {
        let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(3)).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        // No credentials. Wait for a response byte before sending the
        // independently framed body. Denial must not wait for the body.
        write!(
            stream,
            "POST {OPERATIONS} HTTP/1.1\r\nHost: {addr}\r\n\
            Content-Type: application/json\r\nContent-Length: {}\r\n\r\n",
            INFO.len()
        )
        .unwrap();
        let mut first = [0u8; 1];
        assert_eq!(stream.peek(&mut first).unwrap(), 1);
        assert_eq!(first, [b'H']);
        // Simulate a delayed TCP segment while the response remains unread.
        std::thread::sleep(Duration::from_millis(10));
        stream.write_all(INFO.as_bytes()).unwrap();
        let mut response = String::new();
        stream.read_to_string(&mut response).unwrap();
        assert!(response.starts_with("HTTP/1.1 401 "));
        let (_, body) = response.split_once("\r\n\r\n").unwrap();
        let reply: AgentResponse = serde_json::from_str(body).unwrap();
        assert_eq!(reply.error.unwrap().code, "unauthorized");
        assert!(reply.data.is_none());
        assert!(gateway.audit.events.lock().unwrap().is_empty());
    });
}

#[test]
fn fragmented_reads_survive_a_peer_disconnect_at_every_body_boundary() {
    // Two admissions per split. Use a fresh fixture before reaching the rate limit.
    let batch = usize::from(MAX_REQUESTS_PER_WINDOW) / 2;
    for start in (1..INFO.len()).step_by(batch) {
        with_listener(move |gateway, addr| {
            for split in start..INFO.len().min(start + batch) {
                let id = format!("ok-{split:03}");
                let body = INFO.replace("read-1", &id);
                assert_eq!(body.len(), INFO.len());
                let mut reader = begin_read(addr, &gateway.agent.token);
                wait_for_continue(&mut reader);
                reader.write_all(&body.as_bytes()[..split]).unwrap();

                let mut peer = begin_read(addr, &gateway.agent.token);
                wait_for_continue(&mut peer);
                peer.write_all(&INFO.as_bytes()[..split]).unwrap();
                drop(peer);

                let reply = send_remainder(reader, &body.as_bytes()[split..]);
                assert_eq!(reply.request_id, id);
                let mut events = gateway.audit.events.lock().unwrap();
                assert_eq!(events.len(), 2, "split {split}");
                assert!(events.iter().all(|event| event.request_id == id));
                assert_eq!(events[0].phase, AuditPhase::Authorization);
                assert_eq!(events[1].phase, AuditPhase::Execution);
                events.clear();
            }
        });
    }
}

#[test]
fn a_ready_peer_can_finish_while_another_body_is_pending() {
    with_listener(|gateway, addr| {
        let mut waiting = begin_read(addr, &gateway.agent.token);
        wait_for_continue(&mut waiting);
        let mut ready = begin_read(addr, &gateway.agent.token);
        wait_for_continue(&mut ready);
        assert_eq!(finish_read(ready, "read-2").request_id, "read-2");
        assert_eq!(gateway.audit.events.lock().unwrap().len(), 2);
        assert_eq!(finish_read(waiting, "read-1").request_id, "read-1");
        let events = gateway.audit.events.lock().unwrap();
        assert_eq!(events.len(), 4);
        for (id, pair) in ["read-2", "read-1"].iter().zip(events.chunks_exact(2)) {
            assert!(pair.iter().all(|event| event.request_id == *id));
            assert_eq!(pair[0].phase, AuditPhase::Authorization);
            assert_eq!(pair[1].phase, AuditPhase::Execution);
        }
    });
}

#[test]
fn blocked_audit_allows_socket_io_without_interleaving_dispatches() {
    with_listener(|gateway, addr| {
        // Park the first worker on its authorization append.
        let hold = gateway.audit.events.lock().unwrap();
        let mut first = begin_read(addr, &gateway.agent.token);
        wait_for_continue(&mut first);
        first.write_all(INFO.as_bytes()).unwrap();
        let end = Instant::now() + Duration::from_secs(3);
        while gateway.session.dispatch.try_lock().is_ok() {
            assert!(Instant::now() < end, "first request never entered dispatch");
            std::thread::sleep(Duration::from_millis(1));
        }

        // Another peer must receive 100 Continue while the first audit
        // is blocked, and an unauthenticated peer must receive its denial.
        let mut second = begin_read(addr, &gateway.agent.token);
        wait_for_continue(&mut second);
        second
            .write_all(INFO.replace("read-1", "read-2").as_bytes())
            .unwrap();
        let mut denied = begin_read(addr, "invalid");
        let mut reply = String::new();
        denied.read_to_string(&mut reply).unwrap();
        assert!(reply.starts_with("HTTP/1.1 401 "));
        drop(hold);

        for (mut stream, expected) in [(first, "read-1"), (second, "read-2")] {
            let mut response = String::new();
            stream.read_to_string(&mut response).unwrap();
            let body = response.split_once("\r\n\r\n").unwrap().1;
            let result: AgentResponse = serde_json::from_str(body).unwrap();
            assert_eq!(result.request_id, expected);
        }
        let events = gateway.audit.events.lock().unwrap();
        let ids: Vec<_> = events
            .iter()
            .map(|event| event.request_id.as_str())
            .collect();
        assert_eq!(ids, ["read-1", "read-1", "read-2", "read-2"]);
    });
}

#[test]
fn overloaded_queue_replies_before_client_timeout_and_never_runs_the_refused_read() {
    with_listener(|gateway, addr| {
        // Hold the same slot used by a slow durable append. The original
        // three-second client timeout still applies to every socket read.
        let hold = gateway.session.dispatch.try_lock().unwrap();
        let mut stream = begin_read(addr, &gateway.agent.token);
        wait_for_continue(&mut stream);
        stream.write_all(INFO.as_bytes()).unwrap();
        let mut reply = String::new();
        stream.read_to_string(&mut reply).unwrap();
        assert!(reply.starts_with("HTTP/1.1 503 "));
        let body = reply.split_once("\r\n\r\n").unwrap().1;
        let refused: AgentResponse = serde_json::from_str(body).unwrap();
        assert_eq!(refused.error.unwrap().code, "dispatch_busy");
        assert!(refused.data.is_none());
        assert!(!body.contains(&gateway.agent.token));
        assert!(gateway.audit.events.lock().unwrap().is_empty());

        // Once capacity returns, only the new request may be dispatched.
        drop(hold);
        let mut next = begin_read(addr, &gateway.agent.token);
        wait_for_continue(&mut next);
        let accepted = finish_read(next, "read-2");
        assert_eq!(accepted.request_id, "read-2");
        let events = gateway.audit.events.lock().unwrap();
        assert_eq!(events.len(), 2);
        assert!(events.iter().all(|e| e.request_id == "read-2"));
    });
}

#[test]
fn initial_lookup_yields_to_network_work_and_expires_without_dispatch() {
    let gateway = Gateway::new();
    let runtime = Builder::new_current_thread()
        .enable_time()
        .max_blocking_threads(1)
        .build()
        .unwrap();
    // Occupy the only blocking thread. The socket task can still reject
    // invalid headers and expire this read without accessing the store.
    let (release, held) = std::sync::mpsc::channel();
    let worker = runtime.spawn_blocking(move || held.recv_timeout(Duration::from_secs(3)));
    let dispatch = gateway.session.dispatch.try_lock().unwrap();
    runtime.block_on(async {
        let mut waiting = std::pin::pin!(route_request(
            gateway.request(INFO),
            PORT,
            &gateway.directory,
            gateway.audit.clone(),
            &gateway.session,
            &gateway.limits,
            Instant::now() + Duration::from_millis(100),
        ));
        std::future::poll_fn(|cx| {
            assert!(waiting.as_mut().poll(cx).is_pending());
            std::task::Poll::Ready(())
        })
        .await;
        {
            let limits = gateway.limits.lock().unwrap();
            assert_eq!(limits.windows["__global__"].count, 1);
            assert!(!limits.windows.contains_key(&gateway.agent.id));
        }
        let mut invalid = gateway.request(INFO);
        invalid.headers_mut().remove(AUTHORIZATION);
        let refused = route_request(
            invalid,
            PORT,
            &gateway.directory,
            gateway.audit.clone(),
            &gateway.session,
            &gateway.limits,
            Instant::now() + CONNECTION_TIMEOUT,
        )
        .await;
        assert_eq!(refused.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(waiting.await.status(), StatusCode::REQUEST_TIMEOUT);
        // Cancellation must leave the slot with the queued worker.
        assert!(gateway.session.lookup.try_lock().is_err());
    });
    drop(dispatch);
    release.send(()).unwrap();
    runtime.block_on(worker).unwrap().unwrap();
    drop(runtime);
    assert!(gateway.session.lookup.try_lock().is_ok());
    assert!(
        !gateway
            .limits
            .lock()
            .unwrap()
            .windows
            .contains_key(&gateway.agent.id)
    );
    assert!(gateway.audit.events.lock().unwrap().is_empty());
}

#[test]
fn fully_buffered_request_is_reauthenticated_after_waiting_for_dispatch() {
    let gateway = Gateway::new();
    let runtime = Builder::new_current_thread().enable_time().build().unwrap();
    let hold = gateway.session.dispatch.try_lock().unwrap();
    let mut queued = std::pin::pin!(route_request(
        gateway.request(INFO),
        PORT,
        &gateway.directory,
        gateway.audit.clone(),
        &gateway.session,
        &gateway.limits,
        Instant::now() + CONNECTION_TIMEOUT,
    ));
    // Wait for the initial lookup to charge the agent. The Full body is
    // immediately ready, so the same poll reaches the occupied dispatch slot.
    runtime.block_on(async {
        tokio::time::timeout(
            Duration::from_secs(3),
            std::future::poll_fn(|cx| {
                assert!(queued.as_mut().poll(cx).is_pending());
                let limits = gateway.limits.lock().unwrap();
                if let Some(window) = limits.windows.get(&gateway.agent.id) {
                    assert_eq!(window.count, 1);
                    std::task::Poll::Ready(())
                } else {
                    std::task::Poll::Pending
                }
            }),
        )
        .await
        .expect("authenticated request never reached dispatch");
    });
    let mut store = AgentStore::load(&gateway.directory).unwrap();
    assert!(store.revoke_agent(&gateway.agent.id).unwrap());
    drop(hold);
    let reply = runtime.block_on(queued);
    assert_eq!(reply.status(), StatusCode::UNAUTHORIZED);
    assert!(gateway.audit.events.lock().unwrap().is_empty());
}

#[test]
fn revocation_during_a_body_wait_prevents_dispatch() {
    with_listener(|gateway, addr| {
        let mut waiting = begin_read(addr, &gateway.agent.token);
        wait_for_continue(&mut waiting);
        let mut store = AgentStore::load(&gateway.directory).unwrap();
        assert!(store.revoke_agent(&gateway.agent.id).unwrap());
        let reply = finish_read(waiting, "read-1");
        assert!(reply.data.is_none());
        assert_eq!(reply.error.unwrap().code, "unauthorized");
        assert!(gateway.audit.events.lock().unwrap().is_empty());
    });
}

#[test]
fn changed_grants_during_a_body_wait_are_enforced() {
    with_listener(|gateway, addr| {
        let mut waiting = begin_read(addr, &gateway.agent.token);
        wait_for_continue(&mut waiting);
        let store = AgentStore::load(&gateway.directory).unwrap();
        let mut record = store.records()[0].clone();
        record.capabilities = vec![Capability::ProcessListRead];
        let path = gateway.directory.join(format!("{}.json", record.id));
        fs::write(path, serde_json::to_vec(&record).unwrap()).unwrap();

        let reply = finish_read(waiting, "read-1");
        assert_eq!(reply.status, ResponseStatus::Denied);
        assert_eq!(reply.error.unwrap().code, "capability_not_granted");
        assert!(reply.data.is_none());
        let events = gateway.audit.events.lock().unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].phase, AuditPhase::Authorization);
        assert_eq!(events[0].agent_id, gateway.agent.id);
    });
}

#[test]
fn a_pending_request_cannot_switch_agent_identity() {
    with_listener(|gateway, addr| {
        let mut waiting = begin_read(addr, &gateway.agent.token);
        wait_for_continue(&mut waiting);
        let mut store = AgentStore::load(&gateway.directory).unwrap();
        let mut record = store.records()[0].clone();
        assert!(store.revoke_agent(&gateway.agent.id).unwrap());
        // Keep the test credential valid, but bind it to a different identity.
        let first = if record.id.starts_with('a') { "b" } else { "a" };
        record.id.replace_range(..1, first);
        let path = gateway.directory.join(format!("{}.json", record.id));
        fs::write(path, serde_json::to_vec(&record).unwrap()).unwrap();
        let fresh = AgentStore::load(&gateway.directory).unwrap();
        assert_eq!(
            fresh.authenticate(&gateway.agent.token).unwrap().id,
            record.id
        );

        let reply = finish_read(waiting, "read-1");
        assert_eq!(reply.error.unwrap().code, "unauthorized");
        assert!(reply.data.is_none());
        assert!(gateway.audit.events.lock().unwrap().is_empty());
    });
}

#[test]
fn admission_waits_at_capacity_and_resumes_after_disconnect() {
    with_listener(|gateway, addr| {
        let mut active = Vec::new();
        for _ in 0..MAX_CONNECTIONS {
            let mut stream = begin_read(addr, &gateway.agent.token);
            wait_for_continue(&mut stream);
            active.push(stream);
        }
        let mut next = begin_read(addr, &gateway.agent.token);
        next.set_read_timeout(Some(Duration::from_millis(150)))
            .unwrap();
        let err = next.peek(&mut [0; 1]).unwrap_err();
        assert!(matches!(
            err.kind(),
            io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
        ));
        drop(active.pop());
        next.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        wait_for_continue(&mut next);
        assert_eq!(finish_read(next, "read-1").request_id, "read-1");
        assert_eq!(gateway.audit.events.lock().unwrap().len(), 2);
    });
}

#[test]
fn rate_budget_is_shared_across_connections_and_charged_once() {
    with_listener(|gateway, addr| {
        for _ in 0..MAX_REQUESTS_PER_WINDOW {
            let mut stream = begin_read(addr, &gateway.agent.token);
            wait_for_continue(&mut stream);
            assert_eq!(finish_read(stream, "read-1").request_id, "read-1");
        }
        let mut limited = begin_read(addr, &gateway.agent.token);
        let mut reply = String::new();
        limited.read_to_string(&mut reply).unwrap();
        assert!(reply.starts_with("HTTP/1.1 429 "));
        assert_eq!(
            gateway.audit.events.lock().unwrap().len(),
            usize::from(MAX_REQUESTS_PER_WINDOW) * 2
        );
    });
}

#[test]
fn shorter_connection_deadline_still_wins_while_queued() {
    let gateway = Gateway::new();
    let runtime = Builder::new_current_thread().enable_time().build().unwrap();
    let _hold = gateway.session.dispatch.try_lock().unwrap();
    let reply = runtime.block_on(route_request(
        gateway.request(INFO),
        PORT,
        &gateway.directory,
        gateway.audit.clone(),
        &gateway.session,
        &gateway.limits,
        Instant::now() + Duration::from_millis(50),
    ));
    assert_eq!(reply.status(), StatusCode::REQUEST_TIMEOUT);
    assert!(gateway.audit.events.lock().unwrap().is_empty());
}

#[test]
fn expired_requests_do_not_begin_dispatch() {
    let gateway = Gateway::new();
    let runtime = Builder::new_current_thread().enable_time().build().unwrap();
    let reply = runtime.block_on(route_request(
        gateway.request(INFO),
        PORT,
        &gateway.directory,
        gateway.audit.clone(),
        &gateway.session,
        &gateway.limits,
        Instant::now(),
    ));
    assert_eq!(reply.status(), StatusCode::REQUEST_TIMEOUT);
    assert!(gateway.audit.events.lock().unwrap().is_empty());
}

#[test]
fn routing_and_origin_checks_run_before_authentication() {
    let gateway = Gateway::new();
    for path in ["/unknown", "/v1/operations?unexpected=1", LOOKUP] {
        let mut request = gateway.request(INFO);
        *request.uri_mut() = path.parse().unwrap();
        gateway.refused(request, StatusCode::NOT_FOUND, "not_found");
    }
    for host in [None, Some("remote.invalid"), Some("localhost:80")] {
        let mut request = gateway.request(INFO);
        request.headers_mut().remove(HOST);
        if let Some(value) = host {
            request.headers_mut().insert(HOST, value.parse().unwrap());
        }
        gateway.refused(request, StatusCode::FORBIDDEN, "invalid_host");
    }
    let mut request = gateway.lookup();
    request
        .headers_mut()
        .append(HOST, "localhost:37652".parse().unwrap());
    gateway.refused(request, StatusCode::FORBIDDEN, "invalid_host");
    let mut request = gateway.request(INFO);
    request
        .headers_mut()
        .insert(ORIGIN, "https://example.invalid".parse().unwrap());
    gateway.refused(request, StatusCode::FORBIDDEN, "browser_origin_not_allowed");
    assert!(gateway.limits.lock().unwrap().windows.is_empty());
    assert!(gateway.audit.events.lock().unwrap().is_empty());
}

#[test]
fn session_lookup_never_releases_an_approval_and_reloads_revocations() {
    let gateway = Gateway::new();
    for auth in [
        None,
        Some("Basic other"),
        Some("Bearer "),
        Some("Bearer unknown"),
    ] {
        let mut request = gateway.lookup();
        request.headers_mut().remove(AUTHORIZATION);
        if let Some(value) = auth {
            request
                .headers_mut()
                .insert(AUTHORIZATION, value.parse().unwrap());
        }
        gateway.refused(request, StatusCode::UNAUTHORIZED, "unauthorized");
    }
    let mut request = gateway.request(INFO);
    request
        .headers_mut()
        .append(AUTHORIZATION, "Bearer another".parse().unwrap());
    gateway.refused(request, StatusCode::UNAUTHORIZED, "unauthorized");
    let mut request = gateway.lookup();
    request
        .headers_mut()
        .insert(HOST, "LOCALHOST:37652".parse().unwrap());
    let denial = gateway.send(request, StatusCode::FORBIDDEN);
    assert_eq!(denial.status, ResponseStatus::Denied);
    assert_eq!(denial.error.unwrap().code, "capability_not_granted");
    assert!(denial.data.is_none());

    let mut store = AgentStore::load(&gateway.directory).unwrap();
    assert!(store.revoke_agent(&gateway.agent.id).unwrap());
    gateway.refused(gateway.lookup(), StatusCode::UNAUTHORIZED, "unauthorized");
    gateway.refused(
        gateway.request(INFO),
        StatusCode::UNAUTHORIZED,
        "unauthorized",
    );
    assert!(gateway.audit.events.lock().unwrap().is_empty());
}

#[test]
fn malformed_requests_are_refused_before_dispatch() {
    let gateway = Gateway::new();
    let mut request = gateway.request(INFO);
    request.headers_mut().remove(CONTENT_TYPE);
    gateway.refused(
        request,
        StatusCode::UNSUPPORTED_MEDIA_TYPE,
        "content_type_must_be_json",
    );
    gateway.refused(
        gateway.request("{"),
        StatusCode::BAD_REQUEST,
        "invalid_json",
    );
    let mut request = gateway.request(INFO);
    request
        .headers_mut()
        .insert(CONTENT_LENGTH, "1".parse().unwrap());
    gateway.refused(request, StatusCode::BAD_REQUEST, "content_length_mismatch");
    let mut request = gateway.request("x");
    *request.body_mut() = Full::new(Bytes::from(vec![0; MAX_BODY_BYTES + 1]));
    gateway.refused(request, StatusCode::PAYLOAD_TOO_LARGE, "request_too_large");
    assert!(gateway.audit.events.lock().unwrap().is_empty());
}

#[test]
fn every_single_byte_substitution_is_rejected_or_round_trips_as_a_typed_read() {
    // A reproducible mutation corpus. Decode in memory only, never dispatch.
    let runtime = Builder::new_current_thread().build().unwrap();
    let mut accepted = 0;
    let mut rejected = 0;
    for offset in 0..INFO.len() {
        for byte in u8::MIN..=u8::MAX {
            let mut body = INFO.as_bytes().to_vec();
            body[offset] = byte;
            let input = Full::new(Bytes::from(body));
            match runtime.block_on(read_operation(input, INFO.len())) {
                Ok(request) => {
                    assert_eq!(
                        request.operation,
                        aegis_protocol::AgentOperation::SystemInfo
                    );
                    let encoded = serde_json::to_vec(&request).unwrap();
                    assert_eq!(
                        serde_json::from_slice::<AgentRequest>(&encoded).unwrap(),
                        request
                    );
                    accepted += 1;
                }
                Err(error) => {
                    assert_eq!(error, (StatusCode::BAD_REQUEST, "invalid_json"));
                    rejected += 1;
                }
            }
        }
    }
    assert!(accepted >= INFO.len() && rejected > accepted);
    println!(
        "body_mutations={} decoded={accepted} rejected={rejected}",
        INFO.len() * 256
    );
}

#[test]
fn every_truncation_and_the_exact_body_size_limit_are_checked() {
    let runtime = Builder::new_current_thread().build().unwrap();
    let read = |body: &[u8], length| {
        runtime.block_on(read_operation(
            Full::new(Bytes::copy_from_slice(body)),
            length,
        ))
    };
    for end in 0..INFO.len() {
        let partial = &INFO.as_bytes()[..end];
        assert_eq!(
            read(partial, INFO.len()).unwrap_err(),
            (StatusCode::BAD_REQUEST, "content_length_mismatch")
        );
        assert_eq!(
            read(partial, end).unwrap_err(),
            (StatusCode::BAD_REQUEST, "invalid_json")
        );
    }
    let mut padded = INFO.as_bytes().to_vec();
    padded.resize(MAX_BODY_BYTES + 1, b' ');
    for length in [MAX_BODY_BYTES - 1, MAX_BODY_BYTES] {
        assert_eq!(
            read(&padded[..length], length).unwrap().request_id,
            "read-1"
        );
    }
    assert_eq!(
        read(&padded, padded.len()).unwrap_err(),
        (StatusCode::PAYLOAD_TOO_LARGE, "request_too_large")
    );
}

#[test]
fn rate_limits_apply_globally_and_per_agent_until_the_window_resets() {
    let gateway = Gateway::new();
    for key in ["__global__", gateway.agent.id.as_str()] {
        let full = RequestWindow {
            started: Instant::now(),
            count: u16::MAX,
        };
        gateway
            .limits
            .lock()
            .unwrap()
            .windows
            .insert(key.to_owned(), full);
        gateway.refused(
            gateway.lookup(),
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
        );
        gateway
            .limits
            .lock()
            .unwrap()
            .windows
            .get_mut(key)
            .unwrap()
            .started = Instant::now() - RATE_WINDOW;
        gateway.refused(
            gateway.lookup(),
            StatusCode::FORBIDDEN,
            "capability_not_granted",
        );
        assert_eq!(gateway.limits.lock().unwrap().windows[key].count, 1);
    }
}

#[test]
fn store_and_session_failures_are_not_dispatched() {
    let mut gateway = Gateway::new();
    gateway.session.sid.clear();
    gateway.refused(
        gateway.request(INFO),
        StatusCode::SERVICE_UNAVAILABLE,
        "session_context_unavailable",
    );
    fs::write(gateway.directory.join("broken.json"), b"invalid").unwrap();
    gateway.refused(
        gateway.request(INFO),
        StatusCode::SERVICE_UNAVAILABLE,
        "agent_store_unavailable",
    );
    assert!(gateway.audit.events.lock().unwrap().is_empty());
}

#[test]
fn denied_operations_are_audited_under_the_authenticated_agent() {
    let gateway = Gateway::new();
    let body = r#"{"api_version":1,"request_id":"denied-1","operation":"process_list"}"#;
    gateway.refused(
        gateway.request(body),
        StatusCode::FORBIDDEN,
        "capability_not_granted",
    );
    let events = gateway.audit.events.lock().unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].phase, AuditPhase::Authorization);
    assert_eq!(events[0].request_id, "denied-1");
    assert_eq!(events[0].agent_id, gateway.agent.id);
    assert_eq!(events[0].capability, Capability::ProcessListRead);
}

#[test]
fn read_only_operation_reports_platform_result_and_both_audit_phases() {
    let gateway = Gateway::new();
    #[cfg(windows)]
    {
        let response = gateway.send(gateway.request(INFO), StatusCode::OK);
        assert_eq!(response.request_id, "read-1");
        assert_eq!(response.status, ResponseStatus::Ok);
        assert!(response.data.unwrap().is_object());
    }
    #[cfg(not(windows))]
    gateway.refused(
        gateway.request(INFO),
        StatusCode::NOT_IMPLEMENTED,
        "unsupported_platform",
    );
    let events = gateway.audit.events.lock().unwrap();
    assert_eq!(events.len(), 2);
    assert_eq!(events[0].phase, AuditPhase::Authorization);
    assert_eq!(events[1].phase, AuditPhase::Execution);
    assert!(
        events
            .iter()
            .all(|event| event.request_id == "read-1" && event.agent_id == gateway.agent.id)
    );
}

#[test]
fn audit_failures_suppress_data_and_return_service_unavailable() {
    for (phase, code, count) in [
        (AuditPhase::Authorization, "audit_unavailable", 1),
        (AuditPhase::Execution, "audit_completion_unavailable", 2),
    ] {
        let mut gateway = Gateway::new();
        gateway.audit.fail_on = Some(phase);
        gateway.refused(gateway.request(INFO), StatusCode::SERVICE_UNAVAILABLE, code);
        assert_eq!(gateway.audit.events.lock().unwrap().len(), count);
    }
}

#[test]
fn platform_error_mapping_preserves_denials_and_unsupported_features() {
    for (code, status) in [
        ("target_outside_approved_root", StatusCode::FORBIDDEN),
        ("no_filesystem_roots_granted", StatusCode::FORBIDDEN),
        ("remote_path_not_allowed", StatusCode::FORBIDDEN),
        ("unsupported_platform", StatusCode::NOT_IMPLEMENTED),
        (
            "filesystem_preview_unavailable",
            StatusCode::NOT_IMPLEMENTED,
        ),
        ("request_id_required", StatusCode::BAD_REQUEST),
    ] {
        assert_eq!(
            response_status(&AgentResponse::failure("test", code)),
            status
        );
    }
}
