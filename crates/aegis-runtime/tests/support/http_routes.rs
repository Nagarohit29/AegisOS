//! In-process gateway regressions with a private store and a recording audit sink.
use super::*;
use crate::agent_store::EnrolledAgent;
use aegis_core::{AuditEvent, AuditPhase, Capability};
use std::{fs, path::PathBuf};

const PORT: u16 = 37652;
const OPERATIONS: &str = "/v1/operations";
const LOOKUP: &str = "/v1/approval-session";
const INFO: &str = r#"{"api_version":1,"request_id":"read-1","operation":"system_info"}"#;

#[derive(Default)]
struct Audit {
    events: Mutex<Vec<AuditEvent>>,
    fail_on: Option<AuditPhase>,
}

impl AuditSink for &Audit {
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
        let runtime = Builder::new_current_thread().build().unwrap();
        let response = runtime.block_on(route_request(
            request,
            PORT,
            &self.directory,
            &self.audit,
            &self.session,
            &self.limits,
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
