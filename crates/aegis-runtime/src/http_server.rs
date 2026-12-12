use crate::agent_store::AgentStore;
use crate::local_control;
use crate::session_context::SessionContext;
use crate::{ControlPlane, NativeWindowsPlatform};
use aegis_audit::pipe::{BrokerAuditClient, DEFAULT_PIPE_NAME};
use aegis_core::AuditSink;
use aegis_protocol::{AgentRequest, AgentResponse, ResponseStatus};
use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Body;
use hyper::header::{AUTHORIZATION, CONTENT_LENGTH, CONTENT_TYPE, HOST, ORIGIN, TRANSFER_ENCODING};
use hyper::service::service_fn;
use hyper::{HeaderMap, Method, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use std::collections::HashMap;
use std::convert::Infallible;
use std::io;
use std::net::Ipv4Addr;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::net::TcpListener;
use tokio::runtime::Builder;
use tokio::time::timeout;

const MAX_BODY_BYTES: usize = 32 * 1024;
const MAX_HEADER_BUFFER_BYTES: usize = 8 * 1024;
const CONNECTION_TIMEOUT: Duration = Duration::from_secs(10);
const RATE_WINDOW: Duration = Duration::from_secs(60);
const MAX_REQUESTS_PER_WINDOW: u16 = 60;
const MAX_GLOBAL_REQUESTS_PER_WINDOW: u16 = 600;
pub const DEFAULT_LOCAL_PORT: u16 = 37_651;

#[derive(Clone)]
struct GatewaySession {
    sid: String,
    session_id: u32,
}

/// Start a foreground, single-runtime-thread, loopback-only server. The async
/// listener blocks without polling; no service or auto-start configuration is
/// installed and no LAN interface is opened.
pub fn serve_local(port: u16) -> io::Result<()> {
    let store_directory = AgentStore::default_directory()?;
    let _store = AgentStore::load(&store_directory)?;
    // A read-only gateway must never consume an approval, even from an older
    // client. Leave both the local activation pipe and approval store unopened.
    let gateway_session = GatewaySession {
        sid: local_control::current_process_sid()?,
        session_id: local_control::current_process_session_id()?,
    };
    let audit_client = BrokerAuditClient::new(DEFAULT_PIPE_NAME);
    audit_client.check_available()?;

    let runtime = Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
        .map_err(io::Error::other)?;

    runtime.block_on(async move {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, port)).await?;
        println!("AegisOS local API listening on http://127.0.0.1:{port}");
        println!("Loopback only; remote connections are not accepted. Press Ctrl+C to stop.");

        let rate_limiter = Arc::new(Mutex::new(RateLimiter::default()));
        loop {
            let (stream, _) = listener.accept().await?;
            stream.set_nodelay(true)?;

            let store_directory = store_directory.clone();
            let gateway_session = gateway_session.clone();
            let rate_limiter = Arc::clone(&rate_limiter);
            let service = service_fn(move |request| {
                let store_directory = store_directory.clone();
                let gateway_session = gateway_session.clone();
                let rate_limiter = Arc::clone(&rate_limiter);
                async move {
                    Ok::<_, Infallible>(
                        route_request(
                            request,
                            port,
                            &store_directory,
                            BrokerAuditClient::new(DEFAULT_PIPE_NAME),
                            &gateway_session,
                            &rate_limiter,
                        )
                        .await,
                    )
                }
            });

            let io = TokioIo::new(stream);
            let connection = hyper::server::conn::http1::Builder::new()
                .keep_alive(false)
                .max_buf_size(MAX_HEADER_BUFFER_BYTES)
                .serve_connection(io, service);

            // One connection is handled at a time. A stalled local client cannot
            // hold the dispatcher indefinitely.
            match timeout(CONNECTION_TIMEOUT, connection).await {
                Ok(Ok(())) | Err(_) => {}
                Ok(Err(_)) => {}
            }
        }
    })
}

async fn route_request<B>(
    request: Request<B>,
    port: u16,
    store_directory: &Path,
    audit: impl AuditSink,
    gateway_session: &GatewaySession,
    rate_limiter: &Arc<Mutex<RateLimiter>>,
) -> Response<Full<Bytes>>
where
    B: Body<Data = Bytes>,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let unknown_id = "unknown";
    let (parts, body) = request.into_parts();

    let is_session_lookup =
        parts.method == Method::GET && parts.uri.path() == "/v1/approval-session";
    let is_operation = parts.method == Method::POST && parts.uri.path() == "/v1/operations";
    if !is_session_lookup && !is_operation {
        return response(
            StatusCode::NOT_FOUND,
            AgentResponse::failure(unknown_id, "not_found"),
        );
    }
    if is_operation && parts.uri.query().is_some() {
        return response(
            StatusCode::NOT_FOUND,
            AgentResponse::failure(unknown_id, "not_found"),
        );
    }

    let expected_host = format!("127.0.0.1:{port}");
    let localhost_host = format!("localhost:{port}");
    let host = parts
        .headers
        .get(HOST)
        .and_then(|value| value.to_str().ok());
    if parts.headers.get_all(HOST).iter().count() != 1
        || !matches!(host, Some(value) if value.eq_ignore_ascii_case(&expected_host) || value.eq_ignore_ascii_case(&localhost_host))
    {
        return response(
            StatusCode::FORBIDDEN,
            AgentResponse::failure(unknown_id, "invalid_host"),
        );
    }

    // Reject browser-originated requests. Local agent processes should not send
    // Origin; this blocks browser CSRF/DNS-rebinding access to the loopback API.
    if parts.headers.contains_key(ORIGIN) {
        return response(
            StatusCode::FORBIDDEN,
            AgentResponse::failure(unknown_id, "browser_origin_not_allowed"),
        );
    }

    if !rate_limiter
        .lock()
        .expect("rate limiter mutex poisoned")
        .allow_limit("__global__", MAX_GLOBAL_REQUESTS_PER_WINDOW)
    {
        return response(
            StatusCode::TOO_MANY_REQUESTS,
            AgentResponse::failure(unknown_id, "rate_limited"),
        );
    }

    let content_length = if is_operation {
        match operation_content_length(&parts.headers) {
            Ok(length) => Some(length),
            Err((status, code)) => {
                return response(status, AgentResponse::failure(unknown_id, code));
            }
        }
    } else {
        None
    };

    let Some(authorization) = parts
        .headers
        .get(AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
    else {
        return response(
            StatusCode::UNAUTHORIZED,
            AgentResponse::failure(unknown_id, "unauthorized"),
        );
    };
    if parts.headers.get_all(AUTHORIZATION).iter().count() != 1 {
        return response(
            StatusCode::UNAUTHORIZED,
            AgentResponse::failure(unknown_id, "unauthorized"),
        );
    }
    let Some(token) = authorization
        .strip_prefix("Bearer ")
        .filter(|value| !value.is_empty())
    else {
        return response(
            StatusCode::UNAUTHORIZED,
            AgentResponse::failure(unknown_id, "unauthorized"),
        );
    };

    // Reload the small credential set per request. This is request-driven, not
    // polling, and makes enrollment/revocation effective immediately.
    let agent_store = match AgentStore::load(store_directory) {
        Ok(store) => store,
        Err(_) => {
            return response(
                StatusCode::SERVICE_UNAVAILABLE,
                AgentResponse::failure(unknown_id, "agent_store_unavailable"),
            );
        }
    };
    let Some(agent) = agent_store.authenticate(token) else {
        return response(
            StatusCode::UNAUTHORIZED,
            AgentResponse::failure(unknown_id, "unauthorized"),
        );
    };
    let agent_id = agent.id.clone();
    if !rate_limiter
        .lock()
        .expect("rate limiter mutex poisoned")
        .allow_limit(&agent_id, MAX_REQUESTS_PER_WINDOW)
    {
        return response(
            StatusCode::TOO_MANY_REQUESTS,
            AgentResponse::failure(unknown_id, "rate_limited"),
        );
    }

    if is_session_lookup {
        // This gateway never creates or hands out mutation sessions. Authenticate
        // and rate-limit before denial, without reading the approval directory.
        return response(
            StatusCode::FORBIDDEN,
            AgentResponse::denied("approval-session-lookup", "capability_not_granted"),
        );
    }

    let body = match Limited::new(body, MAX_BODY_BYTES).collect().await {
        Ok(body) => body.to_bytes(),
        Err(_) => {
            return response(
                StatusCode::PAYLOAD_TOO_LARGE,
                AgentResponse::failure(unknown_id, "request_too_large"),
            );
        }
    };
    if body.len() != content_length.expect("operation requests have a content length") {
        return response(
            StatusCode::BAD_REQUEST,
            AgentResponse::failure(unknown_id, "content_length_mismatch"),
        );
    }

    let agent_request: AgentRequest = match serde_json::from_slice(&body) {
        Ok(request) => request,
        Err(_) => {
            return response(
                StatusCode::BAD_REQUEST,
                AgentResponse::failure(unknown_id, "invalid_json"),
            );
        }
    };

    let policy = match agent_store.policy_engine() {
        Ok(policy) => policy,
        Err(_) => {
            return response(
                StatusCode::SERVICE_UNAVAILABLE,
                AgentResponse::failure(unknown_id, "policy_unavailable"),
            );
        }
    };
    let plane = ControlPlane::new(policy, audit, NativeWindowsPlatform);
    let session = match SessionContext::for_process(
        agent_id,
        gateway_session.sid.clone(),
        gateway_session.session_id,
        "AegisAgentService",
    ) {
        Ok(session) => session,
        Err(_) => {
            return response(
                StatusCode::SERVICE_UNAVAILABLE,
                AgentResponse::failure(unknown_id, "session_context_unavailable"),
            );
        }
    };
    let result = plane.dispatch_with_session(session, agent_request);
    response(response_status(&result), result)
}

fn response_status(result: &AgentResponse) -> StatusCode {
    match result.status {
        ResponseStatus::Ok => StatusCode::OK,
        ResponseStatus::Denied => StatusCode::FORBIDDEN,
        ResponseStatus::Error => match result.error.as_ref().map(|error| error.code.as_str()) {
            Some("audit_unavailable" | "audit_completion_unavailable") => {
                StatusCode::SERVICE_UNAVAILABLE
            }
            Some("unsupported_platform" | "filesystem_preview_unavailable") => {
                StatusCode::NOT_IMPLEMENTED
            }
            Some(
                "target_outside_approved_root"
                | "no_filesystem_roots_granted"
                | "remote_path_not_allowed",
            ) => StatusCode::FORBIDDEN,
            _ => StatusCode::BAD_REQUEST,
        },
    }
}

/// Validate the operation headers before authentication or reading the body.
fn operation_content_length(headers: &HeaderMap) -> Result<usize, (StatusCode, &'static str)> {
    if headers.get_all(CONTENT_TYPE).iter().count() != 1
        || !headers
            .get(CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .is_some_and(is_supported_json_content_type)
    {
        return Err((
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "content_type_must_be_json",
        ));
    }

    // Hyper checks the syntax. Require one explicit length and no transfer encoding.
    if headers.contains_key(TRANSFER_ENCODING)
        || headers.get_all(CONTENT_LENGTH).iter().count() != 1
    {
        return Err((StatusCode::BAD_REQUEST, "content_length_required"));
    }
    let length = headers
        .get(CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<usize>().ok())
        .ok_or((StatusCode::BAD_REQUEST, "invalid_content_length"))?;
    if length > MAX_BODY_BYTES {
        return Err((StatusCode::PAYLOAD_TOO_LARGE, "request_too_large"));
    }
    Ok(length)
}

/// Accept only application/json with an optional UTF-8 charset parameter.
fn is_supported_json_content_type(value: &str) -> bool {
    let mut parameters = value.split(';');
    if !parameters
        .next()
        .is_some_and(|media_type| media_type.trim().eq_ignore_ascii_case("application/json"))
    {
        return false;
    }

    let mut saw_charset = false;
    for parameter in parameters {
        let Some((name, value)) = parameter.trim().split_once('=') else {
            return false;
        };
        if !name.trim().eq_ignore_ascii_case("charset") || saw_charset {
            return false;
        }
        let raw_charset = value.trim();
        let charset = if raw_charset.starts_with('"') && raw_charset.ends_with('"') {
            if raw_charset.len() < 2 {
                return false;
            }
            &raw_charset[1..raw_charset.len() - 1]
        } else {
            if raw_charset.contains('"') {
                return false;
            }
            raw_charset
        };
        if !charset.eq_ignore_ascii_case("utf-8") {
            return false;
        }
        saw_charset = true;
    }
    true
}

fn response(status: StatusCode, payload: AgentResponse) -> Response<Full<Bytes>> {
    let body = serde_json::to_vec(&payload).unwrap_or_else(|_| {
        br#"{"api_version":1,"request_id":"unknown","status":"error","error":{"code":"serialization_failed","message":"The request could not be completed."}}"#.to_vec()
    });
    Response::builder()
        .status(status)
        .header(CONTENT_TYPE, "application/json; charset=utf-8")
        .header("Cache-Control", "no-store")
        .header("Connection", "close")
        .body(Full::new(Bytes::from(body)))
        .expect("static response headers are valid")
}

#[derive(Default)]
struct RateLimiter {
    windows: HashMap<String, RequestWindow>,
}

struct RequestWindow {
    started: Instant,
    count: u16,
}

impl RateLimiter {
    fn allow_limit(&mut self, key: &str, limit: u16) -> bool {
        let now = Instant::now();
        let window = self.windows.entry(key.to_owned()).or_insert(RequestWindow {
            started: now,
            count: 0,
        });
        if now.duration_since(window.started) >= RATE_WINDOW {
            window.started = now;
            window.count = 0;
        }
        if window.count >= limit {
            return false;
        }
        window.count += 1;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn operation_headers_reject_ambiguous_framing_and_prioritize_media_type() {
        let mut headers = HeaderMap::new();
        let media_error = Err((
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "content_type_must_be_json",
        ));
        let length_error = Err((StatusCode::BAD_REQUEST, "content_length_required"));
        assert_eq!(operation_content_length(&headers), media_error);
        headers.insert(CONTENT_TYPE, "application/json".parse().unwrap());
        assert_eq!(operation_content_length(&headers), length_error);
        headers.insert(CONTENT_LENGTH, "1".parse().unwrap());
        headers.append(CONTENT_LENGTH, "1".parse().unwrap());
        assert_eq!(operation_content_length(&headers), length_error);
        headers.insert(CONTENT_LENGTH, "1".parse().unwrap());
        headers.insert(TRANSFER_ENCODING, "chunked".parse().unwrap());
        assert_eq!(operation_content_length(&headers), length_error);
        headers.append(CONTENT_TYPE, "application/json".parse().unwrap());
        assert_eq!(operation_content_length(&headers), media_error);
    }

    #[test]
    fn operation_headers_enforce_the_exact_body_limit() {
        let mut headers = HeaderMap::new();
        headers.insert(
            CONTENT_TYPE,
            "application/json; charset=utf-8".parse().unwrap(),
        );
        headers.insert(CONTENT_LENGTH, "invalid".parse().unwrap());
        assert_eq!(
            operation_content_length(&headers),
            Err((StatusCode::BAD_REQUEST, "invalid_content_length"))
        );
        for size in [0, 1, MAX_BODY_BYTES] {
            headers.insert(CONTENT_LENGTH, size.into());
            assert_eq!(operation_content_length(&headers), Ok(size));
        }
        headers.insert(CONTENT_LENGTH, (MAX_BODY_BYTES + 1).into());
        assert_eq!(
            operation_content_length(&headers),
            Err((StatusCode::PAYLOAD_TOO_LARGE, "request_too_large"))
        );
    }

    #[test]
    fn content_type_accepts_json_and_optional_utf8_charset() {
        assert!(is_supported_json_content_type("application/json"));
        assert!(is_supported_json_content_type("Application/JSON"));
        assert!(is_supported_json_content_type(
            "application/json; charset=utf-8"
        ));
        assert!(is_supported_json_content_type(
            "application/json; charset=\"UTF-8\""
        ));
    }

    #[test]
    fn content_type_rejects_json_prefixes_and_unsupported_parameters() {
        for value in [
            "application/jsonp",
            "application/json-seq",
            "text/json",
            "application/json; charset=utf-16",
            "application/json; charset=utf-8; charset=utf-8",
            "application/json; charset=\"\"utf-8\"\"",
            "application/json; charset=utf-8\"",
            "application/json; boundary=x",
            "application/json;",
            "",
        ] {
            assert!(
                !is_supported_json_content_type(value),
                "unexpectedly accepted content type: {value}"
            );
        }
    }

    #[test]
    fn rate_limiter_enforces_per_agent_and_global_windows() {
        let mut limiter = RateLimiter::default();
        for _ in 0..MAX_REQUESTS_PER_WINDOW {
            assert!(limiter.allow_limit("agent-a", MAX_REQUESTS_PER_WINDOW));
        }
        assert!(!limiter.allow_limit("agent-a", MAX_REQUESTS_PER_WINDOW));
        assert!(limiter.allow_limit("agent-b", MAX_REQUESTS_PER_WINDOW));

        for _ in 0..MAX_GLOBAL_REQUESTS_PER_WINDOW {
            assert!(limiter.allow_limit("__global__", MAX_GLOBAL_REQUESTS_PER_WINDOW));
        }
        assert!(!limiter.allow_limit("__global__", MAX_GLOBAL_REQUESTS_PER_WINDOW));
    }
}

#[cfg(test)]
#[path = "../tests/support/http_routes.rs"]
mod route_tests;
