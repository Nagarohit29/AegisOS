use crate::agent_store::AgentStore;
use crate::{ControlPlane, NativeWindowsPlatform};
use aegis_core::AuditJournal;
use aegis_protocol::{AgentRequest, AgentResponse, ResponseStatus};
use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Incoming;
use hyper::header::{AUTHORIZATION, CONTENT_LENGTH, CONTENT_TYPE, HOST, ORIGIN, TRANSFER_ENCODING};
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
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

/// Start a foreground, single-runtime-thread, loopback-only server. The async
/// listener blocks without polling; no service or auto-start configuration is
/// installed and no LAN interface is opened.
pub fn serve_local(port: u16) -> io::Result<()> {
    let store_directory = AgentStore::default_directory()?;
    let _store = AgentStore::load(&store_directory)?;
    let audit_path = store_directory
        .parent()
        .unwrap_or(Path::new("."))
        .join("audit.jsonl");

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
            let audit_path = audit_path.clone();
            let rate_limiter = Arc::clone(&rate_limiter);
            let service = service_fn(move |request| {
                let store_directory = store_directory.clone();
                let audit_path = audit_path.clone();
                let rate_limiter = Arc::clone(&rate_limiter);
                async move {
                    Ok::<_, Infallible>(
                        route_request(request, port, &store_directory, &audit_path, &rate_limiter)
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

async fn route_request(
    request: Request<Incoming>,
    port: u16,
    store_directory: &Path,
    audit_path: &Path,
    rate_limiter: &Arc<Mutex<RateLimiter>>,
) -> Response<Full<Bytes>> {
    let unknown_id = "unknown";
    let (parts, body) = request.into_parts();

    if parts.method != Method::POST
        || parts.uri.path() != "/v1/operations"
        || parts.uri.query().is_some()
    {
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

    let Some(content_type) = parts
        .headers
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
    else {
        return response(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            AgentResponse::failure(unknown_id, "content_type_must_be_json"),
        );
    };
    if parts.headers.get_all(CONTENT_TYPE).iter().count() != 1
        || !content_type
            .to_ascii_lowercase()
            .starts_with("application/json")
    {
        return response(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            AgentResponse::failure(unknown_id, "content_type_must_be_json"),
        );
    }

    // Require one explicit Content-Length and reject transfer encoding to keep
    // framing unambiguous. Hyper validates the HTTP syntax before this point.
    if parts.headers.contains_key(TRANSFER_ENCODING)
        || parts.headers.get_all(CONTENT_LENGTH).iter().count() != 1
    {
        return response(
            StatusCode::BAD_REQUEST,
            AgentResponse::failure(unknown_id, "content_length_required"),
        );
    }
    let content_length = parts
        .headers
        .get(CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<usize>().ok());
    let Some(content_length) = content_length else {
        return response(
            StatusCode::BAD_REQUEST,
            AgentResponse::failure(unknown_id, "invalid_content_length"),
        );
    };
    if content_length > MAX_BODY_BYTES {
        return response(
            StatusCode::PAYLOAD_TOO_LARGE,
            AgentResponse::failure(unknown_id, "request_too_large"),
        );
    }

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

    let body = match Limited::new(body, MAX_BODY_BYTES).collect().await {
        Ok(body) => body.to_bytes(),
        Err(_) => {
            return response(
                StatusCode::PAYLOAD_TOO_LARGE,
                AgentResponse::failure(unknown_id, "request_too_large"),
            );
        }
    };
    if body.len() != content_length {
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
    let plane = ControlPlane::new(policy, AuditJournal::new(audit_path), NativeWindowsPlatform);
    let result = plane.dispatch(agent_id, agent_request);
    let status = match result.status {
        ResponseStatus::Ok => StatusCode::OK,
        ResponseStatus::Denied => StatusCode::FORBIDDEN,
        ResponseStatus::Error => match result.error.as_ref().map(|error| error.code.as_str()) {
            Some("audit_unavailable" | "audit_completion_unavailable") => {
                StatusCode::SERVICE_UNAVAILABLE
            }
            Some("unsupported_platform") => StatusCode::NOT_IMPLEMENTED,
            _ => StatusCode::BAD_REQUEST,
        },
    };
    response(status, result)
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
