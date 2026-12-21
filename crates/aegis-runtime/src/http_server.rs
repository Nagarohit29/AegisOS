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
use tokio::net::{TcpListener, TcpStream};
use tokio::runtime::Builder;
use tokio::task::JoinSet;
use tokio::time::timeout_at;

const MAX_BODY_BYTES: usize = 32 * 1024;
const MAX_HEADER_BUFFER_BYTES: usize = 8 * 1024;
const MAX_CONNECTIONS: usize = 16;
// Dispatch is serial. During an outage the default five-second pipe retry
// window would block other replies. Allow a short handoff per request and
// keep the full startup readiness check.
const AUDIT_CONNECT_TIMEOUT: Duration = Duration::from_millis(100);
const CONNECTION_TIMEOUT: Duration = Duration::from_secs(10);
// Leave half a second of the three-second smoke client's budget for an
// overload response. This limits queueing only, never an in-flight append.
const MAX_DISPATCH_WAIT: Duration = Duration::from_millis(2_500);
const RATE_WINDOW: Duration = Duration::from_secs(60);
const MAX_REQUESTS_PER_WINDOW: u16 = 60;
const MAX_GLOBAL_REQUESTS_PER_WINDOW: u16 = 600;
pub const DEFAULT_LOCAL_PORT: u16 = 37_651;

#[derive(Clone)]
struct GatewaySession {
    lookup: Arc<tokio::sync::Mutex<()>>,
    dispatch: Arc<tokio::sync::Mutex<()>>,
    sid: String,
    session_id: u32,
}

/// Start a foreground loopback server. A single async thread handles network
/// traffic. One blocking dispatch at a time can access the audit broker.
pub fn serve_local(port: u16) -> io::Result<()> {
    let store_directory = AgentStore::default_directory()?;
    let _store = AgentStore::load(&store_directory)?;
    // A read-only gateway must never consume an approval, even from an older
    // client. Leave both the local activation pipe and approval store unopened.
    let gateway_session = GatewaySession {
        lookup: Arc::default(),
        dispatch: Arc::default(),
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

        serve_connections(listener, store_directory, gateway_session, || {
            BrokerAuditClient::with_connect_timeout(DEFAULT_PIPE_NAME, AUDIT_CONNECT_TIMEOUT)
        })
        .await
    })
}

async fn serve_connections<A: AuditSink + 'static>(
    listener: TcpListener,
    store_directory: std::path::PathBuf,
    gateway_session: GatewaySession,
    make_audit: impl Fn() -> A + Clone + Send + Sync + 'static,
) -> io::Result<()> {
    let port = listener.local_addr()?.port();
    let rate_limiter = Arc::new(Mutex::new(RateLimiter::default()));
    let mut connections = JoinSet::new();
    loop {
        // Reserve capacity before accepting a socket. JoinSet also cancels
        // outstanding connections if the listener exits.
        if connections.len() >= MAX_CONNECTIONS {
            connections
                .join_next()
                .await
                .transpose()
                .map_err(io::Error::other)?;
        }
        let (mut stream, _peer) = listener.accept().await?;
        #[cfg(feature = "soak-timings")]
        let metrics = ConnectionMetrics::new(_peer.port());
        let deadline = Instant::now() + CONNECTION_TIMEOUT;
        stream.set_nodelay(true)?;

        let store_directory = store_directory.clone();
        let gateway_session = gateway_session.clone();
        let rate_limiter = Arc::clone(&rate_limiter);
        let make_audit = make_audit.clone();
        connections.spawn(async move {
            let drain = std::sync::atomic::AtomicBool::new(false);
            let service = service_fn(|request: Request<hyper::body::Incoming>| {
                let store_directory = store_directory.clone();
                let gateway_session = gateway_session.clone();
                let rate_limiter = Arc::clone(&rate_limiter);
                let audit = make_audit();
                let drain = &drain;
                #[cfg(feature = "soak-timings")]
                let metrics = &metrics;
                async move {
                    #[cfg(feature = "soak-timings")]
                    let start = Instant::now();
                    let has_body = !request.body().is_end_stream();
                    let reply = route_request(
                        request,
                        port,
                        &store_directory,
                        audit,
                        &gateway_session,
                        &rate_limiter,
                        deadline,
                    )
                    .await;
                    #[cfg(feature = "soak-timings")]
                    metrics.record(start, reply.status());
                    if has_body && reply.status().is_client_error() {
                        drain.store(true, std::sync::atomic::Ordering::Relaxed);
                    }
                    Ok::<_, Infallible>(reply)
                }
            });

            let io = TokioIo::new(&mut stream);
            let connection = hyper::server::conn::http1::Builder::new()
                .keep_alive(false)
                .max_buf_size(MAX_HEADER_BUFFER_BYTES)
                .serve_connection(io, service);

            let result = timeout_at(deadline.into(), connection).await;
            if matches!(result, Ok(Ok(()))) && drain.load(std::sync::atomic::Ordering::Relaxed) {
                finish_denial(&stream, deadline).await;
            }
            #[cfg(feature = "soak-timings")]
            metrics.finish(result);
        });
    }
}

// Hyper has flushed the denial and shut down the write side. On Windows,
// dropping the socket while a delayed body is arriving can reset the connection
// and erase that reply (RFC 9112 section 9.6). Discard only bounded bytes;
// never parse a second request or extend the original connection deadline.
async fn finish_denial(stream: &TcpStream, deadline: Instant) {
    let end = deadline.min(Instant::now() + Duration::from_millis(200));
    let mut remaining = MAX_BODY_BYTES;
    let mut buffer = [0u8; 1024];
    while remaining > 0 && Instant::now() < end {
        if !matches!(timeout_at(end.into(), stream.readable()).await, Ok(Ok(()))) {
            break;
        }
        let count = remaining.min(buffer.len());
        match stream.try_read(&mut buffer[..count]) {
            Ok(0) => break,
            Ok(n) => remaining -= n,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
            Err(_) => break,
        }
    }
}

// Only built into the opt-in diagnostic binary. Use the ephemeral loopback
// port to match client samples. Never serialize request content or error text.
#[cfg(feature = "soak-timings")]
struct ConnectionMetrics {
    peer: u16,
    accepted: Instant,
    route: std::sync::OnceLock<(Duration, Duration, u16)>,
}

#[cfg(feature = "soak-timings")]
impl ConnectionMetrics {
    fn new(peer: u16) -> Self {
        Self {
            peer,
            accepted: Instant::now(),
            route: std::sync::OnceLock::new(),
        }
    }

    fn record(&self, start: Instant, status: StatusCode) {
        let _ = self.route.set((
            start.duration_since(self.accepted),
            start.elapsed(),
            status.as_u16(),
        ));
    }

    fn finish(&self, result: Result<Result<(), hyper::Error>, tokio::time::error::Elapsed>) {
        use std::io::Write;
        let (queued, route, status) = self.route.get().copied().unwrap_or_default();
        let reason = match result {
            Ok(Ok(())) if status == 0 => 1, // peer closed without a request
            Ok(Ok(())) => 0,
            Err(_) => 2, // gateway deadline
            Ok(Err(e)) if e.is_incomplete_message() => 3,
            Ok(Err(e)) if e.is_parse() => 4,
            Ok(Err(e)) if e.is_closed() || e.is_canceled() => 5,
            Ok(Err(e)) if is_peer_disconnect(&e) => 6,
            Ok(Err(_)) => 7,
        };
        let _ = writeln!(
            io::stdout(),
            "gateway_connection_us={} {} {} {} {} {}",
            self.peer,
            self.accepted.elapsed().as_micros(),
            queued.as_micros(),
            route.as_micros(),
            status,
            reason
        );
    }
}

#[cfg(feature = "soak-timings")]
fn is_peer_disconnect(mut error: &dyn std::error::Error) -> bool {
    while let Some(source) = error.source() {
        if let Some(e) = source.downcast_ref::<io::Error>() {
            return matches!(
                e.kind(),
                io::ErrorKind::ConnectionReset
                    | io::ErrorKind::ConnectionAborted
                    | io::ErrorKind::BrokenPipe
            );
        }
        error = source;
    }
    false
}

async fn route_request<B>(
    request: Request<B>,
    port: u16,
    store_directory: &Path,
    audit: impl AuditSink + 'static,
    gateway_session: &GatewaySession,
    rate_limiter: &Arc<Mutex<RateLimiter>>,
    deadline: Instant,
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

    let agent_id =
        match authenticate_for_admission(store_directory, token, &gateway_session.lookup, deadline)
            .await
        {
            Ok(id) => id,
            Err((status, code)) => {
                return response(status, AgentResponse::failure(unknown_id, code));
            }
        };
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

    let length = content_length.expect("operation requests have a content length");
    let agent_request = match read_operation(body, length).await {
        Ok(operation) => operation,
        Err((status, code)) => return response(status, AgentResponse::failure(unknown_id, code)),
    };

    // Wait asynchronously so a slow journal cannot stall socket I/O. Await
    // the slot before spawning so there is at most one dispatch job, even if
    // a connection times out while that job is completing its audit pair.
    let queued = Instant::now();
    let queue_deadline = (queued + MAX_DISPATCH_WAIT).min(deadline);
    let lock = Arc::clone(&gateway_session.dispatch).lock_owned();
    let slot = timeout_at(queue_deadline.into(), lock).await;
    let admitted = Instant::now();
    // A ready lock can win the same poll as the timer. Check the clock
    // before moving the guard to a worker. A refused read cannot run later.
    if admitted >= deadline {
        return response(
            StatusCode::REQUEST_TIMEOUT,
            AgentResponse::failure(unknown_id, "request_timeout"),
        );
    }
    let slot = match slot {
        Ok(guard) if admitted < queue_deadline => guard,
        _ => {
            return response(
                StatusCode::SERVICE_UNAVAILABLE,
                AgentResponse::failure(unknown_id, "dispatch_busy"),
            );
        }
    };
    let directory = store_directory.to_owned();
    let token = zeroize::Zeroizing::new(token.to_owned());
    let gateway = gateway_session.clone();
    tokio::task::spawn_blocking(move || {
        let _slot = slot;
        #[cfg(feature = "soak-timings")]
        {
            use std::io::Write;
            // Durations only. No request IDs, peer addresses or credentials.
            let worker_wait = admitted.elapsed();
            let _ = writeln!(
                io::stdout(),
                "soak_wait_us={} {} {}",
                CONNECTION_TIMEOUT
                    .saturating_sub(deadline.saturating_duration_since(queued))
                    .as_micros(),
                admitted.saturating_duration_since(queued).as_micros(),
                worker_wait.as_micros(),
            );
        }
        dispatch_read(
            &directory,
            &token,
            agent_id,
            agent_request,
            audit,
            &gateway,
            deadline,
        )
    })
    .await
    .unwrap_or_else(|_| {
        response(
            StatusCode::SERVICE_UNAVAILABLE,
            AgentResponse::failure(unknown_id, "dispatch_unavailable"),
        )
    })
}

fn dispatch_read(
    directory: &Path,
    token: &str,
    agent_id: String,
    agent_request: AgentRequest,
    audit: impl AuditSink,
    gateway_session: &GatewaySession,
    deadline: Instant,
) -> Response<Full<Bytes>> {
    let unknown_id = "unknown";
    // Every read may wait for a body, another dispatch or a worker. Check
    // the same agent's current grants without charging either limit twice.
    let agent_store = match authenticate(directory, token) {
        Ok((fresh, id)) if id == agent_id => fresh,
        Ok(_) => {
            return response(
                StatusCode::UNAUTHORIZED,
                AgentResponse::failure(unknown_id, "unauthorized"),
            );
        }
        Err((status, code)) => return response(status, AgentResponse::failure(unknown_id, code)),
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
    // The worker may start late. Never begin an expired dispatch.
    if Instant::now() >= deadline {
        return response(
            StatusCode::REQUEST_TIMEOUT,
            AgentResponse::failure(unknown_id, "request_timeout"),
        );
    }
    #[cfg(feature = "soak-timings")]
    let dispatch = Instant::now();
    let result = plane.dispatch_with_session(session, agent_request);
    #[cfg(feature = "soak-timings")]
    {
        use std::io::Write;
        let _ = writeln!(
            io::stdout(),
            "soak_route_us={} {}",
            CONNECTION_TIMEOUT
                .saturating_sub(deadline.saturating_duration_since(dispatch))
                .as_micros(),
            dispatch.elapsed().as_micros(),
        );
    }
    response(response_status(&result), result)
}

// Directory enumeration and file reads can stall even for a small store.
// Keep them off the socket thread. A cancelled connection cannot cancel a
// running blocking task, so that task must retain the single lookup slot.
async fn authenticate_for_admission(
    directory: &Path,
    token: &str,
    lookup: &Arc<tokio::sync::Mutex<()>>,
    deadline: Instant,
) -> Result<String, (StatusCode, &'static str)> {
    let expired = (StatusCode::REQUEST_TIMEOUT, "request_timeout");
    #[cfg(feature = "soak-timings")]
    let queued = Instant::now();
    let result = timeout_at(deadline.into(), async {
        let slot = Arc::clone(lookup).lock_owned().await;
        #[cfg(feature = "soak-timings")]
        let acquired = Instant::now();
        if Instant::now() >= deadline {
            return Err(expired);
        }
        let directory = directory.to_owned();
        let token = zeroize::Zeroizing::new(token.to_owned());
        #[cfg(feature = "soak-timings")]
        let submitted = Instant::now();
        tokio::task::spawn_blocking(move || {
            let _slot = slot;
            if Instant::now() >= deadline {
                return Err(expired);
            }
            #[cfg(feature = "soak-timings")]
            let started = Instant::now();
            let result = authenticate(&directory, &token).map(|(_, id)| id);
            #[cfg(feature = "soak-timings")]
            {
                use std::io::Write;
                let auth = started.elapsed().as_micros();
                // Subtract cumulative microseconds so the parts add up even
                // when an interval crosses a rounding boundary. Keep the
                // original row for older readers and emit both together.
                let wait = started.saturating_duration_since(queued).as_micros();
                let slot_wait = acquired.saturating_duration_since(queued).as_micros();
                let submit = submitted.saturating_duration_since(queued).as_micros();
                let _ = writeln!(
                    io::stdout(),
                    "soak_lookup_us={wait} {auth}\nsoak_lookup_split_us={slot_wait} {} {}",
                    submit.saturating_sub(slot_wait),
                    wait.saturating_sub(submit),
                );
            }
            result
        })
        .await
        .map_err(|_| (StatusCode::SERVICE_UNAVAILABLE, "agent_store_unavailable"))?
    })
    .await
    .map_err(|_| expired)?;
    // A ready task can win the same poll as the connection timeout.
    if Instant::now() >= deadline {
        return Err(expired);
    }
    result
}

fn authenticate(
    directory: &Path,
    token: &str,
) -> Result<(AgentStore, String), (StatusCode, &'static str)> {
    let store = AgentStore::load(directory)
        .map_err(|_| (StatusCode::SERVICE_UNAVAILABLE, "agent_store_unavailable"))?;
    let agent = store
        .authenticate(token)
        .ok_or((StatusCode::UNAUTHORIZED, "unauthorized"))?;
    let id = agent.id.clone();
    Ok((store, id))
}

async fn read_operation<B>(
    body: B,
    length: usize,
) -> Result<AgentRequest, (StatusCode, &'static str)>
where
    B: Body<Data = Bytes>,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let bytes = Limited::new(body, MAX_BODY_BYTES)
        .collect()
        .await
        .map_err(|_| (StatusCode::PAYLOAD_TOO_LARGE, "request_too_large"))?
        .to_bytes();
    if bytes.len() != length {
        return Err((StatusCode::BAD_REQUEST, "content_length_mismatch"));
    }
    serde_json::from_slice(&bytes).map_err(|_| (StatusCode::BAD_REQUEST, "invalid_json"))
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
