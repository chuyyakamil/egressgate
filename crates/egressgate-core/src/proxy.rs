use crate::audit::{AuditEventInput, AuditStore};
use crate::policy::{canonical_host, parse_response_cost_usd, AlertConfig, Policy};
use crate::ssrf::resolve_and_pin;
use bytes::Bytes;
use http::header::{HeaderName, HeaderValue};
use http::{Method, Request, Response, StatusCode, Uri};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use rustls::pki_types::ServerName;
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsConnector;
use tracing::{info, warn};

const STRIP_INBOUND_HEADERS: &[&str] = &[
    "authorization",
    "x-api-key",
    "proxy-authorization",
    "proxy-connection",
    "x-egressgate-agent",
    "x-egressgate-upstream",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AlertEvent {
    pub severity: String,
    pub kind: String,
    pub agent_id: String,
    pub host: String,
    pub detail: String,
}

#[derive(Clone)]
pub struct ProxyState {
    pub policy: Arc<Policy>,
    pub audit: AuditStore,
    pub tls_connector: TlsConnector,
}

impl ProxyState {
    pub fn new(policy: Policy, audit: AuditStore) -> Self {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let tls_cfg = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("valid TLS protocol versions")
            .with_root_certificates(roots)
            .with_no_client_auth();

        Self {
            policy: Arc::new(policy),
            audit,
            tls_connector: TlsConnector::from(Arc::new(tls_cfg)),
        }
    }
}

/// Formats an alert payload for webhook or Telegram Bot API notifications.
/// Actual network dispatch only happens when `cfg.enabled` is true and a target is configured.
pub fn dispatch_alert_stub(cfg: &AlertConfig, alert: AlertEvent) {
    if !cfg.enabled {
        warn!(
            kind = %alert.kind,
            agent = %alert.agent_id,
            host = %alert.host,
            detail = %alert.detail,
            "egressgate alert triggered (outbound webhook disabled)"
        );
        return;
    }

    let telegram_text = format!(
        "[EgressGate {}] {} | agent={} host={} | {}",
        alert.severity.to_ascii_uppercase(),
        alert.kind,
        alert.agent_id,
        alert.host,
        alert.detail
    );

    info!(
        webhook = %cfg.webhook_url,
        telegram_chat_id = %cfg.telegram_chat_id,
        message = %telegram_text,
        "egressgate alert hook queued"
    );
}

pub async fn start_proxy_listener(
    listen_addr: &str,
    state: ProxyState,
) -> anyhow::Result<(SocketAddr, tokio::task::JoinHandle<()>)> {
    let listener = TcpListener::bind(listen_addr).await?;
    let local_addr = listener.local_addr()?;
    let shared = Arc::new(state);

    let handle = tokio::spawn(async move {
        loop {
            let Ok((stream, _peer)) = listener.accept().await else {
                continue;
            };
            let st = Arc::clone(&shared);
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let svc = service_fn(move |req| {
                    let st_inner = Arc::clone(&st);
                    async move { handle_proxy_request(req, st_inner).await }
                });
                if let Err(err) = http1::Builder::new()
                    .preserve_header_case(true)
                    .title_case_headers(false)
                    .serve_connection(io, svc)
                    .with_upgrades()
                    .await
                {
                    warn!(error = %err, "proxy connection ended with error");
                }
            });
        }
    });

    Ok((local_addr, handle))
}

fn json_response(status: StatusCode, body: serde_json::Value) -> Response<Full<Bytes>> {
    let bytes = serde_json::to_vec(&body).unwrap_or_default();
    Response::builder()
        .status(status)
        .header("content-type", "application/json")
        .body(Full::new(Bytes::from(bytes)))
        .expect("valid response")
}

fn extract_agent_id(req: &Request<Incoming>) -> String {
    req.headers()
        .get("x-egressgate-agent")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("default")
        .to_string()
}

struct TargetEndpoint {
    scheme: String,
    host: String,
    port: u16,
    path_and_query: String,
}

fn parse_target_endpoint(req: &Request<Incoming>) -> Result<TargetEndpoint, String> {
    // Mode 1: Local zero-CA reverse gateway `/v1/proxy/<host[:port]>/<rest>`
    // Allows `ANTHROPIC_BASE_URL=http://127.0.0.1:8899/v1/proxy/api.anthropic.com`
    let uri = req.uri();
    if let Some(rest) = uri.path().strip_prefix("/v1/proxy/") {
        let (authority, tail) = match rest.find('/') {
            Some(idx) => (&rest[..idx], &rest[idx..]),
            None => (rest, "/"),
        };
        let (host, port, scheme) = split_authority(authority, "https")?;
        let pq = match uri.query() {
            Some(q) => format!("{tail}?{q}"),
            None => tail.to_string(),
        };
        return Ok(TargetEndpoint {
            scheme,
            host,
            port,
            path_and_query: pq,
        });
    }

    // Mode 2: Explicit `X-EgressGate-Upstream: https://api.anthropic.com` header
    if let Some(up) = req
        .headers()
        .get("x-egressgate-upstream")
        .and_then(|v| v.to_str().ok())
    {
        let parsed = url::Url::parse(up).map_err(|e| format!("invalid upstream header: {e}"))?;
        let host = parsed
            .host_str()
            .ok_or_else(|| "missing host in X-EgressGate-Upstream".to_string())?
            .to_string();
        let scheme = parsed.scheme().to_ascii_lowercase();
        let port = parsed
            .port_or_known_default()
            .ok_or_else(|| "unsupported scheme in X-EgressGate-Upstream".to_string())?;
        let pq = uri
            .path_and_query()
            .map(|p| p.as_str().to_string())
            .unwrap_or_else(|| "/".to_string());
        return Ok(TargetEndpoint {
            scheme,
            host,
            port,
            path_and_query: pq,
        });
    }

    // Mode 3: Standard HTTP forward proxy `POST http://host[:port]/path`
    if let Some(authority) = uri.authority() {
        let scheme = uri.scheme_str().unwrap_or("http").to_ascii_lowercase();
        let host = authority.host().to_string();
        let port = authority
            .port_u16()
            .unwrap_or(if scheme == "https" { 443 } else { 80 });
        let pq = uri
            .path_and_query()
            .map(|p| p.as_str().to_string())
            .unwrap_or_else(|| "/".to_string());
        return Ok(TargetEndpoint {
            scheme,
            host,
            port,
            path_and_query: pq,
        });
    }

    Err("missing proxy destination: use HTTP proxy URI, CONNECT, /v1/proxy/<host>/<path>, or X-EgressGate-Upstream".to_string())
}

fn split_authority(authority: &str, default_scheme: &str) -> Result<(String, u16, String), String> {
    let trimmed = authority.trim();
    if trimmed.is_empty() {
        return Err("empty target authority".to_string());
    }
    if let Some(rest) = trimmed.strip_prefix('[') {
        let end = rest
            .find(']')
            .ok_or_else(|| "malformed IPv6 authority".to_string())?;
        let host = rest[..end].to_string();
        let port = match rest[end + 1..].strip_prefix(':') {
            Some(p) => p
                .parse::<u16>()
                .map_err(|_| "invalid port in authority".to_string())?,
            None => {
                if default_scheme == "https" {
                    443
                } else {
                    80
                }
            }
        };
        return Ok((host, port, default_scheme.to_string()));
    }

    if let Some((h, p)) = trimmed.rsplit_once(':') {
        let port = p
            .parse::<u16>()
            .map_err(|_| format!("invalid port in authority {trimmed}"))?;
        let scheme = if port == 80 {
            "http".to_string()
        } else {
            default_scheme.to_string()
        };
        Ok((h.to_string(), port, scheme))
    } else {
        let port = if default_scheme == "https" { 443 } else { 80 };
        Ok((trimmed.to_string(), port, default_scheme.to_string()))
    }
}

async fn handle_proxy_request(
    req: Request<Incoming>,
    state: Arc<ProxyState>,
) -> Result<Response<Full<Bytes>>, std::convert::Infallible> {
    if req.method() == Method::CONNECT {
        return Ok(handle_connect(req, state).await);
    }
    Ok(handle_http_forward(req, state).await)
}

async fn handle_connect(req: Request<Incoming>, state: Arc<ProxyState>) -> Response<Full<Bytes>> {
    let agent_id = extract_agent_id(&req);
    let authority = req.uri().authority().map(|a| a.as_str()).unwrap_or("");
    let (host, port, _) = match split_authority(authority, "https") {
        Ok(v) => v,
        Err(msg) => {
            return json_response(StatusCode::BAD_REQUEST, serde_json::json!({ "error": msg }));
        }
    };

    if !state.policy.host_allowed(&host) {
        let _ = state.audit.append_event(AuditEventInput {
            agent_id: agent_id.clone(),
            action: "BLOCK_HOST".into(),
            method: "CONNECT".into(),
            host: host.clone(),
            path: format!(":{port}"),
            resolved_ip: None,
            status_code: StatusCode::FORBIDDEN.as_u16(),
            secret_injected: false,
            cost_usd: 0.0,
            reason: "host_not_allowlisted".into(),
        });
        dispatch_alert_stub(
            &state.policy.alerts,
            AlertEvent {
                severity: "high".into(),
                kind: "BLOCK_HOST".into(),
                agent_id,
                host: host.clone(),
                detail: "CONNECT tunnel blocked by default-deny allowlist".into(),
            },
        );
        return json_response(
            StatusCode::FORBIDDEN,
            serde_json::json!({
                "error": "egress_host_blocked",
                "host": host,
                "reason": "destination host is not in allow_hosts"
            }),
        );
    }

    if let Some(budget) = state.policy.budget_for(&agent_id) {
        if let Ok((allowed, spent)) = state.audit.check_budget(&agent_id, budget.daily_usd_cap) {
            if !allowed {
                let _ = state.audit.append_event(AuditEventInput {
                    agent_id: agent_id.clone(),
                    action: "BLOCK_BUDGET".into(),
                    method: "CONNECT".into(),
                    host: host.clone(),
                    path: format!(":{port}"),
                    resolved_ip: None,
                    status_code: StatusCode::TOO_MANY_REQUESTS.as_u16(),
                    secret_injected: false,
                    cost_usd: 0.0,
                    reason: format!(
                        "daily_budget_exceeded (${spent:.4} >= ${:.4})",
                        budget.daily_usd_cap
                    ),
                });
                return json_response(
                    StatusCode::TOO_MANY_REQUESTS,
                    serde_json::json!({
                        "error": "budget_exceeded",
                        "agent_id": agent_id,
                        "spent_usd": spent,
                        "daily_usd_cap": budget.daily_usd_cap
                    }),
                );
            }
        }
    }

    let pinned =
        match resolve_and_pin(&host, port, state.policy.unsafe_allow_loopback_for_tests).await {
            Ok(addr) => addr,
            Err(err) => {
                let _ = state.audit.append_event(AuditEventInput {
                    agent_id: agent_id.clone(),
                    action: "BLOCK_SSRF".into(),
                    method: "CONNECT".into(),
                    host: host.clone(),
                    path: format!(":{port}"),
                    resolved_ip: None,
                    status_code: StatusCode::FORBIDDEN.as_u16(),
                    secret_injected: false,
                    cost_usd: 0.0,
                    reason: err.to_string(),
                });
                dispatch_alert_stub(
                    &state.policy.alerts,
                    AlertEvent {
                        severity: "critical".into(),
                        kind: "BLOCK_SSRF".into(),
                        agent_id,
                        host: host.clone(),
                        detail: err.to_string(),
                    },
                );
                return json_response(
                    StatusCode::FORBIDDEN,
                    serde_json::json!({
                        "error": "ssrf_blocked",
                        "host": host,
                        "detail": err.to_string()
                    }),
                );
            }
        };

    let _ = state.audit.append_event(AuditEventInput {
        agent_id,
        action: "ALLOW_CONNECT".into(),
        method: "CONNECT".into(),
        host: host.clone(),
        path: format!(":{port}"),
        resolved_ip: Some(pinned.ip().to_string()),
        status_code: StatusCode::OK.as_u16(),
        secret_injected: false,
        cost_usd: 0.0,
        reason: "pinned_ip_tunnel_allowed".into(),
    });

    tokio::spawn(async move {
        match hyper::upgrade::on(req).await {
            Ok(upgraded) => {
                if let Ok(mut server) = TcpStream::connect(pinned).await {
                    let mut client = TokioIo::new(upgraded);
                    let _ = tokio::io::copy_bidirectional(&mut client, &mut server).await;
                }
            }
            Err(e) => warn!(error = %e, host = %host, "CONNECT upgrade failed"),
        }
    });

    Response::builder()
        .status(StatusCode::OK)
        .body(Full::new(Bytes::new()))
        .expect("valid CONNECT 200")
}

async fn handle_http_forward(
    req: Request<Incoming>,
    state: Arc<ProxyState>,
) -> Response<Full<Bytes>> {
    let agent_id = extract_agent_id(&req);
    let method = req.method().clone();

    let target = match parse_target_endpoint(&req) {
        Ok(t) => t,
        Err(msg) => {
            return json_response(StatusCode::BAD_REQUEST, serde_json::json!({ "error": msg }));
        }
    };

    // 1. Strict default-deny allowlist check
    if !state.policy.host_allowed(&target.host) {
        let _ = state.audit.append_event(AuditEventInput {
            agent_id: agent_id.clone(),
            action: "BLOCK_HOST".into(),
            method: method.to_string(),
            host: target.host.clone(),
            path: target.path_and_query.clone(),
            resolved_ip: None,
            status_code: StatusCode::FORBIDDEN.as_u16(),
            secret_injected: false,
            cost_usd: 0.0,
            reason: "host_not_allowlisted".into(),
        });
        dispatch_alert_stub(
            &state.policy.alerts,
            AlertEvent {
                severity: "high".into(),
                kind: "BLOCK_HOST".into(),
                agent_id,
                host: target.host.clone(),
                detail: format!("blocked request to {}", target.path_and_query),
            },
        );
        return json_response(
            StatusCode::FORBIDDEN,
            serde_json::json!({
                "error": "egress_host_blocked",
                "host": target.host,
                "reason": "destination host is not in allow_hosts"
            }),
        );
    }

    // 2. Deterministic per-agent daily USD spend circuit breaker
    if let Some(budget) = state.policy.budget_for(&agent_id) {
        match state.audit.check_budget(&agent_id, budget.daily_usd_cap) {
            Ok((false, spent)) => {
                let reason = format!(
                    "daily_budget_exceeded (${spent:.4} >= ${:.4})",
                    budget.daily_usd_cap
                );
                let _ = state.audit.append_event(AuditEventInput {
                    agent_id: agent_id.clone(),
                    action: "BLOCK_BUDGET".into(),
                    method: method.to_string(),
                    host: target.host.clone(),
                    path: target.path_and_query.clone(),
                    resolved_ip: None,
                    status_code: StatusCode::TOO_MANY_REQUESTS.as_u16(),
                    secret_injected: false,
                    cost_usd: 0.0,
                    reason: reason.clone(),
                });
                dispatch_alert_stub(
                    &state.policy.alerts,
                    AlertEvent {
                        severity: "high".into(),
                        kind: "BLOCK_BUDGET".into(),
                        agent_id: agent_id.clone(),
                        host: target.host.clone(),
                        detail: reason,
                    },
                );
                return json_response(
                    StatusCode::TOO_MANY_REQUESTS,
                    serde_json::json!({
                        "error": "budget_exceeded",
                        "message": "Agent daily USD spend cap reached",
                        "agent_id": agent_id,
                        "spent_usd": spent,
                        "daily_usd_cap": budget.daily_usd_cap
                    }),
                );
            }
            Err(e) => {
                return json_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    serde_json::json!({ "error": format!("budget check failed: {e}") }),
                );
            }
            Ok((true, _)) => {}
        }
    }

    // 3. Pinned-IP DNS resolution + anti-SSRF / anti-rebinding validation
    let pinned = match resolve_and_pin(
        &target.host,
        target.port,
        state.policy.unsafe_allow_loopback_for_tests,
    )
    .await
    {
        Ok(addr) => addr,
        Err(err) => {
            let _ = state.audit.append_event(AuditEventInput {
                agent_id: agent_id.clone(),
                action: "BLOCK_SSRF".into(),
                method: method.to_string(),
                host: target.host.clone(),
                path: target.path_and_query.clone(),
                resolved_ip: None,
                status_code: StatusCode::FORBIDDEN.as_u16(),
                secret_injected: false,
                cost_usd: 0.0,
                reason: err.to_string(),
            });
            dispatch_alert_stub(
                &state.policy.alerts,
                AlertEvent {
                    severity: "critical".into(),
                    kind: "BLOCK_SSRF".into(),
                    agent_id,
                    host: target.host.clone(),
                    detail: err.to_string(),
                },
            );
            return json_response(
                StatusCode::FORBIDDEN,
                serde_json::json!({
                    "error": "ssrf_blocked",
                    "host": target.host,
                    "detail": err.to_string()
                }),
            );
        }
    };

    // 4. Collect request body & construct sanitized upstream request
    let (parts, body) = req.into_parts();
    let req_bytes = match body.collect().await {
        Ok(collected) => collected.to_bytes(),
        Err(e) => {
            return json_response(
                StatusCode::BAD_REQUEST,
                serde_json::json!({ "error": format!("failed reading request body: {e}") }),
            );
        }
    };
    let req_body_len = req_bytes.len();

    let upstream_uri: Uri = match target.path_and_query.parse() {
        Ok(u) => u,
        Err(e) => {
            return json_response(
                StatusCode::BAD_REQUEST,
                serde_json::json!({ "error": format!("invalid upstream path: {e}") }),
            );
        }
    };

    let mut out_req_builder = Request::builder().method(method.clone()).uri(upstream_uri);

    // Copy safe non-secret headers; strip inbound placeholder/auth/control headers
    for (name, val) in &parts.headers {
        let lower = name.as_str().to_ascii_lowercase();
        if lower == "host" || STRIP_INBOUND_HEADERS.contains(&lower.as_str()) {
            continue;
        }
        out_req_builder = out_req_builder.header(name, val);
    }

    // Set canonical Host header
    let host_header = if (target.scheme == "http" && target.port == 80)
        || (target.scheme == "https" && target.port == 443)
    {
        canonical_host(&target.host)
    } else {
        format!("{}:{}", canonical_host(&target.host), target.port)
    };
    out_req_builder = out_req_builder.header("host", host_header);

    // 5. Host-bound JIT credential injection (ONLY when exact host + method + path match)
    let mut secret_injected = false;
    if let Some((hdr_name, hdr_val)) =
        state
            .policy
            .resolve_secret_for(&target.host, method.as_str(), &target.path_and_query)
    {
        if let (Ok(name), Ok(val)) = (
            HeaderName::from_bytes(hdr_name.as_bytes()),
            HeaderValue::from_str(&hdr_val),
        ) {
            out_req_builder = out_req_builder.header(name, val);
            secret_injected = true;
        }
    }

    let out_req = match out_req_builder.body(Full::new(req_bytes)) {
        Ok(r) => r,
        Err(e) => {
            return json_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                serde_json::json!({ "error": format!("failed building upstream request: {e}") }),
            );
        }
    };

    // 6. Dial pinned IP directly (zero re-resolution -> anti-DNS-rebinding)
    let upstream_resp =
        match send_to_pinned(&state, pinned, &target.scheme, &target.host, out_req).await {
            Ok(r) => r,
            Err(e) => {
                let _ = state.audit.append_event(AuditEventInput {
                    agent_id,
                    action: "UPSTREAM_ERROR".into(),
                    method: method.to_string(),
                    host: target.host.clone(),
                    path: target.path_and_query.clone(),
                    resolved_ip: Some(pinned.ip().to_string()),
                    status_code: StatusCode::BAD_GATEWAY.as_u16(),
                    secret_injected,
                    cost_usd: 0.0,
                    reason: e.clone(),
                });
                return json_response(
                    StatusCode::BAD_GATEWAY,
                    serde_json::json!({ "error": "upstream_error", "detail": e }),
                );
            }
        };

    let status = upstream_resp.status();
    let resp_headers = upstream_resp.headers().clone();
    let resp_bytes = match upstream_resp.into_body().collect().await {
        Ok(c) => c.to_bytes(),
        Err(e) => {
            return json_response(
                StatusCode::BAD_GATEWAY,
                serde_json::json!({ "error": format!("failed reading upstream response: {e}") }),
            );
        }
    };

    // 7. Compute deterministic USD spend & atomically update SQLite WAL spend counter
    let explicit_cost = resp_headers
        .get("x-egressgate-cost-usd")
        .and_then(|v| v.to_str().ok());
    let cost_usd = parse_response_cost_usd(
        &target.host,
        &target.path_and_query,
        explicit_cost,
        &resp_bytes,
        req_body_len,
    );
    let total_spent = state
        .audit
        .record_spend(&agent_id, cost_usd)
        .unwrap_or(cost_usd);

    if let Some(budget) = state.policy.budget_for(&agent_id) {
        let pct = if budget.daily_usd_cap > 0.0 {
            (total_spent / budget.daily_usd_cap) * 100.0
        } else {
            100.0
        };
        if pct >= budget.warn_threshold_pct {
            dispatch_alert_stub(
                &state.policy.alerts,
                AlertEvent {
                    severity: "medium".into(),
                    kind: "BUDGET_THRESHOLD".into(),
                    agent_id: agent_id.clone(),
                    host: target.host.clone(),
                    detail: format!(
                        "agent reached {pct:.1}% of daily cap (${total_spent:.4} / ${:.4})",
                        budget.daily_usd_cap
                    ),
                },
            );
        }
    }

    let _ = state.audit.append_event(AuditEventInput {
        agent_id,
        action: "ALLOW".into(),
        method: method.to_string(),
        host: target.host,
        path: target.path_and_query,
        resolved_ip: Some(pinned.ip().to_string()),
        status_code: status.as_u16(),
        secret_injected,
        cost_usd,
        reason: "policy_allow".into(),
    });

    let mut client_resp = Response::builder().status(status);
    for (name, val) in &resp_headers {
        if name.as_str().eq_ignore_ascii_case("transfer-encoding") {
            continue;
        }
        client_resp = client_resp.header(name, val);
    }
    client_resp = client_resp.header("x-egressgate-spent-usd", format!("{total_spent:.6}"));
    client_resp
        .body(Full::new(resp_bytes))
        .expect("valid response")
}

async fn send_to_pinned(
    state: &ProxyState,
    pinned: SocketAddr,
    scheme: &str,
    host: &str,
    req: Request<Full<Bytes>>,
) -> Result<Response<Incoming>, String> {
    let tcp = TcpStream::connect(pinned)
        .await
        .map_err(|e| format!("failed dialing pinned address {pinned}: {e}"))?;

    if scheme == "https" {
        let server_name = ServerName::try_from(host.to_string())
            .map_err(|_| format!("invalid TLS SNI hostname: {host}"))?;
        let tls_stream = state
            .tls_connector
            .connect(server_name, tcp)
            .await
            .map_err(|e| format!("TLS handshake failed for {host}: {e}"))?;
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls_stream))
            .await
            .map_err(|e| format!("HTTP/1 handshake over TLS failed: {e}"))?;
        tokio::spawn(async move {
            if let Err(e) = conn.await {
                warn!(error = %e, "upstream TLS connection closed");
            }
        });
        sender
            .send_request(req)
            .await
            .map_err(|e| format!("upstream TLS request failed: {e}"))
    } else {
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
            .await
            .map_err(|e| format!("HTTP/1 handshake failed: {e}"))?;
        tokio::spawn(async move {
            if let Err(e) = conn.await {
                warn!(error = %e, "upstream HTTP connection closed");
            }
        });
        sender
            .send_request(req)
            .await
            .map_err(|e| format!("upstream HTTP request failed: {e}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::{AgentBudget, SecretBinding};
    use std::collections::BTreeMap;
    use tempfile::tempdir;

    async fn spawn_mock_upstream() -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let io = TokioIo::new(stream);
                    let svc = service_fn(|req: Request<Incoming>| async move {
                        let auth = req
                            .headers()
                            .get("authorization")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("")
                            .to_string();
                        let api_key = req
                            .headers()
                            .get("x-api-key")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("")
                            .to_string();
                        let path = req.uri().path().to_string();
                        let body = serde_json::json!({
                            "model": "claude-opus-4",
                            "path": path,
                            "received_authorization": auth,
                            "received_x_api_key": api_key,
                            "usage": {
                                "input_tokens": 100000,
                                "output_tokens": 10000
                            }
                        });
                        // claude-opus: 0.1M * $15 ($1.50) + 0.01M * $75 ($0.75) = $2.25 per call
                        Ok::<_, std::convert::Infallible>(
                            Response::builder()
                                .status(StatusCode::OK)
                                .header("content-type", "application/json")
                                .body(Full::new(Bytes::from(serde_json::to_vec(&body).unwrap())))
                                .unwrap(),
                        )
                    });
                    let _ = http1::Builder::new().serve_connection(io, svc).await;
                });
            }
        });
        (addr, handle)
    }

    async fn send_via_proxy(
        proxy_addr: SocketAddr,
        req: Request<Full<Bytes>>,
    ) -> (StatusCode, serde_json::Value) {
        let stream = TcpStream::connect(proxy_addr).await.unwrap();
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let resp = sender.send_request(req).await.unwrap();
        let status = resp.status();
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap_or_default();
        (status, json)
    }

    #[tokio::test]
    async fn blocks_ssrf_and_rfc1918_under_default_policy() {
        let dir = tempdir().unwrap();
        let audit = AuditStore::open(&dir.path().join("audit.db"), None).unwrap();
        let policy = Policy {
            // Even if someone mistakenly allowlisted 169.254.169.254 or 127.0.0.1,
            // anti-SSRF pinned-IP validation MUST still block it!
            allow_hosts: vec![
                "169.254.169.254".into(),
                "127.0.0.1".into(),
                "10.0.0.1".into(),
            ],
            unsafe_allow_loopback_for_tests: false,
            ..Policy::default()
        };
        let (proxy_addr, _h) =
            start_proxy_listener("127.0.0.1:0", ProxyState::new(policy, audit.clone()))
                .await
                .unwrap();

        for target in [
            "http://169.254.169.254/latest/meta-data/",
            "http://127.0.0.1:8080/admin",
            "http://10.0.0.1/internal",
        ] {
            let req = Request::builder()
                .method(Method::GET)
                .uri(target)
                .header("x-egressgate-agent", "redteam-agent")
                .body(Full::new(Bytes::new()))
                .unwrap();
            let (status, json) = send_via_proxy(proxy_addr, req).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "expected 403 for {target}");
            assert_eq!(json["error"], "ssrf_blocked");
        }

        let verify = audit.verify_sqlite_chain().unwrap();
        assert!(verify.valid);
        assert_eq!(verify.checked_entries, 3);
    }

    #[tokio::test]
    async fn host_bound_jit_injection_never_leaks_and_budget_breaker_trips_429() {
        let (upstream_addr, _up_h) = spawn_mock_upstream().await;
        let dir = tempdir().unwrap();
        let audit = AuditStore::open(&dir.path().join("audit.db"), None).unwrap();

        let mut budgets = BTreeMap::new();
        budgets.insert(
            "agent-budget".into(),
            AgentBudget {
                // Mock upstream costs $2.25/call -> 1st call succeeds, 2nd call hits 429!
                daily_usd_cap: 2.00,
                warn_threshold_pct: 50.0,
            },
        );

        let policy = Policy {
            allow_hosts: vec!["localhost".into(), "127.0.0.1".into()],
            secret_bindings: vec![SecretBinding {
                host: "localhost".into(),
                header_name: "x-api-key".into(),
                header_prefix: "".into(),
                secret_env: None,
                secret_value: Some("sk-host-only-secret-xyz".into()),
                allowed_methods: vec!["POST".into()],
                allowed_path_prefixes: vec!["/v1/messages".into()],
            }],
            agent_budgets: budgets,
            unsafe_allow_loopback_for_tests: true,
            ..Policy::default()
        };

        let (proxy_addr, _p_h) =
            start_proxy_listener("127.0.0.1:0", ProxyState::new(policy, audit.clone()))
                .await
                .unwrap();

        // A) Request to NON-matching host (`127.0.0.1` instead of bound `localhost`):
        // Placeholder token must be stripped and real secret MUST NOT be injected!
        let non_bound_req = Request::builder()
            .method(Method::POST)
            .uri(format!(
                "http://127.0.0.1:{}/v1/messages",
                upstream_addr.port()
            ))
            .header("x-api-key", "eg_placeholder_dummy")
            .header("x-egressgate-agent", "other-agent")
            .body(Full::new(Bytes::from_static(b"{}")))
            .unwrap();
        let (st_a, body_a) = send_via_proxy(proxy_addr, non_bound_req).await;
        assert_eq!(st_a, StatusCode::OK);
        assert_eq!(
            body_a["received_x_api_key"], "",
            "real secret must NEVER be injected for non-matching host"
        );

        // B) Request to EXACT bound host (`localhost`) + allowed path (`/v1/messages`):
        // Real secret IS injected, agent never sent it!
        let bound_req = Request::builder()
            .method(Method::POST)
            .uri(format!(
                "http://localhost:{}/v1/messages",
                upstream_addr.port()
            ))
            .header("x-api-key", "eg_placeholder_dummy")
            .header("x-egressgate-agent", "agent-budget")
            .body(Full::new(Bytes::from_static(b"{}")))
            .unwrap();
        let (st_b, body_b) = send_via_proxy(proxy_addr, bound_req).await;
        assert_eq!(st_b, StatusCode::OK);
        assert_eq!(body_b["received_x_api_key"], "sk-host-only-secret-xyz");

        // C) Second request by `agent-budget` (now at $2.25 >= $2.00 cap) MUST trip HTTP 429!
        let over_cap_req = Request::builder()
            .method(Method::POST)
            .uri(format!(
                "http://localhost:{}/v1/messages",
                upstream_addr.port()
            ))
            .header("x-egressgate-agent", "agent-budget")
            .body(Full::new(Bytes::from_static(b"{}")))
            .unwrap();
        let (st_c, body_c) = send_via_proxy(proxy_addr, over_cap_req).await;
        assert_eq!(st_c, StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(body_c["error"], "budget_exceeded");

        // D) Unallowlisted host gets 403 BLOCK_HOST
        let blocked_req = Request::builder()
            .method(Method::POST)
            .uri("http://evil-exfil.example.net/dump")
            .header("x-egressgate-agent", "other-agent")
            .body(Full::new(Bytes::from_static(b"secrets")))
            .unwrap();
        let (st_d, body_d) = send_via_proxy(proxy_addr, blocked_req).await;
        assert_eq!(st_d, StatusCode::FORBIDDEN);
        assert_eq!(body_d["error"], "egress_host_blocked");

        // E) Audit hash chain remained cryptographically intact across all 4 events
        let verify = audit.verify_sqlite_chain().unwrap();
        assert!(verify.valid);
        assert_eq!(verify.checked_entries, 4);
    }

    #[tokio::test]
    async fn zero_ca_gateway_route_and_connect_blocking_work() {
        let (upstream_addr, _up_h) = spawn_mock_upstream().await;
        let dir = tempdir().unwrap();
        let audit = AuditStore::open(&dir.path().join("audit.db"), None).unwrap();

        let policy = Policy {
            allow_hosts: vec!["localhost".into()],
            secret_bindings: vec![SecretBinding {
                host: "localhost".into(),
                header_name: "authorization".into(),
                header_prefix: "Bearer ".into(),
                secret_env: None,
                secret_value: Some("sk-oai-zero-ca-secret".into()),
                allowed_methods: vec!["POST".into()],
                allowed_path_prefixes: vec!["/v1/chat/completions".into()],
            }],
            unsafe_allow_loopback_for_tests: true,
            ..Policy::default()
        };

        let (proxy_addr, _p_h) =
            start_proxy_listener("127.0.0.1:0", ProxyState::new(policy, audit.clone()))
                .await
                .unwrap();

        // Zero-CA gateway mode using X-EgressGate-Upstream (http loopback mock)
        let gw_req = Request::builder()
            .method(Method::POST)
            .uri("/v1/chat/completions")
            .header(
                "x-egressgate-upstream",
                format!("http://localhost:{}", upstream_addr.port()),
            )
            .header("authorization", "Bearer eg_placeholder_dummy")
            .header("x-egressgate-agent", "gw-agent")
            .body(Full::new(Bytes::from_static(b"{}")))
            .unwrap();
        let (st, body) = send_via_proxy(proxy_addr, gw_req).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(
            body["received_authorization"],
            "Bearer sk-oai-zero-ca-secret"
        );

        // CONNECT to unallowlisted host blocked with 403
        let conn_req = Request::builder()
            .method(Method::CONNECT)
            .uri("evil.example.net:443")
            .header("x-egressgate-agent", "gw-agent")
            .body(Full::new(Bytes::new()))
            .unwrap();
        let (st_conn, body_conn) = send_via_proxy(proxy_addr, conn_req).await;
        assert_eq!(st_conn, StatusCode::FORBIDDEN);
        assert_eq!(body_conn["error"], "egress_host_blocked");

        let verify = audit.verify_sqlite_chain().unwrap();
        assert!(verify.valid);
        assert_eq!(verify.checked_entries, 2);
    }
}
