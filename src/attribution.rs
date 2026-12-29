use std::collections::BTreeMap;
use std::fmt;

use axum::http::HeaderMap;
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use url::Url;
use uuid::Uuid;

use crate::db::queries::mask_key_hint;

/// Ephemeral in-memory credential extracted from the incoming client request.
/// Custom `Debug` ensures the raw secret is NEVER printed in logs or panics.
#[derive(Clone)]
pub struct SecretCredential {
    pub header_name: String,
    pub raw_value: String,
}

impl fmt::Debug for SecretCredential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretCredential")
            .field("header_name", &self.header_name)
            .field("raw_value", &"[REDACTED]")
            .finish()
    }
}

/// Safe, non-secret metadata derived from the client's credential.
#[derive(Debug, Clone)]
pub struct CredentialInfo {
    pub credential: Option<SecretCredential>,
    pub fingerprint: String,
    pub hint: String,
}

/// Resolved attribution & tracing identifiers for a single request.
#[derive(Debug, Clone)]
pub struct AttributionContext {
    pub agent_id: String,
    pub agent_name: Option<String>,
    pub agent_role: Option<String>,
    pub agent_resolution_source: String,
    pub session_id: String,
    pub trace_id: String,
    pub parent_span_id: Option<String>,
    pub span_id: String,
    pub end_user_id: Option<String>,
    pub tags: Vec<String>,
    pub custom_metadata: Map<String, Value>,
}

/// Extract the client's API credential from incoming headers without persisting it.
pub fn extract_client_credential(headers: &HeaderMap, salt: &str) -> CredentialInfo {
    let candidate_headers = ["authorization", "x-api-key", "api-key", "x-goog-api-key"];

    for name in candidate_headers {
        if let Some(val) = headers.get(name).and_then(|v| v.to_str().ok()) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                let normalized = trimmed
                    .strip_prefix("Bearer ")
                    .or_else(|| trimmed.strip_prefix("bearer "))
                    .map(str::trim)
                    .unwrap_or(trimmed);

                let fingerprint = sha256_hex(&format!("{salt}:{normalized}"), 16);
                let hint = mask_key_hint(trimmed);

                return CredentialInfo {
                    credential: Some(SecretCredential {
                        header_name: name.to_string(),
                        raw_value: trimmed.to_string(),
                    }),
                    fingerprint,
                    hint,
                };
            }
        }
    }

    CredentialInfo {
        credential: None,
        fingerprint: "no-credential".to_string(),
        hint: "none".to_string(),
    }
}

/// Compute truncated lowercase hex SHA-256 digest.
pub fn sha256_hex(input: &str, hex_len: usize) -> String {
    let mut hasher = Sha256::new();
    hasher.update(input.as_bytes());
    let full = hex::encode(hasher.finalize());
    full.chars().take(hex_len).collect()
}

fn header_str(headers: &HeaderMap, names: &[&str]) -> Option<String> {
    for n in names {
        if let Some(val) = headers.get(*n).and_then(|v| v.to_str().ok()) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

/// Parse W3C `traceparent` header (`00-<trace_id>-<parent_span_id>-<flags>`).
fn parse_traceparent(raw: &str) -> Option<(String, String)> {
    let parts: Vec<&str> = raw.trim().split('-').collect();
    if parts.len() >= 3 && !parts[1].is_empty() && !parts[2].is_empty() {
        Some((parts[1].to_string(), parts[2].to_string()))
    } else {
        None
    }
}

/// Parse structured OpenAI `user` string like `"agent:coder|session:s1|user:u1"` or `"agent:coder"`.
fn parse_structured_user_field(raw: &str) -> (Option<String>, Option<String>, Option<String>) {
    let mut agent = None;
    let mut session = None;
    let mut user = None;

    for part in raw.split(['|', ';']) {
        let part = part.trim();
        if let Some((k, v)) = part.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim();
            if val.is_empty() {
                continue;
            }
            match key.as_str() {
                "agent" | "agent_id" => agent = Some(val.to_string()),
                "session" | "session_id" => session = Some(val.to_string()),
                "user" | "user_id" => user = Some(val.to_string()),
                _ => {}
            }
        }
    }

    (agent, session, user)
}

fn json_string_at(obj: &Value, keys: &[&str]) -> Option<String> {
    for k in keys {
        if let Some(s) = obj.get(*k).and_then(|v| v.as_str()) {
            let trimmed = s.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

fn extract_param_kv<'a>(raw: &'a str, target_keys: &[&str]) -> Option<(&'a str, &'a str)> {
    for pair in raw.split(['&', ';']) {
        let pair = pair.trim();
        if let Some((k, v)) = pair.split_once('=') {
            let key = k.trim();
            let val = v.trim();
            if val.is_empty() || val == "null" || val == "undefined" {
                continue;
            }
            if target_keys.iter().any(|tk| tk.eq_ignore_ascii_case(key)) {
                return Some((key, val));
            }
        }
    }
    None
}

/// Extract explicit session / conversation key from incoming headers or endpoint URL.
pub fn extract_session_from_headers_and_endpoint(
    headers: &HeaderMap,
    endpoint: &str,
) -> Option<(String, String)> {
    const SESSION_HEADERS: &[&str] = &[
        "x-session-id",
        "x-conversation-id",
        "x-cascade-id",
        "x-trajectory-id",
        "x-client-session-id",
        "x-antigravity-session-id",
        "x-antigravity-conversation-id",
        "x-thread-id",
    ];
    for hname in SESSION_HEADERS {
        if let Some(val) = headers.get(*hname).and_then(|v| v.to_str().ok()) {
            let trimmed = val.trim();
            if !trimmed.is_empty() && trimmed != "null" && trimmed != "undefined" {
                return Some((trimmed.to_string(), format!("header.{hname}")));
            }
        }
    }

    if let Some(goog_params) = headers.get("x-goog-request-params").and_then(|v| v.to_str().ok()) {
        if let Some((k, v)) = extract_param_kv(
            goog_params,
            &[
                "session_id",
                "session",
                "conversation_id",
                "conversation",
                "cascade_id",
                "trajectory_id",
                "chat_id",
            ],
        ) {
            return Some((v.to_string(), format!("header.x-goog-request-params.{k}")));
        }
    }

    if let Some((_, query)) = endpoint.split_once('?') {
        if let Some((k, v)) = extract_param_kv(
            query,
            &[
                "session_id",
                "sessionId",
                "conversation_id",
                "conversationId",
                "cascade_id",
                "cascadeId",
                "trajectory_id",
                "trajectoryId",
                "thread_id",
                "threadId",
            ],
        ) {
            return Some((v.to_string(), format!("query.{k}")));
        }
    }

    let path_only = endpoint.split('?').next().unwrap_or(endpoint);
    let segments: Vec<&str> = path_only.split('/').filter(|s| !s.is_empty()).collect();
    for pair in segments.windows(2) {
        let seg_name = pair[0].to_ascii_lowercase();
        if matches!(
            seg_name.as_str(),
            "conversations" | "sessions" | "cascades" | "trajectories" | "threads"
        ) {
            let candidate = pair[1].split(':').next().unwrap_or("").trim();
            if !candidate.is_empty()
                && !matches!(
                    candidate.to_ascii_lowercase().as_str(),
                    "list" | "create" | "new" | "remote"
                )
            {
                return Some((candidate.to_string(), format!("path.{seg_name}")));
            }
        }
    }

    None
}

/// Detect non-chat background, telemetry, config, and L4 passthrough endpoints so they
/// group into one tidy control session instead of polluting the Sessions list with random UUIDs.
pub fn is_background_control_endpoint(endpoint: &str, http_method: &str) -> bool {
    let ep = endpoint
        .split('?')
        .next()
        .unwrap_or(endpoint)
        .to_ascii_lowercase();
    let m = http_method.trim().to_ascii_uppercase();

    if ep.contains("generatecontent")
        || ep.contains("streamgeneratecontent")
        || ep.contains("chat/completions")
        || ep.ends_with("/messages")
        || ep.ends_with("/responses")
    {
        return false;
    }

    m == "TLS"
        || ep == "/[l4-passthrough]"
        || ep.contains("fetchavailablemodels")
        || ep.contains("loadcodeassist")
        || ep.contains("fetchuserinfo")
        || ep.contains("retrieveuserquotasummary")
        || ep.contains("cascadenuxes")
        || ep.contains("fetchconfig")
        || ep.contains("getmendelflags")
        || ep.contains("/v1alpha/remote:")
        || ep.starts_with("/oauth2/")
        || ep.starts_with("/manifest/")
        || ep.contains("/telemetry")
        || ep.contains("/metrics")
        || ep.contains("/event_logging")
        || ep.ends_with("/v1/rgstr")
        || ep.ends_with("/v1/logs")
        || ep.ends_with("/collect")
        || ep == "/log"
        || ep.starts_with("/log/")
        || (m == "GET" && ep.starts_with("/a/") && !ep.contains("/v1"))
}

/// Deterministic session resolution shared between live proxy/TUN capture and DB regrouping.
/// Returns `(session_id, session_key_source)`.
#[allow(clippy::too_many_arguments)]
pub fn resolve_session_id(
    agent_id: &str,
    credential_fingerprint: &str,
    model: Option<&str>,
    system_prompt: Option<&str>,
    first_user_message: Option<&str>,
    is_chat_like: bool,
    is_antigravity_protocol: bool,
    endpoint: &str,
    http_method: &str,
    route_session_id: Option<&str>,
    header_or_url_session: Option<(&str, &str)>,
    extracted_body_session: Option<(&str, &str)>,
    uf_session: Option<&str>,
) -> (String, String) {
    if let Some(s) = route_session_id.map(str::trim).filter(|s| !s.is_empty()) {
        return (s.to_string(), "route_param".to_string());
    }
    if let Some((s, src)) = header_or_url_session {
        let trimmed = s.trim();
        if !trimmed.is_empty() {
            return (trimmed.to_string(), src.to_string());
        }
    }
    if let Some((s, src)) = extracted_body_session {
        let trimmed = s.trim();
        if !trimmed.is_empty() {
            return (trimmed.to_string(), src.to_string());
        }
    }
    if let Some(s) = uf_session.map(str::trim).filter(|s| !s.is_empty()) {
        return (s.to_string(), "user_field".to_string());
    }

    if is_chat_like {
        if is_antigravity_protocol {
            // Antigravity may switch models (planning vs execution) or tweak dynamic IDE system prompts
            // mid-conversation, so anchor the fallback seed on (agent_id, cred_fp, first_user_message).
            let seed = format!(
                "ag|{}|{}|{}",
                agent_id,
                credential_fingerprint,
                first_user_message.unwrap_or("")
            );
            return (
                format!("auto-ag-{}", sha256_hex(&seed, 16)),
                "auto_antigravity_first_user".to_string(),
            );
        }

        let seed = format!(
            "{}|{}|{}|{}|{}",
            agent_id,
            credential_fingerprint,
            model.unwrap_or(""),
            system_prompt.unwrap_or(""),
            first_user_message.unwrap_or("")
        );
        return (
            format!("auto-{}", sha256_hex(&seed, 16)),
            "auto_first_user".to_string(),
        );
    }

    if is_background_control_endpoint(endpoint, http_method) {
        let fp_short: String = credential_fingerprint.chars().take(8).collect();
        return (
            format!("ctrl-{agent_id}-{fp_short}"),
            "antigravity_control_group".to_string(),
        );
    }

    (
        format!("sess-{}", &Uuid::new_v4().to_string()[..12]),
        "random_uuid".to_string(),
    )
}

#[allow(clippy::too_many_arguments)]
pub fn resolve_attribution(
    headers: &HeaderMap,
    path_agent_id: Option<&str>,
    path_session_id: Option<&str>,
    body_json: Option<&Value>,
    user_field: Option<&str>,
    client_ip: Option<&str>,
    user_agent: Option<&str>,
    credential_fingerprint: &str,
    model: Option<&str>,
    system_prompt: Option<&str>,
    first_user_message: Option<&str>,
    is_chat_like: bool,
    endpoint: &str,
    http_method: &str,
    extracted_body_session: Option<(&str, &str)>,
    extracted_trace_id: Option<&str>,
    is_antigravity_protocol: bool,
) -> AttributionContext {
    let body_meta_obj = body_json.and_then(|b| {
        b.get("litellm_metadata")
            .or_else(|| b.get("gateway_metadata"))
            .or_else(|| b.get("metadata"))
    });

    let (uf_agent, uf_session, uf_user) = user_field
        .map(parse_structured_user_field)
        .unwrap_or((None, None, None));

    // Layer 1..4 Agent ID resolution
    let header_agent = header_str(headers, &["x-agent-id", "x-llm-agent-id", "x-litellm-agent-id"]);
    let body_agent = body_meta_obj.and_then(|m| json_string_at(m, &["agent_id", "agent"]));

    let (agent_id, agent_resolution_source) = if let Some(a) = path_agent_id.filter(|s| !s.trim().is_empty()) {
        (a.trim().to_string(), "path_prefix".to_string())
    } else if let Some(a) = header_agent {
        (a, "header".to_string())
    } else if let Some(a) = body_agent {
        (a, "body_metadata".to_string())
    } else if let Some(a) = uf_agent {
        (a, "user_field".to_string())
    } else {
        let ua = user_agent.unwrap_or("unknown-ua");
        let ip = client_ip.unwrap_or("unknown-ip");
        let fp = sha256_hex(&format!("{ua}|{ip}"), 8);
        (format!("unattributed-{fp}"), "fallback_fingerprint".to_string())
    };

    let agent_name = header_str(headers, &["x-agent-name"])
        .or_else(|| body_meta_obj.and_then(|m| json_string_at(m, &["agent_name"])));
    let agent_role = header_str(headers, &["x-agent-role"])
        .or_else(|| body_meta_obj.and_then(|m| json_string_at(m, &["agent_role"])));

    let end_user_id = header_str(headers, &["x-end-user-id"])
        .or_else(|| body_meta_obj.and_then(|m| json_string_at(m, &["end_user_id", "user_id"])))
        .or(uf_user)
        .or_else(|| user_field.map(str::trim).filter(|s| !s.is_empty()).map(|s| s.to_string()));

    // Trace / Span IDs
    let traceparent = header_str(headers, &["traceparent"]).and_then(|tp| parse_traceparent(&tp));
    let trace_id = header_str(headers, &["x-trace-id"])
        .or_else(|| traceparent.as_ref().map(|(t, _)| t.clone()))
        .or_else(|| body_meta_obj.and_then(|m| json_string_at(m, &["trace_id", "traceId"])))
        .or_else(|| {
            extracted_trace_id
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
        })
        .unwrap_or_else(|| format!("tr-{}", &Uuid::new_v4().to_string()[..12]));

    let parent_span_id = header_str(headers, &["x-parent-span-id"])
        .or_else(|| traceparent.map(|(_, p)| p))
        .or_else(|| body_meta_obj.and_then(|m| json_string_at(m, &["parent_span_id"])));

    let span_id = format!("sp-{}", &Uuid::new_v4().to_string()[..12]);

    // Session ID resolution or deterministic auto-grouping
    let header_url_session = extract_session_from_headers_and_endpoint(headers, endpoint);
    let legacy_body_session = body_meta_obj
        .and_then(|m| json_string_at(m, &["session_id", "conversation_id"]))
        .map(|s| (s, "body_metadata".to_string()));
    let effective_body_session = extracted_body_session
        .map(|(s, src)| (s.to_string(), src.to_string()))
        .or(legacy_body_session);

    let (session_id, session_key_source) = resolve_session_id(
        &agent_id,
        credential_fingerprint,
        model,
        system_prompt,
        first_user_message,
        is_chat_like,
        is_antigravity_protocol,
        endpoint,
        http_method,
        path_session_id,
        header_url_session
            .as_ref()
            .map(|(s, src)| (s.as_str(), src.as_str())),
        effective_body_session
            .as_ref()
            .map(|(s, src)| (s.as_str(), src.as_str())),
        uf_session.as_deref(),
    );

    // Tags
    let mut tags: Vec<String> = Vec::new();
    if let Some(raw_tags) = header_str(headers, &["x-agent-tags"]) {
        for t in raw_tags.split(',') {
            let trimmed = t.trim();
            if !trimmed.is_empty() && !tags.iter().any(|x| x == trimmed) {
                tags.push(trimmed.to_string());
            }
        }
    }
    if let Some(arr) = body_meta_obj.and_then(|m| m.get("tags")).and_then(|v| v.as_array()) {
        for item in arr {
            if let Some(s) = item.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                if !tags.iter().any(|x| x == s) {
                    tags.push(s.to_string());
                }
            }
        }
    }

    // Custom metadata map (merge body metadata + x-gw-meta-* headers + session source)
    let mut custom_metadata = Map::new();
    if let Some(Value::Object(map)) = body_meta_obj {
        for (k, v) in map {
            custom_metadata.insert(k.clone(), v.clone());
        }
    }
    for (name, val) in headers.iter() {
        let lower = name.as_str().to_ascii_lowercase();
        if let Some(meta_key) = lower.strip_prefix("x-gw-meta-") {
            if !meta_key.is_empty() {
                if let Ok(s) = val.to_str() {
                    custom_metadata.insert(meta_key.to_string(), Value::String(s.trim().to_string()));
                }
            }
        }
    }
    custom_metadata.insert(
        "session_key_source".to_string(),
        Value::String(session_key_source),
    );
    if let Some(tid) = extracted_trace_id.map(str::trim).filter(|s| !s.is_empty()) {
        custom_metadata.insert(
            "antigravity_trace_id".to_string(),
            Value::String(tid.to_string()),
        );
    }

    AttributionContext {
        agent_id,
        agent_name,
        agent_role,
        agent_resolution_source,
        session_id,
        trace_id,
        parent_span_id,
        span_id,
        end_user_id,
        tags,
        custom_metadata,
    }
}

/// Sanitize headers for persistence: replaces sensitive auth/cookie headers with `[REDACTED:passthrough]`.
pub fn sanitize_headers_for_logging(headers: &HeaderMap) -> String {
    let mut map = BTreeMap::new();
    for (name, value) in headers.iter() {
        let lower = name.as_str().to_ascii_lowercase();
        let display_val = if matches!(
            lower.as_str(),
            "authorization"
                | "x-api-key"
                | "api-key"
                | "x-goog-api-key"
                | "cookie"
                | "set-cookie"
                | "proxy-authorization"
        ) {
            "[REDACTED:passthrough]".to_string()
        } else {
            value.to_str().unwrap_or("[binary]").to_string()
        };
        map.insert(lower, display_val);
    }
    serde_json::to_string(&map).unwrap_or_else(|_| "{}".to_string())
}

/// Strip sensitive query parameters (like `?key=...` or `?api_key=...`) before persisting `upstream_url`.
pub fn sanitize_url_for_logging(raw_url: &str) -> String {
    let Ok(mut parsed) = Url::parse(raw_url) else {
        return raw_url.to_string();
    };
    if parsed.query().is_none() {
        return raw_url.to_string();
    }
    let filtered: Vec<(String, String)> = parsed
        .query_pairs()
        .map(|(k, v)| {
            let lower = k.to_ascii_lowercase();
            if matches!(
                lower.as_str(),
                "key" | "api_key" | "apikey" | "token" | "access_token"
            ) {
                (k.into_owned(), "REDACTED".to_string())
            } else {
                (k.into_owned(), v.into_owned())
            }
        })
        .collect();
    parsed.query_pairs_mut().clear().extend_pairs(filtered);
    parsed.to_string()
}

/// Returns true for gateway-internal or hop-by-hop headers that should NOT be forwarded upstream.
pub fn is_internal_gateway_header(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.starts_with("x-agent-")
        || lower.starts_with("x-llm-agent-")
        || lower.starts_with("x-litellm-")
        || lower.starts_with("x-session-")
        || lower.starts_with("x-gw-")
        || matches!(
            lower.as_str(),
            "x-conversation-id"
                | "x-trace-id"
                | "x-parent-span-id"
                | "x-end-user-id"
                | "x-upstream-base-url"
                | "x-skip-skills"
                | "host"
                | "content-length"
                | "transfer-encoding"
                | "connection"
                | "keep-alive"
                | "upgrade"
        )
}
