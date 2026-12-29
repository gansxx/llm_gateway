use std::collections::BTreeMap;

use axum::http::{HeaderMap, HeaderName, HeaderValue};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use uuid::Uuid;

use crate::attribution::{
    extract_client_credential, resolve_attribution, sanitize_headers_for_logging,
    sanitize_url_for_logging,
};
use crate::db::models::RequestLog;
use crate::db::queries;
use crate::db::Database;
use crate::error::GatewayError;
use crate::parser::{
    parse_antigravity_response, parse_request_payload, parse_response_payload, truncate_bytes_utf8,
};
use crate::routing::{calculate_cost, resolve_effective_pricing};

/// Represents a decrypted HTTP/HTTPS LLM exchange captured by the TUN + Selective MITM pipeline
/// (or fed from the Sandbox E2E harness) to be logged directly into SQLite `request_logs`,
/// `sessions`, and `agents`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TunCapturedHttpExchange {
    pub agent_id: String,
    pub process_name: String,
    pub pid: Option<u32>,
    pub capture_mode: String,
    pub matched_rule_name: Option<String>,
    pub sni_or_host: String,
    pub method: String,
    pub path: String,
    pub status_code: u16,
    #[serde(default)]
    pub request_headers: BTreeMap<String, String>,
    pub request_body: Option<String>,
    pub response_body: Option<String>,
    pub latency_ms: i64,
    pub ttft_ms: Option<i64>,
    pub client_ip: Option<String>,
}

/// Result returned after persisting a TUN-captured LLM exchange into SQLite.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TunCaptureLogReceipt {
    pub log_id: String,
    pub request_id: String,
    pub session_id: String,
    pub trace_id: String,
    pub agent_id: String,
    pub agent_resolution_source: String,
    pub credential_fingerprint: String,
    pub credential_hint: String,
    pub requested_model: Option<String>,
    pub total_tokens: Option<i64>,
}

/// Parse, sanitize (zero-storage passthrough), attribute, and persist a TUN-captured
/// LLM API exchange directly into the existing SQLite `request_logs` + `sessions` + `agents` tables.
pub async fn ingest_tun_captured_exchange(
    db: &Database,
    fingerprint_salt: &str,
    exchange: TunCapturedHttpExchange,
) -> Result<TunCaptureLogReceipt, GatewayError> {
    ingest_tun_captured_exchange_with_timings(db, fingerprint_salt, exchange, None).await
}

/// Same as `ingest_tun_captured_exchange`, attaching optional stage-level `routing_timings` metadata.
pub async fn ingest_tun_captured_exchange_with_timings(
    db: &Database,
    fingerprint_salt: &str,
    exchange: TunCapturedHttpExchange,
    routing_timings: Option<Value>,
) -> Result<TunCaptureLogReceipt, GatewayError> {
    let mut header_map = HeaderMap::new();
    for (k, v) in &exchange.request_headers {
        if let (Ok(hn), Ok(hv)) = (
            HeaderName::from_bytes(k.as_bytes()),
            HeaderValue::from_str(v),
        ) {
            header_map.insert(hn, hv);
        }
    }

    // Zero-storage credential extraction (raw secret is NEVER persisted)
    let cred_info = extract_client_credential(&header_map, fingerprint_salt);
    let sanitized_headers = sanitize_headers_for_logging(&header_map);

    let req_json: Option<Value> = exchange
        .request_body
        .as_deref()
        .and_then(|s| serde_json::from_str::<Value>(s).ok());

    let parsed_req = parse_request_payload(&exchange.path, req_json.as_ref());
    let parsed_resp = parse_response_payload(
        exchange.response_body.as_deref().unwrap_or("").as_bytes(),
        exchange.status_code,
    );
    let provider_hint = infer_provider_from_host(&exchange.sni_or_host);
    let ag_parsed = parse_antigravity_response(
        &exchange.path,
        &provider_hint,
        exchange.response_body.as_deref(),
    );

    let extracted_body_session_owned = parsed_req
        .extracted_session_id
        .as_ref()
        .zip(parsed_req.extracted_session_source.as_ref())
        .map(|(id, src)| (id.clone(), src.clone()))
        .or_else(|| {
            parsed_resp
                .extracted_session_id
                .as_ref()
                .zip(parsed_resp.extracted_session_source.as_ref())
                .map(|(id, src)| (id.clone(), src.clone()))
        })
        .or_else(|| {
            ag_parsed.as_ref().and_then(|ag| {
                ag.session_id
                    .as_ref()
                    .zip(ag.session_id_source.as_ref())
                    .map(|(id, src)| (id.clone(), src.clone()))
            })
        });
    let extracted_trace_owned = parsed_req
        .extracted_trace_id
        .clone()
        .or_else(|| parsed_resp.extracted_trace_id.clone())
        .or_else(|| ag_parsed.as_ref().and_then(|ag| ag.trace_id.clone()));

    let user_agent = header_map
        .get("user-agent")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);

    let mut attribution = resolve_attribution(
        &header_map,
        Some(exchange.agent_id.as_str()),
        None,
        req_json.as_ref(),
        parsed_req.user_field.as_deref(),
        exchange.client_ip.as_deref(),
        user_agent.as_deref(),
        &cred_info.fingerprint,
        parsed_req.model.as_deref(),
        parsed_req.system_prompt.as_deref(),
        parsed_req.first_user_message.as_deref(),
        parsed_req.is_chat_like,
        &exchange.path,
        &exchange.method,
        extracted_body_session_owned
            .as_ref()
            .map(|(id, src)| (id.as_str(), src.as_str())),
        extracted_trace_owned.as_deref(),
        parsed_req.is_antigravity_protocol || ag_parsed.is_some(),
    );

    // Tag resolution source clearly so Dashboard distinguishes TUN MITM, L4 passthrough, and Base URL proxy
    attribution.agent_resolution_source = if exchange.capture_mode == "base_url_first_tun_fallback" {
        "tun_mitm_fallback".to_string()
    } else if exchange.capture_mode == "tun_l4_passthrough" {
        "tun_l4_passthrough".to_string()
    } else {
        "tun_mitm_capture".to_string()
    };
    attribution.custom_metadata.insert(
        "tun_process_name".to_string(),
        json!(exchange.process_name),
    );
    if let Some(pid) = exchange.pid {
        attribution
            .custom_metadata
            .insert("tun_pid".to_string(), json!(pid));
    }
    if let Some(rule) = &exchange.matched_rule_name {
        attribution
            .custom_metadata
            .insert("tun_matched_rule".to_string(), json!(rule));
    }
    attribution
        .custom_metadata
        .insert("tun_sni".to_string(), json!(exchange.sni_or_host));
    if !attribution.tags.iter().any(|t| t == "tun-capture") {
        attribution.tags.push("tun-capture".to_string());
    }
    if exchange.capture_mode == "tun_l4_passthrough"
        && !attribution.tags.iter().any(|t| t == "l4-passthrough")
    {
        attribution.tags.push("l4-passthrough".to_string());
    }

    let settings = db.run(|conn| queries::get_settings(conn)).await?;
    let routes = db.run(|conn| queries::list_provider_routes_internal(conn)).await?;
    let model_pricing = db
        .run(|conn| queries::list_model_pricing(conn, None, None))
        .await?;

    let requested_model = parsed_req.model.clone();
    let resolved_model = parsed_resp
        .resolved_model
        .clone()
        .or_else(|| requested_model.clone());

    // Infer provider name & cost from matching non-catchall provider route or SNI
    let matched_provider = requested_model.as_deref().and_then(|m| {
        routes
            .iter()
            .find(|r| r.route.enabled && crate::routing::pattern_matches(&r.route.model_pattern, m))
    });
    let host_inferred_provider = infer_provider_from_host(&exchange.sni_or_host);
    let provider_name = matched_provider
        .filter(|r| r.route.id != "route-default-catchall" && r.route.name != "default-passthrough")
        .map(|r| r.route.name.clone())
        .unwrap_or_else(|| host_inferred_provider.clone());

    let route_fallback = matched_provider
        .map(|r| {
            (
                r.route.input_cost_per_1m,
                r.route.output_cost_per_1m,
                r.route.cached_input_cost_per_1m,
                r.route.cached_output_cost_per_1m,
            )
        })
        .unwrap_or((None, None, None, None));

    let effective_model = resolved_model.as_deref().or(requested_model.as_deref());
    let resolved_pricing = resolve_effective_pricing(
        &provider_name,
        effective_model,
        &model_pricing,
        route_fallback,
    );
    if let Some(ref rp) = resolved_pricing {
        attribution
            .custom_metadata
            .insert("pricing_source".to_string(), json!(rp.source));
    }

    let estimated_cost_usd = resolved_pricing.and_then(|rp| {
        calculate_cost(
            rp.input_cost_per_1m,
            rp.output_cost_per_1m,
            rp.cached_input_cost_per_1m,
            rp.cached_output_cost_per_1m,
            parsed_resp.prompt_tokens,
            parsed_resp.completion_tokens,
            parsed_resp.cached_tokens,
            parsed_resp.cached_output_tokens,
        )
    });

    let now = Utc::now();
    let log_id = Uuid::new_v4().to_string();
    let request_id = format!("tun-req-{}", &Uuid::new_v4().to_string()[..12]);
    let raw_upstream = format!(
        "https://{}{}",
        exchange.sni_or_host.trim_end_matches('/'),
        if exchange.path.starts_with('/') {
            exchange.path.clone()
        } else {
            format!("/{}", exchange.path)
        }
    );
    let upstream_url = sanitize_url_for_logging(&raw_upstream);
    let status_str = if (200..400).contains(&exchange.status_code) {
        "success".to_string()
    } else {
        "error".to_string()
    };

    let request_body_json = if settings.store_request_body {
        exchange
            .request_body
            .as_deref()
            .map(|b| truncate_bytes_utf8(b, settings.max_body_log_bytes))
    } else {
        None
    };

    let response_body_json = if settings.store_response_body {
        exchange
            .response_body
            .as_deref()
            .map(|b| truncate_bytes_utf8(b, settings.max_body_log_bytes))
    } else {
        None
    };

    let is_stream = parsed_req.is_stream || ag_parsed.as_ref().map(|p| p.is_sse).unwrap_or(false);
    let assistant_response = parsed_resp
        .assistant_response
        .or_else(|| ag_parsed.as_ref().and_then(|p| p.summary.clone()));
    if let Some(thinking) = parsed_resp
        .thinking_text
        .as_ref()
        .or_else(|| ag_parsed.as_ref().and_then(|p| p.thinking_text.as_ref()))
    {
        if !thinking.is_empty() {
            attribution
                .custom_metadata
                .insert("has_thinking".to_string(), json!(true));
        }
    }
    if let Some(ref ag) = ag_parsed {
        attribution
            .custom_metadata
            .insert("antigravity_kind".to_string(), json!(ag.kind));
    }
    if let Some(rt) = routing_timings {
        attribution
            .custom_metadata
            .insert("routing_timings".to_string(), rt);
    }

    let log_record = RequestLog {
        id: log_id.clone(),
        request_id: request_id.clone(),
        created_at: now.to_rfc3339(),
        created_at_ms: now.timestamp_millis(),
        session_id: attribution.session_id.clone(),
        trace_id: attribution.trace_id.clone(),
        parent_span_id: attribution.parent_span_id.clone(),
        span_id: attribution.span_id.clone(),
        turn_index: parsed_req.turn_index,
        agent_id: attribution.agent_id.clone(),
        agent_name: attribution
            .agent_name
            .clone()
            .or_else(|| Some(exchange.process_name.clone())),
        agent_role: attribution.agent_role.clone(),
        agent_resolution_source: attribution.agent_resolution_source.clone(),
        credential_fingerprint: cred_info.fingerprint.clone(),
        credential_hint: cred_info.hint.clone(),
        auth_mode: "passthrough".to_string(),
        end_user_id: attribution.end_user_id.clone(),
        client_ip: exchange.client_ip.clone(),
        user_agent,
        provider: provider_name,
        upstream_url,
        endpoint: exchange.path.clone(),
        http_method: exchange.method.clone(),
        requested_model: requested_model.clone(),
        resolved_model,
        is_stream,
        status_code: exchange.status_code as i64,
        status: status_str,
        error_message: parsed_resp.error_message.clone(),
        latency_ms: exchange.latency_ms,
        ttft_ms: exchange.ttft_ms,
        prompt_tokens: parsed_resp.prompt_tokens,
        completion_tokens: parsed_resp.completion_tokens,
        total_tokens: parsed_resp.total_tokens,
        cached_tokens: parsed_resp.cached_tokens,
        cached_output_tokens: parsed_resp.cached_output_tokens,
        reasoning_tokens: parsed_resp.reasoning_tokens,
        estimated_cost_usd,
        system_prompt: parsed_req.system_prompt,
        last_user_message: parsed_req.last_user_message,
        assistant_response,
        tool_calls_json: parsed_resp.tool_calls_json,
        request_messages_json: parsed_req.messages_json,
        request_body_json,
        response_body_json,
        request_headers_json: sanitized_headers,
        custom_metadata_json: serde_json::to_string(&attribution.custom_metadata).ok(),
        tags_json: serde_json::to_string(&attribution.tags).ok(),
        request_body_bytes: None,
        response_body_bytes: None,
        bodies_omitted: None,
    };

    let receipt = TunCaptureLogReceipt {
        log_id,
        request_id,
        session_id: log_record.session_id.clone(),
        trace_id: log_record.trace_id.clone(),
        agent_id: log_record.agent_id.clone(),
        agent_resolution_source: log_record.agent_resolution_source.clone(),
        credential_fingerprint: log_record.credential_fingerprint.clone(),
        credential_hint: log_record.credential_hint.clone(),
        requested_model: log_record.requested_model.clone(),
        total_tokens: log_record.total_tokens,
    };

    db.run(move |conn| queries::insert_request_log_and_upsert_session_and_agent(conn, &log_record))
        .await?;

    Ok(receipt)
}

fn infer_provider_from_host(host: &str) -> String {
    let h = host.to_ascii_lowercase();
    if h.contains("anthropic") || h.contains("claude") {
        "anthropic-tun".to_string()
    } else if h.contains("openai") || h.contains("chatgpt") {
        "openai-tun".to_string()
    } else if h.contains("googleapis")
        || h.contains("cloudcode")
        || h.contains("antigravity")
        || h.contains("google.com")
        || h.contains("googleusercontent")
        || h.contains("generativelanguage")
    {
        "gemini-antigravity-tun".to_string()
    } else if h.contains("deepseek") {
        "deepseek-tun".to_string()
    } else {
        format!("tun-{h}")
    }
}
