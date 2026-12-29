use std::net::SocketAddr;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Instant;

use axum::body::Body;
use axum::extract::{ConnectInfo, OriginalUri, Path, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use bytes::Bytes;
use chrono::Utc;
use futures_util::Stream;
use serde_json::{json, Value};
use uuid::Uuid;

use crate::antigravity_pool::SelectedAntigravityAccount;
use crate::attribution::{
    extract_client_credential, is_internal_gateway_header, resolve_attribution,
    sanitize_headers_for_logging, sanitize_url_for_logging, sha256_hex, AttributionContext,
    CredentialInfo, SecretCredential,
};
use crate::db::models::{GatewaySettings, ModelPricingRecord, RequestLog};
use crate::db::queries;
use crate::db::Database;
use crate::error::GatewayError;
use crate::parser::{
    inject_mounted_skills_into_body, parse_request_payload, parse_response_payload,
    prepare_upstream_body, truncate_bytes_utf8, ParsedRequestInfo, SseStreamAccumulator,
};
use crate::routing::{calculate_cost, resolve_effective_pricing, resolve_upstream, ResolvedTarget};
use crate::AppState;

/// Extracted path parameters across all proxy route variants.
#[derive(Debug, Default)]
pub struct ProxyRouteParams {
    pub agent_id: Option<String>,
    pub session_id: Option<String>,
    pub provider_slug: Option<String>,
    pub subpath: String,
    pub path_prefix: &'static str,
}

pub async fn proxy_v1_handler(
    State(state): State<AppState>,
    connect_info: Option<ConnectInfo<SocketAddr>>,
    method: Method,
    OriginalUri(uri): OriginalUri,
    Path(subpath): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, GatewayError> {
    let params = ProxyRouteParams {
        subpath,
        path_prefix: "/v1",
        ..Default::default()
    };
    handle_proxy(state, connect_info, method, uri, headers, body, params).await
}

pub async fn proxy_agent_v1_handler(
    State(state): State<AppState>,
    connect_info: Option<ConnectInfo<SocketAddr>>,
    method: Method,
    OriginalUri(uri): OriginalUri,
    Path((agent_id, subpath)): Path<(String, String)>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, GatewayError> {
    let params = ProxyRouteParams {
        agent_id: Some(agent_id),
        subpath,
        path_prefix: "/v1",
        ..Default::default()
    };
    handle_proxy(state, connect_info, method, uri, headers, body, params).await
}

pub async fn proxy_agent_session_v1_handler(
    State(state): State<AppState>,
    connect_info: Option<ConnectInfo<SocketAddr>>,
    method: Method,
    OriginalUri(uri): OriginalUri,
    Path((agent_id, session_id, subpath)): Path<(String, String, String)>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, GatewayError> {
    let params = ProxyRouteParams {
        agent_id: Some(agent_id),
        session_id: Some(session_id),
        subpath,
        path_prefix: "/v1",
        ..Default::default()
    };
    handle_proxy(state, connect_info, method, uri, headers, body, params).await
}

pub async fn proxy_passthrough_handler(
    State(state): State<AppState>,
    connect_info: Option<ConnectInfo<SocketAddr>>,
    method: Method,
    OriginalUri(uri): OriginalUri,
    Path((provider, subpath)): Path<(String, String)>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, GatewayError> {
    let params = ProxyRouteParams {
        provider_slug: Some(provider),
        subpath,
        path_prefix: "",
        ..Default::default()
    };
    handle_proxy(state, connect_info, method, uri, headers, body, params).await
}

pub async fn proxy_agent_passthrough_handler(
    State(state): State<AppState>,
    connect_info: Option<ConnectInfo<SocketAddr>>,
    method: Method,
    OriginalUri(uri): OriginalUri,
    Path((agent_id, provider, subpath)): Path<(String, String, String)>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, GatewayError> {
    let params = ProxyRouteParams {
        agent_id: Some(agent_id),
        provider_slug: Some(provider),
        subpath,
        path_prefix: "",
        ..Default::default()
    };
    handle_proxy(state, connect_info, method, uri, headers, body, params).await
}

pub async fn proxy_agent_session_passthrough_handler(
    State(state): State<AppState>,
    connect_info: Option<ConnectInfo<SocketAddr>>,
    method: Method,
    OriginalUri(uri): OriginalUri,
    Path((agent_id, session_id, provider, subpath)): Path<(String, String, String, String)>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, GatewayError> {
    let params = ProxyRouteParams {
        agent_id: Some(agent_id),
        session_id: Some(session_id),
        provider_slug: Some(provider),
        subpath,
        path_prefix: "",
        ..Default::default()
    };
    handle_proxy(state, connect_info, method, uri, headers, body, params).await
}

pub async fn handle_proxy(
    state: AppState,
    connect_info: Option<ConnectInfo<SocketAddr>>,
    method: Method,
    uri: axum::http::Uri,
    headers: HeaderMap,
    raw_body: Bytes,
    route_params: ProxyRouteParams,
) -> Result<Response, GatewayError> {
    let start_instant = Instant::now();
    let now = Utc::now();
    let created_at = now.to_rfc3339();
    let created_at_ms = now.timestamp_millis();
    let request_id = format!("req-{}", Uuid::new_v4());

    let clean_subpath = route_params.subpath.trim_start_matches('/');
    let endpoint = if route_params.path_prefix.is_empty() {
        format!("/{clean_subpath}")
    } else {
        format!("{}/{clean_subpath}", route_params.path_prefix)
    };

    // Load current settings, routes, and granular model pricing from SQLite
    let t_db = Instant::now();
    let (settings, routes, model_pricing) = state
        .db
        .run(|conn| {
            let s = queries::get_settings(conn)?;
            let r = queries::list_provider_routes_internal(conn)?;
            let p = queries::list_model_pricing(conn, None, None)?;
            Ok((s, r, p))
        })
        .await?;
    let db_config_ms = t_db.elapsed().as_secs_f64() * 1000.0;

    // Synthesize OpenAI `/v1/models` when no dynamic upstream header is set
    let dynamic_upstream_hdr = headers
        .get("x-upstream-base-url")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    if method == Method::GET
        && endpoint == "/v1/models"
        && route_params.provider_slug.is_none()
        && dynamic_upstream_hdr.is_none()
    {
        let models: Vec<Value> = routes
            .iter()
            .filter(|r| r.route.enabled)
            .map(|r| {
                json!({
                    "id": r.route.model_pattern,
                    "object": "model",
                    "created": 1700000000,
                    "owned_by": r.route.name,
                    "provider_type": r.route.provider_type,
                    "upstream_base_url": r.route.upstream_base_url,
                    "auth_mode": r.route.auth_mode
                })
            })
            .collect();
        return Ok(Json(json!({ "object": "list", "data": models })).into_response());
    }

    // Parse request JSON (if JSON)
    let t_parse = Instant::now();
    let body_json: Option<Value> = if raw_body.is_empty() {
        None
    } else {
        serde_json::from_slice::<Value>(&raw_body).ok()
    };
    let parsed_req = parse_request_payload(&endpoint, body_json.as_ref());

    // Extract client credential without persisting secret
    let mut cred_info = extract_client_credential(&headers, &state.fingerprint_salt);

    let client_ip = headers
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.split(',').next())
        .map(|s| s.trim().to_string())
        .or_else(|| connect_info.map(|ci| ci.0.ip().to_string()));
    let user_agent = headers
        .get("user-agent")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());

    // Resolve multi-agent attribution & tracing
    let mut attribution = resolve_attribution(
        &headers,
        route_params.agent_id.as_deref(),
        route_params.session_id.as_deref(),
        body_json.as_ref(),
        parsed_req.user_field.as_deref(),
        client_ip.as_deref(),
        user_agent.as_deref(),
        &cred_info.fingerprint,
        parsed_req.model.as_deref(),
        parsed_req.system_prompt.as_deref(),
        parsed_req.first_user_message.as_deref(),
        parsed_req.is_chat_like,
        &endpoint,
        method.as_str(),
        parsed_req
            .extracted_session_id
            .as_deref()
            .zip(parsed_req.extracted_session_source.as_deref()),
        parsed_req.extracted_trace_id.as_deref(),
        parsed_req.is_antigravity_protocol,
    );
    let parse_attr_ms = t_parse.elapsed().as_secs_f64() * 1000.0;

    if settings.require_agent_id && attribution.agent_resolution_source == "fallback_fingerprint" {
        return Err(GatewayError::BadRequest(
            "Gateway requires an explicit Agent ID (set X-Agent-Id header, /a/<agent_id>/... URL prefix, or metadata.agent_id)".to_string(),
        ));
    }

    // Resolve upstream provider & outbound credential
    let t_route = Instant::now();
    let mut target = resolve_upstream(
        dynamic_upstream_hdr.as_deref(),
        route_params.provider_slug.as_deref(),
        parsed_req.model.as_deref(),
        &routes,
        &settings,
        cred_info.credential.clone(),
    )?;

    let upstream_url = build_upstream_url(&target.upstream_base_url, &endpoint, uri.query());
    let sanitized_upstream_url = sanitize_url_for_logging(&upstream_url);
    let sanitized_headers_json = sanitize_headers_for_logging(&headers);

    let skip_skills = headers
        .get("x-skip-skills")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().eq_ignore_ascii_case("true") || s.trim() == "1")
        .unwrap_or(false);

    let outbound_body = if raw_body.is_empty() {
        Vec::new()
    } else {
        let prepared = prepare_upstream_body(
            &raw_body,
            &endpoint,
            &target.provider_type,
            settings.inject_stream_usage,
        );
        if !skip_skills {
            let agent_for_skills = attribution.agent_id.clone();
            let mounted_skills = state
                .db
                .run(move |conn| queries::list_mounted_skills_for_agent(conn, &agent_for_skills))
                .await
                .unwrap_or_default();
            if !mounted_skills.is_empty() {
                let names: Vec<Value> = mounted_skills
                    .iter()
                    .map(|s| json!(s.name))
                    .collect();
                attribution
                    .custom_metadata
                    .insert("mounted_skills".to_string(), Value::Array(names));
                inject_mounted_skills_into_body(&prepared, &target.provider_type, &mounted_skills)
            } else {
                prepared
            }
        } else {
            prepared
        }
    };
    let route_skills_ms = t_route.elapsed().as_secs_f64() * 1000.0;

    let is_ag_req = is_antigravity_proxy_request(
        &target,
        &route_params,
        &attribution,
        &parsed_req,
        &upstream_url,
    );
    let ag_rot_cfg = if is_ag_req {
        state
            .db
            .run(|conn| queries::get_antigravity_rotation_config(conn))
            .await
            .ok()
    } else {
        None
    };
    let use_ag_pool = ag_rot_cfg.as_ref().map(|c| c.enabled).unwrap_or(false);
    let max_failover_attempts = if use_ag_pool {
        ag_rot_cfg
            .as_ref()
            .filter(|c| c.auto_retry_on_429)
            .map(|c| c.max_failover_attempts.clamp(1, 10))
            .unwrap_or(1)
    } else {
        1
    };

    let stored_request_body = if settings.store_request_body && !raw_body.is_empty() {
        let text = String::from_utf8_lossy(&raw_body);
        Some(truncate_bytes_utf8(&text, settings.max_body_log_bytes))
    } else {
        None
    };

    let mut tried_ag_ids: Vec<String> = Vec::new();
    let mut selected_ag: Option<SelectedAntigravityAccount> = None;
    let mut upstream_resp_opt: Option<reqwest::Response> = None;
    let mut pre_read_resp_bytes: Option<Bytes> = None;
    let mut upstream_headers_ms = 0.0_f64;

    let t_upstream_total = Instant::now();
    for attempt in 0..max_failover_attempts {
        if use_ag_pool {
            match state
                .antigravity_pool
                .select_account(
                    &state.db,
                    parsed_req.model.as_deref(),
                    Some(&request_id),
                    &tried_ag_ids,
                )
                .await
            {
                Ok(Some(sel)) => {
                    let bearer = format!("Bearer {}", sel.access_token);
                    cred_info = CredentialInfo {
                        credential: Some(SecretCredential {
                            header_name: "authorization".to_string(),
                            raw_value: bearer.clone(),
                        }),
                        fingerprint: sha256_hex(
                            &format!("{}:{}", state.fingerprint_salt, sel.access_token),
                            16,
                        ),
                        hint: sel.token_hint.clone(),
                    };
                    target.auth_mode = "antigravity_pool".to_string();
                    target.outbound_credential = cred_info.credential.clone();
                    attribution.custom_metadata.insert(
                        "antigravity_account_id".to_string(),
                        json!(sel.account_id),
                    );
                    attribution.custom_metadata.insert(
                        "antigravity_account_name".to_string(),
                        json!(sel.account_name),
                    );
                    attribution.custom_metadata.insert(
                        "antigravity_rotated".to_string(),
                        json!(sel.rotated || attempt > 0),
                    );
                    if let Some(ref r) = sel.switch_reason {
                        attribution.custom_metadata.insert(
                            "antigravity_switch_reason".to_string(),
                            json!(r),
                        );
                    }
                    selected_ag = Some(sel);
                }
                Ok(None) => {
                    selected_ag = None;
                }
                Err(e) => {
                    tracing::warn!("Antigravity pool selection error: {e}");
                    selected_ag = None;
                }
            }
        }

        let req_method = reqwest::Method::from_bytes(method.as_str().as_bytes())
            .unwrap_or(reqwest::Method::POST);
        let mut req_builder = state.http_client.request(req_method, &upstream_url);

        // Forward safe client headers (excluding internal gateway headers and auth headers, which we set explicitly)
        for (name, val) in headers.iter() {
            let lower = name.as_str().to_ascii_lowercase();
            if is_internal_gateway_header(&lower)
                || matches!(
                    lower.as_str(),
                    "authorization" | "x-api-key" | "api-key" | "x-goog-api-key"
                )
            {
                continue;
            }
            if let Ok(req_name) = reqwest::header::HeaderName::from_bytes(name.as_str().as_bytes()) {
                if let Ok(req_val) = reqwest::header::HeaderValue::from_bytes(val.as_bytes()) {
                    req_builder = req_builder.header(req_name, req_val);
                }
            }
        }

        // Attach resolved outbound credential (pool token overrides when enabled; otherwise passthrough)
        if let Some(ref cred) = target.outbound_credential {
            req_builder = req_builder.header(&cred.header_name, &cred.raw_value);
        }
        if !outbound_body.is_empty() {
            req_builder = req_builder.body(outbound_body.clone());
        }

        let t_try = Instant::now();
        let resp = match req_builder.send().await {
            Ok(r) => r,
            Err(err) => {
                upstream_headers_ms = t_upstream_total.elapsed().as_secs_f64() * 1000.0;
                let latency_ms = start_instant.elapsed().as_millis() as i64;
                let err_msg = format!("Upstream connection failed: {err}");
                let base_err = PendingLogBase {
                    id: Uuid::new_v4().to_string(),
                    request_id: request_id.clone(),
                    created_at,
                    created_at_ms,
                    http_method: method.to_string(),
                    endpoint,
                    sanitized_upstream_url,
                    sanitized_headers_json,
                    stored_request_body,
                    client_ip,
                    user_agent,
                    cred_info,
                    attribution,
                    parsed_req,
                    target,
                    settings,
                    model_pricing,
                    db_config_ms,
                    parse_attr_ms,
                    route_skills_ms,
                };
                let log = base_err.build_error_log(502, &err_msg, latency_ms, upstream_headers_ms);
                let _ = state
                    .db
                    .run(move |conn| queries::insert_request_log_and_upsert_session_and_agent(conn, &log))
                    .await;
                return Err(GatewayError::UpstreamError {
                    status: StatusCode::BAD_GATEWAY,
                    message: err_msg,
                });
            }
        };
        upstream_headers_ms = t_try.elapsed().as_secs_f64() * 1000.0;

        let st_u16 = resp.status().as_u16();
        let hq_rem = extract_quota_remaining_header(resp.headers());

        // If pooled Antigravity request returns 429/error, read body and auto-failover to next account
        if let Some(ref sel) = selected_ag {
            if st_u16 == 429 || st_u16 == 401 || st_u16 == 403 || st_u16 >= 500 {
                let t_dl = Instant::now();
                let err_bytes = resp.bytes().await.map_err(|e| GatewayError::UpstreamError {
                    status: StatusCode::BAD_GATEWAY,
                    message: format!("Failed to read upstream error response body: {e}"),
                })?;
                let err_dl_ms = t_dl.elapsed().as_secs_f64() * 1000.0;
                let outcome = state
                    .antigravity_pool
                    .report_request_outcome(
                        &state.db,
                        &sel.account_id,
                        st_u16,
                        hq_rem,
                        Some(&err_bytes),
                        parsed_req.model.as_deref(),
                        Some(&request_id),
                    )
                    .await?;
                if outcome.should_retry_with_next && attempt + 1 < max_failover_attempts {
                    tried_ag_ids.push(sel.account_id.clone());
                    pre_read_resp_bytes = Some(err_bytes);
                    continue;
                }
                let axum_status = StatusCode::from_u16(st_u16).unwrap_or(StatusCode::BAD_GATEWAY);
                let server_timing_val = format!(
                    "db;dur={:.2}, parse;dur={:.2}, route;dur={:.2}, upstream;dur={:.2}",
                    db_config_ms, parse_attr_ms, route_skills_ms, upstream_headers_ms
                );
                let latency_ms = start_instant.elapsed().as_millis() as i64;
                let parsed_resp = parse_response_payload(&err_bytes, st_u16);
                let stored_response_body = if settings.store_response_body && !err_bytes.is_empty() {
                    let text = String::from_utf8_lossy(&err_bytes);
                    Some(truncate_bytes_utf8(&text, settings.max_body_log_bytes))
                } else {
                    None
                };
                let base_ctx = PendingLogBase {
                    id: Uuid::new_v4().to_string(),
                    request_id: request_id.clone(),
                    created_at,
                    created_at_ms,
                    http_method: method.to_string(),
                    endpoint,
                    sanitized_upstream_url,
                    sanitized_headers_json,
                    stored_request_body,
                    client_ip,
                    user_agent,
                    cred_info,
                    attribution: attribution.clone(),
                    parsed_req,
                    target: target.clone(),
                    settings,
                    model_pricing,
                    db_config_ms,
                    parse_attr_ms,
                    route_skills_ms,
                };
                let log = base_ctx.build_completed_log(
                    st_u16 as i64,
                    latency_ms,
                    None,
                    parsed_resp,
                    stored_response_body,
                    upstream_headers_ms,
                    err_dl_ms,
                );
                let db = state.db.clone();
                tokio::spawn(async move {
                    let _ = db
                        .run(move |conn| queries::insert_request_log_and_upsert_session_and_agent(conn, &log))
                        .await;
                });
                let mut response = Response::new(Body::from(err_bytes));
                *response.status_mut() = axum_status;
                attach_observability_headers(
                    response.headers_mut(),
                    &request_id,
                    &attribution,
                    &target.auth_mode,
                    &server_timing_val,
                );
                attach_antigravity_pool_headers(response.headers_mut(), selected_ag.as_ref(), attempt > 0);
                return Ok(response);
            }
        }

        let _ = pre_read_resp_bytes.take();
        upstream_resp_opt = Some(resp);
        break;
    }

    let Some(upstream_resp) = upstream_resp_opt else {
        return Err(GatewayError::UpstreamError {
            status: StatusCode::TOO_MANY_REQUESTS,
            message: "All Antigravity accounts in pool were exhausted or rate-limited".to_string(),
        });
    };

    let base_ctx = PendingLogBase {
        id: Uuid::new_v4().to_string(),
        request_id: request_id.clone(),
        created_at,
        created_at_ms,
        http_method: method.to_string(),
        endpoint,
        sanitized_upstream_url,
        sanitized_headers_json,
        stored_request_body,
        client_ip,
        user_agent,
        cred_info,
        attribution: attribution.clone(),
        parsed_req: parsed_req.clone(),
        target: target.clone(),
        settings: settings.clone(),
        model_pricing,
        db_config_ms,
        parse_attr_ms,
        route_skills_ms,
    };

    let server_timing_val = format!(
        "db;dur={:.2}, parse;dur={:.2}, route;dur={:.2}, upstream;dur={:.2}",
        db_config_ms, parse_attr_ms, route_skills_ms, upstream_headers_ms
    );

    let status_u16 = upstream_resp.status().as_u16();
    let axum_status = StatusCode::from_u16(status_u16).unwrap_or(StatusCode::BAD_GATEWAY);
    let resp_headers = upstream_resp.headers().clone();
    let hq_remaining = extract_quota_remaining_header(&resp_headers);
    let content_type = resp_headers
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_ascii_lowercase();

    let is_sse = content_type.contains("text/event-stream")
        || (parsed_req.is_stream && status_u16 < 400);

    if is_sse {
        if let Some(ref sel) = selected_ag {
            let _ = state
                .antigravity_pool
                .report_request_outcome(
                    &state.db,
                    &sel.account_id,
                    status_u16,
                    hq_remaining,
                    None,
                    parsed_req.model.as_deref(),
                    Some(&request_id),
                )
                .await;
        }
        let stream_ctx = StreamPersistContext {
            db: state.db.clone(),
            base: base_ctx,
            status_code: status_u16 as i64,
            start_instant,
            upstream_headers_ms,
            stream_started: Instant::now(),
        };
        let accumulator = SseStreamAccumulator::new(start_instant, settings.max_body_log_bytes);
        let byte_stream = Box::pin(upstream_resp.bytes_stream());

        let tracked_stream = TrackedSseStream {
            inner: byte_stream,
            accumulator: Some(accumulator),
            persist_ctx: Some(stream_ctx),
            finished: false,
        };

        let mut response = Response::new(Body::from_stream(tracked_stream));
        *response.status_mut() = axum_status;
        copy_response_headers(&resp_headers, response.headers_mut());
        attach_observability_headers(
            response.headers_mut(),
            &request_id,
            &attribution,
            &target.auth_mode,
            &server_timing_val,
        );
        attach_antigravity_pool_headers(response.headers_mut(), selected_ag.as_ref(), !tried_ag_ids.is_empty());
        return Ok(response);
    }

    // Non-streaming path
    let t_dl = Instant::now();
    let resp_bytes = upstream_resp.bytes().await.map_err(|e| GatewayError::UpstreamError {
        status: StatusCode::BAD_GATEWAY,
        message: format!("Failed to read upstream response body: {e}"),
    })?;
    let content_download_ms = t_dl.elapsed().as_secs_f64() * 1000.0;

    if let Some(ref sel) = selected_ag {
        let _ = state
            .antigravity_pool
            .report_request_outcome(
                &state.db,
                &sel.account_id,
                status_u16,
                hq_remaining,
                Some(&resp_bytes),
                parsed_req.model.as_deref(),
                Some(&request_id),
            )
            .await;
    }

    let latency_ms = start_instant.elapsed().as_millis() as i64;
    let parsed_resp = parse_response_payload(&resp_bytes, status_u16);

    let stored_response_body = if settings.store_response_body && !resp_bytes.is_empty() {
        let text = String::from_utf8_lossy(&resp_bytes);
        Some(truncate_bytes_utf8(&text, settings.max_body_log_bytes))
    } else {
        None
    };

    let log = base_ctx.build_completed_log(
        status_u16 as i64,
        latency_ms,
        None,
        parsed_resp,
        stored_response_body,
        upstream_headers_ms,
        content_download_ms,
    );

    let db = state.db.clone();
    tokio::spawn(async move {
        if let Err(err) = db
            .run(move |conn| queries::insert_request_log_and_upsert_session_and_agent(conn, &log))
            .await
        {
            tracing::error!("Failed to persist request log to SQLite: {err}");
        }
    });

    let mut response = Response::new(Body::from(resp_bytes));
    *response.status_mut() = axum_status;
    copy_response_headers(&resp_headers, response.headers_mut());
    attach_observability_headers(
        response.headers_mut(),
        &request_id,
        &attribution,
        &target.auth_mode,
        &server_timing_val,
    );
    attach_antigravity_pool_headers(response.headers_mut(), selected_ag.as_ref(), !tried_ag_ids.is_empty());
    Ok(response)
}

fn is_antigravity_proxy_request(
    target: &ResolvedTarget,
    route_params: &ProxyRouteParams,
    attribution: &AttributionContext,
    parsed_req: &ParsedRequestInfo,
    upstream_url: &str,
) -> bool {
    let prov_lc = target.provider_name.to_ascii_lowercase();
    let slug_lc = route_params
        .provider_slug
        .as_deref()
        .unwrap_or("")
        .to_ascii_lowercase();
    let agent_lc = attribution.agent_id.to_ascii_lowercase();
    let url_lc = upstream_url.to_ascii_lowercase();

    parsed_req.is_antigravity_protocol
        || prov_lc.contains("antigravity")
        || slug_lc == "antigravity"
        || agent_lc.contains("antigravity")
        || url_lc.contains("cloudcode-pa.googleapis.com")
        || url_lc.contains("daily-cloudcode-pa.googleapis.com")
}

fn extract_quota_remaining_header(headers: &reqwest::header::HeaderMap) -> Option<f64> {
    for name in [
        "x-antigravity-quota-remaining",
        "x-quota-remaining",
        "x-ratelimit-remaining-fraction",
    ] {
        if let Some(v) = headers.get(name).and_then(|v| v.to_str().ok()) {
            if let Ok(parsed) = v.trim().parse::<f64>() {
                return Some(parsed.clamp(0.0, 1.0));
            }
        }
    }
    None
}

fn attach_antigravity_pool_headers(
    dst: &mut HeaderMap,
    selected: Option<&SelectedAntigravityAccount>,
    retried_failover: bool,
) {
    let Some(sel) = selected else { return };
    if let Ok(v) = HeaderValue::from_str(&sel.account_id) {
        dst.insert("x-gateway-antigravity-account-id", v);
    }
    if let Ok(v) = HeaderValue::from_str(&sel.account_name) {
        dst.insert("x-gateway-antigravity-account-name", v);
    }
    let rotated = if sel.rotated || retried_failover {
        "true"
    } else {
        "false"
    };
    dst.insert(
        "x-gateway-antigravity-rotated",
        HeaderValue::from_static(rotated),
    );
    if let Some(ref reason) = sel.switch_reason {
        if let Ok(v) = HeaderValue::from_str(reason) {
            dst.insert("x-gateway-antigravity-switch-reason", v);
        }
    }
}

fn build_upstream_url(base: &str, endpoint: &str, query: Option<&str>) -> String {
    let base_trimmed = base.trim_end_matches('/');
    let mut ep = endpoint.to_string();

    // Avoid `/v1/v1/...` duplication when base URL already includes `/v1` or `/v1beta/openai`
    if (base_trimmed.ends_with("/v1")
        || base_trimmed.ends_with("/v1beta/openai")
        || base_trimmed.ends_with("/openai"))
        && ep.starts_with("/v1/")
    {
        ep = ep.trim_start_matches("/v1").to_string();
    } else if base_trimmed.ends_with("/v1") && ep == "/v1" {
        ep.clear();
    }

    let mut url = format!("{base_trimmed}{ep}");
    if let Some(q) = query.filter(|s| !s.is_empty()) {
        url.push('?');
        url.push_str(q);
    }
    url
}

fn copy_response_headers(src: &reqwest::header::HeaderMap, dst: &mut HeaderMap) {
    for (name, val) in src.iter() {
        let lower = name.as_str().to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "transfer-encoding" | "connection" | "content-length" | "keep-alive"
        ) {
            continue;
        }
        if let Ok(hname) = HeaderName::from_bytes(name.as_str().as_bytes()) {
            if let Ok(hval) = HeaderValue::from_bytes(val.as_bytes()) {
                dst.insert(hname, hval);
            }
        }
    }
}

fn attach_observability_headers(
    dst: &mut HeaderMap,
    request_id: &str,
    attribution: &AttributionContext,
    auth_mode: &str,
    server_timing: &str,
) {
    let pairs = [
        ("x-gateway-request-id", request_id),
        ("x-gateway-session-id", attribution.session_id.as_str()),
        ("x-gateway-trace-id", attribution.trace_id.as_str()),
        ("x-gateway-span-id", attribution.span_id.as_str()),
        ("x-gateway-agent-id", attribution.agent_id.as_str()),
        ("x-gateway-auth-mode", auth_mode),
        ("server-timing", server_timing),
    ];
    for (k, v) in pairs {
        if let Ok(name) = HeaderName::from_bytes(k.as_bytes()) {
            if let Ok(val) = HeaderValue::from_str(v) {
                dst.insert(name, val);
            }
        }
    }
}

fn build_proxy_routing_timings(
    db_config_ms: f64,
    parse_attr_ms: f64,
    route_skills_ms: f64,
    upstream_headers_ms: f64,
    content_download_ms: f64,
    status_ok: bool,
) -> Value {
    use crate::diagnostics::round2;
    let mut cursor = 0.0_f64;
    let mut mk = |id: &str, label: &str, cat: &str, dur: f64, st: &str, detail: &str| {
        let d = round2(dur.max(0.0));
        let start = round2(cursor);
        cursor += d;
        json!({
            "id": id,
            "label": label,
            "category": cat,
            "start_ms": start,
            "duration_ms": d,
            "status": st,
            "detail": detail,
        })
    };
    let stages = vec![
        mk("sqlite_config_load", "SQLite 配置与路由加载", "local", db_config_ms, "ok", "settings / routes / pricing"),
        mk("parse_attribution", "请求解析与归因计算", "local", parse_attr_ms, "ok", "JSON / credential fingerprint / session"),
        mk("route_skills", "路由匹配与 Skill 注入", "local", route_skills_ms, "ok", "upstream resolve / skill mount"),
        mk(
            "upstream_headers",
            "上游建连与等待首包 (TTFB)",
            "ttfb",
            upstream_headers_ms,
            if status_ok { "ok" } else { "error" },
            "reqwest connect + TLS + upstream TTFB",
        ),
        mk("content_download", "响应体接收 (Download / SSE)", "download", content_download_ms, "ok", "body stream duration"),
    ];
    let local_overhead_ms = round2(db_config_ms + parse_attr_ms + route_skills_ms);
    let network_overhead_ms = round2(upstream_headers_ms + content_download_ms);
    let total_ms = round2(local_overhead_ms + network_overhead_ms);
    json!({
        "pipeline": "http_proxy",
        "local_overhead_ms": local_overhead_ms,
        "network_overhead_ms": network_overhead_ms,
        "total_ms": total_ms,
        "stages": stages,
    })
}

struct PendingLogBase {
    id: String,
    request_id: String,
    created_at: String,
    created_at_ms: i64,
    http_method: String,
    endpoint: String,
    sanitized_upstream_url: String,
    sanitized_headers_json: String,
    stored_request_body: Option<String>,
    client_ip: Option<String>,
    user_agent: Option<String>,
    cred_info: CredentialInfo,
    attribution: AttributionContext,
    parsed_req: ParsedRequestInfo,
    target: ResolvedTarget,
    settings: GatewaySettings,
    model_pricing: Vec<ModelPricingRecord>,
    db_config_ms: f64,
    parse_attr_ms: f64,
    route_skills_ms: f64,
}

impl PendingLogBase {
    #[allow(clippy::too_many_arguments)]
    fn build_completed_log(
        mut self,
        status_code: i64,
        latency_ms: i64,
        ttft_ms: Option<i64>,
        parsed_resp: crate::parser::ParsedResponseInfo,
        stored_response_body: Option<String>,
        upstream_headers_ms: f64,
        content_download_ms: f64,
    ) -> RequestLog {
        let status = if status_code >= 200 && status_code < 400 && parsed_resp.error_message.is_none() {
            "success".to_string()
        } else {
            "error".to_string()
        };

        let routing_timings = build_proxy_routing_timings(
            self.db_config_ms,
            self.parse_attr_ms,
            self.route_skills_ms,
            upstream_headers_ms,
            content_download_ms,
            status == "success",
        );
        self.attribution
            .custom_metadata
            .insert("routing_timings".to_string(), routing_timings);

        if let Some(ref resp_sid) = parsed_resp.extracted_session_id {
            if self.attribution.session_id.starts_with("sess-")
                || self.attribution.session_id.starts_with("auto-")
                || self.attribution.session_id.starts_with("ctrl-")
            {
                self.attribution.session_id = resp_sid.clone();
                if let Some(ref src) = parsed_resp.extracted_session_source {
                    self.attribution
                        .custom_metadata
                        .insert("session_key_source".to_string(), json!(src));
                }
            }
        }
        if let Some(ref resp_tid) = parsed_resp.extracted_trace_id {
            self.attribution
                .custom_metadata
                .entry("antigravity_trace_id".to_string())
                .or_insert_with(|| json!(resp_tid));
        }
        if let Some(ref thinking) = parsed_resp.thinking_text {
            if !thinking.is_empty() {
                self.attribution
                    .custom_metadata
                    .insert("has_thinking".to_string(), json!(true));
            }
        }

        let effective_model = parsed_resp
            .resolved_model
            .as_deref()
            .or(self.parsed_req.model.as_deref());
        let resolved_pricing = resolve_effective_pricing(
            &self.target.provider_name,
            effective_model,
            &self.model_pricing,
            (
                self.target.input_cost_per_1m,
                self.target.output_cost_per_1m,
                self.target.cached_input_cost_per_1m,
                self.target.cached_output_cost_per_1m,
            ),
        );
        if let Some(ref rp) = resolved_pricing {
            self.attribution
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

        let tags_json = if self.attribution.tags.is_empty() {
            None
        } else {
            serde_json::to_string(&self.attribution.tags).ok()
        };
        let custom_metadata_json = if self.attribution.custom_metadata.is_empty() {
            None
        } else {
            serde_json::to_string(&self.attribution.custom_metadata).ok()
        };

        RequestLog {
            id: self.id,
            request_id: self.request_id,
            created_at: self.created_at,
            created_at_ms: self.created_at_ms,
            session_id: self.attribution.session_id,
            trace_id: self.attribution.trace_id,
            parent_span_id: self.attribution.parent_span_id,
            span_id: self.attribution.span_id,
            turn_index: self.parsed_req.turn_index,
            agent_id: self.attribution.agent_id,
            agent_name: self.attribution.agent_name,
            agent_role: self.attribution.agent_role,
            agent_resolution_source: self.attribution.agent_resolution_source,
            credential_fingerprint: self.cred_info.fingerprint,
            credential_hint: self.cred_info.hint,
            auth_mode: self.target.auth_mode,
            end_user_id: self.attribution.end_user_id,
            client_ip: self.client_ip,
            user_agent: self.user_agent,
            provider: self.target.provider_name,
            upstream_url: self.sanitized_upstream_url,
            endpoint: self.endpoint,
            http_method: self.http_method,
            requested_model: self.parsed_req.model,
            resolved_model: parsed_resp.resolved_model,
            is_stream: self.parsed_req.is_stream,
            status_code,
            status,
            error_message: parsed_resp.error_message,
            latency_ms,
            ttft_ms,
            prompt_tokens: parsed_resp.prompt_tokens,
            completion_tokens: parsed_resp.completion_tokens,
            total_tokens: parsed_resp.total_tokens,
            cached_tokens: parsed_resp.cached_tokens,
            cached_output_tokens: parsed_resp.cached_output_tokens,
            reasoning_tokens: parsed_resp.reasoning_tokens,
            estimated_cost_usd,
            system_prompt: self.parsed_req.system_prompt,
            last_user_message: self.parsed_req.last_user_message,
            assistant_response: parsed_resp.assistant_response,
            tool_calls_json: parsed_resp.tool_calls_json,
            request_messages_json: self.parsed_req.messages_json,
            request_body_json: self.stored_request_body,
            response_body_json: stored_response_body,
            request_headers_json: self.sanitized_headers_json,
            custom_metadata_json,
            tags_json,
            request_body_bytes: None,
            response_body_bytes: None,
            bodies_omitted: None,
        }
    }

    fn build_error_log(
        self,
        status_code: i64,
        error_msg: &str,
        latency_ms: i64,
        upstream_headers_ms: f64,
    ) -> RequestLog {
        let mut resp = crate::parser::ParsedResponseInfo::default();
        resp.error_message = Some(error_msg.to_string());
        self.build_completed_log(status_code, latency_ms, None, resp, None, upstream_headers_ms, 0.0)
    }
}

struct StreamPersistContext {
    db: Database,
    base: PendingLogBase,
    status_code: i64,
    start_instant: Instant,
    upstream_headers_ms: f64,
    stream_started: Instant,
}

type UpstreamByteStream = Pin<Box<dyn Stream<Item = Result<Bytes, reqwest::Error>> + Send>>;

struct TrackedSseStream {
    inner: UpstreamByteStream,
    accumulator: Option<SseStreamAccumulator>,
    persist_ctx: Option<StreamPersistContext>,
    finished: bool,
}

impl TrackedSseStream {
    fn flush_log(&mut self, stream_error: Option<String>) {
        if self.finished {
            return;
        }
        self.finished = true;

        let Some(ctx) = self.persist_ctx.take() else {
            return;
        };
        let Some(acc) = self.accumulator.take() else {
            return;
        };

        let store_resp = ctx.base.settings.store_response_body;
        let (mut parsed_resp, ttft_ms, raw_body) = acc.finalize(store_resp);
        if parsed_resp.error_message.is_none() {
            parsed_resp.error_message = stream_error;
        }
        let latency_ms = ctx.start_instant.elapsed().as_millis() as i64;
        let content_download_ms = ctx.stream_started.elapsed().as_secs_f64() * 1000.0;
        let log = ctx.base.build_completed_log(
            ctx.status_code,
            latency_ms,
            ttft_ms,
            parsed_resp,
            raw_body,
            ctx.upstream_headers_ms,
            content_download_ms,
        );

        let db = ctx.db;
        tokio::spawn(async move {
            if let Err(err) = db
                .run(move |conn| queries::insert_request_log_and_upsert_session_and_agent(conn, &log))
                .await
            {
                tracing::error!("Failed to persist streaming request log: {err}");
            }
        });
    }
}

impl Drop for TrackedSseStream {
    fn drop(&mut self) {
        if !self.finished {
            self.flush_log(None);
        }
    }
}

impl Stream for TrackedSseStream {
    type Item = Result<Bytes, std::io::Error>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        match self.inner.as_mut().poll_next(cx) {
            Poll::Ready(Some(Ok(chunk))) => {
                if let Some(ref mut acc) = self.accumulator {
                    acc.push_chunk(&chunk);
                }
                Poll::Ready(Some(Ok(chunk)))
            }
            Poll::Ready(Some(Err(err))) => {
                let msg = format!("Upstream SSE stream error: {err}");
                self.flush_log(Some(msg.clone()));
                Poll::Ready(Some(Err(std::io::Error::new(
                    std::io::ErrorKind::Other,
                    msg,
                ))))
            }
            Poll::Ready(None) => {
                self.flush_log(None);
                Poll::Ready(None)
            }
            Poll::Pending => Poll::Pending,
        }
    }
}
