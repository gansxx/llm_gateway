use std::collections::{BTreeMap, BTreeSet, HashMap};

use axum::http::{HeaderMap, HeaderName, HeaderValue};
use chrono::{DateTime, Duration, Utc};
use rusqlite::types::Value;
use rusqlite::{params, params_from_iter, Connection, OptionalExtension, Row};
use serde_json::{Map as JsonMap, Value as JsonValue};
use uuid::Uuid;

use crate::attribution::{extract_session_from_headers_and_endpoint, resolve_session_id};
use crate::db::models::*;
use crate::error::GatewayError;
use crate::parser::{parse_antigravity_response, parse_request_payload, parse_response_payload};

/// Produce a safe masked hint from a secret key (never exposes raw secret).
pub fn mask_key_hint(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return "none".to_string();
    }
    let token = if let Some(rest) = trimmed.strip_prefix("Bearer ").or_else(|| trimmed.strip_prefix("bearer ")) {
        rest.trim()
    } else {
        trimmed
    };
    let chars: Vec<char> = token.chars().collect();
    if chars.len() >= 12 {
        let prefix: String = chars[..4].iter().collect();
        let suffix: String = chars[chars.len() - 4..].iter().collect();
        format!("{prefix}...{suffix}")
    } else if chars.len() >= 4 {
        let suffix: String = chars[chars.len() - 2..].iter().collect();
        format!("***{suffix}")
    } else {
        "***".to_string()
    }
}

fn truncate_title(text: &str, max_chars: usize) -> String {
    let clean = text.split_whitespace().collect::<Vec<_>>().join(" ");
    let mut iter = clean.chars();
    let collected: String = iter.by_ref().take(max_chars).collect();
    if iter.next().is_some() {
        format!("{collected}...")
    } else {
        collected
    }
}

fn map_request_log_with_flag(row: &Row<'_>, bodies_omitted: bool) -> rusqlite::Result<RequestLog> {
    Ok(RequestLog {
        id: row.get(0)?,
        request_id: row.get(1)?,
        created_at: row.get(2)?,
        created_at_ms: row.get(3)?,
        session_id: row.get(4)?,
        trace_id: row.get(5)?,
        parent_span_id: row.get(6)?,
        span_id: row.get(7)?,
        turn_index: row.get(8)?,
        agent_id: row.get(9)?,
        agent_name: row.get(10)?,
        agent_role: row.get(11)?,
        agent_resolution_source: row.get(12)?,
        credential_fingerprint: row.get(13)?,
        credential_hint: row.get(14)?,
        auth_mode: row.get(15)?,
        end_user_id: row.get(16)?,
        client_ip: row.get(17)?,
        user_agent: row.get(18)?,
        provider: row.get(19)?,
        upstream_url: row.get(20)?,
        endpoint: row.get(21)?,
        http_method: row.get(22)?,
        requested_model: row.get(23)?,
        resolved_model: row.get(24)?,
        is_stream: row.get::<_, i64>(25)? != 0,
        status_code: row.get(26)?,
        status: row.get(27)?,
        error_message: row.get(28)?,
        latency_ms: row.get(29)?,
        ttft_ms: row.get(30)?,
        prompt_tokens: row.get(31)?,
        completion_tokens: row.get(32)?,
        total_tokens: row.get(33)?,
        cached_tokens: row.get(34)?,
        reasoning_tokens: row.get(35)?,
        estimated_cost_usd: row.get(36)?,
        system_prompt: row.get(37)?,
        last_user_message: row.get(38)?,
        assistant_response: row.get(39)?,
        tool_calls_json: row.get(40)?,
        request_messages_json: row.get(41)?,
        request_body_json: row.get(42)?,
        response_body_json: row.get(43)?,
        request_headers_json: row.get(44)?,
        custom_metadata_json: row.get(45)?,
        tags_json: row.get(46)?,
        request_body_bytes: Some(row.get::<_, i64>(47)?),
        response_body_bytes: Some(row.get::<_, i64>(48)?),
        cached_output_tokens: row.get(49)?,
        bodies_omitted: if bodies_omitted { Some(true) } else { None },
    })
}

fn map_request_log(row: &Row<'_>) -> rusqlite::Result<RequestLog> {
    map_request_log_with_flag(row, false)
}

fn map_request_log_light(row: &Row<'_>) -> rusqlite::Result<RequestLog> {
    map_request_log_with_flag(row, true)
}

fn map_request_log_summary(row: &Row<'_>) -> rusqlite::Result<RequestLogSummary> {
    Ok(RequestLogSummary {
        id: row.get(0)?,
        request_id: row.get(1)?,
        created_at: row.get(2)?,
        created_at_ms: row.get(3)?,
        session_id: row.get(4)?,
        trace_id: row.get(5)?,
        parent_span_id: row.get(6)?,
        span_id: row.get(7)?,
        turn_index: row.get(8)?,
        agent_id: row.get(9)?,
        agent_name: row.get(10)?,
        agent_role: row.get(11)?,
        agent_resolution_source: row.get(12)?,
        credential_fingerprint: row.get(13)?,
        credential_hint: row.get(14)?,
        auth_mode: row.get(15)?,
        provider: row.get(16)?,
        endpoint: row.get(17)?,
        http_method: row.get(18)?,
        requested_model: row.get(19)?,
        resolved_model: row.get(20)?,
        is_stream: row.get::<_, i64>(21)? != 0,
        status_code: row.get(22)?,
        status: row.get(23)?,
        error_message: row.get(24)?,
        latency_ms: row.get(25)?,
        ttft_ms: row.get(26)?,
        prompt_tokens: row.get(27)?,
        completion_tokens: row.get(28)?,
        total_tokens: row.get(29)?,
        estimated_cost_usd: row.get(30)?,
        last_user_message: row.get(31)?,
        assistant_response: row.get(32)?,
    })
}

const LOG_SUMMARY_COLS: &str = "
    id, request_id, created_at, created_at_ms, session_id, trace_id, parent_span_id, span_id,
    turn_index, agent_id, agent_name, agent_role, agent_resolution_source,
    credential_fingerprint, credential_hint, auth_mode, provider, endpoint, http_method,
    requested_model, resolved_model, is_stream, status_code, status, error_message,
    latency_ms, ttft_ms, prompt_tokens, completion_tokens, total_tokens, estimated_cost_usd,
    last_user_message, assistant_response
";

const LOG_FULL_COLS: &str = "
    id, request_id, created_at, created_at_ms, session_id, trace_id, parent_span_id, span_id,
    turn_index, agent_id, agent_name, agent_role, agent_resolution_source,
    credential_fingerprint, credential_hint, auth_mode, end_user_id, client_ip, user_agent,
    provider, upstream_url, endpoint, http_method, requested_model, resolved_model,
    is_stream, status_code, status, error_message, latency_ms, ttft_ms,
    prompt_tokens, completion_tokens, total_tokens, cached_tokens, reasoning_tokens,
    estimated_cost_usd, system_prompt, last_user_message, assistant_response,
    tool_calls_json, request_messages_json, request_body_json, response_body_json,
    request_headers_json, custom_metadata_json, tags_json,
    COALESCE(LENGTH(CAST(request_body_json AS BLOB)), 0),
    COALESCE(LENGTH(CAST(response_body_json AS BLOB)), 0),
    cached_output_tokens
";

const LOG_LIGHT_COLS: &str = "
    id, request_id, created_at, created_at_ms, session_id, trace_id, parent_span_id, span_id,
    turn_index, agent_id, agent_name, agent_role, agent_resolution_source,
    credential_fingerprint, credential_hint, auth_mode, end_user_id, client_ip, user_agent,
    provider, upstream_url, endpoint, http_method, requested_model, resolved_model,
    is_stream, status_code, status, error_message, latency_ms, ttft_ms,
    prompt_tokens, completion_tokens, total_tokens, cached_tokens, reasoning_tokens,
    estimated_cost_usd, system_prompt, last_user_message, assistant_response,
    tool_calls_json, NULL, NULL, NULL,
    request_headers_json, custom_metadata_json, tags_json,
    COALESCE(LENGTH(CAST(request_body_json AS BLOB)), 0),
    COALESCE(LENGTH(CAST(response_body_json AS BLOB)), 0),
    cached_output_tokens
";

/// Atomically persist a request log, upsert its session aggregate, and auto-register/update the agent.
pub fn insert_request_log_and_upsert_session_and_agent(
    conn: &mut Connection,
    log: &RequestLog,
) -> Result<(), GatewayError> {
    let tx = conn.transaction()?;

    tx.execute(
        "INSERT INTO request_logs (
            id, request_id, created_at, created_at_ms, session_id, trace_id, parent_span_id, span_id,
            turn_index, agent_id, agent_name, agent_role, agent_resolution_source,
            credential_fingerprint, credential_hint, auth_mode, end_user_id, client_ip, user_agent,
            provider, upstream_url, endpoint, http_method, requested_model, resolved_model,
            is_stream, status_code, status, error_message, latency_ms, ttft_ms,
            prompt_tokens, completion_tokens, total_tokens, cached_tokens, cached_output_tokens, reasoning_tokens,
            estimated_cost_usd, system_prompt, last_user_message, assistant_response,
            tool_calls_json, request_messages_json, request_body_json, response_body_json,
            request_headers_json, custom_metadata_json, tags_json
        ) VALUES (
            ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8,
            ?9, ?10, ?11, ?12, ?13,
            ?14, ?15, ?16, ?17, ?18, ?19,
            ?20, ?21, ?22, ?23, ?24, ?25,
            ?26, ?27, ?28, ?29, ?30, ?31,
            ?32, ?33, ?34, ?35, ?48, ?36,
            ?37, ?38, ?39, ?40,
            ?41, ?42, ?43, ?44,
            ?45, ?46, ?47
        )",
        params![
            log.id,
            log.request_id,
            log.created_at,
            log.created_at_ms,
            log.session_id,
            log.trace_id,
            log.parent_span_id,
            log.span_id,
            log.turn_index,
            log.agent_id,
            log.agent_name,
            log.agent_role,
            log.agent_resolution_source,
            log.credential_fingerprint,
            log.credential_hint,
            log.auth_mode,
            log.end_user_id,
            log.client_ip,
            log.user_agent,
            log.provider,
            log.upstream_url,
            log.endpoint,
            log.http_method,
            log.requested_model,
            log.resolved_model,
            if log.is_stream { 1i64 } else { 0i64 },
            log.status_code,
            log.status,
            log.error_message,
            log.latency_ms,
            log.ttft_ms,
            log.prompt_tokens,
            log.completion_tokens,
            log.total_tokens,
            log.cached_tokens,
            log.reasoning_tokens,
            log.estimated_cost_usd,
            log.system_prompt,
            log.last_user_message,
            log.assistant_response,
            log.tool_calls_json,
            log.request_messages_json,
            log.request_body_json,
            log.response_body_json,
            log.request_headers_json,
            log.custom_metadata_json,
            log.tags_json,
            log.cached_output_tokens,
        ],
    )?;

    let session_title = log
        .last_user_message
        .as_deref()
        .map(|s| truncate_title(s, 80))
        .filter(|s| !s.is_empty())
        .or_else(|| {
            if log.session_id.starts_with("ctrl-") {
                Some(format!("[Control] {} background APIs", log.agent_id))
            } else {
                None
            }
        });
    let model = log.resolved_model.as_deref().or(log.requested_model.as_deref());
    let prompt_tok = log.prompt_tokens.unwrap_or(0);
    let comp_tok = log.completion_tokens.unwrap_or(0);
    let total_tok = log.total_tokens.unwrap_or(prompt_tok + comp_tok);
    let cost = log.estimated_cost_usd.unwrap_or(0.0);
    let is_err: i64 = if log.status == "error" { 1 } else { 0 };

    tx.execute(
        "INSERT INTO sessions (
            session_id, title, agent_id, credential_fingerprint, credential_hint,
            primary_model, started_at, last_seen_at, request_count,
            total_prompt_tokens, total_completion_tokens, total_tokens,
            total_cost_usd, error_count, metadata_json
        ) VALUES (
            ?1, ?2, ?3, ?4, ?5,
            ?6, ?7, ?7, 1,
            ?8, ?9, ?10,
            ?11, ?12, ?13
        )
        ON CONFLICT(session_id) DO UPDATE SET
            title = COALESCE(sessions.title, excluded.title),
            primary_model = COALESCE(excluded.primary_model, sessions.primary_model),
            last_seen_at = excluded.last_seen_at,
            request_count = sessions.request_count + 1,
            total_prompt_tokens = sessions.total_prompt_tokens + excluded.total_prompt_tokens,
            total_completion_tokens = sessions.total_completion_tokens + excluded.total_completion_tokens,
            total_tokens = sessions.total_tokens + excluded.total_tokens,
            total_cost_usd = sessions.total_cost_usd + excluded.total_cost_usd,
            error_count = sessions.error_count + excluded.error_count",
        params![
            log.session_id,
            session_title,
            log.agent_id,
            log.credential_fingerprint,
            log.credential_hint,
            model,
            log.created_at,
            prompt_tok,
            comp_tok,
            total_tok,
            cost,
            is_err,
            log.custom_metadata_json,
        ],
    )?;

    tx.execute(
        "INSERT INTO agents (
            agent_id, display_name, role, description, auto_discovered, default_tags_json, created_at, last_seen_at
        ) VALUES (?1, ?2, ?3, NULL, 1, ?4, ?5, ?5)
        ON CONFLICT(agent_id) DO UPDATE SET
            display_name = COALESCE(agents.display_name, excluded.display_name),
            role = COALESCE(agents.role, excluded.role),
            last_seen_at = excluded.last_seen_at",
        params![
            log.agent_id,
            log.agent_name,
            log.agent_role,
            log.tags_json,
            log.created_at,
        ],
    )?;

    tx.commit()?;
    Ok(())
}

fn build_log_where_clause(filter: &LogQueryFilter) -> (String, Vec<Value>) {
    let mut clauses: Vec<String> = Vec::new();
    let mut values: Vec<Value> = Vec::new();

    if let Some(q) = filter.q.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        let like = format!("%{q}%");
        clauses.push(
            "(request_id LIKE ? OR session_id LIKE ? OR trace_id LIKE ? OR agent_id LIKE ? OR requested_model LIKE ? OR last_user_message LIKE ? OR assistant_response LIKE ? OR error_message LIKE ?)".to_string(),
        );
        for _ in 0..8 {
            values.push(Value::Text(like.clone()));
        }
    }
    if let Some(v) = filter.agent_id.as_deref().filter(|s| !s.is_empty()) {
        clauses.push("agent_id = ?".to_string());
        values.push(Value::Text(v.to_string()));
    }
    if let Some(v) = filter.credential_fingerprint.as_deref().filter(|s| !s.is_empty()) {
        clauses.push("credential_fingerprint = ?".to_string());
        values.push(Value::Text(v.to_string()));
    }
    if let Some(v) = filter.session_id.as_deref().filter(|s| !s.is_empty()) {
        clauses.push("session_id = ?".to_string());
        values.push(Value::Text(v.to_string()));
    }
    if let Some(v) = filter.trace_id.as_deref().filter(|s| !s.is_empty()) {
        clauses.push("trace_id = ?".to_string());
        values.push(Value::Text(v.to_string()));
    }
    if let Some(v) = filter.model.as_deref().filter(|s| !s.is_empty()) {
        clauses.push("(requested_model = ? OR resolved_model = ?)".to_string());
        values.push(Value::Text(v.to_string()));
        values.push(Value::Text(v.to_string()));
    }
    if let Some(v) = filter.provider.as_deref().filter(|s| !s.is_empty()) {
        clauses.push("provider = ?".to_string());
        values.push(Value::Text(v.to_string()));
    }
    if let Some(v) = filter.status.as_deref().filter(|s| !s.is_empty()) {
        clauses.push("status = ?".to_string());
        values.push(Value::Text(v.to_string()));
    }
    if let Some(lvl) = filter.level.as_deref().filter(|s| !s.is_empty()) {
        match lvl.trim().to_ascii_lowercase().as_str() {
            "error" => {
                clauses.push("(status = 'error' OR status_code >= 500)".to_string());
            }
            "warn" | "warning" => {
                clauses.push("(status = 'error' OR status_code >= 400)".to_string());
            }
            // "info" and "debug" include all logged LLM requests
            _ => {}
        }
    }
    if let Some(v) = filter.auth_mode.as_deref().filter(|s| !s.is_empty()) {
        clauses.push("auth_mode = ?".to_string());
        values.push(Value::Text(v.to_string()));
    }

    if clauses.is_empty() {
        ("".to_string(), values)
    } else {
        (format!("WHERE {}", clauses.join(" AND ")), values)
    }
}

pub fn list_logs(conn: &Connection, filter: &LogQueryFilter) -> Result<LogListResponse, GatewayError> {
    let limit = filter.limit.unwrap_or(50).clamp(1, 500);
    let offset = filter.offset.unwrap_or(0).max(0);
    let (where_sql, values) = build_log_where_clause(filter);

    let count_sql = format!("SELECT COUNT(*) FROM request_logs {where_sql}");
    let total: i64 = conn.query_row(&count_sql, params_from_iter(values.iter()), |row| row.get(0))?;

    let mut list_values = values;
    list_values.push(Value::Integer(limit));
    list_values.push(Value::Integer(offset));

    let query_sql = format!(
        "SELECT {LOG_SUMMARY_COLS} FROM request_logs {where_sql} ORDER BY created_at_ms DESC LIMIT ? OFFSET ?"
    );
    let mut stmt = conn.prepare(&query_sql)?;
    let rows = stmt.query_map(params_from_iter(list_values.iter()), map_request_log_summary)?;
    let mut items = Vec::new();
    for row in rows {
        items.push(row?);
    }

    Ok(LogListResponse {
        items,
        total,
        limit,
        offset,
    })
}

pub fn export_logs(conn: &Connection, filter: &LogQueryFilter) -> Result<Vec<RequestLog>, GatewayError> {
    let limit = filter.limit.unwrap_or(1000).clamp(1, 5000);
    let (where_sql, mut values) = build_log_where_clause(filter);
    values.push(Value::Integer(limit));

    let query_sql = format!(
        "SELECT {LOG_FULL_COLS} FROM request_logs {where_sql} ORDER BY created_at_ms DESC LIMIT ?"
    );
    let mut stmt = conn.prepare(&query_sql)?;
    let rows = stmt.query_map(params_from_iter(values.iter()), map_request_log)?;
    let mut items = Vec::new();
    for row in rows {
        items.push(row?);
    }
    Ok(items)
}

pub fn get_log_with_options(
    conn: &Connection,
    id: &str,
    include_bodies: bool,
) -> Result<Option<RequestLog>, GatewayError> {
    let cols = if include_bodies {
        LOG_FULL_COLS
    } else {
        LOG_LIGHT_COLS
    };
    let sql = format!("SELECT {cols} FROM request_logs WHERE id = ?1 OR request_id = ?1 LIMIT 1");
    let mapper = if include_bodies {
        map_request_log
    } else {
        map_request_log_light
    };
    let item = conn.query_row(&sql, params![id], mapper).optional()?;
    Ok(item)
}

pub fn get_log(conn: &Connection, id: &str) -> Result<Option<RequestLog>, GatewayError> {
    get_log_with_options(conn, id, true)
}

pub fn get_log_body_part(
    conn: &Connection,
    id: &str,
    part: &str,
) -> Result<Option<LogBodyResponse>, GatewayError> {
    let normalized_part = match part.trim().to_ascii_lowercase().as_str() {
        "request" | "req" => "request",
        "both" | "all" => "both",
        _ => "response",
    };

    let req_expr = if matches!(normalized_part, "request" | "both") {
        "request_body_json"
    } else {
        "NULL"
    };
    let resp_expr = if matches!(normalized_part, "response" | "both") {
        "response_body_json"
    } else {
        "NULL"
    };

    let sql = format!(
        "SELECT id, request_id, endpoint, provider, status_code,
                COALESCE(LENGTH(CAST(request_body_json AS BLOB)), 0),
                COALESCE(LENGTH(CAST(response_body_json AS BLOB)), 0),
                {req_expr}, {resp_expr}
         FROM request_logs
         WHERE id = ?1 OR request_id = ?1
         LIMIT 1"
    );

    let row_opt = conn
        .query_row(&sql, params![id], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, i64>(4)?,
                row.get::<_, i64>(5)?,
                row.get::<_, i64>(6)?,
                row.get::<_, Option<String>>(7)?,
                row.get::<_, Option<String>>(8)?,
            ))
        })
        .optional()?;

    let Some((
        row_id,
        request_id,
        endpoint,
        provider,
        status_code,
        request_body_bytes,
        response_body_bytes,
        request_body_json,
        response_body_json,
    )) = row_opt
    else {
        return Ok(None);
    };

    let antigravity_parsed = if matches!(normalized_part, "response" | "both") {
        parse_antigravity_response(&endpoint, &provider, response_body_json.as_deref())
    } else {
        None
    };

    Ok(Some(LogBodyResponse {
        id: row_id,
        request_id,
        endpoint,
        provider,
        status_code,
        part: normalized_part.to_string(),
        request_body_json,
        response_body_json,
        request_body_bytes,
        response_body_bytes,
        antigravity_parsed,
    }))
}

fn recompute_sessions_after_log_mutation(
    tx: &rusqlite::Transaction<'_>,
    affected_sessions: Vec<String>,
) -> Result<(usize, usize), GatewayError> {
    let mut sessions_deleted = 0usize;
    let mut sessions_updated = 0usize;

    for sid in affected_sessions {
        let (req_count, prompt_tok, comp_tok, total_tok, cost_sum, err_cnt): (i64, i64, i64, i64, f64, i64) =
            tx.query_row(
                "SELECT
                    COUNT(*),
                    COALESCE(SUM(COALESCE(prompt_tokens, 0)), 0),
                    COALESCE(SUM(COALESCE(completion_tokens, 0)), 0),
                    COALESCE(SUM(COALESCE(total_tokens, COALESCE(prompt_tokens, 0) + COALESCE(completion_tokens, 0))), 0),
                    COALESCE(SUM(COALESCE(estimated_cost_usd, 0.0)), 0.0),
                    COALESCE(SUM(CASE WHEN status = 'error' THEN 1 ELSE 0 END), 0)
                 FROM request_logs WHERE session_id = ?1",
                params![sid],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                    ))
                },
            )?;

        if req_count == 0 {
            let removed = tx.execute("DELETE FROM sessions WHERE session_id = ?1", params![sid])?;
            sessions_deleted += removed;
        } else {
            let started_at: String = tx.query_row(
                "SELECT created_at FROM request_logs WHERE session_id = ?1 ORDER BY created_at_ms ASC LIMIT 1",
                params![sid],
                |r| r.get(0),
            )?;
            let last_seen_at: String = tx.query_row(
                "SELECT created_at FROM request_logs WHERE session_id = ?1 ORDER BY created_at_ms DESC LIMIT 1",
                params![sid],
                |r| r.get(0),
            )?;
            let primary_model: Option<String> = tx
                .query_row(
                    "SELECT COALESCE(resolved_model, requested_model)
                     FROM request_logs
                     WHERE session_id = ?1 AND COALESCE(resolved_model, requested_model) IS NOT NULL
                     ORDER BY created_at_ms DESC LIMIT 1",
                    params![sid],
                    |r| r.get(0),
                )
                .optional()?
                .flatten();

            let upd = tx.execute(
                "UPDATE sessions SET
                    started_at = ?2,
                    last_seen_at = ?3,
                    primary_model = COALESCE(?4, primary_model),
                    request_count = ?5,
                    total_prompt_tokens = ?6,
                    total_completion_tokens = ?7,
                    total_tokens = ?8,
                    total_cost_usd = ?9,
                    error_count = ?10
                 WHERE session_id = ?1",
                params![
                    sid,
                    started_at,
                    last_seen_at,
                    primary_model,
                    req_count,
                    prompt_tok,
                    comp_tok,
                    total_tok,
                    cost_sum,
                    err_cnt,
                ],
            )?;
            sessions_updated += upd;
        }
    }

    Ok((sessions_deleted, sessions_updated))
}

pub fn delete_logs_by_ids(
    conn: &mut Connection,
    ids: &[String],
) -> Result<DeleteLogsResult, GatewayError> {
    let cleaned: Vec<String> = ids
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect();
    if cleaned.is_empty() {
        return Ok(DeleteLogsResult {
            deleted_count: 0,
            sessions_deleted: 0,
            sessions_updated: 0,
        });
    }

    let tx = conn.transaction()?;
    let mut affected_sessions: BTreeSet<String> = BTreeSet::new();
    let mut deleted_count = 0usize;

    for target in &cleaned {
        {
            let mut stmt = tx.prepare(
                "SELECT DISTINCT session_id FROM request_logs WHERE id = ?1 OR request_id = ?1",
            )?;
            let rows = stmt.query_map(params![target], |r| r.get::<_, String>(0))?;
            for r in rows {
                affected_sessions.insert(r?);
            }
        }
        deleted_count += tx.execute(
            "DELETE FROM request_logs WHERE id = ?1 OR request_id = ?1",
            params![target],
        )?;
    }

    let (sessions_deleted, sessions_updated) =
        recompute_sessions_after_log_mutation(&tx, affected_sessions.into_iter().collect())?;
    tx.commit()?;

    Ok(DeleteLogsResult {
        deleted_count,
        sessions_deleted,
        sessions_updated,
    })
}

pub fn delete_sessions_by_ids(
    conn: &mut Connection,
    session_ids: &[String],
) -> Result<DeleteSessionsResult, GatewayError> {
    let cleaned: Vec<String> = session_ids
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect();
    if cleaned.is_empty() {
        return Ok(DeleteSessionsResult {
            sessions_deleted: 0,
            logs_deleted: 0,
        });
    }

    let tx = conn.transaction()?;
    let mut logs_deleted = 0usize;
    let mut sessions_deleted = 0usize;
    for sid in &cleaned {
        logs_deleted += tx.execute("DELETE FROM request_logs WHERE session_id = ?1", params![sid])?;
        sessions_deleted += tx.execute("DELETE FROM sessions WHERE session_id = ?1", params![sid])?;
    }
    tx.commit()?;

    Ok(DeleteSessionsResult {
        sessions_deleted,
        logs_deleted,
    })
}

pub fn purge_logs_older_than(conn: &mut Connection, days: i64) -> Result<usize, GatewayError> {
    if days <= 0 {
        // `-1` (and non-positive values) disables automatic log expiration.
        return Ok(0);
    }
    let cutoff_ms = (Utc::now() - Duration::days(days)).timestamp_millis();

    let tx = conn.transaction()?;
    let deleted = tx.execute(
        "DELETE FROM request_logs WHERE created_at_ms < ?1",
        params![cutoff_ms],
    )?;
    tx.execute(
        "DELETE FROM sessions WHERE session_id NOT IN (SELECT DISTINCT session_id FROM request_logs)",
        [],
    )?;
    tx.commit()?;
    Ok(deleted)
}

fn parse_range_bound_ms(explicit_ms: Option<i64>, iso_str: Option<&str>, label: &str) -> Result<Option<i64>, GatewayError> {
    if let Some(ms) = explicit_ms {
        return Ok(Some(ms));
    }
    let Some(raw) = iso_str.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    let dt = DateTime::parse_from_rfc3339(raw).map_err(|e| {
        GatewayError::BadRequest(format!("Invalid RFC3339 timestamp for {label} '{raw}': {e}"))
    })?;
    Ok(Some(dt.timestamp_millis()))
}

/// Delete logs falling inside `[start_ms, end_ms]` (inclusive) with optional `agent_id` / `session_id`
/// scoping, and recompute or delete affected rows in `sessions` atomically.
pub fn purge_logs_in_time_range(
    conn: &mut Connection,
    input: &PurgeLogsRangeInput,
) -> Result<PurgeLogsRangeResult, GatewayError> {
    let start_ms = parse_range_bound_ms(input.start_ms, input.start_at.as_deref(), "start_at")?;
    let end_ms = parse_range_bound_ms(input.end_ms, input.end_at.as_deref(), "end_at")?;

    if start_ms.is_none() && end_ms.is_none() {
        return Err(GatewayError::BadRequest(
            "At least one of start_at/start_ms or end_at/end_ms is required".to_string(),
        ));
    }
    if let (Some(s), Some(e)) = (start_ms, end_ms) {
        if s > e {
            return Err(GatewayError::BadRequest(
                "start_at/start_ms must be <= end_at/end_ms".to_string(),
            ));
        }
    }

    let mut clauses: Vec<String> = Vec::new();
    let mut values: Vec<Value> = Vec::new();
    if let Some(s) = start_ms {
        clauses.push("created_at_ms >= ?".to_string());
        values.push(Value::Integer(s));
    }
    if let Some(e) = end_ms {
        clauses.push("created_at_ms <= ?".to_string());
        values.push(Value::Integer(e));
    }
    if let Some(aid) = input.agent_id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        clauses.push("agent_id = ?".to_string());
        values.push(Value::Text(aid.to_string()));
    }
    if let Some(sid) = input.session_id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        clauses.push("session_id = ?".to_string());
        values.push(Value::Text(sid.to_string()));
    }

    let where_sql = clauses.join(" AND ");
    let dry_run = input.dry_run.unwrap_or(false);

    if dry_run {
        let count_sql = format!("SELECT COUNT(*) FROM request_logs WHERE {where_sql}");
        let count: i64 = conn.query_row(&count_sql, params_from_iter(values.iter()), |r| r.get(0))?;
        return Ok(PurgeLogsRangeResult {
            deleted_count: count.max(0) as usize,
            sessions_deleted: 0,
            sessions_updated: 0,
            dry_run: true,
            start_ms,
            end_ms,
        });
    }

    let tx = conn.transaction()?;
    let affected_sessions: Vec<String> = {
        let sess_sql = format!("SELECT DISTINCT session_id FROM request_logs WHERE {where_sql}");
        let mut stmt = tx.prepare(&sess_sql)?;
        let rows = stmt.query_map(params_from_iter(values.iter()), |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        out
    };

    let del_sql = format!("DELETE FROM request_logs WHERE {where_sql}");
    let deleted_count = tx.execute(&del_sql, params_from_iter(values.iter()))?;

    let (sessions_deleted, sessions_updated) =
        recompute_sessions_after_log_mutation(&tx, affected_sessions)?;

    tx.commit()?;
    Ok(PurgeLogsRangeResult {
        deleted_count,
        sessions_deleted,
        sessions_updated,
        dry_run: false,
        start_ms,
        end_ms,
    })
}

pub fn list_sessions(
    conn: &Connection,
    filter: &SessionQueryFilter,
) -> Result<Vec<SessionSummary>, GatewayError> {
    let limit = filter.limit.unwrap_or(50).clamp(1, 500);
    let offset = filter.offset.unwrap_or(0).max(0);

    let mut clauses: Vec<String> = Vec::new();
    let mut values: Vec<Value> = Vec::new();

    if let Some(q) = filter.q.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        let like = format!("%{q}%");
        clauses.push("(session_id LIKE ? OR title LIKE ? OR agent_id LIKE ? OR primary_model LIKE ?)".to_string());
        for _ in 0..4 {
            values.push(Value::Text(like.clone()));
        }
    }
    if let Some(v) = filter.agent_id.as_deref().filter(|s| !s.is_empty()) {
        clauses.push("agent_id = ?".to_string());
        values.push(Value::Text(v.to_string()));
    }
    if let Some(v) = filter.credential_fingerprint.as_deref().filter(|s| !s.is_empty()) {
        clauses.push("credential_fingerprint = ?".to_string());
        values.push(Value::Text(v.to_string()));
    }

    let where_sql = if clauses.is_empty() {
        String::new()
    } else {
        format!("WHERE {}", clauses.join(" AND "))
    };

    values.push(Value::Integer(limit));
    values.push(Value::Integer(offset));

    let sql = format!(
        "SELECT session_id, title, agent_id, credential_fingerprint, credential_hint, primary_model,
                started_at, last_seen_at, request_count, total_prompt_tokens, total_completion_tokens,
                total_tokens, total_cost_usd, error_count, metadata_json,
                (SELECT COALESCE(SUM(COALESCE(rl.cached_tokens, 0)), 0) FROM request_logs rl WHERE rl.session_id = sessions.session_id),
                (SELECT COALESCE(SUM(COALESCE(rl.cached_output_tokens, 0)), 0) FROM request_logs rl WHERE rl.session_id = sessions.session_id)
         FROM sessions {where_sql}
         ORDER BY last_seen_at DESC
         LIMIT ? OFFSET ?"
    );

    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt.query_map(params_from_iter(values.iter()), |row| {
        Ok(SessionSummary {
            session_id: row.get(0)?,
            title: row.get(1)?,
            agent_id: row.get(2)?,
            credential_fingerprint: row.get(3)?,
            credential_hint: row.get(4)?,
            primary_model: row.get(5)?,
            started_at: row.get(6)?,
            last_seen_at: row.get(7)?,
            request_count: row.get(8)?,
            total_prompt_tokens: row.get(9)?,
            total_completion_tokens: row.get(10)?,
            total_cached_tokens: row.get(15)?,
            total_cached_output_tokens: row.get(16)?,
            total_tokens: row.get(11)?,
            total_cost_usd: row.get(12)?,
            error_count: row.get(13)?,
            metadata_json: row.get(14)?,
        })
    })?;

    let mut out = Vec::new();
    for r in rows {
        out.push(r?);
    }
    Ok(out)
}

pub fn get_session_detail_with_options(
    conn: &Connection,
    session_id: &str,
    include_bodies: bool,
) -> Result<Option<SessionDetail>, GatewayError> {
    let session = conn
        .query_row(
            "SELECT session_id, title, agent_id, credential_fingerprint, credential_hint, primary_model,
                    started_at, last_seen_at, request_count, total_prompt_tokens, total_completion_tokens,
                    total_tokens, total_cost_usd, error_count, metadata_json,
                    (SELECT COALESCE(SUM(COALESCE(rl.cached_tokens, 0)), 0) FROM request_logs rl WHERE rl.session_id = sessions.session_id),
                    (SELECT COALESCE(SUM(COALESCE(rl.cached_output_tokens, 0)), 0) FROM request_logs rl WHERE rl.session_id = sessions.session_id)
             FROM sessions WHERE session_id = ?1",
            params![session_id],
            |row| {
                Ok(SessionSummary {
                    session_id: row.get(0)?,
                    title: row.get(1)?,
                    agent_id: row.get(2)?,
                    credential_fingerprint: row.get(3)?,
                    credential_hint: row.get(4)?,
                    primary_model: row.get(5)?,
                    started_at: row.get(6)?,
                    last_seen_at: row.get(7)?,
                    request_count: row.get(8)?,
                    total_prompt_tokens: row.get(9)?,
                    total_completion_tokens: row.get(10)?,
                    total_cached_tokens: row.get(15)?,
                    total_cached_output_tokens: row.get(16)?,
                    total_tokens: row.get(11)?,
                    total_cost_usd: row.get(12)?,
                    error_count: row.get(13)?,
                    metadata_json: row.get(14)?,
                })
            },
        )
        .optional()?;

    let Some(session) = session else {
        return Ok(None);
    };

    let cols = if include_bodies {
        LOG_FULL_COLS
    } else {
        LOG_LIGHT_COLS
    };
    let sql = format!(
        "SELECT {cols} FROM request_logs WHERE session_id = ?1 ORDER BY created_at_ms ASC"
    );
    let mut stmt = conn.prepare(&sql)?;
    let mapper = if include_bodies {
        map_request_log
    } else {
        map_request_log_light
    };
    let rows = stmt.query_map(params![session_id], mapper)?;
    let mut turns = Vec::new();
    for r in rows {
        turns.push(r?);
    }

    Ok(Some(SessionDetail { session, turns }))
}

pub fn get_session_detail(conn: &Connection, session_id: &str) -> Result<Option<SessionDetail>, GatewayError> {
    get_session_detail_with_options(conn, session_id, true)
}

/// Re-evaluate stored `request_logs` with the latest Antigravity parser & multi-turn session
/// grouping rules and rebuild `sessions` aggregates atomically.
pub fn regroup_sessions(conn: &mut Connection) -> Result<RegroupSessionsResult, GatewayError> {
    let tx = conn.transaction()?;

    let sessions_before: i64 = tx.query_row("SELECT COUNT(*) FROM sessions", [], |r| r.get(0))?;
    let mut existing_titles: HashMap<String, Option<String>> = HashMap::new();
    {
        let mut stmt = tx.prepare("SELECT session_id, title FROM sessions")?;
        let rows = stmt.query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, Option<String>>(1)?))
        })?;
        for r in rows {
            let (sid, title) = r?;
            existing_titles.insert(sid, title);
        }
    }

    let sql = format!("SELECT {LOG_FULL_COLS} FROM request_logs ORDER BY created_at_ms ASC");
    let logs: Vec<RequestLog> = {
        let mut stmt = tx.prepare(&sql)?;
        let rows = stmt.query_map([], map_request_log)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        out
    };

    let logs_scanned = logs.len();
    let mut logs_updated = 0usize;
    let mut aggregated_sessions: BTreeMap<String, SessionSummary> = BTreeMap::new();

    for mut log in logs {
        let req_json: Option<JsonValue> = log
            .request_body_json
            .as_deref()
            .and_then(|s| serde_json::from_str::<JsonValue>(s).ok());
        let parsed_req = parse_request_payload(&log.endpoint, req_json.as_ref());

        let parsed_resp = log
            .response_body_json
            .as_deref()
            .map(|s| parse_response_payload(s.as_bytes(), log.status_code.clamp(0, 599) as u16))
            .unwrap_or_default();

        let ag_parsed = parse_antigravity_response(
            &log.endpoint,
            &log.provider,
            log.response_body_json.as_deref(),
        );

        let mut header_map = HeaderMap::new();
        if let Ok(hdr_map) = serde_json::from_str::<BTreeMap<String, String>>(&log.request_headers_json) {
            for (k, v) in hdr_map {
                if let (Ok(hn), Ok(hv)) = (
                    HeaderName::from_bytes(k.as_bytes()),
                    HeaderValue::from_str(&v),
                ) {
                    header_map.insert(hn, hv);
                }
            }
        }

        let header_url_session = extract_session_from_headers_and_endpoint(&header_map, &log.endpoint);
        let extracted_body_session = parsed_req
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

        // Preserve non-generated explicit session IDs (e.g., `/s/<session_id>/...` route params).
        let explicit_existing = (!log.session_id.starts_with("sess-")
            && !log.session_id.starts_with("auto-")
            && !log.session_id.starts_with("ctrl-"))
        .then_some(log.session_id.as_str());

        let effective_model = parsed_resp
            .resolved_model
            .as_deref()
            .or(log.resolved_model.as_deref())
            .or(parsed_req.model.as_deref())
            .or(log.requested_model.as_deref());
        let effective_sys = parsed_req
            .system_prompt
            .as_deref()
            .or(log.system_prompt.as_deref());
        let effective_first_user = parsed_req
            .first_user_message
            .as_deref()
            .or(log.last_user_message.as_deref());
        let is_chat_like = parsed_req.is_chat_like || log.last_user_message.is_some();
        let is_ag_proto = parsed_req.is_antigravity_protocol
            || ag_parsed.is_some()
            || log.provider.contains("antigravity")
            || log.provider.contains("gemini");

        let (new_session_id, session_key_source) = if let Some(prev) = explicit_existing {
            if let Some((ref id, ref src)) = extracted_body_session {
                (id.clone(), src.clone())
            } else if let Some((id, src)) = header_url_session.clone() {
                (id, src)
            } else {
                (prev.to_string(), "preserved_explicit".to_string())
            }
        } else {
            resolve_session_id(
                &log.agent_id,
                &log.credential_fingerprint,
                effective_model,
                effective_sys,
                effective_first_user,
                is_chat_like,
                is_ag_proto,
                &log.endpoint,
                &log.http_method,
                None,
                header_url_session
                    .as_ref()
                    .map(|(s, src)| (s.as_str(), src.as_str())),
                extracted_body_session
                    .as_ref()
                    .map(|(s, src)| (s.as_str(), src.as_str())),
                None,
            )
        };

        let mut meta_map: JsonMap<String, JsonValue> = log
            .custom_metadata_json
            .as_deref()
            .and_then(|s| serde_json::from_str::<JsonMap<String, JsonValue>>(s).ok())
            .unwrap_or_default();
        meta_map.insert(
            "session_key_source".to_string(),
            JsonValue::String(session_key_source),
        );
        if let Some(tid) = parsed_req
            .extracted_trace_id
            .as_ref()
            .or(parsed_resp.extracted_trace_id.as_ref())
            .or_else(|| ag_parsed.as_ref().and_then(|a| a.trace_id.as_ref()))
        {
            meta_map.insert(
                "antigravity_trace_id".to_string(),
                JsonValue::String(tid.clone()),
            );
        }
        if let Some(ref ag) = ag_parsed {
            meta_map.insert(
                "antigravity_kind".to_string(),
                JsonValue::String(ag.kind.clone()),
            );
            if ag.thinking_text.is_some() {
                meta_map.insert("has_thinking".to_string(), JsonValue::Bool(true));
            }
        }
        let new_custom_meta_json = if meta_map.is_empty() {
            None
        } else {
            serde_json::to_string(&meta_map).ok()
        };

        let new_requested_model = log.requested_model.clone().or(parsed_req.model.clone());
        let new_resolved_model = log
            .resolved_model
            .clone()
            .or(parsed_resp.resolved_model.clone())
            .or(ag_parsed.as_ref().and_then(|a| a.model_version.clone()));
        let new_assistant_response = parsed_resp
            .assistant_response
            .clone()
            .or_else(|| ag_parsed.as_ref().and_then(|a| a.summary.clone()))
            .or_else(|| log.assistant_response.clone());
        let new_tool_calls = parsed_resp
            .tool_calls_json
            .clone()
            .or_else(|| log.tool_calls_json.clone());
        let new_prompt_tok = log.prompt_tokens.or(parsed_resp.prompt_tokens);
        let new_comp_tok = log.completion_tokens.or(parsed_resp.completion_tokens);
        let new_total_tok = log.total_tokens.or(parsed_resp.total_tokens);
        let new_cached_tok = log.cached_tokens.or(parsed_resp.cached_tokens);
        let new_cached_out_tok = log.cached_output_tokens.or(parsed_resp.cached_output_tokens);
        let new_reasoning_tok = log.reasoning_tokens.or(parsed_resp.reasoning_tokens);
        let new_system_prompt = log.system_prompt.clone().or(parsed_req.system_prompt.clone());
        let new_last_user = log
            .last_user_message
            .clone()
            .or(parsed_req.last_user_message.clone());
        let new_turn_index = if parsed_req.turn_index > log.turn_index {
            parsed_req.turn_index
        } else {
            log.turn_index
        };

        let changed = new_session_id != log.session_id
            || new_requested_model != log.requested_model
            || new_resolved_model != log.resolved_model
            || new_assistant_response != log.assistant_response
            || new_tool_calls != log.tool_calls_json
            || new_prompt_tok != log.prompt_tokens
            || new_comp_tok != log.completion_tokens
            || new_total_tok != log.total_tokens
            || new_cached_tok != log.cached_tokens
            || new_cached_out_tok != log.cached_output_tokens
            || new_reasoning_tok != log.reasoning_tokens
            || new_system_prompt != log.system_prompt
            || new_last_user != log.last_user_message
            || new_turn_index != log.turn_index
            || new_custom_meta_json != log.custom_metadata_json;

        if changed {
            logs_updated += 1;
            tx.execute(
                "UPDATE request_logs SET
                    session_id = ?2,
                    requested_model = ?3,
                    resolved_model = ?4,
                    assistant_response = ?5,
                    tool_calls_json = ?6,
                    prompt_tokens = ?7,
                    completion_tokens = ?8,
                    total_tokens = ?9,
                    cached_tokens = ?10,
                    cached_output_tokens = ?16,
                    reasoning_tokens = ?11,
                    system_prompt = ?12,
                    last_user_message = ?13,
                    turn_index = ?14,
                    custom_metadata_json = ?15
                 WHERE id = ?1",
                params![
                    log.id,
                    new_session_id,
                    new_requested_model,
                    new_resolved_model,
                    new_assistant_response,
                    new_tool_calls,
                    new_prompt_tok,
                    new_comp_tok,
                    new_total_tok,
                    new_cached_tok,
                    new_reasoning_tok,
                    new_system_prompt,
                    new_last_user,
                    new_turn_index,
                    new_custom_meta_json,
                    new_cached_out_tok,
                ],
            )?;
        }

        let old_sid = std::mem::replace(&mut log.session_id, new_session_id.clone());
        log.requested_model = new_requested_model;
        log.resolved_model = new_resolved_model;
        log.assistant_response = new_assistant_response;
        log.prompt_tokens = new_prompt_tok;
        log.completion_tokens = new_comp_tok;
        log.total_tokens = new_total_tok;
        log.last_user_message = new_last_user;
        log.custom_metadata_json = new_custom_meta_json;

        let derived_title = existing_titles
            .get(&new_session_id)
            .and_then(|t| t.clone())
            .or_else(|| existing_titles.get(&old_sid).and_then(|t| t.clone()))
            .or_else(|| {
                log.last_user_message
                    .as_deref()
                    .map(|s| truncate_title(s, 80))
                    .filter(|s| !s.is_empty())
            })
            .or_else(|| {
                if new_session_id.starts_with("ctrl-") {
                    Some(format!("[Control] {} background APIs", log.agent_id))
                } else {
                    None
                }
            });

        let model_opt = log
            .resolved_model
            .clone()
            .or_else(|| log.requested_model.clone());
        let ptok = log.prompt_tokens.unwrap_or(0);
        let ctok = log.completion_tokens.unwrap_or(0);
        let ttok = log.total_tokens.unwrap_or(ptok + ctok);
        let cost = log.estimated_cost_usd.unwrap_or(0.0);
        let err_inc = if log.status == "error" { 1 } else { 0 };

        let entry = aggregated_sessions
            .entry(new_session_id.clone())
            .or_insert_with(|| SessionSummary {
                session_id: new_session_id.clone(),
                title: derived_title.clone(),
                agent_id: log.agent_id.clone(),
                credential_fingerprint: log.credential_fingerprint.clone(),
                credential_hint: log.credential_hint.clone(),
                primary_model: model_opt.clone(),
                started_at: log.created_at.clone(),
                last_seen_at: log.created_at.clone(),
                request_count: 0,
                total_prompt_tokens: 0,
                total_completion_tokens: 0,
                total_cached_tokens: 0,
                total_cached_output_tokens: 0,
                total_tokens: 0,
                total_cost_usd: 0.0,
                error_count: 0,
                metadata_json: log.custom_metadata_json.clone(),
            });

        if entry.title.is_none() && derived_title.is_some() {
            entry.title = derived_title;
        }
        if model_opt.is_some() {
            entry.primary_model = model_opt;
        }
        entry.last_seen_at = log.created_at;
        entry.request_count += 1;
        entry.total_prompt_tokens += ptok;
        entry.total_completion_tokens += ctok;
        entry.total_tokens += ttok;
        entry.total_cost_usd += cost;
        entry.error_count += err_inc;
    }

    tx.execute("DELETE FROM sessions", [])?;
    for s in aggregated_sessions.values() {
        tx.execute(
            "INSERT INTO sessions (
                session_id, title, agent_id, credential_fingerprint, credential_hint,
                primary_model, started_at, last_seen_at, request_count,
                total_prompt_tokens, total_completion_tokens, total_tokens,
                total_cost_usd, error_count, metadata_json
            ) VALUES (
                ?1, ?2, ?3, ?4, ?5,
                ?6, ?7, ?8, ?9,
                ?10, ?11, ?12,
                ?13, ?14, ?15
            )",
            params![
                s.session_id,
                s.title,
                s.agent_id,
                s.credential_fingerprint,
                s.credential_hint,
                s.primary_model,
                s.started_at,
                s.last_seen_at,
                s.request_count,
                s.total_prompt_tokens,
                s.total_completion_tokens,
                s.total_tokens,
                s.total_cost_usd,
                s.error_count,
                s.metadata_json,
            ],
        )?;
    }

    let sessions_after = aggregated_sessions.len();
    tx.commit()?;

    Ok(RegroupSessionsResult {
        logs_scanned,
        logs_updated,
        sessions_before: sessions_before as usize,
        sessions_after,
    })
}

pub fn update_session_title(conn: &Connection, session_id: &str, title: &str) -> Result<bool, GatewayError> {
    let changed = conn.execute(
        "UPDATE sessions SET title = ?2 WHERE session_id = ?1",
        params![session_id, title.trim()],
    )?;
    Ok(changed > 0)
}

pub fn get_trace(conn: &Connection, trace_id: &str) -> Result<Option<TraceView>, GatewayError> {
    let sql = format!(
        "SELECT {LOG_SUMMARY_COLS} FROM request_logs WHERE trace_id = ?1 ORDER BY created_at_ms ASC"
    );
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt.query_map(params![trace_id], map_request_log_summary)?;
    let mut spans = Vec::new();
    let mut total_tokens = 0i64;
    let mut total_cost_usd = 0.0f64;

    for r in rows {
        let item = r?;
        total_tokens += item.total_tokens.unwrap_or(0);
        total_cost_usd += item.estimated_cost_usd.unwrap_or(0.0);
        spans.push(item);
    }

    if spans.is_empty() {
        return Ok(None);
    }

    Ok(Some(TraceView {
        trace_id: trace_id.to_string(),
        span_count: spans.len() as i64,
        total_tokens,
        total_cost_usd,
        spans,
    }))
}

pub fn list_agents(conn: &Connection) -> Result<Vec<AgentRecord>, GatewayError> {
    let mut stmt = conn.prepare(
        "SELECT agent_id, display_name, role, description, auto_discovered, default_tags_json, created_at, last_seen_at
         FROM agents ORDER BY last_seen_at DESC",
    )?;
    let rows = stmt.query_map([], |row| {
        Ok(AgentRecord {
            agent_id: row.get(0)?,
            display_name: row.get(1)?,
            role: row.get(2)?,
            description: row.get(3)?,
            auto_discovered: row.get::<_, i64>(4)? != 0,
            default_tags_json: row.get(5)?,
            created_at: row.get(6)?,
            last_seen_at: row.get(7)?,
        })
    })?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r?);
    }
    Ok(out)
}

pub fn upsert_agent(conn: &Connection, input: &UpsertAgentInput) -> Result<AgentRecord, GatewayError> {
    let now = Utc::now().to_rfc3339();
    let id = input.agent_id.trim();
    if id.is_empty() {
        return Err(GatewayError::BadRequest("agent_id cannot be empty".to_string()));
    }

    conn.execute(
        "INSERT INTO agents (
            agent_id, display_name, role, description, auto_discovered, default_tags_json, created_at, last_seen_at
         ) VALUES (?1, ?2, ?3, ?4, 0, ?5, ?6, ?6)
         ON CONFLICT(agent_id) DO UPDATE SET
            display_name = excluded.display_name,
            role = excluded.role,
            description = excluded.description,
            auto_discovered = 0,
            default_tags_json = excluded.default_tags_json",
        params![
            id,
            input.display_name,
            input.role,
            input.description,
            input.default_tags_json,
            now,
        ],
    )?;

    let record = conn.query_row(
        "SELECT agent_id, display_name, role, description, auto_discovered, default_tags_json, created_at, last_seen_at
         FROM agents WHERE agent_id = ?1",
        params![id],
        |row| {
            Ok(AgentRecord {
                agent_id: row.get(0)?,
                display_name: row.get(1)?,
                role: row.get(2)?,
                description: row.get(3)?,
                auto_discovered: row.get::<_, i64>(4)? != 0,
                default_tags_json: row.get(5)?,
                created_at: row.get(6)?,
                last_seen_at: row.get(7)?,
            })
        },
    )?;

    Ok(record)
}

pub fn delete_agent(conn: &Connection, agent_id: &str) -> Result<bool, GatewayError> {
    let changed = conn.execute("DELETE FROM agents WHERE agent_id = ?1", params![agent_id])?;
    Ok(changed > 0)
}

fn map_provider_route_internal(row: &Row<'_>) -> rusqlite::Result<ProviderRouteInternal> {
    let raw_key: Option<String> = row.get(7)?;
    let has_stored_key = raw_key.as_deref().map(|s| !s.is_empty()).unwrap_or(false);
    let stored_key_hint = raw_key.as_deref().filter(|s| !s.is_empty()).map(mask_key_hint);
    Ok(ProviderRouteInternal {
        route: ProviderRoute {
            id: row.get(0)?,
            name: row.get(1)?,
            model_pattern: row.get(2)?,
            provider_type: row.get(3)?,
            upstream_base_url: row.get(4)?,
            auth_mode: row.get(5)?,
            api_key_env_var: row.get(6)?,
            has_stored_key,
            stored_key_hint,
            input_cost_per_1m: row.get(8)?,
            output_cost_per_1m: row.get(9)?,
            cached_input_cost_per_1m: row.get(14)?,
            cached_output_cost_per_1m: row.get(15)?,
            priority: row.get(10)?,
            enabled: row.get::<_, i64>(11)? != 0,
            created_at: row.get(12)?,
            updated_at: row.get(13)?,
        },
        api_key_value: raw_key,
    })
}

pub fn list_provider_routes_internal(conn: &Connection) -> Result<Vec<ProviderRouteInternal>, GatewayError> {
    let mut stmt = conn.prepare(
        "SELECT id, name, model_pattern, provider_type, upstream_base_url, auth_mode,
                api_key_env_var, api_key_value, input_cost_per_1m, output_cost_per_1m,
                priority, enabled, created_at, updated_at,
                cached_input_cost_per_1m, cached_output_cost_per_1m
         FROM provider_routes
         ORDER BY priority ASC, name ASC",
    )?;
    let rows = stmt.query_map([], map_provider_route_internal)?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r?);
    }
    Ok(out)
}

pub fn list_provider_routes(conn: &Connection) -> Result<Vec<ProviderRoute>, GatewayError> {
    Ok(list_provider_routes_internal(conn)?
        .into_iter()
        .map(|i| i.route)
        .collect())
}

pub fn get_provider_route(conn: &Connection, id: &str) -> Result<Option<ProviderRoute>, GatewayError> {
    let item = conn
        .query_row(
            "SELECT id, name, model_pattern, provider_type, upstream_base_url, auth_mode,
                    api_key_env_var, api_key_value, input_cost_per_1m, output_cost_per_1m,
                    priority, enabled, created_at, updated_at,
                    cached_input_cost_per_1m, cached_output_cost_per_1m
             FROM provider_routes WHERE id = ?1",
            params![id],
            map_provider_route_internal,
        )
        .optional()?;
    Ok(item.map(|i| i.route))
}

pub fn create_provider_route(
    conn: &Connection,
    input: &CreateProviderRouteInput,
) -> Result<ProviderRoute, GatewayError> {
    let id = format!("route-{}", Uuid::new_v4());
    let now = Utc::now().to_rfc3339();
    let stored_key = input
        .api_key_value
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string());

    conn.execute(
        "INSERT INTO provider_routes (
            id, name, model_pattern, provider_type, upstream_base_url, auth_mode,
            api_key_env_var, api_key_value, input_cost_per_1m, output_cost_per_1m,
            cached_input_cost_per_1m, cached_output_cost_per_1m,
            priority, enabled, created_at, updated_at
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?15)",
        params![
            id,
            input.name.trim(),
            input.model_pattern.trim(),
            input.provider_type.trim(),
            input.upstream_base_url.trim().trim_end_matches('/'),
            input.auth_mode.trim(),
            input.api_key_env_var.as_deref().map(str::trim).filter(|s| !s.is_empty()),
            stored_key,
            input.input_cost_per_1m,
            input.output_cost_per_1m,
            input.cached_input_cost_per_1m,
            input.cached_output_cost_per_1m,
            input.priority,
            if input.enabled { 1i64 } else { 0i64 },
            now,
        ],
    )?;

    get_provider_route(conn, &id)?
        .ok_or_else(|| GatewayError::DatabaseError("Failed to read created route".to_string()))
}

pub fn update_provider_route(
    conn: &Connection,
    id: &str,
    input: &UpdateProviderRouteInput,
) -> Result<Option<ProviderRoute>, GatewayError> {
    let existing = conn
        .query_row(
            "SELECT id, name, model_pattern, provider_type, upstream_base_url, auth_mode,
                    api_key_env_var, api_key_value, input_cost_per_1m, output_cost_per_1m,
                    priority, enabled, created_at, updated_at,
                    cached_input_cost_per_1m, cached_output_cost_per_1m
             FROM provider_routes WHERE id = ?1",
            params![id],
            map_provider_route_internal,
        )
        .optional()?;

    let Some(existing) = existing else {
        return Ok(None);
    };

    let name = input
        .name
        .as_deref()
        .map(str::trim)
        .unwrap_or(&existing.route.name)
        .to_string();
    let model_pattern = input
        .model_pattern
        .as_deref()
        .map(str::trim)
        .unwrap_or(&existing.route.model_pattern)
        .to_string();
    let provider_type = input
        .provider_type
        .as_deref()
        .map(str::trim)
        .unwrap_or(&existing.route.provider_type)
        .to_string();
    let upstream_base_url = input
        .upstream_base_url
        .as_deref()
        .map(str::trim)
        .unwrap_or(&existing.route.upstream_base_url)
        .trim_end_matches('/')
        .to_string();
    let auth_mode = input
        .auth_mode
        .as_deref()
        .map(str::trim)
        .unwrap_or(&existing.route.auth_mode)
        .to_string();
    let api_key_env_var = if input.api_key_env_var.is_some() {
        input
            .api_key_env_var
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string())
    } else {
        existing.route.api_key_env_var
    };
    let api_key_value = if input.clear_stored_key == Some(true) {
        None
    } else if let Some(new_val) = input.api_key_value.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(new_val.to_string())
    } else {
        existing.api_key_value
    };
    let input_cost_per_1m = input.input_cost_per_1m.or(existing.route.input_cost_per_1m);
    let output_cost_per_1m = input.output_cost_per_1m.or(existing.route.output_cost_per_1m);
    let cached_input_cost_per_1m = input
        .cached_input_cost_per_1m
        .or(existing.route.cached_input_cost_per_1m);
    let cached_output_cost_per_1m = input
        .cached_output_cost_per_1m
        .or(existing.route.cached_output_cost_per_1m);
    let priority = input.priority.unwrap_or(existing.route.priority);
    let enabled = input.enabled.unwrap_or(existing.route.enabled);
    let now = Utc::now().to_rfc3339();

    conn.execute(
        "UPDATE provider_routes SET
            name = ?2,
            model_pattern = ?3,
            provider_type = ?4,
            upstream_base_url = ?5,
            auth_mode = ?6,
            api_key_env_var = ?7,
            api_key_value = ?8,
            input_cost_per_1m = ?9,
            output_cost_per_1m = ?10,
            cached_input_cost_per_1m = ?14,
            cached_output_cost_per_1m = ?15,
            priority = ?11,
            enabled = ?12,
            updated_at = ?13
         WHERE id = ?1",
        params![
            id,
            name,
            model_pattern,
            provider_type,
            upstream_base_url,
            auth_mode,
            api_key_env_var,
            api_key_value,
            input_cost_per_1m,
            output_cost_per_1m,
            priority,
            if enabled { 1i64 } else { 0i64 },
            now,
            cached_input_cost_per_1m,
            cached_output_cost_per_1m,
        ],
    )?;

    get_provider_route(conn, id)
}

pub fn delete_provider_route(conn: &Connection, id: &str) -> Result<bool, GatewayError> {
    let changed = conn.execute("DELETE FROM provider_routes WHERE id = ?1", params![id])?;
    Ok(changed > 0)
}

pub fn get_settings(conn: &Connection) -> Result<GatewaySettings, GatewayError> {
    let raw: Option<String> = conn
        .query_row(
            "SELECT value_json FROM gateway_settings WHERE key = 'gateway_config'",
            [],
            |row| row.get(0),
        )
        .optional()?;

    match raw {
        Some(json) => Ok(serde_json::from_str(&json).unwrap_or_default()),
        None => Ok(GatewaySettings::default()),
    }
}

pub fn update_settings(conn: &Connection, settings: &GatewaySettings) -> Result<GatewaySettings, GatewayError> {
    let mut normalized = settings.clone();
    normalized.default_upstream_base_url = normalized
        .default_upstream_base_url
        .trim()
        .trim_end_matches('/')
        .to_string();
    normalized.max_body_log_bytes = normalized.max_body_log_bytes.clamp(1024, 4_194_304);
    normalized.log_retention_days = normalized.log_retention_days.max(1);

    let json = serde_json::to_string(&normalized)
        .map_err(|e| GatewayError::InternalError(format!("Failed to serialize settings: {e}")))?;
    let now = Utc::now().to_rfc3339();

    conn.execute(
        "INSERT INTO gateway_settings (key, value_json, updated_at)
         VALUES ('gateway_config', ?1, ?2)
         ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json, updated_at = excluded.updated_at",
        params![json, now],
    )?;

    Ok(normalized)
}

pub fn get_overview_stats(conn: &Connection, hours: i64) -> Result<OverviewStats, GatewayError> {
    let hours = hours.clamp(1, 24 * 365);
    let cutoff_ms = (Utc::now() - Duration::hours(hours)).timestamp_millis();

    let (
        total_requests,
        success_requests,
        error_requests,
        active_sessions,
        active_agents,
        active_credentials,
        total_prompt_tokens,
        total_completion_tokens,
        total_tokens,
        avg_latency_ms,
        avg_ttft_ms,
        total_cost_usd,
    ) = conn.query_row(
        "SELECT
            COUNT(*) as total_requests,
            COALESCE(SUM(CASE WHEN status = 'success' THEN 1 ELSE 0 END), 0),
            COALESCE(SUM(CASE WHEN status = 'error' THEN 1 ELSE 0 END), 0),
            COUNT(DISTINCT session_id),
            COUNT(DISTINCT agent_id),
            COUNT(DISTINCT credential_fingerprint),
            COALESCE(SUM(COALESCE(prompt_tokens, 0)), 0),
            COALESCE(SUM(COALESCE(completion_tokens, 0)), 0),
            COALESCE(SUM(COALESCE(total_tokens, 0)), 0),
            COALESCE(AVG(CAST(latency_ms AS REAL)), 0.0),
            AVG(CAST(ttft_ms AS REAL)),
            COALESCE(SUM(COALESCE(estimated_cost_usd, 0.0)), 0.0)
         FROM request_logs
         WHERE created_at_ms >= ?1",
        params![cutoff_ms],
        |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, i64>(2)?,
                row.get::<_, i64>(3)?,
                row.get::<_, i64>(4)?,
                row.get::<_, i64>(5)?,
                row.get::<_, i64>(6)?,
                row.get::<_, i64>(7)?,
                row.get::<_, i64>(8)?,
                row.get::<_, f64>(9)?,
                row.get::<_, Option<f64>>(10)?,
                row.get::<_, f64>(11)?,
            ))
        },
    )?;

    let error_rate_pct = if total_requests > 0 {
        (error_requests as f64 / total_requests as f64) * 100.0
    } else {
        0.0
    };

    Ok(OverviewStats {
        hours,
        total_requests,
        success_requests,
        error_requests,
        error_rate_pct,
        active_sessions,
        active_agents,
        active_credentials,
        total_prompt_tokens,
        total_completion_tokens,
        total_tokens,
        avg_latency_ms,
        avg_ttft_ms,
        total_cost_usd,
    })
}

pub fn get_timeseries(conn: &Connection, hours: i64) -> Result<Vec<TimeseriesPoint>, GatewayError> {
    let hours = hours.clamp(1, 24 * 30);
    let cutoff_ms = (Utc::now() - Duration::hours(hours)).timestamp_millis();

    let mut stmt = conn.prepare(
        "SELECT
            substr(created_at, 1, 13) || ':00' as bucket,
            COUNT(*) as requests,
            COALESCE(SUM(CASE WHEN status = 'error' THEN 1 ELSE 0 END), 0) as errors,
            COALESCE(SUM(COALESCE(total_tokens, 0)), 0) as tokens,
            COALESCE(AVG(CAST(latency_ms AS REAL)), 0.0) as avg_latency_ms
         FROM request_logs
         WHERE created_at_ms >= ?1
         GROUP BY bucket
         ORDER BY bucket ASC",
    )?;
    let rows = stmt.query_map(params![cutoff_ms], |row| {
        Ok(TimeseriesPoint {
            bucket: row.get(0)?,
            requests: row.get(1)?,
            errors: row.get(2)?,
            tokens: row.get(3)?,
            avg_latency_ms: row.get(4)?,
        })
    })?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r?);
    }
    Ok(out)
}

pub fn get_model_stats(conn: &Connection) -> Result<Vec<ModelStats>, GatewayError> {
    let mut stmt = conn.prepare(
        "SELECT
            COALESCE(resolved_model, requested_model, 'unknown') as model,
            provider,
            COUNT(*) as requests,
            COALESCE(SUM(CASE WHEN status = 'error' THEN 1 ELSE 0 END), 0) as errors,
            COALESCE(SUM(COALESCE(total_tokens, 0)), 0) as total_tokens,
            COALESCE(AVG(CAST(latency_ms AS REAL)), 0.0) as avg_latency_ms,
            COALESCE(SUM(COALESCE(estimated_cost_usd, 0.0)), 0.0) as total_cost_usd
         FROM request_logs
         GROUP BY model, provider
         ORDER BY requests DESC, total_tokens DESC",
    )?;
    let rows = stmt.query_map([], |row| {
        Ok(ModelStats {
            model: row.get(0)?,
            provider: row.get(1)?,
            requests: row.get(2)?,
            errors: row.get(3)?,
            total_tokens: row.get(4)?,
            avg_latency_ms: row.get(5)?,
            total_cost_usd: row.get(6)?,
        })
    })?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r?);
    }
    Ok(out)
}

pub fn get_agent_stats(conn: &Connection) -> Result<Vec<AgentStats>, GatewayError> {
    let agents = list_agents(conn)?;
    let mut agent_meta: BTreeMap<String, AgentRecord> = agents
        .into_iter()
        .map(|a| (a.agent_id.clone(), a))
        .collect();

    let mut stmt = conn.prepare(
        "SELECT
            agent_id,
            COUNT(*) as requests,
            COUNT(DISTINCT session_id) as sessions,
            COALESCE(SUM(CASE WHEN status = 'error' THEN 1 ELSE 0 END), 0) as errors,
            COALESCE(SUM(COALESCE(total_tokens, 0)), 0) as total_tokens,
            COALESCE(AVG(CAST(latency_ms AS REAL)), 0.0) as avg_latency_ms,
            AVG(CAST(ttft_ms AS REAL)) as avg_ttft_ms,
            COALESCE(SUM(COALESCE(estimated_cost_usd, 0.0)), 0.0) as total_cost_usd,
            MAX(created_at) as last_seen_at
         FROM request_logs
         GROUP BY agent_id
         ORDER BY requests DESC",
    )?;

    struct RawAgg {
        agent_id: String,
        requests: i64,
        sessions: i64,
        errors: i64,
        total_tokens: i64,
        avg_latency_ms: f64,
        avg_ttft_ms: Option<f64>,
        total_cost_usd: f64,
        last_seen_at: String,
    }

    let rows = stmt.query_map([], |row| {
        Ok(RawAgg {
            agent_id: row.get(0)?,
            requests: row.get(1)?,
            sessions: row.get(2)?,
            errors: row.get(3)?,
            total_tokens: row.get(4)?,
            avg_latency_ms: row.get(5)?,
            avg_ttft_ms: row.get(6)?,
            total_cost_usd: row.get(7)?,
            last_seen_at: row.get(8)?,
        })
    })?;

    let mut out = Vec::new();
    let mut seen_ids = BTreeSet::new();

    for r in rows {
        let agg = r?;
        seen_ids.insert(agg.agent_id.clone());

        let mut model_stmt = conn.prepare(
            "SELECT DISTINCT COALESCE(resolved_model, requested_model, 'unknown')
             FROM request_logs WHERE agent_id = ?1",
        )?;
        let models_used: Vec<String> = model_stmt
            .query_map(params![agg.agent_id], |row| row.get(0))?
            .filter_map(Result::ok)
            .collect();

        let mut cred_stmt = conn.prepare(
            "SELECT DISTINCT credential_hint FROM request_logs WHERE agent_id = ?1",
        )?;
        let credential_hints: Vec<String> = cred_stmt
            .query_map(params![agg.agent_id], |row| row.get(0))?
            .filter_map(Result::ok)
            .collect();

        let meta = agent_meta.remove(&agg.agent_id);
        out.push(AgentStats {
            agent_id: agg.agent_id,
            display_name: meta.as_ref().and_then(|m| m.display_name.clone()),
            role: meta.as_ref().and_then(|m| m.role.clone()),
            auto_discovered: meta.as_ref().map(|m| m.auto_discovered).unwrap_or(true),
            requests: agg.requests,
            sessions: agg.sessions,
            errors: agg.errors,
            total_tokens: agg.total_tokens,
            avg_latency_ms: agg.avg_latency_ms,
            avg_ttft_ms: agg.avg_ttft_ms,
            total_cost_usd: agg.total_cost_usd,
            models_used,
            credential_hints,
            last_seen_at: agg.last_seen_at,
        });
    }

    // Include manually registered agents with zero calls yet
    for (agent_id, meta) in agent_meta {
        if !seen_ids.contains(&agent_id) {
            out.push(AgentStats {
                agent_id,
                display_name: meta.display_name,
                role: meta.role,
                auto_discovered: meta.auto_discovered,
                requests: 0,
                sessions: 0,
                errors: 0,
                total_tokens: 0,
                avg_latency_ms: 0.0,
                avg_ttft_ms: None,
                total_cost_usd: 0.0,
                models_used: Vec::new(),
                credential_hints: Vec::new(),
                last_seen_at: meta.last_seen_at,
            });
        }
    }

    Ok(out)
}

/// Group all calls by `(credential_fingerprint, credential_hint, auth_mode)` and compute per-agent + per-model breakdown.
pub fn get_credential_attribution_matrix(
    conn: &Connection,
) -> Result<Vec<CredentialAttributionGroup>, GatewayError> {
    struct SliceRow {
        credential_fingerprint: String,
        credential_hint: String,
        auth_mode: String,
        agent_id: String,
        agent_name: Option<String>,
        agent_role: Option<String>,
        model: String,
        resolution_source: String,
        requests: i64,
        errors: i64,
        total_tokens: i64,
        avg_latency_ms: f64,
        total_cost_usd: f64,
        last_seen_at: String,
    }

    let mut stmt = conn.prepare(
        "SELECT
            credential_fingerprint,
            MAX(credential_hint) as credential_hint,
            MAX(auth_mode) as auth_mode,
            agent_id,
            MAX(agent_name) as agent_name,
            MAX(agent_role) as agent_role,
            COALESCE(resolved_model, requested_model, 'unknown') as model,
            MAX(agent_resolution_source) as resolution_source,
            COUNT(*) as requests,
            COALESCE(SUM(CASE WHEN status = 'error' THEN 1 ELSE 0 END), 0) as errors,
            COALESCE(SUM(COALESCE(total_tokens, 0)), 0) as total_tokens,
            COALESCE(AVG(CAST(latency_ms AS REAL)), 0.0) as avg_latency_ms,
            COALESCE(SUM(COALESCE(estimated_cost_usd, 0.0)), 0.0) as total_cost_usd,
            MAX(created_at) as last_seen_at
         FROM request_logs
         GROUP BY credential_fingerprint, agent_id, model
         ORDER BY credential_fingerprint ASC, requests DESC",
    )?;

    let rows = stmt.query_map([], |row| {
        Ok(SliceRow {
            credential_fingerprint: row.get(0)?,
            credential_hint: row.get(1)?,
            auth_mode: row.get(2)?,
            agent_id: row.get(3)?,
            agent_name: row.get(4)?,
            agent_role: row.get(5)?,
            model: row.get(6)?,
            resolution_source: row.get(7)?,
            requests: row.get(8)?,
            errors: row.get(9)?,
            total_tokens: row.get(10)?,
            avg_latency_ms: row.get(11)?,
            total_cost_usd: row.get(12)?,
            last_seen_at: row.get(13)?,
        })
    })?;

    let mut grouped: BTreeMap<String, Vec<SliceRow>> = BTreeMap::new();
    for r in rows {
        let item = r?;
        grouped
            .entry(item.credential_fingerprint.clone())
            .or_default()
            .push(item);
    }

    let mut groups = Vec::new();
    for (fp, slices) in grouped {
        let total_requests: i64 = slices.iter().map(|s| s.requests).sum();
        let total_tokens: i64 = slices.iter().map(|s| s.total_tokens).sum();
        let total_cost_usd: f64 = slices.iter().map(|s| s.total_cost_usd).sum();
        let distinct_agents = slices
            .iter()
            .map(|s| s.agent_id.as_str())
            .collect::<BTreeSet<_>>()
            .len() as i64;
        let distinct_models = slices
            .iter()
            .map(|s| s.model.as_str())
            .collect::<BTreeSet<_>>()
            .len() as i64;
        let credential_hint = slices
            .first()
            .map(|s| s.credential_hint.clone())
            .unwrap_or_else(|| "none".to_string());
        let auth_mode = slices
            .first()
            .map(|s| s.auth_mode.clone())
            .unwrap_or_else(|| "passthrough".to_string());

        let agents = slices
            .into_iter()
            .map(|s| {
                let request_share_pct = if total_requests > 0 {
                    (s.requests as f64 / total_requests as f64) * 100.0
                } else {
                    0.0
                };
                let token_share_pct = if total_tokens > 0 {
                    (s.total_tokens as f64 / total_tokens as f64) * 100.0
                } else {
                    0.0
                };
                CredentialAgentSlice {
                    agent_id: s.agent_id,
                    agent_name: s.agent_name,
                    agent_role: s.agent_role,
                    model: s.model,
                    resolution_source: s.resolution_source,
                    requests: s.requests,
                    errors: s.errors,
                    total_tokens: s.total_tokens,
                    avg_latency_ms: s.avg_latency_ms,
                    total_cost_usd: s.total_cost_usd,
                    request_share_pct,
                    token_share_pct,
                    last_seen_at: s.last_seen_at,
                }
            })
            .collect();

        groups.push(CredentialAttributionGroup {
            credential_fingerprint: fp,
            credential_hint,
            auth_mode,
            total_requests,
            total_tokens,
            total_cost_usd,
            distinct_agents,
            distinct_models,
            agents,
        });
    }

    groups.sort_by(|a, b| b.total_requests.cmp(&a.total_requests));
    Ok(groups)
}

// ---------------------------------------------------------------------------
// Local TUN Config & Routing Policy Queries
// ---------------------------------------------------------------------------

pub fn get_tun_config(conn: &Connection) -> Result<TunConfig, GatewayError> {
    let raw: Option<String> = conn
        .query_row(
            "SELECT value_json FROM gateway_settings WHERE key = 'tun_config'",
            [],
            |row| row.get(0),
        )
        .optional()?;

    match raw {
        Some(json) => Ok(serde_json::from_str(&json).unwrap_or_default()),
        None => Ok(TunConfig::default()),
    }
}

pub fn update_tun_config(conn: &Connection, cfg: &TunConfig) -> Result<TunConfig, GatewayError> {
    let mut normalized = cfg.clone();
    normalized.interface_name = normalized.interface_name.trim().to_string();
    if normalized.interface_name.is_empty() {
        normalized.interface_name = "llm-gw-tun".to_string();
    }
    normalized.mode = match normalized.mode.trim().to_ascii_lowercase().as_str() {
        "system" => "system".to_string(),
        _ => "sandbox".to_string(),
    };
    normalized.route_strategy = match normalized.route_strategy.trim().to_ascii_lowercase().as_str() {
        "metric_only" => "metric_only".to_string(),
        "targeted_cidrs" => "targeted_cidrs".to_string(),
        _ => "split_prefix_override".to_string(),
    };
    normalized.sing_box_compat.next_hop_mode = match normalized
        .sing_box_compat
        .next_hop_mode
        .trim()
        .to_ascii_lowercase()
        .as_str()
    {
        "proxy_chain" => "proxy_chain".to_string(),
        "interface_bind" => "interface_bind".to_string(),
        "physical_nic" => "physical_nic".to_string(),
        _ => "auto".to_string(),
    };
    normalized.mtu = normalized.mtu.clamp(576, 9000);
    normalized.interface_metric = normalized.interface_metric.clamp(1, 9999);
    normalized.tun_prefix_len = normalized.tun_prefix_len.clamp(8, 30);
    normalized.mitm.pinning_bypass_ttl_secs = normalized.mitm.pinning_bypass_ttl_secs.clamp(60, 86400);

    let json = serde_json::to_string(&normalized)
        .map_err(|e| GatewayError::InternalError(format!("Failed to serialize tun_config: {e}")))?;
    let now = Utc::now().to_rfc3339();

    conn.execute(
        "INSERT INTO gateway_settings (key, value_json, updated_at)
         VALUES ('tun_config', ?1, ?2)
         ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json, updated_at = excluded.updated_at",
        params![json, now],
    )?;

    Ok(normalized)
}

fn map_tun_routing_rule(row: &rusqlite::Row<'_>) -> rusqlite::Result<TunRoutingRule> {
    Ok(TunRoutingRule {
        id: row.get(0)?,
        name: row.get(1)?,
        priority: row.get(2)?,
        enabled: row.get::<_, i64>(3)? != 0,
        action: row.get(4)?,
        capture_mode: row.get(5)?,
        agent_id: row.get(6)?,
        process_patterns: row.get(7)?,
        domain_patterns: row.get(8)?,
        cidr_patterns: row.get(9)?,
        port_patterns: row.get(10)?,
        protocol: row.get(11)?,
        description: row.get(12)?,
        is_builtin: row.get::<_, i64>(13)? != 0,
        created_at: row.get(14)?,
        updated_at: row.get(15)?,
    })
}

pub fn list_tun_routing_rules(conn: &Connection) -> Result<Vec<TunRoutingRule>, GatewayError> {
    let mut stmt = conn.prepare(
        "SELECT id, name, priority, enabled, action, capture_mode, agent_id,
                process_patterns, domain_patterns, cidr_patterns, port_patterns,
                protocol, description, is_builtin, created_at, updated_at
         FROM tun_routing_rules
         ORDER BY priority ASC, name ASC",
    )?;
    let rows = stmt.query_map([], map_tun_routing_rule)?;
    let mut items = Vec::new();
    for r in rows {
        items.push(r?);
    }
    Ok(items)
}

pub fn get_tun_routing_rule(conn: &Connection, id: &str) -> Result<Option<TunRoutingRule>, GatewayError> {
    conn.query_row(
        "SELECT id, name, priority, enabled, action, capture_mode, agent_id,
                process_patterns, domain_patterns, cidr_patterns, port_patterns,
                protocol, description, is_builtin, created_at, updated_at
         FROM tun_routing_rules WHERE id = ?1",
        params![id],
        map_tun_routing_rule,
    )
    .optional()
    .map_err(GatewayError::from)
}

fn validate_tun_action(action: &str) -> Result<String, GatewayError> {
    match action.trim().to_ascii_lowercase().as_str() {
        "capture" => Ok("capture".to_string()),
        "direct_next_hop" => Ok("direct_next_hop".to_string()),
        "bypass_physical" => Ok("bypass_physical".to_string()),
        "block" => Ok("block".to_string()),
        other => Err(GatewayError::BadRequest(format!(
            "Invalid TUN action '{other}'. Expected: capture, direct_next_hop, bypass_physical, or block"
        ))),
    }
}

fn validate_capture_mode(mode: &str, action: &str) -> String {
    if action != "capture" {
        return "l4_passthrough".to_string();
    }
    match mode.trim().to_ascii_lowercase().as_str() {
        "base_url_first_tun_fallback" => "base_url_first_tun_fallback".to_string(),
        "l4_passthrough" => "l4_passthrough".to_string(),
        _ => "tun_mitm".to_string(),
    }
}

pub fn create_tun_routing_rule(
    conn: &Connection,
    input: &CreateTunRoutingRuleInput,
) -> Result<TunRoutingRule, GatewayError> {
    let name = input.name.trim();
    if name.is_empty() {
        return Err(GatewayError::BadRequest("TUN rule name cannot be empty".to_string()));
    }
    let action = validate_tun_action(&input.action)?;
    let capture_mode = validate_capture_mode(&input.capture_mode, &action);
    let protocol = match input.protocol.trim().to_ascii_lowercase().as_str() {
        "tcp" => "tcp",
        "udp" => "udp",
        _ => "any",
    };

    let id = format!("tun-rule-{}", Uuid::new_v4());
    let now = Utc::now().to_rfc3339();
    let agent_id = input
        .agent_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    conn.execute(
        "INSERT INTO tun_routing_rules (
            id, name, priority, enabled, action, capture_mode, agent_id,
            process_patterns, domain_patterns, cidr_patterns, port_patterns,
            protocol, description, is_builtin, created_at, updated_at
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, 0, ?14, ?14)",
        params![
            id,
            name,
            input.priority,
            if input.enabled { 1i64 } else { 0i64 },
            action,
            capture_mode,
            agent_id,
            input.process_patterns.trim(),
            input.domain_patterns.trim(),
            input.cidr_patterns.trim(),
            input.port_patterns.trim(),
            protocol,
            input.description.as_deref().map(str::trim).filter(|s| !s.is_empty()),
            now,
        ],
    )?;

    get_tun_routing_rule(conn, &id)?
        .ok_or_else(|| GatewayError::DatabaseError("Failed to read created TUN rule".to_string()))
}

pub fn update_tun_routing_rule(
    conn: &Connection,
    id: &str,
    input: &UpdateTunRoutingRuleInput,
) -> Result<Option<TunRoutingRule>, GatewayError> {
    let Some(existing) = get_tun_routing_rule(conn, id)? else {
        return Ok(None);
    };

    let name = input
        .name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&existing.name)
        .to_string();
    let priority = input.priority.unwrap_or(existing.priority);
    let enabled = input.enabled.unwrap_or(existing.enabled);
    let action = match input.action.as_deref() {
        Some(a) => validate_tun_action(a)?,
        None => existing.action.clone(),
    };
    let capture_mode = match input.capture_mode.as_deref() {
        Some(m) => validate_capture_mode(m, &action),
        None => validate_capture_mode(&existing.capture_mode, &action),
    };
    let agent_id = if input.agent_id.is_some() {
        input
            .agent_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    } else {
        existing.agent_id
    };
    let process_patterns = input
        .process_patterns
        .as_deref()
        .map(str::trim)
        .unwrap_or(&existing.process_patterns)
        .to_string();
    let domain_patterns = input
        .domain_patterns
        .as_deref()
        .map(str::trim)
        .unwrap_or(&existing.domain_patterns)
        .to_string();
    let cidr_patterns = input
        .cidr_patterns
        .as_deref()
        .map(str::trim)
        .unwrap_or(&existing.cidr_patterns)
        .to_string();
    let port_patterns = input
        .port_patterns
        .as_deref()
        .map(str::trim)
        .unwrap_or(&existing.port_patterns)
        .to_string();
    let protocol = input
        .protocol
        .as_deref()
        .map(|p| match p.trim().to_ascii_lowercase().as_str() {
            "tcp" => "tcp".to_string(),
            "udp" => "udp".to_string(),
            _ => "any".to_string(),
        })
        .unwrap_or(existing.protocol);
    let description = if input.description.is_some() {
        input
            .description
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    } else {
        existing.description
    };
    let now = Utc::now().to_rfc3339();

    conn.execute(
        "UPDATE tun_routing_rules SET
            name = ?2,
            priority = ?3,
            enabled = ?4,
            action = ?5,
            capture_mode = ?6,
            agent_id = ?7,
            process_patterns = ?8,
            domain_patterns = ?9,
            cidr_patterns = ?10,
            port_patterns = ?11,
            protocol = ?12,
            description = ?13,
            updated_at = ?14
         WHERE id = ?1",
        params![
            id,
            name,
            priority,
            if enabled { 1i64 } else { 0i64 },
            action,
            capture_mode,
            agent_id,
            process_patterns,
            domain_patterns,
            cidr_patterns,
            port_patterns,
            protocol,
            description,
            now,
        ],
    )?;

    get_tun_routing_rule(conn, id)
}

pub fn delete_tun_routing_rule(conn: &Connection, id: &str) -> Result<bool, GatewayError> {
    let changed = conn.execute("DELETE FROM tun_routing_rules WHERE id = ?1", params![id])?;
    Ok(changed > 0)
}

pub fn reset_default_tun_routing_rules(conn: &Connection) -> Result<Vec<TunRoutingRule>, GatewayError> {
    conn.execute("DELETE FROM tun_routing_rules", [])?;
    crate::db::seed_default_tun_rules(conn)
        .map_err(|e| GatewayError::DatabaseError(format!("Failed to seed default TUN rules: {e}")))?;
    list_tun_routing_rules(conn)
}

// ---------------------------------------------------------------------------
// Dynamic Model Pricing Updates
// ---------------------------------------------------------------------------

pub fn update_provider_route_pricing(
    conn: &Connection,
    route_id: &str,
    item: &UpdateModelPricingItem,
) -> Result<Option<ProviderRoute>, GatewayError> {
    let input = UpdateProviderRouteInput {
        name: None,
        model_pattern: None,
        provider_type: None,
        upstream_base_url: None,
        auth_mode: None,
        api_key_env_var: None,
        api_key_value: None,
        clear_stored_key: None,
        input_cost_per_1m: item.input_cost_per_1m,
        output_cost_per_1m: item.output_cost_per_1m,
        cached_input_cost_per_1m: item.cached_input_cost_per_1m,
        cached_output_cost_per_1m: item.cached_output_cost_per_1m,
        priority: None,
        enabled: None,
    };
    update_provider_route(conn, route_id, &input)
}

pub fn batch_update_provider_pricing(
    conn: &mut Connection,
    items: &[UpdateModelPricingItem],
) -> Result<BatchUpdatePricingResult, GatewayError> {
    let existing = list_provider_routes(conn)?;
    let mut updated_count = 0usize;
    let mut unmatched = Vec::new();

    for item in items {
        let matched = if let Some(ref id) = item.id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            existing.iter().find(|r| r.id == *id)
        } else if let Some(ref name) = item.name.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            existing.iter().find(|r| r.name.eq_ignore_ascii_case(name))
        } else if let Some(ref pat) = item.model_pattern.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            existing.iter().find(|r| r.model_pattern.eq_ignore_ascii_case(pat))
        } else {
            None
        };

        if let Some(route) = matched {
            if update_provider_route_pricing(conn, &route.id, item)?.is_some() {
                updated_count += 1;
            }
        } else {
            let label = item
                .id
                .clone()
                .or_else(|| item.name.clone())
                .or_else(|| item.model_pattern.clone())
                .unwrap_or_else(|| "unknown".to_string());
            unmatched.push(label);
        }
    }

    let routes = list_provider_routes(conn)?;
    Ok(BatchUpdatePricingResult {
        updated_count,
        unmatched,
        routes,
    })
}

// ---------------------------------------------------------------------------
// Reusable Agent Skills CRUD & Mounting
// ---------------------------------------------------------------------------

fn map_skill_row(row: &Row<'_>) -> rusqlite::Result<SkillRecord> {
    let tags_raw: Option<String> = row.get(5)?;
    let mounted_raw: String = row.get(6)?;
    let tags: Vec<String> = tags_raw
        .as_deref()
        .and_then(|s| serde_json::from_str::<Vec<String>>(s).ok())
        .unwrap_or_default();
    let mounted_agents: Vec<String> = serde_json::from_str::<Vec<String>>(&mounted_raw)
        .unwrap_or_else(|_| vec!["*".to_string()]);

    Ok(SkillRecord {
        id: row.get(0)?,
        name: row.get(1)?,
        description: row.get(2)?,
        content: row.get(3)?,
        version: row.get(4)?,
        tags,
        mounted_agents,
        enabled: row.get::<_, i64>(7)? != 0,
        inject_into_proxy: row.get::<_, i64>(8)? != 0,
        created_at: row.get(9)?,
        updated_at: row.get(10)?,
    })
}

fn normalize_mounted_agents(list: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for item in list {
        let t = item.trim();
        if !t.is_empty() && !out.iter().any(|x| x == t) {
            out.push(t.to_string());
        }
    }
    out
}

pub fn list_skills(
    conn: &Connection,
    agent_id_filter: Option<&str>,
    enabled_only: bool,
) -> Result<Vec<SkillRecord>, GatewayError> {
    let mut stmt = conn.prepare(
        "SELECT id, name, description, content, version, tags_json, mounted_agents_json,
                enabled, inject_into_proxy, created_at, updated_at
         FROM skills
         ORDER BY updated_at DESC, name ASC",
    )?;
    let rows = stmt.query_map([], map_skill_row)?;
    let mut out = Vec::new();
    let agent_filter = agent_id_filter.map(str::trim).filter(|s| !s.is_empty());

    for r in rows {
        let skill = r?;
        if enabled_only && !skill.enabled {
            continue;
        }
        if let Some(aid) = agent_filter {
            let matches = skill.mounted_agents.iter().any(|m| m == "*" || m == aid);
            if !matches {
                continue;
            }
        }
        out.push(skill);
    }
    Ok(out)
}

pub fn list_mounted_skills_for_agent(
    conn: &Connection,
    agent_id: &str,
) -> Result<Vec<SkillRecord>, GatewayError> {
    let all = list_skills(conn, Some(agent_id), true)?;
    Ok(all.into_iter().filter(|s| s.inject_into_proxy).collect())
}

pub fn get_skill(conn: &Connection, id_or_name: &str) -> Result<Option<SkillRecord>, GatewayError> {
    let item = conn
        .query_row(
            "SELECT id, name, description, content, version, tags_json, mounted_agents_json,
                    enabled, inject_into_proxy, created_at, updated_at
             FROM skills
             WHERE id = ?1 OR LOWER(name) = LOWER(?1)
             LIMIT 1",
            params![id_or_name.trim()],
            map_skill_row,
        )
        .optional()?;
    Ok(item)
}

pub fn upsert_skill(
    conn: &Connection,
    input: &CreateOrUpdateSkillInput,
) -> Result<SkillRecord, GatewayError> {
    let name = input.name.trim();
    if name.is_empty() {
        return Err(GatewayError::BadRequest("Skill name cannot be empty".to_string()));
    }
    if input.content.trim().is_empty() {
        return Err(GatewayError::BadRequest("Skill content cannot be empty".to_string()));
    }

    let now = Utc::now().to_rfc3339();
    if let Some(existing) = get_skill(conn, name)? {
        let version = input
            .version
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&existing.version)
            .to_string();
        let description = input
            .description
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or(existing.description);
        let tags = input.tags.clone().unwrap_or(existing.tags);
        let mounted = input
            .mounted_agents
            .as_deref()
            .map(normalize_mounted_agents)
            .unwrap_or(existing.mounted_agents);
        let enabled = input.enabled.unwrap_or(existing.enabled);
        let inject = input.inject_into_proxy.unwrap_or(existing.inject_into_proxy);

        conn.execute(
            "UPDATE skills SET
                name = ?2,
                description = ?3,
                content = ?4,
                version = ?5,
                tags_json = ?6,
                mounted_agents_json = ?7,
                enabled = ?8,
                inject_into_proxy = ?9,
                updated_at = ?10
             WHERE id = ?1",
            params![
                existing.id,
                name,
                description,
                input.content,
                version,
                serde_json::to_string(&tags).ok(),
                serde_json::to_string(&mounted).unwrap_or_else(|_| "[\"*\"]".to_string()),
                if enabled { 1i64 } else { 0i64 },
                if inject { 1i64 } else { 0i64 },
                now,
            ],
        )?;
        return get_skill(conn, &existing.id)?
            .ok_or_else(|| GatewayError::DatabaseError("Failed to read updated skill".to_string()));
    }

    let id = format!("skill-{}", &Uuid::new_v4().to_string()[..12]);
    let version = input
        .version
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("1.0.0")
        .to_string();
    let description = input
        .description
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let tags = input.tags.clone().unwrap_or_default();
    let mounted = input
        .mounted_agents
        .as_deref()
        .map(normalize_mounted_agents)
        .unwrap_or_else(|| vec!["*".to_string()]);
    let enabled = input.enabled.unwrap_or(true);
    let inject = input.inject_into_proxy.unwrap_or(true);

    conn.execute(
        "INSERT INTO skills (
            id, name, description, content, version, tags_json, mounted_agents_json,
            enabled, inject_into_proxy, created_at, updated_at
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?10)",
        params![
            id,
            name,
            description,
            input.content,
            version,
            serde_json::to_string(&tags).ok(),
            serde_json::to_string(&mounted).unwrap_or_else(|_| "[\"*\"]".to_string()),
            if enabled { 1i64 } else { 0i64 },
            if inject { 1i64 } else { 0i64 },
            now,
        ],
    )?;

    get_skill(conn, &id)?
        .ok_or_else(|| GatewayError::DatabaseError("Failed to read created skill".to_string()))
}

pub fn update_skill_by_id(
    conn: &Connection,
    id: &str,
    input: &CreateOrUpdateSkillInput,
) -> Result<Option<SkillRecord>, GatewayError> {
    let Some(existing) = get_skill(conn, id)? else {
        return Ok(None);
    };
    let name = if input.name.trim().is_empty() {
        existing.name
    } else {
        input.name.trim().to_string()
    };
    let content = if input.content.trim().is_empty() {
        existing.content
    } else {
        input.content.clone()
    };
    let version = input
        .version
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&existing.version)
        .to_string();
    let description = input
        .description
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or(existing.description);
    let tags = input.tags.clone().unwrap_or(existing.tags);
    let mounted = input
        .mounted_agents
        .as_deref()
        .map(normalize_mounted_agents)
        .unwrap_or(existing.mounted_agents);
    let enabled = input.enabled.unwrap_or(existing.enabled);
    let inject = input.inject_into_proxy.unwrap_or(existing.inject_into_proxy);
    let now = Utc::now().to_rfc3339();

    conn.execute(
        "UPDATE skills SET
            name = ?2,
            description = ?3,
            content = ?4,
            version = ?5,
            tags_json = ?6,
            mounted_agents_json = ?7,
            enabled = ?8,
            inject_into_proxy = ?9,
            updated_at = ?10
         WHERE id = ?1",
        params![
            existing.id,
            name,
            description,
            content,
            version,
            serde_json::to_string(&tags).ok(),
            serde_json::to_string(&mounted).unwrap_or_else(|_| "[\"*\"]".to_string()),
            if enabled { 1i64 } else { 0i64 },
            if inject { 1i64 } else { 0i64 },
            now,
        ],
    )?;
    get_skill(conn, &existing.id)
}

pub fn mount_skill(
    conn: &Connection,
    id: &str,
    input: &MountSkillInput,
) -> Result<Option<SkillRecord>, GatewayError> {
    let Some(existing) = get_skill(conn, id)? else {
        return Ok(None);
    };
    let incoming = normalize_mounted_agents(&input.agent_ids);
    let mode = input
        .mode
        .as_deref()
        .unwrap_or("replace")
        .trim()
        .to_ascii_lowercase();

    let next_mounted = match mode.as_str() {
        "add" => {
            let mut merged = existing.mounted_agents.clone();
            for aid in incoming {
                if !merged.iter().any(|x| x == &aid) {
                    merged.push(aid);
                }
            }
            merged
        }
        "remove" => existing
            .mounted_agents
            .into_iter()
            .filter(|x| !incoming.iter().any(|r| r == x))
            .collect(),
        _ => incoming,
    };

    let now = Utc::now().to_rfc3339();
    conn.execute(
        "UPDATE skills SET mounted_agents_json = ?2, updated_at = ?3 WHERE id = ?1",
        params![
            existing.id,
            serde_json::to_string(&next_mounted).unwrap_or_else(|_| "[]".to_string()),
            now,
        ],
    )?;
    get_skill(conn, &existing.id)
}

pub fn delete_skill(conn: &Connection, id: &str) -> Result<bool, GatewayError> {
    let changed = conn.execute(
        "DELETE FROM skills WHERE id = ?1 OR LOWER(name) = LOWER(?1)",
        params![id.trim()],
    )?;
    Ok(changed > 0)
}

// ---------------------------------------------------------------------------
// Granular Provider x Model Pricing CRUD
// ---------------------------------------------------------------------------

fn map_model_pricing_row(row: &Row<'_>) -> rusqlite::Result<ModelPricingRecord> {
    Ok(ModelPricingRecord {
        id: row.get(0)?,
        provider: row.get(1)?,
        model_pattern: row.get(2)?,
        input_cost_per_1m: row.get(3)?,
        output_cost_per_1m: row.get(4)?,
        cached_input_cost_per_1m: row.get(5)?,
        cached_output_cost_per_1m: row.get(6)?,
        priority: row.get(7)?,
        enabled: row.get::<_, i64>(8)? != 0,
        notes: row.get(9)?,
        created_at: row.get(10)?,
        updated_at: row.get(11)?,
    })
}

pub fn list_model_pricing(
    conn: &Connection,
    provider_filter: Option<&str>,
    q: Option<&str>,
) -> Result<Vec<ModelPricingRecord>, GatewayError> {
    let mut clauses = Vec::new();
    let mut values: Vec<Value> = Vec::new();

    if let Some(prov) = provider_filter.map(str::trim).filter(|s| !s.is_empty()) {
        let norm = if prov == "*" {
            "*".to_string()
        } else {
            crate::routing::normalize_provider_key(prov)
        };
        clauses.push("(LOWER(provider) = LOWER(?) OR LOWER(provider) = LOWER(?))".to_string());
        values.push(Value::Text(prov.to_string()));
        values.push(Value::Text(norm));
    }

    if let Some(kw) = q.map(str::trim).filter(|s| !s.is_empty()) {
        let like = format!("%{kw}%");
        clauses.push("(provider LIKE ? OR model_pattern LIKE ? OR COALESCE(notes, '') LIKE ?)".to_string());
        values.push(Value::Text(like.clone()));
        values.push(Value::Text(like.clone()));
        values.push(Value::Text(like));
    }

    let where_sql = if clauses.is_empty() {
        String::new()
    } else {
        format!(" WHERE {}", clauses.join(" AND "))
    };
    let sql = format!(
        "SELECT id, provider, model_pattern,
                input_cost_per_1m, output_cost_per_1m,
                cached_input_cost_per_1m, cached_output_cost_per_1m,
                priority, enabled, notes, created_at, updated_at
         FROM model_pricing{where_sql}
         ORDER BY provider ASC, priority ASC, model_pattern ASC"
    );
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt.query_map(params_from_iter(values.iter()), map_model_pricing_row)?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r?);
    }
    Ok(out)
}

fn canonicalize_pricing_provider(raw: &str) -> Result<String, GatewayError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(GatewayError::BadRequest("provider cannot be empty".to_string()));
    }
    if trimmed == "*" {
        return Ok("*".to_string());
    }
    Ok(crate::routing::normalize_provider_key(trimmed))
}

pub fn upsert_model_pricing(
    conn: &Connection,
    input: &UpsertModelPricingInput,
) -> Result<ModelPricingRecord, GatewayError> {
    let provider = canonicalize_pricing_provider(&input.provider)?;
    let model_pattern = input.model_pattern.trim().to_string();
    if model_pattern.is_empty() {
        return Err(GatewayError::BadRequest("model_pattern cannot be empty".to_string()));
    }
    let priority = input.priority.unwrap_or(50);
    let enabled = input.enabled.unwrap_or(true);
    let notes = input
        .notes
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let now = Utc::now().to_rfc3339();
    let new_id = format!("mp-{}", &Uuid::new_v4().to_string()[..12]);

    conn.execute(
        "INSERT INTO model_pricing (
            id, provider, model_pattern,
            input_cost_per_1m, output_cost_per_1m,
            cached_input_cost_per_1m, cached_output_cost_per_1m,
            priority, enabled, notes, created_at, updated_at
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?11)
         ON CONFLICT(provider, model_pattern) DO UPDATE SET
            input_cost_per_1m = excluded.input_cost_per_1m,
            output_cost_per_1m = excluded.output_cost_per_1m,
            cached_input_cost_per_1m = COALESCE(excluded.cached_input_cost_per_1m, model_pricing.cached_input_cost_per_1m),
            cached_output_cost_per_1m = COALESCE(excluded.cached_output_cost_per_1m, model_pricing.cached_output_cost_per_1m),
            priority = excluded.priority,
            enabled = excluded.enabled,
            notes = COALESCE(excluded.notes, model_pricing.notes),
            updated_at = excluded.updated_at",
        params![
            new_id,
            provider,
            model_pattern,
            input.input_cost_per_1m,
            input.output_cost_per_1m,
            input.cached_input_cost_per_1m,
            input.cached_output_cost_per_1m,
            priority,
            if enabled { 1i64 } else { 0i64 },
            notes,
            now
        ],
    )?;

    let rec = conn.query_row(
        "SELECT id, provider, model_pattern,
                input_cost_per_1m, output_cost_per_1m,
                cached_input_cost_per_1m, cached_output_cost_per_1m,
                priority, enabled, notes, created_at, updated_at
         FROM model_pricing
         WHERE provider = ?1 AND model_pattern = ?2",
        params![provider, model_pattern],
        map_model_pricing_row,
    )?;
    Ok(rec)
}

pub fn batch_upsert_model_pricing(
    conn: &Connection,
    items: &[UpsertModelPricingInput],
) -> Result<BatchUpsertModelPricingResult, GatewayError> {
    let mut saved = Vec::with_capacity(items.len());
    for item in items {
        saved.push(upsert_model_pricing(conn, item)?);
    }
    Ok(BatchUpsertModelPricingResult {
        upserted_count: saved.len(),
        items: saved,
    })
}

pub fn update_model_pricing_by_id(
    conn: &Connection,
    id: &str,
    input: &UpsertModelPricingInput,
) -> Result<Option<ModelPricingRecord>, GatewayError> {
    let exists: Option<String> = conn
        .query_row(
            "SELECT id FROM model_pricing WHERE id = ?1",
            params![id.trim()],
            |r| r.get(0),
        )
        .optional()?;
    if exists.is_none() {
        return Ok(None);
    }

    let provider = canonicalize_pricing_provider(&input.provider)?;
    let model_pattern = input.model_pattern.trim().to_string();
    if model_pattern.is_empty() {
        return Err(GatewayError::BadRequest("model_pattern cannot be empty".to_string()));
    }
    let priority = input.priority.unwrap_or(50);
    let enabled = input.enabled.unwrap_or(true);
    let notes = input
        .notes
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let now = Utc::now().to_rfc3339();

    conn.execute(
        "UPDATE model_pricing SET
            provider = ?2,
            model_pattern = ?3,
            input_cost_per_1m = ?4,
            output_cost_per_1m = ?5,
            cached_input_cost_per_1m = ?6,
            cached_output_cost_per_1m = ?7,
            priority = ?8,
            enabled = ?9,
            notes = ?10,
            updated_at = ?11
         WHERE id = ?1",
        params![
            id.trim(),
            provider,
            model_pattern,
            input.input_cost_per_1m,
            input.output_cost_per_1m,
            input.cached_input_cost_per_1m,
            input.cached_output_cost_per_1m,
            priority,
            if enabled { 1i64 } else { 0i64 },
            notes,
            now
        ],
    )?;

    let rec = conn.query_row(
        "SELECT id, provider, model_pattern,
                input_cost_per_1m, output_cost_per_1m,
                cached_input_cost_per_1m, cached_output_cost_per_1m,
                priority, enabled, notes, created_at, updated_at
         FROM model_pricing WHERE id = ?1",
        params![id.trim()],
        map_model_pricing_row,
    )?;
    Ok(Some(rec))
}

pub fn delete_model_pricing(conn: &Connection, id: &str) -> Result<bool, GatewayError> {
    let changed = conn.execute("DELETE FROM model_pricing WHERE id = ?1", params![id.trim()])?;
    Ok(changed > 0)
}

pub fn reset_default_model_pricing(conn: &Connection) -> Result<Vec<ModelPricingRecord>, GatewayError> {
    conn.execute("DELETE FROM model_pricing", [])?;
    crate::db::seed_default_model_pricing(conn)
        .map_err(|e| GatewayError::DatabaseError(format!("Failed to seed model pricing: {e}")))?;
    list_model_pricing(conn, None, None)
}

/// Recompute `estimated_cost_usd` across `request_logs` (or a single `session_id`)
/// using the current granular `model_pricing` table (including cached input/output rates)
/// and atomically refresh `sessions.total_cost_usd` and session aggregates.
pub fn recalculate_costs(
    conn: &mut Connection,
    session_id: Option<&str>,
) -> Result<RecalculateCostsResult, GatewayError> {
    let model_pricing = list_model_pricing(conn, None, None)?;
    let routes = list_provider_routes_internal(conn)?;
    let scoped_session = session_id
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let tx = conn.transaction()?;

    struct LogRow {
        id: String,
        session_id: String,
        provider: String,
        requested_model: Option<String>,
        resolved_model: Option<String>,
        prompt_tokens: Option<i64>,
        completion_tokens: Option<i64>,
        cached_tokens: Option<i64>,
        cached_output_tokens: Option<i64>,
        custom_metadata_json: Option<String>,
    }

    let rows: Vec<LogRow> = {
        let (sql, param_vec): (String, Vec<Value>) = if let Some(ref sid) = scoped_session {
            (
                "SELECT id, session_id, provider, requested_model, resolved_model,
                        prompt_tokens, completion_tokens, cached_tokens, cached_output_tokens,
                        custom_metadata_json
                 FROM request_logs
                 WHERE session_id = ?1"
                    .to_string(),
                vec![Value::Text(sid.clone())],
            )
        } else {
            (
                "SELECT id, session_id, provider, requested_model, resolved_model,
                        prompt_tokens, completion_tokens, cached_tokens, cached_output_tokens,
                        custom_metadata_json
                 FROM request_logs"
                    .to_string(),
                Vec::new(),
            )
        };
        let mut stmt = tx.prepare(&sql)?;
        let mapped = stmt.query_map(params_from_iter(param_vec.iter()), |r| {
            Ok(LogRow {
                id: r.get(0)?,
                session_id: r.get(1)?,
                provider: r.get(2)?,
                requested_model: r.get(3)?,
                resolved_model: r.get(4)?,
                prompt_tokens: r.get(5)?,
                completion_tokens: r.get(6)?,
                cached_tokens: r.get(7)?,
                cached_output_tokens: r.get(8)?,
                custom_metadata_json: r.get(9)?,
            })
        })?;
        let mut out = Vec::new();
        for item in mapped {
            out.push(item?);
        }
        out
    };

    let mut logs_updated = 0usize;
    let mut affected_sessions: BTreeSet<String> = BTreeSet::new();

    for row in rows {
        if row.prompt_tokens.is_none()
            && row.completion_tokens.is_none()
            && row.cached_tokens.is_none()
            && row.cached_output_tokens.is_none()
        {
            continue;
        }

        let effective_model = row
            .resolved_model
            .as_deref()
            .or(row.requested_model.as_deref());

        let matched_route = routes
            .iter()
            .find(|r| r.route.enabled && r.route.name.eq_ignore_ascii_case(&row.provider))
            .or_else(|| {
                effective_model.and_then(|m| {
                    routes.iter().find(|r| {
                        r.route.enabled
                            && r.route.id != "route-default-catchall"
                            && crate::routing::pattern_matches(&r.route.model_pattern, m)
                    })
                })
            });

        let route_fallback = matched_route
            .map(|r| {
                (
                    r.route.input_cost_per_1m,
                    r.route.output_cost_per_1m,
                    r.route.cached_input_cost_per_1m,
                    r.route.cached_output_cost_per_1m,
                )
            })
            .unwrap_or((None, None, None, None));

        let resolved_pricing = crate::routing::resolve_effective_pricing(
            &row.provider,
            effective_model,
            &model_pricing,
            route_fallback,
        );

        let new_cost = resolved_pricing.as_ref().and_then(|rp| {
            crate::routing::calculate_cost(
                rp.input_cost_per_1m,
                rp.output_cost_per_1m,
                rp.cached_input_cost_per_1m,
                rp.cached_output_cost_per_1m,
                row.prompt_tokens,
                row.completion_tokens,
                row.cached_tokens,
                row.cached_output_tokens,
            )
        });

        let next_meta = if let Some(ref rp) = resolved_pricing {
            let mut map = row
                .custom_metadata_json
                .as_deref()
                .and_then(|raw| serde_json::from_str::<JsonMap<String, JsonValue>>(raw).ok())
                .unwrap_or_default();
            map.insert(
                "pricing_source".to_string(),
                JsonValue::String(rp.source.clone()),
            );
            serde_json::to_string(&map).ok()
        } else {
            row.custom_metadata_json.clone()
        };

        tx.execute(
            "UPDATE request_logs
             SET estimated_cost_usd = ?2,
                 custom_metadata_json = ?3
             WHERE id = ?1",
            params![row.id, new_cost, next_meta],
        )?;
        logs_updated += 1;
        affected_sessions.insert(row.session_id);
    }

    let (_sess_del, sessions_updated) =
        recompute_sessions_after_log_mutation(&tx, affected_sessions.into_iter().collect())?;
    tx.commit()?;

    Ok(RecalculateCostsResult {
        logs_updated,
        sessions_updated,
    })
}

// ---------------------------------------------------------------------------
// Antigravity Multi-Account Pool & Auto-Rotation Queries
// ---------------------------------------------------------------------------

pub fn get_antigravity_rotation_config(
    conn: &Connection,
) -> Result<AntigravityRotationConfig, GatewayError> {
    let raw: Option<String> = conn
        .query_row(
            "SELECT value_json FROM gateway_settings WHERE key = 'antigravity_rotation_config'",
            [],
            |row| row.get(0),
        )
        .optional()?;
    match raw {
        Some(text) => serde_json::from_str::<AntigravityRotationConfig>(&text)
            .or_else(|_| Ok(AntigravityRotationConfig::default())),
        None => Ok(AntigravityRotationConfig::default()),
    }
}

fn save_antigravity_rotation_config_raw(
    conn: &mut Connection,
    input: &AntigravityRotationConfig,
) -> Result<AntigravityRotationConfig, GatewayError> {
    let mut cfg = input.clone();
    cfg.strategy = match cfg.strategy.trim().to_ascii_lowercase().as_str() {
        "highest_quota" => "highest_quota".to_string(),
        "round_robin" => "round_robin".to_string(),
        _ => "priority_failover".to_string(),
    };
    cfg.low_quota_threshold = cfg.low_quota_threshold.clamp(0.0, 0.99);
    cfg.critical_quota_threshold = cfg
        .critical_quota_threshold
        .clamp(0.0, cfg.low_quota_threshold);
    cfg.cooldown_seconds_on_429 = cfg.cooldown_seconds_on_429.clamp(1, 86_400);
    cfg.max_consecutive_errors = cfg.max_consecutive_errors.clamp(1, 50);
    cfg.max_failover_attempts = cfg.max_failover_attempts.clamp(1, 10);
    cfg.quota_decay_per_request_estimate = cfg.quota_decay_per_request_estimate.clamp(0.0, 1.0);

    let now = Utc::now().to_rfc3339();
    let json = serde_json::to_string(&cfg)
        .map_err(|e| GatewayError::InternalError(format!("Failed to serialize rotation config: {e}")))?;
    conn.execute(
        "INSERT INTO gateway_settings (key, value_json, updated_at)
         VALUES ('antigravity_rotation_config', ?1, ?2)
         ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json, updated_at = excluded.updated_at",
        params![json, now],
    )?;
    Ok(cfg)
}

pub fn update_antigravity_rotation_config(
    conn: &mut Connection,
    input: &AntigravityRotationConfig,
) -> Result<AntigravityRotationConfig, GatewayError> {
    let existing = get_antigravity_rotation_config(conn).ok();
    let mut cfg = input.clone();
    if cfg.active_account_id.is_none() {
        if let Some(prev) = existing {
            cfg.active_account_id = prev.active_account_id;
        }
    }
    cfg.local_accounts_dir = cfg
        .local_accounts_dir
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    save_antigravity_rotation_config_raw(conn, &cfg)
}

pub fn set_antigravity_active_account_id(
    conn: &mut Connection,
    active_account_id: Option<&str>,
) -> Result<AntigravityRotationConfig, GatewayError> {
    let mut cfg = get_antigravity_rotation_config(conn)?;
    cfg.active_account_id = active_account_id.map(str::to_string);
    save_antigravity_rotation_config_raw(conn, &cfg)
}

fn map_antigravity_account_row(
    row: &Row<'_>,
    active_id: Option<&str>,
) -> rusqlite::Result<AntigravityAccountInternal> {
    let id: String = row.get(0)?;
    let name: String = row.get(1)?;
    let email: Option<String> = row.get(2)?;
    let project_id: Option<String> = row.get(3)?;
    let access_token: String = row.get(4)?;
    let refresh_token: Option<String> = row.get(5)?;
    let token_expires_at: Option<String> = row.get(6)?;
    let quota_5h_remaining: f64 = row.get::<_, f64>(7)?.clamp(0.0, 1.0);
    let quota_weekly_remaining: f64 = row.get::<_, f64>(8)?.clamp(0.0, 1.0);
    let quota_reset_at: Option<String> = row.get(9)?;
    let quota_per_model_json: Option<String> = row.get(10)?;
    let priority: i64 = row.get(11)?;
    let enabled: bool = row.get::<_, i64>(12)? != 0;
    let status: String = row.get(13)?;
    let cooldown_until: Option<String> = row.get(14)?;
    let consecutive_errors: i64 = row.get(15)?;
    let total_requests: i64 = row.get(16)?;
    let total_switches_in: i64 = row.get(17)?;
    let last_used_at: Option<String> = row.get(18)?;
    let last_quota_checked_at: Option<String> = row.get(19)?;
    let last_error: Option<String> = row.get(20)?;
    let notes: Option<String> = row.get(21)?;
    let created_at: String = row.get(22)?;
    let updated_at: String = row.get(23)?;

    let quota_per_model = quota_per_model_json
        .as_deref()
        .and_then(|s| serde_json::from_str::<JsonValue>(s).ok());
    let has_access_token = !access_token.trim().is_empty();
    let token_hint = if has_access_token {
        mask_key_hint(&access_token)
    } else {
        "none".to_string()
    };
    let has_refresh_token = refresh_token
        .as_deref()
        .map(|s| !s.trim().is_empty())
        .unwrap_or(false);
    let effective_quota = quota_5h_remaining.min(quota_weekly_remaining).clamp(0.0, 1.0);
    let is_active = active_id.map(|a| a == id).unwrap_or(false);

    Ok(AntigravityAccountInternal {
        account: AntigravityAccount {
            id,
            name,
            email,
            project_id,
            has_access_token,
            token_hint,
            has_refresh_token,
            token_expires_at,
            quota_5h_remaining,
            quota_weekly_remaining,
            effective_quota,
            quota_reset_at,
            quota_per_model,
            priority,
            enabled,
            status,
            is_active,
            cooldown_until,
            consecutive_errors,
            total_requests,
            total_switches_in,
            last_used_at,
            last_quota_checked_at,
            last_error,
            notes,
            created_at,
            updated_at,
        },
        access_token,
        refresh_token,
    })
}

const AG_ACCOUNT_SELECT: &str = "
    SELECT id, name, email, project_id, access_token, refresh_token, token_expires_at,
           quota_5h_remaining, quota_weekly_remaining, quota_reset_at, quota_per_model_json,
           priority, enabled, status, cooldown_until, consecutive_errors,
           total_requests, total_switches_in, last_used_at, last_quota_checked_at,
           last_error, notes, created_at, updated_at
    FROM antigravity_accounts
";

pub fn list_antigravity_accounts_internal(
    conn: &Connection,
) -> Result<Vec<AntigravityAccountInternal>, GatewayError> {
    let cfg = get_antigravity_rotation_config(conn)?;
    let active_id = cfg.active_account_id.as_deref();
    let sql = format!("{AG_ACCOUNT_SELECT} ORDER BY priority ASC, created_at ASC");
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt.query_map([], |row| map_antigravity_account_row(row, active_id))?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r?);
    }
    Ok(out)
}

pub fn list_antigravity_accounts(
    conn: &Connection,
) -> Result<Vec<AntigravityAccount>, GatewayError> {
    Ok(list_antigravity_accounts_internal(conn)?
        .into_iter()
        .map(|i| i.account)
        .collect())
}

pub fn get_antigravity_account_internal(
    conn: &Connection,
    id: &str,
) -> Result<Option<AntigravityAccountInternal>, GatewayError> {
    let cfg = get_antigravity_rotation_config(conn)?;
    let active_id = cfg.active_account_id.as_deref();
    let sql = format!("{AG_ACCOUNT_SELECT} WHERE id = ?1 OR name = ?1 LIMIT 1");
    conn.query_row(&sql, params![id], |row| {
        map_antigravity_account_row(row, active_id)
    })
    .optional()
    .map_err(Into::into)
}

pub fn create_antigravity_account(
    conn: &mut Connection,
    input: &CreateAntigravityAccountInput,
) -> Result<AntigravityAccount, GatewayError> {
    let name = input.name.trim();
    if name.is_empty() {
        return Err(GatewayError::BadRequest("Account name cannot be empty".to_string()));
    }
    let token = input.access_token.trim();
    if token.is_empty() {
        return Err(GatewayError::BadRequest("access_token cannot be empty".to_string()));
    }

    let id = format!("ag-acct-{}", &Uuid::new_v4().to_string()[..12]);
    let now = Utc::now().to_rfc3339();
    let q5 = input.quota_5h_remaining.clamp(0.0, 1.0);
    let qw = input.quota_weekly_remaining.clamp(0.0, 1.0);
    let per_model_json = input
        .quota_per_model
        .as_ref()
        .and_then(|v| serde_json::to_string(v).ok());
    let status = if !input.enabled {
        "disabled"
    } else if q5.min(qw) <= 0.15 {
        "low_quota"
    } else {
        "standby"
    };

    conn.execute(
        "INSERT INTO antigravity_accounts (
            id, name, email, project_id, access_token, refresh_token, token_expires_at,
            quota_5h_remaining, quota_weekly_remaining, quota_reset_at, quota_per_model_json,
            priority, enabled, status, cooldown_until, consecutive_errors,
            total_requests, total_switches_in, last_used_at, last_quota_checked_at,
            last_error, notes, created_at, updated_at
        ) VALUES (
            ?1, ?2, ?3, ?4, ?5, ?6, ?7,
            ?8, ?9, ?10, ?11,
            ?12, ?13, ?14, NULL, 0,
            0, 0, NULL, ?15,
            NULL, ?16, ?15, ?15
        )",
        params![
            id,
            name,
            input.email.as_deref().map(str::trim).filter(|s| !s.is_empty()),
            input.project_id.as_deref().map(str::trim).filter(|s| !s.is_empty()),
            token,
            input.refresh_token.as_deref().map(str::trim).filter(|s| !s.is_empty()),
            input.token_expires_at.as_deref().map(str::trim).filter(|s| !s.is_empty()),
            q5,
            qw,
            input.quota_reset_at.as_deref().map(str::trim).filter(|s| !s.is_empty()),
            per_model_json,
            input.priority,
            if input.enabled { 1i64 } else { 0i64 },
            status,
            now,
            input.notes.as_deref().map(str::trim).filter(|s| !s.is_empty()),
        ],
    )?;

    Ok(get_antigravity_account_internal(conn, &id)?
        .expect("newly created antigravity account")
        .account)
}

pub fn update_antigravity_account(
    conn: &mut Connection,
    id: &str,
    input: &UpdateAntigravityAccountInput,
) -> Result<Option<AntigravityAccount>, GatewayError> {
    let Some(existing) = get_antigravity_account_internal(conn, id)? else {
        return Ok(None);
    };
    let actual_id = existing.account.id.clone();
    let name = input
        .name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&existing.account.name)
        .to_string();
    let email = input
        .email
        .as_deref()
        .map(str::trim)
        .map(str::to_string)
        .or(existing.account.email);
    let project_id = input
        .project_id
        .as_deref()
        .map(str::trim)
        .map(str::to_string)
        .or(existing.account.project_id);
    let access_token = input
        .access_token
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&existing.access_token)
        .to_string();
    let refresh_token = input
        .refresh_token
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or(existing.refresh_token);
    let token_expires_at = input
        .token_expires_at
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or(existing.account.token_expires_at);
    let q5 = input
        .quota_5h_remaining
        .unwrap_or(existing.account.quota_5h_remaining)
        .clamp(0.0, 1.0);
    let qw = input
        .quota_weekly_remaining
        .unwrap_or(existing.account.quota_weekly_remaining)
        .clamp(0.0, 1.0);
    let quota_reset_at = input
        .quota_reset_at
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or(existing.account.quota_reset_at);
    let per_model_json = match &input.quota_per_model {
        Some(v) => serde_json::to_string(v).ok(),
        None => existing
            .account
            .quota_per_model
            .as_ref()
            .and_then(|v| serde_json::to_string(v).ok()),
    };
    let priority = input.priority.unwrap_or(existing.account.priority);
    let enabled = input.enabled.unwrap_or(existing.account.enabled);
    let notes = input
        .notes
        .as_deref()
        .map(str::trim)
        .map(str::to_string)
        .or(existing.account.notes);
    let status = if !enabled {
        "disabled".to_string()
    } else if existing.account.status == "disabled" {
        "standby".to_string()
    } else {
        existing.account.status.clone()
    };
    let now = Utc::now().to_rfc3339();

    conn.execute(
        "UPDATE antigravity_accounts
         SET name = ?2, email = ?3, project_id = ?4, access_token = ?5,
             refresh_token = ?6, token_expires_at = ?7,
             quota_5h_remaining = ?8, quota_weekly_remaining = ?9,
             quota_reset_at = ?10, quota_per_model_json = ?11,
             priority = ?12, enabled = ?13, status = ?14, notes = ?15, updated_at = ?16
         WHERE id = ?1",
        params![
            actual_id,
            name,
            email,
            project_id,
            access_token,
            refresh_token,
            token_expires_at,
            q5,
            qw,
            quota_reset_at,
            per_model_json,
            priority,
            if enabled { 1i64 } else { 0i64 },
            status,
            notes,
            now,
        ],
    )?;

    Ok(get_antigravity_account_internal(conn, &actual_id)?.map(|i| i.account))
}

pub fn upsert_antigravity_account_from_local(
    conn: &mut Connection,
    input: &CreateAntigravityAccountInput,
) -> Result<(AntigravityAccount, bool), GatewayError> {
    let token = input.access_token.trim();
    if token.is_empty() {
        return Err(GatewayError::BadRequest(
            "access_token cannot be empty".to_string(),
        ));
    }
    let email_norm = input
        .email
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_ascii_lowercase());
    let name_trimmed = input.name.trim();

    let all = list_antigravity_accounts_internal(conn)?;

    // Match existing account: 1) LOWER(email), 2) exact access_token, 3) name (local-imported only)
    let matched = all
        .iter()
        .find(|item| {
            if let (Some(ref want), Some(ref got)) = (&email_norm, &item.account.email) {
                got.trim().eq_ignore_ascii_case(want)
            } else {
                false
            }
        })
        .or_else(|| all.iter().find(|item| item.access_token.trim() == token))
        .or_else(|| {
            if name_trimmed.is_empty() {
                return None;
            }
            all.iter().find(|item| {
                item.account.name.eq_ignore_ascii_case(name_trimmed)
                    && item
                        .account
                        .notes
                        .as_deref()
                        .map(|n| n.starts_with("local:"))
                        .unwrap_or(false)
            })
        })
        .cloned();

    if let Some(existing) = matched {
        let now = Utc::now().to_rfc3339();
        let email = input
            .email
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or(existing.account.email);
        let project_id = input
            .project_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or(existing.account.project_id);
        let refresh_token = input
            .refresh_token
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or(existing.refresh_token);
        let token_expires_at = input
            .token_expires_at
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or(existing.account.token_expires_at);
        let notes = input
            .notes
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or(existing.account.notes);

        // Preserve priority, enabled, total_requests, total_switches_in, and live quota!
        conn.execute(
            "UPDATE antigravity_accounts
             SET email = ?2, project_id = ?3, access_token = ?4,
                 refresh_token = ?5, token_expires_at = ?6,
                 notes = ?7, updated_at = ?8
             WHERE id = ?1",
            params![
                existing.account.id,
                email,
                project_id,
                token,
                refresh_token,
                token_expires_at,
                notes,
                now,
            ],
        )?;
        let updated = get_antigravity_account_internal(conn, &existing.account.id)?
            .expect("updated local antigravity account")
            .account;
        return Ok((updated, false));
    }

    let next_priority = all
        .iter()
        .map(|a| a.account.priority)
        .max()
        .map(|p| p + 10)
        .unwrap_or(10);
    let mut create_inp = input.clone();
    if create_inp.priority <= 0 {
        create_inp.priority = next_priority;
    }
    let created = create_antigravity_account(conn, &create_inp)?;
    Ok((created, true))
}

pub fn delete_antigravity_account(conn: &mut Connection, id: &str) -> Result<bool, GatewayError> {
    let existing = get_antigravity_account_internal(conn, id)?;
    let Some(acct) = existing else {
        return Ok(false);
    };
    let rows = conn.execute(
        "DELETE FROM antigravity_accounts WHERE id = ?1",
        params![acct.account.id],
    )?;
    if rows > 0 {
        let mut cfg = get_antigravity_rotation_config(conn)?;
        if cfg.active_account_id.as_deref() == Some(acct.account.id.as_str()) {
            cfg.active_account_id = None;
            let _ = save_antigravity_rotation_config_raw(conn, &cfg)?;
        }
    }
    Ok(rows > 0)
}

#[derive(Debug, Default)]
pub struct AntigravityAccountRuntimeUpdate {
    pub status: Option<String>,
    pub quota_5h_remaining: Option<f64>,
    pub quota_weekly_remaining: Option<f64>,
    pub quota_reset_at: Option<Option<String>>,
    pub quota_per_model_json: Option<Option<String>>,
    pub cooldown_until: Option<Option<String>>,
    pub consecutive_errors: Option<i64>,
    pub last_error: Option<Option<String>>,
    pub add_requests: i64,
    pub add_switches_in: i64,
    pub set_last_used_now: bool,
    pub set_last_quota_checked_now: bool,
}

pub fn update_antigravity_account_runtime_state(
    conn: &mut Connection,
    id: &str,
    u: &AntigravityAccountRuntimeUpdate,
) -> Result<Option<AntigravityAccount>, GatewayError> {
    let Some(existing) = get_antigravity_account_internal(conn, id)? else {
        return Ok(None);
    };
    let acct = existing.account;
    let now = Utc::now().to_rfc3339();

    let status = u.status.as_deref().unwrap_or(&acct.status);
    let q5 = u
        .quota_5h_remaining
        .unwrap_or(acct.quota_5h_remaining)
        .clamp(0.0, 1.0);
    let qw = u
        .quota_weekly_remaining
        .unwrap_or(acct.quota_weekly_remaining)
        .clamp(0.0, 1.0);
    let reset_at = match &u.quota_reset_at {
        Some(v) => v.clone(),
        None => acct.quota_reset_at.clone(),
    };
    let per_model_json = match &u.quota_per_model_json {
        Some(v) => v.clone(),
        None => acct
            .quota_per_model
            .as_ref()
            .and_then(|v| serde_json::to_string(v).ok()),
    };
    let cooldown_until = match &u.cooldown_until {
        Some(v) => v.clone(),
        None => acct.cooldown_until.clone(),
    };
    let consecutive_errors = u.consecutive_errors.unwrap_or(acct.consecutive_errors);
    let last_error = match &u.last_error {
        Some(v) => v.clone(),
        None => acct.last_error.clone(),
    };
    let total_requests = acct.total_requests + u.add_requests;
    let total_switches_in = acct.total_switches_in + u.add_switches_in;
    let last_used_at = if u.set_last_used_now {
        Some(now.clone())
    } else {
        acct.last_used_at.clone()
    };
    let last_quota_checked_at = if u.set_last_quota_checked_now {
        Some(now.clone())
    } else {
        acct.last_quota_checked_at.clone()
    };

    conn.execute(
        "UPDATE antigravity_accounts
         SET status = ?2,
             quota_5h_remaining = ?3,
             quota_weekly_remaining = ?4,
             quota_reset_at = ?5,
             quota_per_model_json = ?6,
             cooldown_until = ?7,
             consecutive_errors = ?8,
             last_error = ?9,
             total_requests = ?10,
             total_switches_in = ?11,
             last_used_at = ?12,
             last_quota_checked_at = ?13,
             updated_at = ?14
         WHERE id = ?1",
        params![
            acct.id,
            status,
            q5,
            qw,
            reset_at,
            per_model_json,
            cooldown_until,
            consecutive_errors,
            last_error,
            total_requests,
            total_switches_in,
            last_used_at,
            last_quota_checked_at,
            now,
        ],
    )?;

    Ok(get_antigravity_account_internal(conn, &acct.id)?.map(|i| i.account))
}

pub fn insert_antigravity_switch_event(
    conn: &mut Connection,
    ev: &AntigravitySwitchEvent,
) -> Result<(), GatewayError> {
    conn.execute(
        "INSERT INTO antigravity_switch_events (
            id, created_at, from_account_id, from_account_name,
            to_account_id, to_account_name, reason,
            trigger_quota_before, target_quota_after,
            model, request_id, detail
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
        params![
            ev.id,
            ev.created_at,
            ev.from_account_id,
            ev.from_account_name,
            ev.to_account_id,
            ev.to_account_name,
            ev.reason,
            ev.trigger_quota_before,
            ev.target_quota_after,
            ev.model,
            ev.request_id,
            ev.detail,
        ],
    )?;
    Ok(())
}

pub fn list_antigravity_switch_events(
    conn: &Connection,
    limit: usize,
) -> Result<Vec<AntigravitySwitchEvent>, GatewayError> {
    let lim = limit.clamp(1, 200) as i64;
    let mut stmt = conn.prepare(
        "SELECT id, created_at, from_account_id, from_account_name,
                to_account_id, to_account_name, reason,
                trigger_quota_before, target_quota_after,
                model, request_id, detail
         FROM antigravity_switch_events
         ORDER BY created_at DESC
         LIMIT ?1",
    )?;
    let rows = stmt.query_map(params![lim], |row| {
        Ok(AntigravitySwitchEvent {
            id: row.get(0)?,
            created_at: row.get(1)?,
            from_account_id: row.get(2)?,
            from_account_name: row.get(3)?,
            to_account_id: row.get(4)?,
            to_account_name: row.get(5)?,
            reason: row.get(6)?,
            trigger_quota_before: row.get(7)?,
            target_quota_after: row.get(8)?,
            model: row.get(9)?,
            request_id: row.get(10)?,
            detail: row.get(11)?,
        })
    })?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r?);
    }
    Ok(out)
}

pub fn clear_antigravity_switch_events(conn: &mut Connection) -> Result<usize, GatewayError> {
    let deleted = conn.execute("DELETE FROM antigravity_switch_events", [])?;
    Ok(deleted)
}
