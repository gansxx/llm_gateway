use axum::body::{to_bytes, Bytes};
use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderMap, HeaderName, HeaderValue, Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Deserialize;
use serde_json::json;

use crate::db::models::*;
use crate::db::queries;
use crate::error::GatewayError;
use crate::AppState;

const EMBEDDED_INDEX_HTML: &str = include_str!("../dashboard/index.html");
const EMBEDDED_STYLES_CSS: &str = include_str!("../dashboard/styles.css");
const EMBEDDED_APP_JS: &str = include_str!("../dashboard/app.js");

fn load_dashboard_asset(state: &AppState, filename: &str, embedded: &'static str) -> String {
    if let Some(dir) = &state.env_config.dashboard_dir {
        let candidate = dir.join(filename);
        if let Ok(content) = std::fs::read_to_string(candidate) {
            return content;
        }
    }
    embedded.to_string()
}

pub async fn serve_dashboard_index(State(state): State<AppState>) -> Response {
    let body = load_dashboard_asset(&state, "index.html", EMBEDDED_INDEX_HTML);
    ([(header::CONTENT_TYPE, "text/html; charset=utf-8")], body).into_response()
}

pub async fn serve_dashboard_css(State(state): State<AppState>) -> Response {
    let body = load_dashboard_asset(&state, "styles.css", EMBEDDED_STYLES_CSS);
    ([(header::CONTENT_TYPE, "text/css; charset=utf-8")], body).into_response()
}

pub async fn serve_dashboard_js(State(state): State<AppState>) -> Response {
    let body = load_dashboard_asset(&state, "app.js", EMBEDDED_APP_JS);
    (
        [(header::CONTENT_TYPE, "application/javascript; charset=utf-8")],
        body,
    )
        .into_response()
}

pub async fn health_check(State(state): State<AppState>) -> Result<Json<serde_json::Value>, GatewayError> {
    let db_ok = state
        .db
        .run(|conn| {
            let count: i64 = conn.query_row("SELECT COUNT(*) FROM request_logs", [], |r| r.get(0))?;
            Ok(count)
        })
        .await?;

    Ok(Json(json!({
        "status": "ok",
        "service": "llm-gateway",
        "build_profile": if cfg!(debug_assertions) { "debug" } else { "release" },
        "total_logged_requests": db_ok,
        "db_path": state.env_config.db_path.display().to_string()
    })))
}

#[derive(Deserialize)]
pub struct HoursQuery {
    pub hours: Option<i64>,
}

pub async fn stats_overview(
    State(state): State<AppState>,
    Query(q): Query<HoursQuery>,
) -> Result<Json<OverviewStats>, GatewayError> {
    let hours = q.hours.unwrap_or(24);
    let data = state
        .db
        .run(move |conn| queries::get_overview_stats(conn, hours))
        .await?;
    Ok(Json(data))
}

pub async fn stats_timeseries(
    State(state): State<AppState>,
    Query(q): Query<HoursQuery>,
) -> Result<Json<Vec<TimeseriesPoint>>, GatewayError> {
    let hours = q.hours.unwrap_or(24);
    let data = state
        .db
        .run(move |conn| queries::get_timeseries(conn, hours))
        .await?;
    Ok(Json(data))
}

pub async fn stats_models(State(state): State<AppState>) -> Result<Json<Vec<ModelStats>>, GatewayError> {
    let data = state.db.run(|conn| queries::get_model_stats(conn)).await?;
    Ok(Json(data))
}

pub async fn stats_agents(State(state): State<AppState>) -> Result<Json<Vec<AgentStats>>, GatewayError> {
    let data = state.db.run(|conn| queries::get_agent_stats(conn)).await?;
    Ok(Json(data))
}

pub async fn stats_credentials(
    State(state): State<AppState>,
) -> Result<Json<Vec<CredentialAttributionGroup>>, GatewayError> {
    let data = state
        .db
        .run(|conn| queries::get_credential_attribution_matrix(conn))
        .await?;
    Ok(Json(data))
}

pub async fn list_logs_handler(
    State(state): State<AppState>,
    Query(filter): Query<LogQueryFilter>,
) -> Result<Json<LogListResponse>, GatewayError> {
    let data = state.db.run(move |conn| queries::list_logs(conn, &filter)).await?;
    Ok(Json(data))
}

pub async fn export_logs_handler(
    State(state): State<AppState>,
    Query(filter): Query<LogQueryFilter>,
) -> Result<Response, GatewayError> {
    let items = state.db.run(move |conn| queries::export_logs(conn, &filter)).await?;
    let json_text = serde_json::to_string_pretty(&items)
        .map_err(|e| GatewayError::InternalError(format!("Failed to serialize export: {e}")))?;

    Ok((
        [
            (header::CONTENT_TYPE, "application/json; charset=utf-8"),
            (
                header::CONTENT_DISPOSITION,
                "attachment; filename=\"llm_gateway_logs.json\"",
            ),
        ],
        json_text,
    )
        .into_response())
}

pub async fn get_log_handler(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Query(q): Query<BodyIncludeQuery>,
) -> Result<Json<RequestLog>, GatewayError> {
    let include_bodies = q.include_bodies.unwrap_or(true);
    let item = state
        .db
        .run(move |conn| queries::get_log_with_options(conn, &id, include_bodies))
        .await?
        .ok_or_else(|| GatewayError::NotFound("Request log not found".to_string()))?;
    Ok(Json(item))
}

pub async fn get_log_body_handler(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Query(q): Query<LogBodyQuery>,
) -> Result<Json<LogBodyResponse>, GatewayError> {
    let part = q.part.unwrap_or_else(|| "response".to_string());
    let body = state
        .db
        .run(move |conn| queries::get_log_body_part(conn, &id, &part))
        .await?
        .ok_or_else(|| GatewayError::NotFound("Request log not found".to_string()))?;
    Ok(Json(body))
}

pub async fn delete_log_handler(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<serde_json::Value>, GatewayError> {
    let res = state
        .db
        .run(move |conn| queries::delete_logs_by_ids(conn, &[id]))
        .await?;
    if res.deleted_count == 0 {
        return Err(GatewayError::NotFound("Request log not found".to_string()));
    }
    Ok(Json(json!({
        "deleted": true,
        "deleted_count": res.deleted_count,
        "sessions_deleted": res.sessions_deleted,
        "sessions_updated": res.sessions_updated,
    })))
}

pub async fn batch_delete_logs_handler(
    State(state): State<AppState>,
    Json(input): Json<BatchDeleteIdsInput>,
) -> Result<Json<DeleteLogsResult>, GatewayError> {
    if input.ids.is_empty() {
        return Err(GatewayError::BadRequest("ids cannot be empty".to_string()));
    }
    let res = state
        .db
        .run(move |conn| queries::delete_logs_by_ids(conn, &input.ids))
        .await?;
    Ok(Json(res))
}

#[derive(Deserialize)]
pub struct PurgeInput {
    pub days: Option<i64>,
}

pub async fn purge_logs_handler(
    State(state): State<AppState>,
    Json(input): Json<PurgeInput>,
) -> Result<Json<serde_json::Value>, GatewayError> {
    let deleted = state
        .db
        .run(move |conn| {
            let days = match input.days {
                Some(d) => d,
                None => queries::get_settings(conn)?.log_retention_days,
            };
            queries::purge_logs_older_than(conn, days)
        })
        .await?;
    Ok(Json(json!({ "purged_count": deleted })))
}

pub async fn purge_logs_range_handler(
    State(state): State<AppState>,
    Json(input): Json<PurgeLogsRangeInput>,
) -> Result<Json<PurgeLogsRangeResult>, GatewayError> {
    let result = state
        .db
        .run(move |conn| queries::purge_logs_in_time_range(conn, &input))
        .await?;
    Ok(Json(result))
}

pub async fn list_sessions_handler(
    State(state): State<AppState>,
    Query(filter): Query<SessionQueryFilter>,
) -> Result<Json<Vec<SessionSummary>>, GatewayError> {
    let items = state
        .db
        .run(move |conn| queries::list_sessions(conn, &filter))
        .await?;
    Ok(Json(items))
}

pub async fn get_session_handler(
    State(state): State<AppState>,
    Path(session_id): Path<String>,
    Query(q): Query<BodyIncludeQuery>,
) -> Result<Json<SessionDetail>, GatewayError> {
    let include_bodies = q.include_bodies.unwrap_or(true);
    let detail = state
        .db
        .run(move |conn| queries::get_session_detail_with_options(conn, &session_id, include_bodies))
        .await?
        .ok_or_else(|| GatewayError::NotFound("Session not found".to_string()))?;
    Ok(Json(detail))
}

pub async fn regroup_sessions_handler(
    State(state): State<AppState>,
) -> Result<Json<RegroupSessionsResult>, GatewayError> {
    let result = state
        .db
        .run(|conn| queries::regroup_sessions(conn))
        .await?;
    Ok(Json(result))
}

#[derive(Deserialize)]
pub struct UpdateSessionInput {
    pub title: String,
}

pub async fn update_session_handler(
    State(state): State<AppState>,
    Path(session_id): Path<String>,
    Json(input): Json<UpdateSessionInput>,
) -> Result<Json<serde_json::Value>, GatewayError> {
    let updated = state
        .db
        .run(move |conn| queries::update_session_title(conn, &session_id, &input.title))
        .await?;
    if !updated {
        return Err(GatewayError::NotFound("Session not found".to_string()));
    }
    Ok(Json(json!({ "updated": true })))
}

pub async fn delete_session_handler(
    State(state): State<AppState>,
    Path(session_id): Path<String>,
) -> Result<Json<DeleteSessionsResult>, GatewayError> {
    let res = state
        .db
        .run(move |conn| queries::delete_sessions_by_ids(conn, &[session_id]))
        .await?;
    if res.sessions_deleted == 0 && res.logs_deleted == 0 {
        return Err(GatewayError::NotFound("Session not found".to_string()));
    }
    Ok(Json(res))
}

pub async fn batch_delete_sessions_handler(
    State(state): State<AppState>,
    Json(input): Json<BatchDeleteIdsInput>,
) -> Result<Json<DeleteSessionsResult>, GatewayError> {
    if input.ids.is_empty() {
        return Err(GatewayError::BadRequest("ids cannot be empty".to_string()));
    }
    let res = state
        .db
        .run(move |conn| queries::delete_sessions_by_ids(conn, &input.ids))
        .await?;
    Ok(Json(res))
}

pub async fn get_trace_handler(
    State(state): State<AppState>,
    Path(trace_id): Path<String>,
) -> Result<Json<TraceView>, GatewayError> {
    let trace = state
        .db
        .run(move |conn| queries::get_trace(conn, &trace_id))
        .await?
        .ok_or_else(|| GatewayError::NotFound("Trace not found".to_string()))?;
    Ok(Json(trace))
}

pub async fn list_agents_handler(
    State(state): State<AppState>,
) -> Result<Json<Vec<AgentRecord>>, GatewayError> {
    let items = state.db.run(|conn| queries::list_agents(conn)).await?;
    Ok(Json(items))
}

pub async fn create_agent_handler(
    State(state): State<AppState>,
    Json(input): Json<UpsertAgentInput>,
) -> Result<(StatusCode, Json<AgentRecord>), GatewayError> {
    let record = state
        .db
        .run(move |conn| queries::upsert_agent(conn, &input))
        .await?;
    Ok((StatusCode::CREATED, Json(record)))
}

#[derive(Deserialize)]
pub struct UpdateAgentBody {
    pub display_name: Option<String>,
    pub role: Option<String>,
    pub description: Option<String>,
    pub default_tags_json: Option<String>,
}

pub async fn update_agent_handler(
    State(state): State<AppState>,
    Path(agent_id): Path<String>,
    Json(body): Json<UpdateAgentBody>,
) -> Result<Json<AgentRecord>, GatewayError> {
    let input = UpsertAgentInput {
        agent_id,
        display_name: body.display_name,
        role: body.role,
        description: body.description,
        default_tags_json: body.default_tags_json,
    };
    let record = state
        .db
        .run(move |conn| queries::upsert_agent(conn, &input))
        .await?;
    Ok(Json(record))
}

pub async fn delete_agent_handler(
    State(state): State<AppState>,
    Path(agent_id): Path<String>,
) -> Result<Json<serde_json::Value>, GatewayError> {
    let deleted = state
        .db
        .run(move |conn| queries::delete_agent(conn, &agent_id))
        .await?;
    if !deleted {
        return Err(GatewayError::NotFound("Agent not found".to_string()));
    }
    Ok(Json(json!({ "deleted": true })))
}

pub async fn list_providers_handler(
    State(state): State<AppState>,
) -> Result<Json<Vec<ProviderRoute>>, GatewayError> {
    let items = state
        .db
        .run(|conn| queries::list_provider_routes(conn))
        .await?;
    Ok(Json(items))
}

pub async fn create_provider_handler(
    State(state): State<AppState>,
    Json(input): Json<CreateProviderRouteInput>,
) -> Result<(StatusCode, Json<ProviderRoute>), GatewayError> {
    let created = state
        .db
        .run(move |conn| queries::create_provider_route(conn, &input))
        .await?;
    Ok((StatusCode::CREATED, Json(created)))
}

pub async fn update_provider_handler(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Json(input): Json<UpdateProviderRouteInput>,
) -> Result<Json<ProviderRoute>, GatewayError> {
    let updated = state
        .db
        .run(move |conn| queries::update_provider_route(conn, &id, &input))
        .await?
        .ok_or_else(|| GatewayError::NotFound("Provider route not found".to_string()))?;
    Ok(Json(updated))
}

pub async fn delete_provider_handler(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<serde_json::Value>, GatewayError> {
    let deleted = state
        .db
        .run(move |conn| queries::delete_provider_route(conn, &id))
        .await?;
    if !deleted {
        return Err(GatewayError::NotFound("Provider route not found".to_string()));
    }
    Ok(Json(json!({ "deleted": true })))
}

pub async fn get_settings_handler(
    State(state): State<AppState>,
) -> Result<Json<GatewaySettings>, GatewayError> {
    let settings = state.db.run(|conn| queries::get_settings(conn)).await?;
    Ok(Json(settings))
}

pub async fn update_settings_handler(
    State(state): State<AppState>,
    Json(input): Json<GatewaySettings>,
) -> Result<Json<GatewaySettings>, GatewayError> {
    let updated = state
        .db
        .run(move |conn| queries::update_settings(conn, &input))
        .await?;
    Ok(Json(updated))
}

// ---------------------------------------------------------------------------
// Local TUN Capture, Routing Policies & Sandbox Simulator Handlers
// ---------------------------------------------------------------------------

pub async fn tun_status_handler(
    State(state): State<AppState>,
) -> Result<Json<crate::tun::TunStatusResponse>, GatewayError> {
    let cfg = state.db.run(|conn| queries::get_tun_config(conn)).await?;
    let status = state.tun.status(&cfg)?;
    Ok(Json(status))
}

pub async fn get_tun_config_handler(
    State(state): State<AppState>,
) -> Result<Json<TunConfig>, GatewayError> {
    let cfg = state.db.run(|conn| queries::get_tun_config(conn)).await?;
    Ok(Json(cfg))
}

pub async fn update_tun_config_handler(
    State(state): State<AppState>,
    Json(input): Json<TunConfig>,
) -> Result<Json<TunConfig>, GatewayError> {
    let updated = state
        .db
        .run(move |conn| queries::update_tun_config(conn, &input))
        .await?;
    Ok(Json(updated))
}

pub async fn tun_start_handler(
    State(state): State<AppState>,
    Json(req): Json<crate::tun::TunStartRequest>,
) -> Result<Json<crate::tun::TunStatusResponse>, GatewayError> {
    let cfg = state.db.run(|conn| queries::get_tun_config(conn)).await?;
    state
        .tun
        .start(&req, &cfg, state.db.clone(), state.fingerprint_salt.clone())?;
    let status = state.tun.status(&cfg)?;
    Ok(Json(status))
}

pub async fn tun_elevate_handler() -> Result<Json<serde_json::Value>, GatewayError> {
    if crate::tun::win_host::is_elevated_admin() {
        return Ok(Json(json!({
            "already_elevated": true,
            "elevated_launched": false,
            "message": "当前网关已处于管理员权限运行，可直接启动宿主机 TUN。"
        })));
    }

    match crate::tun::win_host::relaunch_elevated_for_tun(true) {
        Ok(true) => {
            tokio::spawn(async {
                tokio::time::sleep(std::time::Duration::from_millis(350)).await;
                std::process::exit(0);
            });
            Ok(Json(json!({
                "already_elevated": false,
                "elevated_launched": true,
                "message": "已触发 Windows UAC 提权窗口并启动管理员权限网关（将自动开启宿主机 TUN），当前非特权进程将在 350ms 后退出以移交端口。"
            })))
        }
        Ok(false) => Err(GatewayError::Forbidden(
            "用户取消了 Windows UAC 提权窗口，网关将继续以非管理员权限运行。".to_string(),
        )),
        Err(e) => Err(GatewayError::InternalError(format!(
            "触发 Windows UAC 提权失败: {e}"
        ))),
    }
}

pub async fn tun_stop_handler(
    State(state): State<AppState>,
) -> Result<Json<crate::tun::TunStatusResponse>, GatewayError> {
    state.tun.stop()?;
    let cfg = state.db.run(|conn| queries::get_tun_config(conn)).await?;
    let status = state.tun.status(&cfg)?;
    Ok(Json(status))
}

pub async fn list_tun_rules_handler(
    State(state): State<AppState>,
) -> Result<Json<Vec<TunRoutingRule>>, GatewayError> {
    let rules = state
        .db
        .run(|conn| queries::list_tun_routing_rules(conn))
        .await?;
    Ok(Json(rules))
}

pub async fn create_tun_rule_handler(
    State(state): State<AppState>,
    Json(input): Json<CreateTunRoutingRuleInput>,
) -> Result<(StatusCode, Json<TunRoutingRule>), GatewayError> {
    let created = state
        .db
        .run(move |conn| queries::create_tun_routing_rule(conn, &input))
        .await?;
    Ok((StatusCode::CREATED, Json(created)))
}

pub async fn update_tun_rule_handler(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Json(input): Json<UpdateTunRoutingRuleInput>,
) -> Result<Json<TunRoutingRule>, GatewayError> {
    let updated = state
        .db
        .run(move |conn| queries::update_tun_routing_rule(conn, &id, &input))
        .await?
        .ok_or_else(|| GatewayError::NotFound("TUN routing rule not found".to_string()))?;
    Ok(Json(updated))
}

pub async fn delete_tun_rule_handler(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<serde_json::Value>, GatewayError> {
    let deleted = state
        .db
        .run(move |conn| queries::delete_tun_routing_rule(conn, &id))
        .await?;
    if !deleted {
        return Err(GatewayError::NotFound(
            "TUN routing rule not found".to_string(),
        ));
    }
    Ok(Json(json!({ "deleted": true })))
}

pub async fn reset_tun_rules_handler(
    State(state): State<AppState>,
) -> Result<Json<Vec<TunRoutingRule>>, GatewayError> {
    let rules = state
        .db
        .run(|conn| queries::reset_default_tun_routing_rules(conn))
        .await?;
    Ok(Json(rules))
}

pub async fn tun_simulate_handler(
    State(state): State<AppState>,
    Json(input): Json<crate::tun::sandbox::TunSimulateInput>,
) -> Result<Json<crate::tun::sandbox::TunSimulateResult>, GatewayError> {
    let result = state
        .tun
        .simulate_flow(&input, &state.db, &state.fingerprint_salt)
        .await?;
    Ok(Json(result))
}

#[derive(Deserialize)]
pub struct TunFlowsQuery {
    pub limit: Option<usize>,
    pub level: Option<String>,
}

pub async fn list_tun_flows_handler(
    State(state): State<AppState>,
    Query(q): Query<TunFlowsQuery>,
) -> Result<Json<Vec<crate::tun::sandbox::TunFlowEvent>>, GatewayError> {
    let items = state
        .tun
        .list_recent_flows(q.limit.unwrap_or(50), q.level.as_deref())?;
    Ok(Json(items))
}

pub async fn clear_tun_flows_handler(
    State(state): State<AppState>,
) -> Result<Json<serde_json::Value>, GatewayError> {
    state.tun.clear_recent_flows()?;
    Ok(Json(json!({ "cleared": true })))
}

pub async fn clear_tun_pinning_bypasses_handler(
    State(state): State<AppState>,
) -> Result<Json<serde_json::Value>, GatewayError> {
    state.tun.mitm.clear_pinning_bypasses();
    Ok(Json(json!({ "cleared": true })))
}

pub async fn tun_ingest_capture_handler(
    State(state): State<AppState>,
    Json(exchange): Json<crate::tun::capture_log::TunCapturedHttpExchange>,
) -> Result<(StatusCode, Json<crate::tun::capture_log::TunCaptureLogReceipt>), GatewayError> {
    let receipt = state
        .tun
        .ingest_captured_exchange(&state.db, &state.fingerprint_salt, exchange)
        .await?;
    Ok((StatusCode::CREATED, Json(receipt)))
}

pub async fn tun_download_ca_handler(State(state): State<AppState>) -> Response {
    let pem = state.tun.mitm.root_ca_cert_pem();
    (
        [
            (header::CONTENT_TYPE, "application/x-x509-ca-cert"),
            (
                header::CONTENT_DISPOSITION,
                "attachment; filename=\"llm-gateway-root-ca.crt\"",
            ),
        ],
        pem,
    )
        .into_response()
}

pub async fn tun_persist_ca_handler(
    State(state): State<AppState>,
) -> Result<Json<serde_json::Value>, GatewayError> {
    let cfg = state.db.run(|conn| queries::get_tun_config(conn)).await?;
    let (cert_path, key_path) = state.tun.mitm.ensure_persisted_ca(&cfg.mitm.ca_dir)?;
    Ok(Json(json!({
        "cert_path": cert_path,
        "key_path": key_path,
        "fingerprint_sha256": state.tun.mitm.ca_fingerprint()
    })))
}

// ---------------------------------------------------------------------------
// Dynamic Model Pricing Update Handlers
// ---------------------------------------------------------------------------

pub async fn batch_update_pricing_handler(
    State(state): State<AppState>,
    Json(input): Json<BatchUpdatePricingInput>,
) -> Result<Json<BatchUpdatePricingResult>, GatewayError> {
    let items = match input {
        BatchUpdatePricingInput::Single(one) => vec![one],
        BatchUpdatePricingInput::Batch { items } => items,
    };
    if items.is_empty() {
        return Err(GatewayError::BadRequest(
            "Pricing update items cannot be empty".to_string(),
        ));
    }
    let res = state
        .db
        .run(move |conn| queries::batch_update_provider_pricing(conn, &items))
        .await?;
    Ok(Json(res))
}

pub async fn update_single_pricing_handler(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Json(item): Json<UpdateModelPricingItem>,
) -> Result<Json<ProviderRoute>, GatewayError> {
    let updated = state
        .db
        .run(move |conn| queries::update_provider_route_pricing(conn, &id, &item))
        .await?
        .ok_or_else(|| GatewayError::NotFound("Provider route not found".to_string()))?;
    Ok(Json(updated))
}

// ---------------------------------------------------------------------------
// Granular Provider x Model Pricing Handlers
// ---------------------------------------------------------------------------

#[derive(Deserialize, Default)]
pub struct ListModelPricingQuery {
    pub provider: Option<String>,
    pub q: Option<String>,
}

pub async fn list_model_pricing_handler(
    State(state): State<AppState>,
    Query(q): Query<ListModelPricingQuery>,
) -> Result<Json<Vec<ModelPricingRecord>>, GatewayError> {
    let items = state
        .db
        .run(move |conn| queries::list_model_pricing(conn, q.provider.as_deref(), q.q.as_deref()))
        .await?;
    Ok(Json(items))
}

pub async fn upsert_model_pricing_handler(
    State(state): State<AppState>,
    Json(input): Json<BatchUpsertModelPricingInput>,
) -> Result<Json<BatchUpsertModelPricingResult>, GatewayError> {
    let items = match input {
        BatchUpsertModelPricingInput::Batch { items } => items,
        BatchUpsertModelPricingInput::Single(one) => vec![one],
    };
    if items.is_empty() {
        return Err(GatewayError::BadRequest(
            "Model pricing items cannot be empty".to_string(),
        ));
    }
    let res = state
        .db
        .run(move |conn| queries::batch_upsert_model_pricing(conn, &items))
        .await?;
    Ok(Json(res))
}

pub async fn update_model_pricing_handler(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Json(input): Json<UpsertModelPricingInput>,
) -> Result<Json<ModelPricingRecord>, GatewayError> {
    let updated = state
        .db
        .run(move |conn| queries::update_model_pricing_by_id(conn, &id, &input))
        .await?
        .ok_or_else(|| GatewayError::NotFound("Model pricing rule not found".to_string()))?;
    Ok(Json(updated))
}

pub async fn delete_model_pricing_handler(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<serde_json::Value>, GatewayError> {
    let deleted = state
        .db
        .run(move |conn| queries::delete_model_pricing(conn, &id))
        .await?;
    if !deleted {
        return Err(GatewayError::NotFound("Model pricing rule not found".to_string()));
    }
    Ok(Json(json!({ "deleted": true })))
}

pub async fn reset_model_pricing_handler(
    State(state): State<AppState>,
) -> Result<Json<Vec<ModelPricingRecord>>, GatewayError> {
    let items = state
        .db
        .run(|conn| queries::reset_default_model_pricing(conn))
        .await?;
    Ok(Json(items))
}

pub async fn recalculate_costs_handler(
    State(state): State<AppState>,
    body: Option<Json<RecalculateCostsInput>>,
) -> Result<Json<RecalculateCostsResult>, GatewayError> {
    let session_id = body.and_then(|Json(b)| b.session_id);
    let res = state
        .db
        .run(move |conn| queries::recalculate_costs(conn, session_id.as_deref()))
        .await?;
    Ok(Json(res))
}

// ---------------------------------------------------------------------------
// Reusable Agent Skills Handlers (JSON + Raw Markdown SKILL.md Upload)
// ---------------------------------------------------------------------------

#[derive(Deserialize, Default)]
pub struct ListSkillsQuery {
    pub agent_id: Option<String>,
    pub enabled_only: Option<bool>,
}

#[derive(Deserialize, Default)]
pub struct UploadSkillQuery {
    pub name: Option<String>,
    pub description: Option<String>,
    pub version: Option<String>,
    pub mounted_agents: Option<String>,
    pub inject_into_proxy: Option<bool>,
}

pub async fn list_skills_handler(
    State(state): State<AppState>,
    Query(q): Query<ListSkillsQuery>,
) -> Result<Json<Vec<SkillRecord>>, GatewayError> {
    let items = state
        .db
        .run(move |conn| {
            queries::list_skills(conn, q.agent_id.as_deref(), q.enabled_only.unwrap_or(false))
        })
        .await?;
    Ok(Json(items))
}

pub async fn get_skill_handler(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<SkillRecord>, GatewayError> {
    let skill = state
        .db
        .run(move |conn| queries::get_skill(conn, &id))
        .await?
        .ok_or_else(|| GatewayError::NotFound("Skill not found".to_string()))?;
    Ok(Json(skill))
}

pub async fn create_or_upsert_skill_handler(
    State(state): State<AppState>,
    Json(input): Json<CreateOrUpdateSkillInput>,
) -> Result<(StatusCode, Json<SkillRecord>), GatewayError> {
    let saved = state
        .db
        .run(move |conn| queries::upsert_skill(conn, &input))
        .await?;
    Ok((StatusCode::CREATED, Json(saved)))
}

fn parse_skill_markdown_frontmatter(raw: &str) -> (Option<String>, Option<String>, String) {
    let normalized = raw.replace("\r\n", "\n");
    let trimmed = normalized.trim_start();
    if let Some(after_open) = trimmed.strip_prefix("---\n") {
        if let Some(end_idx) = after_open.find("\n---") {
            let fm = &after_open[..end_idx];
            let body = after_open[end_idx + 4..].trim_start_matches('\n').to_string();
            let mut fm_name = None;
            let mut fm_desc = None;
            for line in fm.lines() {
                if let Some((k, v)) = line.split_once(':') {
                    let key = k.trim().to_ascii_lowercase();
                    let val = v.trim().trim_matches('"').trim_matches('\'').to_string();
                    if !val.is_empty() {
                        if key == "name" {
                            fm_name = Some(val);
                        } else if key == "description" {
                            fm_desc = Some(val);
                        }
                    }
                }
            }
            return (fm_name, fm_desc, body);
        }
    }
    (None, None, normalized)
}

pub async fn upload_skill_handler(
    State(state): State<AppState>,
    Query(q): Query<UploadSkillQuery>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<(StatusCode, Json<SkillRecord>), GatewayError> {
    let content_type = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_ascii_lowercase();

    let raw_str = String::from_utf8(body.to_vec())
        .map_err(|e| GatewayError::BadRequest(format!("Skill upload must be UTF-8 text: {e}")))?;

    let input = if content_type.contains("application/json") || raw_str.trim_start().starts_with('{') {
        serde_json::from_str::<CreateOrUpdateSkillInput>(&raw_str)
            .map_err(|e| GatewayError::BadRequest(format!("Invalid skill JSON payload: {e}")))?
    } else {
        let (fm_name, fm_desc, md_body) = parse_skill_markdown_frontmatter(&raw_str);
        let name = q
            .name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or(fm_name)
            .ok_or_else(|| {
                GatewayError::BadRequest(
                    "Missing skill name: provide `?name=<skill>` or YAML frontmatter `name:`".to_string(),
                )
            })?;
        let mounted_agents = q.mounted_agents.as_deref().map(|raw| {
            raw.split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect::<Vec<_>>()
        });
        CreateOrUpdateSkillInput {
            name,
            description: q.description.or(fm_desc),
            content: if md_body.trim().is_empty() { raw_str } else { md_body },
            version: q.version,
            tags: None,
            mounted_agents,
            enabled: Some(true),
            inject_into_proxy: q.inject_into_proxy,
        }
    };

    let saved = state
        .db
        .run(move |conn| queries::upsert_skill(conn, &input))
        .await?;
    Ok((StatusCode::CREATED, Json(saved)))
}

pub async fn update_skill_handler(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Json(input): Json<CreateOrUpdateSkillInput>,
) -> Result<Json<SkillRecord>, GatewayError> {
    let updated = state
        .db
        .run(move |conn| queries::update_skill_by_id(conn, &id, &input))
        .await?
        .ok_or_else(|| GatewayError::NotFound("Skill not found".to_string()))?;
    Ok(Json(updated))
}

pub async fn mount_skill_handler(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Json(input): Json<MountSkillInput>,
) -> Result<Json<SkillRecord>, GatewayError> {
    let updated = state
        .db
        .run(move |conn| queries::mount_skill(conn, &id, &input))
        .await?
        .ok_or_else(|| GatewayError::NotFound("Skill not found".to_string()))?;
    Ok(Json(updated))
}

pub async fn delete_skill_handler(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<serde_json::Value>, GatewayError> {
    let deleted = state
        .db
        .run(move |conn| queries::delete_skill(conn, &id))
        .await?;
    if !deleted {
        return Err(GatewayError::NotFound("Skill not found".to_string()));
    }
    Ok(Json(json!({ "deleted": true })))
}

// ---------------------------------------------------------------------------
// Internal Credential Playground Chat Test Handler
// ---------------------------------------------------------------------------

pub async fn playground_chat_handler(
    State(state): State<AppState>,
    Json(input): Json<PlaygroundChatInput>,
) -> Result<Json<PlaygroundChatResult>, GatewayError> {
    if input.model.trim().is_empty() {
        return Err(GatewayError::BadRequest("model cannot be empty".to_string()));
    }
    if input.prompt.trim().is_empty() {
        return Err(GatewayError::BadRequest("prompt cannot be empty".to_string()));
    }

    let routes = state
        .db
        .run(|conn| queries::list_provider_routes_internal(conn))
        .await?;

    let selected_route = if let Some(ref rid) = input.route_id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        routes.iter().find(|r| r.route.id == *rid || r.route.name == *rid)
    } else {
        routes
            .iter()
            .find(|r| r.route.enabled && crate::routing::pattern_matches(&r.route.model_pattern, &input.model))
    };

    let (provider_name, provider_type, upstream_url_opt) = match selected_route {
        Some(r) => (
            r.route.name.clone(),
            r.route.provider_type.clone(),
            Some(r.route.upstream_base_url.clone()),
        ),
        None => ("default-passthrough".to_string(), "openai_compatible".to_string(), None),
    };

    let (raw_secret, credential_source) = if let Some(ov) = input
        .api_key_override
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        (ov.to_string(), "request_override".to_string())
    } else if let Some(route_entry) = selected_route {
        if let Some(ref stored) = route_entry.api_key_value.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            ((*stored).to_string(), format!("route_stored_key:{}", route_entry.route.name))
        } else if let Some(ref env_var) = route_entry.route.api_key_env_var.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            let val = std::env::var(env_var).map_err(|_| {
                GatewayError::Unauthorized(format!(
                    "路由 '{}' 未存储密钥且环境变量 '{}' 未设置，请在路由配置或临时密钥中填入 API Key。",
                    route_entry.route.name, env_var
                ))
            })?;
            (val, format!("env_var:{env_var}"))
        } else {
            return Err(GatewayError::Unauthorized(format!(
                "路由 '{}' 未配置 stored_key 或 api_key_env_var，请在「模型与路由」保存测试密钥或填写环境变量名。",
                route_entry.route.name
            )));
        }
    } else {
        return Err(GatewayError::BadRequest(
            "未匹配到可用的 Provider 路由且未提供 api_key_override".to_string(),
        ));
    };

    let agent_id = input
        .agent_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("playground-tester")
        .to_string();

    let mut proxy_headers = HeaderMap::new();
    proxy_headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    if provider_type == "anthropic" {
        if let Ok(hv) = HeaderValue::from_str(raw_secret.trim()) {
            proxy_headers.insert(HeaderName::from_static("x-api-key"), hv);
        }
        proxy_headers.insert(
            HeaderName::from_static("anthropic-version"),
            HeaderValue::from_static("2023-06-01"),
        );
    } else {
        let auth_val = if raw_secret.to_ascii_lowercase().starts_with("bearer ") {
            raw_secret.clone()
        } else {
            format!("Bearer {raw_secret}")
        };
        if let Ok(hv) = HeaderValue::from_str(&auth_val) {
            proxy_headers.insert(header::AUTHORIZATION, hv);
        }
    }
    if let Some(url) = upstream_url_opt {
        if let Ok(hv) = HeaderValue::from_str(&url) {
            proxy_headers.insert(HeaderName::from_static("x-upstream-base-url"), hv);
        }
    }
    if input.inject_skills == Some(false) {
        proxy_headers.insert(
            HeaderName::from_static("x-skip-skills"),
            HeaderValue::from_static("true"),
        );
    }

    let (body_json, subpath) = if provider_type == "anthropic" {
        let mut obj = json!({
            "model": input.model.trim(),
            "max_tokens": input.max_tokens.unwrap_or(1024),
            "messages": [{ "role": "user", "content": input.prompt }]
        });
        if let Some(sys) = input.system_prompt.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            obj.as_object_mut()
                .unwrap()
                .insert("system".to_string(), json!(sys));
        }
        if let Some(temp) = input.temperature {
            obj.as_object_mut()
                .unwrap()
                .insert("temperature".to_string(), json!(temp));
        }
        (obj, "v1/messages".to_string())
    } else {
        let mut msgs = Vec::new();
        if let Some(sys) = input.system_prompt.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            msgs.push(json!({ "role": "system", "content": sys }));
        }
        msgs.push(json!({ "role": "user", "content": input.prompt }));
        let mut obj = json!({
            "model": input.model.trim(),
            "messages": msgs
        });
        if let Some(temp) = input.temperature {
            obj.as_object_mut()
                .unwrap()
                .insert("temperature".to_string(), json!(temp));
        }
        if let Some(max_tok) = input.max_tokens {
            obj.as_object_mut()
                .unwrap()
                .insert("max_tokens".to_string(), json!(max_tok));
        }
        (obj, "chat/completions".to_string())
    };

    let raw_bytes = Bytes::from(serde_json::to_vec(&body_json).unwrap_or_default());
    let path_prefix = if provider_type == "anthropic" { "" } else { "/v1" };
    let uri: Uri = if provider_type == "anthropic" {
        format!("/a/{agent_id}/passthrough/anthropic/v1/messages")
            .parse()
            .unwrap_or_else(|_| Uri::from_static("/v1/messages"))
    } else {
        format!("/a/{agent_id}/v1/chat/completions")
            .parse()
            .unwrap_or_else(|_| Uri::from_static("/v1/chat/completions"))
    };

    let params = crate::proxy::ProxyRouteParams {
        agent_id: Some(agent_id),
        session_id: input
            .session_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string),
        provider_slug: if provider_type == "anthropic" {
            Some("anthropic".to_string())
        } else {
            None
        },
        subpath,
        path_prefix,
    };

    let started = std::time::Instant::now();
    let resp = crate::proxy::handle_proxy(
        state,
        None,
        Method::POST,
        uri,
        proxy_headers,
        raw_bytes,
        params,
    )
    .await?;
    let latency_ms = started.elapsed().as_millis() as i64;
    let status_code = resp.status().as_u16();
    let req_id = resp
        .headers()
        .get("x-gateway-request-id")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let sess_id = resp
        .headers()
        .get("x-gateway-session-id")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);

    let resp_bytes = to_bytes(resp.into_body(), 4 * 1024 * 1024)
        .await
        .map_err(|e| GatewayError::InternalError(format!("Failed reading playground response: {e}")))?;
    let parsed_resp = crate::parser::parse_response_payload(&resp_bytes, status_code);
    let raw_response = serde_json::from_slice::<serde_json::Value>(&resp_bytes)
        .unwrap_or_else(|_| json!({ "raw_text": String::from_utf8_lossy(&resp_bytes).to_string() }));

    let usage = if parsed_resp.prompt_tokens.is_some()
        || parsed_resp.completion_tokens.is_some()
        || parsed_resp.total_tokens.is_some()
    {
        Some(json!({
            "prompt_tokens": parsed_resp.prompt_tokens,
            "completion_tokens": parsed_resp.completion_tokens,
            "cached_tokens": parsed_resp.cached_tokens,
            "cached_output_tokens": parsed_resp.cached_output_tokens,
            "reasoning_tokens": parsed_resp.reasoning_tokens,
            "total_tokens": parsed_resp.total_tokens,
        }))
    } else {
        raw_response.get("usage").cloned()
    };

    Ok(Json(PlaygroundChatResult {
        status_code,
        latency_ms,
        model: input.model,
        provider_name,
        provider_type,
        credential_source,
        assistant_reply: parsed_resp.assistant_response.or(parsed_resp.error_message),
        request_id: req_id,
        session_id: sess_id,
        usage,
        raw_response,
    }))
}

// ---------------------------------------------------------------------------
// Gateway API `/help` Documentation Endpoint
// ---------------------------------------------------------------------------

#[derive(Deserialize, Default)]
pub struct HelpQuery {
    pub format: Option<String>,
}

pub async fn help_handler(
    Query(q): Query<HelpQuery>,
    headers: HeaderMap,
) -> Response {
    let accept = headers
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_ascii_lowercase();
    let want_json = q.format.as_deref() == Some("json")
        || (q.format.is_none() && accept.contains("application/json"));

    let endpoints = json!({
        "service": "llm-gateway",
        "docs_version": "2026-12",
        "proxy_endpoints": [
            { "method": "ANY", "path": "/v1/*", "description": "OpenAI-compatible passthrough proxy" },
            { "method": "ANY", "path": "/a/:agent_id/v1/*", "description": "Agent-attributed proxy (mounts Agent skills automatically unless X-Skip-Skills: true)" },
            { "method": "ANY", "path": "/a/:agent_id/s/:session_id/v1/*", "description": "Agent + Session scoped proxy" },
            { "method": "ANY", "path": "/passthrough/:provider/*", "description": "Native provider passthrough (anthropic / gemini / deepseek / openai)" }
        ],
        "skills_api": [
            { "method": "GET", "path": "/api/skills?agent_id=&enabled_only=", "description": "List reusable skills (optionally filtered by mounted agent_id)" },
            { "method": "POST", "path": "/api/skills", "description": "Create or upsert a skill via JSON ({ name, description, content, version, tags, mounted_agents, enabled, inject_into_proxy })" },
            { "method": "POST", "path": "/api/skills/upload", "description": "Upload a raw SKILL.md (text/markdown, supports YAML frontmatter name:/description: and ?name=&mounted_agents=a,b) or JSON" },
            { "method": "POST", "path": "/api/skills/:id/mount", "description": "Mount or unmount agents ({ agent_ids: [\"planner\", \"coder\"], mode: \"replace\"|\"add\"|\"remove\" })" },
            { "method": "PUT/DELETE", "path": "/api/skills/:id", "description": "Update or delete a skill" }
        ],
        "pricing_api": [
            { "method": "GET", "path": "/api/pricing?provider=&q=", "description": "List granular Provider x Model token pricing rules (takes precedence over route fallback)" },
            { "method": "POST", "path": "/api/pricing", "description": "Upsert single or batch Provider x Model pricing ({ provider, model_pattern, input_cost_per_1m, output_cost_per_1m, cached_input_cost_per_1m, cached_output_cost_per_1m, priority } or { items: [...] })" },
            { "method": "PUT/DELETE", "path": "/api/pricing/:id", "description": "Update or delete a specific Provider x Model pricing rule by ID" },
            { "method": "POST", "path": "/api/pricing/reset-defaults", "description": "Reset Provider x Model pricing table to built-in defaults" },
            { "method": "POST", "path": "/api/pricing/recalculate", "description": "Recalculate historical request_logs & sessions cost (including cached input/output discounts; optional { session_id })" },
            { "method": "POST", "path": "/api/providers/pricing", "description": "Dynamically update fallback route-level pricing ({ id|name|model_pattern, ... } or { items: [...] })" },
            { "method": "PATCH", "path": "/api/providers/:id/pricing", "description": "Update fallback pricing for a single provider route by ID" }
        ],
        "playground_and_logs_api": [
            { "method": "POST", "path": "/api/playground/chat", "description": "Internal chat test using route stored_key or api_key_env_var (never exposes raw secret to browser)" },
            { "method": "DELETE", "path": "/api/logs/:id", "description": "Delete a single log (by id or request_id) and automatically recompute/delete affected session" },
            { "method": "POST", "path": "/api/logs/batch-delete", "description": "Batch delete logs ({ ids: [...] }) and recompute/delete affected sessions" },
            { "method": "DELETE", "path": "/api/sessions/:session_id", "description": "Delete a session and all of its request logs" },
            { "method": "POST", "path": "/api/sessions/batch-delete", "description": "Batch delete sessions and all associated logs ({ ids: [...] })" },
            { "method": "POST", "path": "/api/logs/purge", "description": "Purge logs older than days (days <= 0 / -1 never deletes)" },
            { "method": "POST", "path": "/api/logs/purge-range", "description": "Purge logs inside [start_at/start_ms, end_at/end_ms] with dry_run support" },
            { "method": "GET", "path": "/api/logs/:id?include_bodies=false", "description": "Lazy metadata lookup; fetch full bodies via GET /api/logs/:id/body?part=response|request|both" },
            { "method": "POST", "path": "/api/sessions/regroup", "description": "Re-parse and regroup fragmented sessions" }
        ],
        "tun_api": [
            { "method": "GET", "path": "/api/tun/status", "description": "Inspect TUN state, interfaces, route plan, and Windows admin preflight" },
            { "method": "POST", "path": "/api/tun/start", "description": "Start sandbox or system TUN" },
            { "method": "POST", "path": "/api/tun/elevate", "description": "Trigger Windows UAC elevation prompt to restart gateway as Administrator with TUN auto-started" }
        ],
        "diagnostics_api": [
            { "method": "POST", "path": "/api/diagnostics/latency-probe", "description": "Run a DevTools-style per-stage latency probe across SQLite, routing, TUN/MITM, DNS, proxy chain, TCP, TLS, TTFB, and download" },
            { "method": "GET", "path": "/api/diagnostics/latency-history", "description": "List recent latency probe reports stored in memory (max 50)" },
            { "method": "DELETE", "path": "/api/diagnostics/latency-history", "description": "Clear latency probe history" },
            { "method": "GET", "path": "/api/diagnostics/recent-timings?limit=50", "description": "List recent request logs with per-stage routing_timings waterfall breakdown" }
        ],
        "antigravity_pool_api": [
            { "method": "GET", "path": "/api/antigravity/pool", "description": "Get Antigravity multi-account rotation config, masked account pool, summary, and recent switch events" },
            { "method": "PUT", "path": "/api/antigravity/config", "description": "Update rotation strategy, low_quota_threshold, 429 cooldown, auto-retry, and TUN injection settings" },
            { "method": "GET/POST", "path": "/api/antigravity/accounts", "description": "List or add Antigravity accounts (raw tokens are masked in all API responses)" },
            { "method": "PUT/DELETE", "path": "/api/antigravity/accounts/:id", "description": "Update or delete an Antigravity account" },
            { "method": "POST", "path": "/api/antigravity/accounts/:id/activate", "description": "Manually switch the active account" },
            { "method": "POST", "path": "/api/antigravity/accounts/:id/quota", "description": "Update quota directly or via raw retrieveUserQuotaSummary/fetchAvailableModels JSON (triggers auto-rotation if below threshold)" },
            { "method": "POST", "path": "/api/antigravity/accounts/:id/reset-cooldown", "description": "Clear 429 / error cooldown for an account" },
            { "method": "POST", "path": "/api/antigravity/rotate", "description": "Force rotation to the next healthy account" },
            { "method": "GET/DELETE", "path": "/api/antigravity/switches", "description": "List or clear account switch audit events" },
            { "method": "POST", "path": "/api/antigravity/simulate", "description": "Run an isolated in-memory simulation of low-quota auto-rotation and 429 failover" },
            { "method": "GET", "path": "/api/antigravity/local/status", "description": "Read-only scan status for local default/custom Antigravity account directories (never leaks raw tokens)" },
            { "method": "POST", "path": "/api/antigravity/local/sync", "description": "Auto-discover and upsert Antigravity accounts from local default directories (reports manual_input_required when none found)" }
        ]
    });

    if want_json {
        return Json(endpoints).into_response();
    }

    let md = r#"# LLM Gateway API 使用说明 (`/help`)

> 在需要结构化 JSON 输出时，可访问 `GET /help?format=json` 或携带 `Accept: application/json`。

## 1. 代理与 Skill 自动注入
- **OpenAI 兼容代理**: `POST /a/<agent_id>/v1/chat/completions`
- **会话绑定代理**: `POST /a/<agent_id>/s/<session_id>/v1/chat/completions`
- **原生 Provider 透传**: `POST /a/<agent_id>/passthrough/<provider>/v1/...`
- 当某个 Skill 挂载了 `*` 或对应 `<agent_id>` 且 `inject_into_proxy=true` 时，网关会自动将 `<mounted_skills>` 注入请求上下文（如需单次跳过，请传入请求头 `X-Skip-Skills: true`）。

## 2. Skill 上传、查询与多 Agent 挂载 API
- `GET /api/skills?agent_id=planner&enabled_only=true` — 查询所有或指定 Agent 挂载的 Skill
- `POST /api/skills/upload` — **上传 Skill 文件（支持原始 `SKILL.md` Markdown 或 JSON）**
  ```bash
  # 方式 A：直接上传带 YAML Frontmatter 的 SKILL.md 文件
  curl -X POST "http://127.0.0.1:4000/api/skills/upload?mounted_agents=antigravity,claude-code" \
    -H "Content-Type: text/markdown" \
    --data-binary @SKILL.md

  # 方式 B：JSON 创建/更新
  curl -X POST "http://127.0.0.1:4000/api/skills/upload" \
    -H "Content-Type: application/json" \
    -d '{"name":"rust-reviewer","description":"Rust code review rules","content":"Always check lifetimes and errors.","mounted_agents":["*"]}'
  ```
- `POST /api/skills/:id/mount` — **动态挂载 / 解绑 Agent**
  ```bash
  curl -X POST "http://127.0.0.1:4000/api/skills/<id>/mount" \
    -H "Content-Type: application/json" \
    -d '{"agent_ids":["antigravity","coder-agent"],"mode":"add"}'
  ```
  - `mode`: `"replace"`（替换全部）、`"add"`（追加）、`"remove"`（移除）。

## 3. Provider × Model 精细定价 API（含缓存输入 / 缓存输出单价）
- `GET /api/pricing?provider=openai&q=gpt-4o` — 查询按 Provider 与模型通配符维度维护的精细单价表（优先级高于单条路由兜底价格）。
- `POST /api/pricing` — 新增或更新单条 / 批量（`{ "items": [...] }`）Provider × Model 美元单价（$/1M Tokens）：
  ```bash
  curl -X POST "http://127.0.0.1:4000/api/pricing" \
    -H "Content-Type: application/json" \
    -d '{
      "items": [
        {
          "provider": "openai",
          "model_pattern": "gpt-4o-mini*",
          "input_cost_per_1m": 0.15,
          "output_cost_per_1m": 0.60,
          "cached_input_cost_per_1m": 0.075,
          "cached_output_cost_per_1m": 0.15,
          "priority": 25
        },
        {
          "provider": "anthropic",
          "model_pattern": "claude-opus-4*",
          "input_cost_per_1m": 15.00,
          "output_cost_per_1m": 75.00,
          "cached_input_cost_per_1m": 1.50,
          "cached_output_cost_per_1m": 18.75,
          "priority": 10
        }
      ]
    }'
  ```
- `PUT /api/pricing/:id` & `DELETE /api/pricing/:id` — 修改或删除单条模型定价。
- `POST /api/providers/pricing` & `PATCH /api/providers/:id/pricing` — 更新路由级兜底单价。

## 4. 内部凭证对话测试 & 会话日志管理 API
- `POST /api/playground/chat` — 使用路由存储密钥或环境变量发起测试对话，并返回回复、Token 用量与 `request_id`（原始密钥永不返回前端）。
- `DELETE /api/logs/:id` & `POST /api/logs/batch-delete` — 手动删除单条或批量删除请求日志，并自动重算或移除空会话。
- `DELETE /api/sessions/:session_id` & `POST /api/sessions/batch-delete` — 手动删除单个或批量删除会话及其名下全部请求日志。
- `POST /api/logs/purge` — 按保留天数清理（`days <= 0` 如 `-1` 表示永久保留，绝不自动删除）。
- `POST /api/logs/purge-range` — 按时间段精确删除（支持 `dry_run: true` 预览命中条数）。
- `GET /api/logs/:id?include_bodies=false` & `GET /api/logs/:id/body?part=response|request|both` — 懒加载大报文体。
- `POST /api/tun/elevate` — 非管理员下触发 Windows UAC 提权并自动开启宿主机 TUN。

## 5. 本机各阶段路由延迟测试 API
- `POST /api/diagnostics/latency-probe` — 按阶段测量 SQLite、归因路由、TUN 查表、MITM 证书签发、DNS、代理链、TCP、TLS、TTFB 与响应体下载延迟（支持 `transport_mode: "auto" | "direct" | "proxy_chain" | "both"` 及 `iterations: 1..5`）。
- `GET /api/diagnostics/latency-history` / `DELETE /api/diagnostics/latency-history` — 查询或清空内存中的探测历史记录（最多保留 50 条）。
- `GET /api/diagnostics/recent-timings?limit=50` — 读取最近真实请求的分阶段瀑布图数据。
"#;

    ([(header::CONTENT_TYPE, "text/markdown; charset=utf-8")], md).into_response()
}

// ---------------------------------------------------------------------------
// Latency Probe & Per-Stage Routing Profiler Handlers
// ---------------------------------------------------------------------------

#[derive(Deserialize, Default)]
pub struct RecentTimingsQuery {
    pub limit: Option<i64>,
}

pub async fn latency_probe_handler(
    State(state): State<AppState>,
    Json(input): Json<crate::diagnostics::LatencyProbeRequest>,
) -> Result<Json<crate::diagnostics::LatencyProbeReport>, GatewayError> {
    let report = crate::diagnostics::run_latency_probe(&state, &input).await?;
    if let Ok(mut history) = state.latency_history.write() {
        history.push_front(report.clone());
        while history.len() > 50 {
            history.pop_back();
        }
    }
    Ok(Json(report))
}

pub async fn list_latency_history_handler(
    State(state): State<AppState>,
) -> Result<Json<Vec<crate::diagnostics::LatencyProbeReport>>, GatewayError> {
    let items = state
        .latency_history
        .read()
        .map_err(|e| GatewayError::InternalError(format!("Latency history lock poisoned: {e}")))?
        .iter()
        .cloned()
        .collect();
    Ok(Json(items))
}

pub async fn clear_latency_history_handler(
    State(state): State<AppState>,
) -> Result<Json<serde_json::Value>, GatewayError> {
    if let Ok(mut history) = state.latency_history.write() {
        history.clear();
    }
    Ok(Json(json!({ "cleared": true })))
}

pub async fn recent_timings_handler(
    State(state): State<AppState>,
    Query(q): Query<RecentTimingsQuery>,
) -> Result<Json<Vec<crate::diagnostics::RecentRequestTimingItem>>, GatewayError> {
    let items = crate::diagnostics::list_recent_request_timings(&state, q.limit.unwrap_or(50)).await?;
    Ok(Json(items))
}

// ---------------------------------------------------------------------------
// Antigravity Multi-Account Pool & CC Switch-style Auto-Rotation Handlers
// ---------------------------------------------------------------------------

pub async fn get_antigravity_pool_handler(
    State(state): State<AppState>,
) -> Result<Json<AntigravityPoolSnapshot>, GatewayError> {
    let snap = state.antigravity_pool.get_snapshot(&state.db, 50).await?;
    Ok(Json(snap))
}

pub async fn update_antigravity_config_handler(
    State(state): State<AppState>,
    Json(input): Json<AntigravityRotationConfig>,
) -> Result<Json<AntigravityRotationConfig>, GatewayError> {
    let updated = state
        .db
        .run(move |conn| queries::update_antigravity_rotation_config(conn, &input))
        .await?;
    Ok(Json(updated))
}

pub async fn list_antigravity_accounts_handler(
    State(state): State<AppState>,
) -> Result<Json<Vec<AntigravityAccount>>, GatewayError> {
    let items = state
        .db
        .run(|conn| queries::list_antigravity_accounts(conn))
        .await?;
    Ok(Json(items))
}

pub async fn create_antigravity_account_handler(
    State(state): State<AppState>,
    Json(input): Json<CreateAntigravityAccountInput>,
) -> Result<(StatusCode, Json<AntigravityAccount>), GatewayError> {
    let created = state
        .db
        .run(move |conn| queries::create_antigravity_account(conn, &input))
        .await?;
    Ok((StatusCode::CREATED, Json(created)))
}

pub async fn update_antigravity_account_handler(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Json(input): Json<UpdateAntigravityAccountInput>,
) -> Result<Json<AntigravityAccount>, GatewayError> {
    let updated = state
        .db
        .run(move |conn| queries::update_antigravity_account(conn, &id, &input))
        .await?
        .ok_or_else(|| GatewayError::NotFound("Antigravity account not found".to_string()))?;
    Ok(Json(updated))
}

pub async fn delete_antigravity_account_handler(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<serde_json::Value>, GatewayError> {
    let deleted = state
        .db
        .run(move |conn| queries::delete_antigravity_account(conn, &id))
        .await?;
    if !deleted {
        return Err(GatewayError::NotFound(
            "Antigravity account not found".to_string(),
        ));
    }
    Ok(Json(json!({ "deleted": true })))
}

pub async fn activate_antigravity_account_handler(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<AntigravitySwitchEvent>, GatewayError> {
    let ev = state
        .antigravity_pool
        .manual_switch(&state.db, &id, Some("manual"))
        .await?;
    Ok(Json(ev))
}

pub async fn update_antigravity_account_quota_handler(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Json(input): Json<UpdateAntigravityQuotaInput>,
) -> Result<Json<crate::antigravity_pool::QuotaUpdateResult>, GatewayError> {
    let res = state
        .antigravity_pool
        .update_account_quota(&state.db, &id, &input)
        .await?;
    Ok(Json(res))
}

pub async fn reset_antigravity_account_cooldown_handler(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<AntigravityAccount>, GatewayError> {
    let acct = state
        .antigravity_pool
        .reset_account_cooldown(&state.db, &id)
        .await?;
    Ok(Json(acct))
}

#[derive(Deserialize, Default)]
pub struct RotateBody {
    pub reason: Option<String>,
}

pub async fn rotate_antigravity_account_handler(
    State(state): State<AppState>,
    body: Option<Json<RotateBody>>,
) -> Result<Json<serde_json::Value>, GatewayError> {
    let reason = body.and_then(|Json(b)| b.reason);
    let ev = state
        .antigravity_pool
        .force_rotate(&state.db, reason.as_deref())
        .await?;
    Ok(Json(json!({
        "rotated": ev.is_some(),
        "event": ev
    })))
}

#[derive(Deserialize, Default)]
pub struct SwitchesQuery {
    pub limit: Option<usize>,
}

pub async fn list_antigravity_switches_handler(
    State(state): State<AppState>,
    Query(q): Query<SwitchesQuery>,
) -> Result<Json<Vec<AntigravitySwitchEvent>>, GatewayError> {
    let lim = q.limit.unwrap_or(50);
    let items = state
        .db
        .run(move |conn| queries::list_antigravity_switch_events(conn, lim))
        .await?;
    Ok(Json(items))
}

pub async fn clear_antigravity_switches_handler(
    State(state): State<AppState>,
) -> Result<Json<serde_json::Value>, GatewayError> {
    let deleted = state
        .db
        .run(|conn| queries::clear_antigravity_switch_events(conn))
        .await?;
    Ok(Json(json!({ "deleted": deleted })))
}

pub async fn simulate_antigravity_rotation_handler(
    State(state): State<AppState>,
    Json(input): Json<AntigravitySimulationInput>,
) -> Result<Json<AntigravitySimulationReport>, GatewayError> {
    let report = state.antigravity_pool.run_simulation(&input);
    Ok(Json(report))
}

#[derive(Deserialize, Default)]
pub struct LocalDiscoveryQuery {
    pub local_dir: Option<String>,
    pub only_custom: Option<bool>,
}

pub async fn antigravity_local_status_handler(
    State(state): State<AppState>,
    Query(q): Query<LocalDiscoveryQuery>,
) -> Result<Json<LocalAccountDiscoveryStatus>, GatewayError> {
    let status = state
        .antigravity_pool
        .inspect_local_accounts(
            &state.db,
            q.local_dir.as_deref(),
            q.only_custom.unwrap_or(false),
        )
        .await?;
    Ok(Json(status))
}

pub async fn antigravity_local_sync_handler(
    State(state): State<AppState>,
    body: Option<Json<LocalAccountSyncRequest>>,
) -> Result<Json<LocalAccountSyncReport>, GatewayError> {
    let req = body.map(|Json(b)| b).unwrap_or_default();
    let report = state
        .antigravity_pool
        .sync_local_accounts(&state.db, req.local_dir.as_deref(), req.only_custom)
        .await?;
    Ok(Json(report))
}
