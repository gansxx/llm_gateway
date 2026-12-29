pub mod admin;
pub mod antigravity_local;
pub mod antigravity_pool;
pub mod attribution;
pub mod config;
pub mod db;
pub mod diagnostics;
pub mod error;
pub mod parser;
pub mod proxy;
pub mod routing;
pub mod tun;

use std::collections::VecDeque;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use axum::extract::DefaultBodyLimit;
use axum::routing::{any, delete, get, post, put};
use axum::Router;
use tower_http::cors::CorsLayer;

use crate::antigravity_pool::AntigravityPoolManager;
use crate::config::GatewayEnvConfig;
use crate::db::Database;
use crate::diagnostics::LatencyProbeReport;
use crate::tun::TunManager;

/// Shared application state cloned into Axum handlers.
#[derive(Clone)]
pub struct AppState {
    pub db: Database,
    pub http_client: reqwest::Client,
    pub env_config: GatewayEnvConfig,
    pub fingerprint_salt: String,
    pub tun: TunManager,
    pub antigravity_pool: AntigravityPoolManager,
    pub latency_history: Arc<RwLock<VecDeque<LatencyProbeReport>>>,
}

impl AppState {
    pub fn new(db: Database, env_config: GatewayEnvConfig, fingerprint_salt: String) -> anyhow::Result<Self> {
        let http_client = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(15))
            .timeout(Duration::from_secs(300))
            .build()?;

        let antigravity_pool = AntigravityPoolManager::new();
        let tun = TunManager::new(
            &fingerprint_salt,
            env_config.host.clone(),
            env_config.port,
            antigravity_pool.clone(),
        );

        Ok(Self {
            db,
            http_client,
            env_config,
            fingerprint_salt,
            tun,
            antigravity_pool,
            latency_history: Arc::new(RwLock::new(VecDeque::with_capacity(50))),
        })
    }
}

/// Construct the complete Axum router containing Dashboard, Admin API, and LLM Proxy endpoints.
pub fn build_router(state: AppState) -> Router {
    let proxy_router = Router::new()
        .route("/v1/*subpath", any(proxy::proxy_v1_handler))
        .route("/a/:agent_id/v1/*subpath", any(proxy::proxy_agent_v1_handler))
        .route(
            "/a/:agent_id/s/:session_id/v1/*subpath",
            any(proxy::proxy_agent_session_v1_handler),
        )
        .route(
            "/passthrough/:provider/*subpath",
            any(proxy::proxy_passthrough_handler),
        )
        .route(
            "/a/:agent_id/passthrough/:provider/*subpath",
            any(proxy::proxy_agent_passthrough_handler),
        )
        .route(
            "/a/:agent_id/s/:session_id/passthrough/:provider/*subpath",
            any(proxy::proxy_agent_session_passthrough_handler),
        )
        .layer(DefaultBodyLimit::max(32 * 1024 * 1024));

    let admin_router = Router::new()
        .route("/api/health", get(admin::health_check))
        .route("/api/stats/overview", get(admin::stats_overview))
        .route("/api/stats/timeseries", get(admin::stats_timeseries))
        .route("/api/stats/models", get(admin::stats_models))
        .route("/api/stats/agents", get(admin::stats_agents))
        .route("/api/stats/credentials", get(admin::stats_credentials))
        .route("/api/logs", get(admin::list_logs_handler))
        .route("/api/logs/export", get(admin::export_logs_handler))
        .route("/api/logs/batch-delete", post(admin::batch_delete_logs_handler))
        .route("/api/logs/purge", post(admin::purge_logs_handler))
        .route("/api/logs/purge-range", post(admin::purge_logs_range_handler))
        .route(
            "/api/logs/:id",
            get(admin::get_log_handler).delete(admin::delete_log_handler),
        )
        .route("/api/logs/:id/body", get(admin::get_log_body_handler))
        .route("/api/sessions", get(admin::list_sessions_handler))
        .route("/api/sessions/regroup", post(admin::regroup_sessions_handler))
        .route(
            "/api/sessions/batch-delete",
            post(admin::batch_delete_sessions_handler),
        )
        .route(
            "/api/sessions/:session_id",
            get(admin::get_session_handler)
                .patch(admin::update_session_handler)
                .delete(admin::delete_session_handler),
        )
        .route("/api/traces/:trace_id", get(admin::get_trace_handler))
        .route(
            "/api/agents",
            get(admin::list_agents_handler).post(admin::create_agent_handler),
        )
        .route(
            "/api/agents/:agent_id",
            put(admin::update_agent_handler).delete(admin::delete_agent_handler),
        )
        .route(
            "/api/providers",
            get(admin::list_providers_handler).post(admin::create_provider_handler),
        )
        .route(
            "/api/providers/pricing",
            post(admin::batch_update_pricing_handler),
        )
        .route(
            "/api/providers/:id/pricing",
            axum::routing::patch(admin::update_single_pricing_handler),
        )
        .route(
            "/api/providers/:id",
            put(admin::update_provider_handler).delete(admin::delete_provider_handler),
        )
        .route(
            "/api/pricing",
            get(admin::list_model_pricing_handler).post(admin::upsert_model_pricing_handler),
        )
        .route(
            "/api/pricing/reset-defaults",
            post(admin::reset_model_pricing_handler),
        )
        .route(
            "/api/pricing/recalculate",
            post(admin::recalculate_costs_handler),
        )
        .route(
            "/api/pricing/:id",
            put(admin::update_model_pricing_handler).delete(admin::delete_model_pricing_handler),
        )
        .route(
            "/api/skills",
            get(admin::list_skills_handler).post(admin::create_or_upsert_skill_handler),
        )
        .route("/api/skills/upload", post(admin::upload_skill_handler))
        .route(
            "/api/skills/:id",
            get(admin::get_skill_handler)
                .put(admin::update_skill_handler)
                .delete(admin::delete_skill_handler),
        )
        .route("/api/skills/:id/mount", post(admin::mount_skill_handler))
        .route("/api/playground/chat", post(admin::playground_chat_handler))
        .route("/help", get(admin::help_handler))
        .route("/api/help", get(admin::help_handler))
        .route(
            "/api/settings",
            get(admin::get_settings_handler).put(admin::update_settings_handler),
        )
        // Local TUN Capture, Routing Policies & Sandbox Simulator APIs
        .route("/api/tun/status", get(admin::tun_status_handler))
        .route(
            "/api/tun/config",
            get(admin::get_tun_config_handler).put(admin::update_tun_config_handler),
        )
        .route("/api/tun/start", post(admin::tun_start_handler))
        .route("/api/tun/elevate", post(admin::tun_elevate_handler))
        .route("/api/tun/stop", post(admin::tun_stop_handler))
        .route(
            "/api/tun/rules",
            get(admin::list_tun_rules_handler).post(admin::create_tun_rule_handler),
        )
        .route(
            "/api/tun/rules/reset-defaults",
            post(admin::reset_tun_rules_handler),
        )
        .route(
            "/api/tun/rules/:id",
            put(admin::update_tun_rule_handler).delete(admin::delete_tun_rule_handler),
        )
        .route("/api/tun/simulate", post(admin::tun_simulate_handler))
        .route(
            "/api/tun/flows",
            get(admin::list_tun_flows_handler).delete(admin::clear_tun_flows_handler),
        )
        .route(
            "/api/tun/pinning-bypasses",
            delete(admin::clear_tun_pinning_bypasses_handler),
        )
        .route(
            "/api/tun/ingest-capture",
            post(admin::tun_ingest_capture_handler),
        )
        .route("/api/tun/ca.crt", get(admin::tun_download_ca_handler))
        .route("/api/tun/ca/persist", post(admin::tun_persist_ca_handler))
        // Latency Probe & Per-Stage Routing Profiler APIs
        .route(
            "/api/diagnostics/latency-probe",
            post(admin::latency_probe_handler),
        )
        .route(
            "/api/diagnostics/latency-history",
            get(admin::list_latency_history_handler).delete(admin::clear_latency_history_handler),
        )
        .route(
            "/api/diagnostics/recent-timings",
            get(admin::recent_timings_handler),
        )
        // Antigravity Multi-Account Pool & CC Switch-style Auto-Rotation APIs
        .route(
            "/api/antigravity/pool",
            get(admin::get_antigravity_pool_handler),
        )
        .route(
            "/api/antigravity/config",
            put(admin::update_antigravity_config_handler),
        )
        .route(
            "/api/antigravity/accounts",
            get(admin::list_antigravity_accounts_handler)
                .post(admin::create_antigravity_account_handler),
        )
        .route(
            "/api/antigravity/accounts/:id",
            put(admin::update_antigravity_account_handler)
                .delete(admin::delete_antigravity_account_handler),
        )
        .route(
            "/api/antigravity/accounts/:id/activate",
            post(admin::activate_antigravity_account_handler),
        )
        .route(
            "/api/antigravity/accounts/:id/quota",
            post(admin::update_antigravity_account_quota_handler),
        )
        .route(
            "/api/antigravity/accounts/:id/reset-cooldown",
            post(admin::reset_antigravity_account_cooldown_handler),
        )
        .route(
            "/api/antigravity/rotate",
            post(admin::rotate_antigravity_account_handler),
        )
        .route(
            "/api/antigravity/switches",
            get(admin::list_antigravity_switches_handler)
                .delete(admin::clear_antigravity_switches_handler),
        )
        .route(
            "/api/antigravity/simulate",
            post(admin::simulate_antigravity_rotation_handler),
        )
        .route(
            "/api/antigravity/local/status",
            get(admin::antigravity_local_status_handler),
        )
        .route(
            "/api/antigravity/local/sync",
            post(admin::antigravity_local_sync_handler),
        );

    let dashboard_router = Router::new()
        .route("/", get(admin::serve_dashboard_index))
        .route("/styles.css", get(admin::serve_dashboard_css))
        .route("/app.js", get(admin::serve_dashboard_js));

    Router::new()
        .merge(proxy_router)
        .merge(admin_router)
        .merge(dashboard_router)
        .layer(CorsLayer::permissive())
        .with_state(state)
}
