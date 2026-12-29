pub mod models;
pub mod queries;

use std::path::Path;
use std::sync::{Arc, Mutex};

use anyhow::Context;
use chrono::Utc;
use rusqlite::{params, Connection};
use uuid::Uuid;

use crate::db::models::{AntigravityRotationConfig, GatewaySettings, TunConfig};
use crate::error::GatewayError;

/// Thread-safe SQLite database wrapper executing blocking SQLite operations on Tokio's blocking pool.
#[derive(Clone)]
pub struct Database {
    conn: Arc<Mutex<Connection>>,
}

impl Database {
    /// Open (or create) the SQLite database at `path`, configure WAL pragmas, run migrations, and seed defaults.
    pub fn open(path: &Path) -> anyhow::Result<Self> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent).with_context(|| {
                    format!("Failed to create database directory: {}", parent.display())
                })?;
            }
        }

        let conn = Connection::open(path)
            .with_context(|| format!("Failed to open SQLite database at {}", path.display()))?;

        conn.execute_batch(
            "
            PRAGMA journal_mode = WAL;
            PRAGMA synchronous = NORMAL;
            PRAGMA foreign_keys = ON;
            PRAGMA busy_timeout = 5000;
            ",
        )?;

        run_migrations(&conn)?;
        seed_defaults(&conn)?;

        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    /// Execute a closure against the SQLite connection on Tokio's blocking thread pool.
    pub async fn run<F, T>(&self, f: F) -> Result<T, GatewayError>
    where
        F: FnOnce(&mut Connection) -> Result<T, GatewayError> + Send + 'static,
        T: Send + 'static,
    {
        let conn = Arc::clone(&self.conn);
        tokio::task::spawn_blocking(move || {
            let mut guard = conn
                .lock()
                .map_err(|e| GatewayError::DatabaseError(format!("SQLite mutex poisoned: {e}")))?;
            f(&mut guard)
        })
        .await
        .map_err(|e| GatewayError::InternalError(format!("Blocking DB task failed: {e}")))?
    }

    /// Ensure a stable salt exists in `gateway_settings` (or override with `env_salt` if provided).
    pub fn resolve_fingerprint_salt(&self, env_salt: Option<&str>) -> anyhow::Result<String> {
        if let Some(salt) = env_salt {
            if !salt.trim().is_empty() {
                return Ok(salt.trim().to_string());
            }
        }

        let guard = self
            .conn
            .lock()
            .map_err(|e| anyhow::anyhow!("SQLite mutex poisoned: {e}"))?;

        let existing: Option<String> = guard
            .query_row(
                "SELECT value_json FROM gateway_settings WHERE key = 'fingerprint_salt'",
                [],
                |row| row.get(0),
            )
            .ok();

        if let Some(raw) = existing {
            if let Ok(parsed) = serde_json::from_str::<String>(&raw) {
                if !parsed.is_empty() {
                    return Ok(parsed);
                }
            }
        }

        let new_salt = format!("gw-salt-{}", Uuid::new_v4());
        let now = Utc::now().to_rfc3339();
        let val_json = serde_json::to_string(&new_salt)?;
        guard.execute(
            "INSERT INTO gateway_settings (key, value_json, updated_at)
             VALUES ('fingerprint_salt', ?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json, updated_at = excluded.updated_at",
            params![val_json, now],
        )?;
        Ok(new_salt)
    }
}

fn run_migrations(conn: &Connection) -> anyhow::Result<()> {
    conn.execute_batch(
        "
        CREATE TABLE IF NOT EXISTS request_logs (
            id TEXT PRIMARY KEY,
            request_id TEXT NOT NULL,
            created_at TEXT NOT NULL,
            created_at_ms INTEGER NOT NULL,
            session_id TEXT NOT NULL,
            trace_id TEXT NOT NULL,
            parent_span_id TEXT,
            span_id TEXT NOT NULL,
            turn_index INTEGER NOT NULL DEFAULT 1,
            agent_id TEXT NOT NULL,
            agent_name TEXT,
            agent_role TEXT,
            agent_resolution_source TEXT NOT NULL,
            credential_fingerprint TEXT NOT NULL,
            credential_hint TEXT NOT NULL,
            auth_mode TEXT NOT NULL,
            end_user_id TEXT,
            client_ip TEXT,
            user_agent TEXT,
            provider TEXT NOT NULL,
            upstream_url TEXT NOT NULL,
            endpoint TEXT NOT NULL,
            http_method TEXT NOT NULL,
            requested_model TEXT,
            resolved_model TEXT,
            is_stream INTEGER NOT NULL DEFAULT 0,
            status_code INTEGER NOT NULL,
            status TEXT NOT NULL,
            error_message TEXT,
            latency_ms INTEGER NOT NULL,
            ttft_ms INTEGER,
            prompt_tokens INTEGER,
            completion_tokens INTEGER,
            total_tokens INTEGER,
            cached_tokens INTEGER,
            cached_output_tokens INTEGER,
            reasoning_tokens INTEGER,
            estimated_cost_usd REAL,
            system_prompt TEXT,
            last_user_message TEXT,
            assistant_response TEXT,
            tool_calls_json TEXT,
            request_messages_json TEXT,
            request_body_json TEXT,
            response_body_json TEXT,
            request_headers_json TEXT NOT NULL,
            custom_metadata_json TEXT,
            tags_json TEXT
        );

        CREATE INDEX IF NOT EXISTS idx_logs_created_at ON request_logs(created_at_ms DESC);
        CREATE INDEX IF NOT EXISTS idx_logs_session ON request_logs(session_id, created_at_ms ASC);
        CREATE INDEX IF NOT EXISTS idx_logs_trace ON request_logs(trace_id, created_at_ms ASC);
        CREATE INDEX IF NOT EXISTS idx_logs_agent ON request_logs(agent_id, created_at_ms DESC);
        CREATE INDEX IF NOT EXISTS idx_logs_cred ON request_logs(credential_fingerprint, agent_id);
        CREATE INDEX IF NOT EXISTS idx_logs_model ON request_logs(requested_model);
        CREATE INDEX IF NOT EXISTS idx_logs_status ON request_logs(status);

        CREATE TABLE IF NOT EXISTS sessions (
            session_id TEXT PRIMARY KEY,
            title TEXT,
            agent_id TEXT NOT NULL,
            credential_fingerprint TEXT NOT NULL,
            credential_hint TEXT NOT NULL,
            primary_model TEXT,
            started_at TEXT NOT NULL,
            last_seen_at TEXT NOT NULL,
            request_count INTEGER NOT NULL DEFAULT 0,
            total_prompt_tokens INTEGER NOT NULL DEFAULT 0,
            total_completion_tokens INTEGER NOT NULL DEFAULT 0,
            total_tokens INTEGER NOT NULL DEFAULT 0,
            total_cost_usd REAL NOT NULL DEFAULT 0.0,
            error_count INTEGER NOT NULL DEFAULT 0,
            metadata_json TEXT
        );

        CREATE INDEX IF NOT EXISTS idx_sessions_last_seen ON sessions(last_seen_at DESC);
        CREATE INDEX IF NOT EXISTS idx_sessions_agent ON sessions(agent_id, last_seen_at DESC);
        CREATE INDEX IF NOT EXISTS idx_sessions_cred ON sessions(credential_fingerprint);

        CREATE TABLE IF NOT EXISTS agents (
            agent_id TEXT PRIMARY KEY,
            display_name TEXT,
            role TEXT,
            description TEXT,
            auto_discovered INTEGER NOT NULL DEFAULT 1,
            default_tags_json TEXT,
            created_at TEXT NOT NULL,
            last_seen_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS provider_routes (
            id TEXT PRIMARY KEY,
            name TEXT NOT NULL UNIQUE,
            model_pattern TEXT NOT NULL,
            provider_type TEXT NOT NULL,
            upstream_base_url TEXT NOT NULL,
            auth_mode TEXT NOT NULL DEFAULT 'passthrough',
            api_key_env_var TEXT,
            api_key_value TEXT,
            input_cost_per_1m REAL,
            output_cost_per_1m REAL,
            cached_input_cost_per_1m REAL,
            cached_output_cost_per_1m REAL,
            priority INTEGER NOT NULL DEFAULT 100,
            enabled INTEGER NOT NULL DEFAULT 1,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS gateway_settings (
            key TEXT PRIMARY KEY,
            value_json TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS tun_routing_rules (
            id TEXT PRIMARY KEY,
            name TEXT NOT NULL UNIQUE,
            priority INTEGER NOT NULL DEFAULT 100,
            enabled INTEGER NOT NULL DEFAULT 1,
            action TEXT NOT NULL,
            capture_mode TEXT NOT NULL DEFAULT 'tun_mitm',
            agent_id TEXT,
            process_patterns TEXT NOT NULL DEFAULT '*',
            domain_patterns TEXT NOT NULL DEFAULT '*',
            cidr_patterns TEXT NOT NULL DEFAULT '*',
            port_patterns TEXT NOT NULL DEFAULT '80,443,4000,8080,11434',
            protocol TEXT NOT NULL DEFAULT 'tcp',
            description TEXT,
            is_builtin INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_tun_rules_priority ON tun_routing_rules(priority ASC, name ASC);

        CREATE TABLE IF NOT EXISTS skills (
            id TEXT PRIMARY KEY,
            name TEXT NOT NULL UNIQUE,
            description TEXT,
            content TEXT NOT NULL,
            version TEXT NOT NULL DEFAULT '1.0.0',
            tags_json TEXT,
            mounted_agents_json TEXT NOT NULL DEFAULT '[\"*\"]',
            enabled INTEGER NOT NULL DEFAULT 1,
            inject_into_proxy INTEGER NOT NULL DEFAULT 1,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS model_pricing (
            id TEXT PRIMARY KEY,
            provider TEXT NOT NULL,
            model_pattern TEXT NOT NULL,
            input_cost_per_1m REAL NOT NULL,
            output_cost_per_1m REAL NOT NULL,
            cached_input_cost_per_1m REAL,
            cached_output_cost_per_1m REAL,
            priority INTEGER NOT NULL DEFAULT 100,
            enabled INTEGER NOT NULL DEFAULT 1,
            notes TEXT,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            UNIQUE(provider, model_pattern)
        );

        CREATE INDEX IF NOT EXISTS idx_model_pricing_provider_priority
            ON model_pricing(provider, priority ASC, model_pattern ASC);

        CREATE TABLE IF NOT EXISTS antigravity_accounts (
            id TEXT PRIMARY KEY,
            name TEXT NOT NULL UNIQUE,
            email TEXT,
            project_id TEXT,
            access_token TEXT NOT NULL,
            refresh_token TEXT,
            token_expires_at TEXT,
            quota_5h_remaining REAL NOT NULL DEFAULT 1.0,
            quota_weekly_remaining REAL NOT NULL DEFAULT 1.0,
            quota_reset_at TEXT,
            quota_per_model_json TEXT,
            priority INTEGER NOT NULL DEFAULT 100,
            enabled INTEGER NOT NULL DEFAULT 1,
            status TEXT NOT NULL DEFAULT 'standby',
            cooldown_until TEXT,
            consecutive_errors INTEGER NOT NULL DEFAULT 0,
            total_requests INTEGER NOT NULL DEFAULT 0,
            total_switches_in INTEGER NOT NULL DEFAULT 0,
            last_used_at TEXT,
            last_quota_checked_at TEXT,
            last_error TEXT,
            notes TEXT,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_ag_accounts_priority
            ON antigravity_accounts(priority ASC, created_at ASC);

        CREATE TABLE IF NOT EXISTS antigravity_switch_events (
            id TEXT PRIMARY KEY,
            created_at TEXT NOT NULL,
            from_account_id TEXT,
            from_account_name TEXT,
            to_account_id TEXT NOT NULL,
            to_account_name TEXT NOT NULL,
            reason TEXT NOT NULL,
            trigger_quota_before REAL,
            target_quota_after REAL,
            model TEXT,
            request_id TEXT,
            detail TEXT NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_ag_switches_created
            ON antigravity_switch_events(created_at DESC);
        ",
    )?;

    ensure_column_exists(conn, "request_logs", "cached_output_tokens", "INTEGER")?;
    ensure_column_exists(conn, "provider_routes", "cached_input_cost_per_1m", "REAL")?;
    ensure_column_exists(conn, "provider_routes", "cached_output_cost_per_1m", "REAL")?;
    Ok(())
}

fn ensure_column_exists(
    conn: &Connection,
    table: &str,
    column: &str,
    col_type: &str,
) -> anyhow::Result<()> {
    let mut stmt = conn.prepare(&format!("PRAGMA table_info({table})"))?;
    let mut rows = stmt.query([])?;
    let mut found = false;
    while let Some(row) = rows.next()? {
        let name: String = row.get(1)?;
        if name.eq_ignore_ascii_case(column) {
            found = true;
            break;
        }
    }
    if !found {
        conn.execute(
            &format!("ALTER TABLE {table} ADD COLUMN {column} {col_type}"),
            [],
        )?;
    }
    Ok(())
}

fn seed_defaults(conn: &Connection) -> anyhow::Result<()> {
    let now = Utc::now().to_rfc3339();

    // Seed gateway_settings if config is not present
    let has_config: i64 = conn.query_row(
        "SELECT COUNT(*) FROM gateway_settings WHERE key = 'gateway_config'",
        [],
        |row| row.get(0),
    )?;

    if has_config == 0 {
        let default_settings = GatewaySettings::default();
        let json = serde_json::to_string(&default_settings)?;
        conn.execute(
            "INSERT INTO gateway_settings (key, value_json, updated_at) VALUES ('gateway_config', ?1, ?2)",
            params![json, now],
        )?;
    }

    // Seed default passthrough provider routes if table is empty
    let route_count: i64 =
        conn.query_row("SELECT COUNT(*) FROM provider_routes", [], |row| row.get(0))?;

    if route_count == 0 {
        let seeds: Vec<(
            &str,
            &str,
            &str,
            &str,
            &str,
            Option<f64>,
            Option<f64>,
            Option<f64>,
            Option<f64>,
            i64,
        )> = vec![
            (
                "route-openai-gpt",
                "openai-passthrough",
                "gpt-*",
                "openai_compatible",
                "https://api.openai.com",
                Some(2.50),
                Some(10.00),
                Some(1.25),
                Some(2.50),
                10,
            ),
            (
                "route-antigravity",
                "antigravity",
                "gemini-4-*,*carbon*,*neon*,*hydrogen*,*argon*",
                "openai_compatible",
                "https://generativelanguage.googleapis.com/v1beta/openai",
                Some(3.00),
                Some(15.00),
                Some(0.15),
                Some(3.75),
                15,
            ),
            (
                "route-openai-reasoning",
                "openai-reasoning-passthrough",
                "o1*,o3*,o4*",
                "openai_compatible",
                "https://api.openai.com",
                Some(10.00),
                Some(40.00),
                Some(2.50),
                Some(10.00),
                20,
            ),
            (
                "route-anthropic-claude",
                "anthropic-passthrough",
                "claude-*",
                "anthropic",
                "https://api.anthropic.com",
                Some(3.00),
                Some(15.00),
                Some(0.30),
                Some(3.75),
                30,
            ),
            (
                "route-deepseek",
                "deepseek-passthrough",
                "deepseek-*",
                "openai_compatible",
                "https://api.deepseek.com",
                Some(0.27),
                Some(1.10),
                Some(0.07),
                Some(0.27),
                40,
            ),
            (
                "route-gemini-openai",
                "gemini-passthrough",
                "gemini-*",
                "openai_compatible",
                "https://generativelanguage.googleapis.com/v1beta/openai",
                Some(1.25),
                Some(10.00),
                Some(0.31),
                Some(2.50),
                50,
            ),
            (
                "route-default-catchall",
                "default-passthrough",
                "*",
                "openai_compatible",
                "https://api.openai.com",
                None,
                None,
                None,
                None,
                999,
            ),
        ];

        for (id, name, pattern, ptype, url, in_cost, out_cost, cin_cost, cout_cost, priority) in seeds {
            conn.execute(
                "INSERT INTO provider_routes (
                    id, name, model_pattern, provider_type, upstream_base_url,
                    auth_mode, api_key_env_var, api_key_value,
                    input_cost_per_1m, output_cost_per_1m,
                    cached_input_cost_per_1m, cached_output_cost_per_1m,
                    priority, enabled, created_at, updated_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, 'passthrough', NULL, NULL, ?6, ?7, ?8, ?9, ?10, 1, ?11, ?11)",
                params![id, name, pattern, ptype, url, in_cost, out_cost, cin_cost, cout_cost, priority, now],
            )?;
        }
    } else {
        // Backfill cache pricing on built-in routes if not yet configured
        let defaults = [
            ("route-openai-gpt", 2.50f64, 10.00f64, 1.25f64, 2.50f64),
            ("route-openai-reasoning", 10.00, 40.00, 2.50, 10.00),
            ("route-anthropic-claude", 3.00, 15.00, 0.30, 3.75),
            ("route-deepseek", 0.27, 1.10, 0.07, 0.27),
            ("route-gemini-openai", 1.25, 10.00, 0.31, 2.50),
        ];
        for (id, in_c, out_c, cin_c, cout_c) in defaults {
            let _ = conn.execute(
                "UPDATE provider_routes
                 SET input_cost_per_1m = COALESCE(input_cost_per_1m, ?2),
                     output_cost_per_1m = COALESCE(output_cost_per_1m, ?3),
                     cached_input_cost_per_1m = COALESCE(cached_input_cost_per_1m, ?4),
                     cached_output_cost_per_1m = COALESCE(cached_output_cost_per_1m, ?5),
                     updated_at = ?6
                 WHERE id = ?1
                   AND (cached_input_cost_per_1m IS NULL OR cached_output_cost_per_1m IS NULL)",
                params![id, in_c, out_c, cin_c, cout_c, now],
            );
        }
        // Ensure `antigravity` route exists on existing databases too
        let _ = conn.execute(
            "INSERT INTO provider_routes (
                id, name, model_pattern, provider_type, upstream_base_url,
                auth_mode, api_key_env_var, api_key_value,
                input_cost_per_1m, output_cost_per_1m,
                cached_input_cost_per_1m, cached_output_cost_per_1m,
                priority, enabled, created_at, updated_at
             ) VALUES (
                'route-antigravity',
                'antigravity',
                'gemini-4-*,*carbon*,*neon*,*hydrogen*,*argon*',
                'openai_compatible',
                'https://generativelanguage.googleapis.com/v1beta/openai',
                'passthrough',
                NULL,
                NULL,
                3.00,
                15.00,
                0.15,
                3.75,
                15,
                1,
                ?1,
                ?1
             )
             ON CONFLICT(name) DO NOTHING",
            params![now],
        );
    }

    // Seed tun_config if not present
    let has_tun_config: i64 = conn.query_row(
        "SELECT COUNT(*) FROM gateway_settings WHERE key = 'tun_config'",
        [],
        |row| row.get(0),
    )?;

    if has_tun_config == 0 {
        let default_tun = TunConfig::default();
        let json = serde_json::to_string(&default_tun)?;
        conn.execute(
            "INSERT INTO gateway_settings (key, value_json, updated_at) VALUES ('tun_config', ?1, ?2)",
            params![json, now],
        )?;
    }

    // Seed antigravity_rotation_config if not present
    let has_ag_rotation: i64 = conn.query_row(
        "SELECT COUNT(*) FROM gateway_settings WHERE key = 'antigravity_rotation_config'",
        [],
        |row| row.get(0),
    )?;
    if has_ag_rotation == 0 {
        let default_rot = AntigravityRotationConfig::default();
        let json = serde_json::to_string(&default_rot)?;
        conn.execute(
            "INSERT INTO gateway_settings (key, value_json, updated_at) VALUES ('antigravity_rotation_config', ?1, ?2)",
            params![json, now],
        )?;
    }

    // Seed default TUN routing rules if table is empty
    let tun_rule_count: i64 =
        conn.query_row("SELECT COUNT(*) FROM tun_routing_rules", [], |row| row.get(0))?;
    if tun_rule_count == 0 {
        seed_default_tun_rules(conn)?;
    } else {
        // Auto-upgrade legacy built-in Antigravity pattern so `language_server.exe` is matched
        let _ = conn.execute(
            "UPDATE tun_routing_rules
             SET process_patterns = 'antigravity*,*antigravity*,language_server*,*language_server*',
                 updated_at = ?1
             WHERE id = 'tun-rule-antigravity'
               AND process_patterns LIKE '%language_server_windows%'
               AND process_patterns NOT LIKE '%language_server*%'",
            params![now],
        );
        // Auto-upgrade legacy built-in Antigravity domain_patterns so non-chat telemetry/auth/config hosts
        // are excluded in favor of actual LLM conversation endpoints, and seed telemetry exclusion rule.
        let _ = conn.execute(
            "UPDATE tun_routing_rules
             SET domain_patterns = '*cloudcode*.googleapis.com,cloudcode-pa.googleapis.com,daily-cloudcode-pa.googleapis.com,generativelanguage.googleapis.com,*aiplatform.googleapis.com,api.openai.com,api.anthropic.com',
                 description = '仅捕获 Antigravity 及其语言服务器 (language_server.exe) 的大模型对话与推理 API 流量（排除远端日志与元数据域，屏蔽 UDP/443 QUIC 自动降级 TCP）',
                 updated_at = ?1
             WHERE id = 'tun-rule-antigravity'
               AND (
                    domain_patterns = '*googleapis.com,*cloudcode*,*antigravity*,api.openai.com,api.anthropic.com'
                 OR domain_patterns = '*googleapis.com,*cloudcode*,*antigravity*,*google.com,*googleusercontent.com,*generativelanguage*,api.openai.com,api.anthropic.com'
               )",
            params![now],
        );
        let _ = conn.execute(
            "INSERT INTO tun_routing_rules (
                id, name, priority, enabled, action, capture_mode, agent_id,
                process_patterns, domain_patterns, cidr_patterns, port_patterns,
                protocol, description, is_builtin, created_at, updated_at
             ) VALUES (
                'tun-rule-exclude-telemetry',
                '排除远端日志 / 遥测 / 账号与静态元数据采集',
                5,
                1,
                'direct_next_hop',
                'l4_passthrough',
                NULL,
                '*',
                'play.googleapis.com,www.googleapis.com,oauth2.googleapis.com,accounts.google.com,*.accounts.google.com,openidconnect.googleapis.com,sts.googleapis.com,iamcredentials.googleapis.com,oauthaccountmanager.googleapis.com,apis.google.com,people.googleapis.com,logging.googleapis.com,firebaselogging*.googleapis.com,crashlytics*.googleapis.com,aicode.googleapis.com,*.googleusercontent.com,*auto-updater*,statsig.anthropic.com,*.statsig.com,*.sentry.io,sentry.io,telemetry.*,*.telemetry.*',
                '*',
                '*',
                'any',
                '优先直连放行无关 Agent 对话的远端 /log 上报、遥测埋点、实验配置拉取、OAuth 登录认证与用户信息、头像与自动更新流量，不解密且不入库',
                1,
                ?1,
                ?1
             )
             ON CONFLICT(id) DO NOTHING",
            params![now],
        );
        // Idempotently expand existing built-in telemetry/OAuth bypass rule with full Google OAuth domains
        let _ = conn.execute(
            "UPDATE tun_routing_rules
             SET domain_patterns = 'play.googleapis.com,www.googleapis.com,oauth2.googleapis.com,accounts.google.com,*.accounts.google.com,openidconnect.googleapis.com,sts.googleapis.com,iamcredentials.googleapis.com,oauthaccountmanager.googleapis.com,apis.google.com,people.googleapis.com,logging.googleapis.com,firebaselogging*.googleapis.com,crashlytics*.googleapis.com,aicode.googleapis.com,*.googleusercontent.com,*auto-updater*,statsig.anthropic.com,*.statsig.com,*.sentry.io,sentry.io,telemetry.*,*.telemetry.*',
                 description = '优先直连放行无关 Agent 对话的远端 /log 上报、遥测埋点、实验配置拉取、OAuth 登录认证与用户信息、头像与自动更新流量，不解密且不入库',
                 updated_at = ?1
             WHERE id = 'tun-rule-exclude-telemetry'
               AND domain_patterns NOT LIKE '%openidconnect.googleapis.com%'",
            params![now],
        );
    }

    // Seed granular Provider x Model pricing table if empty
    let pricing_count: i64 =
        conn.query_row("SELECT COUNT(*) FROM model_pricing", [], |row| row.get(0))?;
    if pricing_count == 0 {
        seed_default_model_pricing(conn)?;
    }

    Ok(())
}

/// Insert built-in granular Provider x Model token pricing (USD per 1M tokens).
pub fn seed_default_model_pricing(conn: &Connection) -> anyhow::Result<()> {
    let now = Utc::now().to_rfc3339();
    // (id, provider, model_pattern, in, out, cached_in, cached_out, priority, notes)
    let seeds: Vec<(&str, &str, &str, f64, f64, Option<f64>, Option<f64>, i64, &str)> = vec![
        // OpenAI
        ("mp-openai-gpt41-nano", "openai", "gpt-4.1-nano*", 0.10, 0.40, Some(0.025), Some(0.10), 10, "OpenAI GPT-4.1 nano"),
        ("mp-openai-gpt41-mini", "openai", "gpt-4.1-mini*", 0.40, 1.60, Some(0.10), Some(0.40), 15, "OpenAI GPT-4.1 mini"),
        ("mp-openai-gpt41", "openai", "gpt-4.1*", 2.00, 8.00, Some(0.50), Some(2.00), 20, "OpenAI GPT-4.1"),
        ("mp-openai-gpt4o-mini", "openai", "gpt-4o-mini*", 0.15, 0.60, Some(0.075), Some(0.15), 25, "OpenAI GPT-4o mini"),
        ("mp-openai-gpt4o", "openai", "gpt-4o*", 2.50, 10.00, Some(1.25), Some(2.50), 30, "OpenAI GPT-4o"),
        ("mp-openai-o4-mini", "openai", "o4-mini*", 1.10, 4.40, Some(0.275), Some(1.10), 35, "OpenAI o4-mini"),
        ("mp-openai-o3-mini", "openai", "o3-mini*", 1.10, 4.40, Some(0.55), Some(1.10), 40, "OpenAI o3-mini"),
        ("mp-openai-o3", "openai", "o3*", 2.00, 8.00, Some(0.50), Some(2.00), 45, "OpenAI o3"),
        ("mp-openai-o1", "openai", "o1*", 15.00, 60.00, Some(7.50), Some(15.00), 50, "OpenAI o1"),
        // Anthropic
        ("mp-anthropic-opus-4", "anthropic", "claude-opus-4*", 15.00, 75.00, Some(1.50), Some(18.75), 10, "Anthropic Claude Opus 4 family"),
        ("mp-anthropic-sonnet-4", "anthropic", "claude-sonnet-4*", 3.00, 15.00, Some(0.30), Some(3.75), 20, "Anthropic Claude Sonnet 4 family"),
        ("mp-anthropic-37-sonnet", "anthropic", "claude-3-7-sonnet*", 3.00, 15.00, Some(0.30), Some(3.75), 25, "Anthropic Claude 3.7 Sonnet"),
        ("mp-anthropic-35-sonnet", "anthropic", "claude-3-5-sonnet*", 3.00, 15.00, Some(0.30), Some(3.75), 30, "Anthropic Claude 3.5 Sonnet"),
        ("mp-anthropic-35-haiku", "anthropic", "claude-3-5-haiku*", 0.80, 4.00, Some(0.08), Some(1.00), 35, "Anthropic Claude 3.5 Haiku"),
        // Google & Antigravity (Official Google Gemini Developer API Standard Paid Tier pricing)
        // Gemini 4 (Dec 1, 2026+ Paid Tier): Carbon/Argon $4/$20/$0.20, Neon $3/$15/$0.15, Hydrogen $1.50/$7.50/$0.075
        // Gemini 3.8/3.6 Flash (through Dec 31, 2026): $0.75/$3.75/$0.075; Gemini 3.5 Flash-Lite: $0.30/$2.50/$0.03
        ("mp-antigravity-carbon", "antigravity", "gemini-4-carbon*,*carbon*", 4.00, 20.00, Some(0.20), None, 5, "Official Google Gemini 4 Carbon (Dec 1, 2026+ Standard Paid Tier)"),
        ("mp-antigravity-argon", "antigravity", "gemini-4-argon*,*argon*", 4.00, 20.00, Some(0.20), None, 8, "Official Google Gemini 4 Argon (Dec 1, 2026+ Standard Paid Tier)"),
        ("mp-antigravity-neon", "antigravity", "gemini-4-neon*,*neon*", 3.00, 15.00, Some(0.15), None, 10, "Official Google Gemini 4 Neon (Standard Paid Tier)"),
        ("mp-antigravity-hydrogen", "antigravity", "gemini-4-hydrogen*,*hydrogen*", 1.50, 7.50, Some(0.075), None, 12, "Official Google Gemini 4 Hydrogen (Standard Paid Tier)"),
        ("mp-antigravity-38-flash", "antigravity", "gemini-3.8-flash*", 0.75, 3.75, Some(0.075), None, 15, "Official Google Gemini 3.8 Flash (through Dec 31, 2026)"),
        ("mp-antigravity-36-flash", "antigravity", "gemini-3.6-flash*", 0.75, 3.75, Some(0.075), None, 18, "Official Google Gemini 3.6 Flash (through Dec 31, 2026)"),
        ("mp-antigravity-35-flash-lite", "antigravity", "gemini-3.5-flash-lite*", 0.30, 2.50, Some(0.03), None, 20, "Official Google Gemini 3.5 Flash-Lite (Standard Paid Tier)"),
        ("mp-antigravity-25-pro", "antigravity", "gemini-2.5-pro*", 1.25, 10.00, Some(0.3125), Some(2.50), 25, "Google Gemini 2.5 Pro"),
        ("mp-antigravity-25-flash-lite", "antigravity", "gemini-2.5-flash-lite*", 0.10, 0.40, Some(0.025), Some(0.10), 28, "Google Gemini 2.5 Flash-Lite"),
        ("mp-antigravity-25-flash", "antigravity", "gemini-2.5-flash*", 0.30, 2.50, Some(0.075), Some(0.625), 30, "Google Gemini 2.5 Flash"),
        ("mp-antigravity-20-flash", "antigravity", "gemini-2.0-flash*", 0.10, 0.40, Some(0.025), Some(0.10), 35, "Google Gemini 2.0 Flash"),
        ("mp-google-carbon", "google", "gemini-4-carbon*,*carbon*", 4.00, 20.00, Some(0.20), None, 5, "Official Google Gemini 4 Carbon (Dec 1, 2026+ Standard Paid Tier)"),
        ("mp-google-argon", "google", "gemini-4-argon*,*argon*", 4.00, 20.00, Some(0.20), None, 8, "Official Google Gemini 4 Argon (Dec 1, 2026+ Standard Paid Tier)"),
        ("mp-google-neon", "google", "gemini-4-neon*,*neon*", 3.00, 15.00, Some(0.15), None, 10, "Official Google Gemini 4 Neon (Standard Paid Tier)"),
        ("mp-google-hydrogen", "google", "gemini-4-hydrogen*,*hydrogen*", 1.50, 7.50, Some(0.075), None, 12, "Official Google Gemini 4 Hydrogen (Standard Paid Tier)"),
        ("mp-google-38-flash", "google", "gemini-3.8-flash*", 0.75, 3.75, Some(0.075), None, 15, "Official Google Gemini 3.8 Flash (through Dec 31, 2026)"),
        ("mp-google-36-flash", "google", "gemini-3.6-flash*", 0.75, 3.75, Some(0.075), None, 18, "Official Google Gemini 3.6 Flash (through Dec 31, 2026)"),
        ("mp-google-35-flash-lite", "google", "gemini-3.5-flash-lite*", 0.30, 2.50, Some(0.03), None, 20, "Official Google Gemini 3.5 Flash-Lite (Standard Paid Tier)"),
        ("mp-google-gemini-25-pro", "google", "gemini-2.5-pro*", 1.25, 10.00, Some(0.3125), Some(2.50), 25, "Google Gemini 2.5 Pro"),
        ("mp-google-gemini-25-flash-lite", "google", "gemini-2.5-flash-lite*", 0.10, 0.40, Some(0.025), Some(0.10), 28, "Google Gemini 2.5 Flash-Lite"),
        ("mp-google-gemini-25-flash", "google", "gemini-2.5-flash*", 0.30, 2.50, Some(0.075), Some(0.625), 30, "Google Gemini 2.5 Flash"),
        ("mp-google-gemini-20-flash", "google", "gemini-2.0-flash*", 0.10, 0.40, Some(0.025), Some(0.10), 35, "Google Gemini 2.0 Flash"),
        // DeepSeek
        ("mp-deepseek-reasoner", "deepseek", "deepseek-reasoner*", 0.55, 2.19, Some(0.14), Some(0.55), 10, "DeepSeek Reasoner (R1)"),
        ("mp-deepseek-chat", "deepseek", "deepseek-chat*", 0.27, 1.10, Some(0.07), Some(0.27), 20, "DeepSeek Chat (V3)"),
    ];

    for (id, provider, pattern, in_c, out_c, cin_c, cout_c, priority, notes) in seeds {
        conn.execute(
            "INSERT INTO model_pricing (
                id, provider, model_pattern,
                input_cost_per_1m, output_cost_per_1m,
                cached_input_cost_per_1m, cached_output_cost_per_1m,
                priority, enabled, notes, created_at, updated_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 1, ?9, ?10, ?10)
             ON CONFLICT(provider, model_pattern) DO NOTHING",
            params![id, provider, pattern, in_c, out_c, cin_c, cout_c, priority, notes, now],
        )?;
    }
    Ok(())
}

/// Insert the built-in default TUN routing rules (Antigravity, Claude Code, Codex, and direct-next-hop fallback).
pub fn seed_default_tun_rules(conn: &Connection) -> anyhow::Result<()> {
    let now = Utc::now().to_rfc3339();
    // (id, name, priority, enabled, action, capture_mode, agent_id, process_patterns, domain_patterns, cidr_patterns, port_patterns, protocol, description)
    let rules: Vec<(
        &str,
        &str,
        i64,
        bool,
        &str,
        &str,
        Option<&str>,
        &str,
        &str,
        &str,
        &str,
        &str,
        &str,
    )> = vec![
        (
            "tun-rule-exclude-telemetry",
            "排除远端日志 / 遥测 / 账号与静态元数据采集",
            5,
            true,
            "direct_next_hop",
            "l4_passthrough",
            None,
            "*",
            "play.googleapis.com,www.googleapis.com,oauth2.googleapis.com,accounts.google.com,*.accounts.google.com,openidconnect.googleapis.com,sts.googleapis.com,iamcredentials.googleapis.com,oauthaccountmanager.googleapis.com,apis.google.com,people.googleapis.com,logging.googleapis.com,firebaselogging*.googleapis.com,crashlytics*.googleapis.com,aicode.googleapis.com,*.googleusercontent.com,*auto-updater*,statsig.anthropic.com,*.statsig.com,*.sentry.io,sentry.io,telemetry.*,*.telemetry.*",
            "*",
            "*",
            "any",
            "优先直连放行无关 Agent 对话的远端 /log 上报、遥测埋点、实验配置拉取、OAuth 登录认证与用户信息、头像与自动更新流量，不解密且不入库",
        ),
        (
            "tun-rule-antigravity",
            "Antigravity IDE & Language Server",
            10,
            true,
            "capture",
            "tun_mitm",
            Some("antigravity"),
            "antigravity*,*antigravity*,language_server*,*language_server*",
            "*cloudcode*.googleapis.com,cloudcode-pa.googleapis.com,daily-cloudcode-pa.googleapis.com,generativelanguage.googleapis.com,*aiplatform.googleapis.com,api.openai.com,api.anthropic.com",
            "*",
            "80,443,4000,8080",
            "any",
            "仅捕获 Antigravity 及其语言服务器 (language_server.exe) 的大模型对话与推理 API 流量（排除远端日志与元数据域，屏蔽 UDP/443 QUIC 自动降级 TCP）",
        ),
        (
            "tun-rule-claude-code",
            "Claude Code CLI",
            20,
            true,
            "capture",
            "base_url_first_tun_fallback",
            Some("claude-code"),
            "claude*,claude-code*,*claude*.exe",
            "api.anthropic.com,*.anthropic.com,claude.ai,api.openai.com",
            "*",
            "80,443,4000,8080",
            "any",
            "方案 2 混合模式：优先使用 ANTHROPIC_BASE_URL，未配置时由本地 TUN + 选择性 MITM 兜底捕获并记录日志",
        ),
        (
            "tun-rule-codex",
            "OpenAI Codex CLI",
            30,
            true,
            "capture",
            "base_url_first_tun_fallback",
            Some("codex"),
            "codex*,openai-codex*,*codex*.exe",
            "api.openai.com,chatgpt.com,*.openai.com",
            "*",
            "80,443,4000,8080",
            "any",
            "方案 2 混合模式：优先使用 OPENAI_BASE_URL，未配置时由本地 TUN + 选择性 MITM 兜底捕获并记录日志",
        ),
        (
            "tun-rule-cursor",
            "Cursor IDE (可选)",
            40,
            false,
            "capture",
            "tun_mitm",
            Some("cursor"),
            "cursor*,*cursor*.exe",
            "api2.cursor.sh,*.cursor.sh,api.openai.com,api.anthropic.com",
            "*",
            "80,443",
            "any",
            "可选：捕获 Cursor 编辑器 AI 流量（默认关闭，可在面板一键开启）",
        ),
        (
            "tun-rule-aider-opencode",
            "Aider / OpenCode CLI (可选)",
            50,
            false,
            "capture",
            "base_url_first_tun_fallback",
            Some("aider"),
            "aider*,opencode*",
            "api.openai.com,api.anthropic.com,api.deepseek.com,openrouter.ai",
            "*",
            "80,443,4000",
            "any",
            "可选：捕获 Aider / OpenCode CLI 流量（默认关闭）",
        ),
        (
            "tun-rule-default-direct",
            "其余所有流量直连下一层 (Default Direct Next-Hop)",
            9999,
            true,
            "direct_next_hop",
            "l4_passthrough",
            None,
            "*",
            "*",
            "*",
            "*",
            "any",
            "未命中任何 Agent 捕获规则的流量直接 L4 透传至下一层 (sing-box TUN / 代理链 / 物理网卡)，不经过 LLM 网关且不解密",
        ),
    ];

    for (
        id,
        name,
        priority,
        enabled,
        action,
        capture_mode,
        agent_id,
        process_patterns,
        domain_patterns,
        cidr_patterns,
        port_patterns,
        protocol,
        description,
    ) in rules
    {
        conn.execute(
            "INSERT INTO tun_routing_rules (
                id, name, priority, enabled, action, capture_mode, agent_id,
                process_patterns, domain_patterns, cidr_patterns, port_patterns,
                protocol, description, is_builtin, created_at, updated_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, 1, ?14, ?14)
             ON CONFLICT(id) DO NOTHING",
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
    }
    Ok(())
}
