use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use axum::body::Body;
use axum::extract::State;
use axum::http::{HeaderMap, Request, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use serde_json::{json, Value};
use tempfile::tempdir;
use tower::ServiceExt;

use llm_gateway::antigravity_pool::AntigravityPoolManager;
use llm_gateway::config::GatewayEnvConfig;
use llm_gateway::db::Database;
use llm_gateway::{build_router, AppState};

#[derive(Clone, Default)]
struct MockAgUpstreamState {
    seen_auth_headers: Arc<Mutex<Vec<String>>>,
    next_quota_by_token: Arc<Mutex<std::collections::HashMap<String, f64>>>,
    rate_limit_tokens: Arc<Mutex<std::collections::HashSet<String>>>,
}

async fn mock_ag_handler(
    State(st): State<MockAgUpstreamState>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    let auth = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    st.seen_auth_headers.lock().unwrap().push(auth.clone());

    let token = auth.strip_prefix("Bearer ").unwrap_or(&auth).to_string();

    if st.rate_limit_tokens.lock().unwrap().contains(&token) {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            Json(json!({
                "error": {
                    "code": 429,
                    "status": "RESOURCE_EXHAUSTED",
                    "message": "Quota exceeded for this account"
                }
            })),
        )
            .into_response();
    }

    let q_opt = st.next_quota_by_token.lock().unwrap().remove(&token);
    let model = body
        .get("model")
        .and_then(|v| v.as_str())
        .unwrap_or("gemini-4-neon");

    if let Some(q) = q_opt {
        let mut resp = Json(json!({
            "id": "chatcmpl-ag-mock",
            "model": model,
            "choices": [{
                "index": 0,
                "message": { "role": "assistant", "content": format!("ok from {token}") },
                "finish_reason": "stop"
            }],
            "modelGroups": [{
                "buckets": [
                    { "bucketId": "gemini-5h", "window": "5h", "remainingFraction": q, "resetTime": "2026-12-29T05:00:00Z" }
                ]
            }],
            "usage": { "prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15 }
        }))
        .into_response();
        resp.headers_mut().insert(
            "x-antigravity-quota-remaining",
            q.to_string().parse().unwrap(),
        );
        return resp;
    }

    Json(json!({
        "id": "chatcmpl-ag-mock",
        "model": model,
        "choices": [{
            "index": 0,
            "message": { "role": "assistant", "content": format!("ok from {token}") },
            "finish_reason": "stop"
        }],
        "usage": { "prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15 }
    }))
    .into_response()
}

async fn spawn_mock_ag_upstream() -> (String, MockAgUpstreamState) {
    let st = MockAgUpstreamState::default();
    let app = Router::new()
        .route("/v1/chat/completions", post(mock_ag_handler))
        .route("/v1internal:generateContent", post(mock_ag_handler))
        .with_state(st.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (format!("http://{addr}"), st)
}

fn make_state() -> (tempfile::TempDir, AppState, Router) {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("ag_rot_test.db");
    let db = Database::open(&db_path).unwrap();
    let salt = db.resolve_fingerprint_salt(Some("ag-test-salt")).unwrap();
    let env_cfg = GatewayEnvConfig {
        host: "127.0.0.1".to_string(),
        port: 4000,
        db_path,
        fingerprint_salt: Some(salt.clone()),
        dashboard_dir: None,
    };
    let state = AppState::new(db, env_cfg, salt).unwrap();
    let app = build_router(state.clone());
    (dir, state, app)
}

async fn api_json(app: &Router, method: &str, uri: &str, body: Option<Value>) -> (StatusCode, Value) {
    let mut b = Request::builder().method(method).uri(uri);
    let req_body = if let Some(v) = body {
        b = b.header("content-type", "application/json");
        Body::from(v.to_string())
    } else {
        Body::empty()
    };
    let resp = app
        .clone()
        .oneshot(b.body(req_body).unwrap())
        .await
        .unwrap();
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let val = serde_json::from_slice::<Value>(&bytes).unwrap_or(json!({}));
    (status, val)
}

async fn send_ag_proxy_req(app: &Router, upstream: &str, model: &str) -> (StatusCode, HeaderMap, Value) {
    let req = Request::builder()
        .method("POST")
        .uri("/a/antigravity/v1/chat/completions")
        .header("content-type", "application/json")
        .header("x-upstream-base-url", upstream)
        .body(Body::from(
            json!({
                "model": model,
                "messages": [{ "role": "user", "content": "ping" }]
            })
            .to_string(),
        ))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let val = serde_json::from_slice::<Value>(&bytes).unwrap_or(json!({}));
    (status, headers, val)
}

#[test]
fn test_quota_parser_supports_retrieve_user_quota_summary_and_fetch_available_models() {
    let summary_json = json!({
        "modelGroups": [{
            "buckets": [
                { "bucketId": "gemini-5h", "window": "5h", "remainingFraction": 0.12, "resetTime": "2026-12-29T04:00:00Z" },
                { "bucketId": "gemini-weekly", "window": "weekly", "remainingFraction": 0.48, "resetTime": "2027-01-03T00:00:00Z" }
            ]
        }]
    });
    let parsed = AntigravityPoolManager::parse_antigravity_quota_payload(
        &serde_json::to_vec(&summary_json).unwrap(),
    )
    .expect("parse retrieveUserQuotaSummary");
    assert!((parsed.quota_5h_remaining.unwrap() - 0.12).abs() < 1e-6);
    assert!((parsed.quota_weekly_remaining.unwrap() - 0.48).abs() < 1e-6);
    assert_eq!(parsed.quota_reset_at.as_deref(), Some("2026-12-29T04:00:00Z"));

    let models_json = json!({
        "models": {
            "gemini-4-neon": { "quotaInfo": { "remainingFraction": 0.09, "resetTime": "2026-12-29T06:00:00Z" } },
            "gemini-4-carbon": { "quotaInfo": { "remainingFraction": 0.72 } }
        }
    });
    let parsed2 = AntigravityPoolManager::parse_antigravity_quota_payload(
        &serde_json::to_vec(&models_json).unwrap(),
    )
    .expect("parse fetchAvailableModels");
    assert!((parsed2.quota_5h_remaining.unwrap() - 0.09).abs() < 1e-6);
    let pm = parsed2.quota_per_model.unwrap();
    assert!((pm["gemini-4-neon"].as_f64().unwrap() - 0.09).abs() < 1e-6);
    assert!((pm["gemini-4-carbon"].as_f64().unwrap() - 0.72).abs() < 1e-6);
}

#[tokio::test]
async fn test_low_quota_auto_rotation_via_proxy_and_quota_payload() {
    let (_dir, _state, app) = make_state();
    let (upstream, mock_st) = spawn_mock_ag_upstream().await;

    // Enable priority_failover with 15% low quota threshold
    let (st, _) = api_json(
        &app,
        "PUT",
        "/api/antigravity/config",
        Some(json!({
            "enabled": true,
            "strategy": "priority_failover",
            "low_quota_threshold": 0.15,
            "cooldown_seconds_on_429": 120,
            "auto_retry_on_429": true,
            "max_failover_attempts": 3,
            "auto_sync_quota_from_responses": true
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // Add Account A (P1, 80%) and Account B (P2, 95%)
    let (st_a, a_res) = api_json(
        &app,
        "POST",
        "/api/antigravity/accounts",
        Some(json!({
            "name": "acct-a",
            "access_token": "ya29.secret-token-alpha-111111",
            "priority": 10,
            "quota_5h_remaining": 0.80,
            "quota_weekly_remaining": 0.90
        })),
    )
    .await;
    assert_eq!(st_a, StatusCode::CREATED);
    assert!(!a_res.to_string().contains("secret-token-alpha"), "raw token must never be exposed");

    let (st_b, _) = api_json(
        &app,
        "POST",
        "/api/antigravity/accounts",
        Some(json!({
            "name": "acct-b",
            "access_token": "ya29.secret-token-bravo-222222",
            "priority": 20,
            "quota_5h_remaining": 0.95,
            "quota_weekly_remaining": 0.95
        })),
    )
    .await;
    assert_eq!(st_b, StatusCode::CREATED);

    // On request 1, Account A returns remaining quota = 0.08 (<= 0.15 threshold) -> auto-rotates to B
    mock_st
        .next_quota_by_token
        .lock()
        .unwrap()
        .insert("ya29.secret-token-alpha-111111".to_string(), 0.08);

    let (st1, hdr1, _body1) = send_ag_proxy_req(&app, &upstream, "gemini-4-neon").await;
    assert_eq!(st1, StatusCode::OK);
    assert_eq!(hdr1.get("x-gateway-antigravity-account-name").unwrap(), "acct-a");

    // Request 2 MUST automatically use Account B!
    let (st2, hdr2, _body2) = send_ag_proxy_req(&app, &upstream, "gemini-4-neon").await;
    assert_eq!(st2, StatusCode::OK);
    assert_eq!(hdr2.get("x-gateway-antigravity-account-name").unwrap(), "acct-b");

    let (_, switches) = api_json(&app, "GET", "/api/antigravity/switches", None).await;
    let sw_arr = switches.as_array().unwrap();
    assert!(sw_arr.iter().any(|e| {
        e["from_account_name"] == "acct-a"
            && e["to_account_name"] == "acct-b"
            && e["reason"] == "low_quota"
    }));
}

#[tokio::test]
async fn test_429_resource_exhausted_automatic_failover_and_retry() {
    let (_dir, _state, app) = make_state();
    let (upstream, mock_st) = spawn_mock_ag_upstream().await;

    api_json(
        &app,
        "PUT",
        "/api/antigravity/config",
        Some(json!({
            "enabled": true,
            "strategy": "priority_failover",
            "low_quota_threshold": 0.15,
            "cooldown_seconds_on_429": 300,
            "auto_retry_on_429": true,
            "max_failover_attempts": 3
        })),
    )
    .await;
    api_json(
        &app,
        "POST",
        "/api/antigravity/accounts",
        Some(json!({
            "name": "acct-p1",
            "access_token": "ya29.p1-ratelimit-111111",
            "priority": 10,
            "quota_5h_remaining": 0.80
        })),
    )
    .await;
    api_json(
        &app,
        "POST",
        "/api/antigravity/accounts",
        Some(json!({
            "name": "acct-p2",
            "access_token": "ya29.p2-healthy-222222",
            "priority": 20,
            "quota_5h_remaining": 0.80
        })),
    )
    .await;

    // Make P1 return HTTP 429 RESOURCE_EXHAUSTED
    mock_st
        .rate_limit_tokens
        .lock()
        .unwrap()
        .insert("ya29.p1-ratelimit-111111".to_string());

    // Single client request should seamlessly retry on P2 and return 200 OK!
    let (st, hdr, body) = send_ag_proxy_req(&app, &upstream, "gemini-4-neon").await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(hdr.get("x-gateway-antigravity-account-name").unwrap(), "acct-p2");
    assert_eq!(hdr.get("x-gateway-antigravity-rotated").unwrap(), "true");
    assert!(body["choices"][0]["message"]["content"]
        .as_str()
        .unwrap()
        .contains("p2-healthy"));

    // Verify P1 was hit first, then P2
    let seen = mock_st.seen_auth_headers.lock().unwrap().clone();
    assert_eq!(seen.len(), 2);
    assert!(seen[0].contains("p1-ratelimit"));
    assert!(seen[1].contains("p2-healthy"));

    // Verify P1 is now in rate_limited cooldown
    let (_, pool) = api_json(&app, "GET", "/api/antigravity/pool", None).await;
    let p1 = pool["accounts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["name"] == "acct-p1")
        .unwrap();
    assert_eq!(p1["status"], "rate_limited");
    assert!(p1["cooldown_until"].as_str().is_some());
}

#[tokio::test]
async fn test_per_model_quota_and_strategies_highest_quota_and_round_robin() {
    let (_dir, _state, app) = make_state();
    let (upstream, _mock_st) = spawn_mock_ag_upstream().await;

    api_json(
        &app,
        "POST",
        "/api/antigravity/accounts",
        Some(json!({
            "name": "acct-low-neon",
            "access_token": "ya29.tok-low-neon-111111",
            "priority": 10,
            "quota_5h_remaining": 0.90,
            "quota_weekly_remaining": 0.90,
            "quota_per_model": { "gemini-4-neon": 0.05 }
        })),
    )
    .await;
    api_json(
        &app,
        "POST",
        "/api/antigravity/accounts",
        Some(json!({
            "name": "acct-full",
            "access_token": "ya29.tok-full-222222",
            "priority": 20,
            "quota_5h_remaining": 0.95,
            "quota_weekly_remaining": 0.95
        })),
    )
    .await;

    // Strategy: priority_failover -> for gemini-4-neon, acct-low-neon has per-model quota 0.05 <= 0.15 so skip to acct-full!
    api_json(
        &app,
        "PUT",
        "/api/antigravity/config",
        Some(json!({ "enabled": true, "strategy": "priority_failover", "low_quota_threshold": 0.15 })),
    )
    .await;
    let (_, hdr_neon, _) = send_ag_proxy_req(&app, &upstream, "gemini-4-neon").await;
    assert_eq!(hdr_neon.get("x-gateway-antigravity-account-name").unwrap(), "acct-full");

    // Strategy: highest_quota -> picks acct-full (0.95) over acct-low-neon (0.90)
    api_json(
        &app,
        "PUT",
        "/api/antigravity/config",
        Some(json!({ "enabled": true, "strategy": "highest_quota", "low_quota_threshold": 0.15 })),
    )
    .await;
    let (_, hdr_hq, _) = send_ag_proxy_req(&app, &upstream, "gemini-4-carbon").await;
    assert_eq!(hdr_hq.get("x-gateway-antigravity-account-name").unwrap(), "acct-full");

    // Strategy: round_robin -> alternates between the two healthy accounts for gemini-4-carbon
    api_json(
        &app,
        "PUT",
        "/api/antigravity/config",
        Some(json!({ "enabled": true, "strategy": "round_robin", "low_quota_threshold": 0.15 })),
    )
    .await;
    let (_, h1, _) = send_ag_proxy_req(&app, &upstream, "gemini-4-carbon").await;
    let (_, h2, _) = send_ag_proxy_req(&app, &upstream, "gemini-4-carbon").await;
    let n1 = h1.get("x-gateway-antigravity-account-name").unwrap().to_str().unwrap().to_string();
    let n2 = h2.get("x-gateway-antigravity-account-name").unwrap().to_str().unwrap().to_string();
    assert_ne!(n1, n2, "round_robin must alternate between healthy accounts");
}

#[tokio::test]
async fn test_cooldown_expiry_and_all_low_quota_graceful_fallback() {
    let (_dir, state, app) = make_state();

    api_json(
        &app,
        "PUT",
        "/api/antigravity/config",
        Some(json!({ "enabled": true, "strategy": "priority_failover", "low_quota_threshold": 0.20 })),
    )
    .await;
    let (_, a) = api_json(
        &app,
        "POST",
        "/api/antigravity/accounts",
        Some(json!({ "name": "low-1", "access_token": "ya29.low-1-token-111111", "priority": 10, "quota_5h_remaining": 0.05 })),
    )
    .await;
    let (_, _b) = api_json(
        &app,
        "POST",
        "/api/antigravity/accounts",
        Some(json!({ "name": "low-2", "access_token": "ya29.low-2-token-222222", "priority": 20, "quota_5h_remaining": 0.12 })),
    )
    .await;

    // Both accounts are below 0.20 threshold -> gracefully falls back to highest remaining (low-2 at 12%)
    let sel = state
        .antigravity_pool
        .select_account(&state.db, None, None, &[])
        .await
        .unwrap()
        .expect("should still return best account");
    assert_eq!(sel.account_name, "low-2");

    // Put low-1 on an already-expired cooldown; next selection clears cooldown automatically
    let low1_id = a["id"].as_str().unwrap().to_string();
    let past = (chrono::Utc::now() - chrono::Duration::seconds(10)).to_rfc3339();
    state
        .db
        .run(move |conn| {
            llm_gateway::db::queries::update_antigravity_account_runtime_state(
                conn,
                &low1_id,
                &llm_gateway::db::queries::AntigravityAccountRuntimeUpdate {
                    status: Some("rate_limited".to_string()),
                    cooldown_until: Some(Some(past)),
                    consecutive_errors: Some(3),
                    ..Default::default()
                },
            )
        })
        .await
        .unwrap();

    let _ = state
        .antigravity_pool
        .select_account(&state.db, None, None, &[])
        .await
        .unwrap();
    let (_, pool) = api_json(&app, "GET", "/api/antigravity/pool", None).await;
    let low1 = pool["accounts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["name"] == "low-1")
        .unwrap();
    assert!(low1["cooldown_until"].is_null());
    assert_eq!(low1["consecutive_errors"], 0);
}

#[tokio::test]
async fn test_manual_switch_token_masking_and_simulation_api() {
    let (_dir, _state, app) = make_state();

    let (_, a) = api_json(
        &app,
        "POST",
        "/api/antigravity/accounts",
        Some(json!({ "name": "work", "access_token": "ya29.ultra-secret-work-9999", "priority": 10, "quota_5h_remaining": 0.90 })),
    )
    .await;
    let (_, b) = api_json(
        &app,
        "POST",
        "/api/antigravity/accounts",
        Some(json!({ "name": "personal", "access_token": "ya29.ultra-secret-pers-8888", "priority": 20, "quota_5h_remaining": 0.85 })),
    )
    .await;
    let b_id = b["id"].as_str().unwrap();

    let (st_sw, sw) = api_json(
        &app,
        "POST",
        &format!("/api/antigravity/accounts/{b_id}/activate"),
        None,
    )
    .await;
    assert_eq!(st_sw, StatusCode::OK);
    assert_eq!(sw["to_account_name"], "personal");
    assert_eq!(sw["reason"], "manual");

    let (_, pool) = api_json(&app, "GET", "/api/antigravity/pool", None).await;
    let pool_str = pool.to_string();
    assert!(!pool_str.contains("ultra-secret-work"));
    assert!(!pool_str.contains("ultra-secret-pers"));
    assert_eq!(pool["active_account"]["name"], "personal");

    // Manual quota update below threshold triggers auto-rotation back to work when enabled
    api_json(
        &app,
        "PUT",
        "/api/antigravity/config",
        Some(json!({ "enabled": true, "low_quota_threshold": 0.15 })),
    )
    .await;
    let (_, q_res) = api_json(
        &app,
        "POST",
        &format!("/api/antigravity/accounts/{b_id}/quota"),
        Some(json!({ "quota_5h_remaining": 0.05 })),
    )
    .await;
    assert_eq!(q_res["switch_event"]["to_account_name"], "work");
    assert_eq!(q_res["switch_event"]["reason"], "low_quota");
    assert_eq!(a["token_hint"], "ya29...9999");

    // Run isolated in-memory simulation
    let (st_sim, sim) = api_json(
        &app,
        "POST",
        "/api/antigravity/simulate",
        Some(json!({
            "request_count": 10,
            "drain_per_request": 0.15,
            "low_quota_threshold": 0.15,
            "strategy": "priority_failover",
            "inject_429_at_requests": [4]
        })),
    )
    .await;
    assert_eq!(st_sim, StatusCode::OK);
    assert_eq!(sim["total_requests"], 10);
    assert!(sim["total_switches"].as_u64().unwrap() >= 2);
}

fn simple_b64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity((input.len() + 2) / 3 * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3F) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((triple >> 6) & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(triple & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

#[tokio::test]
async fn test_local_auto_discovery_from_state_vscdb_and_idempotent_sync() {
    let (_gw_dir, _state, app) = make_state();
    let local_dir = tempdir().unwrap();
    let vscdb_path = local_dir.path().join("state.vscdb");

    let synthetic_access = "ya29.fake_access_token_vscdb_0123456789abcdef";
    let synthetic_refresh = "1//fake_refresh_token_vscdb_0123456789abcdef";
    let proto_blob = format!(
        "\x0a\x28{}\x12\x28{}\x1a\x10demo@example.com",
        synthetic_access, synthetic_refresh
    );
    let b64_oauth = simple_b64_encode(proto_blob.as_bytes());
    let auth_status = json!({
        "name": "Local IDE User",
        "email": "demo@example.com",
        "projectId": "proj-local-01"
    })
    .to_string();

    {
        let conn = rusqlite::Connection::open(&vscdb_path).unwrap();
        conn.execute(
            "CREATE TABLE ItemTable (key TEXT UNIQUE ON CONFLICT REPLACE, value BLOB)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO ItemTable (key, value) VALUES (?1, ?2)",
            rusqlite::params!["antigravityAuthStatus", auth_status],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO ItemTable (key, value) VALUES (?1, ?2)",
            rusqlite::params!["antigravityUnifiedStateSync.oauthToken", b64_oauth],
        )
        .unwrap();
    }

    let (st1, rep1) = api_json(
        &app,
        "POST",
        "/api/antigravity/local/sync",
        Some(json!({
            "local_dir": vscdb_path.display().to_string(),
            "only_custom": true
        })),
    )
    .await;
    assert_eq!(st1, StatusCode::OK);
    assert_eq!(rep1["discovered_count"], 1);
    assert_eq!(rep1["imported_count"], 1);
    assert_eq!(rep1["updated_count"], 0);
    assert_eq!(rep1["manual_input_required"], false);
    assert_eq!(rep1["accounts"][0]["email"], "demo@example.com");
    assert_eq!(rep1["accounts"][0]["name"], "Local IDE User");
    assert_eq!(rep1["accounts"][0]["has_access_token"], true);
    assert_eq!(rep1["accounts"][0]["has_refresh_token"], true);

    let rep1_str = serde_json::to_string(&rep1).unwrap();
    assert!(!rep1_str.contains(synthetic_access));
    assert!(!rep1_str.contains(synthetic_refresh));

    // Second sync must be idempotent (updated, not duplicated)
    let (st2, rep2) = api_json(
        &app,
        "POST",
        "/api/antigravity/local/sync",
        Some(json!({
            "local_dir": vscdb_path.display().to_string(),
            "only_custom": true
        })),
    )
    .await;
    assert_eq!(st2, StatusCode::OK);
    assert_eq!(rep2["imported_count"], 0);
    assert_eq!(rep2["updated_count"], 1);
    assert_eq!(rep2["accounts"].as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn test_local_auto_discovery_from_json_directory_and_formats() {
    let (_gw_dir, _state, app) = make_state();
    let local_dir = tempdir().unwrap();

    // Format 1: wrapper `{ "accounts": [...] }` including a duplicate by email
    std::fs::write(
        local_dir.path().join("accounts.json"),
        serde_json::to_string_pretty(&json!({
            "accounts": [
                {
                    "name": "primary-work",
                    "email": "work@example.com",
                    "access_token": "ya29.fake_work_token_000111222333444555",
                    "refresh_token": "1//fake_work_refresh_000111222333444555",
                    "priority": 10
                },
                {
                    "name": "dup-work",
                    "email": "WORK@example.com",
                    "access_token": "ya29.fake_work_dup_token_000111222333444"
                }
            ]
        }))
        .unwrap(),
    )
    .unwrap();

    // Format 2: nested `{ "token": { ... } }` single account object
    std::fs::write(
        local_dir.path().join("second.json"),
        serde_json::to_string_pretty(&json!({
            "name": "backup-personal",
            "email": "personal@example.com",
            "priority": 20,
            "token": {
                "access_token": "ya29.fake_personal_token_999888777666555",
                "refresh_token": "1//fake_personal_refresh_999888777666555",
                "expiry_timestamp": 1893456000
            }
        }))
        .unwrap(),
    )
    .unwrap();

    // Format 3: top-level array with one entry missing access_token (should be skipped)
    std::fs::write(
        local_dir.path().join("oauth_creds.json"),
        serde_json::to_string_pretty(&json!([
            {
                "name": "third-cli",
                "accessToken": "ya29.fake_cli_token_aaaabbbbccccddddeeee",
                "projectId": "cli-proj"
            },
            {
                "email": "missing-access@example.com",
                "refresh_token": "1//only_refresh_token_no_access_token_12345"
            }
        ]))
        .unwrap(),
    )
    .unwrap();

    let (st, rep) = api_json(
        &app,
        "POST",
        "/api/antigravity/local/sync",
        Some(json!({
            "local_dir": local_dir.path().display().to_string(),
            "only_custom": true
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(rep["discovered_count"], 3);
    assert_eq!(rep["imported_count"], 3);
    assert_eq!(rep["skipped_without_access_token"], 1);
    assert_eq!(rep["manual_input_required"], false);
    assert_eq!(rep["accounts"].as_array().unwrap().len(), 3);
    assert_eq!(rep["accounts"][0]["name"], "primary-work");
    assert_eq!(rep["accounts"][1]["name"], "backup-personal");
}

#[tokio::test]
async fn test_local_discovery_missing_or_empty_triggers_manual_fallback() {
    let (_gw_dir, _state, app) = make_state();
    let empty_dir = tempdir().unwrap();

    // Only a refresh_token without an access_token -> cannot auto-import -> manual fallback required
    std::fs::write(
        empty_dir.path().join("incomplete.json"),
        json!({
            "email": "incomplete@example.com",
            "refresh_token": "1//incomplete_refresh_only_0123456789abcd"
        })
        .to_string(),
    )
    .unwrap();

    let (st, rep) = api_json(
        &app,
        "POST",
        "/api/antigravity/local/sync",
        Some(json!({
            "local_dir": empty_dir.path().display().to_string(),
            "only_custom": true
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(rep["discovered_count"], 0);
    assert_eq!(rep["imported_count"], 0);
    assert_eq!(rep["skipped_without_access_token"], 1);
    assert_eq!(rep["manual_input_required"], true);
    assert!(!rep["scanned_sources"].as_array().unwrap().is_empty());

    // Manual fallback via POST /api/antigravity/accounts still works seamlessly
    let (st_add, added) = api_json(
        &app,
        "POST",
        "/api/antigravity/accounts",
        Some(json!({
            "name": "manual-entry",
            "access_token": "ya29.manual_fallback_token_0123456789abcdef",
            "priority": 10
        })),
    )
    .await;
    assert_eq!(st_add, StatusCode::CREATED);
    assert_eq!(added["name"], "manual-entry");
    assert_eq!(added["has_access_token"], true);
}

#[tokio::test]
async fn test_local_sync_http_api_never_leaks_raw_tokens() {
    let (_gw_dir, _state, app) = make_state();
    let local_dir = tempdir().unwrap();
    let raw_access = "ya29.ultra_secret_local_access_token_xyz987654";
    let raw_refresh = "1//ultra_secret_local_refresh_token_xyz987654";

    std::fs::write(
        local_dir.path().join("creds.json"),
        json!({
            "name": "secret-check",
            "email": "secret@example.com",
            "access_token": raw_access,
            "refresh_token": raw_refresh
        })
        .to_string(),
    )
    .unwrap();

    let encoded_dir = local_dir
        .path()
        .display()
        .to_string()
        .replace('\\', "%5C")
        .replace(':', "%3A")
        .replace(' ', "%20");
    let (st_status, status_val) = api_json(
        &app,
        "GET",
        &format!("/api/antigravity/local/status?local_dir={encoded_dir}&only_custom=true"),
        None,
    )
    .await;
    assert_eq!(st_status, StatusCode::OK);
    assert_eq!(status_val["discovered_count"], 1);
    assert_eq!(status_val["manual_input_required"], false);
    let status_text = serde_json::to_string(&status_val).unwrap();
    assert!(!status_text.contains(raw_access));
    assert!(!status_text.contains(raw_refresh));

    let (st_sync, sync_val) = api_json(
        &app,
        "POST",
        "/api/antigravity/local/sync",
        Some(json!({
            "local_dir": local_dir.path().display().to_string(),
            "only_custom": true
        })),
    )
    .await;
    assert_eq!(st_sync, StatusCode::OK);
    let sync_text = serde_json::to_string(&sync_val).unwrap();
    assert!(!sync_text.contains(raw_access));
    assert!(!sync_text.contains(raw_refresh));
}
