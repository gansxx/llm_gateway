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
