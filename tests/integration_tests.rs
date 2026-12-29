use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::Body;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use bytes::Bytes;
use futures_util::stream;
use serde_json::{json, Value};
use tempfile::TempDir;

use llm_gateway::config::GatewayEnvConfig;
use llm_gateway::db::Database;
use llm_gateway::{build_router, AppState};

#[derive(Clone, Default)]
struct MockCapture {
    last_headers: Arc<Mutex<Vec<(String, String)>>>,
    last_body: Arc<Mutex<Option<Value>>>,
}

async fn mock_openai_chat(
    State(capture): State<MockCapture>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    {
        let mut h_guard = capture.last_headers.lock().unwrap();
        h_guard.clear();
        for (k, v) in headers.iter() {
            h_guard.push((
                k.as_str().to_ascii_lowercase(),
                v.to_str().unwrap_or("").to_string(),
            ));
        }
    }
    *capture.last_body.lock().unwrap() = Some(body.clone());

    let is_stream = body.get("stream").and_then(|v| v.as_bool()).unwrap_or(false);
    let model = body
        .get("model")
        .and_then(|v| v.as_str())
        .unwrap_or("gpt-4o")
        .to_string();

    if is_stream {
        let chunks = vec![
            format!(
                "data: {}\n\n",
                json!({
                    "id": "chatcmpl-stream-1",
                    "object": "chat.completion.chunk",
                    "model": model,
                    "choices": [{"index": 0, "delta": {"role": "assistant", "content": "Hello "}, "finish_reason": null}]
                })
            ),
            format!(
                "data: {}\n\n",
                json!({
                    "id": "chatcmpl-stream-1",
                    "object": "chat.completion.chunk",
                    "model": model,
                    "choices": [{"index": 0, "delta": {"content": "streamed world!"}, "finish_reason": "stop"}]
                })
            ),
            format!(
                "data: {}\n\n",
                json!({
                    "id": "chatcmpl-stream-1",
                    "object": "chat.completion.chunk",
                    "model": model,
                    "choices": [],
                    "usage": {"prompt_tokens": 12, "completion_tokens": 5, "total_tokens": 17}
                })
            ),
            "data: [DONE]\n\n".to_string(),
        ];

        let byte_stream = stream::iter(
            chunks
                .into_iter()
                .map(|c| Ok::<Bytes, std::io::Error>(Bytes::from(c))),
        );
        return Response::builder()
            .status(StatusCode::OK)
            .header("content-type", "text/event-stream")
            .body(Body::from_stream(byte_stream))
            .unwrap();
    }

    let user_msg = body
        .get("messages")
        .and_then(|m| m.as_array())
        .and_then(|arr| arr.last())
        .and_then(|m| m.get("content"))
        .and_then(|c| c.as_str())
        .unwrap_or("");

    Json(json!({
        "id": "chatcmpl-mock-1",
        "object": "chat.completion",
        "model": model,
        "choices": [{
            "index": 0,
            "message": {
                "role": "assistant",
                "content": format!("Mock reply to: {user_msg}")
            },
            "finish_reason": "stop"
        }],
        "usage": {
            "prompt_tokens": 18,
            "completion_tokens": 9,
            "total_tokens": 27
        }
    }))
    .into_response()
}

async fn mock_anthropic_messages(
    State(capture): State<MockCapture>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    {
        let mut h_guard = capture.last_headers.lock().unwrap();
        h_guard.clear();
        for (k, v) in headers.iter() {
            h_guard.push((
                k.as_str().to_ascii_lowercase(),
                v.to_str().unwrap_or("").to_string(),
            ));
        }
    }
    *capture.last_body.lock().unwrap() = Some(body.clone());

    Json(json!({
        "id": "msg_mock_01",
        "type": "message",
        "role": "assistant",
        "model": body.get("model").and_then(|v| v.as_str()).unwrap_or("claude-3-5-sonnet-20241022"),
        "content": [{"type": "text", "text": "Anthropic passthrough reply"}],
        "usage": {"input_tokens": 21, "output_tokens": 11}
    }))
    .into_response()
}

async fn spawn_mock_upstream() -> (String, MockCapture) {
    let capture = MockCapture::default();
    let app = Router::new()
        .route("/v1/chat/completions", post(mock_openai_chat))
        .route("/v1/messages", post(mock_anthropic_messages))
        .with_state(capture.clone());

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (format!("http://{addr}"), capture)
}

async fn spawn_gateway() -> (String, TempDir) {
    let tmp_dir = TempDir::new().unwrap();
    let db_path = tmp_dir.path().join("test_gateway.db");

    let env_cfg = GatewayEnvConfig {
        host: "127.0.0.1".to_string(),
        port: 0,
        db_path: db_path.clone(),
        fingerprint_salt: Some("test-salt-123".to_string()),
        dashboard_dir: None,
    };

    let db = Database::open(&db_path).unwrap();
    let salt = db
        .resolve_fingerprint_salt(env_cfg.fingerprint_salt.as_deref())
        .unwrap();
    let state = AppState::new(db, env_cfg, salt).unwrap();
    let app = build_router(state);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .unwrap();
    });

    (format!("http://{addr}"), tmp_dir)
}

async fn wait_for_log_count(client: &reqwest::Client, gw_url: &str, expected_min: i64) {
    for _ in 0..40 {
        let resp: Value = client
            .get(format!("{gw_url}/api/logs"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        if resp["total"].as_i64().unwrap_or(0) >= expected_min {
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("Timed out waiting for {expected_min} logs in SQLite");
}

#[tokio::test]
async fn test_passthrough_multi_agent_streaming_sessions_and_dashboard() {
    let (mock_url, capture) = spawn_mock_upstream().await;
    let (gw_url, _tmp_dir) = spawn_gateway().await;
    let client = reqwest::Client::new();

    let shared_secret = "sk-live-super-secret-98765";

    // ------------------------------------------------------------------------
    // 1. Passthrough & Zero Secret Storage (Planner Agent via X-Agent-Id)
    // ------------------------------------------------------------------------
    let resp1 = client
        .post(format!("{gw_url}/v1/chat/completions"))
        .header("Authorization", format!("Bearer {shared_secret}"))
        .header("X-Agent-Id", "planner-agent")
        .header("X-Agent-Role", "orchestrator")
        .header("X-Trace-Id", "trace-shared-001")
        .header("X-Gw-Meta-Env", "prod")
        .header("X-Upstream-Base-Url", &mock_url)
        .json(&json!({
            "model": "gpt-4o",
            "messages": [
                {"role": "system", "content": "You are a planner."},
                {"role": "user", "content": "Plan the architecture"}
            ]
        }))
        .send()
        .await
        .unwrap();

    assert_eq!(resp1.status(), StatusCode::OK);
    assert_eq!(
        resp1.headers().get("x-gateway-agent-id").unwrap().to_str().unwrap(),
        "planner-agent"
    );
    assert_eq!(
        resp1.headers().get("x-gateway-auth-mode").unwrap().to_str().unwrap(),
        "passthrough"
    );
    let req1_id = resp1
        .headers()
        .get("x-gateway-request-id")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();

    // Verify upstream received exact secret and did NOT receive gateway-internal headers
    {
        let h = capture.last_headers.lock().unwrap();
        let auth = h.iter().find(|(k, _)| k == "authorization").map(|(_, v)| v.as_str());
        assert_eq!(auth, Some("Bearer sk-live-super-secret-98765"));
        assert!(!h.iter().any(|(k, _)| k == "x-agent-id"));
        assert!(!h.iter().any(|(k, _)| k == "x-trace-id"));
        assert!(!h.iter().any(|(k, _)| k == "x-gw-meta-env"));
        assert!(!h.iter().any(|(k, _)| k == "x-upstream-base-url"));
    }

    wait_for_log_count(&client, &gw_url, 1).await;

    let log1: Value = client
        .get(format!("{gw_url}/api/logs/{req1_id}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(log1["agent_id"], "planner-agent");
    assert_eq!(log1["agent_resolution_source"], "header");
    assert_eq!(log1["prompt_tokens"], 18);
    assert_eq!(log1["completion_tokens"], 9);
    assert_eq!(log1["assistant_response"], "Mock reply to: Plan the architecture");
    assert!(log1["custom_metadata_json"].as_str().unwrap().contains("prod"));

    // Verify raw secret appears NOWHERE in the persisted DB log JSON
    let serialized_log1 = serde_json::to_string(&log1).unwrap();
    assert!(
        !serialized_log1.contains(shared_secret),
        "Raw client secret leaked into persisted request log!"
    );

    // ------------------------------------------------------------------------
    // 2. Multi-Agent Shared Credential & Same Model (Coder Agent via Scoped URL)
    // ------------------------------------------------------------------------
    let resp2 = client
        .post(format!("{gw_url}/a/coder-agent/s/sess-shared-1/v1/chat/completions"))
        .header("Authorization", format!("Bearer {shared_secret}"))
        .header("X-Trace-Id", "trace-shared-001")
        .header("X-Parent-Span-Id", log1["span_id"].as_str().unwrap())
        .header("X-Upstream-Base-Url", &mock_url)
        .json(&json!({
            "model": "gpt-4o",
            "messages": [{"role": "user", "content": "Write the Rust module"}]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp2.status(), StatusCode::OK);
    wait_for_log_count(&client, &gw_url, 2).await;

    let matrix: Vec<Value> = client
        .get(format!("{gw_url}/api/stats/credentials"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(matrix.len(), 1, "Both agents used the same credential fingerprint");
    assert_eq!(matrix[0]["distinct_agents"], 2);
    assert_eq!(matrix[0]["distinct_models"], 1);
    assert_eq!(matrix[0]["agents"].as_array().unwrap().len(), 2);

    // ------------------------------------------------------------------------
    // 3. True SSE Streaming Passthrough & Reassembly
    // ------------------------------------------------------------------------
    let resp3 = client
        .post(format!("{gw_url}/a/streamer-agent/v1/chat/completions"))
        .header("Authorization", format!("Bearer {shared_secret}"))
        .header("X-Upstream-Base-Url", &mock_url)
        .json(&json!({
            "model": "gpt-4o",
            "stream": true,
            "messages": [{"role": "user", "content": "Stream hello"}]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp3.status(), StatusCode::OK);
    assert!(resp3
        .headers()
        .get("content-type")
        .unwrap()
        .to_str()
        .unwrap()
        .contains("text/event-stream"));
    let req3_id = resp3
        .headers()
        .get("x-gateway-request-id")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    let sse_text = resp3.text().await.unwrap();
    assert!(sse_text.contains("streamed world!"));
    assert!(sse_text.contains("[DONE]"));

    wait_for_log_count(&client, &gw_url, 3).await;
    let log3: Value = client
        .get(format!("{gw_url}/api/logs/{req3_id}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(log3["is_stream"], true);
    assert!(log3["ttft_ms"].as_i64().is_some());
    assert_eq!(log3["assistant_response"], "Hello streamed world!");
    assert_eq!(log3["total_tokens"], 17);

    // ------------------------------------------------------------------------
    // 4. Multi-Turn Auto-Session Grouping (no X-Session-Id passed)
    // ------------------------------------------------------------------------
    let turn1 = client
        .post(format!("{gw_url}/a/auto-sess-agent/v1/chat/completions"))
        .header("Authorization", format!("Bearer {shared_secret}"))
        .header("X-Upstream-Base-Url", &mock_url)
        .json(&json!({
            "model": "gpt-4o",
            "messages": [
                {"role": "system", "content": "Concise bot"},
                {"role": "user", "content": "First question"}
            ]
        }))
        .send()
        .await
        .unwrap();
    let sess_t1 = turn1
        .headers()
        .get("x-gateway-session-id")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert!(sess_t1.starts_with("auto-"));

    let turn2 = client
        .post(format!("{gw_url}/a/auto-sess-agent/v1/chat/completions"))
        .header("Authorization", format!("Bearer {shared_secret}"))
        .header("X-Upstream-Base-Url", &mock_url)
        .json(&json!({
            "model": "gpt-4o",
            "messages": [
                {"role": "system", "content": "Concise bot"},
                {"role": "user", "content": "First question"},
                {"role": "assistant", "content": "Mock reply to: First question"},
                {"role": "user", "content": "Follow up question"}
            ]
        }))
        .send()
        .await
        .unwrap();
    let sess_t2 = turn2
        .headers()
        .get("x-gateway-session-id")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert_eq!(sess_t1, sess_t2);

    wait_for_log_count(&client, &gw_url, 5).await;
    let sess_detail: Value = client
        .get(format!("{gw_url}/api/sessions/{sess_t1}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(sess_detail["turns"].as_array().unwrap().len(), 2);

    // ------------------------------------------------------------------------
    // 5. Anthropic Passthrough & Trace Waterfall
    // ------------------------------------------------------------------------
    let ant_secret = "sk-ant-secret-55555";
    let resp5 = client
        .post(format!("{gw_url}/a/reviewer-agent/passthrough/anthropic/v1/messages"))
        .header("x-api-key", ant_secret)
        .header("X-Trace-Id", "trace-shared-001")
        .header("X-Upstream-Base-Url", &mock_url)
        .json(&json!({
            "model": "claude-3-5-sonnet-20241022",
            "max_tokens": 128,
            "messages": [{"role": "user", "content": "Review code"}]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp5.status(), StatusCode::OK);
    {
        let h = capture.last_headers.lock().unwrap();
        let x_api = h.iter().find(|(k, _)| k == "x-api-key").map(|(_, v)| v.as_str());
        assert_eq!(x_api, Some(ant_secret));
    }

    wait_for_log_count(&client, &gw_url, 6).await;

    let trace_view: Value = client
        .get(format!("{gw_url}/api/traces/trace-shared-001"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(trace_view["span_count"], 3);

    // ------------------------------------------------------------------------
    // 6. Admin API & Built-in Dashboard Assets
    // ------------------------------------------------------------------------
    for path in ["/", "/styles.css", "/app.js", "/api/health"] {
        let r = client.get(format!("{gw_url}{path}")).send().await.unwrap();
        assert_eq!(r.status(), StatusCode::OK, "Expected 200 for {path}");
    }

    let settings_res = client
        .put(format!("{gw_url}/api/settings"))
        .json(&json!({
            "default_upstream_base_url": "https://api.openai.com",
            "passthrough_strict_mode": true,
            "allow_dynamic_upstream_header": true,
            "upstream_url_allowlist": [],
            "store_request_body": true,
            "store_response_body": true,
            "max_body_log_bytes": 131072,
            "inject_stream_usage": true,
            "require_agent_id": false,
            "log_retention_days": 14
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(settings_res.status(), StatusCode::OK);
    let updated_settings: Value = client
        .get(format!("{gw_url}/api/settings"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(updated_settings["log_retention_days"], 14);

    let created_route = client
        .post(format!("{gw_url}/api/providers"))
        .json(&json!({
            "name": "local-vllm",
            "model_pattern": "qwen-*",
            "provider_type": "openai_compatible",
            "upstream_base_url": "http://127.0.0.1:8000",
            "auth_mode": "passthrough",
            "priority": 15,
            "enabled": true
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(created_route.status(), StatusCode::CREATED);

    let models_res: Value = client
        .get(format!("{gw_url}/v1/models"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let has_qwen = models_res["data"]
        .as_array()
        .unwrap()
        .iter()
        .any(|m| m["id"] == "qwen-*");
    assert!(has_qwen, "Newly added provider route should appear in /v1/models");
}

#[tokio::test]
async fn test_latency_probe_and_history_api() {
    let (gw_url, _tmp_dir) = spawn_gateway().await;
    let client = reqwest::Client::new();

    // Health endpoint reports build_profile ("debug" under cargo test)
    let health: Value = client
        .get(format!("{gw_url}/api/health"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(health["status"], "ok");
    let profile = health["build_profile"].as_str().unwrap_or("");
    assert!(
        profile == "debug" || profile == "release",
        "Expected build_profile to be debug or release, got {profile:?}"
    );

    // Run latency probe against gateway's own /api/health with 2 iterations
    let probe_res = client
        .post(format!("{gw_url}/api/diagnostics/latency-probe"))
        .json(&json!({
            "target_url": format!("{gw_url}/api/health"),
            "method": "GET",
            "transport_mode": "direct",
            "iterations": 2,
            "include_tun_stages": true
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(probe_res.status(), StatusCode::OK);
    let report: Value = probe_res.json().await.unwrap();
    assert_eq!(report["stats"]["iterations"], 2);
    assert_eq!(report["stats"]["success_count"], 2);
    assert_eq!(report["primary_run"]["http_status"], 200);
    assert!(report["primary_run"]["ok"].as_bool().unwrap());

    let stage_ids: Vec<&str> = report["primary_run"]["stages"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|s| s["id"].as_str())
        .collect();
    for expected in [
        "sqlite_config_load",
        "route_attr_skills",
        "tun_proc_policy",
        "mitm_cert_mint",
        "dns_lookup",
        "tcp_connect",
        "http_ttfb",
        "content_download",
    ] {
        assert!(
            stage_ids.contains(&expected),
            "Missing expected stage '{expected}' in {stage_ids:?}"
        );
    }
    assert!(
        !report["findings"].as_array().unwrap().is_empty(),
        "Expected non-empty findings"
    );

    // History returns the recorded probe report
    let history: Value = client
        .get(format!("{gw_url}/api/diagnostics/latency-history"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(history.as_array().unwrap().len(), 1);
    assert_eq!(history[0]["id"], report["id"]);

    // Clear history works
    let del_res = client
        .delete(format!("{gw_url}/api/diagnostics/latency-history"))
        .send()
        .await
        .unwrap();
    assert_eq!(del_res.status(), StatusCode::OK);
    let history_after: Value = client
        .get(format!("{gw_url}/api/diagnostics/latency-history"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(history_after.as_array().unwrap().len(), 0);
}

#[tokio::test]
async fn test_proxy_records_routing_timings_and_server_timing_header() {
    let (mock_url, _capture) = spawn_mock_upstream().await;
    let (gw_url, _tmp_dir) = spawn_gateway().await;
    let client = reqwest::Client::new();

    let resp = client
        .post(format!("{gw_url}/a/timing-agent/v1/chat/completions"))
        .header("Authorization", "Bearer sk-timing-test-12345")
        .header("X-Upstream-Base-Url", &mock_url)
        .json(&json!({
            "model": "gpt-4o",
            "messages": [{"role": "user", "content": "Measure my latency"}]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let server_timing = resp
        .headers()
        .get("server-timing")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(server_timing.contains("db;dur="), "Expected db;dur= in Server-Timing, got {server_timing}");
    assert!(server_timing.contains("parse;dur="), "Expected parse;dur= in Server-Timing, got {server_timing}");
    assert!(server_timing.contains("route;dur="), "Expected route;dur= in Server-Timing, got {server_timing}");
    assert!(server_timing.contains("upstream;dur="), "Expected upstream;dur= in Server-Timing, got {server_timing}");

    wait_for_log_count(&client, &gw_url, 1).await;

    let recent: Value = client
        .get(format!("{gw_url}/api/diagnostics/recent-timings?limit=10"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let arr = recent.as_array().unwrap();
    assert_eq!(arr.len(), 1);
    assert_eq!(arr[0]["synthesized"], false);
    assert_eq!(arr[0]["pipeline"], "http_proxy");
    let stages = arr[0]["stages"].as_array().unwrap();
    assert!(stages.len() >= 5, "Expected >= 5 stages, got {}", stages.len());
}
