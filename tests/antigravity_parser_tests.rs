use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::time::Duration;

use axum::http::StatusCode;
use serde_json::{json, Value};
use tempfile::TempDir;

use llm_gateway::attribution::is_background_control_endpoint;
use llm_gateway::config::GatewayEnvConfig;
use llm_gateway::db::models::RequestLog;
use llm_gateway::db::{queries, Database};
use llm_gateway::parser::parse_antigravity_response;
use llm_gateway::routing::calculate_cost;
use llm_gateway::tun::capture_log::{ingest_tun_captured_exchange, TunCapturedHttpExchange};
use llm_gateway::{build_router, AppState};

async fn spawn_test_gateway() -> (String, Database, String, TempDir) {
    let tmp_dir = TempDir::new().unwrap();
    let db_path = tmp_dir.path().join("ag_test_gateway.db");

    let env_cfg = GatewayEnvConfig {
        host: "127.0.0.1".to_string(),
        port: 0,
        db_path: db_path.clone(),
        fingerprint_salt: Some("ag-test-salt".to_string()),
        dashboard_dir: None,
    };

    let db = Database::open(&db_path).unwrap();
    let salt = db
        .resolve_fingerprint_salt(env_cfg.fingerprint_salt.as_deref())
        .unwrap();
    let state = AppState::new(db.clone(), env_cfg, salt.clone()).unwrap();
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

    (format!("http://{addr}"), db, salt, tmp_dir)
}

fn make_ag_headers(token: &str) -> BTreeMap<String, String> {
    let mut h = BTreeMap::new();
    h.insert("authorization".to_string(), format!("Bearer {token}"));
    h.insert(
        "user-agent".to_string(),
        "antigravity/hub/2.38.0 (aidev_client; os_type=windows; arch=amd64)".to_string(),
    );
    h.insert("content-type".to_string(), "application/json".to_string());
    h
}

#[tokio::test]
async fn test_antigravity_sse_parser_and_multi_turn_session_unification() {
    let (gw_url, db, salt, _tmp) = spawn_test_gateway().await;
    let client = reqwest::Client::new();

    // ------------------------------------------------------------------------
    // 1. Multi-turn Antigravity streamGenerateContent with explicit request.sessionId
    //    (including model switching between gemini-2.5-pro and gemini-3-flash)
    // ------------------------------------------------------------------------
    let sse_turn1 = [
        format!(
            "data: {}\n\n",
            json!({
                "response": {
                    "candidates": [{
                        "content": {
                            "role": "model",
                            "parts": [{"thought": true, "text": "Let me inspect the request first."}]
                        }
                    }],
                    "modelVersion": "gemini-2.5-pro",
                    "responseId": "resp-ag-1"
                },
                "traceId": "ag-trace-001"
            })
        ),
        format!(
            "data: {}\n\n",
            json!({
                "response": {
                    "candidates": [{
                        "content": {
                            "role": "model",
                            "parts": [
                                {"text": "Sure, reading Cargo.toml now."},
                                {"functionCall": {"id": "fc-1", "name": "read_file", "args": {"path": "Cargo.toml"}}}
                            ]
                        },
                        "finishReason": "STOP"
                    }],
                    "usageMetadata": {
                        "promptTokenCount": 120,
                        "candidatesTokenCount": 45,
                        "totalTokenCount": 190,
                        "cachedContentTokenCount": 30,
                        "thoughtsTokenCount": 25
                    },
                    "modelVersion": "gemini-2.5-pro",
                    "responseId": "resp-ag-1"
                },
                "traceId": "ag-trace-001"
            })
        ),
    ]
    .join("");

    let receipt1 = ingest_tun_captured_exchange(
        &db,
        &salt,
        TunCapturedHttpExchange {
            agent_id: "antigravity".to_string(),
            process_name: "language_server.exe".to_string(),
            pid: Some(4200),
            capture_mode: "tun_mitm".to_string(),
            matched_rule_name: Some("Antigravity IDE & Language Server".to_string()),
            sni_or_host: "daily-cloudcode-pa.googleapis.com".to_string(),
            method: "POST".to_string(),
            path: "/v1internal:streamGenerateContent?alt=sse".to_string(),
            status_code: 200,
            request_headers: make_ag_headers("ya29.antigravity-token-123"),
            request_body: Some(
                json!({
                    "model": "gemini-2.5-pro",
                    "project": "aicode-consumers",
                    "request": {
                        "sessionId": "ag-conv-unified-777",
                        "systemInstruction": {"parts": [{"text": "You are Antigravity."}]},
                        "contents": [
                            {"role": "user", "parts": [{"text": "Check Cargo.toml dependencies"}]}
                        ]
                    },
                    "metadata": {"ideType": "ANTIGRAVITY"}
                })
                .to_string(),
            ),
            response_body: Some(sse_turn1),
            latency_ms: 410,
            ttft_ms: Some(95),
            client_ip: Some("127.0.0.1".to_string()),
        },
    )
    .await
    .unwrap();

    assert_eq!(receipt1.session_id, "ag-conv-unified-777");
    assert_eq!(receipt1.requested_model.as_deref(), Some("gemini-2.5-pro"));
    assert_eq!(receipt1.total_tokens, Some(190));

    let receipt2 = ingest_tun_captured_exchange(
        &db,
        &salt,
        TunCapturedHttpExchange {
            agent_id: "antigravity".to_string(),
            process_name: "language_server.exe".to_string(),
            pid: Some(4200),
            capture_mode: "tun_mitm".to_string(),
            matched_rule_name: Some("Antigravity IDE & Language Server".to_string()),
            sni_or_host: "daily-cloudcode-pa.googleapis.com".to_string(),
            method: "POST".to_string(),
            path: "/v1internal:generateContent".to_string(),
            status_code: 200,
            request_headers: make_ag_headers("ya29.antigravity-token-123"),
            request_body: Some(
                json!({
                    "model": "gemini-3-flash",
                    "project": "aicode-consumers",
                    "request": {
                        "sessionId": "ag-conv-unified-777",
                        "contents": [
                            {"role": "user", "parts": [{"text": "Check Cargo.toml dependencies"}]},
                            {"role": "model", "parts": [{"text": "Sure, reading Cargo.toml now."}]},
                            {"role": "user", "parts": [{"text": "Which SQLite crate is used?"}]}
                        ]
                    },
                    "metadata": {"ideType": "ANTIGRAVITY"}
                })
                .to_string(),
            ),
            response_body: Some(
                json!({
                    "response": {
                        "candidates": [{
                            "content": {
                                "role": "model",
                                "parts": [{"text": "The project uses rusqlite."}]
                            },
                            "finishReason": "STOP"
                        }],
                        "usageMetadata": {
                            "promptTokenCount": 210,
                            "candidatesTokenCount": 12,
                            "totalTokenCount": 222
                        },
                        "modelVersion": "gemini-3-flash",
                        "responseId": "resp-ag-2"
                    },
                    "traceId": "ag-trace-002"
                })
                .to_string(),
            ),
            latency_ms: 230,
            ttft_ms: None,
            client_ip: Some("127.0.0.1".to_string()),
        },
    )
    .await
    .unwrap();

    assert_eq!(receipt2.session_id, "ag-conv-unified-777");

    // ------------------------------------------------------------------------
    // 2. Fallback multi-turn Antigravity WITHOUT explicit sessionId, changing
    //    both model and systemInstruction mid-conversation -> grouped into auto-ag-*
    // ------------------------------------------------------------------------
    let auto_t1 = ingest_tun_captured_exchange(
        &db,
        &salt,
        TunCapturedHttpExchange {
            agent_id: "antigravity".to_string(),
            process_name: "language_server.exe".to_string(),
            pid: Some(4200),
            capture_mode: "tun_mitm".to_string(),
            matched_rule_name: Some("Antigravity IDE & Language Server".to_string()),
            sni_or_host: "cloudcode-pa.googleapis.com".to_string(),
            method: "POST".to_string(),
            path: "/v1internal:generateContent".to_string(),
            status_code: 200,
            request_headers: make_ag_headers("ya29.antigravity-token-123"),
            request_body: Some(
                json!({
                    "model": "gemini-2.5-pro",
                    "request": {
                        "systemInstruction": {"parts": [{"text": "Plan mode active."}]},
                        "contents": [{"role": "user", "parts": [{"text": "Refactor parser module"}]}]
                    }
                })
                .to_string(),
            ),
            response_body: Some(
                json!({"response": {"candidates": [{"content": {"role": "model", "parts": [{"text": "Planned!"}]}}]}})
                    .to_string(),
            ),
            latency_ms: 150,
            ttft_ms: None,
            client_ip: None,
        },
    )
    .await
    .unwrap();

    let auto_t2 = ingest_tun_captured_exchange(
        &db,
        &salt,
        TunCapturedHttpExchange {
            agent_id: "antigravity".to_string(),
            process_name: "language_server.exe".to_string(),
            pid: Some(4200),
            capture_mode: "tun_mitm".to_string(),
            matched_rule_name: Some("Antigravity IDE & Language Server".to_string()),
            sni_or_host: "cloudcode-pa.googleapis.com".to_string(),
            method: "POST".to_string(),
            path: "/v1internal:generateContent".to_string(),
            status_code: 200,
            request_headers: make_ag_headers("ya29.antigravity-token-123"),
            request_body: Some(
                json!({
                    "model": "gemini-3-flash",
                    "request": {
                        "systemInstruction": {"parts": [{"text": "Execution mode active."}]},
                        "contents": [
                            {"role": "user", "parts": [{"text": "Refactor parser module"}]},
                            {"role": "model", "parts": [{"text": "Planned!"}]},
                            {"role": "user", "parts": [{"text": "Apply edits now"}]}
                        ]
                    }
                })
                .to_string(),
            ),
            response_body: Some(
                json!({"response": {"candidates": [{"content": {"role": "model", "parts": [{"text": "Done!"}]}}]}})
                    .to_string(),
            ),
            latency_ms: 160,
            ttft_ms: None,
            client_ip: None,
        },
    )
    .await
    .unwrap();

    assert!(auto_t1.session_id.starts_with("auto-ag-"));
    assert_eq!(auto_t1.session_id, auto_t2.session_id);

    // ------------------------------------------------------------------------
    // 3. Background control endpoints group into a single ctrl-antigravity-* session
    // ------------------------------------------------------------------------
    let ctrl1 = ingest_tun_captured_exchange(
        &db,
        &salt,
        TunCapturedHttpExchange {
            agent_id: "antigravity".to_string(),
            process_name: "language_server.exe".to_string(),
            pid: Some(4200),
            capture_mode: "tun_mitm".to_string(),
            matched_rule_name: Some("Antigravity IDE & Language Server".to_string()),
            sni_or_host: "daily-cloudcode-pa.googleapis.com".to_string(),
            method: "POST".to_string(),
            path: "/v1internal:fetchAvailableModels".to_string(),
            status_code: 200,
            request_headers: make_ag_headers("ya29.antigravity-token-123"),
            request_body: Some(r#"{"project":"aicode-consumers"}"#.to_string()),
            response_body: Some(
                json!({
                    "models": {
                        "gemini-3-flash": {
                            "displayName": "Gemini 3 Flash",
                            "supportsThinking": true,
                            "recommended": true,
                            "maxTokens": 1048576,
                            "maxOutputTokens": 65536,
                            "quotaInfo": {"remainingFraction": 0.75, "resetTime": "2026-12-06T00:00:00Z"}
                        }
                    }
                })
                .to_string(),
            ),
            latency_ms: 90,
            ttft_ms: None,
            client_ip: None,
        },
    )
    .await
    .unwrap();

    let ctrl2 = ingest_tun_captured_exchange(
        &db,
        &salt,
        TunCapturedHttpExchange {
            agent_id: "antigravity".to_string(),
            process_name: "language_server.exe".to_string(),
            pid: Some(4200),
            capture_mode: "tun_mitm".to_string(),
            matched_rule_name: Some("Antigravity IDE & Language Server".to_string()),
            sni_or_host: "aicode.googleapis.com".to_string(),
            method: "GET".to_string(),
            path: "/v1alpha:fetchConfig".to_string(),
            status_code: 200,
            request_headers: make_ag_headers("ya29.antigravity-token-123"),
            request_body: None,
            response_body: Some(
                json!({"experimentConfig": {"enabledExperimentIds": [101, 102, 103]}}).to_string(),
            ),
            latency_ms: 70,
            ttft_ms: None,
            client_ip: None,
        },
    )
    .await
    .unwrap();

    assert!(ctrl1.session_id.starts_with("ctrl-antigravity-"));
    assert_eq!(ctrl1.session_id, ctrl2.session_id);

    // ------------------------------------------------------------------------
    // 4. Verify Lazy Loading APIs (`?include_bodies=false` and `/api/logs/:id/body`)
    // ------------------------------------------------------------------------
    let sess_lazy: Value = client
        .get(format!(
            "{gw_url}/api/sessions/ag-conv-unified-777?include_bodies=false"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    assert_eq!(sess_lazy["session"]["request_count"], 2);
    assert_eq!(sess_lazy["session"]["total_tokens"], 412);
    let turns = sess_lazy["turns"].as_array().unwrap();
    assert_eq!(turns.len(), 2);
    assert!(turns[0]["response_body_json"].is_null());
    assert!(turns[0]["request_body_json"].is_null());
    assert_eq!(turns[0]["bodies_omitted"], true);
    assert!(turns[0]["response_body_bytes"].as_i64().unwrap() > 100);
    assert_eq!(turns[0]["cached_tokens"], 30);
    assert_eq!(turns[0]["reasoning_tokens"], 25);
    assert_eq!(turns[0]["assistant_response"], "Sure, reading Cargo.toml now.");
    assert!(turns[0]["tool_calls_json"]
        .as_str()
        .unwrap()
        .contains("read_file"));

    // Log detail with ?include_bodies=false vs default backward-compatible GET
    let log_lazy: Value = client
        .get(format!(
            "{gw_url}/api/logs/{}?include_bodies=false",
            receipt1.log_id
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(log_lazy["response_body_json"].is_null());
    assert_eq!(log_lazy["bodies_omitted"], true);

    let log_full: Value = client
        .get(format!("{gw_url}/api/logs/{}", receipt1.log_id))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(log_full["response_body_json"].is_string());

    // Dedicated lazy payload endpoint `/api/logs/:id/body?part=response`
    let body_resp: Value = client
        .get(format!(
            "{gw_url}/api/logs/{}/body?part=response",
            receipt1.log_id
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(body_resp["request_body_json"].is_null());
    assert!(body_resp["response_body_json"].is_string());
    assert_eq!(body_resp["antigravity_parsed"]["kind"], "generate_content");
    assert_eq!(body_resp["antigravity_parsed"]["is_sse"], true);
    assert_eq!(body_resp["antigravity_parsed"]["sse_event_count"], 2);
    assert_eq!(
        body_resp["antigravity_parsed"]["thinking_text"],
        "Let me inspect the request first."
    );
    assert_eq!(
        body_resp["antigravity_parsed"]["assistant_text"],
        "Sure, reading Cargo.toml now."
    );
    assert_eq!(body_resp["antigravity_parsed"]["trace_id"], "ag-trace-001");
    assert_eq!(body_resp["antigravity_parsed"]["usage"]["cached_tokens"], 30);
    assert_eq!(body_resp["antigravity_parsed"]["usage"]["thoughts_tokens"], 25);

    // Check `fetchAvailableModels` Antigravity parser via lazy endpoint
    let models_body: Value = client
        .get(format!(
            "{gw_url}/api/logs/{}/body?part=response",
            ctrl1.log_id
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(models_body["antigravity_parsed"]["kind"], "available_models");
    assert_eq!(
        models_body["antigravity_parsed"]["details"]["models"][0]["id"],
        "gemini-3-flash"
    );

    // Direct parser test for cascadeId in metadata
    let ag_direct = parse_antigravity_response(
        "/v1internal:generateContent",
        "gemini-antigravity-tun",
        Some(r#"{"metadata":{"cascadeId":"cascade-999"},"response":{"candidates":[{"content":{"parts":[{"text":"hi"}]}}]}}"#),
    )
    .unwrap();
    assert_eq!(ag_direct.session_id.as_deref(), Some("cascade-999"));
    assert_eq!(
        ag_direct.session_id_source.as_deref(),
        Some("metadata.cascadeId")
    );
    let _ = Duration::from_millis(1);
}

#[tokio::test]
async fn test_regroup_sessions_merges_fragmented_antigravity_logs() {
    let (gw_url, db, _salt, _tmp) = spawn_test_gateway().await;
    let client = reqwest::Client::new();

    // Seed two fragmented control logs & two fragmented chat turns using random sess-* IDs
    let make_fragmented_log = |id: &str, sess_id: &str, endpoint: &str, method: &str, req_body: Option<String>, resp_body: Option<String>, ts: i64| RequestLog {
        id: id.to_string(),
        request_id: format!("req-{id}"),
        created_at: "2026-12-05T10:00:00Z".to_string(),
        created_at_ms: ts,
        session_id: sess_id.to_string(),
        trace_id: format!("tr-{id}"),
        parent_span_id: None,
        span_id: format!("sp-{id}"),
        turn_index: 1,
        agent_id: "antigravity".to_string(),
        agent_name: Some("language_server.exe".to_string()),
        agent_role: None,
        agent_resolution_source: "tun_mitm_capture".to_string(),
        credential_fingerprint: "abcd1234efgh5678".to_string(),
        credential_hint: "ya29...7890".to_string(),
        auth_mode: "passthrough".to_string(),
        end_user_id: None,
        client_ip: None,
        user_agent: Some("antigravity/hub/2.38.0".to_string()),
        provider: "gemini-antigravity-tun".to_string(),
        upstream_url: format!("https://daily-cloudcode-pa.googleapis.com{endpoint}"),
        endpoint: endpoint.to_string(),
        http_method: method.to_string(),
        requested_model: None,
        resolved_model: None,
        is_stream: false,
        status_code: 200,
        status: "success".to_string(),
        error_message: None,
        latency_ms: 100,
        ttft_ms: None,
        prompt_tokens: None,
        completion_tokens: None,
        total_tokens: None,
        cached_tokens: None,
        cached_output_tokens: None,
        reasoning_tokens: None,
        estimated_cost_usd: None,
        system_prompt: None,
        last_user_message: None,
        assistant_response: None,
        tool_calls_json: None,
        request_messages_json: None,
        request_body_json: req_body,
        response_body_json: resp_body,
        request_headers_json: "{}".to_string(),
        custom_metadata_json: None,
        tags_json: None,
        request_body_bytes: None,
        response_body_bytes: None,
        bodies_omitted: None,
    };

    let logs = vec![
        make_fragmented_log(
            "frag-1",
            "sess-rand-1",
            "/v1alpha:fetchConfig",
            "GET",
            None,
            Some(r#"{"experimentConfig":{"enabledExperimentIds":[1,2]}}"#.to_string()),
            1000,
        ),
        make_fragmented_log(
            "frag-2",
            "sess-rand-2",
            "/v1internal:loadCodeAssist",
            "POST",
            Some(r#"{"metadata":{"ideType":"ANTIGRAVITY"}}"#.to_string()),
            Some(r#"{"currentTier":{"id":"free-tier","name":"Antigravity"},"cloudaicompanionProject":"p1"}"#.to_string()),
            2000,
        ),
        make_fragmented_log(
            "frag-3",
            "sess-rand-3",
            "/v1internal:generateContent",
            "POST",
            Some(json!({"model":"gemini-2.5-pro","metadata":{"conversationId":"conv-backfill-1"},"request":{"contents":[{"role":"user","parts":[{"text":"Hello"}]}]}}).to_string()),
            Some(json!({"response":{"candidates":[{"content":{"parts":[{"text":"World"}]}}],"usageMetadata":{"promptTokenCount":5,"candidatesTokenCount":3,"totalTokenCount":8}}}).to_string()),
            3000,
        ),
        make_fragmented_log(
            "frag-4",
            "sess-rand-4",
            "/v1internal:generateContent",
            "POST",
            Some(json!({"model":"gemini-3-flash","metadata":{"conversationId":"conv-backfill-1"},"request":{"contents":[{"role":"user","parts":[{"text":"Hello"}]},{"role":"model","parts":[{"text":"World"}]},{"role":"user","parts":[{"text":"Next turn"}]}]}}).to_string()),
            Some(json!({"response":{"candidates":[{"content":{"parts":[{"text":"Turn 2 reply"}]}}],"usageMetadata":{"promptTokenCount":10,"candidatesTokenCount":4,"totalTokenCount":14}}}).to_string()),
            4000,
        ),
    ];

    db.run(move |conn| {
        for l in logs {
            queries::insert_request_log_and_upsert_session_and_agent(conn, &l)?;
        }
        Ok(())
    })
    .await
    .unwrap();

    let resp = client
        .post(format!("{gw_url}/api/sessions/regroup"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let regroup_res: Value = resp.json().await.unwrap();
    assert_eq!(regroup_res["logs_scanned"], 4);
    assert_eq!(regroup_res["logs_updated"], 4);
    assert_eq!(regroup_res["sessions_before"], 4);
    assert_eq!(regroup_res["sessions_after"], 2);

    let unified: Value = client
        .get(format!("{gw_url}/api/sessions/conv-backfill-1?include_bodies=false"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(unified["session"]["request_count"], 2);
    assert_eq!(unified["session"]["total_tokens"], 22);
    assert_eq!(unified["turns"].as_array().unwrap().len(), 2);
}

#[test]
fn test_background_control_endpoint_classification() {
    for (ep, method) in [
        ("/log", "POST"),
        ("/v1internal/cascadeNuxes?page_size=1000", "GET"),
        ("/v1internal:fetchAvailableModels", "POST"),
        ("/v1internal:retrieveUserQuotaSummary", "POST"),
        ("/v1alpha:fetchConfig", "GET"),
        ("/manifest/latest-x64-win.yml?noCache=123", "GET"),
        ("/v1/rgstr", "POST"),
        ("/oauth2/v2/userinfo", "GET"),
    ] {
        assert!(
            is_background_control_endpoint(ep, method),
            "{method} {ep} should be classified as background control/telemetry"
        );
    }

    for (ep, method) in [
        ("/v1internal:streamGenerateContent?alt=sse", "POST"),
        ("/v1internal:generateContent", "POST"),
        ("/v1/chat/completions", "POST"),
        ("/v1/messages", "POST"),
        ("/v1/responses", "POST"),
    ] {
        assert!(
            !is_background_control_endpoint(ep, method),
            "{method} {ep} must NOT be excluded as background metadata"
        );
    }
}

#[tokio::test]
async fn test_purge_logs_by_time_range_and_session_recomputation() {
    let (gw_url, db, _salt, _tmp) = spawn_test_gateway().await;
    let client = reqwest::Client::new();

    let make_timed_log = |id: &str, sess_id: &str, agent_id: &str, created_at: &str, ts_ms: i64, tokens: i64, status: &str| RequestLog {
        id: id.to_string(),
        request_id: format!("req-{id}"),
        created_at: created_at.to_string(),
        created_at_ms: ts_ms,
        session_id: sess_id.to_string(),
        trace_id: format!("tr-{id}"),
        parent_span_id: None,
        span_id: format!("sp-{id}"),
        turn_index: 1,
        agent_id: agent_id.to_string(),
        agent_name: Some(agent_id.to_string()),
        agent_role: None,
        agent_resolution_source: "tun_mitm_capture".to_string(),
        credential_fingerprint: "fp123456".to_string(),
        credential_hint: "key...1234".to_string(),
        auth_mode: "passthrough".to_string(),
        end_user_id: None,
        client_ip: None,
        user_agent: None,
        provider: "gemini-antigravity-tun".to_string(),
        upstream_url: "https://daily-cloudcode-pa.googleapis.com/v1internal:generateContent".to_string(),
        endpoint: "/v1internal:generateContent".to_string(),
        http_method: "POST".to_string(),
        requested_model: Some("gemini-2.5-pro".to_string()),
        resolved_model: Some("gemini-2.5-pro".to_string()),
        is_stream: false,
        status_code: if status == "error" { 500 } else { 200 },
        status: status.to_string(),
        error_message: None,
        latency_ms: 100,
        ttft_ms: None,
        prompt_tokens: Some(tokens / 2),
        completion_tokens: Some(tokens - tokens / 2),
        total_tokens: Some(tokens),
        cached_tokens: None,
        cached_output_tokens: None,
        reasoning_tokens: None,
        estimated_cost_usd: Some(0.01),
        system_prompt: None,
        last_user_message: Some(format!("msg-{id}")),
        assistant_response: Some("ok".to_string()),
        tool_calls_json: None,
        request_messages_json: None,
        request_body_json: None,
        response_body_json: None,
        request_headers_json: "{}".to_string(),
        custom_metadata_json: None,
        tags_json: None,
        request_body_bytes: None,
        response_body_bytes: None,
        bodies_omitted: None,
    };

    let ts = |iso: &str| {
        chrono::DateTime::parse_from_rfc3339(iso)
            .unwrap()
            .timestamp_millis()
    };

    // Session A: 2 logs (08:00Z, 09:00Z). Session B: 1 log (09:30Z). Session C (claude-code): 1 log (09:30Z).
    let seeded = vec![
        make_timed_log("l1", "sess-A", "antigravity", "2026-12-05T08:00:00Z", ts("2026-12-05T08:00:00Z"), 100, "success"),
        make_timed_log("l2", "sess-A", "antigravity", "2026-12-05T09:00:00Z", ts("2026-12-05T09:00:00Z"), 200, "error"),
        make_timed_log("l3", "sess-B", "antigravity", "2026-12-05T09:30:00Z", ts("2026-12-05T09:30:00Z"), 50, "success"),
        make_timed_log("l4", "sess-C", "claude-code", "2026-12-05T09:30:00Z", ts("2026-12-05T09:30:00Z"), 80, "success"),
    ];

    db.run(move |conn| {
        for l in seeded {
            queries::insert_request_log_and_upsert_session_and_agent(conn, &l)?;
        }
        Ok(())
    })
    .await
    .unwrap();

    // 1. Validation: missing bounds or start > end returns 400
    let bad_empty = client
        .post(format!("{gw_url}/api/logs/purge-range"))
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_empty.status(), StatusCode::BAD_REQUEST);

    let bad_inverted = client
        .post(format!("{gw_url}/api/logs/purge-range"))
        .json(&json!({
            "start_at": "2026-12-05T10:00:00Z",
            "end_at": "2026-12-05T09:00:00Z"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_inverted.status(), StatusCode::BAD_REQUEST);

    // 2. Dry-run preview for [08:30, 09:45] scoped to antigravity -> matches l2 & l3 (2 rows)
    let dry_res: Value = client
        .post(format!("{gw_url}/api/logs/purge-range"))
        .json(&json!({
            "start_at": "2026-12-05T08:30:00Z",
            "end_at": "2026-12-05T09:45:00Z",
            "agent_id": "antigravity",
            "dry_run": true
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(dry_res["dry_run"], true);
    assert_eq!(dry_res["deleted_count"], 2);

    // 3. Actual deletion -> deletes l2 & l3, updates sess-A (back to 1 req / 100 tok / 0 errors),
    //    deletes empty sess-B, and leaves sess-C untouched!
    let purge_res: Value = client
        .post(format!("{gw_url}/api/logs/purge-range"))
        .json(&json!({
            "start_at": "2026-12-05T08:30:00Z",
            "end_at": "2026-12-05T09:45:00Z",
            "agent_id": "antigravity",
            "dry_run": false
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(purge_res["dry_run"], false);
    assert_eq!(purge_res["deleted_count"], 2);
    assert_eq!(purge_res["sessions_deleted"], 1);
    assert_eq!(purge_res["sessions_updated"], 1);

    let sess_a: Value = client
        .get(format!("{gw_url}/api/sessions/sess-A?include_bodies=false"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(sess_a["session"]["request_count"], 1);
    assert_eq!(sess_a["session"]["total_tokens"], 100);
    assert_eq!(sess_a["session"]["error_count"], 0);

    let sess_b = client
        .get(format!("{gw_url}/api/sessions/sess-B"))
        .send()
        .await
        .unwrap();
    assert_eq!(sess_b.status(), StatusCode::NOT_FOUND);

    let sess_c: Value = client
        .get(format!("{gw_url}/api/sessions/sess-C?include_bodies=false"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(sess_c["session"]["request_count"], 1);
}

#[tokio::test]
async fn test_cached_input_and_output_cost_calculation_and_settings_auto_tun() {
    // 1. Unit check for calculate_cost with cached input + cached output tokens
    // Prompt = 1_000_000 (of which 600_000 cached input, 400_000 uncached input)
    // Completion = 500_000 (of which 200_000 cached output, 300_000 uncached output)
    // Prices: input=$2.0, output=$10.0, cached_in=$0.5, cached_out=$2.5
    // Expected = 0.4*2.0 + 0.6*0.5 + 0.3*10.0 + 0.2*2.5 = 0.8 + 0.3 + 3.0 + 0.5 = 4.6
    let exact = calculate_cost(
        Some(2.0),
        Some(10.0),
        Some(0.5),
        Some(2.5),
        Some(1_000_000),
        Some(500_000),
        Some(600_000),
        Some(200_000),
    )
    .unwrap();
    assert!((exact - 4.6).abs() < 1e-9, "Expected 4.6, got {exact}");

    // Default 25% discount when cached prices are omitted:
    // cached_in = 0.25*2.0 = 0.5, cached_out = 0.25*10.0 = 2.5 -> same 4.6
    let default_discount = calculate_cost(
        Some(2.0),
        Some(10.0),
        None,
        None,
        Some(1_000_000),
        Some(500_000),
        Some(600_000),
        Some(200_000),
    )
    .unwrap();
    assert!((default_discount - 4.6).abs() < 1e-9);

    // 2. Integration check: ProviderRoute cache pricing + TUN capture ingestion + Settings auto_start_tun
    let (gw_url, db, salt, _tmp) = spawn_test_gateway().await;
    let client = reqwest::Client::new();

    let created_route = client
        .post(format!("{gw_url}/api/providers"))
        .json(&json!({
            "name": "gemini-cached-pricing",
            "model_pattern": "gemini-2.5-*",
            "provider_type": "openai_compatible",
            "upstream_base_url": "https://generativelanguage.googleapis.com",
            "auth_mode": "passthrough",
            "input_cost_per_1m": 2.0,
            "output_cost_per_1m": 10.0,
            "cached_input_cost_per_1m": 0.2,
            "cached_output_cost_per_1m": 2.0,
            "priority": 5,
            "enabled": true
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(created_route.status(), StatusCode::CREATED);
    let route_val: Value = created_route.json().await.unwrap();
    assert_eq!(route_val["cached_input_cost_per_1m"], 0.2);
    assert_eq!(route_val["cached_output_cost_per_1m"], 2.0);

    let receipt = ingest_tun_captured_exchange(
        &db,
        &salt,
        TunCapturedHttpExchange {
            agent_id: "antigravity".to_string(),
            process_name: "language_server.exe".to_string(),
            pid: Some(1234),
            capture_mode: "tun_mitm".to_string(),
            matched_rule_name: Some("Antigravity IDE & Language Server".to_string()),
            sni_or_host: "daily-cloudcode-pa.googleapis.com".to_string(),
            method: "POST".to_string(),
            path: "/v1internal:generateContent".to_string(),
            status_code: 200,
            request_headers: make_ag_headers("ya29.cache-test"),
            request_body: Some(
                json!({
                    "model": "gemini-2.5-pro",
                    "request": {"contents": [{"role": "user", "parts": [{"text": "Cache test"}]}]}
                })
                .to_string(),
            ),
            response_body: Some(
                json!({
                    "response": {
                        "candidates": [{"content": {"parts": [{"text": "Cached reply"}]}}],
                        "usageMetadata": {
                            "promptTokenCount": 1_000_000,
                            "candidatesTokenCount": 500_000,
                            "totalTokenCount": 1_500_000,
                            "cachedContentTokenCount": 600_000,
                            "cachedOutputTokenCount": 200_000
                        }
                    }
                })
                .to_string(),
            ),
            latency_ms: 120,
            ttft_ms: None,
            client_ip: None,
        },
    )
    .await
    .unwrap();

    // Expected cost:
    // uncached_in (400k)*2.0 + cached_in (600k)*0.2 + uncached_out (300k)*10.0 + cached_out (200k)*2.0
    // = 0.8 + 0.12 + 3.0 + 0.4 = 4.32
    let log_val: Value = client
        .get(format!("{gw_url}/api/logs/{}?include_bodies=false", receipt.log_id))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(log_val["cached_tokens"], 600_000);
    assert_eq!(log_val["cached_output_tokens"], 200_000);
    let est = log_val["estimated_cost_usd"].as_f64().unwrap();
    assert!((est - 4.32).abs() < 1e-6, "Expected 4.32, got {est}");

    // 3. Settings roundtrip for auto_start_tun + auto_start_tun_mode
    let put_set = client
        .put(format!("{gw_url}/api/settings"))
        .json(&json!({
            "default_upstream_base_url": "https://api.openai.com",
            "passthrough_strict_mode": true,
            "allow_dynamic_upstream_header": true,
            "upstream_url_allowlist": [],
            "store_request_body": true,
            "store_response_body": true,
            "max_body_log_bytes": 262144,
            "inject_stream_usage": true,
            "require_agent_id": false,
            "log_retention_days": 30,
            "auto_start_tun": true,
            "auto_start_tun_mode": "sandbox"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(put_set.status(), StatusCode::OK);
    let got_set: Value = client
        .get(format!("{gw_url}/api/settings"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(got_set["auto_start_tun"], true);
    assert_eq!(got_set["auto_start_tun_mode"], "sandbox");
}
