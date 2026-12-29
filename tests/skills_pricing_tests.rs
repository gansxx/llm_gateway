use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use serde_json::{json, Value};
use tempfile::TempDir;

use llm_gateway::config::GatewayEnvConfig;
use llm_gateway::db::models::GatewaySettings;
use llm_gateway::db::Database;
use llm_gateway::{build_router, AppState};

#[derive(Clone, Default)]
struct MockUpstreamState {
    last_headers: Arc<Mutex<Vec<(String, String)>>>,
    last_body: Arc<Mutex<Option<Value>>>,
}

async fn mock_openai_handler(
    State(st): State<MockUpstreamState>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    {
        let mut guard = st.last_headers.lock().unwrap();
        guard.clear();
        for (k, v) in headers.iter() {
            guard.push((
                k.as_str().to_ascii_lowercase(),
                v.to_str().unwrap_or("").to_string(),
            ));
        }
    }
    *st.last_body.lock().unwrap() = Some(body.clone());

    let model = body
        .get("model")
        .and_then(|v| v.as_str())
        .unwrap_or("test-model")
        .to_string();

    (
        StatusCode::OK,
        Json(json!({
            "id": "chatcmpl-test-01",
            "object": "chat.completion",
            "model": model,
            "choices": [{
                "index": 0,
                "message": {
                    "role": "assistant",
                    "content": "Hello from internal credential!"
                },
                "finish_reason": "stop"
            }],
            "usage": {
                "prompt_tokens": 20,
                "completion_tokens": 10,
                "total_tokens": 30,
                "prompt_tokens_details": {
                    "cached_tokens": 8
                }
            }
        })),
    )
        .into_response()
}

async fn spawn_mock_upstream() -> (String, MockUpstreamState) {
    let st = MockUpstreamState::default();
    let app = Router::new()
        .route("/v1/chat/completions", post(mock_openai_handler))
        .with_state(st.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (format!("http://{addr}"), st)
}

async fn spawn_test_gateway() -> (String, Database, TempDir) {
    let tmp_dir = TempDir::new().unwrap();
    let db_path = tmp_dir.path().join("skills_pricing_test.db");

    let env_cfg = GatewayEnvConfig {
        host: "127.0.0.1".to_string(),
        port: 0,
        db_path: db_path.clone(),
        fingerprint_salt: Some("skills-test-salt".to_string()),
        dashboard_dir: None,
    };

    let db = Database::open(&db_path).unwrap();
    let salt = db
        .resolve_fingerprint_salt(env_cfg.fingerprint_salt.as_deref())
        .unwrap();
    let state = AppState::new(db.clone(), env_cfg, salt).unwrap();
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

    (format!("http://{addr}"), db, tmp_dir)
}

#[tokio::test]
async fn test_skills_upload_mount_and_proxy_injection() {
    let (gw_url, _db, _tmp) = spawn_test_gateway().await;
    let (upstream_url, upstream_cap) = spawn_mock_upstream().await;
    let client = reqwest::Client::new();

    // Register a route pointing at mock upstream
    let route_resp = client
        .post(format!("{gw_url}/api/providers"))
        .json(&json!({
            "name": "mock-skill-route",
            "model_pattern": "skill-test-*",
            "provider_type": "openai_compatible",
            "upstream_base_url": upstream_url,
            "auth_mode": "passthrough",
            "priority": 10,
            "enabled": true
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(route_resp.status(), StatusCode::CREATED);

    // 1. Upload raw SKILL.md with YAML frontmatter via POST /api/skills/upload
    let skill_md = "---\nname: rust-safety-skill\ndescription: Enforce strict error handling\n---\nAlways check Result and never swallow errors.\n";
    let up_resp = client
        .post(format!("{gw_url}/api/skills/upload?mounted_agents=agent-alpha"))
        .header("content-type", "text/markdown; charset=utf-8")
        .body(skill_md)
        .send()
        .await
        .unwrap();
    assert_eq!(up_resp.status(), StatusCode::CREATED);
    let skill_json: Value = up_resp.json().await.unwrap();
    assert_eq!(skill_json["name"], "rust-safety-skill");
    assert_eq!(skill_json["description"], "Enforce strict error handling");
    assert_eq!(skill_json["mounted_agents"], json!(["agent-alpha"]));
    let skill_id = skill_json["id"].as_str().unwrap().to_string();

    // 2. Mount another agent with mode=add, filter via ?agent_id=
    let mount_resp = client
        .post(format!("{gw_url}/api/skills/{skill_id}/mount"))
        .json(&json!({ "agent_ids": ["agent-gamma"], "mode": "add" }))
        .send()
        .await
        .unwrap();
    assert_eq!(mount_resp.status(), StatusCode::OK);
    let mounted: Value = mount_resp.json().await.unwrap();
    assert_eq!(
        mounted["mounted_agents"],
        json!(["agent-alpha", "agent-gamma"])
    );

    let list_alpha: Vec<Value> = client
        .get(format!("{gw_url}/api/skills?agent_id=agent-alpha"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(list_alpha.len(), 1);

    let list_beta: Vec<Value> = client
        .get(format!("{gw_url}/api/skills?agent_id=agent-beta"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(list_beta.len(), 0);

    // 3. Call proxy as agent-alpha -> mounted skill must be injected into upstream messages
    let chat_resp = client
        .post(format!("{gw_url}/a/agent-alpha/v1/chat/completions"))
        .header("authorization", "Bearer sk-client-123")
        .json(&json!({
            "model": "skill-test-1",
            "messages": [{ "role": "user", "content": "Hello" }]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(chat_resp.status(), StatusCode::OK);

    {
        let sent_body = upstream_cap.last_body.lock().unwrap().clone().unwrap();
        let msgs = sent_body["messages"].as_array().unwrap();
        assert_eq!(msgs[0]["role"], "system");
        let sys_txt = msgs[0]["content"].as_str().unwrap();
        assert!(
            sys_txt.contains("<skill name=\"rust-safety-skill\"")
                && sys_txt.contains("Always check Result"),
            "Expected mounted skill in upstream system prompt, got: {sys_txt}"
        );
    }

    // 4. X-Skip-Skills: true skips injection and is stripped before upstream
    let skip_resp = client
        .post(format!("{gw_url}/a/agent-alpha/v1/chat/completions"))
        .header("authorization", "Bearer sk-client-123")
        .header("x-skip-skills", "true")
        .json(&json!({
            "model": "skill-test-1",
            "messages": [{ "role": "user", "content": "No skills please" }]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(skip_resp.status(), StatusCode::OK);

    {
        let sent_body = upstream_cap.last_body.lock().unwrap().clone().unwrap();
        let msgs = sent_body["messages"].as_array().unwrap();
        assert_eq!(msgs.len(), 1);
        assert_eq!(msgs[0]["role"], "user");
        let sent_headers = upstream_cap.last_headers.lock().unwrap();
        assert!(
            !sent_headers.iter().any(|(k, _)| k == "x-skip-skills"),
            "x-skip-skills internal header must not leak upstream"
        );
    }

    // 5. Call proxy as unmounted agent-beta -> no skill injected
    let beta_resp = client
        .post(format!("{gw_url}/a/agent-beta/v1/chat/completions"))
        .header("authorization", "Bearer sk-client-123")
        .json(&json!({
            "model": "skill-test-1",
            "messages": [{ "role": "user", "content": "Hi" }]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(beta_resp.status(), StatusCode::OK);
    let sent_body = upstream_cap.last_body.lock().unwrap().clone().unwrap();
    assert_eq!(sent_body["messages"].as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn test_help_endpoint_markdown_and_json() {
    let (gw_url, _db, _tmp) = spawn_test_gateway().await;
    let client = reqwest::Client::new();

    let md_resp = client.get(format!("{gw_url}/help")).send().await.unwrap();
    assert_eq!(md_resp.status(), StatusCode::OK);
    let md_ct = md_resp
        .headers()
        .get("content-type")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert!(md_ct.contains("text/markdown"), "unexpected CT: {md_ct}");
    let md_text = md_resp.text().await.unwrap();
    assert!(md_text.contains("/api/skills/upload"));
    assert!(md_text.contains("/api/providers/pricing"));

    let json_resp = client
        .get(format!("{gw_url}/help?format=json"))
        .send()
        .await
        .unwrap();
    assert_eq!(json_resp.status(), StatusCode::OK);
    let doc: Value = json_resp.json().await.unwrap();
    assert!(doc["skills_api"].is_array());
    assert!(doc["pricing_api"].is_array());
    assert!(doc["playground_and_logs_api"].is_array());
}

#[tokio::test]
async fn test_retention_default_never_delete_pricing_and_playground() {
    // 1. Default setting is -1 (never delete)
    assert_eq!(GatewaySettings::default().log_retention_days, -1);

    let (gw_url, db, _tmp) = spawn_test_gateway().await;
    let (upstream_url, upstream_cap) = spawn_mock_upstream().await;
    let client = reqwest::Client::new();

    let settings: Value = client
        .get(format!("{gw_url}/api/settings"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(settings["log_retention_days"], -1);

    // 2. Verify built-in seeded routes carry current pricing including cache input/output rates
    let seeded_routes: Vec<Value> = client
        .get(format!("{gw_url}/api/providers"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let priced_count = seeded_routes
        .iter()
        .filter(|r| r["input_cost_per_1m"].as_f64().is_some())
        .count();
    assert!(priced_count >= 5, "expected at least 5 priced default routes");
    for r in &seeded_routes {
        if r["input_cost_per_1m"].as_f64().is_some() {
            assert!(
                r["cached_input_cost_per_1m"].as_f64().is_some(),
                "route {} missing cached_input_cost_per_1m",
                r["name"]
            );
            assert!(
                r["cached_output_cost_per_1m"].as_f64().is_some(),
                "route {} missing cached_output_cost_per_1m",
                r["name"]
            );
        }
    }

    // 3. Create a stored_key route pointing to mock upstream (keeping secret server-side)
    let secret = "sk-internal-super-secret-9999";
    let created: Value = client
        .post(format!("{gw_url}/api/providers"))
        .json(&json!({
            "name": "pg-internal-route",
            "model_pattern": "pg-test-*",
            "provider_type": "openai_compatible",
            "upstream_base_url": upstream_url,
            "auth_mode": "stored_key",
            "api_key_value": secret,
            "input_cost_per_1m": 2.5,
            "output_cost_per_1m": 10.0,
            "cached_input_cost_per_1m": 1.25,
            "cached_output_cost_per_1m": 2.5,
            "priority": 5,
            "enabled": true
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let route_id = created["id"].as_str().unwrap().to_string();
    assert_eq!(created["has_stored_key"], true);
    assert!(!created.to_string().contains(secret));

    // 4. Dynamic batch + single pricing update API (including cache prices)
    let batch_res: Value = client
        .post(format!("{gw_url}/api/providers/pricing"))
        .json(&json!({
            "items": [
                {
                    "name": "pg-internal-route",
                    "input_cost_per_1m": 3.0,
                    "output_cost_per_1m": 12.0,
                    "cached_input_cost_per_1m": 0.75,
                    "cached_output_cost_per_1m": 3.0
                },
                {
                    "name": "nonexistent-route",
                    "input_cost_per_1m": 1.0
                }
            ]
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(batch_res["updated_count"], 1);
    assert_eq!(batch_res["unmatched"], json!(["nonexistent-route"]));

    let patch_res: Value = client
        .patch(format!("{gw_url}/api/providers/{route_id}/pricing"))
        .json(&json!({
            "cached_input_cost_per_1m": 0.60,
            "cached_output_cost_per_1m": 2.40
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(patch_res["cached_input_cost_per_1m"], 0.60);
    assert_eq!(patch_res["cached_output_cost_per_1m"], 2.40);
    assert_eq!(patch_res["input_cost_per_1m"], 3.0);

    // 5. Internal Credential Playground Chat Test
    let pg_resp: Value = client
        .post(format!("{gw_url}/api/playground/chat"))
        .json(&json!({
            "route_id": route_id,
            "model": "pg-test-1",
            "agent_id": "pg-agent",
            "prompt": "Ping test"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(pg_resp["status_code"], 200);
    assert_eq!(pg_resp["assistant_reply"], "Hello from internal credential!");
    assert_eq!(
        pg_resp["credential_source"],
        "route_stored_key:pg-internal-route"
    );
    let req_id = pg_resp["request_id"].as_str().unwrap().to_string();
    assert!(!pg_resp.to_string().contains(secret));

    // Verify upstream received the internal secret
    {
        let sent_headers = upstream_cap.last_headers.lock().unwrap();
        assert!(sent_headers
            .iter()
            .any(|(k, v)| k == "authorization" && v == &format!("Bearer {secret}")));
    }

    // Verify SQLite never stores the raw secret
    let stored_log: Value = client
        .get(format!("{gw_url}/api/logs/{req_id}?include_bodies=true"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(!stored_log.to_string().contains(secret));

    // 6. Purge with days = -1 never deletes any records
    let purge_res: Value = client
        .post(format!("{gw_url}/api/logs/purge"))
        .json(&json!({ "days": -1 }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(purge_res["purged_count"], 0);

    let total_after: i64 = db
        .run(|conn| Ok(conn.query_row("SELECT COUNT(*) FROM request_logs", [], |r| r.get(0))?))
        .await
        .unwrap();
    assert_eq!(total_after, 1);
}

#[tokio::test]
async fn test_provider_model_granular_pricing_resolution_and_crud() {
    let (gw_url, _db, _tmp) = spawn_test_gateway().await;
    let (upstream_url, _cap) = spawn_mock_upstream().await;
    let client = reqwest::Client::new();

    // 1. Seeded table should expose distinct Provider x Model rates
    let seeded: Vec<Value> = client
        .get(format!("{gw_url}/api/pricing?provider=openai"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        seeded.iter().any(|r| r["model_pattern"] == "gpt-4o-mini*"),
        "expected gpt-4o-mini* in openai pricing seeds"
    );
    assert!(
        seeded.iter().any(|r| r["model_pattern"] == "gpt-4o*"),
        "expected gpt-4o* in openai pricing seeds"
    );

    // 1b. Seeded Antigravity route + official Gemini 4 Carbon / Neon / Hydrogen pricing
    let routes_list: Vec<Value> = client
        .get(format!("{gw_url}/api/providers"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        routes_list.iter().any(|r| r["name"] == "antigravity"),
        "expected built-in antigravity route"
    );

    let ag_pricing: Vec<Value> = client
        .get(format!("{gw_url}/api/pricing?provider=antigravity"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let find_ag = |pat: &str| {
        ag_pricing
            .iter()
            .find(|r| r["model_pattern"] == pat)
            .unwrap_or_else(|| panic!("missing {pat} in antigravity pricing"))
    };
    let carbon = find_ag("gemini-4-carbon*,*carbon*");
    assert_eq!(carbon["input_cost_per_1m"], 4.0);
    assert_eq!(carbon["output_cost_per_1m"], 20.0);
    assert_eq!(carbon["cached_input_cost_per_1m"], 0.2);

    let neon = find_ag("gemini-4-neon*,*neon*");
    assert_eq!(neon["input_cost_per_1m"], 3.0);
    assert_eq!(neon["output_cost_per_1m"], 15.0);
    assert_eq!(neon["cached_input_cost_per_1m"], 0.15);

    let hydrogen = find_ag("gemini-4-hydrogen*,*hydrogen*");
    assert_eq!(hydrogen["input_cost_per_1m"], 1.5);
    assert_eq!(hydrogen["output_cost_per_1m"], 7.5);
    assert_eq!(hydrogen["cached_input_cost_per_1m"], 0.075);

    let parsed_ag: Vec<llm_gateway::db::models::ModelPricingRecord> =
        serde_json::from_value(Value::Array(ag_pricing.clone())).unwrap();
    let r_hydro = llm_gateway::routing::resolve_effective_pricing(
        "antigravity",
        Some("gemini-4-hydrogen-medium"),
        &parsed_ag,
        (None, None, None, None),
    )
    .unwrap();
    assert_eq!(r_hydro.input_cost_per_1m, Some(1.5));
    assert_eq!(r_hydro.output_cost_per_1m, Some(7.5));
    assert_eq!(r_hydro.cached_input_cost_per_1m, Some(0.075));

    let r_neon = llm_gateway::routing::resolve_effective_pricing(
        "gemini-antigravity-tun",
        Some("gemini-4-neon-high"),
        &parsed_ag,
        (None, None, None, None),
    )
    .unwrap();
    assert_eq!(r_neon.input_cost_per_1m, Some(3.0));
    assert_eq!(r_neon.output_cost_per_1m, Some(15.0));

    let r_carbon = llm_gateway::routing::resolve_effective_pricing(
        "antigravity",
        Some("gemini-4-carbon"),
        &parsed_ag,
        (None, None, None, None),
    )
    .unwrap();
    assert_eq!(r_carbon.input_cost_per_1m, Some(4.0));
    assert_eq!(r_carbon.output_cost_per_1m, Some(20.0));

    // 2. Point the single shared `route-openai-gpt` (`openai-passthrough`, pattern `gpt-*`)
    //    at our mock upstream, keeping route-level cost at 2.50 / 10.00.
    let upd_route = client
        .put(format!("{gw_url}/api/providers/route-openai-gpt"))
        .json(&json!({
            "upstream_base_url": upstream_url
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(upd_route.status(), StatusCode::OK);

    // Send gpt-4o-mini through openai-passthrough (mock returns 20 prompt / 8 cached_in / 10 comp)
    // Expected mini cost: ((12 * 0.15) + (8 * 0.075) + (10 * 0.60)) / 1_000_000 = 8.4e-6
    let resp_mini = client
        .post(format!("{gw_url}/a/agent-pricing/v1/chat/completions"))
        .header("authorization", "Bearer sk-pricing-test")
        .json(&json!({
            "model": "gpt-4o-mini",
            "messages": [{ "role": "user", "content": "hi mini" }]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp_mini.status(), StatusCode::OK);
    let mini_req_id = resp_mini
        .headers()
        .get("x-gateway-request-id")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();

    // Send gpt-4o through the exact SAME route
    // Expected 4o cost: ((12 * 2.50) + (8 * 1.25) + (10 * 10.00)) / 1_000_000 = 1.4e-4
    let resp_4o = client
        .post(format!("{gw_url}/a/agent-pricing/v1/chat/completions"))
        .header("authorization", "Bearer sk-pricing-test")
        .json(&json!({
            "model": "gpt-4o",
            "messages": [{ "role": "user", "content": "hi 4o" }]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp_4o.status(), StatusCode::OK);
    let g4o_req_id = resp_4o
        .headers()
        .get("x-gateway-request-id")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();

    let mini_log: Value = client
        .get(format!("{gw_url}/api/logs/{mini_req_id}?include_bodies=false"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let g4o_log: Value = client
        .get(format!("{gw_url}/api/logs/{g4o_req_id}?include_bodies=false"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    let mini_cost = mini_log["estimated_cost_usd"].as_f64().unwrap();
    let g4o_cost = g4o_log["estimated_cost_usd"].as_f64().unwrap();
    assert!(
        (mini_cost - 8.4e-6).abs() < 1e-11,
        "Expected gpt-4o-mini cost 8.4e-6, got {mini_cost}"
    );
    assert!(
        (g4o_cost - 1.4e-4).abs() < 1e-10,
        "Expected gpt-4o cost 1.4e-4, got {g4o_cost}"
    );
    assert!(mini_log["custom_metadata_json"]
        .as_str()
        .unwrap_or("")
        .contains("model_pricing:openai/gpt-4o-mini*"));

    // 3. Dynamically upsert a more specific pricing rule via POST /api/pricing & update via PUT /api/pricing/:id
    let upsert_res: Value = client
        .post(format!("{gw_url}/api/pricing"))
        .json(&json!({
            "items": [{
                "provider": "openai",
                "model_pattern": "gpt-4o-mini-custom",
                "input_cost_per_1m": 1.0,
                "output_cost_per_1m": 2.0,
                "cached_input_cost_per_1m": 0.25,
                "cached_output_cost_per_1m": 0.5,
                "priority": 5
            }]
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(upsert_res["upserted_count"], 1);
    let custom_id = upsert_res["items"][0]["id"].as_str().unwrap().to_string();

    let put_res: Value = client
        .put(format!("{gw_url}/api/pricing/{custom_id}"))
        .json(&json!({
            "provider": "openai",
            "model_pattern": "gpt-4o-mini-custom",
            "input_cost_per_1m": 0.5,
            "output_cost_per_1m": 1.0,
            "cached_input_cost_per_1m": 0.1,
            "cached_output_cost_per_1m": 0.2,
            "priority": 5,
            "enabled": true
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(put_res["input_cost_per_1m"], 0.5);

    let del_res = client
        .delete(format!("{gw_url}/api/pricing/{custom_id}"))
        .send()
        .await
        .unwrap();
    assert_eq!(del_res.status(), StatusCode::OK);
}

#[tokio::test]
async fn test_manual_session_and_log_delete_and_batch_management() {
    let (gw_url, db, _tmp) = spawn_test_gateway().await;
    let (upstream_url, _cap) = spawn_mock_upstream().await;
    let client = reqwest::Client::new();

    client
        .post(format!("{gw_url}/api/providers"))
        .json(&json!({
            "name": "mock-mgmt-route",
            "model_pattern": "mgmt-*",
            "provider_type": "openai_compatible",
            "upstream_base_url": upstream_url,
            "auth_mode": "passthrough",
            "priority": 1,
            "enabled": true
        }))
        .send()
        .await
        .unwrap();

    // Send 2 turns to sess-del-a and 1 turn to sess-del-b, plus 1 turn to sess-del-c
    let mut ids_a = Vec::new();
    for i in 0..2 {
        let resp = client
            .post(format!("{gw_url}/a/agent-mgmt/s/sess-del-a/v1/chat/completions"))
            .header("authorization", "Bearer sk-mgmt")
            .json(&json!({
                "model": "mgmt-model",
                "messages": [{ "role": "user", "content": format!("turn {i}") }]
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        ids_a.push(
            resp.headers()
                .get("x-gateway-request-id")
                .unwrap()
                .to_str()
                .unwrap()
                .to_string(),
        );
    }

    for sid in ["sess-del-b", "sess-del-c"] {
        let resp = client
            .post(format!("{gw_url}/a/agent-mgmt/s/{sid}/v1/chat/completions"))
            .header("authorization", "Bearer sk-mgmt")
            .json(&json!({
                "model": "mgmt-model",
                "messages": [{ "role": "user", "content": "single turn" }]
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }

    // 1. Delete 1 log from sess-del-a -> session must remain with request_count = 1
    let del_one: Value = client
        .delete(format!("{gw_url}/api/logs/{}", ids_a[0]))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(del_one["deleted"], true);
    assert_eq!(del_one["deleted_count"], 1);
    assert_eq!(del_one["sessions_updated"], 1);
    assert_eq!(del_one["sessions_deleted"], 0);

    let sess_a: Value = client
        .get(format!("{gw_url}/api/sessions/sess-del-a?include_bodies=false"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(sess_a["session"]["request_count"], 1);

    // 2. Batch delete remaining log in sess-del-a -> empty session automatically deleted
    let del_batch: Value = client
        .post(format!("{gw_url}/api/logs/batch-delete"))
        .json(&json!({ "ids": [ids_a[1]] }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(del_batch["deleted_count"], 1);
    assert_eq!(del_batch["sessions_deleted"], 1);

    let sess_a_after = client
        .get(format!("{gw_url}/api/sessions/sess-del-a?include_bodies=false"))
        .send()
        .await
        .unwrap();
    assert_eq!(sess_a_after.status(), StatusCode::NOT_FOUND);

    // 3. Delete sess-del-b directly via DELETE /api/sessions/sess-del-b
    let del_sess_b: Value = client
        .delete(format!("{gw_url}/api/sessions/sess-del-b"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(del_sess_b["sessions_deleted"], 1);
    assert_eq!(del_sess_b["logs_deleted"], 1);

    // 4. Batch delete sess-del-c via POST /api/sessions/batch-delete
    let del_sess_batch: Value = client
        .post(format!("{gw_url}/api/sessions/batch-delete"))
        .json(&json!({ "ids": ["sess-del-c"] }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(del_sess_batch["sessions_deleted"], 1);
    assert_eq!(del_sess_batch["logs_deleted"], 1);

    let remaining_logs: i64 = db
        .run(|conn| Ok(conn.query_row("SELECT COUNT(*) FROM request_logs", [], |r| r.get(0))?))
        .await
        .unwrap();
    assert_eq!(remaining_logs, 0);
}

#[tokio::test]
async fn test_recalculate_historical_costs_with_cached_tokens_and_session_summary() {
    let (gw_url, db, _tmp) = spawn_test_gateway().await;
    let client = reqwest::Client::new();

    // Insert a historical un-cached-discounted log under an Antigravity session:
    // prompt = 1_000_000 (900_000 cached), completion = 100_000
    // Old inflated estimated_cost_usd = 2.25 USD; true Gemini 4 Hydrogen rate
    // (1.50 in, 7.50 out, 0.075 cached_in) = 0.1*1.50 + 0.9*0.075 + 0.1*7.50 = 0.9675 USD.
    db.run(|conn| {
        let log = llm_gateway::db::models::RequestLog {
            id: "log-hist-cache-1".to_string(),
            request_id: "req-hist-cache-1".to_string(),
            created_at: "2026-12-06T10:00:00Z".to_string(),
            created_at_ms: 1_796_551_200_000,
            session_id: "sess-hist-cache".to_string(),
            trace_id: "trace-hist-cache".to_string(),
            parent_span_id: None,
            span_id: "span-hist-cache".to_string(),
            turn_index: 1,
            agent_id: "antigravity".to_string(),
            agent_name: None,
            agent_role: None,
            agent_resolution_source: "tun_rule".to_string(),
            credential_fingerprint: "fp-hist".to_string(),
            credential_hint: "ya29...hist".to_string(),
            auth_mode: "tun_mitm".to_string(),
            end_user_id: None,
            provider: "gemini-passthrough".to_string(),
            endpoint: "/v1internal:generateContent".to_string(),
            http_method: "POST".to_string(),
            requested_model: Some("gemini-4-hydrogen-high".to_string()),
            resolved_model: Some("gemini-4-hydrogen".to_string()),
            upstream_url: "https://daily-cloudcode-pa.googleapis.com".to_string(),
            is_stream: true,
            status_code: 200,
            status: "success".to_string(),
            latency_ms: 200,
            ttft_ms: Some(50),
            prompt_tokens: Some(1_000_000),
            completion_tokens: Some(100_000),
            total_tokens: Some(1_100_000),
            cached_tokens: Some(900_000),
            cached_output_tokens: Some(0),
            reasoning_tokens: Some(1_000),
            estimated_cost_usd: Some(2.25),
            system_prompt: None,
            last_user_message: Some("hi".to_string()),
            assistant_response: Some("ok".to_string()),
            tool_calls_json: None,
            request_messages_json: None,
            request_body_json: None,
            response_body_json: None,
            request_headers_json: "{}".to_string(),
            custom_metadata_json: None,
            tags_json: None,
            error_message: None,
            client_ip: None,
            user_agent: None,
            request_body_bytes: None,
            response_body_bytes: None,
            bodies_omitted: None,
        };
        llm_gateway::db::queries::insert_request_log_and_upsert_session_and_agent(conn, &log)
    })
    .await
    .unwrap();

    // Call POST /api/pricing/recalculate
    let recalc_res: Value = client
        .post(format!("{gw_url}/api/pricing/recalculate"))
        .json(&json!({ "session_id": "sess-hist-cache" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(recalc_res["logs_updated"], 1);
    assert_eq!(recalc_res["sessions_updated"], 1);

    let sessions: Vec<Value> = client
        .get(format!("{gw_url}/api/sessions?q=sess-hist-cache"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(sessions.len(), 1);
    assert_eq!(sessions[0]["total_cached_tokens"], 900_000);
    let recalc_cost = sessions[0]["total_cost_usd"].as_f64().unwrap();
    assert!(
        (recalc_cost - 0.9675).abs() < 1e-6,
        "Expected recalculated cached session cost 0.9675, got {recalc_cost}"
    );
}
