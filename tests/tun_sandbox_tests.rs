use std::collections::BTreeMap;
use std::net::Ipv4Addr;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use serde_json::{json, Value};
use tempfile::tempdir;
use tower::ServiceExt;

use llm_gateway::config::GatewayEnvConfig;
use llm_gateway::db::Database;
use llm_gateway::tun::capture_log::{ingest_tun_captured_exchange, TunCapturedHttpExchange};
use llm_gateway::tun::packet::{
    build_ipv4_tcp_packet, build_ipv4_udp_packet, build_ipv4_udp_packet_with_checksum,
    build_sandbox_tls_packet, extract_tls_sni, parse_ipv4_packet, tls_client_hello_expected_len,
};
use llm_gateway::tun::policy::PolicyAction;
use llm_gateway::tun::singbox::{
    build_default_sandbox_interfaces, compute_route_plan, compute_route_plan_with_proxy_status,
    resolve_winning_route, InterfaceKind, NetworkInterfaceInfo, VirtualRouteEntry,
};
use llm_gateway::{build_router, AppState};

fn make_test_state() -> (tempfile::TempDir, AppState, axum::Router) {
    let dir = tempdir().expect("create temp dir");
    let db_path = dir.path().join("tun_sandbox_test.db");
    let db = Database::open(&db_path).expect("open sqlite db");
    let salt = db
        .resolve_fingerprint_salt(Some("sandbox-test-salt"))
        .expect("resolve salt");
    let env_cfg = GatewayEnvConfig {
        host: "127.0.0.1".to_string(),
        port: 4000,
        db_path,
        fingerprint_salt: Some(salt.clone()),
        dashboard_dir: None,
    };
    let state = AppState::new(db, env_cfg, salt).expect("build AppState");
    let router = build_router(state.clone());
    (dir, state, router)
}

async fn json_request(
    app: &axum::Router,
    method: &str,
    uri: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut builder = Request::builder().method(method).uri(uri);
    let req_body = if let Some(b) = body {
        builder = builder.header("content-type", "application/json");
        Body::from(b.to_string())
    } else {
        Body::empty()
    };
    let resp = app
        .clone()
        .oneshot(builder.body(req_body).expect("build req"))
        .await
        .expect("oneshot");
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
        .await
        .expect("read body");
    let parsed = serde_json::from_slice::<Value>(&bytes).unwrap_or(json!({}));
    (status, parsed)
}

#[test]
fn test_raw_ipv4_tls_sni_and_http_host_parsing() {
    let tls_pkt = build_sandbox_tls_packet(
        Ipv4Addr::new(172, 29, 0, 1),
        51234,
        Ipv4Addr::new(160, 79, 104, 10),
        443,
        "api.anthropic.com",
    );
    let parsed = parse_ipv4_packet(&tls_pkt).expect("parse TLS packet");
    assert_eq!(parsed.dst_port, 443);
    assert_eq!(parsed.tls_sni.as_deref(), Some("api.anthropic.com"));
    assert!(!parsed.is_quic_candidate);

    let http_pkt = build_ipv4_tcp_packet(
        Ipv4Addr::new(172, 29, 0, 1),
        51235,
        Ipv4Addr::new(104, 18, 32, 47),
        80,
        b"POST /v1/chat/completions HTTP/1.1\r\nHost: api.openai.com\r\nContent-Length: 2\r\n\r\n{}",
    );
    let parsed_http = parse_ipv4_packet(&http_pkt).expect("parse HTTP packet");
    assert_eq!(parsed_http.http_host.as_deref(), Some("api.openai.com"));

    let quic_pkt = build_ipv4_udp_packet(
        Ipv4Addr::new(172, 29, 0, 1),
        51236,
        Ipv4Addr::new(142, 250, 190, 10),
        443,
        b"\xc0\x00\x00\x00\x01quic-initial",
    );
    let parsed_quic = parse_ipv4_packet(&quic_pkt).expect("parse QUIC packet");
    assert!(parsed_quic.is_quic_candidate);
}

#[test]
fn test_sing_box_priority_beats_sing_tun_in_lpm_and_metric() {
    let cfg = llm_gateway::db::models::TunConfig::default();
    let base_ifaces = build_default_sandbox_interfaces();
    let (llm_iface, plan) = compute_route_plan(&cfg, &base_ifaces);

    assert!(plan.sing_box_detected);
    assert_eq!(plan.sing_box_interface.as_deref(), Some("sing-tun"));
    assert!(plan.priority_verified);
    assert!(llm_iface.metric < plan.sing_box_metric.unwrap());

    let mut all = base_ifaces.clone();
    all.push(llm_iface);

    // Every public IPv4 quadrant must hit llm-gw-tun (/2) BEFORE sing-tun (/1) and Ethernet0 (/0)
    for dst in [
        Ipv4Addr::new(1, 1, 1, 1),
        Ipv4Addr::new(104, 18, 32, 47),
        Ipv4Addr::new(142, 250, 190, 10),
        Ipv4Addr::new(203, 0, 113, 42),
    ] {
        let winner = resolve_winning_route(dst, &all).expect("route must match");
        assert_eq!(
            winner.interface_name, "llm-gw-tun",
            "llm-gw-tun must win over sing-tun for {dst}"
        );
        assert_eq!(winner.prefix_len, 2);
    }

    // Loopback 127.0.0.1 must STILL win on Loopback (/8 > /2), so proxy_chain to 127.0.0.1:7890 never loops!
    let loopback_winner =
        resolve_winning_route(Ipv4Addr::new(127, 0, 0, 1), &all).expect("loopback route");
    assert_eq!(loopback_winner.interface_name, "Loopback Pseudo-Interface 1");
}

#[test]
fn test_proxy_unreachable_falls_back_to_singbox_tun_and_never_uses_loopback_ifindex() {
    let cfg = llm_gateway::db::models::TunConfig::default();
    let ifaces = vec![
        NetworkInterfaceInfo {
            name: "Ethernet_Disconnected_NoDefault".to_string(),
            if_index: 18,
            kind: InterfaceKind::PhysicalNic,
            ipv4: "172.19.83.237".to_string(),
            prefix_len: 24,
            metric: 35,
            routes: vec![],
        },
        NetworkInterfaceInfo {
            name: "WLAN".to_string(),
            if_index: 8,
            kind: InterfaceKind::PhysicalNic,
            ipv4: "192.168.31.17".to_string(),
            prefix_len: 24,
            metric: 35,
            routes: vec![VirtualRouteEntry {
                destination_cidr: "0.0.0.0/0".to_string(),
                prefix_len: 0,
                gateway: "192.168.31.1".to_string(),
                interface_name: "WLAN".to_string(),
                if_index: 8,
                metric: 35,
            }],
        },
        NetworkInterfaceInfo {
            name: "singbox_tun".to_string(),
            if_index: 14,
            kind: InterfaceKind::UpstreamTun,
            ipv4: "172.18.0.1".to_string(),
            prefix_len: 30,
            metric: 10,
            routes: vec![VirtualRouteEntry {
                destination_cidr: "0.0.0.0/0".to_string(),
                prefix_len: 0,
                gateway: "172.18.0.2".to_string(),
                interface_name: "singbox_tun".to_string(),
                if_index: 14,
                metric: 0,
            }],
        },
    ];

    // When proxy is unreachable and upstream TUN uses 0.0.0.0/0, route planner MUST KEEP
    // `/2` split routes (NEVER inject 0.0.0.0/0!) and bind next-hop to upstream_tun with both
    // if_index AND source_ipv4 so Windows Strong Host Send avoids looping without mutating foreign NICs.
    let (_llm, plan) = compute_route_plan_with_proxy_status(&cfg, &ifaces, false);
    assert_eq!(plan.sing_box_interface.as_deref(), Some("singbox_tun"));
    assert_eq!(plan.sing_box_if_index, Some(14));
    assert_eq!(plan.physical_interface.as_deref(), Some("WLAN"));
    assert_eq!(plan.physical_if_index, Some(8));
    assert_eq!(plan.next_hop_for_direct.kind, "upstream_tun");
    assert_eq!(plan.next_hop_for_direct.if_index, Some(14));
    assert_eq!(
        plan.next_hop_for_direct.source_ipv4.as_deref(),
        Some("172.18.0.1")
    );
    assert_ne!(plan.next_hop_for_direct.if_index, Some(1));
    assert_eq!(plan.next_hop_for_anti_loop.if_index, Some(8));
    assert_eq!(
        plan.next_hop_for_anti_loop.source_ipv4.as_deref(),
        Some("192.168.31.17")
    );
    assert!(plan.priority_verified);
    assert_eq!(plan.llm_tun_metric, 1);
    assert_eq!(plan.installed_routes.len(), 4);
    assert!(plan.installed_routes.iter().all(|r| r.prefix_len == 2));
    assert!(plan
        .installed_routes
        .iter()
        .all(|r| r.destination_cidr != "0.0.0.0/0"));

    // Even when proxy_reachable = true, fallback if_index/source_ipv4 MUST be 14 / 172.18.0.1, NEVER Loopback 1
    let (_llm2, plan2) = compute_route_plan_with_proxy_status(&cfg, &ifaces, true);
    assert_eq!(plan2.next_hop_for_direct.kind, "proxy_chain");
    assert_eq!(plan2.next_hop_for_direct.if_index, Some(14));
    assert_eq!(plan2.next_hop_for_direct.fallback_if_index, Some(14));
    assert_eq!(
        plan2.next_hop_for_direct.fallback_source_ipv4.as_deref(),
        Some("172.18.0.1")
    );
}

#[test]
fn test_decoupled_from_sing_tun_with_generic_vpn_and_no_vpn() {
    let cfg = llm_gateway::db::models::TunConfig::default();

    // 1. Generic non-sing-box VPN adapter named `CorporateWG` owning 0.0.0.0/0
    let generic_vpn = vec![
        NetworkInterfaceInfo {
            name: "Ethernet".to_string(),
            if_index: 4,
            kind: InterfaceKind::PhysicalNic,
            ipv4: "192.168.31.2".to_string(),
            prefix_len: 24,
            metric: 25,
            routes: vec![VirtualRouteEntry {
                destination_cidr: "0.0.0.0/0".to_string(),
                prefix_len: 0,
                gateway: "192.168.31.1".to_string(),
                interface_name: "Ethernet".to_string(),
                if_index: 4,
                metric: 25,
            }],
        },
        NetworkInterfaceInfo {
            name: "CorporateWG".to_string(),
            if_index: 42,
            kind: InterfaceKind::UpstreamTun,
            ipv4: "10.99.0.2".to_string(),
            prefix_len: 32,
            metric: 5,
            routes: vec![VirtualRouteEntry {
                destination_cidr: "0.0.0.0/0".to_string(),
                prefix_len: 0,
                gateway: "10.99.0.1".to_string(),
                interface_name: "CorporateWG".to_string(),
                if_index: 42,
                metric: 5,
            }],
        },
    ];
    let (_llm, plan_wg) = compute_route_plan_with_proxy_status(&cfg, &generic_vpn, false);
    assert!(plan_wg.priority_verified);
    assert_eq!(plan_wg.next_hop_for_direct.kind, "upstream_tun");
    assert_eq!(plan_wg.next_hop_for_direct.interface_name.as_deref(), Some("CorporateWG"));
    assert_eq!(plan_wg.next_hop_for_direct.if_index, Some(42));
    assert_eq!(plan_wg.next_hop_for_direct.source_ipv4.as_deref(), Some("10.99.0.2"));
    assert_eq!(plan_wg.installed_routes.len(), 4);
    assert!(plan_wg.installed_routes.iter().all(|r| r.prefix_len == 2));

    // 2. Pure physical NIC with ZERO VPN TUN adapters and ZERO local proxy
    let physical_only = vec![generic_vpn[0].clone()];
    let (_llm2, plan_phys) = compute_route_plan_with_proxy_status(&cfg, &physical_only, false);
    assert!(plan_phys.priority_verified);
    assert!(!plan_phys.sing_box_detected);
    assert_eq!(plan_phys.next_hop_for_direct.kind, "physical_nic");
    assert_eq!(plan_phys.next_hop_for_direct.interface_name.as_deref(), Some("Ethernet"));
    assert_eq!(plan_phys.next_hop_for_direct.if_index, Some(4));
    assert_eq!(plan_phys.next_hop_for_direct.source_ipv4.as_deref(), Some("192.168.31.2"));

    // 3. Legacy JSON alias `sing_box_tun` deserializes cleanly into `InterfaceKind::UpstreamTun`
    let parsed: InterfaceKind = serde_json::from_str("\"sing_box_tun\"").unwrap();
    assert_eq!(parsed, InterfaceKind::UpstreamTun);
    let parsed_new: InterfaceKind = serde_json::from_str("\"upstream_tun\"").unwrap();
    assert_eq!(parsed_new, InterfaceKind::UpstreamTun);
}

#[test]
fn test_probe_proxy_rejects_clash_rest_api_listener() {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use llm_gateway::tun::win_host::probe_proxy_reachable;

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = std::thread::spawn(move || {
        if let Ok((mut sock, _)) = listener.accept() {
            let mut buf = [0u8; 512];
            let _ = sock.read(&mut buf);
            let _ = sock.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 17\r\nConnection: close\r\n\r\n{\"hello\":\"clash\"}",
            );
        }
    });
    assert!(!probe_proxy_reachable(&format!("http://{addr}")));
    let _ = handle.join();
}

#[test]
fn test_ipv4_udp_checksum_packet_builder() {
    let pkt = build_ipv4_udp_packet_with_checksum(
        Ipv4Addr::new(8, 8, 8, 8),
        53,
        Ipv4Addr::new(172, 29, 0, 1),
        55123,
        b"\x12\x34\x81\x80\x00\x01\x00\x00",
    );
    let parsed = parse_ipv4_packet(&pkt).expect("valid checksummed UDP packet");
    assert_eq!(parsed.src_port, 53);
    assert_eq!(parsed.dst_port, 55123);
    // Verify IPv4 header checksum validates to 0 (RFC 791)
    let mut sum: u32 = 0;
    for chunk in pkt[..20].chunks_exact(2) {
        sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    assert_eq!(!(sum as u16), 0);
    // UDP checksum field must be non-zero
    assert_ne!(&pkt[26..28], &[0x00, 0x00]);
}

#[tokio::test]
async fn test_tun_sandbox_raw_packets_anti_loop_quic_pinning_and_sqlite_logging() {
    let (_dir, state, app) = make_test_state();

    // 1. Start TUN in isolated sandbox mode (zero host route changes)
    let (st, body) = json_request(
        &app,
        "POST",
        "/api/tun/start",
        Some(json!({ "mode": "sandbox", "confirm_host_route_change": false })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(body["state"], "running_sandbox");
    assert_eq!(body["route_plan"]["priority_verified"], true);

    // 2. Attempting system mode without explicit confirmation is safely blocked
    let (st_sys, _) = json_request(
        &app,
        "POST",
        "/api/tun/start",
        Some(json!({ "mode": "system", "confirm_host_route_change": false })),
    )
    .await;
    assert_eq!(st_sys, StatusCode::BAD_REQUEST);

    // 3. Verify default seeded rules include Antigravity, Claude Code, Codex + Default Direct Next-Hop
    let (st_rules, rules_val) = json_request(&app, "GET", "/api/tun/rules", None).await;
    assert_eq!(st_rules, StatusCode::OK);
    let rules_arr = rules_val.as_array().expect("rules array");
    assert!(rules_arr.iter().any(|r| r["agent_id"] == "antigravity" && r["enabled"] == true));
    assert!(rules_arr.iter().any(|r| r["agent_id"] == "claude-code" && r["enabled"] == true));
    assert!(rules_arr.iter().any(|r| r["agent_id"] == "codex" && r["enabled"] == true));
    assert!(rules_arr
        .iter()
        .any(|r| r["action"] == "direct_next_hop" && r["process_patterns"] == "*"));

    // 4. Raw IPv4 packet injection in sandbox: Antigravity, Claude Code, Codex, Chrome, sing-box, self-PID
    let cfg = state
        .db
        .run(|conn| llm_gateway::db::queries::get_tun_config(conn))
        .await
        .unwrap();
    let rules = state
        .db
        .run(|conn| llm_gateway::db::queries::list_tun_routing_rules(conn))
        .await
        .unwrap();

    // 4a. Antigravity -> cloudcode-pa.googleapis.com:443 -> CAPTURE (TUN MITM)
    state
        .tun
        .register_sandbox_socket(
            52001,
            "tcp",
            1001,
            "antigravity.exe",
            "C:\\Program Files\\Antigravity\\antigravity.exe",
        )
        .unwrap();
    let ag_pkt = build_sandbox_tls_packet(
        Ipv4Addr::new(172, 29, 0, 1),
        52001,
        Ipv4Addr::new(142, 250, 190, 10),
        443,
        "cloudcode-pa.googleapis.com",
    );
    let ag_res = state
        .tun
        .inject_sandbox_raw_packet(&ag_pkt, &rules, &cfg)
        .unwrap();
    assert_eq!(ag_res.decision.action, PolicyAction::Capture);
    assert_eq!(ag_res.decision.attributed_agent_id.as_deref(), Some("antigravity"));
    assert!(ag_res.decision.mitm_decrypt);
    assert_eq!(ag_res.minted_leaf_sni.as_deref(), Some("cloudcode-pa.googleapis.com"));

    // 4b. Antigravity UDP/443 QUIC -> BLOCK_QUIC (forces TCP/443 downgrade!)
    state
        .tun
        .register_sandbox_socket(
            52002,
            "udp",
            1001,
            "antigravity.exe",
            "C:\\Program Files\\Antigravity\\antigravity.exe",
        )
        .unwrap();
    let (st_quic, quic_res) = json_request(
        &app,
        "POST",
        "/api/tun/simulate",
        Some(json!({
            "process_name": "antigravity.exe",
            "domain": "cloudcode-pa.googleapis.com",
            "dst_ip": "142.250.190.10",
            "dst_port": 443,
            "protocol": "udp"
        })),
    )
    .await;
    assert_eq!(st_quic, StatusCode::OK);
    assert_eq!(quic_res["decision"]["action"], "block_quic");
    assert_eq!(quic_res["decision"]["quic_downgrade_triggered"], true);

    // 4c. Chrome non-agent traffic (both TCP/443 and UDP/443 QUIC) -> DIRECT_NEXT_HOP (never captured, never blocked!)
    state
        .tun
        .register_sandbox_socket(
            52003,
            "tcp",
            2001,
            "chrome.exe",
            "C:\\Program Files\\Google\\Chrome\\chrome.exe",
        )
        .unwrap();
    let chrome_pkt = build_sandbox_tls_packet(
        Ipv4Addr::new(172, 29, 0, 1),
        52003,
        Ipv4Addr::new(140, 82, 121, 4),
        443,
        "github.com",
    );
    let chrome_res = state
        .tun
        .inject_sandbox_raw_packet(&chrome_pkt, &rules, &cfg)
        .unwrap();
    assert_eq!(chrome_res.decision.action, PolicyAction::DirectNextHop);
    assert!(!chrome_res.decision.mitm_decrypt);

    // 4d. Claude Code non-LLM domain (registry.npmjs.org) -> DIRECT_NEXT_HOP (doesn't break npm!)
    let (st_npm, npm_res) = json_request(
        &app,
        "POST",
        "/api/tun/simulate",
        Some(json!({
            "process_name": "claude.exe",
            "domain": "registry.npmjs.org",
            "dst_ip": "104.16.25.34",
            "dst_port": 443,
            "protocol": "tcp"
        })),
    )
    .await;
    assert_eq!(st_npm, StatusCode::OK);
    assert_eq!(npm_res["decision"]["action"], "direct_next_hop");

    // 4e. Anti-Loop Guard: sing-box.exe outbound -> BYPASS_PHYSICAL
    let (st_sb, sb_res) = json_request(
        &app,
        "POST",
        "/api/tun/simulate",
        Some(json!({
            "process_name": "sing-box.exe",
            "domain": "my-proxy-node.example.com",
            "dst_ip": "203.0.113.88",
            "dst_port": 443,
            "protocol": "tcp"
        })),
    )
    .await;
    assert_eq!(st_sb, StatusCode::OK);
    assert_eq!(sb_res["decision"]["action"], "bypass_physical");
    assert_eq!(sb_res["decision"]["loop_guard_triggered"], true);

    // 4f. Anti-Loop Guard: Self-PID -> BYPASS_PHYSICAL
    let (st_self, self_res) = json_request(
        &app,
        "POST",
        "/api/tun/simulate",
        Some(json!({
            "pid": state.tun.self_pid,
            "process_name": "claude.exe",
            "domain": "api.anthropic.com",
            "dst_ip": "160.79.104.10",
            "dst_port": 443,
            "protocol": "tcp"
        })),
    )
    .await;
    assert_eq!(st_self, StatusCode::OK);
    assert_eq!(self_res["decision"]["action"], "bypass_physical");
    assert_eq!(self_res["decision"]["loop_guard_triggered"], true);

    // 4g. Anti-Loop Guard: Active outbound socket tuple -> BYPASS_PHYSICAL
    state
        .tun
        .outbound_tracker
        .register(60123, Ipv4Addr::new(104, 18, 32, 47), 443);
    let (st_tup, tup_res) = json_request(
        &app,
        "POST",
        "/api/tun/simulate",
        Some(json!({
            "process_name": "codex.exe",
            "domain": "api.openai.com",
            "src_port": 60123,
            "dst_ip": "104.18.32.47",
            "dst_port": 443,
            "protocol": "tcp"
        })),
    )
    .await;
    assert_eq!(st_tup, StatusCode::OK);
    assert_eq!(tup_res["decision"]["action"], "bypass_physical");
    assert_eq!(tup_res["decision"]["loop_guard_triggered"], true);
    state
        .tun
        .outbound_tracker
        .unregister(60123, Ipv4Addr::new(104, 18, 32, 47), 443);

    // 4h. Certificate Pinning Auto-Fallback: first flow triggers TLS alert 48 -> bypass recorded;
    //     second flow for same (process, sni) automatically downgrades to L4 DirectNextHop!
    let (st_pin1, pin1) = json_request(
        &app,
        "POST",
        "/api/tun/simulate",
        Some(json!({
            "process_name": "antigravity.exe",
            "domain": "pinned-cloudcode.googleapis.com",
            "dst_ip": "142.250.190.99",
            "dst_port": 443,
            "protocol": "tcp",
            "simulate_tls_pinning_alert": 48
        })),
    )
    .await;
    assert_eq!(st_pin1, StatusCode::OK);
    assert_eq!(pin1["pinning_bypass_recorded"], true);
    assert_eq!(pin1["decision"]["action"], "direct_next_hop");

    let (st_pin2, pin2) = json_request(
        &app,
        "POST",
        "/api/tun/simulate",
        Some(json!({
            "process_name": "antigravity.exe",
            "domain": "pinned-cloudcode.googleapis.com",
            "dst_ip": "142.250.190.99",
            "dst_port": 443,
            "protocol": "tcp"
        })),
    )
    .await;
    assert_eq!(st_pin2, StatusCode::OK);
    assert_eq!(pin2["decision"]["action"], "direct_next_hop");
    assert_eq!(pin2["decision"]["pinning_fallback_triggered"], true);

    // 4i. Telemetry / remote log / metadata domains must be excluded cleanly via tun-rule-exclude-telemetry!
    for excluded_domain in [
        "play.googleapis.com",
        "aicode.googleapis.com",
        "www.googleapis.com",
        "lh3.googleusercontent.com",
        "antigravity-hub-auto-updater-974169037036.us-central1.run.app",
        "statsig.anthropic.com",
    ] {
        let (st_ex, ex_res) = json_request(
            &app,
            "POST",
            "/api/tun/simulate",
            Some(json!({
                "process_name": "language_server.exe",
                "domain": excluded_domain,
                "dst_ip": "142.250.190.10",
                "dst_port": 443,
                "protocol": "tcp"
            })),
        )
        .await;
        assert_eq!(st_ex, StatusCode::OK);
        assert_eq!(
            ex_res["decision"]["action"], "direct_next_hop",
            "{excluded_domain} should bypass MITM via direct_next_hop"
        );
        assert_eq!(
            ex_res["decision"]["matched_rule_id"], "tun-rule-exclude-telemetry",
            "{excluded_domain} should match tun-rule-exclude-telemetry"
        );
        assert_eq!(ex_res["decision"]["mitm_decrypt"], false);
    }

    // Actual CloudCode LLM inference endpoint still triggers Capture + MITM!
    let (st_llm, llm_res) = json_request(
        &app,
        "POST",
        "/api/tun/simulate",
        Some(json!({
            "process_name": "language_server.exe",
            "domain": "daily-cloudcode-pa.googleapis.com",
            "dst_ip": "34.143.77.2",
            "dst_port": 443,
            "protocol": "tcp"
        })),
    )
    .await;
    assert_eq!(st_llm, StatusCode::OK);
    assert_eq!(llm_res["decision"]["action"], "capture");
    assert_eq!(llm_res["decision"]["matched_rule_id"], "tun-rule-antigravity");
    assert_eq!(llm_res["decision"]["mitm_decrypt"], true);

    // 5. Core Requirement: Verify TUN-captured flows persist complete zero-storage logs into SQLite!
    let (st_sim_log, sim_log_res) = json_request(
        &app,
        "POST",
        "/api/tun/simulate",
        Some(json!({
            "process_name": "claude.exe",
            "domain": "api.anthropic.com",
            "dst_ip": "160.79.104.10",
            "dst_port": 443,
            "protocol": "tcp",
            "record_sample_log": true
        })),
    )
    .await;
    assert_eq!(st_sim_log, StatusCode::OK);
    assert_eq!(sim_log_res["decision"]["action"], "capture");
    assert!(sim_log_res["event"]["logged_request_id"].as_str().is_some());

    // Also test direct decrypted exchange ingestion for Codex CLI
    let mut headers = BTreeMap::new();
    headers.insert(
        "authorization".to_string(),
        "Bearer sk-secret-codex-key-must-never-be-stored-12345".to_string(),
    );
    let exchange = TunCapturedHttpExchange {
        agent_id: "codex".to_string(),
        process_name: "codex.exe".to_string(),
        pid: Some(4040),
        capture_mode: "base_url_first_tun_fallback".to_string(),
        matched_rule_name: Some("OpenAI Codex CLI".to_string()),
        sni_or_host: "api.openai.com".to_string(),
        method: "POST".to_string(),
        path: "/v1/chat/completions".to_string(),
        status_code: 200,
        request_headers: headers,
        request_body: Some(
            r#"{"model":"gpt-4o","messages":[{"role":"user","content":"Refactor TUN router"}]}"#
                .to_string(),
        ),
        response_body: Some(
            r#"{"id":"chatcmpl-99","model":"gpt-4o","choices":[{"index":0,"message":{"role":"assistant","content":"Done refactoring!"}}],"usage":{"prompt_tokens":120,"completion_tokens":45,"total_tokens":165}}"#
                .to_string(),
        ),
        latency_ms: 310,
        ttft_ms: Some(90),
        client_ip: Some("172.29.0.1".to_string()),
    };
    let (st_ing, ing_res) = json_request(
        &app,
        "POST",
        "/api/tun/ingest-capture",
        Some(serde_json::to_value(&exchange).unwrap()),
    )
    .await;
    assert_eq!(st_ing, StatusCode::CREATED);
    assert_eq!(ing_res["agent_id"], "codex");
    assert_eq!(ing_res["total_tokens"], 165);

    // Verify logs are queryable via /api/logs and raw secret is REDACTED (zero-storage passthrough)
    let (st_logs, logs_res) = json_request(&app, "GET", "/api/logs?agent_id=codex", None).await;
    assert_eq!(st_logs, StatusCode::OK);
    assert_eq!(logs_res["total"], 1);
    let log_id = logs_res["items"][0]["id"].as_str().unwrap().to_string();

    let (st_detail, detail) =
        json_request(&app, "GET", &format!("/api/logs/{log_id}"), None).await;
    assert_eq!(st_detail, StatusCode::OK);
    assert_eq!(detail["agent_id"], "codex");
    assert_eq!(detail["agent_resolution_source"], "tun_mitm_fallback");
    assert_eq!(detail["total_tokens"], 165);
    assert!(
        !detail["request_headers_json"]
            .as_str()
            .unwrap()
            .contains("sk-secret-codex-key"),
        "Raw API key must NEVER be persisted in SQLite!"
    );

    // Verify Dashboard HTML includes the new TUN routing control panel
    let dash_resp = app
        .clone()
        .oneshot(Request::builder().uri("/").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(dash_resp.status(), StatusCode::OK);
    let html = String::from_utf8(
        axum::body::to_bytes(dash_resp.into_body(), 1024 * 1024)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(html.contains("view-tun-routing"));
    assert!(html.contains("tun-rules-tbody"));
    assert!(html.contains("tun-start-system-btn"));

    // Verify real X.509 Root CA PEM export and dynamic per-SNI rustls TlsAcceptor minting
    let ca_resp = app
        .clone()
        .oneshot(Request::builder().uri("/api/tun/ca.crt").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(ca_resp.status(), StatusCode::OK);
    let ca_pem = String::from_utf8(
        axum::body::to_bytes(ca_resp.into_body(), 1024 * 1024)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(ca_pem.contains("BEGIN CERTIFICATE"));
    assert!(ca_pem.contains("END CERTIFICATE"));
    assert!(state.tun.mitm.get_or_mint_tls_acceptor("api.anthropic.com").is_ok());

    // Verify embedded wintun.dll is detected in preflight on Windows x86_64
    let (st_status, status_json) = json_request(&app, "GET", "/api/tun/status", None).await;
    assert_eq!(st_status, StatusCode::OK);
    #[cfg(all(windows, target_arch = "x86_64"))]
    {
        assert_eq!(status_json["system_preflight"]["wintun_embedded"], true);
        assert_eq!(status_json["system_preflight"]["wintun_dll_found"], true);
    }

    // Verify `language_server.exe` (actual Windows Antigravity process) matches `antigravity` rule!
    let (st_ls, ls_res) = json_request(
        &app,
        "POST",
        "/api/tun/simulate",
        Some(json!({
            "process_name": "language_server.exe",
            "domain": "cloudcode-pa.googleapis.com",
            "dst_ip": "142.250.190.10",
            "dst_port": 443,
            "protocol": "tcp",
            "record_sample_log": true
        })),
    )
    .await;
    assert_eq!(st_ls, StatusCode::OK);
    assert_eq!(ls_res["decision"]["action"], "capture");
    assert_eq!(ls_res["decision"]["attributed_agent_id"], "antigravity");
    assert_eq!(ls_res["event"]["level"], "info");

    // Verify TUN flow log level filtering (debug vs warn)
    let (st_all, flows_all) = json_request(&app, "GET", "/api/tun/flows?level=debug", None).await;
    let (st_warn, flows_warn) = json_request(&app, "GET", "/api/tun/flows?level=warn", None).await;
    assert_eq!(st_all, StatusCode::OK);
    assert_eq!(st_warn, StatusCode::OK);
    assert!(flows_all.as_array().unwrap().len() > flows_warn.as_array().unwrap().len());
    assert!(flows_warn
        .as_array()
        .unwrap()
        .iter()
        .all(|f| f["level"] == "warn" || f["level"] == "error"));

    // Verify Gateway /api/logs?level=error filters out 200 OK logs
    let (st_err_logs, err_logs) = json_request(&app, "GET", "/api/logs?level=error", None).await;
    assert_eq!(st_err_logs, StatusCode::OK);
    assert_eq!(err_logs["total"], 0);
}

#[test]
fn test_post_quantum_multisegment_client_hello_sni_extraction() {
    // Construct a >1800-byte TLS 1.3 ClientHello where a 1450-byte key_share (0x0033)
    // precedes server_name (0x0000), mimicking Chrome/Electron/Go X25519MLKEM768.
    let sni = "daily-cloudcode-pa.googleapis.com";
    let host_bytes = sni.as_bytes();

    // key_share dummy extension (0x0033) = 1450 bytes
    let dummy_ext_len = 1450usize;
    let mut extensions = Vec::new();
    extensions.extend_from_slice(&0x0033u16.to_be_bytes());
    extensions.extend_from_slice(&(dummy_ext_len as u16).to_be_bytes());
    extensions.extend_from_slice(&vec![0xAB; dummy_ext_len]);

    // server_name extension (0x0000) placed after 1450 bytes
    let name_entry_len = 1 + 2 + host_bytes.len();
    let sni_ext_len = 2 + name_entry_len;
    extensions.extend_from_slice(&0x0000u16.to_be_bytes());
    extensions.extend_from_slice(&(sni_ext_len as u16).to_be_bytes());
    extensions.extend_from_slice(&(name_entry_len as u16).to_be_bytes());
    extensions.push(0x00);
    extensions.extend_from_slice(&(host_bytes.len() as u16).to_be_bytes());
    extensions.extend_from_slice(host_bytes);

    let mut ch_body = Vec::new();
    ch_body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2 legacy version
    ch_body.extend_from_slice(&[0x11; 32]); // Random
    ch_body.push(32); // SessionID len
    ch_body.extend_from_slice(&[0x22; 32]); // SessionID
    ch_body.extend_from_slice(&4u16.to_be_bytes());
    ch_body.extend_from_slice(&[0x13, 0x01, 0x13, 0x02]);
    ch_body.extend_from_slice(&[0x01, 0x00]); // Compression methods
    ch_body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    ch_body.extend_from_slice(&extensions);

    let mut handshake = Vec::new();
    handshake.push(0x01); // ClientHello
    let hs_len = ch_body.len() as u32;
    handshake.extend_from_slice(&hs_len.to_be_bytes()[1..4]);
    handshake.extend_from_slice(&ch_body);

    let mut tls_record = Vec::new();
    tls_record.push(0x16); // Handshake
    tls_record.extend_from_slice(&[0x03, 0x01]);
    tls_record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
    tls_record.extend_from_slice(&handshake);

    assert!(tls_record.len() > 1500);
    let truncated = &tls_record[..1460];
    assert_eq!(extract_tls_sni(truncated), None);
    let expected = tls_client_hello_expected_len(truncated).expect("expected length");
    assert!(expected > 1500);
    assert_eq!(
        extract_tls_sni(&tls_record).as_deref(),
        Some("daily-cloudcode-pa.googleapis.com")
    );
}

#[tokio::test]
async fn test_captured_l4_passthrough_sqlite_logging() {
    let (_dir, state, app) = make_test_state();

    let receipt = ingest_tun_captured_exchange(
        &state.db,
        &state.fingerprint_salt,
        TunCapturedHttpExchange {
            agent_id: "antigravity".to_string(),
            process_name: "Antigravity.exe".to_string(),
            pid: Some(17308),
            capture_mode: "tun_l4_passthrough".to_string(),
            matched_rule_name: Some("Antigravity IDE & Language Server".to_string()),
            sni_or_host: "daily-cloudcode-pa.googleapis.com".to_string(),
            method: "TLS".to_string(),
            path: "/[l4-passthrough]".to_string(),
            status_code: 200,
            request_headers: BTreeMap::new(),
            request_body: Some(r#"{"capture_mode":"tun_l4_passthrough","dst":"34.143.77.2:443"}"#.to_string()),
            response_body: None,
            latency_ms: 12,
            ttft_ms: None,
            client_ip: Some("172.29.0.1".to_string()),
        },
    )
    .await
    .expect("ingest L4 passthrough exchange");

    assert_eq!(receipt.agent_id, "antigravity");
    assert_eq!(receipt.agent_resolution_source, "tun_l4_passthrough");

    let (st, logs) = json_request(&app, "GET", "/api/logs?agent_id=antigravity", None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(logs["total"], 1);
    let item = &logs["items"][0];
    assert_eq!(item["agent_id"], "antigravity");
    assert_eq!(item["agent_resolution_source"], "tun_l4_passthrough");
    assert_eq!(item["provider"], "gemini-antigravity-tun");
    assert_eq!(item["endpoint"], "/[l4-passthrough]");
}

#[test]
fn test_multi_record_over_16k_post_quantum_client_hello_sni_extraction() {
    // Build an ~18.5 KiB TLS 1.3 ClientHello (larger than the 16,384-byte single-record limit)
    // and split the handshake message across two contiguous TLS 0x16 Handshake records.
    let sni = "daily-cloudcode-pa.googleapis.com";
    let host_bytes = sni.as_bytes();

    // Large PQ key_share / padding extension (~18,000 bytes) before server_name
    let dummy_ext_len = 18_000usize;
    let mut extensions = Vec::new();
    extensions.extend_from_slice(&0x0033u16.to_be_bytes());
    extensions.extend_from_slice(&(dummy_ext_len as u16).to_be_bytes());
    extensions.extend_from_slice(&vec![0xCD; dummy_ext_len]);

    let name_entry_len = 1 + 2 + host_bytes.len();
    let sni_ext_len = 2 + name_entry_len;
    extensions.extend_from_slice(&0x0000u16.to_be_bytes());
    extensions.extend_from_slice(&(sni_ext_len as u16).to_be_bytes());
    extensions.extend_from_slice(&(name_entry_len as u16).to_be_bytes());
    extensions.push(0x00);
    extensions.extend_from_slice(&(host_bytes.len() as u16).to_be_bytes());
    extensions.extend_from_slice(host_bytes);

    let mut ch_body = Vec::new();
    ch_body.extend_from_slice(&[0x03, 0x03]);
    ch_body.extend_from_slice(&[0x33; 32]);
    ch_body.push(32);
    ch_body.extend_from_slice(&[0x44; 32]);
    ch_body.extend_from_slice(&4u16.to_be_bytes());
    ch_body.extend_from_slice(&[0x13, 0x01, 0x13, 0x02]);
    ch_body.extend_from_slice(&[0x01, 0x00]);
    ch_body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    ch_body.extend_from_slice(&extensions);

    let mut handshake = Vec::new();
    handshake.push(0x01); // ClientHello
    let hs_len = ch_body.len() as u32;
    handshake.extend_from_slice(&hs_len.to_be_bytes()[1..4]);
    handshake.extend_from_slice(&ch_body);

    assert!(handshake.len() > 18_000);

    // Split handshake across Record 1 (16,384 bytes) and Record 2 (remaining bytes)
    let split_at = 16_384usize;
    let rec1_frag = &handshake[..split_at];
    let rec2_frag = &handshake[split_at..];

    let mut rec1 = Vec::with_capacity(5 + rec1_frag.len());
    rec1.push(0x16);
    rec1.extend_from_slice(&[0x03, 0x01]);
    rec1.extend_from_slice(&(rec1_frag.len() as u16).to_be_bytes());
    rec1.extend_from_slice(rec1_frag);

    let mut rec2 = Vec::with_capacity(5 + rec2_frag.len());
    rec2.push(0x16);
    rec2.extend_from_slice(&[0x03, 0x03]);
    rec2.extend_from_slice(&(rec2_frag.len() as u16).to_be_bytes());
    rec2.extend_from_slice(rec2_frag);

    // On Record 1 alone, SNI is not yet present and expected length > 18,000
    assert_eq!(extract_tls_sni(&rec1), None);
    let expected = tls_client_hello_expected_len(&rec1).expect("need Record 2");
    assert!(expected > 18_000);

    // Combining Record 1 + Record 2 extracts the exact SNI
    let mut combined = Vec::with_capacity(rec1.len() + rec2.len());
    combined.extend_from_slice(&rec1);
    combined.extend_from_slice(&rec2);
    assert_eq!(tls_client_hello_expected_len(&combined), None);
    assert_eq!(
        extract_tls_sni(&combined).as_deref(),
        Some("daily-cloudcode-pa.googleapis.com")
    );
}

#[test]
fn test_windows_system_proxy_server_parsing() {
    use llm_gateway::tun::win_host::parse_windows_proxy_server;

    assert_eq!(
        parse_windows_proxy_server("127.0.0.1:10808").as_deref(),
        Some("http://127.0.0.1:10808")
    );
    assert_eq!(
        parse_windows_proxy_server("http://127.0.0.1:10808/").as_deref(),
        Some("http://127.0.0.1:10808")
    );
    assert_eq!(
        parse_windows_proxy_server("socks5://127.0.0.1:2080").as_deref(),
        Some("socks5://127.0.0.1:2080")
    );
    assert_eq!(
        parse_windows_proxy_server("http=127.0.0.1:7890;https=127.0.0.1:7891").as_deref(),
        Some("http://127.0.0.1:7891")
    );
    assert_eq!(
        parse_windows_proxy_server("https=127.0.0.1:10808;socks=127.0.0.1:10808").as_deref(),
        Some("http://127.0.0.1:10808")
    );
    assert_eq!(
        parse_windows_proxy_server("socks=127.0.0.1:1080").as_deref(),
        Some("socks5://127.0.0.1:1080")
    );
    assert_eq!(parse_windows_proxy_server(""), None);
    assert_eq!(parse_windows_proxy_server("   "), None);
}

#[test]
fn test_auto_mode_uses_proxy_chain_without_singbox_tun_for_oauth() {
    use llm_gateway::tun::singbox::compute_route_plan_with_effective_proxy;

    let mut cfg = llm_gateway::db::models::TunConfig::default();
    cfg.sing_box_compat.next_hop_mode = "auto".to_string();
    // Configured port is stale (7890), while real Windows System Proxy is 10808 without singbox_tun NIC
    cfg.sing_box_compat.upstream_proxy_url = Some("http://127.0.0.1:7890".to_string());

    let wlan_only = vec![NetworkInterfaceInfo {
        name: "WLAN".to_string(),
        if_index: 6,
        kind: InterfaceKind::PhysicalNic,
        ipv4: "192.168.31.17".to_string(),
        prefix_len: 24,
        metric: 35,
        routes: vec![VirtualRouteEntry {
            destination_cidr: "0.0.0.0/0".to_string(),
            prefix_len: 0,
            gateway: "192.168.31.1".to_string(),
            interface_name: "WLAN".to_string(),
            if_index: 6,
            metric: 35,
        }],
    }];

    let (_llm, plan) = compute_route_plan_with_effective_proxy(
        &cfg,
        &wlan_only,
        Some("http://127.0.0.1:10808"),
        true,
    );
    assert!(!plan.sing_box_detected);
    assert_eq!(plan.next_hop_for_direct.kind, "proxy_chain");
    assert_eq!(plan.next_hop_for_direct.target, "http://127.0.0.1:10808");
    assert_eq!(plan.next_hop_for_direct.fallback_if_index, Some(6));
    assert!(plan.priority_verified);
}

#[tokio::test]
async fn test_proxy_chain_connect_sends_domain_sni_not_poisoned_ip() {
    use llm_gateway::tun::win_host::connect_anti_loop_tcp_with_domain;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    // 1. Mock HTTP CONNECT proxy capturing exact request line
    let http_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http_addr = http_listener.local_addr().unwrap();
    let http_task = tokio::spawn(async move {
        let (mut sock, _) = http_listener.accept().await.unwrap();
        let mut buf = [0u8; 1024];
        let n = sock.read(&mut buf).await.unwrap();
        let req = String::from_utf8_lossy(&buf[..n]).to_string();
        sock.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await
            .unwrap();
        req
    });

    let proxy_url = format!("http://{http_addr}");
    let _stream = connect_anti_loop_tcp_with_domain(
        Ipv4Addr::new(198, 51, 100, 1), // poisoned/bogus IP
        443,
        Some("oauth2.googleapis.com"),
        Some(6),
        Some(&proxy_url),
    )
    .await
    .expect("HTTP CONNECT via domain should succeed");
    let captured_http = http_task.await.unwrap();
    assert!(
        captured_http.starts_with("CONNECT oauth2.googleapis.com:443 HTTP/1.1"),
        "expected domain CONNECT, got: {captured_http}"
    );

    // 2. Mock SOCKS5 proxy verifying ATYP=0x03 (domain name)
    let socks_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let socks_addr = socks_listener.local_addr().unwrap();
    let socks_task = tokio::spawn(async move {
        let (mut sock, _) = socks_listener.accept().await.unwrap();
        let mut greet = [0u8; 3];
        sock.read_exact(&mut greet).await.unwrap();
        sock.write_all(&[0x05, 0x00]).await.unwrap();
        let mut hdr = [0u8; 4];
        sock.read_exact(&mut hdr).await.unwrap();
        let atyp = hdr[3];
        let mut len_b = [0u8; 1];
        sock.read_exact(&mut len_b).await.unwrap();
        let mut host_buf = vec![0u8; len_b[0] as usize];
        sock.read_exact(&mut host_buf).await.unwrap();
        let mut port_buf = [0u8; 2];
        sock.read_exact(&mut port_buf).await.unwrap();
        sock.write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await
            .unwrap();
        (
            atyp,
            String::from_utf8_lossy(&host_buf).to_string(),
            u16::from_be_bytes(port_buf),
        )
    });

    let socks_url = format!("socks5://{socks_addr}");
    let _s2 = connect_anti_loop_tcp_with_domain(
        Ipv4Addr::new(198, 51, 100, 2),
        443,
        Some("accounts.google.com"),
        Some(6),
        Some(&socks_url),
    )
    .await
    .expect("SOCKS5 CONNECT via domain should succeed");
    let (atyp, s_host, s_port) = socks_task.await.unwrap();
    assert_eq!(atyp, 0x03);
    assert_eq!(s_host, "accounts.google.com");
    assert_eq!(s_port, 443);
}

#[tokio::test]
async fn test_expanded_oauth_domains_bypass_tun_mitm() {
    let (_dir, _state, app) = make_test_state();
    for domain in [
        "oauth2.googleapis.com",
        "accounts.google.com",
        "openidconnect.googleapis.com",
        "sts.googleapis.com",
        "oauthaccountmanager.googleapis.com",
        "iamcredentials.googleapis.com",
    ] {
        let (st, res) = json_request(
            &app,
            "POST",
            "/api/tun/simulate",
            Some(json!({
                "process_name": "language_server.exe",
                "domain": domain,
                "dst_ip": "142.250.190.84",
                "dst_port": 443,
                "protocol": "tcp"
            })),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(res["decision"]["action"], "direct_next_hop", "{domain} must bypass MITM");
        assert_eq!(res["decision"]["mitm_decrypt"], false);
    }
}

#[test]
fn test_netsh_forwarding_and_route_metric_parsers() {
    use llm_gateway::tun::win_host::{
        parse_netsh_forwarding_enabled, parse_netsh_route_gateway, parse_netsh_route_metric,
    };

    let if_disabled = r#"
Interface singbox_tun Parameters
----------------------------------------------
IfIndex                            : 31
State                              : connected
Metric                             : 0
Forwarding                         : disabled
Advertising                        : disabled
"#;
    let if_enabled = if_disabled.replace("disabled", "enabled");
    assert_eq!(parse_netsh_forwarding_enabled(if_disabled), Some(false));
    assert_eq!(parse_netsh_forwarding_enabled(&if_enabled), Some(true));
    assert_eq!(parse_netsh_forwarding_enabled("no forwarding line"), None);

    // Real snapshot captured from host `netsh interface ipv4 show route`
    let route_table = r#"
Publish  Type      Met  Prefix                    Idx  Gateway/Interface Name
-------  --------  ---  ------------------------  ---  ------------------------
No       Manual    0    0.0.0.0/0                   6  192.168.31.1
No       Manual    10   0.0.0.0/0                  31  172.18.0.2
No       Manual    0    0.0.0.0/0                  68  172.29.0.2
No       System    256  172.18.0.0/30              31  singbox_tun
"#;
    assert_eq!(parse_netsh_route_metric(route_table, 31, "0.0.0.0/0"), Some(10));
    assert_eq!(parse_netsh_route_metric(route_table, 6, "0.0.0.0/0"), Some(0));
    assert_eq!(parse_netsh_route_metric(route_table, 68, "0.0.0.0/0"), Some(0));
    assert_eq!(parse_netsh_route_metric(route_table, 99, "0.0.0.0/0"), None);
    assert_eq!(
        parse_netsh_route_gateway(route_table, 31, "0.0.0.0/0").as_deref(),
        Some("172.18.0.2")
    );
    assert_eq!(
        parse_netsh_route_gateway(route_table, 68, "0.0.0.0/0").as_deref(),
        Some("172.29.0.2")
    );
    assert_eq!(parse_netsh_route_gateway(route_table, 31, "172.18.0.0/30"), None);
}

#[test]
fn test_rollback_journal_roundtrip_and_poisoned_state_recovery() {
    use llm_gateway::tun::win_host::{
        load_rollback_journal, reconcile_original_singbox_state, remove_rollback_journal,
        save_rollback_journal, TunRollbackJournal,
    };

    let dir = tempdir().unwrap();
    let jpath = dir.path().join("tun_rollback_state.json");
    let journal = TunRollbackJournal {
        interface_name: "llm-gw-tun".to_string(),
        llm_if_index: Some(68),
        installed_routes: vec![("0.0.0.0/2".to_string(), "172.29.0.2".to_string())],
        temporarily_disabled_forwarding_if_index: Some(31),
        sing_box_if_index: Some(31),
        sing_box_interface_name: Some("singbox_tun".to_string()),
        sing_box_gateway: Some("172.18.0.2".to_string()),
        original_singbox_forwarding_enabled: Some(true),
        original_singbox_route_metric: Some(0),
        applied_at: "2026-12-29T06:50:00Z".to_string(),
    };
    save_rollback_journal(&jpath, &journal).expect("save journal");
    let loaded = load_rollback_journal(&jpath).expect("load journal");
    assert_eq!(loaded, journal);

    // 1. Clean host state
    assert_eq!(
        reconcile_original_singbox_state(true, Some(0), None, 31, Some("singbox_tun")),
        (true, 0)
    );
    // 2. Poisoned host state with prior journal (previous Ctrl+C killed rollback mid-flight)
    assert_eq!(
        reconcile_original_singbox_state(false, Some(10), Some(&loaded), 31, Some("singbox_tun")),
        (true, 0)
    );
    // 3. Poisoned host state from legacy binary WITHOUT journal (metric=10 is our known override)
    assert_eq!(
        reconcile_original_singbox_state(false, Some(10), None, 31, Some("singbox_tun")),
        (false, 0)
    );
    // 4. Different interface journal should not leak across unrelated adapters
    assert_eq!(
        reconcile_original_singbox_state(false, Some(5), Some(&loaded), 99, Some("other_tun")),
        (false, 5)
    );

    remove_rollback_journal(&jpath);
    assert!(load_rollback_journal(&jpath).is_none());
}

#[test]
fn test_detached_command_execution_and_tun_stop_idempotency() {
    use llm_gateway::tun::win_host::new_detached_command;

    let (_dir, state, _app) = make_test_state();
    // Repeated stop() must be safely idempotent
    assert!(state.tun.stop().is_ok());
    assert!(state.tun.stop().is_ok());

    #[cfg(windows)]
    {
        let out = new_detached_command("cmd")
            .args(["/C", "echo", "detached-ok"])
            .output()
            .expect("run detached cmd");
        assert!(out.status.success());
        assert!(String::from_utf8_lossy(&out.stdout).contains("detached-ok"));
    }
}
