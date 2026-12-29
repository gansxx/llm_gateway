pub mod capture_log;
pub mod mitm;
pub mod packet;
pub mod policy;
pub mod sandbox;
pub mod singbox;
pub mod system;
pub mod win_host;

use std::collections::VecDeque;
use std::net::Ipv4Addr;
use std::sync::{Arc, RwLock};

use chrono::Utc;
use serde::{Deserialize, Serialize};

use crate::antigravity_pool::AntigravityPoolManager;
use crate::db::models::{TunConfig, TunRoutingRule};
use crate::db::queries;
use crate::db::Database;
use crate::error::GatewayError;
use crate::tun::capture_log::{
    ingest_tun_captured_exchange, TunCaptureLogReceipt, TunCapturedHttpExchange,
};
use crate::tun::mitm::{HybridSetupGuide, MitmManager, PinningBypassEntry};
use crate::tun::policy::{ActiveOutboundTracker, PolicyAction, TunFlowContext};
use crate::tun::sandbox::{
    flow_level_rank, SandboxTunRuntime, TunFlowEvent, TunSimulateInput, TunSimulateResult,
};
use crate::tun::singbox::{
    compute_route_plan_with_effective_proxy, NetworkInterfaceInfo, TunRoutePlan,
};
use crate::tun::system::{
    inspect_system_tun_preflight, start_system_tun, SystemTunHandle, SystemTunPreflight,
};

const MAX_RECENT_FLOWS: usize = 300;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TunRuntimeState {
    Stopped,
    RunningSandbox,
    RunningSystem,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TunStatsSnapshot {
    pub total_flows: u64,
    pub captured_flows: u64,
    pub captured_logged_to_sqlite: u64,
    pub direct_next_hop_flows: u64,
    pub bypass_physical_flows: u64,
    pub loops_prevented: u64,
    pub quic_downgrades: u64,
    pub pinning_fallbacks: u64,
    pub blocked_flows: u64,
    pub cached_mitm_leaf_certs: usize,
    pub active_outbound_tuples: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TunStatusResponse {
    pub state: TunRuntimeState,
    pub started_at: Option<String>,
    pub self_pid: u32,
    pub config: TunConfig,
    pub stats: TunStatsSnapshot,
    pub interfaces: Vec<NetworkInterfaceInfo>,
    pub route_plan: TunRoutePlan,
    pub hybrid_setup_guide: HybridSetupGuide,
    pub pinning_bypasses: Vec<PinningBypassEntry>,
    pub system_preflight: SystemTunPreflight,
}

#[derive(Debug, Clone, Deserialize)]
pub struct TunStartRequest {
    /// "sandbox" (default, safe in-memory) | "system" (requires confirm_host_route_change = true)
    pub mode: Option<String>,
    #[serde(default)]
    pub confirm_host_route_change: bool,
}

struct TunInner {
    state: TunRuntimeState,
    started_at: Option<String>,
    stats: TunStatsSnapshot,
    recent_flows: VecDeque<TunFlowEvent>,
    sandbox: SandboxTunRuntime,
    system_handle: Option<SystemTunHandle>,
    active_host_topology: Option<(Vec<NetworkInterfaceInfo>, TunRoutePlan)>,
}

/// Thread-safe coordinator for the Local TUN Capture & Routing Policy subsystem.
#[derive(Clone)]
pub struct TunManager {
    inner: Arc<RwLock<TunInner>>,
    pub outbound_tracker: Arc<ActiveOutboundTracker>,
    pub mitm: Arc<MitmManager>,
    pub self_pid: u32,
    antigravity_pool: AntigravityPoolManager,
    gateway_host: String,
    gateway_port: u16,
}

impl TunManager {
    pub fn new(
        fingerprint_salt: &str,
        gateway_host: String,
        gateway_port: u16,
        antigravity_pool: AntigravityPoolManager,
    ) -> Self {
        Self {
            inner: Arc::new(RwLock::new(TunInner {
                state: TunRuntimeState::Stopped,
                started_at: None,
                stats: TunStatsSnapshot::default(),
                recent_flows: VecDeque::with_capacity(MAX_RECENT_FLOWS),
                sandbox: SandboxTunRuntime::new(),
                system_handle: None,
                active_host_topology: None,
            })),
            outbound_tracker: Arc::new(ActiveOutboundTracker::default()),
            mitm: Arc::new(MitmManager::new(fingerprint_salt)),
            self_pid: std::process::id(),
            antigravity_pool,
            gateway_host,
            gateway_port,
        }
    }

    pub fn start(
        &self,
        req: &TunStartRequest,
        cfg: &TunConfig,
        db: Database,
        fingerprint_salt: String,
    ) -> Result<TunRuntimeState, GatewayError> {
        let requested_mode = req
            .mode
            .as_deref()
            .unwrap_or(&cfg.mode)
            .trim()
            .to_ascii_lowercase();

        if requested_mode == "system" {
            if !req.confirm_host_route_change {
                return Err(GatewayError::BadRequest(
                    "宿主机真实 TUN 模式将创建 Wintun 虚拟网卡并配置系统路由，必须显式确认 `confirm_host_route_change: true`。测试请使用 `mode: \"sandbox\"`。".to_string(),
                ));
            }

            let (host_topology_ifaces, plan) = {
                // Discover REAL Windows host NICs & sing-tun interface indices, and probe/auto-discover local proxy once
                let host_ifaces = win_host::discover_windows_host_interfaces(
                    &cfg.sing_box_compat.sing_box_interface_patterns,
                    &cfg.interface_name,
                );
                let allow_auto = cfg
                    .sing_box_compat
                    .next_hop_mode
                    .eq_ignore_ascii_case("auto");
                let effective_proxy = win_host::resolve_reachable_host_proxy(
                    cfg.sing_box_compat.upstream_proxy_url.as_deref(),
                    allow_auto,
                );
                if let Some(ref found) = effective_proxy {
                    let configured = cfg
                        .sing_box_compat
                        .upstream_proxy_url
                        .as_deref()
                        .unwrap_or("");
                    if !configured.eq_ignore_ascii_case(found) {
                        tracing::info!(
                            "TUN auto-discovered active host proxy '{found}' (configured='{configured}') for proxy_chain next-hop"
                        );
                    }
                }
                if !host_ifaces.is_empty() {
                    let (llm_iface, p) = compute_route_plan_with_effective_proxy(
                        cfg,
                        &host_ifaces,
                        effective_proxy.as_deref(),
                        effective_proxy.is_some(),
                    );
                    let mut combined = host_ifaces;
                    combined.push(llm_iface);
                    (Some(combined), p)
                } else {
                    let guard = self
                        .inner
                        .read()
                        .map_err(|e| GatewayError::InternalError(format!("TUN lock poisoned: {e}")))?;
                    let (ifaces, p) = guard.sandbox.compute_active_topology(cfg);
                    (Some(ifaces), p)
                }
            };

            let inner_for_cb = Arc::clone(&self.inner);
            let record_cb: crate::tun::system::FlowRecorderFn = Arc::new(move |ev, logged| {
                if let Ok(mut g) = inner_for_cb.write() {
                    record_event_locked(&mut g, ev);
                    if logged {
                        g.stats.captured_logged_to_sqlite += 1;
                    }
                }
            });

            let handle = start_system_tun(
                cfg.clone(),
                plan.clone(),
                db,
                fingerprint_salt,
                self.self_pid,
                self.gateway_port,
                Arc::clone(&self.outbound_tracker),
                Arc::clone(&self.mitm),
                self.antigravity_pool.clone(),
                record_cb,
            )?;

            let mut guard = self
                .inner
                .write()
                .map_err(|e| GatewayError::InternalError(format!("TUN lock poisoned: {e}")))?;
            if let Some(mut old) = guard.system_handle.take() {
                old.stop();
            }
            guard.system_handle = Some(handle);
            guard.active_host_topology = host_topology_ifaces.map(|ifaces| (ifaces, plan));
            guard.state = TunRuntimeState::RunningSystem;
            guard.started_at = Some(Utc::now().to_rfc3339());
            return Ok(guard.state);
        }

        let mut guard = self
            .inner
            .write()
            .map_err(|e| GatewayError::InternalError(format!("TUN lock poisoned: {e}")))?;
        if let Some(mut old) = guard.system_handle.take() {
            old.stop();
        }
        guard.active_host_topology = None;
        guard.state = TunRuntimeState::RunningSandbox;
        guard.started_at = Some(Utc::now().to_rfc3339());
        Ok(guard.state)
    }

    pub fn stop(&self) -> Result<TunRuntimeState, GatewayError> {
        let mut guard = self
            .inner
            .write()
            .map_err(|e| GatewayError::InternalError(format!("TUN lock poisoned: {e}")))?;
        if let Some(mut handle) = guard.system_handle.take() {
            handle.stop();
        }
        guard.active_host_topology = None;
        guard.state = TunRuntimeState::Stopped;
        guard.started_at = None;
        Ok(guard.state)
    }

    pub fn status(&self, cfg: &TunConfig) -> Result<TunStatusResponse, GatewayError> {
        let guard = self
            .inner
            .read()
            .map_err(|e| GatewayError::InternalError(format!("TUN lock poisoned: {e}")))?;
        let (interfaces, route_plan) = match &guard.active_host_topology {
            Some((ifaces, plan)) if guard.state == TunRuntimeState::RunningSystem => {
                (ifaces.clone(), plan.clone())
            }
            _ => guard.sandbox.compute_active_topology(cfg),
        };
        let mut stats = guard.stats.clone();
        stats.cached_mitm_leaf_certs = self.mitm.cached_leaf_count();
        stats.active_outbound_tuples = self.outbound_tracker.len();

        let hybrid_setup_guide =
            self.mitm
                .build_hybrid_setup_guide(&cfg.mitm, &self.gateway_host, self.gateway_port);

        Ok(TunStatusResponse {
            state: guard.state,
            started_at: guard.started_at.clone(),
            self_pid: self.self_pid,
            config: cfg.clone(),
            stats,
            interfaces,
            route_plan,
            hybrid_setup_guide,
            pinning_bypasses: self.mitm.list_pinning_bypasses(),
            system_preflight: inspect_system_tun_preflight(),
        })
    }

    /// Register a virtual socket in the sandbox process table (for raw IPv4 packet tests).
    pub fn register_sandbox_socket(
        &self,
        src_port: u16,
        protocol: &str,
        pid: u32,
        process_name: &str,
        exe_path: &str,
    ) -> Result<(), GatewayError> {
        let mut guard = self
            .inner
            .write()
            .map_err(|e| GatewayError::InternalError(format!("TUN lock poisoned: {e}")))?;
        guard
            .sandbox
            .register_virtual_socket(src_port, protocol, pid, process_name, exe_path);
        Ok(())
    }

    /// Inject a raw IPv4/TCP/UDP packet into the isolated sandbox TUN runtime.
    pub fn inject_sandbox_raw_packet(
        &self,
        raw_ipv4: &[u8],
        rules: &[TunRoutingRule],
        cfg: &TunConfig,
    ) -> Result<TunSimulateResult, GatewayError> {
        let mut guard = self
            .inner
            .write()
            .map_err(|e| GatewayError::InternalError(format!("TUN lock poisoned: {e}")))?;

        let result = guard
            .sandbox
            .process_raw_packet(
                raw_ipv4,
                rules,
                cfg,
                self.self_pid,
                &self.outbound_tracker,
                &self.mitm,
                self.gateway_port,
            )
            .ok_or_else(|| GatewayError::BadRequest("Invalid IPv4 packet bytes".to_string()))?;

        record_event_locked(&mut guard, result.event.clone());
        Ok(result)
    }

    /// Simulate a flow through the isolated sandbox (and optionally persist a sample captured log into SQLite).
    pub async fn simulate_flow(
        &self,
        input: &TunSimulateInput,
        db: &Database,
        fingerprint_salt: &str,
    ) -> Result<TunSimulateResult, GatewayError> {
        let cfg = db.run(|conn| queries::get_tun_config(conn)).await?;
        let rules = db.run(|conn| queries::list_tun_routing_rules(conn)).await?;

        let src_ip = input
            .src_ip
            .parse::<Ipv4Addr>()
            .map_err(|_| GatewayError::BadRequest(format!("Invalid src_ip '{}'", input.src_ip)))?;
        let dst_ip = input
            .dst_ip
            .parse::<Ipv4Addr>()
            .map_err(|_| GatewayError::BadRequest(format!("Invalid dst_ip '{}'", input.dst_ip)))?;

        let flow = TunFlowContext {
            pid: input.pid,
            process_name: input.process_name.clone(),
            exe_path: input.exe_path.clone(),
            protocol: input.protocol.clone(),
            src_ip,
            src_port: input.src_port,
            dst_ip,
            dst_port: input.dst_port,
            domain: input.domain.clone(),
            via_base_url: input.via_base_url,
        };

        let mut result = {
            let guard = self
                .inner
                .read()
                .map_err(|e| GatewayError::InternalError(format!("TUN lock poisoned: {e}")))?;
            guard.sandbox.evaluate_flow(
                &flow,
                &rules,
                &cfg,
                self.self_pid,
                &self.outbound_tracker,
                &self.mitm,
                self.gateway_port,
                input.simulate_tls_pinning_alert,
            )
        };

        // If captured and caller requested sample log persistence (or MITM capture logging is enabled)
        if result.decision.action == PolicyAction::Capture
            && input.record_sample_log
            && cfg.mitm.log_captured_to_sqlite
        {
            let agent_id = result
                .decision
                .attributed_agent_id
                .clone()
                .unwrap_or_else(|| input.process_name.clone());
            let sni = input
                .domain
                .clone()
                .unwrap_or_else(|| input.dst_ip.clone());
            let (path, req_body, resp_body) = build_sample_llm_payload(&agent_id, &sni);

            let mut headers = std::collections::BTreeMap::new();
            headers.insert(
                "authorization".to_string(),
                "Bearer sk-sandbox-ephemeral-never-stored-9999".to_string(),
            );
            headers.insert("user-agent".to_string(), format!("{}/1.0", input.process_name));

            let receipt = ingest_tun_captured_exchange(
                db,
                fingerprint_salt,
                TunCapturedHttpExchange {
                    agent_id,
                    process_name: input.process_name.clone(),
                    pid: input.pid,
                    capture_mode: result.decision.capture_mode.clone(),
                    matched_rule_name: result.decision.matched_rule_name.clone(),
                    sni_or_host: sni,
                    method: "POST".to_string(),
                    path,
                    status_code: 200,
                    request_headers: headers,
                    request_body: Some(req_body),
                    response_body: Some(resp_body),
                    latency_ms: 420,
                    ttft_ms: Some(115),
                    client_ip: Some(input.src_ip.clone()),
                },
            )
            .await?;

            result.event.logged_request_id = Some(receipt.request_id);
        }

        let mut guard = self
            .inner
            .write()
            .map_err(|e| GatewayError::InternalError(format!("TUN lock poisoned: {e}")))?;
        record_event_locked(&mut guard, result.event.clone());
        if result.event.logged_request_id.is_some() {
            guard.stats.captured_logged_to_sqlite += 1;
        }

        Ok(result)
    }

    /// Directly ingest a captured decrypted HTTP exchange into SQLite (used by TUN MITM pipeline & tests).
    pub async fn ingest_captured_exchange(
        &self,
        db: &Database,
        fingerprint_salt: &str,
        exchange: TunCapturedHttpExchange,
    ) -> Result<TunCaptureLogReceipt, GatewayError> {
        let receipt = ingest_tun_captured_exchange(db, fingerprint_salt, exchange).await?;
        if let Ok(mut guard) = self.inner.write() {
            guard.stats.captured_logged_to_sqlite += 1;
        }
        Ok(receipt)
    }

    pub fn list_recent_flows(
        &self,
        limit: usize,
        min_level: Option<&str>,
    ) -> Result<Vec<TunFlowEvent>, GatewayError> {
        let guard = self
            .inner
            .read()
            .map_err(|e| GatewayError::InternalError(format!("TUN lock poisoned: {e}")))?;
        let min_rank = min_level.map(flow_level_rank).unwrap_or(0);
        Ok(guard
            .recent_flows
            .iter()
            .rev()
            .filter(|ev| flow_level_rank(&ev.level) >= min_rank)
            .take(limit.clamp(1, MAX_RECENT_FLOWS))
            .cloned()
            .collect())
    }

    pub fn clear_recent_flows(&self) -> Result<(), GatewayError> {
        let mut guard = self
            .inner
            .write()
            .map_err(|e| GatewayError::InternalError(format!("TUN lock poisoned: {e}")))?;
        guard.recent_flows.clear();
        guard.stats = TunStatsSnapshot::default();
        Ok(())
    }
}

fn record_event_locked(inner: &mut TunInner, event: TunFlowEvent) {
    inner.stats.total_flows += 1;
    match event.action {
        PolicyAction::Capture => inner.stats.captured_flows += 1,
        PolicyAction::BlockQuic => inner.stats.quic_downgrades += 1,
        PolicyAction::DirectNextHop => {
            inner.stats.direct_next_hop_flows += 1;
            if event.pinning_fallback_triggered {
                inner.stats.pinning_fallbacks += 1;
            }
        }
        PolicyAction::BypassPhysical => {
            inner.stats.bypass_physical_flows += 1;
            if event.loop_guard_triggered {
                inner.stats.loops_prevented += 1;
            }
        }
        PolicyAction::Block => inner.stats.blocked_flows += 1,
    }
    if inner.recent_flows.len() >= MAX_RECENT_FLOWS {
        inner.recent_flows.pop_front();
    }
    inner.recent_flows.push_back(event);
}

fn build_sample_llm_payload(agent_id: &str, sni: &str) -> (String, String, String) {
    if sni.contains("anthropic") || agent_id.contains("claude") {
        (
            "/v1/messages".to_string(),
            r#"{"model":"claude-3-7-sonnet-20250219","max_tokens":512,"messages":[{"role":"user","content":"[Sandbox TUN Capture] Inspect current project structure"}]}"#.to_string(),
            r#"{"id":"msg_tun_01","type":"message","role":"assistant","model":"claude-3-7-sonnet-20250219","content":[{"type":"text","text":"Captured cleanly via LLM Gateway TUN + Selective MITM!"}],"usage":{"input_tokens":42,"output_tokens":18}}"#.to_string(),
        )
    } else if sni.contains("googleapis") || sni.contains("cloudcode") || agent_id.contains("antigravity") {
        (
            "/v1/chat/completions".to_string(),
            r#"{"model":"gemini-2.5-pro","messages":[{"role":"user","content":"[Sandbox TUN Capture] Antigravity agent step"}]}"#.to_string(),
            r#"{"id":"chatcmpl-ag-01","model":"gemini-2.5-pro","choices":[{"index":0,"message":{"role":"assistant","content":"Antigravity flow captured & logged via selective TLS MITM."}}],"usage":{"prompt_tokens":64,"completion_tokens":24,"total_tokens":88}}"#.to_string(),
        )
    } else {
        (
            "/v1/chat/completions".to_string(),
            r#"{"model":"gpt-4o","messages":[{"role":"user","content":"[Sandbox TUN Capture] Codex CLI refactor check"}]}"#.to_string(),
            r#"{"id":"chatcmpl-codex-01","model":"gpt-4o","choices":[{"index":0,"message":{"role":"assistant","content":"Codex CLI traffic captured and logged cleanly."}}],"usage":{"prompt_tokens":50,"completion_tokens":20,"total_tokens":70}}"#.to_string(),
        )
    }
}
