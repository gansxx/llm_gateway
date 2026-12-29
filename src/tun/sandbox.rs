use std::collections::HashMap;

use chrono::Utc;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::db::models::{TunConfig, TunRoutingRule};
use crate::tun::mitm::MitmManager;
use crate::tun::packet::parse_ipv4_packet;
use crate::tun::policy::{
    evaluate_tun_policy, ActiveOutboundTracker, PolicyAction, PolicyDecision, TunFlowContext,
};
use crate::tun::singbox::{
    build_default_sandbox_interfaces, compute_route_plan, resolve_winning_route,
    NetworkInterfaceInfo, TunRoutePlan,
};

/// Virtual process record inside the isolated TUN sandbox.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SandboxProcessEntry {
    pub pid: u32,
    pub process_name: String,
    pub exe_path: String,
}

/// Recorded flow audit event (kept in bounded memory ring buffer for Dashboard live stream).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TunFlowEvent {
    pub id: String,
    pub timestamp: String,
    /// Log severity level: "debug" | "info" | "warn" | "error"
    pub level: String,
    pub mode: String,
    pub pid: Option<u32>,
    pub process_name: String,
    pub protocol: String,
    pub src: String,
    pub dst: String,
    pub domain: Option<String>,
    pub l3_winning_interface: String,
    pub action: PolicyAction,
    pub capture_mode: String,
    pub mitm_decrypt: bool,
    pub attributed_agent_id: Option<String>,
    pub matched_rule_name: Option<String>,
    pub loop_guard_triggered: bool,
    pub pinning_fallback_triggered: bool,
    pub quic_downgrade_triggered: bool,
    pub next_hop: String,
    pub hop_path: Vec<String>,
    pub reason: String,
    pub logged_request_id: Option<String>,
}

/// Input for `/api/tun/simulate` (Sandbox Flow Simulator — zero OS route mutations).
#[derive(Debug, Clone, Deserialize)]
pub struct TunSimulateInput {
    pub process_name: String,
    pub exe_path: Option<String>,
    pub pid: Option<u32>,
    #[serde(default = "default_proto")]
    pub protocol: String,
    #[serde(default = "default_src_ip")]
    pub src_ip: String,
    #[serde(default = "default_src_port")]
    pub src_port: u16,
    #[serde(default = "default_dst_ip")]
    pub dst_ip: String,
    #[serde(default = "default_dst_port")]
    pub dst_port: u16,
    pub domain: Option<String>,
    #[serde(default)]
    pub via_base_url: bool,
    /// Optional: simulate a TLS Certificate Pinning alert (e.g. 48 = unknown_ca) to verify auto-fallback.
    #[serde(default)]
    pub simulate_tls_pinning_alert: Option<u8>,
    /// Optional: also synthesize & persist a sample LLM log entry into SQLite when captured!
    #[serde(default)]
    pub record_sample_log: bool,
}

fn default_proto() -> String {
    "tcp".to_string()
}
fn default_src_ip() -> String {
    "172.29.0.1".to_string()
}
fn default_src_port() -> u16 {
    54321
}
fn default_dst_ip() -> String {
    "104.18.32.47".to_string()
}
fn default_dst_port() -> u16 {
    443
}

/// Result of running a flow or raw IPv4 packet through the isolated TUN sandbox.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TunSimulateResult {
    pub event: TunFlowEvent,
    pub decision: PolicyDecision,
    pub minted_leaf_sni: Option<String>,
    pub minted_leaf_fingerprint: Option<String>,
    pub pinning_bypass_recorded: bool,
    pub route_plan_verified: bool,
}

/// Completely isolated in-memory TUN Sandbox Runtime.
/// Never touches Windows Wintun, `netsh`, or host routing tables.
pub struct SandboxTunRuntime {
    pub base_interfaces: Vec<NetworkInterfaceInfo>,
    pub virtual_process_table: HashMap<(u16, String), SandboxProcessEntry>,
}

impl Default for SandboxTunRuntime {
    fn default() -> Self {
        Self::new()
    }
}

impl SandboxTunRuntime {
    pub fn new() -> Self {
        Self {
            base_interfaces: build_default_sandbox_interfaces(),
            virtual_process_table: HashMap::new(),
        }
    }

    /// Register a virtual local socket -> process mapping for raw IPv4 packet injection tests.
    pub fn register_virtual_socket(
        &mut self,
        src_port: u16,
        protocol: &str,
        pid: u32,
        process_name: &str,
        exe_path: &str,
    ) {
        self.virtual_process_table.insert(
            (src_port, protocol.to_ascii_lowercase()),
            SandboxProcessEntry {
                pid,
                process_name: process_name.to_string(),
                exe_path: exe_path.to_string(),
            },
        );
    }

    /// Compute active sandbox interface table (base physical + sing-box TUN + active llm-gw-tun)
    /// and its priority route plan.
    pub fn compute_active_topology(
        &self,
        cfg: &TunConfig,
    ) -> (Vec<NetworkInterfaceInfo>, TunRoutePlan) {
        let (llm_iface, plan) = compute_route_plan(cfg, &self.base_interfaces);
        let mut all = self.base_interfaces.clone();
        all.push(llm_iface);
        (all, plan)
    }

    /// Process a raw IPv4/TCP/UDP byte packet inside the isolated sandbox.
    #[allow(clippy::too_many_arguments)]
    pub fn process_raw_packet(
        &self,
        raw_ipv4: &[u8],
        rules: &[TunRoutingRule],
        cfg: &TunConfig,
        self_pid: u32,
        outbound_tracker: &ActiveOutboundTracker,
        mitm_manager: &MitmManager,
        gateway_port: u16,
    ) -> Option<TunSimulateResult> {
        let parsed = parse_ipv4_packet(raw_ipv4)?;
        let proto_str = parsed.proto.as_str().to_string();
        let proc_entry = self
            .virtual_process_table
            .get(&(parsed.src_port, proto_str.clone()));

        let flow = TunFlowContext {
            pid: proc_entry.map(|p| p.pid),
            process_name: proc_entry
                .map(|p| p.process_name.clone())
                .unwrap_or_else(|| "unknown.exe".to_string()),
            exe_path: proc_entry.map(|p| p.exe_path.clone()),
            protocol: proto_str,
            src_ip: parsed.src_ip,
            src_port: parsed.src_port,
            dst_ip: parsed.dst_ip,
            dst_port: parsed.dst_port,
            domain: parsed.tls_sni.or(parsed.http_host),
            via_base_url: false,
        };

        Some(self.evaluate_flow(
            &flow,
            rules,
            cfg,
            self_pid,
            outbound_tracker,
            mitm_manager,
            gateway_port,
            None,
        ))
    }

    /// Evaluate a structured `TunFlowContext` inside the isolated sandbox without touching host routes.
    #[allow(clippy::too_many_arguments)]
    pub fn evaluate_flow(
        &self,
        flow: &TunFlowContext,
        rules: &[TunRoutingRule],
        cfg: &TunConfig,
        self_pid: u32,
        outbound_tracker: &ActiveOutboundTracker,
        mitm_manager: &MitmManager,
        gateway_port: u16,
        simulate_tls_pinning_alert: Option<u8>,
    ) -> TunSimulateResult {
        let (all_ifaces, plan) = self.compute_active_topology(cfg);
        let winning_route = resolve_winning_route(flow.dst_ip, &all_ifaces);
        let l3_winning_interface = if flow.via_base_url {
            "Loopback (Base URL)".to_string()
        } else {
            winning_route
                .as_ref()
                .map(|r| format!("{} (/{}, metric={})", r.interface_name, r.prefix_len, r.metric))
                .unwrap_or_else(|| "none".to_string())
        };

        let mut decision = evaluate_tun_policy(
            flow,
            rules,
            cfg,
            self_pid,
            outbound_tracker,
            mitm_manager,
            gateway_port,
        );

        let mut minted_leaf_sni = None;
        let mut minted_leaf_fingerprint = None;
        let mut pinning_bypass_recorded = false;

        if decision.action == PolicyAction::Capture && decision.mitm_decrypt {
            if let Some(sni) = flow.domain.as_deref() {
                let leaf = mitm_manager.get_or_mint_leaf_cert(sni);
                minted_leaf_sni = Some(leaf.sni);
                minted_leaf_fingerprint = Some(leaf.fingerprint_sha256);

                // If caller simulates a TLS Cert Pinning alert (e.g. 48 = unknown_ca), trigger auto-fallback!
                if let Some(alert_code) = simulate_tls_pinning_alert {
                    if cfg.mitm.auto_pinning_fallback
                        && MitmManager::is_pinning_tls_error(Some(alert_code), "")
                    {
                        mitm_manager.record_pinning_fallback(
                            &flow.process_name,
                            sni,
                            Some(alert_code),
                            &format!("TLS alert {alert_code} (unknown_ca/bad_certificate) during MITM handshake"),
                            cfg.mitm.pinning_bypass_ttl_secs,
                        );
                        pinning_bypass_recorded = true;
                        decision.action = PolicyAction::DirectNextHop;
                        decision.mitm_decrypt = false;
                        decision.pinning_fallback_triggered = true;
                        decision.capture_mode = "l4_passthrough".to_string();
                        decision.reason = format!(
                            "检测到证书固定 TLS Alert {alert_code}，已将 ({}, {}) 加入临时 bypass 列表并自动降级为纯 L4 透传",
                            flow.process_name, sni
                        );
                    }
                }
            }
        }

        let (next_hop, hop_path) = build_hop_path(flow, &decision, &plan);

        let level = derive_flow_level(&decision, false);
        let event = TunFlowEvent {
            id: Uuid::new_v4().to_string(),
            timestamp: Utc::now().to_rfc3339(),
            level,
            mode: "sandbox".to_string(),
            pid: flow.pid,
            process_name: flow.process_name.clone(),
            protocol: flow.protocol.clone(),
            src: format!("{}:{}", flow.src_ip, flow.src_port),
            dst: format!("{}:{}", flow.dst_ip, flow.dst_port),
            domain: flow.domain.clone(),
            l3_winning_interface,
            action: decision.action,
            capture_mode: decision.capture_mode.clone(),
            mitm_decrypt: decision.mitm_decrypt,
            attributed_agent_id: decision.attributed_agent_id.clone(),
            matched_rule_name: decision.matched_rule_name.clone(),
            loop_guard_triggered: decision.loop_guard_triggered,
            pinning_fallback_triggered: decision.pinning_fallback_triggered,
            quic_downgrade_triggered: decision.quic_downgrade_triggered,
            next_hop,
            hop_path,
            reason: decision.reason.clone(),
            logged_request_id: None,
        };

        TunSimulateResult {
            event,
            decision,
            minted_leaf_sni,
            minted_leaf_fingerprint,
            pinning_bypass_recorded,
            route_plan_verified: plan.priority_verified,
        }
    }
}

fn build_hop_path(
    flow: &TunFlowContext,
    decision: &PolicyDecision,
    plan: &TunRoutePlan,
) -> (String, Vec<String>) {
    let dst_label = flow
        .domain
        .clone()
        .unwrap_or_else(|| format!("{}:{}", flow.dst_ip, flow.dst_port));

    match decision.action {
        PolicyAction::Capture => {
            let next = plan.next_hop_for_direct.target.clone();
            let mut hops = vec![format!("App ({})", flow.process_name)];
            if flow.via_base_url {
                hops.push("Gateway Base URL (HTTP Proxy)".to_string());
            } else {
                hops.push(format!("{} (L3 Priority Win)", plan.llm_tun_name));
                if decision.mitm_decrypt {
                    hops.push(format!(
                        "Selective TLS MITM -> LLM Gateway [agent={}] -> SQLite Log",
                        decision.attributed_agent_id.as_deref().unwrap_or("unknown")
                    ));
                } else {
                    hops.push(format!(
                        "LLM Gateway HTTP Inspect [agent={}] -> SQLite Log",
                        decision.attributed_agent_id.as_deref().unwrap_or("unknown")
                    ));
                }
            }
            hops.push(format!("Next Layer ({})", next));
            hops.push(format!("Upstream ({dst_label})"));
            (next, hops)
        }
        PolicyAction::BlockQuic => (
            "DROP (QUIC -> TCP/443 Downgrade)".to_string(),
            vec![
                format!("App ({})", flow.process_name),
                format!("{} (UDP/443 QUIC)", plan.llm_tun_name),
                "QUIC Guard: Drop UDP/443 -> Client retries TCP/443 HTTPS".to_string(),
            ],
        ),
        PolicyAction::DirectNextHop => {
            let next = plan.next_hop_for_direct.target.clone();
            (
                next.clone(),
                vec![
                    format!("App ({})", flow.process_name),
                    format!("{} (No Decrypt / Bypass LLM GW)", plan.llm_tun_name),
                    format!("Next Layer ({next})"),
                    format!("Destination ({dst_label})"),
                ],
            )
        }
        PolicyAction::BypassPhysical => {
            let next = plan.next_hop_for_anti_loop.target.clone();
            (
                next.clone(),
                vec![
                    format!("App ({})", flow.process_name),
                    "Anti-Loop Guard (Rule 0)".to_string(),
                    format!("Physical NIC Direct ({next})"),
                    format!("Destination ({dst_label})"),
                ],
            )
        }
        PolicyAction::Block => (
            "BLOCKED".to_string(),
            vec![
                format!("App ({})", flow.process_name),
                format!("{} -> BLOCKED", plan.llm_tun_name),
            ],
        ),
    }
}

/// Derive a standard log level (`debug` | `info` | `warn` | `error`) for a TUN flow event.
pub fn derive_flow_level(decision: &PolicyDecision, is_error: bool) -> String {
    if is_error {
        return "error".to_string();
    }
    if decision.loop_guard_triggered
        || decision.pinning_fallback_triggered
        || decision.quic_downgrade_triggered
        || decision.action == PolicyAction::Block
    {
        return "warn".to_string();
    }
    match decision.action {
        PolicyAction::Capture => "info".to_string(),
        PolicyAction::BlockQuic | PolicyAction::BypassPhysical => "warn".to_string(),
        PolicyAction::DirectNextHop => "debug".to_string(),
        PolicyAction::Block => "warn".to_string(),
    }
}

/// Numeric severity rank for level filtering (`debug`=0, `info`=1, `warn`=2, `error`=3).
pub fn flow_level_rank(level: &str) -> u8 {
    match level.trim().to_ascii_lowercase().as_str() {
        "error" | "err" => 3,
        "warn" | "warning" => 2,
        "info" => 1,
        _ => 0,
    }
}
