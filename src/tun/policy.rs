use std::collections::HashSet;
use std::net::Ipv4Addr;
use std::sync::RwLock;

use serde::{Deserialize, Serialize};

use crate::db::models::{TunConfig, TunRoutingRule};
use crate::routing::pattern_matches;
use crate::tun::mitm::MitmManager;
use crate::tun::packet::ipv4_matches_cidr;

/// Tracks active outbound `(src_port, dst_ip, dst_port)` tuples initiated by `llm-gateway` itself.
/// If any packet arriving on `llm-gw-tun` matches an active outbound socket created by the gateway,
/// the Anti-Loop Guard immediately breaks the loop.
#[derive(Default)]
pub struct ActiveOutboundTracker {
    tuples: RwLock<HashSet<(u16, Ipv4Addr, u16)>>,
}

impl ActiveOutboundTracker {
    pub fn register(&self, src_port: u16, dst_ip: Ipv4Addr, dst_port: u16) {
        if let Ok(mut g) = self.tuples.write() {
            g.insert((src_port, dst_ip, dst_port));
        }
    }

    pub fn unregister(&self, src_port: u16, dst_ip: Ipv4Addr, dst_port: u16) {
        if let Ok(mut g) = self.tuples.write() {
            g.remove(&(src_port, dst_ip, dst_port));
        }
    }

    pub fn contains(&self, src_port: u16, dst_ip: Ipv4Addr, dst_port: u16) -> bool {
        self.tuples
            .read()
            .map(|g| g.contains(&(src_port, dst_ip, dst_port)))
            .unwrap_or(false)
    }

    pub fn len(&self) -> usize {
        self.tuples.read().map(|g| g.len()).unwrap_or(0)
    }
}

/// Flow descriptor evaluated by the TUN policy engine.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TunFlowContext {
    pub pid: Option<u32>,
    pub process_name: String,
    pub exe_path: Option<String>,
    pub protocol: String,
    pub src_ip: Ipv4Addr,
    pub src_port: u16,
    pub dst_ip: Ipv4Addr,
    pub dst_port: u16,
    /// TLS SNI, HTTP Host, or resolved domain name.
    pub domain: Option<String>,
    /// True if the flow came via explicit Base URL (e.g. ANTHROPIC_BASE_URL / OPENAI_BASE_URL)
    /// rather than raw TUN interception.
    #[serde(default)]
    pub via_base_url: bool,
}

/// Final routing action selected for a flow.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyAction {
    /// Capture into LLM Gateway (with optional Selective TLS MITM) and persist logs to SQLite.
    Capture,
    /// Block UDP/443 QUIC for a captured agent flow to force graceful downgrade to TCP/443 HTTPS.
    BlockQuic,
    /// Forward directly at L4 to the next layer (sing-box TUN / upstream proxy chain / physical NIC) without decryption.
    DirectNextHop,
    /// Bypass BOTH llm-gw-tun and sing-box TUN, routing straight to the physical NIC (Anti-Loop Guard).
    BypassPhysical,
    /// Drop/block the flow.
    Block,
}

/// Complete policy evaluation result.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyDecision {
    pub action: PolicyAction,
    pub matched_rule_id: Option<String>,
    pub matched_rule_name: Option<String>,
    pub attributed_agent_id: Option<String>,
    pub capture_mode: String,
    pub mitm_decrypt: bool,
    pub loop_guard_triggered: bool,
    pub pinning_fallback_triggered: bool,
    pub quic_downgrade_triggered: bool,
    pub reason: String,
}

/// Evaluate a flow through:
/// 1. Hardcoded Anti-Loop Guard (Rule 0 — cannot be overridden by user rules)
/// 2. User-configured `tun_routing_rules` ordered by `priority ASC`
///    - Includes QUIC (UDP/443) blocking for captured rules
///    - Includes Certificate Pinning Auto-Fallback check
/// 3. Safe default fallback (`DirectNextHop`)
pub fn evaluate_tun_policy(
    flow: &TunFlowContext,
    rules: &[TunRoutingRule],
    cfg: &TunConfig,
    self_pid: u32,
    outbound_tracker: &ActiveOutboundTracker,
    mitm_manager: &MitmManager,
    gateway_port: u16,
) -> PolicyDecision {
    // -----------------------------------------------------------------------
    // RULE 0: Hardcoded Anti-Loop Guard (always runs first)
    // -----------------------------------------------------------------------
    if cfg.sing_box_compat.strict_anti_loop {
        // 0a. Self-PID guard: LLM Gateway's own outbound connections must never re-enter TUN capture
        if flow.pid == Some(self_pid) {
            return PolicyDecision {
                action: PolicyAction::BypassPhysical,
                matched_rule_id: Some("anti-loop-self-pid".to_string()),
                matched_rule_name: Some("Anti-Loop Guard: Self PID".to_string()),
                attributed_agent_id: None,
                capture_mode: "l4_passthrough".to_string(),
                mitm_decrypt: false,
                loop_guard_triggered: true,
                pinning_fallback_triggered: false,
                quic_downgrade_triggered: false,
                reason: format!(
                    "Detected llm-gateway self PID ({self_pid}) on TUN interface; bypassing to next-hop/physical NIC to prevent loop"
                ),
            };
        }

        // 0b. Active outbound socket tuple tracker
        if outbound_tracker.contains(flow.src_port, flow.dst_ip, flow.dst_port) {
            return PolicyDecision {
                action: PolicyAction::BypassPhysical,
                matched_rule_id: Some("anti-loop-outbound-tuple".to_string()),
                matched_rule_name: Some("Anti-Loop Guard: Active Outbound Tuple".to_string()),
                attributed_agent_id: None,
                capture_mode: "l4_passthrough".to_string(),
                mitm_decrypt: false,
                loop_guard_triggered: true,
                pinning_fallback_triggered: false,
                quic_downgrade_triggered: false,
                reason: format!(
                    "Packet matches active gateway outbound tuple ({}:{} -> {}:{}); breaking potential routing loop",
                    flow.src_ip, flow.src_port, flow.dst_ip, flow.dst_port
                ),
            };
        }

        // 0c. Downstream proxy daemon exclusion (sing-box / mihomo / clash / xray)
        //     When sing-box dials its remote proxy server, it MUST bypass llm-gw-tun directly to physical NIC!
        if cfg.sing_box_compat.enabled
            && matches_any_process_pattern(
                &cfg.sing_box_compat.sing_box_process_names,
                &flow.process_name,
                flow.exe_path.as_deref(),
            )
        {
            return PolicyDecision {
                action: PolicyAction::BypassPhysical,
                matched_rule_id: Some("anti-loop-sing-box-process".to_string()),
                matched_rule_name: Some("Anti-Loop Guard: sing-box / Proxy Daemon".to_string()),
                attributed_agent_id: None,
                capture_mode: "l4_passthrough".to_string(),
                mitm_decrypt: false,
                loop_guard_triggered: true,
                pinning_fallback_triggered: false,
                quic_downgrade_triggered: false,
                reason: format!(
                    "Process '{}' is a downstream proxy daemon (sing-box/mihomo); routing straight to physical NIC to prevent TUN<->TUN loop",
                    flow.process_name
                ),
            };
        }

        // 0d. Loopback / Gateway local listen port / TUN interface subnet / Excluded private CIDRs
        if flow.dst_ip.is_loopback()
            || (flow.dst_ip.is_loopback() && flow.dst_port == gateway_port)
            || flow.dst_ip.is_multicast()
            || flow.dst_ip.is_broadcast()
            || cfg
                .sing_box_compat
                .excluded_cidrs
                .iter()
                .any(|cidr| ipv4_matches_cidr(flow.dst_ip, cidr))
        {
            return PolicyDecision {
                action: PolicyAction::BypassPhysical,
                matched_rule_id: Some("anti-loop-excluded-cidr".to_string()),
                matched_rule_name: Some("Anti-Loop Guard: Local/Excluded CIDR".to_string()),
                attributed_agent_id: None,
                capture_mode: "l4_passthrough".to_string(),
                mitm_decrypt: false,
                loop_guard_triggered: true,
                pinning_fallback_triggered: false,
                quic_downgrade_triggered: false,
                reason: format!(
                    "Destination {} is loopback/private/TUN-subnet excluded CIDR; bypassing TUN capture",
                    flow.dst_ip
                ),
            };
        }
    }

    // -----------------------------------------------------------------------
    // RULE EVALUATION: Ordered by priority ASC
    // -----------------------------------------------------------------------
    let mut sorted_rules: Vec<&TunRoutingRule> = rules.iter().filter(|r| r.enabled).collect();
    sorted_rules.sort_by(|a, b| a.priority.cmp(&b.priority).then_with(|| a.name.cmp(&b.name)));

    for rule in sorted_rules {
        if !rule_matches_flow(rule, flow) {
            continue;
        }

        match rule.action.as_str() {
            "capture" => {
                // Engineering Detail #2: Block QUIC (UDP/443) for captured rules so client falls back to TCP/443
                if cfg.mitm.block_quic_for_captured
                    && flow.protocol.eq_ignore_ascii_case("udp")
                    && flow.dst_port == 443
                {
                    return PolicyDecision {
                        action: PolicyAction::BlockQuic,
                        matched_rule_id: Some(rule.id.clone()),
                        matched_rule_name: Some(rule.name.clone()),
                        attributed_agent_id: rule.agent_id.clone(),
                        capture_mode: rule.capture_mode.clone(),
                        mitm_decrypt: false,
                        loop_guard_triggered: false,
                        pinning_fallback_triggered: false,
                        quic_downgrade_triggered: true,
                        reason: format!(
                            "Matched capture rule '{}' on UDP/443 (QUIC); dropping QUIC to force TCP/443 HTTPS downgrade for selective MITM",
                            rule.name
                        ),
                    };
                }

                // Engineering Detail #3: Certificate Pinning Auto-Fallback
                if cfg.mitm.auto_pinning_fallback && !flow.via_base_url {
                    if let Some(sni) = flow.domain.as_deref() {
                        if let Some(bypass) = mitm_manager.check_pinning_bypass(&flow.process_name, sni) {
                            return PolicyDecision {
                                action: PolicyAction::DirectNextHop,
                                matched_rule_id: Some(rule.id.clone()),
                                matched_rule_name: Some(rule.name.clone()),
                                attributed_agent_id: rule.agent_id.clone(),
                                capture_mode: "l4_passthrough".to_string(),
                                mitm_decrypt: false,
                                loop_guard_triggered: false,
                                pinning_fallback_triggered: true,
                                quic_downgrade_triggered: false,
                                reason: format!(
                                    "Cert Pinning auto-fallback active for ({}, {}): {} — downgraded to pure L4 next-hop passthrough",
                                    bypass.process_name, bypass.sni, bypass.reason
                                ),
                            };
                        }
                    }
                }

                let mitm_decrypt = !flow.via_base_url
                    && cfg.mitm.enable_selective_mitm
                    && flow.dst_port == 443;

                return PolicyDecision {
                    action: PolicyAction::Capture,
                    matched_rule_id: Some(rule.id.clone()),
                    matched_rule_name: Some(rule.name.clone()),
                    attributed_agent_id: rule.agent_id.clone(),
                    capture_mode: rule.capture_mode.clone(),
                    mitm_decrypt,
                    loop_guard_triggered: false,
                    pinning_fallback_triggered: false,
                    quic_downgrade_triggered: false,
                    reason: if flow.via_base_url {
                        format!(
                            "Captured via Plan 2 Base URL priority (rule '{}', agent '{}')",
                            rule.name,
                            rule.agent_id.as_deref().unwrap_or("unknown")
                        )
                    } else if mitm_decrypt {
                        format!(
                            "Captured via TUN + Selective TLS MITM (rule '{}', agent '{}', SNI={})",
                            rule.name,
                            rule.agent_id.as_deref().unwrap_or("unknown"),
                            flow.domain.as_deref().unwrap_or("-")
                        )
                    } else {
                        format!(
                            "Captured via TUN HTTP inspect (rule '{}', agent '{}')",
                            rule.name,
                            rule.agent_id.as_deref().unwrap_or("unknown")
                        )
                    },
                };
            }
            "direct_next_hop" => {
                return PolicyDecision {
                    action: PolicyAction::DirectNextHop,
                    matched_rule_id: Some(rule.id.clone()),
                    matched_rule_name: Some(rule.name.clone()),
                    attributed_agent_id: None,
                    capture_mode: "l4_passthrough".to_string(),
                    mitm_decrypt: false,
                    loop_guard_triggered: false,
                    pinning_fallback_triggered: false,
                    quic_downgrade_triggered: false,
                    reason: format!(
                        "Matched direct rule '{}'; forwarding L4 directly to next layer without LLM gateway or decryption",
                        rule.name
                    ),
                };
            }
            "bypass_physical" => {
                return PolicyDecision {
                    action: PolicyAction::BypassPhysical,
                    matched_rule_id: Some(rule.id.clone()),
                    matched_rule_name: Some(rule.name.clone()),
                    attributed_agent_id: None,
                    capture_mode: "l4_passthrough".to_string(),
                    mitm_decrypt: false,
                    loop_guard_triggered: false,
                    pinning_fallback_triggered: false,
                    quic_downgrade_triggered: false,
                    reason: format!(
                        "Matched bypass_physical rule '{}'; routing straight to physical NIC",
                        rule.name
                    ),
                };
            }
            "block" => {
                return PolicyDecision {
                    action: PolicyAction::Block,
                    matched_rule_id: Some(rule.id.clone()),
                    matched_rule_name: Some(rule.name.clone()),
                    attributed_agent_id: None,
                    capture_mode: "l4_passthrough".to_string(),
                    mitm_decrypt: false,
                    loop_guard_triggered: false,
                    pinning_fallback_triggered: false,
                    quic_downgrade_triggered: false,
                    reason: format!("Blocked by TUN routing rule '{}'", rule.name),
                };
            }
            _ => continue,
        }
    }

    // Safe default: never silently capture unmatched traffic
    PolicyDecision {
        action: PolicyAction::DirectNextHop,
        matched_rule_id: None,
        matched_rule_name: Some("Implicit Default Direct Next-Hop".to_string()),
        attributed_agent_id: None,
        capture_mode: "l4_passthrough".to_string(),
        mitm_decrypt: false,
        loop_guard_triggered: false,
        pinning_fallback_triggered: false,
        quic_downgrade_triggered: false,
        reason: "No capture rule matched; forwarding directly to next layer (sing-box / physical NIC)".to_string(),
    }
}

fn rule_matches_flow(rule: &TunRoutingRule, flow: &TunFlowContext) -> bool {
    // 1. Protocol
    if rule.protocol != "any" && !rule.protocol.eq_ignore_ascii_case(&flow.protocol) {
        return false;
    }

    // 2. Port
    if !port_matches(&rule.port_patterns, flow.dst_port) {
        return false;
    }

    // 3. Process name or exe path
    if rule.process_patterns.trim() != "*" {
        let name_hit = pattern_matches(&rule.process_patterns, &flow.process_name);
        let path_hit = flow
            .exe_path
            .as_deref()
            .map(|p| pattern_matches(&rule.process_patterns, p))
            .unwrap_or(false);
        if !name_hit && !path_hit {
            return false;
        }
    }

    // 4. Domain / SNI / Host
    if rule.domain_patterns.trim() != "*" {
        let Some(domain) = flow.domain.as_deref().filter(|d| !d.trim().is_empty()) else {
            return false;
        };
        if !pattern_matches(&rule.domain_patterns, domain) {
            return false;
        }
    }

    // 5. CIDR
    if rule.cidr_patterns.trim() != "*" {
        let cidr_hit = rule
            .cidr_patterns
            .split(',')
            .any(|c| ipv4_matches_cidr(flow.dst_ip, c));
        if !cidr_hit {
            return false;
        }
    }

    true
}

fn port_matches(pattern_list: &str, port: u16) -> bool {
    let trimmed = pattern_list.trim();
    if trimmed.is_empty() || trimmed == "*" {
        return true;
    }
    for part in trimmed.split(',') {
        let p = part.trim();
        if p == "*" {
            return true;
        }
        if let Some((start_s, end_s)) = p.split_once('-') {
            if let (Ok(s), Ok(e)) = (start_s.trim().parse::<u16>(), end_s.trim().parse::<u16>()) {
                if port >= s && port <= e {
                    return true;
                }
            }
        } else if let Ok(exact) = p.parse::<u16>() {
            if port == exact {
                return true;
            }
        }
    }
    false
}

fn matches_any_process_pattern(
    patterns: &[String],
    process_name: &str,
    exe_path: Option<&str>,
) -> bool {
    patterns.iter().any(|pat| {
        pattern_matches(pat, process_name)
            || exe_path
                .map(|p| pattern_matches(pat, p))
                .unwrap_or(false)
    })
}
