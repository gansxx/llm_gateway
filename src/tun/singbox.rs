use std::net::Ipv4Addr;

use serde::{Deserialize, Serialize};

use crate::db::models::TunConfig;
use crate::tun::packet::ipv4_matches_cidr;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InterfaceKind {
    LlmGatewayTun,
    #[serde(rename = "upstream_tun", alias = "sing_box_tun")]
    UpstreamTun,
    PhysicalNic,
    Loopback,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VirtualRouteEntry {
    pub destination_cidr: String,
    pub prefix_len: u8,
    pub gateway: String,
    pub interface_name: String,
    pub if_index: u32,
    pub metric: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkInterfaceInfo {
    pub name: String,
    pub if_index: u32,
    pub kind: InterfaceKind,
    pub ipv4: String,
    pub prefix_len: u8,
    pub metric: u32,
    pub routes: Vec<VirtualRouteEntry>,
}

/// Resolved next-hop target for non-captured flows or LLM Gateway upstream dials.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResolvedNextHop {
    /// "proxy_chain" | "upstream_tun" | "physical_nic"
    pub kind: String,
    pub target: String,
    pub interface_name: Option<String>,
    pub if_index: Option<u32>,
    #[serde(default)]
    pub source_ipv4: Option<String>,
    #[serde(default)]
    pub fallback_if_index: Option<u32>,
    #[serde(default)]
    pub fallback_source_ipv4: Option<String>,
    pub reason: String,
}

/// Complete priority & coexistence plan proving `llm-gw-tun` beats `sing-box` TUN without loops.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TunRoutePlan {
    pub llm_tun_name: String,
    pub llm_tun_ip: String,
    pub llm_tun_metric: u32,
    pub route_strategy: String,
    pub installed_routes: Vec<VirtualRouteEntry>,
    pub sing_box_detected: bool,
    pub sing_box_interface: Option<String>,
    #[serde(default)]
    pub sing_box_if_index: Option<u32>,
    pub sing_box_metric: Option<u32>,
    pub physical_interface: Option<String>,
    pub physical_if_index: Option<u32>,
    pub priority_verified: bool,
    pub priority_verification_note: String,
    pub next_hop_for_direct: ResolvedNextHop,
    pub next_hop_for_anti_loop: ResolvedNextHop,
    pub sing_box_recommended_snippet: String,
    pub windows_apply_commands_preview: Vec<String>,
    pub windows_rollback_commands_preview: Vec<String>,
}

/// Build the default virtual sandbox interface topology (Physical NIC + sing-box TUN `sing-tun`).
pub fn build_default_sandbox_interfaces() -> Vec<NetworkInterfaceInfo> {
    vec![
        NetworkInterfaceInfo {
            name: "Ethernet0".to_string(),
            if_index: 12,
            kind: InterfaceKind::PhysicalNic,
            ipv4: "192.168.1.100".to_string(),
            prefix_len: 24,
            metric: 25,
            routes: vec![VirtualRouteEntry {
                destination_cidr: "0.0.0.0/0".to_string(),
                prefix_len: 0,
                gateway: "192.168.1.1".to_string(),
                interface_name: "Ethernet0".to_string(),
                if_index: 12,
                metric: 25,
            }],
        },
        NetworkInterfaceInfo {
            name: "sing-tun".to_string(),
            if_index: 31,
            kind: InterfaceKind::UpstreamTun,
            ipv4: "172.19.0.1".to_string(),
            prefix_len: 30,
            metric: 10,
            routes: vec![
                VirtualRouteEntry {
                    destination_cidr: "0.0.0.0/1".to_string(),
                    prefix_len: 1,
                    gateway: "172.19.0.2".to_string(),
                    interface_name: "sing-tun".to_string(),
                    if_index: 31,
                    metric: 10,
                },
                VirtualRouteEntry {
                    destination_cidr: "128.0.0.0/1".to_string(),
                    prefix_len: 1,
                    gateway: "172.19.0.2".to_string(),
                    interface_name: "sing-tun".to_string(),
                    if_index: 31,
                    metric: 10,
                },
            ],
        },
        NetworkInterfaceInfo {
            name: "Loopback Pseudo-Interface 1".to_string(),
            if_index: 1,
            kind: InterfaceKind::Loopback,
            ipv4: "127.0.0.1".to_string(),
            prefix_len: 8,
            metric: 75,
            routes: vec![VirtualRouteEntry {
                destination_cidr: "127.0.0.0/8".to_string(),
                prefix_len: 8,
                gateway: "On-link".to_string(),
                interface_name: "Loopback Pseudo-Interface 1".to_string(),
                if_index: 1,
                metric: 75,
            }],
        },
    ]
}

/// Compute the LLM Gateway TUN interface & priority routes (assuming `proxy_reachable = true` for sandbox preview).
pub fn compute_route_plan(
    cfg: &TunConfig,
    existing_interfaces: &[NetworkInterfaceInfo],
) -> (NetworkInterfaceInfo, TunRoutePlan) {
    compute_route_plan_with_proxy_status(cfg, existing_interfaces, true)
}

/// Compute the LLM Gateway TUN interface & priority routes so that it strictly wins over `sing-box` TUN
/// via Longest-Prefix-Match (`/2` > `/1` > `/0`) AND lower metric (`1` < `sing_box_metric`),
/// while binding bypassed/anti-loop sockets safely to the next layer using real `if_index` values.
pub fn compute_route_plan_with_proxy_status(
    cfg: &TunConfig,
    existing_interfaces: &[NetworkInterfaceInfo],
    proxy_reachable: bool,
) -> (NetworkInterfaceInfo, TunRoutePlan) {
    compute_route_plan_with_effective_proxy(
        cfg,
        existing_interfaces,
        cfg.sing_box_compat.upstream_proxy_url.as_deref(),
        proxy_reachable,
    )
}

/// Same as `compute_route_plan_with_proxy_status`, allowing an auto-discovered host proxy URL
/// (e.g. Windows System Proxy `http://127.0.0.1:10808`) to override the default configured URL.
pub fn compute_route_plan_with_effective_proxy(
    cfg: &TunConfig,
    existing_interfaces: &[NetworkInterfaceInfo],
    effective_proxy_url: Option<&str>,
    proxy_reachable: bool,
) -> (NetworkInterfaceInfo, TunRoutePlan) {
    // Detect any upstream VPN / TUN interface generically from OS interface kind (never assuming
    // a specific vendor name like `sing-tun` exists). Pick the lowest-metric upstream TUN if multiple.
    let upstream_tun_if = if cfg.sing_box_compat.detect_sing_box_tun {
        existing_interfaces
            .iter()
            .filter(|iface| iface.kind == InterfaceKind::UpstreamTun)
            .min_by_key(|iface| {
                let best_route_metric = iface
                    .routes
                    .iter()
                    .filter(|r| r.prefix_len <= 1)
                    .map(|r| r.metric)
                    .min()
                    .unwrap_or(iface.metric);
                (best_route_metric, iface.metric)
            })
    } else {
        None
    };

    // Detect physical default NIC: prefer PhysicalNic entries that actually have a 0.0.0.0/0 default route,
    // then lowest metric.
    let physical_if = cfg
        .sing_box_compat
        .physical_interface_override
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .and_then(|override_name| {
            existing_interfaces
                .iter()
                .find(|i| i.name.eq_ignore_ascii_case(override_name))
        })
        .or_else(|| {
            existing_interfaces
                .iter()
                .filter(|i| i.kind == InterfaceKind::PhysicalNic)
                .min_by_key(|i| {
                    let has_default = i
                        .routes
                        .iter()
                        .any(|r| r.destination_cidr == "0.0.0.0/0");
                    (if has_default { 0u8 } else { 1u8 }, i.metric)
                })
        });

    // Next-hop resolution for non-captured (DIRECT_NEXT_HOP) traffic
    let next_hop_for_direct = resolve_direct_next_hop(
        cfg,
        upstream_tun_if,
        physical_if,
        effective_proxy_url,
        proxy_reachable,
    );

    // NEVER rewrite `split_prefix_override` into `0.0.0.0/0` (`metric_only`)!
    // Installing `/2` split routes avoids interfering with third-party VPN `0.0.0.0/0` default-interface
    // monitors (e.g. NotifyRouteChange2) and eliminates ANY need to mutate foreign VPN adapter metrics
    // or IPv4 Forwarding settings.
    let effective_metric = match upstream_tun_if {
        Some(ut) => cfg.interface_metric.min(ut.metric.saturating_sub(1).max(1)).max(1),
        None => cfg.interface_metric.max(1),
    };

    let llm_if_index = 99u32;
    let tun_gw = derive_peer_ipv4(&cfg.tun_ipv4);

    let installed_routes: Vec<VirtualRouteEntry> = match cfg.route_strategy.as_str() {
        "metric_only" => vec![VirtualRouteEntry {
            destination_cidr: "0.0.0.0/0".to_string(),
            prefix_len: 0,
            gateway: tun_gw.clone(),
            interface_name: cfg.interface_name.clone(),
            if_index: llm_if_index,
            metric: effective_metric,
        }],
        "targeted_cidrs" => vec![
            // Common LLM API provider IP ranges (can be customized in rules)
            ("104.18.0.0/16", 16u8),
            ("160.79.104.0/23", 23u8),
            ("142.250.0.0/15", 15u8),
            ("172.217.0.0/16", 16u8),
        ]
        .into_iter()
        .map(|(cidr, plen)| VirtualRouteEntry {
            destination_cidr: cidr.to_string(),
            prefix_len: plen,
            gateway: tun_gw.clone(),
            interface_name: cfg.interface_name.clone(),
            if_index: llm_if_index,
            metric: effective_metric,
        })
        .collect(),
        _ => {
            // "split_prefix_override" (default): /2 routes beat /1 and /0 routes via LPM
            // without injecting any 0.0.0.0/0 default route or mutating upstream VPN adapters!
            vec!["0.0.0.0/2", "64.0.0.0/2", "128.0.0.0/2", "192.0.0.0/2"]
                .into_iter()
                .map(|cidr| VirtualRouteEntry {
                    destination_cidr: cidr.to_string(),
                    prefix_len: 2,
                    gateway: tun_gw.clone(),
                    interface_name: cfg.interface_name.clone(),
                    if_index: llm_if_index,
                    metric: effective_metric,
                })
                .collect()
        }
    };

    let llm_iface = NetworkInterfaceInfo {
        name: cfg.interface_name.clone(),
        if_index: llm_if_index,
        kind: InterfaceKind::LlmGatewayTun,
        ipv4: cfg.tun_ipv4.clone(),
        prefix_len: cfg.tun_prefix_len,
        metric: effective_metric,
        routes: installed_routes.clone(),
    };

    // Simulate OS routing table lookup for a public LLM endpoint IP (e.g. 104.18.32.47)
    let mut combined: Vec<NetworkInterfaceInfo> = existing_interfaces.to_vec();
    combined.push(llm_iface.clone());
    let sample_public_ip = Ipv4Addr::new(104, 18, 32, 47);
    let winning = resolve_winning_route(sample_public_ip, &combined);
    let priority_verified = winning
        .as_ref()
        .map(|r| r.interface_name == cfg.interface_name)
        .unwrap_or(false);

    let priority_verification_note = match (&winning, upstream_tun_if) {
        (Some(w), Some(ut)) if w.interface_name == cfg.interface_name => format!(
            "已验证：{} (/{}, metric={}) 优先于上游 TUN {} (metric={}) 捕获公网流量（零侵入，不修改上游网卡配置）",
            w.interface_name, w.prefix_len, w.metric, ut.name, ut.metric
        ),
        (Some(w), None) if w.interface_name == cfg.interface_name => format!(
            "已验证：{} (/{}, metric={}) 为最高优先级捕获网卡（未检测到上游 VPN TUN，已自动使用物理网卡/本地代理作为下一跳）",
            w.interface_name, w.prefix_len, w.metric
        ),
        (Some(w), _) => format!(
            "警告：当前策略下 {} 优先于 {}，建议切换为 split_prefix_override",
            w.interface_name, cfg.interface_name
        ),
        (None, _) => "未匹配到有效路由".to_string(),
    };

    // Next-hop resolution for Anti-Loop (VPN/proxy daemon / self-PID) traffic: ALWAYS physical NIC
    let next_hop_for_anti_loop = match physical_if {
        Some(phys) => ResolvedNextHop {
            kind: "physical_nic".to_string(),
            target: format!("{} (if_index={}, ip={})", phys.name, phys.if_index, phys.ipv4),
            interface_name: Some(phys.name.clone()),
            if_index: Some(phys.if_index),
            source_ipv4: Some(phys.ipv4.clone()),
            fallback_if_index: Some(phys.if_index),
            fallback_source_ipv4: Some(phys.ipv4.clone()),
            reason: "防回环强制绑定物理网卡源 IP 与 IP_UNICAST_IF，避免 VPN 守护进程或网关自身流量再次进入 TUN".to_string(),
        },
        None => ResolvedNextHop {
            kind: "physical_nic".to_string(),
            target: "default-physical-nic".to_string(),
            interface_name: None,
            if_index: None,
            source_ipv4: None,
            fallback_if_index: None,
            fallback_source_ipv4: None,
            reason: "防回环强制直出物理网卡".to_string(),
        },
    };

    let phys_name_for_snippet = physical_if
        .map(|p| p.name.as_str())
        .unwrap_or("Ethernet0");
    let sing_box_recommended_snippet = format!(
        r#"{{
  "inbounds": [
    {{
      "type": "mixed",
      "tag": "mixed-in",
      "listen": "127.0.0.1",
      "listen_port": 7890
    }},
    {{
      "type": "tun",
      "tag": "tun-in",
      "interface_name": "sing-tun",
      "address": ["172.19.0.1/30"],
      "auto_route": true,
      "strict_route": false
    }}
  ],
  "route": {{
    "auto_detect_interface": false,
    "default_interface": "{phys_name_for_snippet}",
    "rules": [
      {{ "process_name": ["llm-gateway.exe", "llm-gateway"], "outbound": "direct" }}
    ]
  }}
}}"#
    );

    let windows_apply_commands_preview: Vec<String> = installed_routes
        .iter()
        .map(|r| {
            format!(
                "netsh interface ipv4 add route {} \"{}\" {} metric={} store=active",
                r.destination_cidr, cfg.interface_name, r.gateway, r.metric
            )
        })
        .collect();

    let windows_rollback_commands_preview: Vec<String> = installed_routes
        .iter()
        .map(|r| {
            format!(
                "netsh interface ipv4 delete route {} \"{}\"",
                r.destination_cidr, cfg.interface_name
            )
        })
        .collect();

    let plan = TunRoutePlan {
        llm_tun_name: cfg.interface_name.clone(),
        llm_tun_ip: format!("{}/{}", cfg.tun_ipv4, cfg.tun_prefix_len),
        llm_tun_metric: effective_metric,
        route_strategy: cfg.route_strategy.clone(),
        installed_routes,
        sing_box_detected: upstream_tun_if.is_some(),
        sing_box_interface: upstream_tun_if.map(|s| s.name.clone()),
        sing_box_if_index: upstream_tun_if.map(|s| s.if_index),
        sing_box_metric: upstream_tun_if.map(|s| s.metric),
        physical_interface: physical_if.map(|p| p.name.clone()),
        physical_if_index: physical_if.map(|p| p.if_index),
        priority_verified,
        priority_verification_note,
        next_hop_for_direct,
        next_hop_for_anti_loop,
        sing_box_recommended_snippet,
        windows_apply_commands_preview,
        windows_rollback_commands_preview,
    };

    (llm_iface, plan)
}

fn resolve_direct_next_hop(
    cfg: &TunConfig,
    upstream_tun_if: Option<&NetworkInterfaceInfo>,
    physical_if: Option<&NetworkInterfaceInfo>,
    effective_proxy_url: Option<&str>,
    proxy_reachable: bool,
) -> ResolvedNextHop {
    let mode = cfg.sing_box_compat.next_hop_mode.as_str();
    let proxy_url = effective_proxy_url
        .map(str::trim)
        .filter(|s| !s.is_empty());

    // Real outbound fallback interface index & source IPv4 (NEVER Loopback Some(1)!)
    let real_if = upstream_tun_if
        .map(|s| s.if_index)
        .or_else(|| physical_if.map(|p| p.if_index));
    let real_src_ip = upstream_tun_if
        .map(|s| s.ipv4.clone())
        .or_else(|| physical_if.map(|p| p.ipv4.clone()));

    // Priority 1: Explicit proxy_chain or auto mode whenever an active local proxy inbound is reachable
    if proxy_reachable && proxy_url.is_some() && (mode == "proxy_chain" || mode == "auto") {
        if let Some(url) = proxy_url {
            return ResolvedNextHop {
                kind: "proxy_chain".to_string(),
                target: url.to_string(),
                interface_name: Some("Loopback".to_string()),
                if_index: real_if,
                source_ipv4: real_src_ip.clone(),
                fallback_if_index: real_if,
                fallback_source_ipv4: real_src_ip,
                reason: "通过 127.0.0.1 回环链入本地 proxy/mixed 入站（自动兼容 System Proxy 模式与上游 VPN TUN），彻底规避 L3 TUN 回环".to_string(),
            };
        }
    }

    // Priority 2: Bind directly to any active OS upstream VPN / TUN interface (vendor-agnostic)
    if (mode == "interface_bind" || mode == "auto" || (mode == "proxy_chain" && !proxy_reachable))
        && upstream_tun_if.is_some()
    {
        let ut = upstream_tun_if.unwrap();
        return ResolvedNextHop {
            kind: "upstream_tun".to_string(),
            target: format!("{} (if_index={}, ip={})", ut.name, ut.if_index, ut.ipv4),
            interface_name: Some(ut.name.clone()),
            if_index: Some(ut.if_index),
            source_ipv4: Some(ut.ipv4.clone()),
            fallback_if_index: Some(ut.if_index),
            fallback_source_ipv4: Some(ut.ipv4.clone()),
            reason: if !proxy_reachable && proxy_url.is_some() {
                format!(
                    "未检测到可用本地 HTTP/SOCKS 代理入口，自动绑定源 IP {} + IP_UNICAST_IF 到下一层默认 VPN TUN {} (if_index={}) 转发",
                    ut.ipv4, ut.name, ut.if_index
                )
            } else {
                format!(
                    "通过源 IP {} + IP_UNICAST_IF 直接绑定下一层 VPN TUN {} 转发（不修改上游网卡配置）",
                    ut.ipv4, ut.name
                )
            },
        };
    }

    // Priority 3: Physical NIC (works cleanly with zero VPN TUN adapters present)
    if let Some(phys) = physical_if {
        return ResolvedNextHop {
            kind: "physical_nic".to_string(),
            target: format!("{} (if_index={}, ip={})", phys.name, phys.if_index, phys.ipv4),
            interface_name: Some(phys.name.clone()),
            if_index: Some(phys.if_index),
            source_ipv4: Some(phys.ipv4.clone()),
            fallback_if_index: Some(phys.if_index),
            fallback_source_ipv4: Some(phys.ipv4.clone()),
            reason: "直接绑定物理网卡源 IP 与 IP_UNICAST_IF 转发，不依赖任何上游 TUN 虚拟网卡".to_string(),
        };
    }

    ResolvedNextHop {
        kind: "physical_nic".to_string(),
        target: "default-os-gateway".to_string(),
        interface_name: None,
        if_index: None,
        source_ipv4: None,
        fallback_if_index: None,
        fallback_source_ipv4: None,
        reason: "默认物理出口".to_string(),
    }
}

/// Simulate OS Longest-Prefix-Match (LPM) followed by Lowest Metric routing table lookup.
pub fn resolve_winning_route(
    dst_ip: Ipv4Addr,
    interfaces: &[NetworkInterfaceInfo],
) -> Option<VirtualRouteEntry> {
    let mut best: Option<VirtualRouteEntry> = None;
    for iface in interfaces {
        for route in &iface.routes {
            if !ipv4_matches_cidr(dst_ip, &route.destination_cidr) {
                continue;
            }
            let is_better = match &best {
                None => true,
                Some(curr) => {
                    route.prefix_len > curr.prefix_len
                        || (route.prefix_len == curr.prefix_len && route.metric < curr.metric)
                }
            };
            if is_better {
                best = Some(route.clone());
            }
        }
    }
    best
}

fn derive_peer_ipv4(tun_ip: &str) -> String {
    if let Ok(ip) = tun_ip.trim().parse::<Ipv4Addr>() {
        let [a, b, c, d] = ip.octets();
        let peer_d = if d < 254 { d + 1 } else { d.saturating_sub(1) };
        return Ipv4Addr::new(a, b, c, peer_d).to_string();
    }
    "172.29.0.2".to_string()
}
