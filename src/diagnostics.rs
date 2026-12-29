use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

use axum::http::HeaderMap;
use chrono::Utc;
use rusqlite::params;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, AsyncBufReadExt};
use tokio::net::TcpStream;
use url::Url;
use uuid::Uuid;

use crate::attribution::resolve_attribution;
use crate::db::queries;
use crate::error::GatewayError;
use crate::routing::resolve_upstream;
use crate::tun::policy::{evaluate_tun_policy, TunFlowContext};
use crate::tun::win_host::resolve_process_by_local_port;
use crate::AppState;

/// Round a floating-point millisecond duration to 2 decimal places.
pub fn round2(ms: f64) -> f64 {
    (ms * 100.0).round() / 100.0
}

fn default_true() -> bool {
    true
}

/// Single timed stage inside a DevTools-style waterfall.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TimingStage {
    pub id: String,
    pub label: String,
    /// One of: "local" | "tun" | "mitm" | "dns" | "proxy" | "connect" | "tls" | "ttfb" | "download"
    pub category: String,
    pub start_ms: f64,
    pub duration_ms: f64,
    /// One of: "ok" | "warn" | "error" | "skipped"
    pub status: String,
    pub detail: String,
}

/// Actionable diagnosis finding produced from stage timings.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LatencyFinding {
    /// One of: "ok" | "info" | "warn" | "bottleneck"
    pub severity: String,
    pub stage_id: String,
    pub title: String,
    pub detail: String,
}

/// Input payload for `POST /api/diagnostics/latency-probe`.
#[derive(Debug, Clone, Deserialize)]
pub struct LatencyProbeRequest {
    pub target_url: Option<String>,
    pub route_id: Option<String>,
    pub model: Option<String>,
    pub agent_id: Option<String>,
    pub process_name: Option<String>,
    pub method: Option<String>,
    #[serde(default = "default_true")]
    pub include_tun_stages: bool,
    /// "auto" | "direct" | "proxy_chain" | "both"
    pub transport_mode: Option<String>,
    pub iterations: Option<u32>,
    pub timeout_ms: Option<u64>,
}

/// Timing breakdown for a single probe iteration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LatencyProbeIteration {
    pub iteration: u32,
    pub transport_used: String,
    pub resolved_ip: Option<String>,
    pub http_status: Option<u16>,
    pub bytes_received: usize,
    pub local_overhead_ms: f64,
    pub network_overhead_ms: f64,
    pub ttfb_ms: Option<f64>,
    pub total_ms: f64,
    pub local_share_pct: f64,
    pub ok: bool,
    pub error: Option<String>,
    pub stages: Vec<TimingStage>,
}

/// Aggregate statistics across iterations.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LatencyProbeStats {
    pub iterations: u32,
    pub success_count: u32,
    pub min_ms: f64,
    pub avg_ms: f64,
    pub p95_ms: f64,
    pub max_ms: f64,
    pub jitter_ms: f64,
    pub avg_local_ms: f64,
    pub avg_network_ms: f64,
}

/// Complete report returned by `POST /api/diagnostics/latency-probe`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LatencyProbeReport {
    pub id: String,
    pub created_at: String,
    pub target_url: String,
    pub host: String,
    pub port: u16,
    pub scheme: String,
    pub method: String,
    pub model: String,
    pub agent_id: String,
    pub process_name: String,
    pub transport_mode: String,
    pub matched_route: Option<String>,
    pub tun_state: String,
    pub tun_decision: Option<String>,
    pub next_hop_summary: String,
    pub stats: LatencyProbeStats,
    pub primary_run: LatencyProbeIteration,
    pub runs: Vec<LatencyProbeIteration>,
    pub comparison: Option<Box<LatencyProbeReport>>,
    pub findings: Vec<LatencyFinding>,
}

/// Recent persisted request enriched with stage waterfall data.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecentRequestTimingItem {
    pub id: String,
    pub request_id: String,
    pub created_at: String,
    pub http_method: String,
    pub endpoint: String,
    pub provider: String,
    pub model: Option<String>,
    pub agent_id: String,
    pub resolution_source: String,
    pub status_code: i64,
    pub status: String,
    pub latency_ms: i64,
    pub ttft_ms: Option<i64>,
    pub pipeline: String,
    pub synthesized: bool,
    pub local_overhead_ms: f64,
    pub network_overhead_ms: f64,
    pub total_ms: f64,
    pub stages: Vec<TimingStage>,
}

fn is_loopback_host(host: &str) -> bool {
    let h = host.trim().to_ascii_lowercase();
    if h == "localhost" || h == "::1" || h == "[::1]" {
        return true;
    }
    if let Ok(ip) = h.parse::<IpAddr>() {
        return ip.is_loopback();
    }
    false
}

/// Run an on-demand stage-by-stage latency probe across local gateway & network layers.
pub async fn run_latency_probe(
    state: &AppState,
    req: &LatencyProbeRequest,
) -> Result<LatencyProbeReport, GatewayError> {
    let model = req
        .model
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("gpt-4o")
        .to_string();
    let agent_id = req
        .agent_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("latency-probe")
        .to_string();
    let process_name = req
        .process_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("antigravity.exe")
        .to_string();
    let method = match req
        .method
        .as_deref()
        .map(|s| s.trim().to_ascii_uppercase())
        .as_deref()
    {
        Some("GET") => "GET".to_string(),
        Some("OPTIONS") => "OPTIONS".to_string(),
        _ => "HEAD".to_string(),
    };
    let transport_mode = match req
        .transport_mode
        .as_deref()
        .map(|s| s.trim().to_ascii_lowercase())
        .as_deref()
    {
        Some("direct") => "direct".to_string(),
        Some("proxy_chain") => "proxy_chain".to_string(),
        Some("both") => "both".to_string(),
        _ => "auto".to_string(),
    };
    let iterations = req.iterations.unwrap_or(1).clamp(1, 5);
    let timeout_ms = req.timeout_ms.unwrap_or(6000).clamp(1000, 15000);

    // Pre-load settings & routes to resolve target URL if not explicitly provided
    let (settings, routes, tun_cfg) = state
        .db
        .run(|conn| {
            let s = queries::get_settings(conn)?;
            let r = queries::list_provider_routes_internal(conn)?;
            let tc = queries::get_tun_config(conn)?;
            Ok((s, r, tc))
        })
        .await?;

    let mut matched_route_name: Option<String> = None;
    let raw_target_url = if let Some(u) = req
        .target_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if let Some(rid) = req.route_id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            if let Some(found) = routes.iter().find(|r| r.route.id == rid || r.route.name == rid) {
                matched_route_name = Some(found.route.name.clone());
            }
        }
        u.to_string()
    } else if let Some(rid) = req.route_id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        let found = routes
            .iter()
            .find(|r| r.route.id == rid || r.route.name == rid)
            .ok_or_else(|| GatewayError::NotFound(format!("Provider route '{rid}' not found")))?;
        matched_route_name = Some(found.route.name.clone());
        found.route.upstream_base_url.clone()
    } else if let Some(found) = routes
        .iter()
        .find(|r| r.route.enabled && crate::routing::pattern_matches(&r.route.model_pattern, &model))
    {
        matched_route_name = Some(found.route.name.clone());
        found.route.upstream_base_url.clone()
    } else {
        settings.default_upstream_base_url.clone()
    };

    let parsed_url = Url::parse(&raw_target_url)
        .map_err(|e| GatewayError::BadRequest(format!("Invalid target_url '{raw_target_url}': {e}")))?;
    let scheme = parsed_url.scheme().to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return Err(GatewayError::BadRequest(format!(
            "Unsupported scheme '{scheme}' (expected http or https)"
        )));
    }
    let host = parsed_url
        .host_str()
        .ok_or_else(|| GatewayError::BadRequest("target_url is missing host".to_string()))?
        .to_string();
    let port = parsed_url
        .port_or_known_default()
        .ok_or_else(|| GatewayError::BadRequest("target_url is missing port".to_string()))?;
    let path_and_query = if let Some(q) = parsed_url.query() {
        format!("{}?{q}", parsed_url.path())
    } else {
        parsed_url.path().to_string()
    };
    let path_and_query = if path_and_query.is_empty() {
        "/".to_string()
    } else {
        path_and_query
    };

    // Query current TUN status for next-hop metadata
    let tun_status = state.tun.status(&tun_cfg).ok();
    let tun_state_str = tun_status
        .as_ref()
        .map(|s| format!("{:?}", s.state).to_ascii_lowercase())
        .unwrap_or_else(|| "unknown".to_string());
    let proxy_url_opt = tun_status.as_ref().and_then(|s| {
        if s.route_plan.next_hop_for_direct.kind == "proxy_chain" {
            Some(s.route_plan.next_hop_for_direct.target.clone())
        } else {
            s.config.sing_box_compat.upstream_proxy_url.clone()
        }
    });
    let next_hop_kind = tun_status
        .as_ref()
        .map(|s| s.route_plan.next_hop_for_direct.kind.clone())
        .unwrap_or_else(|| "direct".to_string());
    let next_hop_summary = tun_status
        .as_ref()
        .map(|s| {
            format!(
                "{} -> {}",
                s.route_plan.next_hop_for_direct.kind, s.route_plan.next_hop_for_direct.target
            )
        })
        .unwrap_or_else(|| "direct".to_string());

    if transport_mode == "both" {
        let ctx = ProbeExecCtx {
            state,
            target_url: &raw_target_url,
            scheme: &scheme,
            host: &host,
            port,
            path_and_query: &path_and_query,
            method: &method,
            model: &model,
            agent_id: &agent_id,
            process_name: &process_name,
            include_tun_stages: req.include_tun_stages,
            iterations,
            timeout_ms,
            matched_route_name: matched_route_name.clone(),
            tun_state_str: tun_state_str.clone(),
            next_hop_kind: &next_hop_kind,
            proxy_url_opt: proxy_url_opt.as_deref(),
            next_hop_summary: next_hop_summary.clone(),
        };
        let mut direct_report = execute_probe_mode(&ctx, "direct").await?;
        let proxy_report = execute_probe_mode(&ctx, "proxy_chain").await?;
        direct_report.transport_mode = "both".to_string();
        let diff = proxy_report.stats.avg_ms - direct_report.stats.avg_ms;
        direct_report.findings.push(LatencyFinding {
            severity: if diff.abs() < 30.0 { "info" } else { "warn" }.to_string(),
            stage_id: "proxy_tunnel".to_string(),
            title: format!(
                "Direct vs Proxy 对比：{}",
                if diff >= 0.0 {
                    format!("Proxy 慢 {:.1} ms", diff)
                } else {
                    format!("Proxy 快 {:.1} ms", -diff)
                }
            ),
            detail: format!(
                "直连平均 {:.2} ms (成功 {}/{})，代理链平均 {:.2} ms (成功 {}/{})。",
                direct_report.stats.avg_ms,
                direct_report.stats.success_count,
                direct_report.stats.iterations,
                proxy_report.stats.avg_ms,
                proxy_report.stats.success_count,
                proxy_report.stats.iterations,
            ),
        });
        direct_report.comparison = Some(Box::new(proxy_report));
        return Ok(direct_report);
    }

    let ctx = ProbeExecCtx {
        state,
        target_url: &raw_target_url,
        scheme: &scheme,
        host: &host,
        port,
        path_and_query: &path_and_query,
        method: &method,
        model: &model,
        agent_id: &agent_id,
        process_name: &process_name,
        include_tun_stages: req.include_tun_stages,
        iterations,
        timeout_ms,
        matched_route_name,
        tun_state_str,
        next_hop_kind: &next_hop_kind,
        proxy_url_opt: proxy_url_opt.as_deref(),
        next_hop_summary,
    };
    execute_probe_mode(&ctx, &transport_mode).await
}

struct ProbeExecCtx<'a> {
    state: &'a AppState,
    target_url: &'a str,
    scheme: &'a str,
    host: &'a str,
    port: u16,
    path_and_query: &'a str,
    method: &'a str,
    model: &'a str,
    agent_id: &'a str,
    process_name: &'a str,
    include_tun_stages: bool,
    iterations: u32,
    timeout_ms: u64,
    matched_route_name: Option<String>,
    tun_state_str: String,
    next_hop_kind: &'a str,
    proxy_url_opt: Option<&'a str>,
    next_hop_summary: String,
}

async fn execute_probe_mode(
    ctx: &ProbeExecCtx<'_>,
    mode: &str,
) -> Result<LatencyProbeReport, GatewayError> {
    let mut runs = Vec::with_capacity(ctx.iterations as usize);
    let mut last_tun_decision: Option<String> = None;

    for iter in 1..=ctx.iterations {
        let (run, tun_dec) = execute_single_iteration(ctx, mode, iter).await;
        if tun_dec.is_some() {
            last_tun_decision = tun_dec;
        }
        runs.push(run);
    }

    let stats = compute_stats(&runs);
    let primary_run = runs[0].clone();
    let findings = analyze_findings(&primary_run, &stats, ctx.scheme);

    Ok(LatencyProbeReport {
        id: format!("probe-{}", &Uuid::new_v4().to_string()[..12]),
        created_at: Utc::now().to_rfc3339(),
        target_url: ctx.target_url.to_string(),
        host: ctx.host.to_string(),
        port: ctx.port,
        scheme: ctx.scheme.to_string(),
        method: ctx.method.to_string(),
        model: ctx.model.to_string(),
        agent_id: ctx.agent_id.to_string(),
        process_name: ctx.process_name.to_string(),
        transport_mode: mode.to_string(),
        matched_route: ctx.matched_route_name.clone(),
        tun_state: ctx.tun_state_str.clone(),
        tun_decision: last_tun_decision,
        next_hop_summary: ctx.next_hop_summary.clone(),
        stats,
        primary_run,
        runs,
        comparison: None,
        findings,
    })
}

async fn execute_single_iteration(
    ctx: &ProbeExecCtx<'_>,
    mode: &str,
    iteration: u32,
) -> (LatencyProbeIteration, Option<String>) {
    let mut stages: Vec<TimingStage> = Vec::with_capacity(10);
    let mut cursor_ms = 0.0_f64;
    let timeout_dur = Duration::from_millis(ctx.timeout_ms);
    let mut push_stage = |id: &str, label: &str, category: &str, dur_ms: f64, status: &str, detail: String| {
        let d = round2(dur_ms.max(0.0));
        stages.push(TimingStage {
            id: id.to_string(),
            label: label.to_string(),
            category: category.to_string(),
            start_ms: round2(cursor_ms),
            duration_ms: d,
            status: status.to_string(),
            detail,
        });
        cursor_ms += d;
    };

    // 1. SQLite config load
    let t0 = Instant::now();
    let db_res = ctx
        .state
        .db
        .run(|conn| {
            let s = queries::get_settings(conn)?;
            let r = queries::list_provider_routes_internal(conn)?;
            let p = queries::list_model_pricing(conn, None, None)?;
            let tc = queries::get_tun_config(conn)?;
            let tr = queries::list_tun_routing_rules(conn)?;
            Ok((s, r, p, tc, tr))
        })
        .await;
    let db_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let (settings, routes, _model_pricing, tun_cfg, tun_rules) = match db_res {
        Ok(v) => {
            push_stage(
                "sqlite_config_load",
                "SQLite 配置与规则加载",
                "local",
                db_ms,
                if db_ms > 15.0 { "warn" } else { "ok" },
                format!(
                    "routes={}, pricing={}, tun_rules={}",
                    v.1.len(),
                    v.2.len(),
                    v.4.len()
                ),
            );
            v
        }
        Err(e) => {
            push_stage(
                "sqlite_config_load",
                "SQLite 配置与规则加载",
                "local",
                db_ms,
                "error",
                format!("DB 错误: {e}"),
            );
            return (
                finalize_iteration(iteration, "error", None, None, 0, None, false, Some(e.to_string()), stages),
                None,
            );
        }
    };

    // 2. Attribution, route matching & mounted skills lookup
    let t1 = Instant::now();
    let empty_headers = HeaderMap::new();
    let attr = resolve_attribution(
        &empty_headers,
        Some(ctx.agent_id),
        None,
        None,
        None,
        Some("127.0.0.1"),
        Some("llm-gateway-latency-probe/1.0"),
        "probe-fp",
        Some(ctx.model),
        None,
        None,
        false,
        ctx.path_and_query,
        ctx.method,
        None,
        None,
        false,
    );
    let route_res = resolve_upstream(
        None,
        None,
        Some(ctx.model),
        &routes,
        &settings,
        None,
    );
    let agent_clone = attr.agent_id.clone();
    let skill_count = ctx
        .state
        .db
        .run(move |conn| queries::list_mounted_skills_for_agent(conn, &agent_clone))
        .await
        .map(|s| s.len())
        .unwrap_or(0);
    let route_ms = t1.elapsed().as_secs_f64() * 1000.0;
    let route_detail = match &route_res {
        Ok(tgt) => format!(
            "route={}, skills={}, agent={}",
            tgt.provider_name, skill_count, attr.agent_id
        ),
        Err(_) => format!(
            "strict 模式未附带密钥 (正常), matched={:?}, skills={}",
            ctx.matched_route_name, skill_count
        ),
    };
    push_stage(
        "route_attr_skills",
        "归因解析 / 路由匹配 / Skill 查询",
        "local",
        route_ms,
        if route_ms > 15.0 { "warn" } else { "ok" },
        route_detail,
    );

    // 3. Optional TUN process table lookup, policy evaluation & MITM leaf cert mint/cache
    let mut tun_decision_summary: Option<String> = None;
    let mut resolved_ip: Option<String> = None;

    if ctx.include_tun_stages {
        let t_tun = Instant::now();
        let proc_info = resolve_process_by_local_port(ctx.state.env_config.port, "tcp");
        let dst_ip_for_policy = ctx
            .host
            .parse::<Ipv4Addr>()
            .unwrap_or_else(|_| Ipv4Addr::new(142, 250, 190, 10));
        let flow = TunFlowContext {
            pid: proc_info.as_ref().map(|(p, _, _)| *p),
            process_name: ctx.process_name.to_string(),
            exe_path: proc_info.as_ref().map(|(_, _, e)| e.clone()),
            protocol: "tcp".to_string(),
            src_ip: Ipv4Addr::new(127, 0, 0, 1),
            src_port: 54321,
            dst_ip: dst_ip_for_policy,
            dst_port: ctx.port,
            domain: Some(ctx.host.to_string()),
            via_base_url: false,
        };
        let decision = evaluate_tun_policy(
            &flow,
            &tun_rules,
            &tun_cfg,
            ctx.state.tun.self_pid,
            &ctx.state.tun.outbound_tracker,
            &ctx.state.tun.mitm,
            ctx.state.env_config.port,
        );
        let tun_ms = t_tun.elapsed().as_secs_f64() * 1000.0;
        let dec_str = format!(
            "{:?} (rule={})",
            decision.action,
            decision.matched_rule_name.as_deref().unwrap_or("default")
        );
        tun_decision_summary = Some(dec_str.clone());
        push_stage(
            "tun_proc_policy",
            "TUN 进程反查与路由策略判定",
            "tun",
            tun_ms,
            if tun_ms > 20.0 { "warn" } else { "ok" },
            format!(
                "{dec_str}, tcp_table_hit={}",
                proc_info.is_some()
            ),
        );

        let t_mitm = Instant::now();
        let before_count = ctx.state.tun.mitm.cached_leaf_count();
        let cert_res = ctx.state.tun.mitm.get_or_mint_tls_acceptor(ctx.host);
        let after_count = ctx.state.tun.mitm.cached_leaf_count();
        let mitm_ms = t_mitm.elapsed().as_secs_f64() * 1000.0;
        match cert_res {
            Ok(_) => {
                let hit_label = if after_count > before_count {
                    "freshly minted leaf cert"
                } else {
                    "cached hit"
                };
                push_stage(
                    "mitm_cert_mint",
                    "MITM 叶子证书签发/缓存命中",
                    "mitm",
                    mitm_ms,
                    if mitm_ms > 10.0 { "warn" } else { "ok" },
                    format!("{hit_label} (sni={}, cache={after_count})", ctx.host),
                );
            }
            Err(e) => {
                push_stage(
                    "mitm_cert_mint",
                    "MITM 叶子证书签发/缓存命中",
                    "mitm",
                    mitm_ms,
                    "warn",
                    format!("证书签发异常: {e}"),
                );
            }
        }
    }

    // 4. DNS lookup
    let target_sockaddr: Option<SocketAddr>;
    if let Ok(ip) = ctx.host.parse::<IpAddr>() {
        resolved_ip = Some(ip.to_string());
        target_sockaddr = Some(SocketAddr::new(ip, ctx.port));
        push_stage(
            "dns_lookup",
            "DNS 解析 (Host Lookup)",
            "dns",
            0.0,
            "skipped",
            format!("IP 字面量无需 DNS ({ip})"),
        );
    } else {
        let t_dns = Instant::now();
        let lookup_res = tokio::time::timeout(
            timeout_dur,
            tokio::net::lookup_host((ctx.host, ctx.port)),
        )
        .await;
        let dns_ms = t_dns.elapsed().as_secs_f64() * 1000.0;
        match lookup_res {
            Ok(Ok(addrs_iter)) => {
                let addrs: Vec<SocketAddr> = addrs_iter.collect();
                let picked = addrs
                    .iter()
                    .find(|a| a.is_ipv4())
                    .copied()
                    .or_else(|| addrs.first().copied());
                if let Some(addr) = picked {
                    resolved_ip = Some(addr.ip().to_string());
                    target_sockaddr = Some(addr);
                    push_stage(
                        "dns_lookup",
                        "DNS 解析 (Host Lookup)",
                        "dns",
                        dns_ms,
                        if dns_ms > 80.0 { "warn" } else { "ok" },
                        format!("{} -> {} ({} records)", ctx.host, addr.ip(), addrs.len()),
                    );
                } else {
                    push_stage(
                        "dns_lookup",
                        "DNS 解析 (Host Lookup)",
                        "dns",
                        dns_ms,
                        "error",
                        format!("DNS 返回空地址列表 ({})", ctx.host),
                    );
                    return (
                        finalize_iteration(
                            iteration,
                            mode,
                            resolved_ip,
                            None,
                            0,
                            None,
                            false,
                            Some("DNS returned no addresses".to_string()),
                            stages,
                        ),
                        tun_decision_summary,
                    );
                }
            }
            Ok(Err(e)) => {
                push_stage(
                    "dns_lookup",
                    "DNS 解析 (Host Lookup)",
                    "dns",
                    dns_ms,
                    "error",
                    format!("DNS 失败: {e}"),
                );
                return (
                    finalize_iteration(
                        iteration,
                        mode,
                        resolved_ip,
                        None,
                        0,
                        None,
                        false,
                        Some(format!("DNS lookup failed: {e}")),
                        stages,
                    ),
                    tun_decision_summary,
                );
            }
            Err(_) => {
                push_stage(
                    "dns_lookup",
                    "DNS 解析 (Host Lookup)",
                    "dns",
                    dns_ms,
                    "error",
                    format!("DNS 超时 ({} ms)", ctx.timeout_ms),
                );
                return (
                    finalize_iteration(
                        iteration,
                        mode,
                        resolved_ip,
                        None,
                        0,
                        None,
                        false,
                        Some("DNS lookup timed out".to_string()),
                        stages,
                    ),
                    tun_decision_summary,
                );
            }
        }
    }

    // 5. Transport connection (proxy_chain or direct TCP, with auto fallback visibility)
    let want_proxy = mode == "proxy_chain"
        || (mode == "auto"
            && !is_loopback_host(ctx.host)
            && ctx.next_hop_kind == "proxy_chain"
            && ctx.proxy_url_opt.is_some());

    let mut transport_used = "direct".to_string();
    let mut connected_tcp: Option<TcpStream> = None;

    if want_proxy {
        let proxy_url_str = ctx.proxy_url_opt.unwrap_or("http://127.0.0.1:7890");
        match Url::parse(proxy_url_str) {
            Ok(parsed_proxy) if parsed_proxy.host_str().is_some() => {
                let p_host = parsed_proxy.host_str().unwrap().to_string();
                let is_socks5 = parsed_proxy.scheme().eq_ignore_ascii_case("socks5")
                    || parsed_proxy.scheme().eq_ignore_ascii_case("socks5h");
                let p_port = parsed_proxy
                    .port()
                    .unwrap_or(if is_socks5 { 1080 } else { 7890 });

                let t_ptcp = Instant::now();
                let ptcp_res = tokio::time::timeout(
                    Duration::from_millis(2000),
                    TcpStream::connect((p_host.as_str(), p_port)),
                )
                .await;
                let ptcp_ms = t_ptcp.elapsed().as_secs_f64() * 1000.0;

                match ptcp_res {
                    Ok(Ok(mut p_stream)) => {
                        push_stage(
                            "proxy_tcp",
                            "本机代理端口 TCP 连接",
                            "proxy",
                            ptcp_ms,
                            if ptcp_ms > 50.0 { "warn" } else { "ok" },
                            format!("{p_host}:{p_port}"),
                        );
                        let t_tunl = Instant::now();
                        let tunnel_timed = if is_socks5 {
                            tokio::time::timeout(
                                timeout_dur,
                                socks5_connect_host(&mut p_stream, ctx.host, ctx.port, target_sockaddr),
                            )
                            .await
                        } else {
                            tokio::time::timeout(
                                timeout_dur,
                                http_connect_tunnel(&mut p_stream, ctx.host, ctx.port),
                            )
                            .await
                        };
                        let tunl_ms = t_tunl.elapsed().as_secs_f64() * 1000.0;
                        match tunnel_timed {
                            Ok(Ok(())) => {
                                push_stage(
                                    "proxy_tunnel",
                                    if is_socks5 {
                                        "SOCKS5 隧道握手"
                                    } else {
                                        "HTTP CONNECT 代理隧道"
                                    },
                                    "proxy",
                                    tunl_ms,
                                    if tunl_ms > 250.0 { "warn" } else { "ok" },
                                    format!("{} -> {}:{}", proxy_url_str, ctx.host, ctx.port),
                                );
                                transport_used = "proxy_chain".to_string();
                                connected_tcp = Some(p_stream);
                            }
                            Ok(Err(e)) => {
                                push_stage(
                                    "proxy_tunnel",
                                    "代理隧道握手",
                                    "proxy",
                                    tunl_ms,
                                    if mode == "auto" { "warn" } else { "error" },
                                    format!("隧道失败: {e}"),
                                );
                                if mode == "proxy_chain" {
                                    return (
                                        finalize_iteration(
                                            iteration,
                                            "proxy_chain",
                                            resolved_ip,
                                            None,
                                            0,
                                            None,
                                            false,
                                            Some(format!("Proxy tunnel failed: {e}")),
                                            stages,
                                        ),
                                        tun_decision_summary,
                                    );
                                }
                            }
                            Err(_) => {
                                push_stage(
                                    "proxy_tunnel",
                                    "代理隧道握手",
                                    "proxy",
                                    tunl_ms,
                                    "error",
                                    "代理隧道超时".to_string(),
                                );
                                if mode == "proxy_chain" {
                                    return (
                                        finalize_iteration(
                                            iteration,
                                            "proxy_chain",
                                            resolved_ip,
                                            None,
                                            0,
                                            None,
                                            false,
                                            Some("Proxy tunnel timed out".to_string()),
                                            stages,
                                        ),
                                        tun_decision_summary,
                                    );
                                }
                            }
                        }
                    }
                    Ok(Err(e)) => {
                        push_stage(
                            "proxy_tcp",
                            "本机代理端口 TCP 连接",
                            "proxy",
                            ptcp_ms,
                            if mode == "auto" { "warn" } else { "error" },
                            format!("{p_host}:{p_port} 不可达: {e}"),
                        );
                        if mode == "proxy_chain" {
                            return (
                                finalize_iteration(
                                    iteration,
                                    "proxy_chain",
                                    resolved_ip,
                                    None,
                                    0,
                                    None,
                                    false,
                                    Some(format!("Proxy unreachable ({p_host}:{p_port}): {e}")),
                                    stages,
                                ),
                                tun_decision_summary,
                            );
                        }
                    }
                    Err(_) => {
                        push_stage(
                            "proxy_tcp",
                            "本机代理端口 TCP 连接",
                            "proxy",
                            ptcp_ms,
                            if mode == "auto" { "warn" } else { "error" },
                            format!("{p_host}:{p_port} 连接超时 (2000ms)"),
                        );
                        if mode == "proxy_chain" {
                            return (
                                finalize_iteration(
                                    iteration,
                                    "proxy_chain",
                                    resolved_ip,
                                    None,
                                    0,
                                    None,
                                    false,
                                    Some(format!("Proxy TCP connect timed out ({p_host}:{p_port})")),
                                    stages,
                                ),
                                tun_decision_summary,
                            );
                        }
                    }
                }
            }
            _ => {
                if mode == "proxy_chain" {
                    push_stage(
                        "proxy_tcp",
                        "本机代理端口 TCP 连接",
                        "proxy",
                        0.0,
                        "error",
                        format!("无效的代理 URL: {proxy_url_str}"),
                    );
                    return (
                        finalize_iteration(
                            iteration,
                            "proxy_chain",
                            resolved_ip,
                            None,
                            0,
                            None,
                            false,
                            Some(format!("Invalid proxy URL: {proxy_url_str}")),
                            stages,
                        ),
                        tun_decision_summary,
                    );
                }
            }
        }
    }

    if connected_tcp.is_none() {
        let addr = match target_sockaddr {
            Some(a) => a,
            None => {
                return (
                    finalize_iteration(
                        iteration,
                        "direct",
                        resolved_ip,
                        None,
                        0,
                        None,
                        false,
                        Some("No resolved socket address".to_string()),
                        stages,
                    ),
                    tun_decision_summary,
                );
            }
        };
        let t_tcp = Instant::now();
        let tcp_res = tokio::time::timeout(timeout_dur, TcpStream::connect(addr)).await;
        let tcp_ms = t_tcp.elapsed().as_secs_f64() * 1000.0;
        match tcp_res {
            Ok(Ok(stream)) => {
                push_stage(
                    "tcp_connect",
                    "TCP 建连 (Direct Connect)",
                    "connect",
                    tcp_ms,
                    if tcp_ms > 250.0 { "warn" } else { "ok" },
                    format!(
                        "{}{}",
                        addr,
                        if want_proxy { " (代理不可达已回退直连)" } else { "" }
                    ),
                );
                transport_used = if want_proxy {
                    "direct_fallback".to_string()
                } else {
                    "direct".to_string()
                };
                connected_tcp = Some(stream);
            }
            Ok(Err(e)) => {
                push_stage(
                    "tcp_connect",
                    "TCP 建连 (Direct Connect)",
                    "connect",
                    tcp_ms,
                    "error",
                    format!("{addr} 建连失败: {e}"),
                );
                return (
                    finalize_iteration(
                        iteration,
                        "direct",
                        resolved_ip,
                        None,
                        0,
                        None,
                        false,
                        Some(format!("TCP connect failed: {e}")),
                        stages,
                    ),
                    tun_decision_summary,
                );
            }
            Err(_) => {
                push_stage(
                    "tcp_connect",
                    "TCP 建连 (Direct Connect)",
                    "connect",
                    tcp_ms,
                    "error",
                    format!("{addr} 建连超时 ({} ms)", ctx.timeout_ms),
                );
                return (
                    finalize_iteration(
                        iteration,
                        "direct",
                        resolved_ip,
                        None,
                        0,
                        None,
                        false,
                        Some("TCP connect timed out".to_string()),
                        stages,
                    ),
                    tun_decision_summary,
                );
            }
        }
    }

    let tcp_stream = connected_tcp.unwrap();

    // 6. TLS handshake + 7. HTTP TTFB + 8. Content download
    enum ProbeStream {
        Plain(TcpStream),
        Tls(tokio_native_tls::TlsStream<TcpStream>),
    }
    impl ProbeStream {
        async fn write_all_bytes(&mut self, buf: &[u8]) -> std::io::Result<()> {
            match self {
                Self::Plain(s) => s.write_all(buf).await,
                Self::Tls(s) => s.write_all(buf).await,
            }
        }
        async fn flush_stream(&mut self) -> std::io::Result<()> {
            match self {
                Self::Plain(s) => s.flush().await,
                Self::Tls(s) => s.flush().await,
            }
        }
        async fn read_bytes(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            match self {
                Self::Plain(s) => s.read(buf).await,
                Self::Tls(s) => s.read(buf).await,
            }
        }
    }

    let mut io_stream = if ctx.scheme == "https" {
        let t_tls = Instant::now();
        let connector = match native_tls::TlsConnector::new() {
            Ok(c) => tokio_native_tls::TlsConnector::from(c),
            Err(e) => {
                let tls_ms = t_tls.elapsed().as_secs_f64() * 1000.0;
                push_stage(
                    "tls_handshake",
                    "TLS 握手 (Handshake)",
                    "tls",
                    tls_ms,
                    "error",
                    format!("TLS 初始化失败: {e}"),
                );
                return (
                    finalize_iteration(
                        iteration,
                        &transport_used,
                        resolved_ip,
                        None,
                        0,
                        None,
                        false,
                        Some(format!("TLS init failed: {e}")),
                        stages,
                    ),
                    tun_decision_summary,
                );
            }
        };
        let tls_res = tokio::time::timeout(timeout_dur, connector.connect(ctx.host, tcp_stream)).await;
        let tls_ms = t_tls.elapsed().as_secs_f64() * 1000.0;
        match tls_res {
            Ok(Ok(tls_stream)) => {
                push_stage(
                    "tls_handshake",
                    "TLS 握手 (Handshake)",
                    "tls",
                    tls_ms,
                    if tls_ms > 300.0 { "warn" } else { "ok" },
                    format!("SNI={}", ctx.host),
                );
                ProbeStream::Tls(tls_stream)
            }
            Ok(Err(e)) => {
                push_stage(
                    "tls_handshake",
                    "TLS 握手 (Handshake)",
                    "tls",
                    tls_ms,
                    "error",
                    format!("TLS 握手失败: {e}"),
                );
                return (
                    finalize_iteration(
                        iteration,
                        &transport_used,
                        resolved_ip,
                        None,
                        0,
                        None,
                        false,
                        Some(format!("TLS handshake failed: {e}")),
                        stages,
                    ),
                    tun_decision_summary,
                );
            }
            Err(_) => {
                push_stage(
                    "tls_handshake",
                    "TLS 握手 (Handshake)",
                    "tls",
                    tls_ms,
                    "error",
                    format!("TLS 握手超时 ({} ms)", ctx.timeout_ms),
                );
                return (
                    finalize_iteration(
                        iteration,
                        &transport_used,
                        resolved_ip,
                        None,
                        0,
                        None,
                        false,
                        Some("TLS handshake timed out".to_string()),
                        stages,
                    ),
                    tun_decision_summary,
                );
            }
        }
    } else {
        push_stage(
            "tls_handshake",
            "TLS 握手 (Handshake)",
            "tls",
            0.0,
            "skipped",
            "明文 HTTP 无需 TLS".to_string(),
        );
        ProbeStream::Plain(tcp_stream)
    };

    let host_header = if (ctx.scheme == "https" && ctx.port == 443)
        || (ctx.scheme == "http" && ctx.port == 80)
    {
        ctx.host.to_string()
    } else {
        format!("{}:{}", ctx.host, ctx.port)
    };
    let req_bytes = format!(
        "{} {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: llm-gateway-latency-probe/1.0\r\nAccept: */*\r\nConnection: close\r\n\r\n",
        ctx.method, ctx.path_and_query, host_header
    );

    let t_ttfb = Instant::now();
    if let Err(e) = io_stream.write_all_bytes(req_bytes.as_bytes()).await {
        let m = t_ttfb.elapsed().as_secs_f64() * 1000.0;
        push_stage("http_ttfb", "等待首字节 (TTFB)", "ttfb", m, "error", format!("写入请求失败: {e}"));
        return (
            finalize_iteration(
                iteration,
                &transport_used,
                resolved_ip,
                None,
                0,
                None,
                false,
                Some(format!("Write request failed: {e}")),
                stages,
            ),
            tun_decision_summary,
        );
    }
    let _ = io_stream.flush_stream().await;

    let mut resp_buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    let mut header_end: Option<usize> = None;
    loop {
        match tokio::time::timeout(timeout_dur, io_stream.read_bytes(&mut chunk)).await {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => {
                resp_buf.extend_from_slice(&chunk[..n]);
                if let Some(pos) = resp_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    header_end = Some(pos);
                    break;
                }
                if resp_buf.len() > 65536 {
                    break;
                }
            }
            Ok(Err(e)) => {
                let m = t_ttfb.elapsed().as_secs_f64() * 1000.0;
                push_stage("http_ttfb", "等待首字节 (TTFB)", "ttfb", m, "error", format!("读取响应失败: {e}"));
                return (
                    finalize_iteration(
                        iteration,
                        &transport_used,
                        resolved_ip,
                        None,
                        0,
                        None,
                        false,
                        Some(format!("Read response failed: {e}")),
                        stages,
                    ),
                    tun_decision_summary,
                );
            }
            Err(_) => {
                let m = t_ttfb.elapsed().as_secs_f64() * 1000.0;
                push_stage(
                    "http_ttfb",
                    "等待首字节 (TTFB)",
                    "ttfb",
                    m,
                    "error",
                    format!("等待响应头超时 ({} ms)", ctx.timeout_ms),
                );
                return (
                    finalize_iteration(
                        iteration,
                        &transport_used,
                        resolved_ip,
                        None,
                        0,
                        None,
                        false,
                        Some("TTFB timed out".to_string()),
                        stages,
                    ),
                    tun_decision_summary,
                );
            }
        }
    }
    let ttfb_ms = t_ttfb.elapsed().as_secs_f64() * 1000.0;
    let status_line = resp_buf
        .split(|&b| b == b'\r' || b == b'\n')
        .next()
        .map(|b| String::from_utf8_lossy(b).to_string())
        .unwrap_or_default();
    let http_status: Option<u16> = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok());

    if http_status.is_none() {
        push_stage(
            "http_ttfb",
            "等待首字节 (TTFB)",
            "ttfb",
            ttfb_ms,
            "error",
            format!("未收到有效 HTTP 响应头 ({status_line})"),
        );
        return (
            finalize_iteration(
                iteration,
                &transport_used,
                resolved_ip,
                None,
                0,
                Some(round2(ttfb_ms)),
                false,
                Some("Invalid HTTP response status line".to_string()),
                stages,
            ),
            tun_decision_summary,
        );
    }

    let status_code = http_status.unwrap();
    push_stage(
        "http_ttfb",
        "等待首字节 (TTFB)",
        "ttfb",
        ttfb_ms,
        if ttfb_ms > 500.0 { "warn" } else { "ok" },
        format!("HTTP {status_code}"),
    );

    // 8. Content download (for non-HEAD requests, capped at 64KB / 2s)
    let mut bytes_received = header_end
        .map(|pos| resp_buf.len().saturating_sub(pos + 4))
        .unwrap_or(0);
    if ctx.method == "HEAD" {
        push_stage(
            "content_download",
            "响应体接收 (Content Download)",
            "download",
            0.0,
            "skipped",
            "HEAD 无响应体".to_string(),
        );
    } else {
        let t_dl = Instant::now();
        let cap = 64 * 1024;
        while bytes_received < cap {
            match tokio::time::timeout(Duration::from_millis(2000), io_stream.read_bytes(&mut chunk)).await {
                Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
                Ok(Ok(n)) => bytes_received += n,
            }
        }
        let dl_ms = t_dl.elapsed().as_secs_f64() * 1000.0;
        push_stage(
            "content_download",
            "响应体接收 (Content Download)",
            "download",
            dl_ms,
            "ok",
            format!("接收 {} bytes (上限 64 KB)", bytes_received),
        );
    }

    (
        finalize_iteration(
            iteration,
            &transport_used,
            resolved_ip,
            http_status,
            bytes_received,
            Some(round2(ttfb_ms)),
            true,
            None,
            stages,
        ),
        tun_decision_summary,
    )
}

async fn http_connect_tunnel<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    host: &str,
    port: u16,
) -> std::io::Result<()> {
    let req = format!(
        "CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\nProxy-Connection: Keep-Alive\r\n\r\n"
    );
    stream.write_all(req.as_bytes()).await?;
    stream.flush().await?;

    let mut reader = BufReader::new(stream);
    let mut status_line = String::new();
    reader.read_line(&mut status_line).await?;
    if !status_line.contains(" 200") {
        return Err(std::io::Error::new(
            std::io::ErrorKind::ConnectionRefused,
            format!("Proxy CONNECT rejected: {}", status_line.trim()),
        ));
    }
    loop {
        let mut line = String::new();
        match reader.read_line(&mut line).await {
            Ok(0) => break,
            Ok(_) if line == "\r\n" || line == "\n" => break,
            Ok(_) => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

async fn socks5_connect_host<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    host: &str,
    port: u16,
    resolved: Option<SocketAddr>,
) -> std::io::Result<()> {
    stream.write_all(&[0x05, 0x01, 0x00]).await?;
    let mut method_resp = [0u8; 2];
    stream.read_exact(&mut method_resp).await?;
    if method_resp[0] != 0x05 || method_resp[1] != 0x00 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "SOCKS5 rejected no-auth greeting",
        ));
    }

    let mut req = Vec::with_capacity(64);
    req.extend_from_slice(&[0x05, 0x01, 0x00]);
    if let Some(SocketAddr::V4(v4)) = resolved {
        req.push(0x01);
        req.extend_from_slice(&v4.ip().octets());
    } else if host.len() <= 255 {
        req.push(0x03);
        req.push(host.len() as u8);
        req.extend_from_slice(host.as_bytes());
    } else {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "SOCKS5 hostname too long",
        ));
    }
    req.extend_from_slice(&port.to_be_bytes());
    stream.write_all(&req).await?;
    stream.flush().await?;

    let mut hdr = [0u8; 4];
    stream.read_exact(&mut hdr).await?;
    if hdr[1] != 0x00 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::ConnectionRefused,
            format!("SOCKS5 CONNECT failed with code {}", hdr[1]),
        ));
    }
    let addr_len = match hdr[3] {
        0x01 => 4 + 2,
        0x04 => 16 + 2,
        0x03 => {
            let mut l = [0u8; 1];
            stream.read_exact(&mut l).await?;
            l[0] as usize + 2
        }
        _ => 0,
    };
    if addr_len > 0 {
        let mut discard = vec![0u8; addr_len];
        stream.read_exact(&mut discard).await?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn finalize_iteration(
    iteration: u32,
    transport_used: &str,
    resolved_ip: Option<String>,
    http_status: Option<u16>,
    bytes_received: usize,
    ttfb_ms: Option<f64>,
    ok: bool,
    error: Option<String>,
    stages: Vec<TimingStage>,
) -> LatencyProbeIteration {
    let local_overhead_ms = round2(
        stages
            .iter()
            .filter(|s| matches!(s.category.as_str(), "local" | "tun" | "mitm"))
            .map(|s| s.duration_ms)
            .sum::<f64>(),
    );
    let network_overhead_ms = round2(
        stages
            .iter()
            .filter(|s| matches!(s.category.as_str(), "dns" | "proxy" | "connect" | "tls" | "ttfb" | "download"))
            .map(|s| s.duration_ms)
            .sum::<f64>(),
    );
    let total_ms = round2(local_overhead_ms + network_overhead_ms);
    let local_share_pct = if total_ms > 0.0 {
        round2((local_overhead_ms / total_ms) * 100.0)
    } else {
        0.0
    };
    LatencyProbeIteration {
        iteration,
        transport_used: transport_used.to_string(),
        resolved_ip,
        http_status,
        bytes_received,
        local_overhead_ms,
        network_overhead_ms,
        ttfb_ms,
        total_ms,
        local_share_pct,
        ok,
        error,
        stages,
    }
}

fn compute_stats(runs: &[LatencyProbeIteration]) -> LatencyProbeStats {
    let iterations = runs.len() as u32;
    let success_count = runs.iter().filter(|r| r.ok).count() as u32;
    let mut totals: Vec<f64> = runs.iter().map(|r| r.total_ms).collect();
    totals.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let min_ms = round2(*totals.first().unwrap_or(&0.0));
    let max_ms = round2(*totals.last().unwrap_or(&0.0));
    let avg_ms = if !totals.is_empty() {
        round2(totals.iter().sum::<f64>() / totals.len() as f64)
    } else {
        0.0
    };
    let p95_ms = if !totals.is_empty() {
        let idx = ((totals.len() as f64) * 0.95).ceil() as usize;
        round2(totals[idx.saturating_sub(1).min(totals.len() - 1)])
    } else {
        0.0
    };
    let jitter_ms = round2((max_ms - min_ms).max(0.0));
    let avg_local_ms = if !runs.is_empty() {
        round2(runs.iter().map(|r| r.local_overhead_ms).sum::<f64>() / runs.len() as f64)
    } else {
        0.0
    };
    let avg_network_ms = if !runs.is_empty() {
        round2(runs.iter().map(|r| r.network_overhead_ms).sum::<f64>() / runs.len() as f64)
    } else {
        0.0
    };
    LatencyProbeStats {
        iterations,
        success_count,
        min_ms,
        avg_ms,
        p95_ms,
        max_ms,
        jitter_ms,
        avg_local_ms,
        avg_network_ms,
    }
}

fn analyze_findings(
    primary: &LatencyProbeIteration,
    stats: &LatencyProbeStats,
    scheme: &str,
) -> Vec<LatencyFinding> {
    let mut findings = Vec::new();
    let find = |id: &str| primary.stages.iter().find(|s| s.id == id);

    if let Some(s) = find("sqlite_config_load") {
        if s.duration_ms > 15.0 {
            findings.push(LatencyFinding {
                severity: "bottleneck".to_string(),
                stage_id: s.id.clone(),
                title: format!("SQLite 本地配置读取偏慢 ({:.2} ms)", s.duration_ms),
                detail: "建议检查 WAL 状态、磁盘 I/O 或数据库体积；热路径后续可考虑内存缓存。".to_string(),
            });
        }
    }
    if let Some(s) = find("tun_proc_policy") {
        if s.duration_ms > 20.0 {
            findings.push(LatencyFinding {
                severity: "bottleneck".to_string(),
                stage_id: s.id.clone(),
                title: format!("Windows TCP 表进程反查耗时较高 ({:.2} ms)", s.duration_ms),
                detail: "GetExtendedTcpTable + 规则匹配开销偏高，可能影响高并发短连接的 TUN 首包延迟。".to_string(),
            });
        }
    }
    if let Some(s) = find("mitm_cert_mint") {
        if s.duration_ms > 10.0 && s.detail.contains("freshly minted") {
            findings.push(LatencyFinding {
                severity: "warn".to_string(),
                stage_id: s.id.clone(),
                title: format!("MITM 叶子证书首次签发耗时 ({:.2} ms)", s.duration_ms),
                detail: "冷启动首次签发该域名证书会消耗 CPU，后续命中内存缓存将降至 < 0.1 ms。".to_string(),
            });
        }
    }
    if let Some(s) = find("dns_lookup") {
        if s.status == "ok" && s.duration_ms > 80.0 {
            findings.push(LatencyFinding {
                severity: "warn".to_string(),
                stage_id: s.id.clone(),
                title: format!("DNS 解析偏慢 ({:.2} ms)", s.duration_ms),
                detail: "本机 DNS 查询耗时较高，可检查系统 DNS / sing-box FakeIP / 上游 DNS 配置。".to_string(),
            });
        }
    }
    if let Some(s) = find("proxy_tcp") {
        if s.status == "warn" || s.status == "error" {
            findings.push(LatencyFinding {
                severity: "bottleneck".to_string(),
                stage_id: s.id.clone(),
                title: "本机代理端口不可达或回退".to_string(),
                detail: format!("{}。若处于 auto 模式，每次连接都会白等代理超时再回退直连。", s.detail),
            });
        }
    }
    if let Some(s) = find("proxy_tunnel") {
        if s.duration_ms > 250.0 {
            findings.push(LatencyFinding {
                severity: "warn".to_string(),
                stage_id: s.id.clone(),
                title: format!("代理隧道建立偏慢 ({:.2} ms)", s.duration_ms),
                detail: "经由 sing-box/本地代理建链耗时较长，请检查节点 RTT 或代理规则分流。".to_string(),
            });
        }
    }
    if let Some(s) = find("tcp_connect") {
        if s.duration_ms > 250.0 {
            findings.push(LatencyFinding {
                severity: "warn".to_string(),
                stage_id: s.id.clone(),
                title: format!("TCP 建连延迟偏高 ({:.2} ms)", s.duration_ms),
                detail: "直连目标端口 RTT 较高，可能是跨区网络或防火墙检查造成。".to_string(),
            });
        }
    }
    if scheme == "https" {
        if let Some(s) = find("tls_handshake") {
            if s.duration_ms > 300.0 {
                findings.push(LatencyFinding {
                    severity: "warn".to_string(),
                    stage_id: s.id.clone(),
                    title: format!("TLS 握手耗时偏高 ({:.2} ms)", s.duration_ms),
                    detail: "请检查网络抖动或是否经过多层 TLS 转发/拦截。".to_string(),
                });
            }
        }
    }
    if primary.total_ms >= 5.0 && primary.local_share_pct > 25.0 {
        findings.push(LatencyFinding {
            severity: "info".to_string(),
            stage_id: "local_total".to_string(),
            title: format!("本机路由处理占比偏高 ({:.1}%)", primary.local_share_pct),
            detail: format!(
                "本机开销 {:.2} ms / 总耗时 {:.2} ms；若目标为公网模型，可优先排查 SQLite、TCP 表查表或证书签发耗时。",
                primary.local_overhead_ms, primary.total_ms
            ),
        });
    }
    if stats.iterations > 1 && stats.jitter_ms > 150.0 {
        findings.push(LatencyFinding {
            severity: "warn".to_string(),
            stage_id: "jitter".to_string(),
            title: format!("多次采样抖动较大 ({:.2} ms)", stats.jitter_ms),
            detail: format!(
                "最小 {:.2} ms，最大 {:.2} ms，P95 {:.2} ms。",
                stats.min_ms, stats.max_ms, stats.p95_ms
            ),
        });
    }

    if findings.is_empty() && primary.ok {
        findings.push(LatencyFinding {
            severity: "ok".to_string(),
            stage_id: "summary".to_string(),
            title: "本机各阶段路由延迟健康".to_string(),
            detail: format!(
                "本机处理开销仅 {:.2} ms（占 {:.1}%），总耗时 {:.2} ms，未发现明显本机瓶颈。",
                primary.local_overhead_ms, primary.local_share_pct, primary.total_ms
            ),
        });
    } else if !primary.ok {
        findings.push(LatencyFinding {
            severity: "bottleneck".to_string(),
            stage_id: "error".to_string(),
            title: "探测失败".to_string(),
            detail: primary.error.clone().unwrap_or_else(|| "未知错误".to_string()),
        });
    }

    findings
}

/// Read recent persisted requests and extract (or synthesize) stage waterfall timings.
pub async fn list_recent_request_timings(
    state: &AppState,
    limit: i64,
) -> Result<Vec<RecentRequestTimingItem>, GatewayError> {
    let clamped = limit.clamp(1, 100);
    let rows = state
        .db
        .run(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT id, request_id, created_at, http_method, endpoint, provider,
                        COALESCE(resolved_model, requested_model) AS model,
                        agent_id, agent_resolution_source, status_code, status,
                        latency_ms, ttft_ms, custom_metadata_json
                 FROM request_logs
                 ORDER BY created_at_ms DESC
                 LIMIT ?1",
            )?;
            let mapped = stmt
                .query_map(params![clamped], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, String>(3)?,
                        row.get::<_, String>(4)?,
                        row.get::<_, String>(5)?,
                        row.get::<_, Option<String>>(6)?,
                        row.get::<_, String>(7)?,
                        row.get::<_, String>(8)?,
                        row.get::<_, i64>(9)?,
                        row.get::<_, String>(10)?,
                        row.get::<_, i64>(11)?,
                        row.get::<_, Option<i64>>(12)?,
                        row.get::<_, Option<String>>(13)?,
                    ))
                })?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(mapped)
        })
        .await?;

    let items = rows
        .into_iter()
        .map(
            |(
                id,
                request_id,
                created_at,
                http_method,
                endpoint,
                provider,
                model,
                agent_id,
                resolution_source,
                status_code,
                status,
                latency_ms,
                ttft_ms,
                custom_metadata_json,
            )| {
                let parsed_rt = custom_metadata_json
                    .as_deref()
                    .and_then(|s| serde_json::from_str::<Value>(s).ok())
                    .and_then(|v| v.get("routing_timings").cloned());

                let (pipeline, synthesized, local_overhead_ms, network_overhead_ms, total_ms, stages) =
                    if let Some(rt) = parsed_rt {
                        let stages: Vec<TimingStage> = rt
                            .get("stages")
                            .and_then(|s| serde_json::from_value(s.clone()).ok())
                            .unwrap_or_default();
                        let pipeline = rt
                            .get("pipeline")
                            .and_then(|v| v.as_str())
                            .unwrap_or("http_proxy")
                            .to_string();
                        let local_ms = rt
                            .get("local_overhead_ms")
                            .and_then(|v| v.as_f64())
                            .unwrap_or_else(|| {
                                stages
                                    .iter()
                                    .filter(|s| matches!(s.category.as_str(), "local" | "tun" | "mitm"))
                                    .map(|s| s.duration_ms)
                                    .sum()
                            });
                        let net_ms = rt
                            .get("network_overhead_ms")
                            .and_then(|v| v.as_f64())
                            .unwrap_or_else(|| {
                                stages
                                    .iter()
                                    .filter(|s| {
                                        matches!(
                                            s.category.as_str(),
                                            "dns" | "proxy" | "connect" | "tls" | "ttfb" | "download"
                                        )
                                    })
                                    .map(|s| s.duration_ms)
                                    .sum()
                            });
                        let total = rt
                            .get("total_ms")
                            .and_then(|v| v.as_f64())
                            .unwrap_or(local_ms + net_ms);
                        (
                            pipeline,
                            false,
                            round2(local_ms),
                            round2(net_ms),
                            round2(total),
                            stages,
                        )
                    } else {
                        let total = latency_ms.max(0) as f64;
                        let wait = ttft_ms.map(|v| (v.max(0) as f64).min(total)).unwrap_or(total);
                        let dl = (total - wait).max(0.0);
                        let stages = vec![
                            TimingStage {
                                id: "waiting_ttfb".to_string(),
                                label: "等待首字节 (TTFT / 历史合成)".to_string(),
                                category: "ttfb".to_string(),
                                start_ms: 0.0,
                                duration_ms: round2(wait),
                                status: if status == "success" { "ok" } else { "error" }.to_string(),
                                detail: "历史记录无分阶段埋点，由 ttft_ms/latency_ms 合成".to_string(),
                            },
                            TimingStage {
                                id: "content_download".to_string(),
                                label: "响应接收 (Download)".to_string(),
                                category: "download".to_string(),
                                start_ms: round2(wait),
                                duration_ms: round2(dl),
                                status: "ok".to_string(),
                                detail: format!("总耗时 {latency_ms} ms"),
                            },
                        ];
                        let pipeline = if resolution_source.starts_with("tun_") {
                            "tun_mitm".to_string()
                        } else {
                            "http_proxy".to_string()
                        };
                        (pipeline, true, 0.0, round2(total), round2(total), stages)
                    };

                let _ = json!(null);
                RecentRequestTimingItem {
                    id,
                    request_id,
                    created_at,
                    http_method,
                    endpoint,
                    provider,
                    model,
                    agent_id,
                    resolution_source,
                    status_code,
                    status,
                    latency_ms,
                    ttft_ms,
                    pipeline,
                    synthesized,
                    local_overhead_ms,
                    network_overhead_ms,
                    total_ms,
                    stages,
                }
            },
        )
        .collect();

    Ok(items)
}
