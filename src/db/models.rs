use serde::{Deserialize, Serialize};

/// Complete persisted record for a single proxied LLM API call.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RequestLog {
    pub id: String,
    pub request_id: String,
    pub created_at: String,
    pub created_at_ms: i64,
    pub session_id: String,
    pub trace_id: String,
    pub parent_span_id: Option<String>,
    pub span_id: String,
    pub turn_index: i64,
    pub agent_id: String,
    pub agent_name: Option<String>,
    pub agent_role: Option<String>,
    pub agent_resolution_source: String,
    pub credential_fingerprint: String,
    pub credential_hint: String,
    pub auth_mode: String,
    pub end_user_id: Option<String>,
    pub client_ip: Option<String>,
    pub user_agent: Option<String>,
    pub provider: String,
    pub upstream_url: String,
    pub endpoint: String,
    pub http_method: String,
    pub requested_model: Option<String>,
    pub resolved_model: Option<String>,
    pub is_stream: bool,
    pub status_code: i64,
    pub status: String,
    pub error_message: Option<String>,
    pub latency_ms: i64,
    pub ttft_ms: Option<i64>,
    pub prompt_tokens: Option<i64>,
    pub completion_tokens: Option<i64>,
    pub total_tokens: Option<i64>,
    pub cached_tokens: Option<i64>,
    #[serde(default)]
    pub cached_output_tokens: Option<i64>,
    pub reasoning_tokens: Option<i64>,
    pub estimated_cost_usd: Option<f64>,
    pub system_prompt: Option<String>,
    pub last_user_message: Option<String>,
    pub assistant_response: Option<String>,
    pub tool_calls_json: Option<String>,
    pub request_messages_json: Option<String>,
    pub request_body_json: Option<String>,
    pub response_body_json: Option<String>,
    pub request_headers_json: String,
    pub custom_metadata_json: Option<String>,
    pub tags_json: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_body_bytes: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response_body_bytes: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bodies_omitted: Option<bool>,
}

/// Lightweight summary projection for log list views.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RequestLogSummary {
    pub id: String,
    pub request_id: String,
    pub created_at: String,
    pub created_at_ms: i64,
    pub session_id: String,
    pub trace_id: String,
    pub parent_span_id: Option<String>,
    pub span_id: String,
    pub turn_index: i64,
    pub agent_id: String,
    pub agent_name: Option<String>,
    pub agent_role: Option<String>,
    pub agent_resolution_source: String,
    pub credential_fingerprint: String,
    pub credential_hint: String,
    pub auth_mode: String,
    pub provider: String,
    pub endpoint: String,
    pub http_method: String,
    pub requested_model: Option<String>,
    pub resolved_model: Option<String>,
    pub is_stream: bool,
    pub status_code: i64,
    pub status: String,
    pub error_message: Option<String>,
    pub latency_ms: i64,
    pub ttft_ms: Option<i64>,
    pub prompt_tokens: Option<i64>,
    pub completion_tokens: Option<i64>,
    pub total_tokens: Option<i64>,
    pub estimated_cost_usd: Option<f64>,
    pub last_user_message: Option<String>,
    pub assistant_response: Option<String>,
}

/// Paginated response wrapper for request logs.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogListResponse {
    pub items: Vec<RequestLogSummary>,
    pub total: i64,
    pub limit: i64,
    pub offset: i64,
}

/// Aggregated conversation/session record.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionSummary {
    pub session_id: String,
    pub title: Option<String>,
    pub agent_id: String,
    pub credential_fingerprint: String,
    pub credential_hint: String,
    pub primary_model: Option<String>,
    pub started_at: String,
    pub last_seen_at: String,
    pub request_count: i64,
    pub total_prompt_tokens: i64,
    pub total_completion_tokens: i64,
    #[serde(default)]
    pub total_cached_tokens: i64,
    #[serde(default)]
    pub total_cached_output_tokens: i64,
    pub total_tokens: i64,
    pub total_cost_usd: f64,
    pub error_count: i64,
    pub metadata_json: Option<String>,
}

/// Session summary paired with ordered turns for conversation replay.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionDetail {
    pub session: SessionSummary,
    pub turns: Vec<RequestLog>,
}

/// Registered or auto-discovered agent metadata.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentRecord {
    pub agent_id: String,
    pub display_name: Option<String>,
    pub role: Option<String>,
    pub description: Option<String>,
    pub auto_discovered: bool,
    pub default_tags_json: Option<String>,
    pub created_at: String,
    pub last_seen_at: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct UpsertAgentInput {
    pub agent_id: String,
    pub display_name: Option<String>,
    pub role: Option<String>,
    pub description: Option<String>,
    pub default_tags_json: Option<String>,
}

/// Provider routing rule stored in SQLite. Never serializes raw `api_key_value`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProviderRoute {
    pub id: String,
    pub name: String,
    pub model_pattern: String,
    pub provider_type: String,
    pub upstream_base_url: String,
    pub auth_mode: String,
    pub api_key_env_var: Option<String>,
    pub has_stored_key: bool,
    pub stored_key_hint: Option<String>,
    pub input_cost_per_1m: Option<f64>,
    pub output_cost_per_1m: Option<f64>,
    #[serde(default)]
    pub cached_input_cost_per_1m: Option<f64>,
    #[serde(default)]
    pub cached_output_cost_per_1m: Option<f64>,
    pub priority: i64,
    pub enabled: bool,
    pub created_at: String,
    pub updated_at: String,
}

/// Internal DB row including optional stored key (used only during routing when strict passthrough is off).
#[derive(Debug, Clone)]
pub struct ProviderRouteInternal {
    pub route: ProviderRoute,
    pub api_key_value: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CreateProviderRouteInput {
    pub name: String,
    pub model_pattern: String,
    pub provider_type: String,
    pub upstream_base_url: String,
    #[serde(default = "default_auth_mode")]
    pub auth_mode: String,
    pub api_key_env_var: Option<String>,
    pub api_key_value: Option<String>,
    pub input_cost_per_1m: Option<f64>,
    pub output_cost_per_1m: Option<f64>,
    pub cached_input_cost_per_1m: Option<f64>,
    pub cached_output_cost_per_1m: Option<f64>,
    #[serde(default = "default_priority")]
    pub priority: i64,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

#[derive(Debug, Clone, Deserialize)]
pub struct UpdateProviderRouteInput {
    pub name: Option<String>,
    pub model_pattern: Option<String>,
    pub provider_type: Option<String>,
    pub upstream_base_url: Option<String>,
    pub auth_mode: Option<String>,
    pub api_key_env_var: Option<String>,
    pub api_key_value: Option<String>,
    pub clear_stored_key: Option<bool>,
    pub input_cost_per_1m: Option<f64>,
    pub output_cost_per_1m: Option<f64>,
    pub cached_input_cost_per_1m: Option<f64>,
    pub cached_output_cost_per_1m: Option<f64>,
    pub priority: Option<i64>,
    pub enabled: Option<bool>,
}

fn default_auth_mode() -> String {
    "passthrough".to_string()
}

fn default_priority() -> i64 {
    100
}

fn default_true() -> bool {
    true
}

fn default_auto_start_tun_mode() -> String {
    "system".to_string()
}

/// Mutable gateway settings persisted in SQLite.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GatewaySettings {
    pub default_upstream_base_url: String,
    pub passthrough_strict_mode: bool,
    pub allow_dynamic_upstream_header: bool,
    pub upstream_url_allowlist: Vec<String>,
    pub store_request_body: bool,
    pub store_response_body: bool,
    pub max_body_log_bytes: usize,
    pub inject_stream_usage: bool,
    pub require_agent_id: bool,
    pub log_retention_days: i64,
    #[serde(default)]
    pub auto_start_tun: bool,
    #[serde(default = "default_auto_start_tun_mode")]
    pub auto_start_tun_mode: String,
}

impl Default for GatewaySettings {
    fn default() -> Self {
        Self {
            default_upstream_base_url: "https://api.openai.com".to_string(),
            passthrough_strict_mode: true,
            allow_dynamic_upstream_header: true,
            upstream_url_allowlist: Vec::new(),
            store_request_body: true,
            store_response_body: true,
            max_body_log_bytes: 262_144,
            inject_stream_usage: true,
            require_agent_id: false,
            log_retention_days: -1,
            auto_start_tun: false,
            auto_start_tun_mode: default_auto_start_tun_mode(),
        }
    }
}

/// Overview KPI stats returned by `/api/stats/overview`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OverviewStats {
    pub hours: i64,
    pub total_requests: i64,
    pub success_requests: i64,
    pub error_requests: i64,
    pub error_rate_pct: f64,
    pub active_sessions: i64,
    pub active_agents: i64,
    pub active_credentials: i64,
    pub total_prompt_tokens: i64,
    pub total_completion_tokens: i64,
    pub total_tokens: i64,
    pub avg_latency_ms: f64,
    pub avg_ttft_ms: Option<f64>,
    pub total_cost_usd: f64,
}

/// Hourly timeseries bucket.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TimeseriesPoint {
    pub bucket: String,
    pub requests: i64,
    pub errors: i64,
    pub tokens: i64,
    pub avg_latency_ms: f64,
}

/// Aggregated statistics per model.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModelStats {
    pub model: String,
    pub provider: String,
    pub requests: i64,
    pub errors: i64,
    pub total_tokens: i64,
    pub avg_latency_ms: f64,
    pub total_cost_usd: f64,
}

/// Aggregated statistics per agent.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentStats {
    pub agent_id: String,
    pub display_name: Option<String>,
    pub role: Option<String>,
    pub auto_discovered: bool,
    pub requests: i64,
    pub sessions: i64,
    pub errors: i64,
    pub total_tokens: i64,
    pub avg_latency_ms: f64,
    pub avg_ttft_ms: Option<f64>,
    pub total_cost_usd: f64,
    pub models_used: Vec<String>,
    pub credential_hints: Vec<String>,
    pub last_seen_at: String,
}

/// Breakdown of one Agent + Model slice inside a shared credential group.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CredentialAgentSlice {
    pub agent_id: String,
    pub agent_name: Option<String>,
    pub agent_role: Option<String>,
    pub model: String,
    pub resolution_source: String,
    pub requests: i64,
    pub errors: i64,
    pub total_tokens: i64,
    pub avg_latency_ms: f64,
    pub total_cost_usd: f64,
    pub request_share_pct: f64,
    pub token_share_pct: f64,
    pub last_seen_at: String,
}

/// Shared-credential group showing how multiple agents share the same key/credential.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CredentialAttributionGroup {
    pub credential_fingerprint: String,
    pub credential_hint: String,
    pub auth_mode: String,
    pub total_requests: i64,
    pub total_tokens: i64,
    pub total_cost_usd: f64,
    pub distinct_agents: i64,
    pub distinct_models: i64,
    pub agents: Vec<CredentialAgentSlice>,
}

/// Trace view containing ordered spans for a single `trace_id`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TraceView {
    pub trace_id: String,
    pub span_count: i64,
    pub total_tokens: i64,
    pub total_cost_usd: f64,
    pub spans: Vec<RequestLogSummary>,
}

/// Filter parameters for `/api/logs` and `/api/logs/export`.
#[derive(Debug, Clone, Deserialize, Default)]
pub struct LogQueryFilter {
    pub q: Option<String>,
    pub agent_id: Option<String>,
    pub credential_fingerprint: Option<String>,
    pub session_id: Option<String>,
    pub trace_id: Option<String>,
    pub model: Option<String>,
    pub provider: Option<String>,
    pub status: Option<String>,
    /// Basic log level filter: "debug" | "info" | "warn" | "error"
    pub level: Option<String>,
    pub auth_mode: Option<String>,
    pub limit: Option<i64>,
    pub offset: Option<i64>,
}

/// Filter parameters for `/api/sessions`.
#[derive(Debug, Clone, Deserialize, Default)]
pub struct SessionQueryFilter {
    pub q: Option<String>,
    pub agent_id: Option<String>,
    pub credential_fingerprint: Option<String>,
    pub limit: Option<i64>,
    pub offset: Option<i64>,
}

/// Optional lazy-loading query flag for `/api/logs/:id` and `/api/sessions/:session_id`.
#[derive(Debug, Clone, Deserialize, Default)]
pub struct BodyIncludeQuery {
    pub include_bodies: Option<bool>,
}

/// Query parameters for `/api/logs/:id/body`.
#[derive(Debug, Clone, Deserialize, Default)]
pub struct LogBodyQuery {
    pub part: Option<String>,
}

/// Lazy-loaded body payload + optional Antigravity structured parse returned by `/api/logs/:id/body`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogBodyResponse {
    pub id: String,
    pub request_id: String,
    pub endpoint: String,
    pub provider: String,
    pub status_code: i64,
    pub part: String,
    pub request_body_json: Option<String>,
    pub response_body_json: Option<String>,
    pub request_body_bytes: i64,
    pub response_body_bytes: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub antigravity_parsed: Option<crate::parser::AntigravityParsedResponse>,
}

/// Result returned by `POST /api/sessions/regroup`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegroupSessionsResult {
    pub logs_scanned: usize,
    pub logs_updated: usize,
    pub sessions_before: usize,
    pub sessions_after: usize,
}

/// Request payload for `POST /api/logs/purge-range`.
#[derive(Debug, Clone, Deserialize, Default)]
pub struct PurgeLogsRangeInput {
    pub start_at: Option<String>,
    pub end_at: Option<String>,
    pub start_ms: Option<i64>,
    pub end_ms: Option<i64>,
    pub agent_id: Option<String>,
    pub session_id: Option<String>,
    pub dry_run: Option<bool>,
}

/// Response payload for `POST /api/logs/purge-range`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PurgeLogsRangeResult {
    pub deleted_count: usize,
    pub sessions_deleted: usize,
    pub sessions_updated: usize,
    pub dry_run: bool,
    pub start_ms: Option<i64>,
    pub end_ms: Option<i64>,
}

// ---------------------------------------------------------------------------
// Reusable Agent Skills, Dynamic Model Pricing & Internal Credential Playground
// ---------------------------------------------------------------------------

/// Reusable skill definition stored in SQLite and optionally mounted onto specific agents.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SkillRecord {
    pub id: String,
    pub name: String,
    pub description: Option<String>,
    pub content: String,
    pub version: String,
    pub tags: Vec<String>,
    pub mounted_agents: Vec<String>,
    pub enabled: bool,
    pub inject_into_proxy: bool,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct CreateOrUpdateSkillInput {
    pub name: String,
    pub description: Option<String>,
    pub content: String,
    pub version: Option<String>,
    pub tags: Option<Vec<String>>,
    pub mounted_agents: Option<Vec<String>>,
    pub enabled: Option<bool>,
    pub inject_into_proxy: Option<bool>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct MountSkillInput {
    pub agent_ids: Vec<String>,
    /// "replace" (default) | "add" | "remove"
    pub mode: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct UpdateModelPricingItem {
    pub id: Option<String>,
    pub name: Option<String>,
    pub model_pattern: Option<String>,
    pub input_cost_per_1m: Option<f64>,
    pub output_cost_per_1m: Option<f64>,
    pub cached_input_cost_per_1m: Option<f64>,
    pub cached_output_cost_per_1m: Option<f64>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub enum BatchUpdatePricingInput {
    Batch { items: Vec<UpdateModelPricingItem> },
    Single(UpdateModelPricingItem),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BatchUpdatePricingResult {
    pub updated_count: usize,
    pub unmatched: Vec<String>,
    pub routes: Vec<ProviderRoute>,
}

/// Granular per-(provider, model_pattern) pricing definition stored in SQLite.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModelPricingRecord {
    pub id: String,
    pub provider: String,
    pub model_pattern: String,
    pub input_cost_per_1m: f64,
    pub output_cost_per_1m: f64,
    pub cached_input_cost_per_1m: Option<f64>,
    pub cached_output_cost_per_1m: Option<f64>,
    pub priority: i64,
    pub enabled: bool,
    pub notes: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct UpsertModelPricingInput {
    pub provider: String,
    pub model_pattern: String,
    pub input_cost_per_1m: f64,
    pub output_cost_per_1m: f64,
    pub cached_input_cost_per_1m: Option<f64>,
    pub cached_output_cost_per_1m: Option<f64>,
    pub priority: Option<i64>,
    pub enabled: Option<bool>,
    pub notes: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub enum BatchUpsertModelPricingInput {
    Batch { items: Vec<UpsertModelPricingInput> },
    Single(UpsertModelPricingInput),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BatchUpsertModelPricingResult {
    pub upserted_count: usize,
    pub items: Vec<ModelPricingRecord>,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct RecalculateCostsInput {
    #[serde(default)]
    pub session_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecalculateCostsResult {
    pub logs_updated: usize,
    pub sessions_updated: usize,
}

#[derive(Debug, Clone, Deserialize)]
pub struct BatchDeleteIdsInput {
    pub ids: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeleteLogsResult {
    pub deleted_count: usize,
    pub sessions_deleted: usize,
    pub sessions_updated: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeleteSessionsResult {
    pub sessions_deleted: usize,
    pub logs_deleted: usize,
}

#[derive(Debug, Clone, Deserialize)]
pub struct PlaygroundChatInput {
    pub route_id: Option<String>,
    pub model: String,
    pub agent_id: Option<String>,
    pub session_id: Option<String>,
    pub system_prompt: Option<String>,
    pub prompt: String,
    pub temperature: Option<f64>,
    pub max_tokens: Option<i64>,
    pub inject_skills: Option<bool>,
    /// Optional ephemeral key override (never persisted or echoed back).
    pub api_key_override: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PlaygroundChatResult {
    pub status_code: u16,
    pub latency_ms: i64,
    pub model: String,
    pub provider_name: String,
    pub provider_type: String,
    pub credential_source: String,
    pub assistant_reply: Option<String>,
    pub request_id: Option<String>,
    pub session_id: Option<String>,
    pub usage: Option<serde_json::Value>,
    pub raw_response: serde_json::Value,
}

// ---------------------------------------------------------------------------
// Local TUN Capture & Routing Policy Models
// ---------------------------------------------------------------------------

/// A single local TUN packet/flow routing rule persisted in SQLite.
/// Rules are evaluated in ascending `priority` order (lower number = higher priority)
/// AFTER the hardcoded Anti-Loop Guard.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TunRoutingRule {
    pub id: String,
    pub name: String,
    pub priority: i64,
    pub enabled: bool,
    /// One of: "capture" | "direct_next_hop" | "bypass_physical" | "block"
    pub action: String,
    /// Hybrid capture strategy (Plan 2):
    /// "base_url_first_tun_fallback" | "tun_mitm" | "l4_passthrough"
    pub capture_mode: String,
    /// Optional agent_id automatically attributed when `action == "capture"`.
    pub agent_id: Option<String>,
    /// Comma-separated wildcard patterns matching process name or executable path (e.g. "claude*,claude-code*").
    pub process_patterns: String,
    /// Comma-separated wildcard patterns matching TLS SNI / HTTP Host / domain (e.g. "api.anthropic.com,*.openai.com").
    pub domain_patterns: String,
    /// Comma-separated CIDR blocks or "*" (e.g. "104.18.0.0/16,*").
    pub cidr_patterns: String,
    /// Comma-separated destination ports or "*" (e.g. "80,443,4000").
    pub port_patterns: String,
    /// "tcp" | "udp" | "any"
    pub protocol: String,
    pub description: Option<String>,
    pub is_builtin: bool,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CreateTunRoutingRuleInput {
    pub name: String,
    #[serde(default = "default_priority")]
    pub priority: i64,
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub action: String,
    #[serde(default = "default_capture_mode")]
    pub capture_mode: String,
    pub agent_id: Option<String>,
    #[serde(default = "default_wildcard")]
    pub process_patterns: String,
    #[serde(default = "default_wildcard")]
    pub domain_patterns: String,
    #[serde(default = "default_wildcard")]
    pub cidr_patterns: String,
    #[serde(default = "default_tun_ports")]
    pub port_patterns: String,
    #[serde(default = "default_tun_protocol")]
    pub protocol: String,
    pub description: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct UpdateTunRoutingRuleInput {
    pub name: Option<String>,
    pub priority: Option<i64>,
    pub enabled: Option<bool>,
    pub action: Option<String>,
    pub capture_mode: Option<String>,
    pub agent_id: Option<String>,
    pub process_patterns: Option<String>,
    pub domain_patterns: Option<String>,
    pub cidr_patterns: Option<String>,
    pub port_patterns: Option<String>,
    pub protocol: Option<String>,
    pub description: Option<String>,
}

fn default_capture_mode() -> String {
    "tun_mitm".to_string()
}

fn default_wildcard() -> String {
    "*".to_string()
}

fn default_tun_ports() -> String {
    "80,443,4000,8080,11434".to_string()
}

fn default_tun_protocol() -> String {
    "tcp".to_string()
}

/// Configuration for coexisting with `sing-box` (and similar TUN proxies) at higher priority without routing loops.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SingBoxCompatConfig {
    /// Enable sing-box TUN detection, priority elevation, and anti-loop guards.
    pub enabled: bool,
    /// Automatically detect an active sing-box TUN interface on the host/sandbox.
    pub detect_sing_box_tun: bool,
    /// Wildcard patterns used to recognize sing-box / proxy TUN interfaces.
    pub sing_box_interface_patterns: Vec<String>,
    /// Process names of downstream proxy daemons that must ALWAYS bypass llm-gw-tun directly to the physical NIC.
    pub sing_box_process_names: Vec<String>,
    /// How bypassed & upstream flows reach the next layer:
    /// "auto" | "proxy_chain" | "interface_bind" | "physical_nic"
    pub next_hop_mode: String,
    /// Optional local proxy inbound of sing-box (e.g. "http://127.0.0.1:7890" or "socks5://127.0.0.1:2080").
    /// Using loopback proxy chaining guarantees zero L3 TUN loop.
    pub upstream_proxy_url: Option<String>,
    /// Enforce strict anti-loop checks (self-PID, active outbound tuple tracking, proxy daemon exclusion, private CIDRs).
    pub strict_anti_loop: bool,
    /// CIDRs that are always excluded from TUN capture to prevent local/LAN loops.
    pub excluded_cidrs: Vec<String>,
    /// Optional manual override for the physical NIC name/index.
    pub physical_interface_override: Option<String>,
}

impl Default for SingBoxCompatConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            detect_sing_box_tun: true,
            sing_box_interface_patterns: vec![
                "sing-tun*".to_string(),
                "singbox*".to_string(),
                "tun*".to_string(),
                "utun*".to_string(),
                "Meta".to_string(),
                "Mihomo*".to_string(),
            ],
            sing_box_process_names: vec![
                "sing-box*".to_string(),
                "mihomo*".to_string(),
                "clash*".to_string(),
                "v2ray*".to_string(),
                "xray*".to_string(),
                "wireguard*".to_string(),
                "openvpn*".to_string(),
                "tailscaled*".to_string(),
            ],
            next_hop_mode: "auto".to_string(),
            upstream_proxy_url: Some("http://127.0.0.1:7890".to_string()),
            strict_anti_loop: true,
            excluded_cidrs: vec![
                "127.0.0.0/8".to_string(),
                "10.0.0.0/8".to_string(),
                "172.16.0.0/12".to_string(),
                "192.168.0.0/16".to_string(),
                "169.254.0.0/16".to_string(),
                "224.0.0.0/4".to_string(),
                "172.29.0.0/30".to_string(),
            ],
            physical_interface_override: None,
        }
    }
}

fn default_max_tls_handshake_peek_bytes() -> usize {
    65_536
}

/// Selective TLS MITM & Hybrid Capture configuration (Plan 2: Base URL first + TUN MITM fallback).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MitmConfig {
    /// Enable selective TLS MITM ONLY for flows matching a `capture` rule (all other flows stay L4 passthrough).
    pub enable_selective_mitm: bool,
    /// Block/drop QUIC (UDP/443) for flows matching a `capture` rule so clients gracefully downgrade to TCP/443 HTTPS.
    pub block_quic_for_captured: bool,
    /// Automatically downgrade (process, sni) to L4 passthrough when TLS handshake fails with unknown_ca / bad_certificate (Cert Pinning).
    pub auto_pinning_fallback: bool,
    /// How long a pinning-bypassed (process, sni) remains in temporary bypass (seconds, default 1800 = 30m).
    pub pinning_bypass_ttl_secs: u64,
    /// Directory storing the local self-signed Root CA PEM files (not written in sandbox mode).
    pub ca_dir: String,
    /// Persist captured LLM requests & responses into SQLite `request_logs` / `sessions` / `agents`.
    pub log_captured_to_sqlite: bool,
    /// Maximum initial TLS ClientHello reassembly buffer (bytes, default 65_536 = 64 KiB, clamped at runtime to 4 KiB..=262 KiB)
    /// to accommodate multi-segment / multi-record Post-Quantum handshakes across host MTUs and future PQ suites.
    #[serde(default = "default_max_tls_handshake_peek_bytes")]
    pub max_tls_handshake_peek_bytes: usize,
    /// Skip SQLite logging for non-chat background metadata, quota, config, and remote log-collection
    /// endpoints captured over TUN MITM (still forwarded transparently to upstream).
    #[serde(default = "default_true")]
    pub exclude_non_chat_metadata: bool,
}

impl Default for MitmConfig {
    fn default() -> Self {
        Self {
            enable_selective_mitm: true,
            block_quic_for_captured: true,
            auto_pinning_fallback: true,
            pinning_bypass_ttl_secs: 1800,
            ca_dir: "./data/ca".to_string(),
            log_captured_to_sqlite: true,
            max_tls_handshake_peek_bytes: default_max_tls_handshake_peek_bytes(),
            exclude_non_chat_metadata: true,
        }
    }
}

/// Persisted configuration for the Local TUN Capture subsystem.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TunConfig {
    /// Whether TUN capture is desired (always defaults to false so host networking is never touched unexpectedly).
    pub enabled: bool,
    /// Runtime backend mode: "sandbox" (in-memory isolated testing, zero OS changes) | "system" (host Wintun/TUN).
    pub mode: String,
    /// Virtual TUN adapter name.
    pub interface_name: String,
    /// IPv4 address assigned to the LLM Gateway TUN interface (distinct from sing-box 172.19.0.1 & Clash 198.18.x).
    pub tun_ipv4: String,
    /// IPv4 prefix length for the TUN interface (e.g. 30).
    pub tun_prefix_len: u8,
    /// Interface MTU.
    pub mtu: u16,
    /// Interface metric (lower = higher priority; default 1 beats sing-box's typical 5-10).
    pub interface_metric: u32,
    /// Route injection strategy:
    /// - "split_prefix_override": installs /2 routes (0.0.0.0/2, 64.0.0.0/2, 128.0.0.0/2, 192.0.0.0/2) + metric 1,
    ///   guaranteeing Longest-Prefix-Match win over sing-box's /1 or /0 routes.
    /// - "metric_only": installs 0.0.0.0/0 with metric 1.
    /// - "targeted_cidrs": routes only explicitly configured CIDRs.
    pub route_strategy: String,
    /// Ports inspected for HTTP/TLS LLM API traffic.
    pub capture_http_ports: Vec<u16>,
    /// Automatically roll back OS routes on process exit / Ctrl+C / panic.
    pub auto_rollback_on_exit: bool,
    /// Selective TLS MITM, QUIC blocking, and Cert Pinning auto-fallback configuration.
    #[serde(default)]
    pub mitm: MitmConfig,
    /// sing-box TUN coexistence and anti-loop configuration.
    pub sing_box_compat: SingBoxCompatConfig,
}

impl Default for TunConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            mode: "sandbox".to_string(),
            interface_name: "llm-gw-tun".to_string(),
            tun_ipv4: "172.29.0.1".to_string(),
            tun_prefix_len: 30,
            mtu: 1500,
            interface_metric: 1,
            route_strategy: "split_prefix_override".to_string(),
            capture_http_ports: vec![80, 443, 4000, 8080, 11434],
            auto_rollback_on_exit: true,
            mitm: MitmConfig::default(),
            sing_box_compat: SingBoxCompatConfig::default(),
        }
    }
}

// ---------------------------------------------------------------------------
// Antigravity Multi-Account Pool & CC Switch-style Auto-Rotation Models
// ---------------------------------------------------------------------------

fn default_ag_strategy() -> String {
    "priority_failover".to_string()
}

fn default_low_quota_threshold() -> f64 {
    0.15
}

fn default_critical_quota_threshold() -> f64 {
    0.05
}

fn default_cooldown_seconds_on_429() -> u64 {
    300
}

fn default_max_consecutive_errors() -> i64 {
    3
}

fn default_max_failover_attempts() -> usize {
    3
}

/// Configuration for CC Switch-style Antigravity multi-account failover & low-quota auto-rotation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AntigravityRotationConfig {
    /// Enable automatic account selection and rotation for Antigravity requests.
    #[serde(default)]
    pub enabled: bool,
    /// Selection strategy: "priority_failover" | "highest_quota" | "round_robin"
    #[serde(default = "default_ag_strategy")]
    pub strategy: String,
    /// Remaining quota fraction (0.0..=1.0) at or below which an account auto-rotates out.
    #[serde(default = "default_low_quota_threshold")]
    pub low_quota_threshold: f64,
    /// Remaining quota fraction (0.0..=1.0) treated as critically exhausted.
    #[serde(default = "default_critical_quota_threshold")]
    pub critical_quota_threshold: f64,
    /// Seconds to cool down an account after HTTP 429 / RESOURCE_EXHAUSTED.
    #[serde(default = "default_cooldown_seconds_on_429")]
    pub cooldown_seconds_on_429: u64,
    /// Consecutive error count before putting an account into cooldown and switching away.
    #[serde(default = "default_max_consecutive_errors")]
    pub max_consecutive_errors: i64,
    /// Automatically retry the request on the next account when HTTP 429 / RESOURCE_EXHAUSTED happens.
    #[serde(default = "default_true")]
    pub auto_retry_on_429: bool,
    /// Maximum failover retry attempts on quota exhaustion / rate-limit errors.
    #[serde(default = "default_max_failover_attempts")]
    pub max_failover_attempts: usize,
    /// Also inject the active pooled account token into TUN MITM Antigravity requests.
    #[serde(default = "default_true")]
    pub inject_into_tun_mitm: bool,
    /// Passively sync quota fractions from `retrieveUserQuotaSummary` / `fetchAvailableModels` responses.
    #[serde(default = "default_true")]
    pub auto_sync_quota_from_responses: bool,
    /// Optional estimated quota drop per request (0.0 disables estimation; e.g. 0.05 drains 5% per call).
    #[serde(default)]
    pub quota_decay_per_request_estimate: f64,
    /// Currently sticky-active account ID in the rotation pool.
    #[serde(default)]
    pub active_account_id: Option<String>,
    /// Automatically discover and load Antigravity accounts from default local directories on startup / view open.
    #[serde(default = "default_true")]
    pub auto_load_local_accounts: bool,
    /// Optional custom local directory or file path for auto-loading Antigravity accounts (empty = built-in defaults).
    #[serde(default)]
    pub local_accounts_dir: Option<String>,
}

impl Default for AntigravityRotationConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            strategy: default_ag_strategy(),
            low_quota_threshold: default_low_quota_threshold(),
            critical_quota_threshold: default_critical_quota_threshold(),
            cooldown_seconds_on_429: default_cooldown_seconds_on_429(),
            max_consecutive_errors: default_max_consecutive_errors(),
            auto_retry_on_429: true,
            max_failover_attempts: default_max_failover_attempts(),
            inject_into_tun_mitm: true,
            auto_sync_quota_from_responses: true,
            quota_decay_per_request_estimate: 0.0,
            active_account_id: None,
            auto_load_local_accounts: true,
            local_accounts_dir: None,
        }
    }
}

/// Public view of an Antigravity account in the rotation pool.
/// Raw `access_token` and `refresh_token` are NEVER serialized to API responses or logs.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AntigravityAccount {
    pub id: String,
    pub name: String,
    pub email: Option<String>,
    pub project_id: Option<String>,
    pub has_access_token: bool,
    pub token_hint: String,
    pub has_refresh_token: bool,
    pub token_expires_at: Option<String>,
    pub quota_5h_remaining: f64,
    pub quota_weekly_remaining: f64,
    pub effective_quota: f64,
    pub quota_reset_at: Option<String>,
    pub quota_per_model: Option<serde_json::Value>,
    pub priority: i64,
    pub enabled: bool,
    pub status: String,
    pub is_active: bool,
    pub cooldown_until: Option<String>,
    pub consecutive_errors: i64,
    pub total_requests: i64,
    pub total_switches_in: i64,
    pub last_used_at: Option<String>,
    pub last_quota_checked_at: Option<String>,
    pub last_error: Option<String>,
    pub notes: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

/// Internal account record including raw OAuth tokens. Custom `Debug` prevents secret leakage.
#[derive(Clone)]
pub struct AntigravityAccountInternal {
    pub account: AntigravityAccount,
    pub access_token: String,
    pub refresh_token: Option<String>,
}

impl std::fmt::Debug for AntigravityAccountInternal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AntigravityAccountInternal")
            .field("account", &self.account)
            .field("access_token", &"[REDACTED]")
            .field("refresh_token", &self.refresh_token.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

fn default_quota_one() -> f64 {
    1.0
}

#[derive(Debug, Clone, Deserialize)]
pub struct CreateAntigravityAccountInput {
    pub name: String,
    pub email: Option<String>,
    pub project_id: Option<String>,
    pub access_token: String,
    pub refresh_token: Option<String>,
    pub token_expires_at: Option<String>,
    #[serde(default = "default_quota_one")]
    pub quota_5h_remaining: f64,
    #[serde(default = "default_quota_one")]
    pub quota_weekly_remaining: f64,
    pub quota_reset_at: Option<String>,
    pub quota_per_model: Option<serde_json::Value>,
    #[serde(default = "default_priority")]
    pub priority: i64,
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub notes: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct UpdateAntigravityAccountInput {
    pub name: Option<String>,
    pub email: Option<String>,
    pub project_id: Option<String>,
    pub access_token: Option<String>,
    pub refresh_token: Option<String>,
    pub token_expires_at: Option<String>,
    pub quota_5h_remaining: Option<f64>,
    pub quota_weekly_remaining: Option<f64>,
    pub quota_reset_at: Option<String>,
    pub quota_per_model: Option<serde_json::Value>,
    pub priority: Option<i64>,
    pub enabled: Option<bool>,
    pub notes: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct UpdateAntigravityQuotaInput {
    pub quota_5h_remaining: Option<f64>,
    pub quota_weekly_remaining: Option<f64>,
    pub quota_reset_at: Option<String>,
    pub quota_per_model: Option<serde_json::Value>,
    /// Optional raw `retrieveUserQuotaSummary` or `fetchAvailableModels` JSON response to parse.
    pub raw_quota_response: Option<serde_json::Value>,
}

/// Audit log record describing an account switch inside the Antigravity rotation pool.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AntigravitySwitchEvent {
    pub id: String,
    pub created_at: String,
    pub from_account_id: Option<String>,
    pub from_account_name: Option<String>,
    pub to_account_id: String,
    pub to_account_name: String,
    pub reason: String,
    pub trigger_quota_before: Option<f64>,
    pub target_quota_after: Option<f64>,
    pub model: Option<String>,
    pub request_id: Option<String>,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AntigravityPoolSummary {
    pub total_accounts: usize,
    pub enabled_accounts: usize,
    pub healthy_accounts: usize,
    pub low_quota_accounts: usize,
    pub cooldown_accounts: usize,
    pub total_switches: usize,
    pub average_effective_quota: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AntigravityPoolSnapshot {
    pub config: AntigravityRotationConfig,
    pub accounts: Vec<AntigravityAccount>,
    pub active_account: Option<AntigravityAccount>,
    pub recent_switches: Vec<AntigravitySwitchEvent>,
    pub summary: AntigravityPoolSummary,
}

/// Input for pure in-memory multi-account rotation simulation (`POST /api/antigravity/simulate`).
#[derive(Debug, Clone, Deserialize)]
pub struct AntigravitySimulationInput {
    #[serde(default = "default_sim_requests")]
    pub request_count: usize,
    #[serde(default = "default_sim_drain")]
    pub drain_per_request: f64,
    #[serde(default = "default_low_quota_threshold")]
    pub low_quota_threshold: f64,
    #[serde(default = "default_ag_strategy")]
    pub strategy: String,
    /// Optional 1-indexed request numbers that simulate an upstream HTTP 429 RESOURCE_EXHAUSTED error.
    #[serde(default)]
    pub inject_429_at_requests: Vec<usize>,
    /// Optional simulated account list; defaults to 3 sample accounts (P1/P2/P3) when omitted.
    #[serde(default)]
    pub accounts: Vec<AntigravitySimAccountSeed>,
}

fn default_sim_requests() -> usize {
    12
}

fn default_sim_drain() -> f64 {
    0.15
}

#[derive(Debug, Clone, Deserialize)]
pub struct AntigravitySimAccountSeed {
    pub name: String,
    pub priority: i64,
    pub initial_quota: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AntigravitySimulationStep {
    pub request_index: usize,
    pub selected_account: String,
    pub quota_before: f64,
    pub quota_after: f64,
    pub simulated_status: u16,
    pub switched_from: Option<String>,
    pub switch_reason: Option<String>,
    pub retried_on_account: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AntigravitySimulationReport {
    pub strategy: String,
    pub low_quota_threshold: f64,
    pub total_requests: usize,
    pub total_switches: usize,
    pub steps: Vec<AntigravitySimulationStep>,
    pub final_quotas: Vec<(String, f64, String)>,
}

/// Diagnostic status for a single local directory or file inspected for Antigravity credentials.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalDiscoverySourceStatus {
    pub label: String,
    pub path: String,
    pub exists: bool,
    pub accounts_found: usize,
    pub error: Option<String>,
}

/// Request body for `POST /api/antigravity/local/sync`.
#[derive(Debug, Clone, Deserialize, Default)]
pub struct LocalAccountSyncRequest {
    pub local_dir: Option<String>,
    #[serde(default)]
    pub only_custom: bool,
}

/// Read-only inspection status returned by `GET /api/antigravity/local/status`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalAccountDiscoveryStatus {
    pub scanned_sources: Vec<LocalDiscoverySourceStatus>,
    pub discovered_count: usize,
    pub skipped_without_access_token: usize,
    pub manual_input_required: bool,
    pub message: String,
    pub custom_dir: Option<String>,
}

/// Sync result returned by `POST /api/antigravity/local/sync`.
/// Never contains raw OAuth access tokens or refresh tokens.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalAccountSyncReport {
    pub scanned_sources: Vec<LocalDiscoverySourceStatus>,
    pub discovered_count: usize,
    pub imported_count: usize,
    pub updated_count: usize,
    pub skipped_without_access_token: usize,
    pub manual_input_required: bool,
    pub message: String,
    pub accounts: Vec<AntigravityAccount>,
}
