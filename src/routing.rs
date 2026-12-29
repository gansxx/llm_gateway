use url::Url;

use crate::attribution::SecretCredential;
use crate::db::models::{GatewaySettings, ModelPricingRecord, ProviderRouteInternal};
use crate::error::GatewayError;

/// Resolved upstream target & outbound credential decision for a proxied call.
#[derive(Debug, Clone)]
pub struct ResolvedTarget {
    pub provider_name: String,
    pub provider_type: String,
    pub upstream_base_url: String,
    pub auth_mode: String,
    pub outbound_credential: Option<SecretCredential>,
    pub input_cost_per_1m: Option<f64>,
    pub output_cost_per_1m: Option<f64>,
    pub cached_input_cost_per_1m: Option<f64>,
    pub cached_output_cost_per_1m: Option<f64>,
}

/// Wildcard glob matching supporting comma-separated patterns (e.g., `"o1*,o3*,o4*"`) and `*`.
pub fn pattern_matches(pattern_list: &str, candidate: &str) -> bool {
    let candidate_lc = candidate.trim().to_ascii_lowercase();
    for raw_pat in pattern_list.split(',') {
        let pat = raw_pat.trim().to_ascii_lowercase();
        if pat.is_empty() {
            continue;
        }
        if wildcard_match(&pat, &candidate_lc) {
            return true;
        }
    }
    false
}

fn wildcard_match(pattern: &str, text: &str) -> bool {
    if pattern == "*" {
        return true;
    }
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_pi, mut star_ti) = (None::<usize>, 0usize);

    while ti < t.len() {
        if pi < p.len() && (p[pi] == t[ti] || p[pi] == '?') {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_pi = Some(pi);
            star_ti = ti;
            pi += 1;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }

    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

fn built_in_provider_alias(provider: &str) -> Option<(&'static str, &'static str)> {
    match provider.trim().to_ascii_lowercase().as_str() {
        "openai" => Some(("openai_compatible", "https://api.openai.com")),
        "anthropic" | "claude" => Some(("anthropic", "https://api.anthropic.com")),
        "deepseek" => Some(("openai_compatible", "https://api.deepseek.com")),
        "gemini" => Some((
            "openai_compatible",
            "https://generativelanguage.googleapis.com/v1beta/openai",
        )),
        "openrouter" => Some(("openai_compatible", "https://openrouter.ai/api")),
        "ollama" => Some(("openai_compatible", "http://127.0.0.1:11434")),
        _ => None,
    }
}

fn validate_upstream_url(raw: &str, allowlist: &[String]) -> Result<String, GatewayError> {
    let trimmed = raw.trim().trim_end_matches('/');
    let parsed = Url::parse(trimmed)
        .map_err(|e| GatewayError::BadRequest(format!("Invalid X-Upstream-Base-Url '{raw}': {e}")))?;

    match parsed.scheme() {
        "http" | "https" => {}
        other => {
            return Err(GatewayError::BadRequest(format!(
                "Unsupported upstream URL scheme '{other}', expected http or https"
            )));
        }
    }

    if !allowlist.is_empty() {
        let host = parsed.host_str().unwrap_or("");
        let allowed = allowlist.iter().any(|entry| {
            let e = entry.trim().trim_end_matches('/');
            trimmed.starts_with(e) || host.eq_ignore_ascii_case(e)
        });
        if !allowed {
            return Err(GatewayError::Forbidden(format!(
                "Upstream URL '{trimmed}' is not permitted by upstream_url_allowlist"
            )));
        }
    }

    Ok(trimmed.to_string())
}

/// Resolve the upstream base URL, provider metadata, and outbound credential.
pub fn resolve_upstream(
    dynamic_upstream_header: Option<&str>,
    explicit_provider_slug: Option<&str>,
    requested_model: Option<&str>,
    routes: &[ProviderRouteInternal],
    settings: &GatewaySettings,
    client_credential: Option<SecretCredential>,
) -> Result<ResolvedTarget, GatewayError> {
    let matched_route = select_route(explicit_provider_slug, requested_model, routes);

    // Priority 1: Dynamic X-Upstream-Base-Url header
    if let Some(raw_url) = dynamic_upstream_header.map(str::trim).filter(|s| !s.is_empty()) {
        if !settings.allow_dynamic_upstream_header {
            return Err(GatewayError::Forbidden(
                "X-Upstream-Base-Url header is disabled by gateway settings".to_string(),
            ));
        }
        let validated_url = validate_upstream_url(raw_url, &settings.upstream_url_allowlist)?;
        let provider_type = explicit_provider_slug
            .and_then(|s| built_in_provider_alias(s).map(|(t, _)| t.to_string()))
            .or_else(|| matched_route.map(|r| r.route.provider_type.clone()))
            .unwrap_or_else(|| "openai_compatible".to_string());
        let provider_name = explicit_provider_slug
            .map(str::to_string)
            .or_else(|| matched_route.map(|r| r.route.name.clone()))
            .unwrap_or_else(|| "dynamic-upstream".to_string());

        let (auth_mode, outbound_credential) = resolve_outbound_credential(
            matched_route,
            settings,
            client_credential,
            true,
        )?;

        return Ok(ResolvedTarget {
            provider_name,
            provider_type,
            upstream_base_url: validated_url,
            auth_mode,
            outbound_credential,
            input_cost_per_1m: matched_route.and_then(|r| r.route.input_cost_per_1m),
            output_cost_per_1m: matched_route.and_then(|r| r.route.output_cost_per_1m),
            cached_input_cost_per_1m: matched_route.and_then(|r| r.route.cached_input_cost_per_1m),
            cached_output_cost_per_1m: matched_route.and_then(|r| r.route.cached_output_cost_per_1m),
        });
    }

    // Priority 2: Explicit `/passthrough/:provider/*`
    if let Some(slug) = explicit_provider_slug {
        if let Some(route_entry) = matched_route {
            let (auth_mode, outbound_credential) =
                resolve_outbound_credential(Some(route_entry), settings, client_credential, false)?;
            return Ok(ResolvedTarget {
                provider_name: route_entry.route.name.clone(),
                provider_type: route_entry.route.provider_type.clone(),
                upstream_base_url: route_entry.route.upstream_base_url.clone(),
                auth_mode,
                outbound_credential,
                input_cost_per_1m: route_entry.route.input_cost_per_1m,
                output_cost_per_1m: route_entry.route.output_cost_per_1m,
                cached_input_cost_per_1m: route_entry.route.cached_input_cost_per_1m,
                cached_output_cost_per_1m: route_entry.route.cached_output_cost_per_1m,
            });
        }

        if let Some((ptype, url)) = built_in_provider_alias(slug) {
            return Ok(ResolvedTarget {
                provider_name: format!("{slug}-passthrough"),
                provider_type: ptype.to_string(),
                upstream_base_url: url.to_string(),
                auth_mode: "passthrough".to_string(),
                outbound_credential: client_credential,
                input_cost_per_1m: None,
                output_cost_per_1m: None,
                cached_input_cost_per_1m: None,
                cached_output_cost_per_1m: None,
            });
        }

        return Err(GatewayError::NotFound(format!(
            "Unknown passthrough provider '{slug}'"
        )));
    }

    // Priority 3: Matched provider route from SQLite
    if let Some(route_entry) = matched_route {
        let (auth_mode, outbound_credential) =
            resolve_outbound_credential(Some(route_entry), settings, client_credential, false)?;
        return Ok(ResolvedTarget {
            provider_name: route_entry.route.name.clone(),
            provider_type: route_entry.route.provider_type.clone(),
            upstream_base_url: route_entry.route.upstream_base_url.clone(),
            auth_mode,
            outbound_credential,
            input_cost_per_1m: route_entry.route.input_cost_per_1m,
            output_cost_per_1m: route_entry.route.output_cost_per_1m,
            cached_input_cost_per_1m: route_entry.route.cached_input_cost_per_1m,
            cached_output_cost_per_1m: route_entry.route.cached_output_cost_per_1m,
        });
    }

    // Priority 4: Fallback default_upstream_base_url
    Ok(ResolvedTarget {
        provider_name: "default-passthrough".to_string(),
        provider_type: "openai_compatible".to_string(),
        upstream_base_url: settings.default_upstream_base_url.clone(),
        auth_mode: "passthrough".to_string(),
        outbound_credential: client_credential,
        input_cost_per_1m: None,
        output_cost_per_1m: None,
        cached_input_cost_per_1m: None,
        cached_output_cost_per_1m: None,
    })
}

fn select_route<'a>(
    explicit_provider_slug: Option<&str>,
    requested_model: Option<&str>,
    routes: &'a [ProviderRouteInternal],
) -> Option<&'a ProviderRouteInternal> {
    let enabled_routes: Vec<&ProviderRouteInternal> =
        routes.iter().filter(|r| r.route.enabled).collect();

    if let Some(slug) = explicit_provider_slug {
        let slug_lc = slug.trim().to_ascii_lowercase();
        if let Some(found) = enabled_routes.iter().copied().find(|r| {
            r.route.name.eq_ignore_ascii_case(&slug_lc)
                || r.route.name.eq_ignore_ascii_case(&format!("{slug_lc}-passthrough"))
                || r.route.provider_type.eq_ignore_ascii_case(&slug_lc)
        }) {
            return Some(found);
        }
    }

    if let Some(model) = requested_model {
        if let Some(found) = enabled_routes
            .iter()
            .copied()
            .find(|r| pattern_matches(&r.route.model_pattern, model))
        {
            return Some(found);
        }
    }

    enabled_routes
        .into_iter()
        .find(|r| r.route.model_pattern.trim() == "*")
}

fn resolve_outbound_credential(
    route_entry: Option<&ProviderRouteInternal>,
    settings: &GatewaySettings,
    client_credential: Option<SecretCredential>,
    force_passthrough: bool,
) -> Result<(String, Option<SecretCredential>), GatewayError> {
    if force_passthrough || settings.passthrough_strict_mode {
        return Ok(("passthrough".to_string(), client_credential));
    }

    let Some(entry) = route_entry else {
        return Ok(("passthrough".to_string(), client_credential));
    };

    match entry.route.auth_mode.as_str() {
        "passthrough" => Ok(("passthrough".to_string(), client_credential)),
        "env_var" => {
            if let Some(cred) = client_credential {
                return Ok(("passthrough".to_string(), Some(cred)));
            }
            let var_name = entry.route.api_key_env_var.as_deref().ok_or_else(|| {
                GatewayError::InternalError(format!(
                    "Route '{}' uses env_var auth_mode without api_key_env_var",
                    entry.route.name
                ))
            })?;
            let key = std::env::var(var_name).map_err(|_| {
                GatewayError::Unauthorized(format!(
                    "Missing client credential and environment variable '{var_name}' is not set"
                ))
            })?;
            let cred = format_credential_for_provider(&entry.route.provider_type, &key);
            Ok(("env_var".to_string(), Some(cred)))
        }
        "stored_key" => {
            if let Some(cred) = client_credential {
                return Ok(("passthrough".to_string(), Some(cred)));
            }
            let key = entry.api_key_value.as_deref().ok_or_else(|| {
                GatewayError::Unauthorized(format!(
                    "Route '{}' uses stored_key auth_mode but no stored key is configured",
                    entry.route.name
                ))
            })?;
            let cred = format_credential_for_provider(&entry.route.provider_type, key);
            Ok(("stored_key".to_string(), Some(cred)))
        }
        _ => Ok(("passthrough".to_string(), client_credential)),
    }
}

fn format_credential_for_provider(provider_type: &str, key: &str) -> SecretCredential {
    if provider_type == "anthropic" {
        SecretCredential {
            header_name: "x-api-key".to_string(),
            raw_value: key.trim().to_string(),
        }
    } else {
        let trimmed = key.trim();
        let val = if trimmed.to_ascii_lowercase().starts_with("bearer ") {
            trimmed.to_string()
        } else {
            format!("Bearer {trimmed}")
        };
        SecretCredential {
            header_name: "authorization".to_string(),
            raw_value: val,
        }
    }
}

/// Normalize route/slug/host provider labels into canonical pricing provider keys
/// without collapsing arbitrary user-defined custom route names.
pub fn normalize_provider_key(raw: &str) -> String {
    let lc = raw.trim().to_ascii_lowercase();
    match lc.as_str() {
        "openai" | "openai-passthrough" | "openai-reasoning-passthrough" => "openai".to_string(),
        "anthropic" | "anthropic-passthrough" | "claude" | "claude-passthrough" => {
            "anthropic".to_string()
        }
        "antigravity"
        | "antigravity-passthrough"
        | "antigravity-tun"
        | "gemini-antigravity-tun"
        | "google-antigravity" => "antigravity".to_string(),
        "google"
        | "google-passthrough"
        | "gemini"
        | "gemini-passthrough"
        | "google-gemini-passthrough" => "google".to_string(),
        "deepseek" | "deepseek-passthrough" => "deepseek".to_string(),
        "openrouter" | "openrouter-passthrough" => "openrouter".to_string(),
        _ => lc
            .strip_suffix("-passthrough")
            .unwrap_or(lc.as_str())
            .to_string(),
    }
}

/// Resolved effective token rates along with their resolution source.
#[derive(Debug, Clone)]
pub struct ResolvedPricing {
    pub input_cost_per_1m: Option<f64>,
    pub output_cost_per_1m: Option<f64>,
    pub cached_input_cost_per_1m: Option<f64>,
    pub cached_output_cost_per_1m: Option<f64>,
    pub source: String,
}

fn pricing_specificity_key(rule: &ModelPricingRecord) -> (i64, bool, std::cmp::Reverse<usize>, &str) {
    let pat = rule.model_pattern.trim();
    let has_wildcard = pat.contains('*') || pat.contains('?');
    let literal_len = pat.chars().filter(|c| *c != '*' && *c != '?' && *c != ' ').count();
    (rule.priority, has_wildcard, std::cmp::Reverse(literal_len), rule.id.as_str())
}

/// Resolve per-(provider, model) token pricing with strict precedence:
/// 1. Exact or normalized `provider` match in `model_pricing` + `model_pattern` glob
/// 2. Matched `provider_route` fallback rates (for custom routes with route-level pricing)
/// 3. Wildcard `provider = "*"` match in `model_pricing` + `model_pattern` glob
pub fn resolve_effective_pricing(
    provider_name: &str,
    model: Option<&str>,
    model_pricing: &[ModelPricingRecord],
    route_fallback: (Option<f64>, Option<f64>, Option<f64>, Option<f64>),
) -> Option<ResolvedPricing> {
    let raw_prov = provider_name.trim().to_ascii_lowercase();
    let norm_prov = normalize_provider_key(provider_name);

    if let Some(model_str) = model.map(str::trim).filter(|s| !s.is_empty()) {
        // Level 1: Provider-specific entry in `model_pricing`
        let mut prov_matches: Vec<&ModelPricingRecord> = model_pricing
            .iter()
            .filter(|r| {
                if !r.enabled {
                    return false;
                }
                let r_prov = r.provider.trim().to_ascii_lowercase();
                (r_prov == raw_prov || r_prov == norm_prov)
                    && pattern_matches(&r.model_pattern, model_str)
            })
            .collect();
        prov_matches.sort_by(|a, b| pricing_specificity_key(a).cmp(&pricing_specificity_key(b)));
        if let Some(best) = prov_matches.first() {
            return Some(ResolvedPricing {
                input_cost_per_1m: Some(best.input_cost_per_1m),
                output_cost_per_1m: Some(best.output_cost_per_1m),
                cached_input_cost_per_1m: best.cached_input_cost_per_1m,
                cached_output_cost_per_1m: best.cached_output_cost_per_1m,
                source: format!("model_pricing:{}/{}", best.provider, best.model_pattern),
            });
        }
    }

    // Level 2: Route-level fallback pricing
    if route_fallback.0.is_some()
        || route_fallback.1.is_some()
        || route_fallback.2.is_some()
        || route_fallback.3.is_some()
    {
        return Some(ResolvedPricing {
            input_cost_per_1m: route_fallback.0,
            output_cost_per_1m: route_fallback.1,
            cached_input_cost_per_1m: route_fallback.2,
            cached_output_cost_per_1m: route_fallback.3,
            source: format!("route_fallback:{provider_name}"),
        });
    }

    // Level 3: Global wildcard provider (`*`) in `model_pricing`
    if let Some(model_str) = model.map(str::trim).filter(|s| !s.is_empty()) {
        let mut wildcard_matches: Vec<&ModelPricingRecord> = model_pricing
            .iter()
            .filter(|r| {
                r.enabled
                    && r.provider.trim() == "*"
                    && pattern_matches(&r.model_pattern, model_str)
            })
            .collect();
        wildcard_matches.sort_by(|a, b| pricing_specificity_key(a).cmp(&pricing_specificity_key(b)));
        if let Some(best) = wildcard_matches.first() {
            return Some(ResolvedPricing {
                input_cost_per_1m: Some(best.input_cost_per_1m),
                output_cost_per_1m: Some(best.output_cost_per_1m),
                cached_input_cost_per_1m: best.cached_input_cost_per_1m,
                cached_output_cost_per_1m: best.cached_output_cost_per_1m,
                source: format!("model_pricing:*/{}", best.model_pattern),
            });
        }
    }

    None
}

/// Calculate estimated USD cost from route token pricing, factoring in both
/// cached input tokens and cached output tokens.
#[allow(clippy::too_many_arguments)]
pub fn calculate_cost(
    input_cost_per_1m: Option<f64>,
    output_cost_per_1m: Option<f64>,
    cached_input_cost_per_1m: Option<f64>,
    cached_output_cost_per_1m: Option<f64>,
    prompt_tokens: Option<i64>,
    completion_tokens: Option<i64>,
    cached_input_tokens: Option<i64>,
    cached_output_tokens: Option<i64>,
) -> Option<f64> {
    if input_cost_per_1m.is_none()
        && output_cost_per_1m.is_none()
        && cached_input_cost_per_1m.is_none()
        && cached_output_cost_per_1m.is_none()
    {
        return None;
    }

    let in_cost = input_cost_per_1m.unwrap_or(0.0);
    let out_cost = output_cost_per_1m.unwrap_or(0.0);
    let cached_in_cost = cached_input_cost_per_1m.unwrap_or(in_cost * 0.25);
    let cached_out_cost = cached_output_cost_per_1m.unwrap_or(out_cost * 0.25);

    let p_total = prompt_tokens.unwrap_or(0).max(0);
    let c_in = cached_input_tokens.unwrap_or(0).max(0).min(p_total);
    let uncached_in = p_total - c_in;

    let c_total = completion_tokens.unwrap_or(0).max(0);
    let c_out = cached_output_tokens.unwrap_or(0).max(0);
    let uncached_out = c_total.saturating_sub(c_out);

    Some(
        (uncached_in as f64 * in_cost
            + c_in as f64 * cached_in_cost
            + uncached_out as f64 * out_cost
            + c_out as f64 * cached_out_cost)
            / 1_000_000.0,
    )
}
