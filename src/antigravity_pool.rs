use std::sync::Arc;

use chrono::{DateTime, Duration, Utc};
use serde_json::{Map, Value};
use tokio::sync::Mutex;
use uuid::Uuid;

use crate::antigravity_local::discover_local_accounts;
use crate::db::models::{
    AntigravityAccount, AntigravityAccountInternal, AntigravityPoolSnapshot,
    AntigravityPoolSummary, AntigravityRotationConfig, AntigravitySimulationInput,
    AntigravitySimulationReport, AntigravitySimulationStep, AntigravitySwitchEvent,
    LocalAccountDiscoveryStatus, LocalAccountSyncReport, UpdateAntigravityQuotaInput,
};
use crate::db::queries::{self, AntigravityAccountRuntimeUpdate};
use crate::db::Database;
use crate::error::GatewayError;
use crate::routing::pattern_matches;

#[derive(Default)]
struct PoolRuntimeState {
    round_robin_cursor: usize,
}

/// Selected Antigravity account credentials for an outbound request.
/// Custom `Debug` prevents leaking raw OAuth access tokens.
#[derive(Clone)]
pub struct SelectedAntigravityAccount {
    pub account_id: String,
    pub account_name: String,
    pub access_token: String,
    pub token_hint: String,
    pub effective_quota: f64,
    pub rotated: bool,
    pub switch_reason: Option<String>,
    pub switch_event: Option<AntigravitySwitchEvent>,
}

impl std::fmt::Debug for SelectedAntigravityAccount {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SelectedAntigravityAccount")
            .field("account_id", &self.account_id)
            .field("account_name", &self.account_name)
            .field("access_token", &"[REDACTED]")
            .field("token_hint", &self.token_hint)
            .field("effective_quota", &self.effective_quota)
            .field("rotated", &self.rotated)
            .field("switch_reason", &self.switch_reason)
            .finish()
    }
}

/// Parsed quota snapshot extracted from Antigravity quota/model endpoints or manual input.
#[derive(Debug, Clone, Default)]
pub struct ParsedQuotaUpdate {
    pub quota_5h_remaining: Option<f64>,
    pub quota_weekly_remaining: Option<f64>,
    pub quota_reset_at: Option<String>,
    pub quota_per_model: Option<Map<String, Value>>,
}

/// Decision returned after reporting an upstream request outcome.
#[derive(Debug, Clone)]
pub struct AccountOutcomeDecision {
    pub should_retry_with_next: bool,
    pub quota_exhausted: bool,
    pub rotated_event: Option<AntigravitySwitchEvent>,
    pub updated_account: Option<AntigravityAccount>,
}

/// Result returned after updating an account's quota manually or via raw JSON payload.
#[derive(Debug, Clone, serde::Serialize)]
pub struct QuotaUpdateResult {
    pub account: AntigravityAccount,
    pub switch_event: Option<AntigravitySwitchEvent>,
    pub parsed_fields: Vec<String>,
}

/// Thread-safe CC Switch-style Antigravity multi-account rotation coordinator.
#[derive(Clone, Default)]
pub struct AntigravityPoolManager {
    runtime: Arc<Mutex<PoolRuntimeState>>,
}

impl AntigravityPoolManager {
    pub fn new() -> Self {
        Self::default()
    }

    /// Compute effective remaining quota fraction (`0.0..=1.0`) for an account and optional model.
    pub fn compute_effective_quota(account: &AntigravityAccount, model: Option<&str>) -> f64 {
        let mut base = account
            .quota_5h_remaining
            .min(account.quota_weekly_remaining)
            .clamp(0.0, 1.0);

        if let (Some(m), Some(Value::Object(map))) = (
            model.map(str::trim).filter(|s| !s.is_empty()),
            account.quota_per_model.as_ref(),
        ) {
            for (k, v) in map {
                if let Some(frac) = v.as_f64() {
                    if k.eq_ignore_ascii_case(m) || pattern_matches(k, m) {
                        base = base.min(frac.clamp(0.0, 1.0));
                    }
                }
            }
        }
        base.clamp(0.0, 1.0)
    }

    /// Parse quota fields from `retrieveUserQuotaSummary`, `fetchAvailableModels`, or direct JSON.
    pub fn parse_antigravity_quota_payload(body: &[u8]) -> Option<ParsedQuotaUpdate> {
        let json: Value = serde_json::from_slice(body).ok()?;
        let mut out = ParsedQuotaUpdate::default();
        let mut per_model = Map::new();
        let mut touched = false;

        // 1. Direct normalized keys
        if let Some(q5) = json.get("quota_5h_remaining").and_then(|v| v.as_f64()) {
            out.quota_5h_remaining = Some(q5.clamp(0.0, 1.0));
            touched = true;
        }
        if let Some(qw) = json.get("quota_weekly_remaining").and_then(|v| v.as_f64()) {
            out.quota_weekly_remaining = Some(qw.clamp(0.0, 1.0));
            touched = true;
        }
        if let Some(rf) = json.get("remainingFraction").and_then(|v| v.as_f64()) {
            let clamped = rf.clamp(0.0, 1.0);
            out.quota_5h_remaining = Some(
                out.quota_5h_remaining
                    .map(|p| p.min(clamped))
                    .unwrap_or(clamped),
            );
            touched = true;
        }
        if let Some(rt) = json
            .get("reset_time")
            .or_else(|| json.get("resetTime"))
            .or_else(|| json.get("quota_reset_at"))
            .and_then(|v| v.as_str())
            .filter(|s| !s.trim().is_empty())
        {
            out.quota_reset_at = Some(rt.trim().to_string());
        }
        if let Some(Value::Object(pm)) = json.get("quota_per_model") {
            for (k, v) in pm {
                if let Some(f) = v.as_f64() {
                    per_model.insert(k.clone(), Value::from(f.clamp(0.0, 1.0)));
                    touched = true;
                }
            }
        }

        // 2. `retrieveUserQuotaSummary` shape: modelGroups[].buckets[] | buckets[] | quotaBuckets[]
        let mut buckets: Vec<&Value> = Vec::new();
        if let Some(groups) = json.get("modelGroups").and_then(|v| v.as_array()) {
            for g in groups {
                if let Some(bs) = g.get("buckets").and_then(|v| v.as_array()) {
                    buckets.extend(bs.iter());
                }
            }
        }
        for top_key in ["buckets", "quotaBuckets"] {
            if let Some(bs) = json.get(top_key).and_then(|v| v.as_array()) {
                buckets.extend(bs.iter());
            }
        }
        for b in buckets {
            let Some(frac) = b
                .get("remainingFraction")
                .or_else(|| b.get("remaining_fraction"))
                .and_then(|v| v.as_f64())
                .map(|f| f.clamp(0.0, 1.0))
            else {
                continue;
            };
            let bucket_id = b
                .get("bucketId")
                .or_else(|| b.get("bucket_id"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            let window = b
                .get("window")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_ascii_lowercase();

            if window.contains("week") || bucket_id.contains("week") {
                out.quota_weekly_remaining = Some(
                    out.quota_weekly_remaining
                        .map(|p| p.min(frac))
                        .unwrap_or(frac),
                );
            } else {
                out.quota_5h_remaining = Some(
                    out.quota_5h_remaining
                        .map(|p| p.min(frac))
                        .unwrap_or(frac),
                );
            }
            if out.quota_reset_at.is_none() {
                if let Some(rt) = b
                    .get("resetTime")
                    .or_else(|| b.get("reset_time"))
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.trim().is_empty())
                {
                    out.quota_reset_at = Some(rt.trim().to_string());
                }
            }
            touched = true;
        }

        // 3. `fetchAvailableModels` shape: { models: { "<model>": { quotaInfo: { remainingFraction, resetTime } } } }
        if let Some(Value::Object(models)) = json.get("models") {
            for (model_id, meta) in models {
                if let Some(qi) = meta.get("quotaInfo").or_else(|| meta.get("quota_info")) {
                    if let Some(frac) = qi
                        .get("remainingFraction")
                        .or_else(|| qi.get("remaining_fraction"))
                        .and_then(|v| v.as_f64())
                        .map(|f| f.clamp(0.0, 1.0))
                    {
                        per_model.insert(model_id.clone(), Value::from(frac));
                        out.quota_5h_remaining = Some(
                            out.quota_5h_remaining
                                .map(|p| p.min(frac))
                                .unwrap_or(frac),
                        );
                        if out.quota_reset_at.is_none() {
                            if let Some(rt) = qi
                                .get("resetTime")
                                .or_else(|| qi.get("reset_time"))
                                .and_then(|v| v.as_str())
                                .filter(|s| !s.trim().is_empty())
                            {
                                out.quota_reset_at = Some(rt.trim().to_string());
                            }
                        }
                        touched = true;
                    }
                }
            }
        }

        if !per_model.is_empty() {
            out.quota_per_model = Some(per_model);
        }

        if touched {
            Some(out)
        } else {
            None
        }
    }

    /// Returns true if an upstream response signals quota exhaustion / rate-limiting.
    pub fn is_quota_exhausted_response(status_code: u16, body: Option<&[u8]>) -> bool {
        if status_code == 429 {
            return true;
        }
        if let Some(bytes) = body {
            let text = String::from_utf8_lossy(bytes).to_ascii_lowercase();
            if text.contains("resource_exhausted")
                || text.contains("quotaexceeded")
                || text.contains("quota_exceeded")
                || text.contains("rate_limit_exceeded")
                || text.contains("insufficient_quota")
            {
                return true;
            }
        }
        false
    }

    fn is_in_cooldown(account: &AntigravityAccount, now: DateTime<Utc>) -> bool {
        let Some(ref cd) = account.cooldown_until else {
            return false;
        };
        if let Ok(dt) = DateTime::parse_from_rfc3339(cd) {
            return dt.with_timezone(&Utc) > now;
        }
        false
    }

    fn derive_non_active_status(
        acct: &AntigravityAccount,
        cfg: &AntigravityRotationConfig,
        now: DateTime<Utc>,
    ) -> &'static str {
        if !acct.enabled {
            "disabled"
        } else if Self::is_in_cooldown(acct, now) {
            if acct.status == "rate_limited" {
                "rate_limited"
            } else {
                "cooldown"
            }
        } else if Self::compute_effective_quota(acct, None) <= cfg.low_quota_threshold {
            "low_quota"
        } else {
            "standby"
        }
    }

    /// Select the next Antigravity account according to CC Switch-style priority failover,
    /// `highest_quota`, or `round_robin`, persisting any switch event to SQLite.
    pub async fn select_account(
        &self,
        db: &Database,
        model: Option<&str>,
        request_id: Option<&str>,
        exclude_ids: &[String],
    ) -> Result<Option<SelectedAntigravityAccount>, GatewayError> {
        let mut rt = self.runtime.lock().await;
        let model_owned = model.map(str::to_string);
        let req_id_owned = request_id.map(str::to_string);
        let excludes = exclude_ids.to_vec();
        let rr_cursor = rt.round_robin_cursor;

        let (result, next_rr_cursor) = db
            .run(move |conn| {
                let cfg = queries::get_antigravity_rotation_config(conn)?;
                if !cfg.enabled {
                    return Ok((None, rr_cursor));
                }
                let mut accounts = queries::list_antigravity_accounts_internal(conn)?;
                if accounts.is_empty() {
                    return Ok((None, rr_cursor));
                }
                let now = Utc::now();

                // Clear expired cooldowns so recovered accounts re-enter rotation seamlessly
                for item in &mut accounts {
                    if item.account.cooldown_until.is_some()
                        && !Self::is_in_cooldown(&item.account, now)
                    {
                        let new_status = if !item.account.enabled {
                            "disabled"
                        } else if Self::compute_effective_quota(
                            &item.account,
                            model_owned.as_deref(),
                        ) <= cfg.low_quota_threshold
                        {
                            "low_quota"
                        } else {
                            "standby"
                        };
                        let _ = queries::update_antigravity_account_runtime_state(
                            conn,
                            &item.account.id,
                            &AntigravityAccountRuntimeUpdate {
                                status: Some(new_status.to_string()),
                                cooldown_until: Some(None),
                                consecutive_errors: Some(0),
                                ..Default::default()
                            },
                        )?;
                        item.account.cooldown_until = None;
                        item.account.consecutive_errors = 0;
                        item.account.status = new_status.to_string();
                    }
                }

                let active_id = cfg.active_account_id.clone();
                let current_active = active_id
                    .as_deref()
                    .and_then(|aid| accounts.iter().find(|a| a.account.id == aid))
                    .cloned();

                let candidates: Vec<&AntigravityAccountInternal> = accounts
                    .iter()
                    .filter(|a| {
                        a.account.enabled
                            && !excludes.iter().any(|ex| ex == &a.account.id)
                            && !Self::is_in_cooldown(&a.account, now)
                            && a.account.consecutive_errors < cfg.max_consecutive_errors
                    })
                    .collect();

                if candidates.is_empty() {
                    return Ok((None, rr_cursor));
                }

                let mut new_cursor = rr_cursor;
                let chosen: &AntigravityAccountInternal = match cfg.strategy.as_str() {
                    "highest_quota" => candidates
                        .iter()
                        .copied()
                        .max_by(|a, b| {
                            let qa = Self::compute_effective_quota(
                                &a.account,
                                model_owned.as_deref(),
                            );
                            let qb = Self::compute_effective_quota(
                                &b.account,
                                model_owned.as_deref(),
                            );
                            qa.partial_cmp(&qb)
                                .unwrap_or(std::cmp::Ordering::Equal)
                                .then_with(|| b.account.priority.cmp(&a.account.priority))
                        })
                        .expect("non-empty candidates"),
                    "round_robin" => {
                        let healthy: Vec<&AntigravityAccountInternal> = candidates
                            .iter()
                            .copied()
                            .filter(|a| {
                                Self::compute_effective_quota(&a.account, model_owned.as_deref())
                                    > cfg.low_quota_threshold
                            })
                            .collect();
                        if !healthy.is_empty() {
                            let idx = rr_cursor % healthy.len();
                            new_cursor = rr_cursor.wrapping_add(1);
                            healthy[idx]
                        } else {
                            candidates
                                .iter()
                                .copied()
                                .max_by(|a, b| {
                                    let qa = Self::compute_effective_quota(
                                        &a.account,
                                        model_owned.as_deref(),
                                    );
                                    let qb = Self::compute_effective_quota(
                                        &b.account,
                                        model_owned.as_deref(),
                                    );
                                    qa.partial_cmp(&qb)
                                        .unwrap_or(std::cmp::Ordering::Equal)
                                        .then_with(|| b.account.priority.cmp(&a.account.priority))
                                })
                                .expect("non-empty candidates")
                        }
                    }
                    _ => {
                        // CC Switch-style sticky priority failover queue:
                        // Stay on current active account while healthy & above low_quota_threshold.
                        let sticky = active_id.as_deref().and_then(|aid| {
                            candidates.iter().copied().find(|a| {
                                a.account.id == aid
                                    && Self::compute_effective_quota(
                                        &a.account,
                                        model_owned.as_deref(),
                                    ) > cfg.low_quota_threshold
                            })
                        });
                        if let Some(s) = sticky {
                            s
                        } else {
                            let first_healthy = candidates.iter().copied().find(|a| {
                                Self::compute_effective_quota(&a.account, model_owned.as_deref())
                                    > cfg.low_quota_threshold
                            });
                            first_healthy.unwrap_or_else(|| {
                                // All candidates are <= low_quota_threshold: pick highest remaining quota
                                candidates
                                    .iter()
                                    .copied()
                                    .max_by(|a, b| {
                                        let qa = Self::compute_effective_quota(
                                            &a.account,
                                            model_owned.as_deref(),
                                        );
                                        let qb = Self::compute_effective_quota(
                                            &b.account,
                                            model_owned.as_deref(),
                                        );
                                        qa.partial_cmp(&qb)
                                            .unwrap_or(std::cmp::Ordering::Equal)
                                            .then_with(|| {
                                                b.account.priority.cmp(&a.account.priority)
                                            })
                                    })
                                    .expect("non-empty candidates")
                            })
                        }
                    }
                };

                let chosen_id = chosen.account.id.clone();
                let chosen_name = chosen.account.name.clone();
                let chosen_token = chosen.access_token.clone();
                let chosen_hint = chosen.account.token_hint.clone();
                let chosen_quota =
                    Self::compute_effective_quota(&chosen.account, model_owned.as_deref());

                let switched = active_id.as_deref() != Some(chosen_id.as_str());
                let mut switch_reason: Option<String> = None;
                let mut switch_event: Option<AntigravitySwitchEvent> = None;

                if switched {
                    let (reason, trigger_quota_before, from_id, from_name, detail) =
                        match current_active {
                            Some(prev) => {
                                let pq = Self::compute_effective_quota(
                                    &prev.account,
                                    model_owned.as_deref(),
                                );
                                let reason_str = if !prev.account.enabled {
                                    "account_disabled"
                                } else if prev.account.status == "rate_limited" {
                                    "rate_limited_429"
                                } else if Self::is_in_cooldown(&prev.account, now)
                                    || prev.account.consecutive_errors >= cfg.max_consecutive_errors
                                {
                                    "consecutive_errors"
                                } else if pq <= cfg.low_quota_threshold {
                                    "low_quota"
                                } else if cfg.strategy == "round_robin" {
                                    "round_robin"
                                } else if cfg.strategy == "highest_quota" {
                                    "highest_quota"
                                } else {
                                    "priority_rebalance"
                                };
                                let d = format!(
                                    "Auto-switched from '{}' ({:.1}%) to '{}' ({:.1}%) [reason={reason_str}, strategy={}]",
                                    prev.account.name,
                                    pq * 100.0,
                                    chosen_name,
                                    chosen_quota * 100.0,
                                    cfg.strategy
                                );
                                (
                                    reason_str.to_string(),
                                    Some(pq),
                                    Some(prev.account.id),
                                    Some(prev.account.name),
                                    d,
                                )
                            }
                            None => (
                                "initial_selection".to_string(),
                                None,
                                None,
                                None,
                                format!(
                                    "Initial selection: '{}' ({:.1}%, priority={})",
                                    chosen_name,
                                    chosen_quota * 100.0,
                                    chosen.account.priority
                                ),
                            ),
                        };

                    let ev = AntigravitySwitchEvent {
                        id: format!("ag-sw-{}", &Uuid::new_v4().to_string()[..12]),
                        created_at: now.to_rfc3339(),
                        from_account_id: from_id.clone(),
                        from_account_name: from_name,
                        to_account_id: chosen_id.clone(),
                        to_account_name: chosen_name.clone(),
                        reason: reason.clone(),
                        trigger_quota_before,
                        target_quota_after: Some(chosen_quota),
                        model: model_owned.clone(),
                        request_id: req_id_owned.clone(),
                        detail,
                    };

                    queries::set_antigravity_active_account_id(conn, Some(&chosen_id))?;
                    if let Some(prev_id) = from_id {
                        if let Some(prev_acct) = accounts.iter().find(|a| a.account.id == prev_id) {
                            let prev_status =
                                Self::derive_non_active_status(&prev_acct.account, &cfg, now);
                            let _ = queries::update_antigravity_account_runtime_state(
                                conn,
                                &prev_id,
                                &AntigravityAccountRuntimeUpdate {
                                    status: Some(prev_status.to_string()),
                                    ..Default::default()
                                },
                            )?;
                        }
                    }
                    let _ = queries::update_antigravity_account_runtime_state(
                        conn,
                        &chosen_id,
                        &AntigravityAccountRuntimeUpdate {
                            status: Some("active".to_string()),
                            add_switches_in: 1,
                            ..Default::default()
                        },
                    )?;
                    queries::insert_antigravity_switch_event(conn, &ev)?;
                    switch_reason = Some(reason);
                    switch_event = Some(ev);
                }

                Ok((
                    Some(SelectedAntigravityAccount {
                        account_id: chosen_id,
                        account_name: chosen_name,
                        access_token: chosen_token,
                        token_hint: chosen_hint,
                        effective_quota: chosen_quota,
                        rotated: switched,
                        switch_reason,
                        switch_event,
                    }),
                    new_cursor,
                ))
            })
            .await?;

        rt.round_robin_cursor = next_rr_cursor;
        Ok(result)
    }

    /// Report the outcome of a proxied / TUN Antigravity request for `account_id`.
    /// Handles 429 cooldown + failover, consecutive-error circuit breaking, passive quota sync,
    /// optional per-request decay estimation, and proactive low-quota rotation.
    #[allow(clippy::too_many_arguments)]
    pub async fn report_request_outcome(
        &self,
        db: &Database,
        account_id: &str,
        status_code: u16,
        header_quota_remaining: Option<f64>,
        response_body: Option<&[u8]>,
        model: Option<&str>,
        request_id: Option<&str>,
    ) -> Result<AccountOutcomeDecision, GatewayError> {
        let acct_id = account_id.to_string();
        let body_vec = response_body.map(|b| b.to_vec());
        let model_owned = model.map(str::to_string);

        let (decision, need_rotate_excluding) = db
            .run(move |conn| {
                let cfg = queries::get_antigravity_rotation_config(conn)?;
                let Some(existing) = queries::get_antigravity_account_internal(conn, &acct_id)?
                else {
                    return Ok((
                        AccountOutcomeDecision {
                            should_retry_with_next: false,
                            quota_exhausted: false,
                            rotated_event: None,
                            updated_account: None,
                        },
                        None,
                    ));
                };
                let now = Utc::now();
                let body_slice = body_vec.as_deref();
                let quota_exhausted = Self::is_quota_exhausted_response(status_code, body_slice);

                if quota_exhausted {
                    let cd_until =
                        (now + Duration::seconds(cfg.cooldown_seconds_on_429 as i64)).to_rfc3339();
                    let err_msg = format!("HTTP {status_code} quota exhausted / rate limited");
                    let updated = queries::update_antigravity_account_runtime_state(
                        conn,
                        &acct_id,
                        &AntigravityAccountRuntimeUpdate {
                            status: Some("rate_limited".to_string()),
                            cooldown_until: Some(Some(cd_until)),
                            consecutive_errors: Some(existing.account.consecutive_errors + 1),
                            last_error: Some(Some(err_msg)),
                            add_requests: 1,
                            set_last_used_now: true,
                            ..Default::default()
                        },
                    )?;
                    return Ok((
                        AccountOutcomeDecision {
                            should_retry_with_next: cfg.enabled && cfg.auto_retry_on_429,
                            quota_exhausted: true,
                            rotated_event: None,
                            updated_account: updated,
                        },
                        if cfg.enabled {
                            Some(acct_id)
                        } else {
                            None
                        },
                    ));
                }

                if status_code == 401 || status_code == 403 || status_code >= 500 {
                    let next_errs = existing.account.consecutive_errors + 1;
                    let trip = next_errs >= cfg.max_consecutive_errors;
                    let cd_until = if trip {
                        Some(Some(
                            (now + Duration::seconds(cfg.cooldown_seconds_on_429 as i64))
                                .to_rfc3339(),
                        ))
                    } else {
                        None
                    };
                    let status_upd = if trip {
                        Some("cooldown".to_string())
                    } else {
                        None
                    };
                    let updated = queries::update_antigravity_account_runtime_state(
                        conn,
                        &acct_id,
                        &AntigravityAccountRuntimeUpdate {
                            status: status_upd,
                            cooldown_until: cd_until,
                            consecutive_errors: Some(next_errs),
                            last_error: Some(Some(format!("Upstream HTTP {status_code}"))),
                            add_requests: 1,
                            set_last_used_now: true,
                            ..Default::default()
                        },
                    )?;
                    return Ok((
                        AccountOutcomeDecision {
                            should_retry_with_next: cfg.enabled && trip && cfg.auto_retry_on_429,
                            quota_exhausted: false,
                            rotated_event: None,
                            updated_account: updated,
                        },
                        if cfg.enabled && trip {
                            Some(acct_id)
                        } else {
                            None
                        },
                    ));
                }

                // 2xx success path: update counters + passive quota sync + optional decay estimate
                let mut q5 = existing.account.quota_5h_remaining;
                let mut qw = existing.account.quota_weekly_remaining;
                let mut reset_at_upd: Option<Option<String>> = None;
                let mut per_model_upd: Option<Option<String>> = None;
                let mut quota_checked = false;

                if let Some(hq) = header_quota_remaining {
                    q5 = hq.clamp(0.0, 1.0);
                    quota_checked = true;
                }
                if cfg.auto_sync_quota_from_responses {
                    if let Some(bytes) = body_slice {
                        if let Some(parsed) = Self::parse_antigravity_quota_payload(bytes) {
                            if let Some(p5) = parsed.quota_5h_remaining {
                                q5 = p5;
                            }
                            if let Some(pw) = parsed.quota_weekly_remaining {
                                qw = pw;
                            }
                            if let Some(rt) = parsed.quota_reset_at {
                                reset_at_upd = Some(Some(rt));
                            }
                            if let Some(pm) = parsed.quota_per_model {
                                let mut merged = match &existing.account.quota_per_model {
                                    Some(Value::Object(m)) => m.clone(),
                                    _ => Map::new(),
                                };
                                for (k, v) in pm {
                                    merged.insert(k, v);
                                }
                                per_model_upd = Some(serde_json::to_string(&merged).ok());
                            }
                            quota_checked = true;
                        }
                    }
                }
                if !quota_checked && cfg.quota_decay_per_request_estimate > 0.0 {
                    q5 = (q5 - cfg.quota_decay_per_request_estimate).max(0.0);
                    quota_checked = true;
                }

                let mut temp_acct = existing.account.clone();
                temp_acct.quota_5h_remaining = q5;
                temp_acct.quota_weekly_remaining = qw;
                if let Some(Some(ref pm_str)) = per_model_upd {
                    temp_acct.quota_per_model = serde_json::from_str::<Value>(pm_str).ok();
                }
                let eff_after =
                    Self::compute_effective_quota(&temp_acct, model_owned.as_deref());
                let is_low = eff_after <= cfg.low_quota_threshold;
                let new_status = if is_low {
                    "low_quota".to_string()
                } else if cfg.active_account_id.as_deref() == Some(acct_id.as_str()) {
                    "active".to_string()
                } else {
                    "standby".to_string()
                };

                let updated = queries::update_antigravity_account_runtime_state(
                    conn,
                    &acct_id,
                    &AntigravityAccountRuntimeUpdate {
                        status: Some(new_status),
                        quota_5h_remaining: Some(q5),
                        quota_weekly_remaining: Some(qw),
                        quota_reset_at: reset_at_upd,
                        quota_per_model_json: per_model_upd,
                        cooldown_until: Some(None),
                        consecutive_errors: Some(0),
                        last_error: Some(None),
                        add_requests: 1,
                        set_last_used_now: true,
                        set_last_quota_checked_now: quota_checked,
                        ..Default::default()
                    },
                )?;

                let should_proactively_rotate = cfg.enabled
                    && is_low
                    && cfg.active_account_id.as_deref() == Some(acct_id.as_str());

                Ok((
                    AccountOutcomeDecision {
                        should_retry_with_next: false,
                        quota_exhausted: false,
                        rotated_event: None,
                        updated_account: updated,
                    },
                    if should_proactively_rotate {
                        Some(acct_id)
                    } else {
                        None
                    },
                ))
            })
            .await?;

        let mut final_decision = decision;
        if let Some(excluded) = need_rotate_excluding {
            if let Ok(Some(next)) = self
                .select_account(db, model, request_id, &[excluded])
                .await
            {
                final_decision.rotated_event = next.switch_event;
            }
        }
        Ok(final_decision)
    }

    /// Manually update an account's quota (direct fields or raw Antigravity quota JSON)
    /// and immediately auto-rotate if the active account drops to or below `low_quota_threshold`.
    pub async fn update_account_quota(
        &self,
        db: &Database,
        account_id: &str,
        input: &UpdateAntigravityQuotaInput,
    ) -> Result<QuotaUpdateResult, GatewayError> {
        let acct_id = account_id.to_string();
        let inp = input.clone();

        let (updated, should_rotate) = db
            .run(move |conn| {
                let cfg = queries::get_antigravity_rotation_config(conn)?;
                let existing = queries::get_antigravity_account_internal(conn, &acct_id)?
                    .ok_or_else(|| {
                        GatewayError::NotFound(format!("Antigravity account '{acct_id}' not found"))
                    })?;

                let mut parsed_fields = Vec::new();
                let mut q5 = existing.account.quota_5h_remaining;
                let mut qw = existing.account.quota_weekly_remaining;
                let mut reset_at_upd: Option<Option<String>> = None;
                let mut per_model_upd: Option<Option<String>> = None;

                if let Some(ref raw_json) = inp.raw_quota_response {
                    let bytes = serde_json::to_vec(raw_json).unwrap_or_default();
                    if let Some(p) = Self::parse_antigravity_quota_payload(&bytes) {
                        if let Some(v) = p.quota_5h_remaining {
                            q5 = v;
                            parsed_fields.push("quota_5h_remaining".to_string());
                        }
                        if let Some(v) = p.quota_weekly_remaining {
                            qw = v;
                            parsed_fields.push("quota_weekly_remaining".to_string());
                        }
                        if let Some(rt) = p.quota_reset_at {
                            reset_at_upd = Some(Some(rt));
                            parsed_fields.push("quota_reset_at".to_string());
                        }
                        if let Some(pm) = p.quota_per_model {
                            per_model_upd = Some(serde_json::to_string(&pm).ok());
                            parsed_fields.push("quota_per_model".to_string());
                        }
                    }
                }
                if let Some(v) = inp.quota_5h_remaining {
                    q5 = v.clamp(0.0, 1.0);
                    parsed_fields.push("quota_5h_remaining".to_string());
                }
                if let Some(v) = inp.quota_weekly_remaining {
                    qw = v.clamp(0.0, 1.0);
                    parsed_fields.push("quota_weekly_remaining".to_string());
                }
                if let Some(ref rt) = inp.quota_reset_at {
                    reset_at_upd = Some(Some(rt.trim().to_string()));
                    parsed_fields.push("quota_reset_at".to_string());
                }
                if let Some(ref pm) = inp.quota_per_model {
                    per_model_upd = Some(serde_json::to_string(pm).ok());
                    parsed_fields.push("quota_per_model".to_string());
                }

                let eff = q5.min(qw);
                let is_low = eff <= cfg.low_quota_threshold;
                let status = if !existing.account.enabled {
                    "disabled"
                } else if is_low {
                    "low_quota"
                } else if cfg.active_account_id.as_deref() == Some(existing.account.id.as_str()) {
                    "active"
                } else {
                    "standby"
                };

                let updated = queries::update_antigravity_account_runtime_state(
                    conn,
                    &existing.account.id,
                    &AntigravityAccountRuntimeUpdate {
                        status: Some(status.to_string()),
                        quota_5h_remaining: Some(q5),
                        quota_weekly_remaining: Some(qw),
                        quota_reset_at: reset_at_upd,
                        quota_per_model_json: per_model_upd,
                        set_last_quota_checked_now: true,
                        ..Default::default()
                    },
                )?
                .ok_or_else(|| GatewayError::NotFound("Antigravity account not found".to_string()))?;

                let rotate_from = if cfg.enabled
                    && is_low
                    && cfg.active_account_id.as_deref() == Some(existing.account.id.as_str())
                {
                    Some(existing.account.id)
                } else {
                    None
                };

                Ok(((updated, parsed_fields), rotate_from))
            })
            .await?;

        let mut switch_event = None;
        let mut final_acct = updated.0;
        if let Some(prev_id) = should_rotate {
            if let Ok(Some(next)) = self.select_account(db, None, None, &[prev_id]).await {
                switch_event = next.switch_event;
                let acct_lookup = final_acct.id.clone();
                if let Ok(Some(fresh)) = db
                    .run(move |conn| {
                        Ok(queries::get_antigravity_account_internal(conn, &acct_lookup)?
                            .map(|i| i.account))
                    })
                    .await
                {
                    final_acct = fresh;
                }
            }
        }

        Ok(QuotaUpdateResult {
            account: final_acct,
            switch_event,
            parsed_fields: updated.1,
        })
    }

    pub async fn manual_switch(
        &self,
        db: &Database,
        target_account_id: &str,
        reason: Option<&str>,
    ) -> Result<AntigravitySwitchEvent, GatewayError> {
        let target_id = target_account_id.to_string();
        let reason_str = reason.unwrap_or("manual").to_string();
        db.run(move |conn| {
            let cfg = queries::get_antigravity_rotation_config(conn)?;
            let target = queries::get_antigravity_account_internal(conn, &target_id)?
                .ok_or_else(|| {
                    GatewayError::NotFound(format!("Antigravity account '{target_id}' not found"))
                })?;
            let prev = cfg
                .active_account_id
                .as_deref()
                .and_then(|aid| queries::get_antigravity_account_internal(conn, aid).ok().flatten());
            let now = Utc::now();

            queries::set_antigravity_active_account_id(conn, Some(&target.account.id))?;
            if let Some(ref p) = prev {
                if p.account.id != target.account.id {
                    let prev_status = Self::derive_non_active_status(&p.account, &cfg, now);
                    let _ = queries::update_antigravity_account_runtime_state(
                        conn,
                        &p.account.id,
                        &AntigravityAccountRuntimeUpdate {
                            status: Some(prev_status.to_string()),
                            ..Default::default()
                        },
                    )?;
                }
            }
            let _ = queries::update_antigravity_account_runtime_state(
                conn,
                &target.account.id,
                &AntigravityAccountRuntimeUpdate {
                    status: Some("active".to_string()),
                    cooldown_until: Some(None),
                    consecutive_errors: Some(0),
                    add_switches_in: 1,
                    ..Default::default()
                },
            )?;

            let ev = AntigravitySwitchEvent {
                id: format!("ag-sw-{}", &Uuid::new_v4().to_string()[..12]),
                created_at: now.to_rfc3339(),
                from_account_id: prev.as_ref().map(|p| p.account.id.clone()),
                from_account_name: prev.as_ref().map(|p| p.account.name.clone()),
                to_account_id: target.account.id.clone(),
                to_account_name: target.account.name.clone(),
                reason: reason_str.clone(),
                trigger_quota_before: prev.as_ref().map(|p| p.account.effective_quota),
                target_quota_after: Some(target.account.effective_quota),
                model: None,
                request_id: None,
                detail: format!(
                    "Manual switch to '{}' ({:.1}%) [reason={reason_str}]",
                    target.account.name,
                    target.account.effective_quota * 100.0
                ),
            };
            queries::insert_antigravity_switch_event(conn, &ev)?;
            Ok(ev)
        })
        .await
    }

    pub async fn force_rotate(
        &self,
        db: &Database,
        reason: Option<&str>,
    ) -> Result<Option<AntigravitySwitchEvent>, GatewayError> {
        let cfg = db
            .run(|conn| queries::get_antigravity_rotation_config(conn))
            .await?;
        let excludes = match cfg.active_account_id {
            Some(id) => vec![id],
            None => Vec::new(),
        };
        if !cfg.enabled {
            // Temporarily rotate even when auto-rotation toggle is off if user explicitly clicked Force Rotate
            let accounts = db
                .run(|conn| queries::list_antigravity_accounts(conn))
                .await?;
            let candidate = accounts
                .into_iter()
                .find(|a| a.enabled && !excludes.iter().any(|ex| ex == &a.id));
            if let Some(c) = candidate {
                let ev = self
                    .manual_switch(db, &c.id, Some(reason.unwrap_or("manual_rotate")))
                    .await?;
                return Ok(Some(ev));
            }
            return Ok(None);
        }
        let selected = self.select_account(db, None, None, &excludes).await?;
        Ok(selected.and_then(|s| s.switch_event))
    }

    pub async fn reset_account_cooldown(
        &self,
        db: &Database,
        account_id: &str,
    ) -> Result<AntigravityAccount, GatewayError> {
        let id = account_id.to_string();
        db.run(move |conn| {
            let cfg = queries::get_antigravity_rotation_config(conn)?;
            let existing = queries::get_antigravity_account_internal(conn, &id)?
                .ok_or_else(|| {
                    GatewayError::NotFound(format!("Antigravity account '{id}' not found"))
                })?;
            let new_status = if !existing.account.enabled {
                "disabled"
            } else if cfg.active_account_id.as_deref() == Some(existing.account.id.as_str()) {
                "active"
            } else if existing.account.effective_quota <= cfg.low_quota_threshold {
                "low_quota"
            } else {
                "standby"
            };
            queries::update_antigravity_account_runtime_state(
                conn,
                &existing.account.id,
                &AntigravityAccountRuntimeUpdate {
                    status: Some(new_status.to_string()),
                    cooldown_until: Some(None),
                    consecutive_errors: Some(0),
                    last_error: Some(None),
                    ..Default::default()
                },
            )?
            .ok_or_else(|| GatewayError::NotFound("Antigravity account not found".to_string()))
        })
        .await
    }

    pub async fn get_snapshot(
        &self,
        db: &Database,
        switch_limit: usize,
    ) -> Result<AntigravityPoolSnapshot, GatewayError> {
        db.run(move |conn| {
            let config = queries::get_antigravity_rotation_config(conn)?;
            let accounts = queries::list_antigravity_accounts(conn)?;
            let recent_switches = queries::list_antigravity_switch_events(conn, switch_limit)?;
            let active_account = accounts.iter().find(|a| a.is_active).cloned();
            let now = Utc::now();

            let total_accounts = accounts.len();
            let enabled_accounts = accounts.iter().filter(|a| a.enabled).count();
            let cooldown_accounts = accounts
                .iter()
                .filter(|a| a.enabled && Self::is_in_cooldown(a, now))
                .count();
            let low_quota_accounts = accounts
                .iter()
                .filter(|a| {
                    a.enabled
                        && !Self::is_in_cooldown(a, now)
                        && a.effective_quota <= config.low_quota_threshold
                })
                .count();
            let healthy_accounts = accounts
                .iter()
                .filter(|a| {
                    a.enabled
                        && !Self::is_in_cooldown(a, now)
                        && a.effective_quota > config.low_quota_threshold
                })
                .count();
            let avg_q = if enabled_accounts > 0 {
                accounts
                    .iter()
                    .filter(|a| a.enabled)
                    .map(|a| a.effective_quota)
                    .sum::<f64>()
                    / enabled_accounts as f64
            } else {
                0.0
            };

            Ok(AntigravityPoolSnapshot {
                config,
                accounts,
                active_account,
                summary: AntigravityPoolSummary {
                    total_accounts,
                    enabled_accounts,
                    healthy_accounts,
                    low_quota_accounts,
                    cooldown_accounts,
                    total_switches: recent_switches.len(),
                    average_effective_quota: (avg_q * 1000.0).round() / 1000.0,
                },
                recent_switches,
            })
        })
        .await
    }

    /// Pure in-memory simulation of multi-account low-quota auto-rotation & 429 failover.
    /// Never mutates SQLite accounts.
    pub fn run_simulation(&self, input: &AntigravitySimulationInput) -> AntigravitySimulationReport {
        #[derive(Clone)]
        struct SimAcct {
            name: String,
            priority: i64,
            quota: f64,
            cooldown_steps: usize,
        }

        let mut accts: Vec<SimAcct> = if input.accounts.is_empty() {
            vec![
                SimAcct {
                    name: "Account-A (P1)".to_string(),
                    priority: 10,
                    quota: 0.45,
                    cooldown_steps: 0,
                },
                SimAcct {
                    name: "Account-B (P2)".to_string(),
                    priority: 20,
                    quota: 0.55,
                    cooldown_steps: 0,
                },
                SimAcct {
                    name: "Account-C (P3)".to_string(),
                    priority: 30,
                    quota: 0.80,
                    cooldown_steps: 0,
                },
            ]
        } else {
            input
                .accounts
                .iter()
                .map(|a| SimAcct {
                    name: a.name.clone(),
                    priority: a.priority,
                    quota: a.initial_quota.clamp(0.0, 1.0),
                    cooldown_steps: 0,
                })
                .collect()
        };
        accts.sort_by_key(|a| a.priority);

        let threshold = input.low_quota_threshold.clamp(0.0, 0.99);
        let drain = input.drain_per_request.clamp(0.0, 1.0);
        let strategy = input.strategy.trim().to_ascii_lowercase();
        let req_count = input.request_count.clamp(1, 100);

        let mut active_idx: Option<usize> = None;
        let mut rr_cursor = 0usize;
        let mut total_switches = 0usize;
        let mut steps = Vec::with_capacity(req_count);

        let pick_idx = |accts: &[SimAcct],
                        active: Option<usize>,
                        exclude: Option<usize>,
                        rr: &mut usize|
         -> Option<usize> {
            let candidates: Vec<usize> = (0..accts.len())
                .filter(|&i| Some(i) != exclude && accts[i].cooldown_steps == 0)
                .collect();
            if candidates.is_empty() {
                return None;
            }
            match strategy.as_str() {
                "highest_quota" => candidates.into_iter().max_by(|&a, &b| {
                    accts[a]
                        .quota
                        .partial_cmp(&accts[b].quota)
                        .unwrap_or(std::cmp::Ordering::Equal)
                        .then_with(|| accts[b].priority.cmp(&accts[a].priority))
                }),
                "round_robin" => {
                    let healthy: Vec<usize> = candidates
                        .iter()
                        .copied()
                        .filter(|&i| accts[i].quota > threshold)
                        .collect();
                    if !healthy.is_empty() {
                        let chosen = healthy[*rr % healthy.len()];
                        *rr = rr.wrapping_add(1);
                        Some(chosen)
                    } else {
                        candidates.into_iter().max_by(|&a, &b| {
                            accts[a]
                                .quota
                                .partial_cmp(&accts[b].quota)
                                .unwrap_or(std::cmp::Ordering::Equal)
                        })
                    }
                }
                _ => {
                    if let Some(ai) = active {
                        if candidates.contains(&ai) && accts[ai].quota > threshold {
                            return Some(ai);
                        }
                    }
                    candidates
                        .iter()
                        .copied()
                        .find(|&i| accts[i].quota > threshold)
                        .or_else(|| {
                            candidates.into_iter().max_by(|&a, &b| {
                                accts[a]
                                    .quota
                                    .partial_cmp(&accts[b].quota)
                                    .unwrap_or(std::cmp::Ordering::Equal)
                                    .then_with(|| accts[b].priority.cmp(&accts[a].priority))
                            })
                        })
                }
            }
        };

        for idx in 1..=req_count {
            for a in &mut accts {
                if a.cooldown_steps > 0 {
                    a.cooldown_steps -= 1;
                }
            }

            let Some(chosen) = pick_idx(&accts, active_idx, None, &mut rr_cursor) else {
                steps.push(AntigravitySimulationStep {
                    request_index: idx,
                    selected_account: "none (all cooling down)".to_string(),
                    quota_before: 0.0,
                    quota_after: 0.0,
                    simulated_status: 429,
                    switched_from: None,
                    switch_reason: Some("no_available_account".to_string()),
                    retried_on_account: None,
                });
                continue;
            };

            let mut switched_from = None;
            let mut switch_reason = None;
            if let Some(prev) = active_idx {
                if prev != chosen {
                    switched_from = Some(accts[prev].name.clone());
                    switch_reason = Some(if accts[prev].cooldown_steps > 0 {
                        "rate_limited_429".to_string()
                    } else if accts[prev].quota <= threshold {
                        "low_quota".to_string()
                    } else {
                        strategy.clone()
                    });
                    total_switches += 1;
                }
            }
            active_idx = Some(chosen);

            let q_before = (accts[chosen].quota * 1000.0).round() / 1000.0;
            let inject_429 = input.inject_429_at_requests.contains(&idx);
            let mut retried_on = None;
            let status;
            let q_after;

            if inject_429 {
                status = 429;
                accts[chosen].cooldown_steps = 3;
                if let Some(next_i) = pick_idx(&accts, active_idx, Some(chosen), &mut rr_cursor) {
                    switched_from.get_or_insert_with(|| accts[chosen].name.clone());
                    switch_reason = Some("rate_limited_429".to_string());
                    total_switches += 1;
                    active_idx = Some(next_i);
                    accts[next_i].quota = (accts[next_i].quota - drain).max(0.0);
                    retried_on = Some(accts[next_i].name.clone());
                    q_after = (accts[next_i].quota * 1000.0).round() / 1000.0;
                } else {
                    q_after = q_before;
                }
            } else {
                status = 200;
                accts[chosen].quota = (accts[chosen].quota - drain).max(0.0);
                q_after = (accts[chosen].quota * 1000.0).round() / 1000.0;
            }

            steps.push(AntigravitySimulationStep {
                request_index: idx,
                selected_account: accts[chosen].name.clone(),
                quota_before: q_before,
                quota_after: q_after,
                simulated_status: status,
                switched_from,
                switch_reason,
                retried_on_account: retried_on,
            });
        }

        let final_quotas = accts
            .into_iter()
            .map(|a| {
                let st = if a.cooldown_steps > 0 {
                    "rate_limited".to_string()
                } else if a.quota <= threshold {
                    "low_quota".to_string()
                } else {
                    "healthy".to_string()
                };
                (a.name, (a.quota * 1000.0).round() / 1000.0, st)
            })
            .collect();

        AntigravitySimulationReport {
            strategy: if strategy.is_empty() {
                "priority_failover".to_string()
            } else {
                strategy
            },
            low_quota_threshold: threshold,
            total_requests: req_count,
            total_switches,
            steps,
            final_quotas,
        }
    }

    /// Read-only inspection of default/custom local directories for Antigravity accounts.
    pub async fn inspect_local_accounts(
        &self,
        db: &Database,
        custom_dir: Option<&str>,
        only_custom: bool,
    ) -> Result<LocalAccountDiscoveryStatus, GatewayError> {
        let cfg = db
            .run(|conn| queries::get_antigravity_rotation_config(conn))
            .await?;
        let effective_dir = custom_dir
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or_else(|| {
                if only_custom {
                    None
                } else {
                    cfg.local_accounts_dir
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_string)
                }
            });

        let dir_for_scan = effective_dir.clone();
        let scan = tokio::task::spawn_blocking(move || {
            discover_local_accounts(dir_for_scan.as_deref(), only_custom)
        })
        .await
        .map_err(|e| GatewayError::InternalError(format!("Local account scan failed: {e}")))?;

        let discovered_count = scan.accounts.len();
        let existing_count = db
            .run(|conn| Ok(queries::list_antigravity_accounts(conn)?.len()))
            .await?;
        let manual_input_required = discovered_count == 0;
        let message = if discovered_count > 0 {
            format!("已从本地默认目录检测到 {discovered_count} 个可用 Antigravity 账号")
        } else if scan.skipped_without_access_token > 0 {
            format!(
                "检测到 {} 条本地记录但缺少可用 Access Token，无法自动导入，请手动输入相关 Key",
                scan.skipped_without_access_token
            )
        } else if existing_count > 0 {
            "本地默认目录未发现新账号，当前继续使用账号池中已有账号；如需新增请手动输入 Key".to_string()
        } else {
            "未在本地默认目录检测到可用 Antigravity 账号，请手动输入相关 Key".to_string()
        };

        Ok(LocalAccountDiscoveryStatus {
            scanned_sources: scan.sources,
            discovered_count,
            skipped_without_access_token: scan.skipped_without_access_token,
            manual_input_required,
            message,
            custom_dir: effective_dir,
        })
    }

    /// Discover Antigravity accounts from local default/custom directories and upsert into SQLite.
    /// Existing account priorities, enabled flags, live quotas, and usage counters are preserved.
    pub async fn sync_local_accounts(
        &self,
        db: &Database,
        custom_dir: Option<&str>,
        only_custom: bool,
    ) -> Result<LocalAccountSyncReport, GatewayError> {
        let cfg = db
            .run(|conn| queries::get_antigravity_rotation_config(conn))
            .await?;
        let effective_dir = custom_dir
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or_else(|| {
                if only_custom {
                    None
                } else {
                    cfg.local_accounts_dir
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_string)
                }
            });

        let scan = tokio::task::spawn_blocking(move || {
            discover_local_accounts(effective_dir.as_deref(), only_custom)
        })
        .await
        .map_err(|e| GatewayError::InternalError(format!("Local account scan failed: {e}")))?;

        let discovered_count = scan.accounts.len();
        let skipped = scan.skipped_without_access_token;
        let scanned_sources = scan.sources;
        let inputs: Vec<_> = scan
            .accounts
            .into_iter()
            .map(|a| a.into_create_input())
            .collect();

        let (imported_count, updated_count, accounts) = db
            .run(move |conn| {
                let mut imported = 0usize;
                let mut updated = 0usize;
                for inp in &inputs {
                    let (_, is_new) = queries::upsert_antigravity_account_from_local(conn, inp)?;
                    if is_new {
                        imported += 1;
                    } else {
                        updated += 1;
                    }
                }
                let list = queries::list_antigravity_accounts(conn)?;
                Ok((imported, updated, list))
            })
            .await?;

        let manual_input_required = discovered_count == 0;
        let message = if discovered_count > 0 {
            format!(
                "已从本地目录自动同步 {discovered_count} 个账号（新增 {imported_count}，更新 {updated_count}）"
            )
        } else if skipped > 0 {
            format!(
                "检测到 {skipped} 条本地记录但缺少可用 Access Token，无法自动导入，请手动输入相关 Key"
            )
        } else if !accounts.is_empty() {
            "本地默认目录未发现可自动读取的账号，当前保留已有账号；如需新增请手动输入 Key"
                .to_string()
        } else {
            "无法从本地默认目录自动读取 Antigravity 账号，请手动输入相关 Key".to_string()
        };

        Ok(LocalAccountSyncReport {
            scanned_sources,
            discovered_count,
            imported_count,
            updated_count,
            skipped_without_access_token: skipped,
            manual_input_required,
            message,
            accounts,
        })
    }
}
