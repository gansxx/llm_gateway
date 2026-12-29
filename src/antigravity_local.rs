use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use rusqlite::{Connection, OpenFlags};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::db::models::{CreateAntigravityAccountInput, LocalDiscoverySourceStatus};

const MAX_JSON_FILE_BYTES: u64 = 2 * 1024 * 1024;

/// Internal discovered account record from local files/SQLite.
/// Custom `Debug` prevents leaking raw OAuth tokens into logs.
#[derive(Clone)]
pub struct DiscoveredLocalAccount {
    pub name: String,
    pub email: Option<String>,
    pub project_id: Option<String>,
    pub access_token: String,
    pub refresh_token: Option<String>,
    pub token_expires_at: Option<String>,
    pub quota_5h_remaining: f64,
    pub quota_weekly_remaining: f64,
    pub priority: i64,
    pub source_label: String,
    pub source_path: String,
}

impl std::fmt::Debug for DiscoveredLocalAccount {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DiscoveredLocalAccount")
            .field("name", &self.name)
            .field("email", &self.email)
            .field("project_id", &self.project_id)
            .field("access_token", &"[REDACTED]")
            .field(
                "refresh_token",
                &self.refresh_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("source_label", &self.source_label)
            .field("source_path", &self.source_path)
            .finish()
    }
}

impl DiscoveredLocalAccount {
    pub fn into_create_input(self) -> CreateAntigravityAccountInput {
        let note = format!("local:{} ({})", self.source_label, self.source_path);
        CreateAntigravityAccountInput {
            name: self.name,
            email: self.email,
            project_id: self.project_id,
            access_token: self.access_token,
            refresh_token: self.refresh_token,
            token_expires_at: self.token_expires_at,
            quota_5h_remaining: self.quota_5h_remaining.clamp(0.0, 1.0),
            quota_weekly_remaining: self.quota_weekly_remaining.clamp(0.0, 1.0),
            quota_reset_at: None,
            quota_per_model: None,
            priority: self.priority,
            enabled: true,
            notes: Some(note),
        }
    }
}

/// Output of scanning local directories / files for Antigravity credentials.
#[derive(Debug, Default)]
pub struct LocalDiscoveryResult {
    pub sources: Vec<LocalDiscoverySourceStatus>,
    pub accounts: Vec<DiscoveredLocalAccount>,
    pub skipped_without_access_token: usize,
}

#[derive(Debug, Clone)]
pub struct SearchTarget {
    pub label: String,
    pub path: PathBuf,
}

fn home_dir() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        std::env::var_os("USERPROFILE")
            .map(PathBuf::from)
            .or_else(|| {
                let drive = std::env::var_os("HOMEDRIVE")?;
                let path = std::env::var_os("HOMEPATH")?;
                let mut buf = PathBuf::from(drive);
                buf.push(path);
                Some(buf)
            })
    }
    #[cfg(not(windows))]
    {
        std::env::var_os("HOME").map(PathBuf::from)
    }
}

/// Build the prioritized list of local paths to scan for Antigravity accounts.
/// When `only_custom` is `true`, only the explicitly provided `custom_dir` is included
/// (used for targeted user scans and isolated tests).
pub fn default_local_search_paths(custom_dir: Option<&str>, only_custom: bool) -> Vec<SearchTarget> {
    let mut targets = Vec::new();
    let trimmed_custom = custom_dir
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);

    if let Some(ref c) = trimmed_custom {
        targets.push(SearchTarget {
            label: "自定义本地目录".to_string(),
            path: c.clone(),
        });
        if only_custom {
            return targets;
        }
    } else if only_custom {
        return targets;
    }

    if let Some(env_dir) = std::env::var_os("ANTIGRAVITY_ACCOUNTS_DIR") {
        let p = PathBuf::from(env_dir);
        if !p.as_os_str().is_empty() && trimmed_custom.as_ref() != Some(&p) {
            targets.push(SearchTarget {
                label: "环境变量 ANTIGRAVITY_ACCOUNTS_DIR".to_string(),
                path: p,
            });
        }
    }

    // Antigravity IDE globalStorage state.vscdb
    #[cfg(windows)]
    if let Some(appdata) = std::env::var_os("APPDATA") {
        targets.push(SearchTarget {
            label: "Antigravity IDE state.vscdb".to_string(),
            path: PathBuf::from(&appdata)
                .join("Antigravity")
                .join("User")
                .join("globalStorage")
                .join("state.vscdb"),
        });
    }
    #[cfg(target_os = "macos")]
    if let Some(home) = home_dir() {
        targets.push(SearchTarget {
            label: "Antigravity IDE state.vscdb".to_string(),
            path: home
                .join("Library")
                .join("Application Support")
                .join("Antigravity")
                .join("User")
                .join("globalStorage")
                .join("state.vscdb"),
        });
    }
    #[cfg(all(not(windows), not(target_os = "macos")))]
    if let Some(home) = home_dir() {
        targets.push(SearchTarget {
            label: "Antigravity IDE state.vscdb".to_string(),
            path: home
                .join(".config")
                .join("Antigravity")
                .join("User")
                .join("globalStorage")
                .join("state.vscdb"),
        });
    }

    if let Some(home) = home_dir() {
        targets.push(SearchTarget {
            label: "Gemini Antigravity 账号目录".to_string(),
            path: home.join(".gemini").join("antigravity").join("accounts"),
        });
        targets.push(SearchTarget {
            label: "Gemini OAuth 凭证".to_string(),
            path: home.join(".gemini").join("oauth_creds.json"),
        });
        targets.push(SearchTarget {
            label: "Antigravity Tools 账号目录".to_string(),
            path: home.join(".antigravity_tools").join("accounts"),
        });
    }

    // OpenCode Antigravity accounts JSON
    #[cfg(windows)]
    if let Some(appdata) = std::env::var_os("APPDATA") {
        targets.push(SearchTarget {
            label: "OpenCode Antigravity 账号文件".to_string(),
            path: PathBuf::from(appdata)
                .join("opencode")
                .join("antigravity-accounts.json"),
        });
    }
    #[cfg(not(windows))]
    if let Some(home) = home_dir() {
        targets.push(SearchTarget {
            label: "OpenCode Antigravity 账号文件".to_string(),
            path: home
                .join(".config")
                .join("opencode")
                .join("antigravity-accounts.json"),
        });
    }

    if let Some(home) = home_dir() {
        targets.push(SearchTarget {
            label: "Antigravity Config 账号目录".to_string(),
            path: home.join(".config").join("antigravity").join("accounts"),
        });
    }

    targets
}

/// Scan the configured local sources for Antigravity accounts without mutating the database.
pub fn discover_local_accounts(custom_dir: Option<&str>, only_custom: bool) -> LocalDiscoveryResult {
    let targets = default_local_search_paths(custom_dir, only_custom);
    let mut result = LocalDiscoveryResult::default();
    let mut seen_emails = HashSet::<String>::new();
    let mut seen_token_hashes = HashSet::<String>::new();

    for target in targets {
        let path_str = target.path.display().to_string();
        if !target.path.exists() {
            result.sources.push(LocalDiscoverySourceStatus {
                label: target.label,
                path: path_str,
                exists: false,
                accounts_found: 0,
                error: None,
            });
            continue;
        }

        let mut source_error: Option<String> = None;
        let mut raw_accounts: Vec<DiscoveredLocalAccount> = Vec::new();
        let mut skipped_local = 0usize;

        if target.path.is_file() {
            let ext = target
                .path
                .extension()
                .and_then(|e| e.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            if ext == "vscdb" || ext == "db" || ext == "sqlite" {
                match read_state_vscdb(&target.path, &target.label) {
                    Ok((accts, skipped)) => {
                        raw_accounts.extend(accts);
                        skipped_local += skipped;
                    }
                    Err(e) => source_error = Some(e),
                }
            } else {
                match read_json_account_file(&target.path, &target.label) {
                    Ok((accts, skipped)) => {
                        raw_accounts.extend(accts);
                        skipped_local += skipped;
                    }
                    Err(e) => source_error = Some(e),
                }
            }
        } else if target.path.is_dir() {
            match fs::read_dir(&target.path) {
                Ok(entries) => {
                    let mut files: Vec<PathBuf> = entries
                        .flatten()
                        .map(|e| e.path())
                        .filter(|p| {
                            if !p.is_file() {
                                return false;
                            }
                            let name = p
                                .file_name()
                                .and_then(|n| n.to_str())
                                .unwrap_or("");
                            if name.starts_with('.') || name.ends_with(".lock") {
                                return false;
                            }
                            let ext = p
                                .extension()
                                .and_then(|e| e.to_str())
                                .unwrap_or("")
                                .to_ascii_lowercase();
                            matches!(ext.as_str(), "json" | "vscdb")
                        })
                        .collect();
                    files.sort();

                    let mut errs = Vec::new();
                    for file in files {
                        let ext = file
                            .extension()
                            .and_then(|e| e.to_str())
                            .unwrap_or("")
                            .to_ascii_lowercase();
                        let parsed = if ext == "vscdb" {
                            read_state_vscdb(&file, &target.label)
                        } else {
                            read_json_account_file(&file, &target.label)
                        };
                        match parsed {
                            Ok((accts, skipped)) => {
                                raw_accounts.extend(accts);
                                skipped_local += skipped;
                            }
                            Err(e) => errs.push(format!(
                                "{}: {e}",
                                file.file_name().and_then(|n| n.to_str()).unwrap_or("file")
                            )),
                        }
                    }
                    if !errs.is_empty() {
                        source_error = Some(errs.join("; "));
                    }
                }
                Err(e) => {
                    source_error = Some(format!("无法读取目录: {e}"));
                }
            }
        }

        let mut accepted_from_source = 0usize;
        for acct in raw_accounts {
            let token_hash = sha256_hex(acct.access_token.trim());
            let email_key = acct
                .email
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| s.to_ascii_lowercase());

            let dup_email = email_key
                .as_ref()
                .map(|e| seen_emails.contains(e))
                .unwrap_or(false);
            let dup_token = seen_token_hashes.contains(&token_hash);
            if dup_email || dup_token {
                continue;
            }
            if let Some(e) = email_key {
                seen_emails.insert(e);
            }
            seen_token_hashes.insert(token_hash);
            result.accounts.push(acct);
            accepted_from_source += 1;
        }

        result.skipped_without_access_token += skipped_local;
        result.sources.push(LocalDiscoverySourceStatus {
            label: target.label,
            path: path_str,
            exists: true,
            accounts_found: accepted_from_source,
            error: source_error,
        });
    }

    result
}

fn sha256_hex(input: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(input.as_bytes());
    hex::encode(hasher.finalize())
}

fn read_json_account_file(
    path: &Path,
    source_label: &str,
) -> Result<(Vec<DiscoveredLocalAccount>, usize), String> {
    let meta = fs::metadata(path).map_err(|e| format!("读取文件元信息失败: {e}"))?;
    if meta.len() > MAX_JSON_FILE_BYTES {
        return Err(format!(
            "文件过大 ({} bytes > {} bytes 限制)，已跳过",
            meta.len(),
            MAX_JSON_FILE_BYTES
        ));
    }
    let content = fs::read_to_string(path).map_err(|e| format!("读取文件失败: {e}"))?;
    let trimmed = content.trim();
    if trimmed.is_empty() {
        return Ok((Vec::new(), 0));
    }
    let val: Value = serde_json::from_str(trimmed).map_err(|e| format!("JSON 解析失败: {e}"))?;
    let file_stem = path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("local-account");
    let path_str = path.display().to_string();

    let mut items: Vec<&Value> = Vec::new();
    match &val {
        Value::Array(arr) => items.extend(arr.iter()),
        Value::Object(obj) => {
            if let Some(Value::Array(arr)) = obj.get("accounts") {
                items.extend(arr.iter());
            } else if let Some(Value::Array(arr)) = obj.get("items") {
                items.extend(arr.iter());
            } else {
                items.push(&val);
            }
        }
        _ => return Ok((Vec::new(), 0)),
    }

    let mut out = Vec::new();
    let mut skipped = 0usize;
    for (idx, item) in items.iter().enumerate() {
        let Some(obj) = item.as_object() else {
            continue;
        };
        let nested_token = obj.get("token").and_then(|v| v.as_object());

        let access_token = pick_str(obj, &["access_token", "accessToken", "apiKey", "api_key"])
            .or_else(|| {
                obj.get("token")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
            })
            .or_else(|| {
                nested_token.and_then(|t| pick_str(t, &["access_token", "accessToken", "token"]))
            });

        let refresh_token = pick_str(obj, &["refresh_token", "refreshToken"]).or_else(|| {
            nested_token.and_then(|t| pick_str(t, &["refresh_token", "refreshToken"]))
        });

        let Some(access_token) = access_token else {
            if refresh_token.is_some()
                || pick_str(obj, &["email"]).is_some()
                || pick_str(obj, &["name"]).is_some()
            {
                skipped += 1;
            }
            continue;
        };

        let email = pick_str(obj, &["email", "user_email", "account_email"]).or_else(|| {
            nested_token.and_then(|t| pick_str(t, &["email"]))
        });
        let project_id = pick_str(obj, &["project_id", "projectId", "managed_project_id"])
            .or_else(|| nested_token.and_then(|t| pick_str(t, &["project_id", "projectId"])));
        let token_expires_at =
            pick_expiry(obj).or_else(|| nested_token.and_then(pick_expiry));

        let default_name = if let Some(ref e) = email {
            e.split('@').next().unwrap_or(file_stem).to_string()
        } else if items.len() > 1 {
            format!("{file_stem}-{}", idx + 1)
        } else {
            file_stem.to_string()
        };
        let name = pick_str(obj, &["name", "label", "alias", "display_name"])
            .unwrap_or(default_name);

        let q5 = pick_f64(obj, &["quota_5h_remaining", "quota5h"]).unwrap_or(1.0);
        let qw = pick_f64(obj, &["quota_weekly_remaining", "quotaWeekly"]).unwrap_or(1.0);
        let priority = obj
            .get("priority")
            .and_then(|v| v.as_i64())
            .unwrap_or(100);

        out.push(DiscoveredLocalAccount {
            name,
            email,
            project_id,
            access_token,
            refresh_token,
            token_expires_at,
            quota_5h_remaining: q5.clamp(0.0, 1.0),
            quota_weekly_remaining: qw.clamp(0.0, 1.0),
            priority,
            source_label: source_label.to_string(),
            source_path: path_str.clone(),
        });
    }

    Ok((out, skipped))
}

fn pick_str(obj: &serde_json::Map<String, Value>, keys: &[&str]) -> Option<String> {
    for k in keys {
        if let Some(s) = obj
            .get(*k)
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return Some(s.to_string());
        }
    }
    None
}

fn pick_f64(obj: &serde_json::Map<String, Value>, keys: &[&str]) -> Option<f64> {
    for k in keys {
        if let Some(v) = obj.get(*k).and_then(|v| v.as_f64()) {
            return Some(v);
        }
    }
    None
}

fn pick_expiry(obj: &serde_json::Map<String, Value>) -> Option<String> {
    for k in ["token_expires_at", "expires_at", "expiresAt", "expiry_date", "expiry_timestamp"] {
        if let Some(val) = obj.get(k) {
            if let Some(s) = val.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                return Some(s.to_string());
            }
            if let Some(n) = val.as_i64() {
                let secs = if n > 10_000_000_000 { n / 1000 } else { n };
                if let Some(dt) = chrono::DateTime::from_timestamp(secs, 0) {
                    return Some(dt.to_rfc3339());
                }
            }
        }
    }
    None
}

/// Strictly read-only inspection of Antigravity IDE's `state.vscdb` SQLite `ItemTable`.
fn read_state_vscdb(
    path: &Path,
    source_label: &str,
) -> Result<(Vec<DiscoveredLocalAccount>, usize), String> {
    let conn = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|e| format!("只读打开 SQLite 失败: {e}"))?;
    let _ = conn.busy_timeout(Duration::from_millis(1500));

    let table_exists: bool = conn
        .query_row(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'ItemTable' LIMIT 1",
            [],
            |_| Ok(true),
        )
        .unwrap_or(false);
    if !table_exists {
        return Ok((Vec::new(), 0));
    }

    let mut stmt = conn
        .prepare(
            "SELECT key, value FROM ItemTable
             WHERE key IN (
               'antigravityAuthStatus',
               'antigravityUnifiedStateSync.oauthToken',
               'antigravity-oauth-token',
               'jetskiStateSync.agentManagerInitState'
             )
             OR key LIKE '%antigravity%Auth%'
             OR key LIKE '%oauthToken%'",
        )
        .map_err(|e| format!("查询 ItemTable 失败: {e}"))?;

    let rows = stmt
        .query_map([], |r| {
            let k: String = r.get(0)?;
            let v: String = r.get(1).unwrap_or_default();
            Ok((k, v))
        })
        .map_err(|e| format!("读取 ItemTable 记录失败: {e}"))?;

    let mut name: Option<String> = None;
    let mut email: Option<String> = None;
    let mut project_id: Option<String> = None;
    let mut access_token: Option<String> = None;
    let mut refresh_token: Option<String> = None;
    let mut token_expires_at: Option<String> = None;
    let mut saw_auth_hint = false;

    for row in rows.flatten() {
        let (key, val) = row;
        let trimmed = val.trim();
        if trimmed.is_empty() {
            continue;
        }
        saw_auth_hint = true;

        if key == "antigravityAuthStatus" || trimmed.starts_with('{') {
            if let Ok(json) = serde_json::from_str::<Value>(trimmed) {
                if let Some(obj) = json.as_object() {
                    if email.is_none() {
                        email = pick_str(obj, &["email", "userEmail", "user_email"]);
                    }
                    if name.is_none() {
                        name = pick_str(obj, &["name", "displayName", "display_name"]);
                    }
                    if project_id.is_none() {
                        project_id = pick_str(obj, &["projectId", "project_id"]);
                    }
                    if access_token.is_none() {
                        access_token =
                            pick_str(obj, &["accessToken", "access_token", "apiKey", "api_key"]);
                    }
                    if refresh_token.is_none() {
                        refresh_token = pick_str(obj, &["refreshToken", "refresh_token"]);
                    }
                    if token_expires_at.is_none() {
                        token_expires_at = pick_expiry(obj);
                    }
                }
            }
        }

        // Scan raw text AND base64-decoded payload bytes (handling single or nested base64)
        let mut blobs = vec![trimmed.to_string()];
        if let Some(decoded) = decode_base64_lenient(trimmed) {
            if let Some(text) = extract_printable_runs(&decoded) {
                blobs.push(text);
            }
            // Some VS Code sync values double-encode nested base64 strings inside protobuf bytes
            for candidate in extract_base64_candidates(&decoded) {
                if let Some(inner) = decode_base64_lenient(&candidate) {
                    if let Some(inner_text) = extract_printable_runs(&inner) {
                        blobs.push(inner_text);
                    }
                }
            }
        }

        for blob in blobs {
            if access_token.is_none() {
                access_token = find_token_with_prefix(&blob, "ya29.");
            }
            if refresh_token.is_none() {
                refresh_token = find_token_with_prefix(&blob, "1//");
            }
            if email.is_none() {
                email = find_email_in_text(&blob);
            }
        }
    }

    if let Some(token) = access_token {
        let fallback_name = email
            .as_deref()
            .and_then(|e| e.split('@').next())
            .filter(|s| !s.is_empty())
            .unwrap_or("antigravity-local")
            .to_string();
        return Ok((
            vec![DiscoveredLocalAccount {
                name: name.unwrap_or(fallback_name),
                email,
                project_id,
                access_token: token,
                refresh_token,
                token_expires_at,
                quota_5h_remaining: 1.0,
                quota_weekly_remaining: 1.0,
                priority: 10,
                source_label: source_label.to_string(),
                source_path: path.display().to_string(),
            }],
            0,
        ));
    }

    let skipped = if saw_auth_hint && (refresh_token.is_some() || email.is_some()) {
        1
    } else {
        0
    };
    Ok((Vec::new(), skipped))
}

fn is_token_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'/')
}

fn find_token_with_prefix(text: &str, prefix: &str) -> Option<String> {
    let bytes = text.as_bytes();
    let mut start = 0usize;
    while let Some(rel) = text[start..].find(prefix) {
        let pos = start + rel;
        let mut end = pos + prefix.len();
        while end < bytes.len() && is_token_char(bytes[end]) {
            end += 1;
        }
        let candidate = &text[pos..end];
        if candidate.len() >= prefix.len() + 20 {
            return Some(candidate.to_string());
        }
        start = pos + prefix.len();
    }
    None
}

fn find_email_in_text(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        if b != b'@' {
            continue;
        }
        let mut l = i;
        while l > 0
            && (bytes[l - 1].is_ascii_alphanumeric()
                || matches!(bytes[l - 1], b'.' | b'_' | b'+' | b'-'))
        {
            l -= 1;
        }
        let mut r = i + 1;
        while r < bytes.len()
            && (bytes[r].is_ascii_alphanumeric() || matches!(bytes[r], b'.' | b'-'))
        {
            r += 1;
        }
        if l < i && r > i + 4 {
            let domain = &text[i + 1..r];
            if domain.contains('.') && !domain.starts_with('.') && !domain.ends_with('.') {
                let email = &text[l..r];
                if !email.starts_with('.') && !email.contains("..") {
                    return Some(email.to_string());
                }
            }
        }
    }
    None
}

/// Convert raw bytes into space-separated printable ASCII runs for token scanning.
fn extract_printable_runs(bytes: &[u8]) -> Option<String> {
    let mut out = String::with_capacity(bytes.len());
    let mut in_run = false;
    for &b in bytes {
        if (0x20..=0x7E).contains(&b) {
            out.push(b as char);
            in_run = true;
        } else if in_run {
            out.push(' ');
            in_run = false;
        }
    }
    if out.is_empty() {
        None
    } else {
        Some(out)
    }
}

fn extract_base64_candidates(bytes: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = Vec::new();
    for &b in bytes {
        let ok = b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'-' | b'_' | b'=');
        if ok {
            cur.push(b);
        } else {
            if cur.len() >= 48 {
                if let Ok(s) = std::str::from_utf8(&cur) {
                    out.push(s.to_string());
                }
            }
            cur.clear();
        }
    }
    if cur.len() >= 48 {
        if let Ok(s) = std::str::from_utf8(&cur) {
            out.push(s.to_string());
        }
    }
    out
}

/// Pure-Rust lenient Base64 decoder supporting standard (`+/`) and URL-safe (`-_`),
/// with or without `=` padding. Ignores surrounding whitespace.
fn decode_base64_lenient(input: &str) -> Option<Vec<u8>> {
    fn val(b: u8) -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'+' | b'-' => Some(62),
            b'/' | b'_' => Some(63),
            _ => None,
        }
    }

    let mut clean: Vec<u8> = input
        .bytes()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    while clean.last() == Some(&b'=') {
        clean.pop();
    }
    if clean.len() < 8 {
        return None;
    }

    let mut out = Vec::with_capacity(clean.len() * 3 / 4);
    let mut buf = 0u32;
    let mut bits = 0u8;
    for b in clean {
        let v = val(b)?;
        buf = (buf << 6) | (v as u32);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xFF) as u8);
        }
    }
    Some(out)
}
