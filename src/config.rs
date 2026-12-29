use std::env;
use std::path::PathBuf;

/// Environment-level configuration for the LLM Gateway process.
#[derive(Debug, Clone)]
pub struct GatewayEnvConfig {
    pub host: String,
    pub port: u16,
    pub db_path: PathBuf,
    pub fingerprint_salt: Option<String>,
    pub dashboard_dir: Option<PathBuf>,
}

impl GatewayEnvConfig {
    /// Load configuration from environment variables with sensible defaults.
    pub fn from_env() -> Self {
        let host = env::var("GATEWAY_HOST").unwrap_or_else(|_| "127.0.0.1".to_string());
        let port = env::var("GATEWAY_PORT")
            .ok()
            .and_then(|v| v.parse::<u16>().ok())
            .unwrap_or(4000);
        let db_path = env::var("GATEWAY_DB_PATH")
            .map(PathBuf::from)
            .unwrap_or_else(|_| PathBuf::from("./data/llm_gateway.db"));
        let fingerprint_salt = env::var("GATEWAY_FINGERPRINT_SALT")
            .ok()
            .filter(|s| !s.trim().is_empty());
        let dashboard_dir = env::var("DASHBOARD_DIR")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from);

        Self {
            host,
            port,
            db_path,
            fingerprint_salt,
            dashboard_dir,
        }
    }
}
