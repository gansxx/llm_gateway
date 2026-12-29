use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, RwLock};

use chrono::{DateTime, Duration, Utc};
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, DistinguishedName, DnType,
    ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose, SanType,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio_rustls::TlsAcceptor;

use crate::db::models::MitmConfig;
use crate::error::GatewayError;

/// Metadata for a dynamically minted per-SNI X.509 leaf certificate in memory.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CachedLeafCert {
    pub sni: String,
    pub serial_hex: String,
    pub fingerprint_sha256: String,
    pub issuer_cn: String,
    pub minted_at: String,
    pub expires_at: String,
}

#[derive(Clone)]
struct CachedLeafRuntime {
    meta: CachedLeafCert,
    acceptor: TlsAcceptor,
}

struct RootCaMaterial {
    cert: Certificate,
    key_pair: KeyPair,
    cert_pem: String,
    key_pem: String,
    cert_der: Vec<u8>,
    fingerprint_sha256: String,
}

/// Entry recording a `(process_name, sni)` pair that failed TLS handshake due to
/// Certificate Pinning (`unknown_ca` / `bad_certificate`) and was automatically
/// downgraded to pure L4 passthrough.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PinningBypassEntry {
    pub process_name: String,
    pub sni: String,
    pub reason: String,
    pub alert_code: Option<u8>,
    pub triggered_at: String,
    pub expires_at: String,
    pub hit_count: u64,
}

/// Ready-to-apply Plan 2 (Hybrid: Base URL First + Selective TUN MITM Fallback)
/// environment variables and multi-runtime CA trust commands.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HybridSetupGuide {
    pub ca_cert_path: String,
    pub ca_fingerprint_sha256: String,
    pub ca_subject_cn: String,
    pub gateway_base_url: String,
    pub base_url_env_vars: Vec<EnvVarHint>,
    pub multi_runtime_ca_env_vars: Vec<EnvVarHint>,
    pub powershell_snippet: String,
    pub bash_snippet: String,
    pub windows_root_store_cmd: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnvVarHint {
    pub key: String,
    pub value: String,
    pub target: String,
}

/// Manages real X.509 v3 Root CA material, in-memory per-SNI leaf certificates + `TlsAcceptor`,
/// and the Certificate Pinning Auto-Fallback cache.
pub struct MitmManager {
    ca_subject_cn: String,
    ca_created_at: DateTime<Utc>,
    root_ca: RwLock<RootCaMaterial>,
    leaf_cache: RwLock<HashMap<String, CachedLeafRuntime>>,
    pinning_bypass: RwLock<HashMap<(String, String), (PinningBypassEntry, DateTime<Utc>)>>,
}

impl MitmManager {
    pub fn new(_seed_salt: &str) -> Self {
        // Ensure ring crypto provider is installed for rustls (idempotent)
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();

        let subject_cn = "LLM Gateway Local MITM Root CA".to_string();
        let root_ca = generate_root_ca(&subject_cn).expect("generate local X.509 Root CA");

        Self {
            ca_subject_cn: subject_cn,
            ca_created_at: Utc::now(),
            root_ca: RwLock::new(root_ca),
            leaf_cache: RwLock::new(HashMap::new()),
            pinning_bypass: RwLock::new(HashMap::new()),
        }
    }

    /// Ensure the Root CA PEM files exist on disk in `ca_dir`.
    /// If already present, loads them so previously trusted CAs stay valid across restarts.
    /// Never called in sandbox mode.
    pub fn ensure_persisted_ca(&self, ca_dir: &str) -> Result<(String, String), GatewayError> {
        let dir = Path::new(ca_dir);
        std::fs::create_dir_all(dir)
            .map_err(|e| GatewayError::InternalError(format!("Failed to create CA dir '{ca_dir}': {e}")))?;

        let cert_path = dir.join("llm-gateway-root-ca.crt");
        let key_path = dir.join("llm-gateway-root-ca.key");

        if cert_path.exists() && key_path.exists() {
            let cert_pem = std::fs::read_to_string(&cert_path)
                .map_err(|e| GatewayError::InternalError(format!("Failed to read CA cert: {e}")))?;
            let key_pem = std::fs::read_to_string(&key_path)
                .map_err(|e| GatewayError::InternalError(format!("Failed to read CA key: {e}")))?;

            if let Ok(loaded) = load_root_ca_from_pem(&self.ca_subject_cn, &cert_pem, &key_pem) {
                if let Ok(mut guard) = self.root_ca.write() {
                    *guard = loaded;
                }
                if let Ok(mut lc) = self.leaf_cache.write() {
                    lc.clear();
                }
                return Ok((
                    cert_path.display().to_string(),
                    key_path.display().to_string(),
                ));
            }
        }

        let (cert_pem, key_pem) = {
            let guard = self
                .root_ca
                .read()
                .map_err(|e| GatewayError::InternalError(format!("CA lock poisoned: {e}")))?;
            (guard.cert_pem.clone(), guard.key_pem.clone())
        };

        std::fs::write(&cert_path, &cert_pem)
            .map_err(|e| GatewayError::InternalError(format!("Failed to write CA cert: {e}")))?;
        std::fs::write(&key_path, &key_pem)
            .map_err(|e| GatewayError::InternalError(format!("Failed to write CA key: {e}")))?;

        Ok((
            cert_path.display().to_string(),
            key_path.display().to_string(),
        ))
    }

    pub fn root_ca_cert_pem(&self) -> String {
        self.root_ca
            .read()
            .map(|g| g.cert_pem.clone())
            .unwrap_or_default()
    }

    pub fn ca_fingerprint(&self) -> String {
        self.root_ca
            .read()
            .map(|g| g.fingerprint_sha256.clone())
            .unwrap_or_default()
    }

    pub fn ca_subject_cn(&self) -> &str {
        &self.ca_subject_cn
    }

    /// Mint or retrieve a cached in-memory X.509 leaf certificate metadata for the given SNI.
    pub fn get_or_mint_leaf_cert(&self, sni: &str) -> CachedLeafCert {
        self.get_or_mint_leaf_runtime(sni)
            .map(|r| r.meta)
            .unwrap_or_else(|_| CachedLeafCert {
                sni: sni.to_ascii_lowercase(),
                serial_hex: "fallback".to_string(),
                fingerprint_sha256: "fallback".to_string(),
                issuer_cn: self.ca_subject_cn.clone(),
                minted_at: Utc::now().to_rfc3339(),
                expires_at: (Utc::now() + Duration::days(30)).to_rfc3339(),
            })
    }

    /// Retrieve a ready-to-use `tokio_rustls::TlsAcceptor` signed by our Root CA for the given SNI.
    pub fn get_or_mint_tls_acceptor(&self, sni: &str) -> Result<TlsAcceptor, GatewayError> {
        Ok(self.get_or_mint_leaf_runtime(sni)?.acceptor)
    }

    fn get_or_mint_leaf_runtime(&self, sni: &str) -> Result<CachedLeafRuntime, GatewayError> {
        let key = sni.trim().to_ascii_lowercase();
        if let Ok(guard) = self.leaf_cache.read() {
            if let Some(existing) = guard.get(&key) {
                return Ok(existing.clone());
            }
        }

        let (leaf_cert_der, leaf_key_der, ca_cert_der) = {
            let ca = self
                .root_ca
                .read()
                .map_err(|e| GatewayError::InternalError(format!("CA lock poisoned: {e}")))?;

            let mut params = CertificateParams::default();
            let mut dn = DistinguishedName::new();
            dn.push(DnType::CommonName, key.clone());
            dn.push(DnType::OrganizationName, "LLM Gateway MITM Leaf");
            params.distinguished_name = dn;
            params.is_ca = IsCa::NoCa;
            params.key_usages = vec![
                KeyUsagePurpose::DigitalSignature,
                KeyUsagePurpose::KeyEncipherment,
            ];
            params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];

            if let Ok(ip) = key.parse::<std::net::IpAddr>() {
                params.subject_alt_names = vec![SanType::IpAddress(ip)];
            } else if let Ok(dns) = rcgen::Ia5String::try_from(key.clone()) {
                params.subject_alt_names = vec![SanType::DnsName(dns)];
            }

            let leaf_key = KeyPair::generate()
                .map_err(|e| GatewayError::InternalError(format!("Leaf keygen failed: {e}")))?;
            let leaf_cert = params
                .signed_by(&leaf_key, &ca.cert, &ca.key_pair)
                .map_err(|e| GatewayError::InternalError(format!("Leaf sign failed: {e}")))?;

            (
                leaf_cert.der().to_vec(),
                leaf_key.serialize_der(),
                ca.cert_der.clone(),
            )
        };

        let mut hasher = Sha256::new();
        hasher.update(&leaf_cert_der);
        let digest = hex::encode(hasher.finalize());

        let cert_chain = vec![
            CertificateDer::from(leaf_cert_der),
            CertificateDer::from(ca_cert_der),
        ];
        let priv_key = PrivateKeyDer::try_from(leaf_key_der)
            .map_err(|e| GatewayError::InternalError(format!("Invalid leaf private key DER: {e}")))?;

        let mut server_cfg = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(cert_chain, priv_key)
            .map_err(|e| GatewayError::InternalError(format!("rustls ServerConfig failed: {e}")))?;
        server_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];

        let now = Utc::now();
        let expires = now + Duration::days(30);
        let runtime = CachedLeafRuntime {
            meta: CachedLeafCert {
                sni: key.clone(),
                serial_hex: digest[..16].to_string(),
                fingerprint_sha256: digest,
                issuer_cn: self.ca_subject_cn.clone(),
                minted_at: now.to_rfc3339(),
                expires_at: expires.to_rfc3339(),
            },
            acceptor: TlsAcceptor::from(Arc::new(server_cfg)),
        };

        if let Ok(mut guard) = self.leaf_cache.write() {
            guard.insert(key, runtime.clone());
        }
        Ok(runtime)
    }

    pub fn cached_leaf_count(&self) -> usize {
        self.leaf_cache.read().map(|g| g.len()).unwrap_or(0)
    }

    /// Check whether a TLS handshake failure indicates Certificate Pinning / untrusted CA.
    /// TLS Alert codes: 42 = bad_certificate, 46 = certificate_unknown, 48 = unknown_ca.
    pub fn is_pinning_tls_error(alert_code: Option<u8>, error_msg: &str) -> bool {
        if matches!(alert_code, Some(42) | Some(46) | Some(48)) {
            return true;
        }
        let lower = error_msg.to_ascii_lowercase();
        lower.contains("unknown_ca")
            || lower.contains("unknownca")
            || lower.contains("bad_certificate")
            || lower.contains("badcertificate")
            || lower.contains("certificate_unknown")
            || lower.contains("certificateunknown")
            || lower.contains("certificate verify failed")
            || lower.contains("self signed certificate")
            || lower.contains("cert pinning")
            || lower.contains("pinning")
    }

    /// Record a pinning failure for `(process_name, sni)` so subsequent flows automatically
    /// bypass MITM and fall back to pure L4 passthrough.
    pub fn record_pinning_fallback(
        &self,
        process_name: &str,
        sni: &str,
        alert_code: Option<u8>,
        reason: &str,
        ttl_secs: u64,
    ) -> PinningBypassEntry {
        let p_key = process_name.trim().to_ascii_lowercase();
        let s_key = sni.trim().to_ascii_lowercase();
        let now = Utc::now();
        let expires_dt = now + Duration::seconds(ttl_secs as i64);

        let entry = PinningBypassEntry {
            process_name: p_key.clone(),
            sni: s_key.clone(),
            reason: reason.to_string(),
            alert_code,
            triggered_at: now.to_rfc3339(),
            expires_at: expires_dt.to_rfc3339(),
            hit_count: 1,
        };

        if let Ok(mut guard) = self.pinning_bypass.write() {
            guard.insert((p_key, s_key), (entry.clone(), expires_dt));
        }
        entry
    }

    /// Check if `(process_name, sni)` is currently in the temporary Certificate Pinning bypass list.
    pub fn check_pinning_bypass(&self, process_name: &str, sni: &str) -> Option<PinningBypassEntry> {
        let p_key = process_name.trim().to_ascii_lowercase();
        let s_key = sni.trim().to_ascii_lowercase();
        let now = Utc::now();

        let mut guard = self.pinning_bypass.write().ok()?;
        let remove = match guard.get_mut(&(p_key.clone(), s_key.clone())) {
            Some((entry, exp)) => {
                if *exp > now {
                    entry.hit_count += 1;
                    return Some(entry.clone());
                } else {
                    true
                }
            }
            None => false,
        };
        if remove {
            guard.remove(&(p_key, s_key));
        }
        None
    }

    pub fn list_pinning_bypasses(&self) -> Vec<PinningBypassEntry> {
        let now = Utc::now();
        let Ok(mut guard) = self.pinning_bypass.write() else {
            return Vec::new();
        };
        guard.retain(|_, (_, exp)| *exp > now);
        guard.values().map(|(e, _)| e.clone()).collect()
    }

    pub fn clear_pinning_bypasses(&self) {
        if let Ok(mut guard) = self.pinning_bypass.write() {
            guard.clear();
        }
    }

    /// Build the Plan 2 Hybrid Setup Guide (Base URL Priority + Multi-Runtime CA Trust).
    pub fn build_hybrid_setup_guide(
        &self,
        mitm_cfg: &MitmConfig,
        gateway_host: &str,
        gateway_port: u16,
    ) -> HybridSetupGuide {
        let gw_base = format!("http://{gateway_host}:{gateway_port}");
        let ca_path = format!(
            "{}/llm-gateway-root-ca.crt",
            mitm_cfg.ca_dir.trim_end_matches(&['/', '\\'][..])
        );

        let base_url_env_vars = vec![
            EnvVarHint {
                key: "ANTHROPIC_BASE_URL".to_string(),
                value: format!("{gw_base}/a/claude-code/passthrough/anthropic"),
                target: "Claude Code CLI (优先 Base URL，零 MITM 开销、100% 精准 Token 统计)".to_string(),
            },
            EnvVarHint {
                key: "OPENAI_BASE_URL".to_string(),
                value: format!("{gw_base}/a/codex/v1"),
                target: "OpenAI Codex CLI (优先 Base URL，零 MITM 开销、100% 精准 Token 统计)".to_string(),
            },
        ];

        let multi_runtime_ca_env_vars = vec![
            EnvVarHint {
                key: "NODE_EXTRA_CA_CERTS".to_string(),
                value: ca_path.clone(),
                target: "Node.js 运行时 (Claude Code / Electron / Antigravity 插件)".to_string(),
            },
            EnvVarHint {
                key: "SSL_CERT_FILE".to_string(),
                value: ca_path.clone(),
                target: "OpenSSL / Rust / Go / curl 客户端".to_string(),
            },
            EnvVarHint {
                key: "REQUESTS_CA_BUNDLE".to_string(),
                value: ca_path.clone(),
                target: "Python requests / httpx / openai-python SDK".to_string(),
            },
        ];

        let powershell_snippet = format!(
            "# 方案 2 混合接入：主流 CLI 优先 Base URL，其余 Agent/IDE 走 TUN 选择性 MITM 兜底\n\
             $env:ANTHROPIC_BASE_URL = \"{gw_base}/a/claude-code/passthrough/anthropic\"\n\
             $env:OPENAI_BASE_URL    = \"{gw_base}/a/codex/v1\"\n\
             # 多运行时 CA 信任 (启用宿主机 System TUN MITM 时配置)\n\
             $env:NODE_EXTRA_CA_CERTS = \"{ca_path}\"\n\
             $env:SSL_CERT_FILE       = \"{ca_path}\"\n\
             $env:REQUESTS_CA_BUNDLE  = \"{ca_path}\""
        );

        let bash_snippet = format!(
            "# 方案 2 混合接入 (Bash/Zsh)\n\
             export ANTHROPIC_BASE_URL=\"{gw_base}/a/claude-code/passthrough/anthropic\"\n\
             export OPENAI_BASE_URL=\"{gw_base}/a/codex/v1\"\n\
             export NODE_EXTRA_CA_CERTS=\"{ca_path}\"\n\
             export SSL_CERT_FILE=\"{ca_path}\"\n\
             export REQUESTS_CA_BUNDLE=\"{ca_path}\""
        );

        let windows_root_store_cmd = format!("certutil -user -addstore Root \"{ca_path}\"");

        HybridSetupGuide {
            ca_cert_path: ca_path,
            ca_fingerprint_sha256: self.ca_fingerprint(),
            ca_subject_cn: self.ca_subject_cn.clone(),
            gateway_base_url: gw_base,
            base_url_env_vars,
            multi_runtime_ca_env_vars,
            powershell_snippet,
            bash_snippet,
            windows_root_store_cmd,
        }
    }

    pub fn created_at_rfc3339(&self) -> String {
        self.ca_created_at.to_rfc3339()
    }
}

fn generate_root_ca(subject_cn: &str) -> Result<RootCaMaterial, anyhow::Error> {
    let mut params = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, subject_cn);
    dn.push(DnType::OrganizationName, "Rust LLM Gateway");
    params.distinguished_name = dn;
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::CrlSign,
        KeyUsagePurpose::DigitalSignature,
    ];

    let key_pair = KeyPair::generate()?;
    let cert = params.self_signed(&key_pair)?;
    let cert_pem = cert.pem();
    let key_pem = key_pair.serialize_pem();
    let cert_der = cert.der().to_vec();

    let mut hasher = Sha256::new();
    hasher.update(&cert_der);
    let fingerprint_sha256 = hex::encode(hasher.finalize());

    Ok(RootCaMaterial {
        cert,
        key_pair,
        cert_pem,
        key_pem,
        cert_der,
        fingerprint_sha256,
    })
}

fn load_root_ca_from_pem(
    subject_cn: &str,
    cert_pem: &str,
    key_pem: &str,
) -> Result<RootCaMaterial, anyhow::Error> {
    let key_pair = KeyPair::from_pem(key_pem)?;
    let mut reader = std::io::BufReader::new(cert_pem.as_bytes());
    let cert_der = rustls_pemfile::certs(&mut reader)
        .next()
        .ok_or_else(|| anyhow::anyhow!("No certificate found in CA PEM"))??
        .to_vec();

    // Reconstruct signing CA params matching the persisted Root CA subject & keypair
    let mut params = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, subject_cn);
    dn.push(DnType::OrganizationName, "Rust LLM Gateway");
    params.distinguished_name = dn;
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::CrlSign,
        KeyUsagePurpose::DigitalSignature,
    ];
    let cert = params.self_signed(&key_pair)?;

    let mut hasher = Sha256::new();
    hasher.update(&cert_der);
    let fingerprint_sha256 = hex::encode(hasher.finalize());

    Ok(RootCaMaterial {
        cert,
        key_pair,
        cert_pem: cert_pem.to_string(),
        key_pem: key_pem.to_string(),
        cert_der,
        fingerprint_sha256,
    })
}
