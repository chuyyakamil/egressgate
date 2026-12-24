use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum PolicyError {
    #[error("failed to read policy file {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("failed to parse policy YAML: {0}")]
    Yaml(#[from] serde_yaml::Error),
    #[error("invalid policy configuration: {0}")]
    Validation(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Policy {
    #[serde(default = "default_listen_addr")]
    pub listen_addr: String,
    #[serde(default = "default_audit_db")]
    pub audit_db: PathBuf,
    #[serde(default)]
    pub audit_jsonl: Option<PathBuf>,
    #[serde(default)]
    pub allow_hosts: Vec<String>,
    #[serde(default)]
    pub secret_bindings: Vec<SecretBinding>,
    #[serde(default)]
    pub agent_budgets: BTreeMap<String, AgentBudget>,
    #[serde(default)]
    pub alerts: AlertConfig,
    /// Strictly false in production. Only set to true in local integration tests
    /// targeting an ephemeral loopback mock upstream server.
    #[serde(default)]
    pub unsafe_allow_loopback_for_tests: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecretBinding {
    pub host: String,
    pub header_name: String,
    #[serde(default)]
    pub header_prefix: String,
    #[serde(default)]
    pub secret_env: Option<String>,
    /// Optional inline secret (primarily for tests or local encrypted config files).
    /// Never returned by redacted API summaries or audit logs.
    #[serde(default)]
    pub secret_value: Option<String>,
    #[serde(default)]
    pub allowed_methods: Vec<String>,
    #[serde(default)]
    pub allowed_path_prefixes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentBudget {
    pub daily_usd_cap: f64,
    #[serde(default = "default_warn_pct")]
    pub warn_threshold_pct: f64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AlertConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub webhook_url: String,
    #[serde(default)]
    pub telegram_bot_token_env: String,
    #[serde(default)]
    pub telegram_chat_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RedactedPolicySummary {
    pub listen_addr: String,
    pub allow_hosts: Vec<String>,
    pub secret_bindings: Vec<RedactedSecretBinding>,
    pub agent_budgets: BTreeMap<String, AgentBudget>,
    pub alerts_enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RedactedSecretBinding {
    pub host: String,
    pub header_name: String,
    pub allowed_methods: Vec<String>,
    pub allowed_path_prefixes: Vec<String>,
    pub secret_configured: bool,
}

fn default_listen_addr() -> String {
    "127.0.0.1:8899".to_string()
}

fn default_audit_db() -> PathBuf {
    PathBuf::from("./egressgate-audit.db")
}

fn default_warn_pct() -> f64 {
    80.0
}

impl Default for Policy {
    fn default() -> Self {
        let mut agent_budgets = BTreeMap::new();
        agent_budgets.insert(
            "default".to_string(),
            AgentBudget {
                daily_usd_cap: 15.0,
                warn_threshold_pct: 80.0,
            },
        );
        Self {
            listen_addr: default_listen_addr(),
            audit_db: default_audit_db(),
            audit_jsonl: None,
            allow_hosts: vec![
                "api.anthropic.com".to_string(),
                "api.openai.com".to_string(),
                "generativelanguage.googleapis.com".to_string(),
                "api.github.com".to_string(),
                "github.com".to_string(),
                "registry.npmjs.org".to_string(),
                "pypi.org".to_string(),
                "crates.io".to_string(),
            ],
            secret_bindings: Vec::new(),
            agent_budgets,
            alerts: AlertConfig::default(),
            unsafe_allow_loopback_for_tests: false,
        }
    }
}

impl Policy {
    pub fn from_file(path: &Path) -> Result<Self, PolicyError> {
        let raw = std::fs::read_to_string(path).map_err(|source| PolicyError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        let policy: Self = serde_yaml::from_str(&raw)?;
        policy.validate()?;
        Ok(policy)
    }

    pub fn validate(&self) -> Result<(), PolicyError> {
        for host in &self.allow_hosts {
            let trimmed = host.trim();
            if trimmed.is_empty() || trimmed == "*" || trimmed == "*." {
                return Err(PolicyError::Validation(format!(
                    "overly permissive or empty allow_hosts entry: {host:?}"
                )));
            }
        }
        for binding in &self.secret_bindings {
            let h = canonical_host(&binding.host);
            if h.is_empty() || h.contains('*') {
                return Err(PolicyError::Validation(format!(
                    "secret_bindings host must be an exact hostname (no wildcards): {:?}",
                    binding.host
                )));
            }
            if binding.header_name.trim().is_empty() {
                return Err(PolicyError::Validation(format!(
                    "secret_bindings header_name cannot be empty for host {}",
                    binding.host
                )));
            }
        }
        for (agent, budget) in &self.agent_budgets {
            if !budget.daily_usd_cap.is_finite() || budget.daily_usd_cap < 0.0 {
                return Err(PolicyError::Validation(format!(
                    "invalid daily_usd_cap for agent {agent}: {}",
                    budget.daily_usd_cap
                )));
            }
        }
        Ok(())
    }

    pub fn host_allowed(&self, host: &str) -> bool {
        let target = canonical_host(host);
        if target.is_empty() {
            return false;
        }
        self.allow_hosts.iter().any(|pattern| {
            let pat = canonical_host(pattern);
            if pat.is_empty() || pat == "*" {
                return false;
            }
            if let Some(suffix) = pat.strip_prefix("*.") {
                !suffix.is_empty()
                    && target.len() > suffix.len() + 1
                    && target.ends_with(suffix)
                    && target.as_bytes()[target.len() - suffix.len() - 1] == b'.'
            } else {
                target == pat
            }
        })
    }

    /// Resolves host-bound credential header strictly when the canonical destination host,
    /// HTTP method, and normalized path prefix match the binding. Never attaches a secret
    /// to any non-matching host or path traversal attempt.
    pub fn resolve_secret_for(
        &self,
        host: &str,
        method: &str,
        path: &str,
    ) -> Option<(String, String)> {
        let target = canonical_host(host);
        let method_upper = method.to_ascii_uppercase();
        let clean_path = path.split('?').next().unwrap_or(path);
        if clean_path.contains("..") {
            return None;
        }

        for binding in &self.secret_bindings {
            if canonical_host(&binding.host) != target {
                continue;
            }
            if !binding.allowed_methods.is_empty()
                && !binding
                    .allowed_methods
                    .iter()
                    .any(|m| m.eq_ignore_ascii_case(&method_upper))
            {
                continue;
            }
            if !binding.allowed_path_prefixes.is_empty()
                && !binding
                    .allowed_path_prefixes
                    .iter()
                    .any(|prefix| clean_path.starts_with(prefix))
            {
                continue;
            }
            let raw_secret = binding
                .secret_value
                .clone()
                .filter(|v| !v.is_empty())
                .or_else(|| {
                    binding
                        .secret_env
                        .as_deref()
                        .and_then(|env_name| std::env::var(env_name).ok())
                        .filter(|v| !v.is_empty())
                })?;

            let value = format!("{}{}", binding.header_prefix, raw_secret);
            return Some((binding.header_name.clone(), value));
        }

        None
    }

    pub fn budget_for(&self, agent_id: &str) -> Option<AgentBudget> {
        self.agent_budgets
            .get(agent_id)
            .or_else(|| self.agent_budgets.get("default"))
            .cloned()
    }

    pub fn redacted_summary(&self) -> RedactedPolicySummary {
        let bindings = self
            .secret_bindings
            .iter()
            .map(|b| {
                let configured = b
                    .secret_value
                    .as_deref()
                    .map(|v| !v.is_empty())
                    .unwrap_or(false)
                    || b.secret_env
                        .as_deref()
                        .and_then(|env_name| std::env::var(env_name).ok())
                        .map(|v| !v.is_empty())
                        .unwrap_or(false);
                RedactedSecretBinding {
                    host: b.host.clone(),
                    header_name: b.header_name.clone(),
                    allowed_methods: b.allowed_methods.clone(),
                    allowed_path_prefixes: b.allowed_path_prefixes.clone(),
                    secret_configured: configured,
                }
            })
            .collect();

        RedactedPolicySummary {
            listen_addr: self.listen_addr.clone(),
            allow_hosts: self.allow_hosts.clone(),
            secret_bindings: bindings,
            agent_budgets: self.agent_budgets.clone(),
            alerts_enabled: self.alerts.enabled,
        }
    }
}

pub fn canonical_host(raw: &str) -> String {
    raw.trim()
        .trim_end_matches('.')
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase()
}

/// Deterministic LLM API token pricing table (USD per 1M tokens).
pub fn estimate_llm_cost_usd(model: Option<&str>, input_tokens: u64, output_tokens: u64) -> f64 {
    let m = model.unwrap_or_default().to_ascii_lowercase();
    let (in_per_m, out_per_m) = if m.contains("opus") {
        (15.0, 75.0)
    } else if m.contains("sonnet") {
        (3.0, 15.0)
    } else if m.contains("haiku") {
        (0.8, 4.0)
    } else if m.contains("gpt-5") || m.contains("o3") {
        (5.0, 20.0)
    } else if m.contains("gpt-4o-mini") || m.contains("flash") || m.contains("deepseek") {
        (0.3, 1.2)
    } else if m.contains("gpt-4") || m.contains("gemini") {
        (2.5, 10.0)
    } else {
        // Conservative default for unknown frontier models
        (3.0, 15.0)
    };

    ((input_tokens as f64) * in_per_m + (output_tokens as f64) * out_per_m) / 1_000_000.0
}

/// Extracts USD cost from an LLM upstream HTTP response using:
/// 1. Explicit `x-egressgate-cost-usd` header (if present and valid),
/// 2. OpenAI/Anthropic JSON `usage` token counts (`input_tokens`/`output_tokens` or
///    `prompt_tokens`/`completion_tokens`),
/// 3. Conservative byte-length estimate for known LLM inference endpoints.
pub fn parse_response_cost_usd(
    host: &str,
    path: &str,
    explicit_cost_header: Option<&str>,
    body: &[u8],
    request_body_len: usize,
) -> f64 {
    if let Some(raw) = explicit_cost_header {
        if let Ok(v) = raw.trim().parse::<f64>() {
            if v.is_finite() && v >= 0.0 {
                return v;
            }
        }
    }

    if let Ok(json) = serde_json::from_slice::<serde_json::Value>(body) {
        let model = json.get("model").and_then(|v| v.as_str());
        if let Some(usage) = json.get("usage") {
            let input = usage
                .get("input_tokens")
                .or_else(|| usage.get("prompt_tokens"))
                .and_then(|v| v.as_u64());
            let output = usage
                .get("output_tokens")
                .or_else(|| usage.get("completion_tokens"))
                .and_then(|v| v.as_u64());
            if input.is_some() || output.is_some() {
                return estimate_llm_cost_usd(model, input.unwrap_or(0), output.unwrap_or(0));
            }
        }
    }

    let h = canonical_host(host);
    let is_llm_endpoint = h.contains("anthropic")
        || h.contains("openai")
        || h.contains("generativelanguage")
        || h.contains("openrouter")
        || path.contains("/v1/messages")
        || path.contains("/v1/chat/completions")
        || path.contains("/v1/responses");

    if is_llm_endpoint && (!body.is_empty() || request_body_len > 0) {
        let est_in = (request_body_len as u64 / 4).max(1);
        let est_out = (body.len() as u64 / 4).max(1);
        return estimate_llm_cost_usd(None, est_in, est_out);
    }

    0.0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wildcard_and_exact_host_matching() {
        let policy = Policy {
            allow_hosts: vec!["api.anthropic.com".into(), "*.github.com".into()],
            ..Policy::default()
        };
        assert!(policy.host_allowed("api.anthropic.com"));
        assert!(policy.host_allowed("API.ANTHROPIC.COM."));
        assert!(policy.host_allowed("api.github.com"));
        assert!(!policy.host_allowed("github.com"));
        assert!(!policy.host_allowed("evilgithub.com"));
        assert!(!policy.host_allowed("evil.example.com"));
    }

    #[test]
    fn secret_binding_never_leaks_to_wrong_host_or_path_traversal() {
        let policy = Policy {
            allow_hosts: vec!["api.anthropic.com".into(), "attacker.example.com".into()],
            secret_bindings: vec![SecretBinding {
                host: "api.anthropic.com".into(),
                header_name: "x-api-key".into(),
                header_prefix: "".into(),
                secret_env: None,
                secret_value: Some("sk-ant-real-host-secret".into()),
                allowed_methods: vec!["POST".into()],
                allowed_path_prefixes: vec!["/v1/messages".into()],
            }],
            ..Policy::default()
        };

        // Exact bound host + method + path succeeds
        assert_eq!(
            policy.resolve_secret_for("api.anthropic.com", "POST", "/v1/messages"),
            Some(("x-api-key".into(), "sk-ant-real-host-secret".into()))
        );
        // Different host NEVER gets the secret even if allowlisted
        assert_eq!(
            policy.resolve_secret_for("attacker.example.com", "POST", "/v1/messages"),
            None
        );
        // Disallowed method blocked
        assert_eq!(
            policy.resolve_secret_for("api.anthropic.com", "GET", "/v1/messages"),
            None
        );
        // Path traversal blocked
        assert_eq!(
            policy.resolve_secret_for("api.anthropic.com", "POST", "/v1/messages/../../admin"),
            None
        );
    }

    #[test]
    fn usage_json_cost_parsing_works_for_anthropic_and_openai() {
        let anth =
            br#"{"model":"claude-sonnet-4","usage":{"input_tokens":100000,"output_tokens":10000}}"#;
        let cost = parse_response_cost_usd("api.anthropic.com", "/v1/messages", None, anth, 0);
        // 0.1M * $3 + 0.01M * $15 = $0.30 + $0.15 = $0.45
        assert!((cost - 0.45).abs() < 1e-6, "got {cost}");

        let oai = br#"{"model":"gpt-5","usage":{"prompt_tokens":50000,"completion_tokens":5000}}"#;
        let cost2 = parse_response_cost_usd("api.openai.com", "/v1/chat/completions", None, oai, 0);
        // 0.05M * $5 + 0.005M * $20 = $0.25 + $0.10 = $0.35
        assert!((cost2 - 0.35).abs() < 1e-6, "got {cost2}");
    }
}
