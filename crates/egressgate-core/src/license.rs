use aws_lc_rs::rand as lc_rand;
use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair, UnparsedPublicKey, ED25519};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use thiserror::Error;

/// Prefix for offline-verifiable EgressGate v1 license keys:
/// `EG1.<base64url(canonical_json)>.<base64url(ed25519_sig)>`
pub const LICENSE_PREFIX: &str = "EG1";
const SIGNING_DOMAIN_SEPARATOR: &str = "egressgate-license-v1:";

/// Default studio Ed25519 public key (32 bytes, hex).
/// Release builds can embed a rotated key at compile time via `EGRESSGATE_EMBEDDED_PUBLIC_KEY`,
/// and operators can override at runtime via `EGRESSGATE_LICENSE_PUBLIC_KEY`.
pub const DEFAULT_STUDIO_PUBLIC_KEY_HEX: &str = match option_env!("EGRESSGATE_EMBEDDED_PUBLIC_KEY")
{
    Some(k) if !k.is_empty() => k,
    _ => "d83f9d717d1e86f03c574e2d43fb13ebcaffed024b92d73897b81c5b3f78dc48",
};

/// Maximum clock skew tolerated for `issued_at` in the future (5 minutes).
const MAX_CLOCK_SKEW_SECS: i64 = 300;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum LicenseError {
    #[error("malformed license format: expected EG1.<payload>.<signature>")]
    MalformedFormat,
    #[error("invalid base64url encoding in license: {0}")]
    InvalidEncoding(String),
    #[error("invalid Ed25519 public key: {0}")]
    InvalidPublicKey(String),
    #[error("invalid Ed25519 signing seed: {0}")]
    InvalidSigningKey(String),
    #[error("invalid Ed25519 signature (tampered or wrong key)")]
    InvalidSignature,
    #[error("invalid license payload JSON: {0}")]
    InvalidPayload(String),
    #[error("license expired at unix timestamp {expires_at}")]
    Expired { expires_at: i64 },
    #[error("license not yet valid (issued_at={issued_at})")]
    NotYetValid { issued_at: i64 },
    #[error("cryptographic operation failed")]
    CryptoFailure,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum LicenseTier {
    Oss,
    #[serde(alias = "solo_pro", alias = "solo-pro")]
    Pro,
    Team,
    #[serde(alias = "self-hosted", alias = "enterprise")]
    SelfHosted,
}

impl LicenseTier {
    pub fn as_str(self) -> &'static str {
        match self {
            LicenseTier::Oss => "oss",
            LicenseTier::Pro => "pro",
            LicenseTier::Team => "team",
            LicenseTier::SelfHosted => "self_hosted",
        }
    }

    pub fn display_name(self) -> &'static str {
        match self {
            LicenseTier::Oss => "OSS CLI (Apache-2.0)",
            LicenseTier::Pro => "Solo Pro",
            LicenseTier::Team => "Team",
            LicenseTier::SelfHosted => "Self-Hosted",
        }
    }

    pub fn default_seats(self) -> u32 {
        match self {
            LicenseTier::Oss | LicenseTier::Pro => 1,
            LicenseTier::Team => 10,
            LicenseTier::SelfHosted => 100,
        }
    }

    pub fn features(self) -> Vec<&'static str> {
        match self {
            LicenseTier::Oss => vec![
                "eg001_eg012_scanner",
                "sarif_2_1_0",
                "pinned_ip_ssrf_proxy",
                "host_bound_jit_secrets",
                "sha256_hash_chained_audit",
            ],
            LicenseTier::Pro => vec![
                "eg001_eg012_scanner",
                "sarif_2_1_0",
                "pinned_ip_ssrf_proxy",
                "host_bound_jit_secrets",
                "sha256_hash_chained_audit",
                "offline_ed25519_license",
                "signed_rule_feed",
                "instant_telegram_slack_alerts",
                "multi_machine_policy_sync",
            ],
            LicenseTier::Team => vec![
                "eg001_eg012_scanner",
                "sarif_2_1_0",
                "pinned_ip_ssrf_proxy",
                "host_bound_jit_secrets",
                "sha256_hash_chained_audit",
                "offline_ed25519_license",
                "signed_rule_feed",
                "instant_telegram_slack_alerts",
                "multi_machine_policy_sync",
                "github_pr_sarif_blocking",
                "shared_org_spend_policies",
                "weekly_signed_audit_digests",
            ],
            LicenseTier::SelfHosted => vec![
                "eg001_eg012_scanner",
                "sarif_2_1_0",
                "pinned_ip_ssrf_proxy",
                "host_bound_jit_secrets",
                "sha256_hash_chained_audit",
                "offline_ed25519_license",
                "signed_rule_feed",
                "instant_telegram_slack_alerts",
                "multi_machine_policy_sync",
                "github_pr_sarif_blocking",
                "shared_org_spend_policies",
                "weekly_signed_audit_digests",
                "airgapped_vpc_deployment",
                "compliance_audit_exports",
                "custom_eg_rules",
            ],
        }
    }

    pub fn parse_loose(raw: &str) -> Option<Self> {
        let lower = raw.trim().to_ascii_lowercase();
        if lower.contains("self") || lower.contains("enterprise") || lower.contains("vpc") {
            Some(LicenseTier::SelfHosted)
        } else if lower.contains("team") {
            Some(LicenseTier::Team)
        } else if lower.contains("pro") || lower.contains("solo") {
            Some(LicenseTier::Pro)
        } else if lower == "oss" || lower == "free" {
            Some(LicenseTier::Oss)
        } else {
            None
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LicensePayload {
    pub version: u8,
    pub license_id: String,
    pub tier: LicenseTier,
    pub email: String,
    pub seats: u32,
    pub issued_at: i64,
    pub expires_at: i64,
    #[serde(default = "default_issuer")]
    pub issuer: String,
}

fn default_issuer() -> String {
    format!("{} ({})", crate::STUDIO_BRAND, crate::STUDIO_DOMAIN)
}

impl LicensePayload {
    pub fn new(
        tier: LicenseTier,
        email: impl Into<String>,
        seats: u32,
        issued_at: i64,
        expires_at: i64,
    ) -> Self {
        let email_str = email.into();
        let license_id = derive_license_id(tier, &email_str, issued_at, expires_at);
        Self {
            version: 1,
            license_id,
            tier,
            email: email_str,
            seats: seats.max(1),
            issued_at,
            expires_at,
            issuer: default_issuer(),
        }
    }

    pub fn validate_semantics(&self) -> Result<(), LicenseError> {
        if self.version != 1 {
            return Err(LicenseError::InvalidPayload(format!(
                "unsupported license version {}",
                self.version
            )));
        }
        if self.tier == LicenseTier::Oss {
            return Err(LicenseError::InvalidPayload(
                "signed license tier must be pro, team, or self_hosted".into(),
            ));
        }
        if self.email.trim().is_empty() || !self.email.contains('@') {
            return Err(LicenseError::InvalidPayload(
                "license email must be a valid email address".into(),
            ));
        }
        if self.seats == 0 {
            return Err(LicenseError::InvalidPayload(
                "license seats must be >= 1".into(),
            ));
        }
        if self.license_id.trim().is_empty() {
            return Err(LicenseError::InvalidPayload(
                "license_id must not be empty".into(),
            ));
        }
        if self.expires_at <= self.issued_at {
            return Err(LicenseError::InvalidPayload(
                "expires_at must be strictly greater than issued_at".into(),
            ));
        }
        Ok(())
    }
}

fn derive_license_id(tier: LicenseTier, email: &str, issued_at: i64, expires_at: i64) -> String {
    let mut entropy = [0u8; 8];
    let _ = lc_rand::fill(&mut entropy);
    let mut hasher = Sha256::new();
    hasher.update(tier.as_str().as_bytes());
    hasher.update(b":");
    hasher.update(email.trim().to_ascii_lowercase().as_bytes());
    hasher.update(b":");
    hasher.update(issued_at.to_be_bytes());
    hasher.update(expires_at.to_be_bytes());
    hasher.update(entropy);
    let digest = hex::encode(hasher.finalize());
    format!("lic_{}", &digest[..16])
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VerifiedLicense {
    pub payload: LicensePayload,
    pub issued_at_iso: String,
    pub expires_at_iso: String,
    pub days_remaining: i64,
    pub offline_verified: bool,
    pub features: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LicenseStatus {
    pub active: bool,
    pub offline_verified: bool,
    pub tier: LicenseTier,
    pub tier_label: String,
    pub source: String,
    pub license_id: Option<String>,
    pub email_masked: Option<String>,
    pub seats: u32,
    pub issued_at: Option<i64>,
    pub expires_at: Option<i64>,
    pub expires_at_iso: Option<String>,
    pub days_remaining: Option<i64>,
    pub features: Vec<String>,
    pub error: Option<String>,
}

/// Ed25519 signing keypair wrapper (32-byte RFC 8032 seed + derived public key).
pub struct LicenseSigningKey {
    seed: [u8; 32],
    keypair: Ed25519KeyPair,
}

impl LicenseSigningKey {
    pub fn generate() -> Result<Self, LicenseError> {
        let mut seed = [0u8; 32];
        lc_rand::fill(&mut seed).map_err(|_| LicenseError::CryptoFailure)?;
        Self::from_seed_bytes(seed)
    }

    pub fn from_seed_bytes(seed: [u8; 32]) -> Result<Self, LicenseError> {
        let keypair = Ed25519KeyPair::from_seed_unchecked(&seed)
            .map_err(|e| LicenseError::InvalidSigningKey(e.to_string()))?;
        Ok(Self { seed, keypair })
    }

    /// Parses a 32-byte Ed25519 seed from either 64-character hex or base64url (no-pad).
    pub fn from_encoded_seed(raw: &str) -> Result<Self, LicenseError> {
        let bytes = decode_32_byte_key(raw)
            .map_err(|msg| LicenseError::InvalidSigningKey(msg.to_string()))?;
        Self::from_seed_bytes(bytes)
    }

    pub fn seed_hex(&self) -> String {
        hex::encode(self.seed)
    }

    pub fn public_key_bytes(&self) -> [u8; 32] {
        let mut out = [0u8; 32];
        out.copy_from_slice(self.keypair.public_key().as_ref());
        out
    }

    pub fn public_key_hex(&self) -> String {
        hex::encode(self.public_key_bytes())
    }

    /// Signs a license payload into an offline-verifiable `EG1.<payload>.<sig>` token.
    pub fn sign_license(&self, payload: &LicensePayload) -> Result<String, LicenseError> {
        payload.validate_semantics()?;
        let canonical =
            serde_json::to_vec(payload).map_err(|e| LicenseError::InvalidPayload(e.to_string()))?;
        let payload_b64 = URL_SAFE_NO_PAD.encode(canonical);
        let signing_msg = format!("{SIGNING_DOMAIN_SEPARATOR}{payload_b64}");
        let sig = self.keypair.sign(signing_msg.as_bytes());
        let sig_b64 = URL_SAFE_NO_PAD.encode(sig.as_ref());
        Ok(format!("{LICENSE_PREFIX}.{payload_b64}.{sig_b64}"))
    }
}

pub fn decode_32_byte_key(raw: &str) -> Result<[u8; 32], String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("key string is empty".into());
    }
    let bytes = if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        hex::decode(trimmed).map_err(|e| format!("invalid hex key: {e}"))?
    } else {
        URL_SAFE_NO_PAD
            .decode(trimmed)
            .map_err(|e| format!("expected 64-char hex or base64url 32-byte key: {e}"))?
    };
    if bytes.len() != 32 {
        return Err(format!("expected exactly 32 bytes, got {}", bytes.len()));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

/// Resolves the active Ed25519 verification public key:
/// 1. Explicit `override_key` if provided,
/// 2. `EGRESSGATE_LICENSE_PUBLIC_KEY` environment variable if set,
/// 3. Derived from `EGRESSGATE_LICENSE_SIGNING_KEY` if running on a studio billing node,
/// 4. Embedded studio default key (`DEFAULT_STUDIO_PUBLIC_KEY_HEX`).
pub fn resolve_public_key(override_key: Option<&str>) -> Result<[u8; 32], LicenseError> {
    if let Some(raw) = override_key.filter(|s| !s.trim().is_empty()) {
        return decode_32_byte_key(raw).map_err(LicenseError::InvalidPublicKey);
    }
    if let Ok(env_pub) = std::env::var("EGRESSGATE_LICENSE_PUBLIC_KEY") {
        if !env_pub.trim().is_empty() {
            return decode_32_byte_key(&env_pub).map_err(LicenseError::InvalidPublicKey);
        }
    }
    if let Ok(env_seed) = std::env::var("EGRESSGATE_LICENSE_SIGNING_KEY") {
        if !env_seed.trim().is_empty() {
            let signing = LicenseSigningKey::from_encoded_seed(&env_seed)?;
            return Ok(signing.public_key_bytes());
        }
    }
    decode_32_byte_key(DEFAULT_STUDIO_PUBLIC_KEY_HEX).map_err(LicenseError::InvalidPublicKey)
}

/// Verifies an `EG1.<payload>.<sig>` license key completely offline against `public_key` at `now_unix`.
pub fn verify_license_at(
    key: &str,
    public_key: &[u8; 32],
    now_unix: i64,
) -> Result<VerifiedLicense, LicenseError> {
    let trimmed = key.trim();
    let mut parts = trimmed.split('.');
    let prefix = parts.next().ok_or(LicenseError::MalformedFormat)?;
    let payload_b64 = parts.next().ok_or(LicenseError::MalformedFormat)?;
    let sig_b64 = parts.next().ok_or(LicenseError::MalformedFormat)?;
    if parts.next().is_some()
        || prefix != LICENSE_PREFIX
        || payload_b64.is_empty()
        || sig_b64.is_empty()
    {
        return Err(LicenseError::MalformedFormat);
    }

    let sig_bytes = URL_SAFE_NO_PAD
        .decode(sig_b64)
        .map_err(|e| LicenseError::InvalidEncoding(e.to_string()))?;
    if sig_bytes.len() != 64 {
        return Err(LicenseError::InvalidSignature);
    }

    let signing_msg = format!("{SIGNING_DOMAIN_SEPARATOR}{payload_b64}");
    let verifier = UnparsedPublicKey::new(&ED25519, public_key);
    verifier
        .verify(signing_msg.as_bytes(), &sig_bytes)
        .map_err(|_| LicenseError::InvalidSignature)?;

    let payload_bytes = URL_SAFE_NO_PAD
        .decode(payload_b64)
        .map_err(|e| LicenseError::InvalidEncoding(e.to_string()))?;
    let payload: LicensePayload = serde_json::from_slice(&payload_bytes)
        .map_err(|e| LicenseError::InvalidPayload(e.to_string()))?;
    payload.validate_semantics()?;

    if now_unix > payload.expires_at {
        return Err(LicenseError::Expired {
            expires_at: payload.expires_at,
        });
    }
    if payload.issued_at > now_unix + MAX_CLOCK_SKEW_SECS {
        return Err(LicenseError::NotYetValid {
            issued_at: payload.issued_at,
        });
    }

    let remaining_secs = (payload.expires_at - now_unix).max(0);
    let days_remaining = remaining_secs / 86_400;
    let features = payload
        .tier
        .features()
        .into_iter()
        .map(String::from)
        .collect();

    Ok(VerifiedLicense {
        issued_at_iso: format_unix_iso(payload.issued_at),
        expires_at_iso: format_unix_iso(payload.expires_at),
        days_remaining,
        offline_verified: true,
        features,
        payload,
    })
}

/// Verifies an `EG1.<payload>.<sig>` license key offline against `public_key` using current UTC time.
pub fn verify_license(key: &str, public_key: &[u8; 32]) -> Result<VerifiedLicense, LicenseError> {
    verify_license_at(key, public_key, Utc::now().timestamp())
}

pub fn format_unix_iso(ts: i64) -> String {
    DateTime::<Utc>::from_timestamp(ts, 0)
        .map(|dt| dt.to_rfc3339())
        .unwrap_or_else(|| ts.to_string())
}

pub fn mask_email(email: &str) -> String {
    let trimmed = email.trim();
    let Some((local, domain)) = trimmed.split_once('@') else {
        return "***".to_string();
    };
    let visible: String = local.chars().take(2).collect();
    format!("{visible}***@{domain}")
}

pub fn default_license_file_candidates() -> Vec<PathBuf> {
    let mut paths = Vec::new();
    if let Ok(path) = std::env::var("EGRESSGATE_LICENSE_FILE") {
        if !path.trim().is_empty() {
            paths.push(PathBuf::from(path));
        }
    }
    if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME") {
        if !xdg.trim().is_empty() {
            paths.push(PathBuf::from(xdg).join("egressgate").join("license.key"));
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        if !home.trim().is_empty() {
            paths.push(
                PathBuf::from(home)
                    .join(".config")
                    .join("egressgate")
                    .join("license.key"),
            );
        }
    }
    paths.push(PathBuf::from("./egressgate.license"));
    paths
}

/// Inspects local license state (explicit key -> explicit file -> `EGRESSGATE_LICENSE_KEY` ->
/// standard config files -> OSS default). Never makes any network request.
pub fn inspect_license_status(
    explicit_key: Option<&str>,
    explicit_file: Option<&Path>,
    public_key: &[u8; 32],
    now_unix: i64,
) -> LicenseStatus {
    let resolved: Option<(String, String)> =
        if let Some(k) = explicit_key.filter(|s| !s.trim().is_empty()) {
            Some((k.trim().to_string(), "cli".to_string()))
        } else if let Some(path) = explicit_file {
            match std::fs::read_to_string(path) {
                Ok(content) if !content.trim().is_empty() => Some((
                    content.trim().to_string(),
                    format!("file:{}", path.display()),
                )),
                Ok(_) => {
                    return invalid_status(
                        format!("file:{}", path.display()),
                        "license file is empty".into(),
                    );
                }
                Err(err) => {
                    return invalid_status(
                        format!("file:{}", path.display()),
                        format!("failed reading license file: {err}"),
                    );
                }
            }
        } else if let Ok(env_key) = std::env::var("EGRESSGATE_LICENSE_KEY") {
            if !env_key.trim().is_empty() {
                Some((
                    env_key.trim().to_string(),
                    "env:EGRESSGATE_LICENSE_KEY".to_string(),
                ))
            } else {
                find_file_license()
            }
        } else {
            find_file_license()
        };

    let Some((raw_key, source)) = resolved else {
        return LicenseStatus {
            active: true,
            offline_verified: true,
            tier: LicenseTier::Oss,
            tier_label: LicenseTier::Oss.display_name().to_string(),
            source: "oss_default".to_string(),
            license_id: None,
            email_masked: None,
            seats: 1,
            issued_at: None,
            expires_at: None,
            expires_at_iso: None,
            days_remaining: None,
            features: LicenseTier::Oss
                .features()
                .into_iter()
                .map(String::from)
                .collect(),
            error: None,
        };
    };

    match verify_license_at(&raw_key, public_key, now_unix) {
        Ok(verified) => LicenseStatus {
            active: true,
            offline_verified: true,
            tier: verified.payload.tier,
            tier_label: verified.payload.tier.display_name().to_string(),
            source,
            license_id: Some(verified.payload.license_id),
            email_masked: Some(mask_email(&verified.payload.email)),
            seats: verified.payload.seats,
            issued_at: Some(verified.payload.issued_at),
            expires_at: Some(verified.payload.expires_at),
            expires_at_iso: Some(verified.expires_at_iso),
            days_remaining: Some(verified.days_remaining),
            features: verified.features,
            error: None,
        },
        Err(err) => invalid_status(source, err.to_string()),
    }
}

fn find_file_license() -> Option<(String, String)> {
    for path in default_license_file_candidates() {
        if let Ok(content) = std::fs::read_to_string(&path) {
            let trimmed = content.trim();
            if !trimmed.is_empty() {
                return Some((trimmed.to_string(), format!("file:{}", path.display())));
            }
        }
    }
    None
}

fn invalid_status(source: String, error: String) -> LicenseStatus {
    LicenseStatus {
        active: false,
        offline_verified: false,
        tier: LicenseTier::Oss,
        tier_label: LicenseTier::Oss.display_name().to_string(),
        source,
        license_id: None,
        email_masked: None,
        seats: 1,
        issued_at: None,
        expires_at: None,
        expires_at_iso: None,
        days_remaining: None,
        features: LicenseTier::Oss
            .features()
            .into_iter()
            .map(String::from)
            .collect(),
        error: Some(error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_keypair() -> LicenseSigningKey {
        LicenseSigningKey::from_seed_bytes([0x42u8; 32]).unwrap()
    }

    #[test]
    fn default_studio_public_key_is_valid_32_byte_key() {
        let bytes = decode_32_byte_key(DEFAULT_STUDIO_PUBLIC_KEY_HEX).unwrap();
        assert_eq!(bytes.len(), 32);
    }

    #[test]
    fn sign_and_verify_pro_team_and_self_hosted_offline() {
        let signing = sample_keypair();
        let pubkey = signing.public_key_bytes();
        let now = 1_798_000_000i64;

        for (tier, seats) in [
            (LicenseTier::Pro, 1),
            (LicenseTier::Team, 10),
            (LicenseTier::SelfHosted, 50),
        ] {
            let payload = LicensePayload::new(
                tier,
                "security@acme.dev",
                seats,
                now - 60,
                now + 30 * 86_400,
            );
            let token = signing.sign_license(&payload).unwrap();
            assert!(token.starts_with("EG1."));

            let verified = verify_license_at(&token, &pubkey, now).unwrap();
            assert!(verified.offline_verified);
            assert_eq!(verified.payload.tier, tier);
            assert_eq!(verified.payload.seats, seats);
            assert_eq!(verified.payload.email, "security@acme.dev");
            assert_eq!(verified.days_remaining, 30);
        }
    }

    #[test]
    fn tampered_payload_or_signature_or_wrong_key_is_rejected() {
        let signing = sample_keypair();
        let pubkey = signing.public_key_bytes();
        let now = 1_798_000_000i64;
        let payload = LicensePayload::new(
            LicenseTier::Pro,
            "dev@acme.dev",
            1,
            now - 10,
            now + 86_400 * 30,
        );
        let token = signing.sign_license(&payload).unwrap();

        // 1. Tamper payload (escalate tier from pro -> team without re-signing)
        let parts: Vec<&str> = token.split('.').collect();
        let mut escalated = payload.clone();
        escalated.tier = LicenseTier::Team;
        escalated.seats = 999;
        let tampered_payload_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&escalated).unwrap());
        let tampered_token = format!("{}.{}.{}", parts[0], tampered_payload_b64, parts[2]);
        assert_eq!(
            verify_license_at(&tampered_token, &pubkey, now).unwrap_err(),
            LicenseError::InvalidSignature
        );

        // 2. Flip 1 byte in signature
        let mut sig_bytes = URL_SAFE_NO_PAD.decode(parts[2]).unwrap();
        sig_bytes[0] ^= 0x01;
        let bad_sig_token = format!(
            "{}.{}.{}",
            parts[0],
            parts[1],
            URL_SAFE_NO_PAD.encode(sig_bytes)
        );
        assert_eq!(
            verify_license_at(&bad_sig_token, &pubkey, now).unwrap_err(),
            LicenseError::InvalidSignature
        );

        // 3. Wrong public key
        let other = LicenseSigningKey::from_seed_bytes([0x99u8; 32]).unwrap();
        assert_eq!(
            verify_license_at(&token, &other.public_key_bytes(), now).unwrap_err(),
            LicenseError::InvalidSignature
        );

        // 4. Malformed format
        assert_eq!(
            verify_license_at("EG2.abc.def", &pubkey, now).unwrap_err(),
            LicenseError::MalformedFormat
        );
        assert_eq!(
            verify_license_at("not-a-license", &pubkey, now).unwrap_err(),
            LicenseError::MalformedFormat
        );
    }

    #[test]
    fn expired_and_future_issued_licenses_are_rejected() {
        let signing = sample_keypair();
        let pubkey = signing.public_key_bytes();
        let now = 1_798_000_000i64;

        let expired_payload =
            LicensePayload::new(LicenseTier::Pro, "expired@acme.dev", 1, now - 7200, now - 1);
        let expired_key = signing.sign_license(&expired_payload).unwrap();
        assert_eq!(
            verify_license_at(&expired_key, &pubkey, now).unwrap_err(),
            LicenseError::Expired {
                expires_at: now - 1
            }
        );

        let future_payload = LicensePayload::new(
            LicenseTier::Team,
            "future@acme.dev",
            5,
            now + 3600,
            now + 86_400 * 30,
        );
        let future_key = signing.sign_license(&future_payload).unwrap();
        assert_eq!(
            verify_license_at(&future_key, &pubkey, now).unwrap_err(),
            LicenseError::NotYetValid {
                issued_at: now + 3600
            }
        );
    }

    #[test]
    fn inspect_license_status_supports_valid_and_invalid_cli_keys() {
        let signing = LicenseSigningKey::generate().unwrap();
        let pubkey = signing.public_key_bytes();
        let now = 1_798_000_000i64;
        let payload = LicensePayload::new(
            LicenseTier::Team,
            "ops@example.com",
            10,
            now - 10,
            now + 86_400 * 15,
        );
        let key = signing.sign_license(&payload).unwrap();

        let status = inspect_license_status(Some(&key), None, &pubkey, now);
        assert!(status.active);
        assert!(status.offline_verified);
        assert_eq!(status.tier, LicenseTier::Team);
        assert_eq!(status.seats, 10);
        assert_eq!(status.email_masked.as_deref(), Some("op***@example.com"));
        assert_eq!(status.days_remaining, Some(15));

        let bad = inspect_license_status(Some("EG1.bad.key"), None, &pubkey, now);
        assert!(!bad.active);
        assert!(bad.error.is_some());
    }
}
