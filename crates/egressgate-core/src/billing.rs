use crate::license::LicenseTier;
use aws_lc_rs::hmac;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

/// Maximum clock skew accepted for Paddle `ts=...` signed webhook timestamps (5 minutes).
pub const MAX_WEBHOOK_TIMESTAMP_SKEW_SECS: i64 = 300;
/// Official Solana Mainnet USDC SPL Mint address (Circle).
pub const SOLANA_USDC_MINT: &str = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v";
/// Official Base Mainnet USDC ERC-20 contract address (Circle).
pub const BASE_USDC_CONTRACT: &str = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";

#[derive(Debug, Error, PartialEq, Eq)]
pub enum BillingError {
    #[error("missing webhook signature header (expected X-Signature or Paddle-Signature)")]
    MissingSignature,
    #[error("malformed webhook signature header: {0}")]
    MalformedSignature(String),
    #[error("webhook signature verification failed")]
    InvalidSignature,
    #[error("webhook timestamp outside allowed replay window ({age_secs}s skew)")]
    StaleTimestamp { age_secs: i64 },
    #[error("invalid webhook JSON payload: {0}")]
    InvalidPayload(String),
    #[error("unsupported or ignored billing event: {0}")]
    IgnoredEvent(String),
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum BillingProvider {
    LemonSqueezy,
    Paddle,
}

impl BillingProvider {
    pub fn as_str(self) -> &'static str {
        match self {
            BillingProvider::LemonSqueezy => "lemonsqueezy",
            BillingProvider::Paddle => "paddle",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ParsedOrderEvent {
    pub provider: BillingProvider,
    pub event_id: String,
    pub event_name: String,
    pub email: String,
    pub tier: LicenseTier,
    pub seats: u32,
    pub duration_days: i64,
}

/// Computes lowercase hex HMAC-SHA256 using `aws-lc-rs`.
pub fn compute_hmac_sha256_hex(secret: &str, message: &[u8]) -> String {
    let key = hmac::Key::new(hmac::HMAC_SHA256, secret.as_bytes());
    let tag = hmac::sign(&key, message);
    hex::encode(tag.as_ref())
}

/// Constant-time HMAC-SHA256 verification against a hex-encoded signature.
pub fn verify_hmac_sha256_hex(
    secret: &str,
    message: &[u8],
    sig_hex: &str,
) -> Result<(), BillingError> {
    let trimmed = sig_hex.trim();
    if trimmed.is_empty() {
        return Err(BillingError::MissingSignature);
    }
    let decoded = hex::decode(trimmed)
        .map_err(|_| BillingError::MalformedSignature("signature is not valid hex".into()))?;
    let key = hmac::Key::new(hmac::HMAC_SHA256, secret.as_bytes());
    hmac::verify(&key, message, &decoded).map_err(|_| BillingError::InvalidSignature)
}

/// Verifies a LemonSqueezy `X-Signature` header (hex HMAC-SHA256 of the exact raw request body).
pub fn verify_lemonsqueezy_signature(
    secret: &str,
    raw_body: &[u8],
    signature_header: &str,
) -> Result<(), BillingError> {
    verify_hmac_sha256_hex(secret, raw_body, signature_header)
}

/// Verifies a Paddle `Paddle-Signature` header (`ts=<unix>;h1=<hex-hmac-sha256>`)
/// over `"{ts}:{raw_body}"` and enforces a strict timestamp freshness window.
pub fn verify_paddle_signature(
    secret: &str,
    raw_body: &[u8],
    signature_header: &str,
    now_unix: i64,
) -> Result<(), BillingError> {
    let mut ts_str: Option<&str> = None;
    let mut h1_hex: Option<&str> = None;
    for part in signature_header.split(';') {
        let trimmed = part.trim();
        if let Some(val) = trimmed.strip_prefix("ts=") {
            ts_str = Some(val.trim());
        } else if let Some(val) = trimmed.strip_prefix("h1=") {
            h1_hex = Some(val.trim());
        }
    }

    let ts_raw = ts_str.ok_or_else(|| {
        BillingError::MalformedSignature("missing ts= in Paddle-Signature".into())
    })?;
    let h1 = h1_hex.ok_or_else(|| {
        BillingError::MalformedSignature("missing h1= in Paddle-Signature".into())
    })?;
    let ts: i64 = ts_raw
        .parse()
        .map_err(|_| BillingError::MalformedSignature("non-integer ts= value".into()))?;

    let age_secs = (now_unix - ts).abs();
    if age_secs > MAX_WEBHOOK_TIMESTAMP_SKEW_SECS {
        return Err(BillingError::StaleTimestamp { age_secs });
    }

    let mut signed_payload = Vec::with_capacity(ts_raw.len() + 1 + raw_body.len());
    signed_payload.extend_from_slice(ts_raw.as_bytes());
    signed_payload.push(b':');
    signed_payload.extend_from_slice(raw_body);

    verify_hmac_sha256_hex(secret, &signed_payload, h1)
}

/// Verifies either Paddle (`Paddle-Signature`) or LemonSqueezy (`X-Signature`) headers
/// and parses supported order-created / payment-succeeded payloads into a normalized order event.
pub fn verify_and_parse_webhook(
    secret: &str,
    raw_body: &[u8],
    lemonsqueezy_sig: Option<&str>,
    paddle_sig: Option<&str>,
    now_unix: i64,
) -> Result<ParsedOrderEvent, BillingError> {
    let provider = if let Some(p_sig) = paddle_sig.filter(|s| !s.trim().is_empty()) {
        verify_paddle_signature(secret, raw_body, p_sig, now_unix)?;
        BillingProvider::Paddle
    } else if let Some(ls_sig) = lemonsqueezy_sig.filter(|s| !s.trim().is_empty()) {
        verify_lemonsqueezy_signature(secret, raw_body, ls_sig)?;
        BillingProvider::LemonSqueezy
    } else {
        return Err(BillingError::MissingSignature);
    };

    let json: serde_json::Value = serde_json::from_slice(raw_body)
        .map_err(|e| BillingError::InvalidPayload(e.to_string()))?;

    match provider {
        BillingProvider::LemonSqueezy => parse_lemonsqueezy_order(&json, raw_body),
        BillingProvider::Paddle => parse_paddle_order(&json, raw_body),
    }
}

fn parse_lemonsqueezy_order(
    json: &serde_json::Value,
    raw_body: &[u8],
) -> Result<ParsedOrderEvent, BillingError> {
    let event_name = json
        .pointer("/meta/event_name")
        .and_then(|v| v.as_str())
        .ok_or_else(|| BillingError::InvalidPayload("missing meta.event_name".into()))?;

    if !matches!(
        event_name,
        "order_created" | "subscription_created" | "subscription_payment_success"
    ) {
        return Err(BillingError::IgnoredEvent(event_name.to_string()));
    }

    let data_id = json
        .pointer("/data/id")
        .and_then(|v| {
            v.as_str()
                .map(String::from)
                .or_else(|| v.as_i64().map(|n| n.to_string()))
        })
        .unwrap_or_else(|| sha256_short_hex(raw_body));
    let webhook_id = json
        .pointer("/meta/webhook_id")
        .and_then(|v| v.as_str())
        .map(String::from);
    let event_id = match webhook_id {
        Some(wid) if !wid.trim().is_empty() => format!("ls:{wid}"),
        _ => format!("ls:{event_name}:{data_id}"),
    };

    let email = json
        .pointer("/data/attributes/user_email")
        .or_else(|| json.pointer("/meta/custom_data/email"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| s.contains('@'))
        .ok_or_else(|| BillingError::InvalidPayload("missing customer email".into()))?
        .to_string();

    let hint = json
        .pointer("/meta/custom_data/tier")
        .or_else(|| json.pointer("/data/attributes/first_order_item/variant_name"))
        .or_else(|| json.pointer("/data/attributes/first_order_item/product_name"))
        .or_else(|| json.pointer("/data/attributes/variant_name"))
        .and_then(|v| v.as_str())
        .unwrap_or("pro");

    let tier = LicenseTier::parse_loose(hint)
        .filter(|t| *t != LicenseTier::Oss)
        .unwrap_or(LicenseTier::Pro);

    let seats = json
        .pointer("/meta/custom_data/seats")
        .and_then(|v| v.as_u64())
        .map(|s| s.clamp(1, 10_000) as u32)
        .unwrap_or_else(|| tier.default_seats());

    let duration_days = json
        .pointer("/meta/custom_data/duration_days")
        .and_then(|v| v.as_i64())
        .map(|d| d.clamp(1, 3650))
        .unwrap_or_else(|| {
            if hint.to_ascii_lowercase().contains("annual")
                || hint.to_ascii_lowercase().contains("year")
            {
                365
            } else {
                31
            }
        });

    Ok(ParsedOrderEvent {
        provider: BillingProvider::LemonSqueezy,
        event_id,
        event_name: event_name.to_string(),
        email,
        tier,
        seats,
        duration_days,
    })
}

fn parse_paddle_order(
    json: &serde_json::Value,
    raw_body: &[u8],
) -> Result<ParsedOrderEvent, BillingError> {
    let event_name = json
        .get("event_type")
        .and_then(|v| v.as_str())
        .ok_or_else(|| BillingError::InvalidPayload("missing event_type".into()))?;

    if !matches!(
        event_name,
        "transaction.completed" | "subscription.activated" | "order.created"
    ) {
        return Err(BillingError::IgnoredEvent(event_name.to_string()));
    }

    let raw_id = json
        .get("event_id")
        .or_else(|| json.pointer("/data/id"))
        .and_then(|v| v.as_str())
        .map(String::from)
        .unwrap_or_else(|| sha256_short_hex(raw_body));
    let event_id = format!("paddle:{raw_id}");

    let email = json
        .pointer("/data/customer_email")
        .or_else(|| json.pointer("/data/custom_data/email"))
        .or_else(|| json.pointer("/data/customer/email"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| s.contains('@'))
        .ok_or_else(|| BillingError::InvalidPayload("missing customer email".into()))?
        .to_string();

    let hint = json
        .pointer("/data/custom_data/tier")
        .or_else(|| json.pointer("/data/items/0/price/name"))
        .or_else(|| json.pointer("/data/items/0/product/name"))
        .and_then(|v| v.as_str())
        .unwrap_or("pro");

    let tier = LicenseTier::parse_loose(hint)
        .filter(|t| *t != LicenseTier::Oss)
        .unwrap_or(LicenseTier::Pro);

    let seats = json
        .pointer("/data/custom_data/seats")
        .and_then(|v| v.as_u64())
        .map(|s| s.clamp(1, 10_000) as u32)
        .unwrap_or_else(|| tier.default_seats());

    let duration_days = json
        .pointer("/data/custom_data/duration_days")
        .and_then(|v| v.as_i64())
        .map(|d| d.clamp(1, 3650))
        .unwrap_or_else(|| {
            if hint.to_ascii_lowercase().contains("annual")
                || hint.to_ascii_lowercase().contains("year")
            {
                365
            } else {
                31
            }
        });

    Ok(ParsedOrderEvent {
        provider: BillingProvider::Paddle,
        event_id,
        event_name: event_name.to_string(),
        email,
        tier,
        seats,
        duration_days,
    })
}

fn sha256_short_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex::encode(hasher.finalize())[..20].to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PlanPricing {
    pub id: String,
    pub name: String,
    pub monthly_usd: u32,
    pub annual_usd: u32,
    pub seats: u32,
    pub checkout_url: Option<String>,
    pub highlights: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UsdcInvoiceRequest {
    pub tier: String,
    pub email: String,
    #[serde(default = "default_usdc_network")]
    pub network: String,
    #[serde(default = "default_months")]
    pub months: u32,
}

fn default_usdc_network() -> String {
    "solana".to_string()
}

fn default_months() -> u32 {
    1
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UsdcInvoice {
    pub invoice_id: String,
    pub configured: bool,
    pub studio: String,
    pub fulfillment_email: String,
    pub tier: LicenseTier,
    pub tier_label: String,
    pub seats: u32,
    pub months: u32,
    pub asset: String,
    pub amount_usdc: u32,
    pub network: String,
    pub token_contract: String,
    pub recipient_wallet: Option<String>,
    pub memo: String,
    pub solana_pay_uri: Option<String>,
    pub offline_license_format: String,
    pub instructions: String,
}

pub fn price_for_tier(tier: LicenseTier, months: u32) -> (u32, u32) {
    let (monthly, annual): (u32, u32) = match tier {
        LicenseTier::Oss => (0, 0),
        LicenseTier::Pro => (19, 180),
        LicenseTier::Team => (49, 490),
        LicenseTier::SelfHosted => (149, 1490),
    };
    if months >= 12 {
        (annual, 12)
    } else {
        (
            monthly.saturating_mul(months.clamp(1, 11)),
            months.clamp(1, 11),
        )
    }
}

pub fn build_usdc_invoice(
    req: &UsdcInvoiceRequest,
    wallet: Option<&str>,
) -> Result<UsdcInvoice, String> {
    let tier = LicenseTier::parse_loose(&req.tier)
        .filter(|t| *t != LicenseTier::Oss)
        .ok_or_else(|| "tier must be one of: pro, team, self_hosted".to_string())?;
    let email = req.email.trim();
    if email.is_empty() || !email.contains('@') {
        return Err("please enter a valid delivery email address".to_string());
    }

    let network_norm = match req.network.trim().to_ascii_lowercase().as_str() {
        "base" | "base-mainnet" | "evm" => "base",
        _ => "solana",
    };
    let (amount_usdc, months) = price_for_tier(tier, req.months);
    let now = Utc::now().timestamp();
    let mut hasher = Sha256::new();
    hasher.update(tier.as_str().as_bytes());
    hasher.update(email.to_ascii_lowercase().as_bytes());
    hasher.update(network_norm.as_bytes());
    hasher.update(now.to_be_bytes());
    let short = hex::encode(hasher.finalize())[..10].to_ascii_uppercase();
    let invoice_id = format!("EG-INV-{short}");
    let memo = format!("EG-{}-{short}", tier.as_str().to_ascii_uppercase());

    let clean_wallet = wallet
        .map(str::trim)
        .filter(|w| !w.is_empty())
        .map(String::from);
    let configured = clean_wallet.is_some();

    let token_contract = if network_norm == "base" {
        BASE_USDC_CONTRACT.to_string()
    } else {
        SOLANA_USDC_MINT.to_string()
    };

    let solana_pay_uri = if network_norm == "solana" {
        clean_wallet.as_ref().map(|w| {
            format!(
                "solana:{w}?amount={amount_usdc}&spl-token={SOLANA_USDC_MINT}&label=Kamil%20Solutions%20EgressGate&memo={memo}"
            )
        })
    } else {
        None
    };

    let instructions = if let Some(ref w) = clean_wallet {
        format!(
            "Send exactly {amount_usdc} USDC on {} to {w} with memo {memo}, then forward the transaction signature to {} to receive your offline Ed25519 EG1 license key.",
            if network_norm == "base" { "Base" } else { "Solana" },
            crate::STUDIO_EMAIL
        )
    } else {
        format!(
            "USDC direct checkout is not yet activated on this instance. Set EGRESSGATE_USDC_WALLET (Solana or Base address) in server environment to enable instant USDC invoicing, or contact {}.",
            crate::STUDIO_EMAIL
        )
    };

    Ok(UsdcInvoice {
        invoice_id,
        configured,
        studio: format!("{} ({})", crate::STUDIO_BRAND, crate::STUDIO_DOMAIN),
        fulfillment_email: crate::STUDIO_EMAIL.to_string(),
        tier,
        tier_label: tier.display_name().to_string(),
        seats: tier.default_seats(),
        months,
        asset: "USDC".to_string(),
        amount_usdc,
        network: network_norm.to_string(),
        token_contract,
        recipient_wallet: clean_wallet,
        memo,
        solana_pay_uri,
        offline_license_format: "Ed25519 EG1.<payload>.<sig> (100% offline verified)".to_string(),
        instructions,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lemonsqueezy_hmac_verification_and_order_parsing() {
        let secret = "whsec_test_ls_secret_987";
        let body = br#"{
            "meta": {
                "event_name": "order_created",
                "webhook_id": "wh_ls_001",
                "custom_data": { "tier": "team", "seats": 12 }
            },
            "data": {
                "id": "ord_991",
                "attributes": {
                    "user_email": "lead@studio.dev",
                    "first_order_item": { "variant_name": "EgressGate Team Monthly" }
                }
            }
        }"#;
        let sig = compute_hmac_sha256_hex(secret, body);

        let parsed = verify_and_parse_webhook(secret, body, Some(&sig), None, 1_798_000_000)
            .expect("valid LemonSqueezy webhook");
        assert_eq!(parsed.provider, BillingProvider::LemonSqueezy);
        assert_eq!(parsed.event_id, "ls:wh_ls_001");
        assert_eq!(parsed.email, "lead@studio.dev");
        assert_eq!(parsed.tier, LicenseTier::Team);
        assert_eq!(parsed.seats, 12);

        // Tampered body must fail HMAC verification
        let mut tampered = body.to_vec();
        tampered.push(b' ');
        assert_eq!(
            verify_and_parse_webhook(secret, &tampered, Some(&sig), None, 1_798_000_000)
                .unwrap_err(),
            BillingError::InvalidSignature
        );
    }

    #[test]
    fn paddle_hmac_and_timestamp_window_verification() {
        let secret = "pdl_ntfset_test_secret";
        let now = 1_798_000_500i64;
        let body = br#"{
            "event_id": "evt_01J_PADDLE",
            "event_type": "transaction.completed",
            "data": {
                "id": "txn_777",
                "customer_email": "ops@company.io",
                "items": [{ "price": { "name": "EgressGate Solo Pro Annual" } }]
            }
        }"#;
        let signed = format!("{now}:{}", std::str::from_utf8(body).unwrap());
        let h1 = compute_hmac_sha256_hex(secret, signed.as_bytes());
        let header = format!("ts={now};h1={h1}");

        let parsed = verify_and_parse_webhook(secret, body, None, Some(&header), now + 30)
            .expect("valid Paddle webhook");
        assert_eq!(parsed.provider, BillingProvider::Paddle);
        assert_eq!(parsed.event_id, "paddle:evt_01J_PADDLE");
        assert_eq!(parsed.tier, LicenseTier::Pro);
        assert_eq!(parsed.duration_days, 365);

        // Stale timestamp beyond 300s skew must be rejected
        assert!(matches!(
            verify_and_parse_webhook(secret, body, None, Some(&header), now + 601).unwrap_err(),
            BillingError::StaleTimestamp { .. }
        ));
    }

    #[test]
    fn usdc_invoice_handles_configured_and_unconfigured_wallet() {
        let req = UsdcInvoiceRequest {
            tier: "pro".into(),
            email: "builder@acme.dev".into(),
            network: "solana".into(),
            months: 12,
        };

        let unconfigured = build_usdc_invoice(&req, None).unwrap();
        assert!(!unconfigured.configured);
        assert_eq!(unconfigured.amount_usdc, 180);
        assert!(unconfigured.recipient_wallet.is_none());
        assert!(unconfigured.solana_pay_uri.is_none());

        let configured =
            build_usdc_invoice(&req, Some("9xQeWvG816bUx9EPjHmaT23yvVM2ZWbrrpZb9PusVFin")).unwrap();
        assert!(configured.configured);
        assert_eq!(configured.amount_usdc, 180);
        assert!(configured
            .solana_pay_uri
            .as_deref()
            .unwrap()
            .starts_with("solana:9xQeWvG816bUx9EPjHmaT23yvVM2ZWbrrpZb9PusVFin?amount=180"));
    }
}
