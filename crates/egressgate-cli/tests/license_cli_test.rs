use egressgate_core::license::{LicensePayload, LicenseSigningKey, LicenseTier};
use std::process::Command;

fn egressgate_bin() -> &'static str {
    env!("CARGO_BIN_EXE_egressgate")
}

#[test]
fn cli_license_status_defaults_to_oss_cleanly() {
    let out = Command::new(egressgate_bin())
        .args(["license", "status", "--json"])
        .env_remove("EGRESSGATE_LICENSE_KEY")
        .env_remove("EGRESSGATE_LICENSE_FILE")
        .env_remove("EGRESSGATE_LICENSE_PUBLIC_KEY")
        .env_remove("EGRESSGATE_LICENSE_SIGNING_KEY")
        .output()
        .expect("run egressgate license status");

    assert!(
        out.status.success(),
        "expected exit 0, stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let json: serde_json::Value = serde_json::from_slice(&out.stdout).expect("valid JSON");
    assert_eq!(json["active"], true);
    assert_eq!(json["tier"], "oss");
    assert_eq!(json["offline_verified"], true);
}

#[test]
fn cli_license_keygen_verify_and_status_roundtrip_offline() {
    let kg = Command::new(egressgate_bin())
        .args(["license", "keygen", "--json"])
        .output()
        .expect("run egressgate license keygen");
    assert!(kg.status.success());
    let kg_json: serde_json::Value = serde_json::from_slice(&kg.stdout).expect("valid JSON");
    let seed_hex = kg_json["signing_seed_hex"].as_str().unwrap();
    let pub_hex = kg_json["public_key_hex"].as_str().unwrap();
    assert_eq!(seed_hex.len(), 64);
    assert_eq!(pub_hex.len(), 64);

    let signer = LicenseSigningKey::from_encoded_seed(seed_hex).unwrap();
    let now = chrono::Utc::now().timestamp();
    let payload = LicensePayload::new(
        LicenseTier::Team,
        "secops@example.com",
        10,
        now - 30,
        now + 86_400 * 30,
    );
    let token = signer.sign_license(&payload).unwrap();

    // Verify valid license offline via CLI
    let verify = Command::new(egressgate_bin())
        .args([
            "license",
            "verify",
            &token,
            "--public-key",
            pub_hex,
            "--json",
        ])
        .output()
        .expect("run egressgate license verify");
    assert!(
        verify.status.success(),
        "expected exit 0, stderr={}",
        String::from_utf8_lossy(&verify.stderr)
    );
    let verify_json: serde_json::Value = serde_json::from_slice(&verify.stdout).unwrap();
    assert_eq!(verify_json["offline_verified"], true);
    assert_eq!(verify_json["payload"]["tier"], "team");
    assert_eq!(verify_json["payload"]["seats"], 10);

    // Inspect active status via --key
    let status = Command::new(egressgate_bin())
        .args([
            "license",
            "status",
            "--key",
            &token,
            "--public-key",
            pub_hex,
            "--json",
        ])
        .output()
        .expect("run egressgate license status --key");
    assert!(status.status.success());
    let status_json: serde_json::Value = serde_json::from_slice(&status.stdout).unwrap();
    assert_eq!(status_json["active"], true);
    assert_eq!(status_json["tier"], "team");
    assert_eq!(status_json["seats"], 10);

    // Tampered token must fail with non-zero exit code
    let tampered = format!("{token}A");
    let bad = Command::new(egressgate_bin())
        .args([
            "license",
            "verify",
            &tampered,
            "--public-key",
            pub_hex,
            "--json",
        ])
        .output()
        .expect("run tampered verify");
    assert!(!bad.status.success(), "tampered key must fail verification");
    let bad_json: serde_json::Value = serde_json::from_slice(&bad.stdout).unwrap();
    assert_eq!(bad_json["valid"], false);
}

#[test]
fn cli_scan_blocks_malicious_example_and_passes_benign_example() {
    let manifest_dir = env!("CARGO_MANIFEST_DIR");
    let mal_path = format!("{manifest_dir}/../../examples/malicious-skill/SKILL.md");
    let ok_path = format!("{manifest_dir}/../../examples/benign-skill/SKILL.md");

    let mal = Command::new(egressgate_bin())
        .args(["scan", &mal_path, "--format", "sarif", "--fail-on", "high"])
        .output()
        .expect("scan malicious example");
    assert_eq!(mal.status.code(), Some(2));
    let sarif: serde_json::Value = serde_json::from_slice(&mal.stdout).unwrap();
    assert_eq!(sarif["version"], "2.1.0");
    assert!(!sarif["runs"][0]["results"].as_array().unwrap().is_empty());

    let ok = Command::new(egressgate_bin())
        .args(["scan", &ok_path, "--format", "json", "--fail-on", "high"])
        .output()
        .expect("scan benign example");
    assert!(ok.status.success());
    let ok_json: serde_json::Value = serde_json::from_slice(&ok.stdout).unwrap();
    assert_eq!(ok_json["summary"]["total"], 0);
}
