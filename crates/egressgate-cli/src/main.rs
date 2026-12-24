mod web_server;

use anyhow::{bail, Context, Result};
use chrono::Utc;
use clap::{Parser, Subcommand, ValueEnum};
use egressgate_core::audit::{verify_jsonl_chain, AuditStore};
use egressgate_core::policy::Policy;
use egressgate_core::proxy::{start_proxy_listener, ProxyState};
use egressgate_core::scanner::{scan_path, ScanOptions, Severity};
use std::path::PathBuf;
use std::sync::Arc;
use tokio::net::TcpListener;
use tracing::info;
use tracing_subscriber::EnvFilter;

const EXAMPLE_CONFIG_YAML: &str = include_str!("../../../egressgate.example.yaml");

#[derive(Debug, Parser)]
#[command(
    name = "egressgate",
    version,
    about = "Zero-secret egress firewall, LLM USD spend breaker, and SKILL.md/MCP infostealer scanner"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Pre-flight scan SKILL.md, mcp.json, and agent helper scripts (rules EG001-EG012)
    Scan {
        /// File or directory path to scan
        path: PathBuf,
        /// Output format
        #[arg(long, value_enum, default_value_t = OutputFormat::Terminal)]
        format: OutputFormat,
        /// Exit with code 2 when any finding meets or exceeds this severity
        #[arg(long, value_enum, default_value_t = FailOn::High)]
        fail_on: FailOn,
        /// Additional trusted hostnames (may be repeated, supports *.domain.tld)
        #[arg(long = "allow-host")]
        allow_hosts: Vec<String>,
    },

    /// Start the zero-secret local egress proxy + pinned-IP SSRF firewall + USD spend breaker
    Proxy {
        /// Path to egressgate.yaml policy file (optional; uses safe defaults if omitted)
        #[arg(short, long)]
        config: Option<PathBuf>,
        /// Override proxy bind address (e.g. 127.0.0.1:8899)
        #[arg(short, long)]
        listen: Option<String>,
    },

    /// Serve the product landing page, interactive SKILL.md scanner, and live control plane
    Serve {
        /// Path to egressgate.yaml policy file (optional; uses safe defaults if omitted)
        #[arg(short, long)]
        config: Option<PathBuf>,
        /// Web server bind address
        #[arg(short, long, default_value = "127.0.0.1:8080")]
        listen: String,
        /// Also launch the egress proxy listener alongside the dashboard
        #[arg(long)]
        with_proxy: bool,
    },

    /// Cryptographically audit hash-chained logs
    Audit {
        #[command(subcommand)]
        action: AuditCommands,
    },

    /// Write a starter egressgate.yaml policy file
    Init {
        /// Destination file path
        #[arg(short, long, default_value = "egressgate.yaml")]
        output: PathBuf,
        /// Overwrite existing file if present
        #[arg(long)]
        force: bool,
    },
}

#[derive(Debug, Subcommand)]
enum AuditCommands {
    /// Verify tamper-evident SHA-256 hash chain across SQLite and/or JSONL audit logs
    Verify {
        /// SQLite audit database path
        #[arg(long, default_value = "./egressgate-audit.db")]
        db: PathBuf,
        /// Optional JSONL audit mirror path to verify alongside or instead of SQLite
        #[arg(long)]
        jsonl: Option<PathBuf>,
        /// Emit machine-readable JSON output
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum OutputFormat {
    Terminal,
    Json,
    Sarif,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum FailOn {
    None,
    Low,
    Medium,
    High,
    Critical,
}

impl FailOn {
    fn to_severity(self) -> Option<Severity> {
        match self {
            FailOn::None => None,
            FailOn::Low => Some(Severity::Low),
            FailOn::Medium => Some(Severity::Medium),
            FailOn::High => Some(Severity::High),
            FailOn::Critical => Some(Severity::Critical),
        }
    }
}

fn init_tracing() {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .compact()
        .try_init();
}

fn load_policy(config: Option<PathBuf>) -> Result<Policy> {
    match config {
        Some(path) => Policy::from_file(&path)
            .with_context(|| format!("failed loading policy from {}", path.display())),
        None => Ok(Policy::default()),
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Scan {
            path,
            format,
            fail_on,
            allow_hosts,
        } => {
            let options = ScanOptions {
                extra_allowed_hosts: allow_hosts,
            };
            let report = scan_path(&path, &options)
                .with_context(|| format!("failed scanning {}", path.display()))?;

            match format {
                OutputFormat::Terminal => print!("{}", report.format_terminal()),
                OutputFormat::Json => println!("{}", serde_json::to_string_pretty(&report)?),
                OutputFormat::Sarif => {
                    println!("{}", serde_json::to_string_pretty(&report.to_sarif_json())?)
                }
            }

            if report.exceeds_threshold(fail_on.to_severity()) {
                std::process::exit(2);
            }
            Ok(())
        }

        Commands::Proxy { config, listen } => {
            init_tracing();
            let mut policy = load_policy(config)?;
            if let Some(addr) = listen {
                policy.listen_addr = addr;
            }
            let audit = AuditStore::open(&policy.audit_db, policy.audit_jsonl.clone())
                .with_context(|| {
                    format!("failed opening audit store {}", policy.audit_db.display())
                })?;

            let listen_addr = policy.listen_addr.clone();
            let host_count = policy.allow_hosts.len();
            let binding_count = policy.secret_bindings.len();
            let db_path = policy.audit_db.display().to_string();

            let state = ProxyState::new(policy, audit);
            let (bound, _handle) = start_proxy_listener(&listen_addr, state).await?;

            info!(
                listen = %bound,
                allow_hosts = host_count,
                secret_bindings = binding_count,
                audit_db = %db_path,
                "EgressGate proxy listening (zero-secret JIT + anti-SSRF + USD breaker active)"
            );
            eprintln!("EgressGate proxy listening on http://{bound}");
            eprintln!(
                "  Allowlisted hosts: {host_count} | Host-bound JIT bindings: {binding_count}"
            );
            eprintln!(
                "  Zero-CA example:   ANTHROPIC_BASE_URL=http://{bound}/v1/proxy/api.anthropic.com"
            );

            tokio::signal::ctrl_c().await?;
            info!("Shutting down EgressGate proxy");
            Ok(())
        }

        Commands::Serve {
            config,
            listen,
            with_proxy,
        } => {
            init_tracing();
            let policy = load_policy(config)?;
            let audit = AuditStore::open(&policy.audit_db, policy.audit_jsonl.clone())
                .with_context(|| {
                    format!("failed opening audit store {}", policy.audit_db.display())
                })?;

            let proxy_addr = if with_proxy {
                let p_addr = policy.listen_addr.clone();
                let proxy_state = ProxyState::new(policy.clone(), audit.clone());
                let (bound, _handle) = start_proxy_listener(&p_addr, proxy_state).await?;
                info!(proxy = %bound, "EgressGate proxy started alongside web control plane");
                Some(bound.to_string())
            } else {
                None
            };

            let app_state = web_server::AppState {
                policy: Arc::new(policy),
                audit,
                started_at: Utc::now(),
                proxy_addr,
            };
            let app = web_server::build_router(app_state);
            let listener = TcpListener::bind(&listen)
                .await
                .with_context(|| format!("failed binding web server on {listen}"))?;
            let bound = listener.local_addr()?;

            info!(listen = %bound, "EgressGate dashboard & scanner API ready");
            eprintln!("EgressGate web control plane listening on http://{bound}");
            axum::serve(listener, app)
                .with_graceful_shutdown(async {
                    let _ = tokio::signal::ctrl_c().await;
                })
                .await?;
            Ok(())
        }

        Commands::Audit { action } => match action {
            AuditCommands::Verify { db, jsonl, json } => {
                let mut all_valid = true;
                let mut results = serde_json::Map::new();

                if let Some(jsonl_path) = jsonl {
                    let v = verify_jsonl_chain(&jsonl_path).with_context(|| {
                        format!("failed reading JSONL audit log {}", jsonl_path.display())
                    })?;
                    if !v.valid {
                        all_valid = false;
                    }
                    if !json {
                        print_chain_result("JSONL", &jsonl_path.display().to_string(), &v);
                    }
                    results.insert("jsonl".into(), serde_json::to_value(v)?);
                }

                if db.exists() || results.is_empty() {
                    let store = AuditStore::open(&db, None).with_context(|| {
                        format!("failed opening SQLite audit db {}", db.display())
                    })?;
                    let v = store.verify_sqlite_chain()?;
                    if !v.valid {
                        all_valid = false;
                    }
                    if !json {
                        print_chain_result("SQLite", &db.display().to_string(), &v);
                    }
                    results.insert("sqlite".into(), serde_json::to_value(v)?);
                }

                if json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "valid": all_valid,
                            "results": results
                        }))?
                    );
                }

                if !all_valid {
                    std::process::exit(1);
                }
                Ok(())
            }
        },

        Commands::Init { output, force } => {
            if output.exists() && !force {
                bail!(
                    "{} already exists (pass --force to overwrite)",
                    output.display()
                );
            }
            std::fs::write(&output, EXAMPLE_CONFIG_YAML)
                .with_context(|| format!("failed writing {}", output.display()))?;
            println!("Wrote starter EgressGate policy to {}", output.display());
            Ok(())
        }
    }
}

fn print_chain_result(kind: &str, path: &str, v: &egressgate_core::audit::ChainVerification) {
    if v.valid {
        println!(
            "[OK] {kind} audit chain intact ({path}): {} verified entries | head={}",
            v.checked_entries, v.head_hash
        );
    } else {
        eprintln!(
            "[TAMPER DETECTED] {kind} audit chain broken ({path}) at seq {:?}: {}",
            v.first_corrupt_seq,
            v.error.as_deref().unwrap_or("unknown verification error")
        );
    }
}
