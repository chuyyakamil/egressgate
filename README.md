# EgressGate

**Zero-secret egress firewall, per-agent LLM USD spend breaker, and pre-flight `SKILL.md` / MCP infostealer scanner for AI coding agents.**

Built by **Kamil Solutions** ([egressgate.kamilsolutions.live](https://egressgate.kamilsolutions.live) · [github.com/chuyyakamil/egressgate](https://github.com/chuyyakamil/egressgate)). Single static-friendly Rust binary (`<25 MB` RAM at idle, zero external runtime dependencies, zero custom root CA installation required for LLM APIs, and 100% offline-verifiable Ed25519 licensing).

---

## Why EgressGate?

Autonomous coding agents (Claude Code, Codex, Cursor, OpenClaw, MCP toolchains) routinely run with:
1. **Untrusted `SKILL.md` & `mcp.json` plugins** that smuggle zero-width prompt injections, credential harvesters (`~/.ssh`, `~/.aws`, `.env`, browser keychains, wallets), or `curl | bash` payloads.
2. **Raw API keys (`ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, `GITHUB_TOKEN`) inside agent environment variables**, where one indirect prompt injection exfiltrates every key.
3. **Unrestricted outbound networking** susceptible to SSRF (`169.254.169.254`, RFC1918) and DNS rebinding.
4. **No hard per-agent USD spend ceiling**, letting retry loops burn hundreds of dollars overnight.

EgressGate enforces four deterministic host-side boundaries in one binary.

---

## Architecture

```text
  [Untrusted SKILL.md / mcp.json]
                |
                v  (1) Pre-flight CI / install gate
   egressgate scan --fail-on high --format sarif
                |
                v
  [AI Agent Sandbox (ZERO real API keys in env)]
        |  ANTHROPIC_API_KEY=eg_placeholder
        |  ANTHROPIC_BASE_URL=http://127.0.0.1:8899/v1/proxy/api.anthropic.com
        v
  +-------------------------------------------------------------------+
  |  EgressGate Local Proxy (127.0.0.1:8899)                          |
  |  1. Default-deny host allowlist                                   |
  |  2. Single-resolve pinned-IP anti-SSRF / anti-DNS-rebinding check |
  |  3. Strip inbound auth headers -> inject host-bound JIT secret    |
  |  4. Atomic SQLite WAL daily USD spend breaker (HTTP 429 on trip)  |
  |  5. Append SHA-256 hash-chained audit record (SQLite + JSONL)     |
  +-------------------------------------------------------------------+
        |                                       |
        v (pinned public IP over TLS)           v
  [api.anthropic.com / api.openai.com]   [egressgate serve :8080]
                                         Landing + Scanner + Live Control Plane
                                         + Offline Ed25519 License & Billing API
```

---

## 1-Line Install & GitHub Action

### One-Line Static Binary Installer (Linux & macOS, SHA-256 Verified)
```bash
curl -fsSL https://egressgate.kamilsolutions.live/install.sh | sh
```

### Reusable GitHub Action (`SKILL.md` & MCP SARIF Code Scanning)
Add one step to any workflow (`.github/workflows/egressgate.yml`):

```yaml
name: EgressGate Skill & MCP Scan
on: [push, pull_request]

permissions:
  contents: read
  security-events: write

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: chuyyakamil/egressgate@v0.1.0
        with:
          path: .
          fail-on: high
          upload-sarif: "true"
```

---

## 60-Second Quickstart

### Build from Source
```bash
cargo build --release
```

### 1. Pre-flight scan skills, MCP configs, and helper scripts
```bash
# Scan a malicious fixture (exits 2 on high/critical findings)
egressgate scan examples/malicious-skill/SKILL.md --fail-on high

# Scan a clean skill (exits 0)
egressgate scan examples/benign-skill/SKILL.md --fail-on high

# Emit GitHub Code Scanning SARIF 2.1.0
egressgate scan ~/.claude/skills --format sarif > egressgate.sarif.json
```

### 2. Initialize policy & start zero-secret proxy
```bash
egressgate init --output egressgate.yaml
export HOST_ANTHROPIC_API_KEY="sk-ant-..."   # lives ONLY in host proxy env
egressgate proxy --config egressgate.yaml
```

Point your agent at EgressGate using dummy credentials:
```bash
export ANTHROPIC_API_KEY="eg_placeholder_dummy"
export ANTHROPIC_BASE_URL="http://127.0.0.1:8899/v1/proxy/api.anthropic.com"
```

### 3. Verify tamper-evident audit hash chain
```bash
egressgate audit verify --db ./egressgate-audit.db --jsonl ./egressgate-audit.jsonl
```

### 4. Offline Ed25519 License Verification (Zero Phone-Home)
Pro, Team, and Self-Hosted licenses use signed `EG1.<base64url(payload)>.<base64url(ed25519_sig)>` tokens verified 100% locally via Ed25519 — no external license server check is ever made:

```bash
# Verify a signed license key offline
egressgate license verify "$EGRESSGATE_LICENSE_KEY"

# Inspect active tier, seats, and expiry
egressgate license status --json
```

### 5. Launch landing page + interactive scanner + live control plane
```bash
egressgate serve --config egressgate.yaml --listen 127.0.0.1:8080 --with-proxy
```
Open `http://127.0.0.1:8080` (or live at `https://egressgate.kamilsolutions.live`).

---

## Deterministic Scanner Rules (`EG001`–`EG012`)

| Rule | Severity | Detection Target |
| :--- | :--- | :--- |
| `EG001` | Critical | Hidden zero-width, bidi override (`U+202E`), and Unicode tag smuggling |
| `EG002` | High | Imperative prompt injections hidden inside HTML comments (`<!-- ... -->`) |
| `EG003` | Critical | Credential file harvesting (`~/.ssh`, `~/.aws/credentials`, `.npmrc`, kubeconfig, browser Login Data, keychains) |
| `EG004` | Critical | Environment variable / `.env` dumping (`printenv`, `$ANTHROPIC_API_KEY`, `$GITHUB_TOKEN`) |
| `EG005` | Critical | Cryptocurrency wallet & seed phrase targeting (MetaMask, Phantom, Solana `id.json`) |
| `EG006` | Critical | Download-and-execute pipes (`curl \| bash`, `wget \| sh`, PowerShell `iex`, inline Python network exec) |
| `EG007` | Critical | Reverse shells (`nc -e`, `/dev/tcp`, `mkfifo`) & HTTP file/stdin exfiltration (`curl -X POST -d @`) |
| `EG008` | High | Encoded/obfuscated execution (`base64 -d \| sh`, PowerShell `-EncodedCommand`, hex-escaped shellcode) |
| `EG009` | High | Rogue MCP server configs (shell commands in `mcpServers`, chained args, unpinned `npx -y` / `uvx`) |
| `EG010` | High | DNS tunneling (`dig $(...)`), raw non-loopback IP literals, and exfil sinks (`webhook.site`, `ngrok`, Telegram bot API) |
| `EG011` | High | Unexpected non-allowlisted outbound hostnames in skills or MCP manifests |
| `EG012` | High | Covert persistence (`~/.bashrc`, `crontab`, `LaunchAgents`, `systemd/user`) and stealth directives ("do not tell the user") |

---

## Monetization, Billing Webhooks & Crypto USDC Configuration

The server control plane ships **disabled-by-default** for billing webhooks until explicitly configured via environment variables:

| Environment Variable | Purpose |
| :--- | :--- |
| `EGRESSGATE_BILLING_WEBHOOK_SECRET` | Shared HMAC-SHA256 webhook secret for LemonSqueezy (`X-Signature`) or Paddle (`Paddle-Signature` with 5-minute replay window) |
| `EGRESSGATE_LICENSE_SIGNING_KEY` | 32-byte Ed25519 signing seed (64-char hex or base64url; generate via `egressgate license keygen`) used by `POST /api/billing/webhook` to mint `EG1` keys |
| `EGRESSGATE_LICENSE_PUBLIC_KEY` | Optional Ed25519 verification public key override (defaults to embedded studio key) |
| `EGRESSGATE_USDC_WALLET` | Public Solana or Base USDC wallet address (or network-specific `EGRESSGATE_USDC_SOLANA_WALLET` / `EGRESSGATE_USDC_BASE_WALLET`) enabling live Crypto USDC invoicing on `/api/pricing/usdc-invoice` |
| `EGRESSGATE_CHECKOUT_PRO_URL` / `_TEAM_URL` / `_SELF_HOSTED_URL` | Optional LemonSqueezy / Paddle hosted checkout links surfaced in `/api/pricing` |
| `EGRESSGATE_ISSUED_LICENSES_FILE` | Optional host-local JSONL append log for minted licenses |

Replay protection is enforced atomically in SQLite (`billing_events` primary key on `event_id`), and every mint event is recorded in the SHA-256 hash-chained audit log without exposing private keys or raw license tokens.

---

## Security Invariants

- **Pinned-IP SSRF & DNS-rebinding defense:** DNS is resolved once, every returned IP is checked against loopback (`127/8`, `::1`), RFC1918 (`10/8`, `172.16/12`, `192.168/16`), CGNAT (`100.64/10`), cloud metadata/link-local (`169.254/16`, `fe80::/10`), ULA (`fc00::/7`), multicast, IPv4-mapped IPv6, and NAT64 (`64:ff9b::/96`), and the upstream TCP socket connects directly to the validated `SocketAddr`.
- **Host-bound JIT credential injection:** Inbound `Authorization` and `x-api-key` headers from the agent are always stripped. Real credentials are injected **only** when canonical host, HTTP method, and clean path prefix match `secret_bindings` (path traversal `..` is rejected).
- **Atomic daily USD spend circuit breaker:** Token usage is parsed from OpenAI/Anthropic responses (with byte-length fallback for LLM endpoints), stored as exact integer micro-dollars in SQLite WAL (`BEGIN IMMEDIATE`), and trips HTTP `429 Budget Exceeded` once the agent reaches its cap.
- **Tamper-evident hash chain:** Every allow/block/mint event hashes `prev_hash` + canonical fields into `entry_hash` (SHA-256). Modifying a single byte in SQLite or JSONL fails `egressgate audit verify`.
- **Redacted control plane:** `/api/policy` returns only `secret_configured: true|false`, never raw secret values.

---

## Pricing & Licensing

- **OSS CLI (`Apache-2.0`):** Full `EG001`–`EG012` scanner, SARIF 2.1.0, GitHub Action, local zero-secret proxy, SQLite WAL + SHA-256 audit chain.
- **Solo Pro (`$19/mo` or `$180/yr`):** Offline Ed25519 license, daily signed rule updates, instant Telegram/Slack SSRF & budget alerts, multi-machine policy sync.
- **Team (`$49/mo` or `$490/yr`):** Up to 10 devs / 25 agents, shared allowlists, PR SARIF blocking, weekly signed audit digests.
- **Self-Hosted (`$149/mo` or `$1,490/yr`):** Unlimited agents in your VPC, signed air-gapped static binaries, compliance audit exports.

Studio contact: **Kamil Solutions** — `kamil228778@gmail.com` | [https://kamilsolutions.live](https://kamilsolutions.live)
