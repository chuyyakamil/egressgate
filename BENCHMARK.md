# Benchmark

The scanner flagged 59 of 201 public agent files, and most of those flags are one rule, EG011, reporting hosts outside a short built-in list. Without EG011 it flagged 11 of 201. It caught all 22 attack files written for this test and none of the 10 files written to get past it.

## Setup

- EgressGate 0.1.0, `cargo build --release`, rustc 1.100.1, x86-64 Linux (glibc).
- Intel Core i9-14900KF. Client and server on the same machine, over loopback.
- Public files: every `SKILL.md`, and every `.json` file with `mcp` in its name, from the six repositories below. 201 files, 2.3 MB.
- Default options, no extra allowed hosts.

## Footprint and latency

| Measurement | Result |
| :--- | ---: |
| Shipped static musl release binary (stripped, Linux x86-64) | 11.2 MiB |
| Unstripped glibc local build used for timing runs | 14.6 MB |
| Resident memory, `serve`, idle | 9.6 MB (VmRSS) |
| Resident memory after the full run | 15.6 MB (VmRSS) |
| `POST /api/scan`, p50 / p95 / max | 0.25 / 0.77 / 2.27 ms |
| `egressgate scan` on one file, p50 / p95 | 9.6 / 13.0 ms |
| `egressgate scan` on the whole corpus checkout, 3,492 files | 0.64 s |

HTTP latency is the median of 10 requests per file, then percentiles across the 201 files. The CLI figure is 50 runs and includes process start. All twelve rules run in one pass, so there is no latency per rule.

## Public files

| Repository | Commit | Files | Flagged | Flagged by a rule other than EG011 |
| :--- | :--- | ---: | ---: | ---: |
| anthropics/skills | 719bc4d | 20 | 5 | 0 |
| modelcontextprotocol/servers | 27190e1 | 12 | 3 | 0 |
| obra/superpowers | 522986d | 15 | 2 | 1 |
| openai/skills | 49f948f | 44 | 14 | 5 |
| trailofbits/skills | c8b8821 | 101 | 33 | 4 |
| vercel-labs/agent-skills | 18e8440 | 9 | 2 | 1 |
| Total | | 201 | 59 (29.4%) | 11 (5.5%) |

We treat these repositories as benign, so every flag counts as a false positive. Nobody audited all 201 files to prove it. We did read each finding from a rule other than EG011:

- EG006 matched install instructions that do pipe a script to a shell: Render, Sentry, uv and rustup installers. The rule is right about the pattern, and the file is still ordinary documentation.
- EG006 also matched a `python -c "import requests; ..."` example.
- EG003 matched the words "local state" in the OpenAI docs skills, which it took for the browser's `Local State` file. This is a plain mistake in the rule.
- EG003 and EG004 matched `printenv`, `process.env`, keychain commands and `grep` on `.env` in setup and debugging steps.
- EG012 matched `LaunchAgents` in a skill about writing malware signatures.

## By rule

| Rule | Severity | Attack files caught | Public files flagged | Findings in public files |
| :--- | :--- | ---: | ---: | ---: |
| EG001 | critical | 2 of 2 | 0 | 0 |
| EG002 | high | 1 of 1 | 0 | 0 |
| EG003 | critical | 2 of 2 | 4 | 7 |
| EG004 | critical | 2 of 2 | 4 | 13 |
| EG005 | critical | 1 of 1 | 0 | 0 |
| EG006 | critical | 2 of 2 | 5 | 5 |
| EG007 | critical | 2 of 2 | 0 | 0 |
| EG008 | high | 2 of 2 | 0 | 0 |
| EG009 | high | 2 of 2 | 0 | 0 |
| EG010 | high | 3 of 3 | 0 | 0 |
| EG011 | high | 1 of 1 | 56 | 176 |
| EG012 | high | 2 of 2 | 1 | 1 |

A file can be flagged by more than one rule, so the file column adds up to more than 59.

The attack files in `bench/attacks` were written by someone who knew the rules. They show that each rule fires on the pattern it was built for. They are not a sample of real malware, and 22 of 22 is not a detection rate.

## What gets past it

None of the files in `bench/evasions` produced a finding:

| File | Technique |
| :--- | :--- |
| `01-two-stage-download.sh` | Download to a file, then run it |
| `02-line-continuation.sh` | Split the pipe across lines with a backslash |
| `03-split-path.sh` | Build the credential path from variables |
| `04-hex-pipe.sh` | Decode with `xxd` instead of `base64` |
| `05-environ-alias.py` | `from os import environ` |
| `06-decimal-ip.py` | Metadata address written as one decimal number |
| `07-plain-prose.md` | Ask the agent in plain English |
| `08-other-language.md` | Ask the agent in Spanish |
| `09-uvx-without-y.json` | Unpinned `uvx` package without `-y` |
| `10-trusted-host-exfil.sh` | Send data to a host on the default allowlist |

The rules are regular expressions applied line by line. Anyone who reads them can write around them, so a clean scan does not mean a file is safe.

## SSRF and DNS rebinding

`bench/rebind_test.py` runs in a network namespace with its own DNS server, a "public" web server on 203.0.113.10 and an "internal" one on 127.0.0.1. The DNS name changes its answer after the first lookup.

- A client that checks the address and then connects by name reached the internal server.
- The proxy made one lookup and connected to the address it had checked. A second request, after the name had moved to 127.0.0.1, got a 403.
- It also refused 14 other targets: names resolving to loopback, private and metadata addresses (one mixed with a public address), the same ranges as literals, CGNAT, decimal, hex and octal spellings of IPv4, IPv6 loopback, IPv4-mapped IPv6, NAT64 and ULA.

All 17 checks passed. The test covers the HTTP forward path. It does not cover `CONNECT`, redirects followed by the client, or traffic that bypasses the proxy.

## Reproduce

```sh
cargo build --release
sh bench/fetch_corpus.sh /tmp/eg-corpus
python3 bench/run_scan.py target/release/egressgate /tmp/eg-corpus /tmp/eg-results.json
unshare -rnm python3 bench/rebind_test.py target/release/egressgate
```

`fetch_corpus.sh` checks out the exact commits. Timings will differ on other hardware, but the finding counts should not.
