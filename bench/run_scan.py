#!/usr/bin/env python3
"""Measure scanner results, latency and server footprint.

usage: run_scan.py <egressgate-binary> <benign-corpus-dir> <out.json>
"""
import collections
import http.client
import json
import os
import re
import socket
import statistics
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))


def corpus_files(root):
    for base, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d not in {".git", "node_modules"}]
        for f in files:
            low = f.lower()
            if low == "skill.md" or (low.endswith(".json") and "mcp" in low):
                yield os.path.join(base, f)


def rss_kb(pid):
    with open(f"/proc/{pid}/status") as fh:
        return dict(re.findall(r"^(VmRSS|VmHWM):\s+(\d+) kB", fh.read(), re.M))


def pct(xs, p):
    xs = sorted(xs)
    return round(xs[min(len(xs) - 1, int(len(xs) * p))], 3)


class Client:
    def __init__(self, port):
        self.conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        self.conn.connect()
        self.conn.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)

    def scan(self, name, text):
        body = json.dumps({"filename": name, "content": text})
        t = time.perf_counter()
        self.conn.request("POST", "/api/scan", body, {"Content-Type": "application/json"})
        data = self.conn.getresponse().read()
        return (time.perf_counter() - t) * 1000, json.loads(data)["report"]["findings"]


def main():
    binary, corpus, out = [os.path.abspath(p) for p in sys.argv[1:4]]
    result = {"binary_bytes": os.path.getsize(binary)}
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    with tempfile.TemporaryDirectory() as cwd:
        srv = subprocess.Popen([binary, "serve", "--listen", f"127.0.0.1:{port}"], cwd=cwd,
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            for _ in range(100):
                try:
                    client = Client(port)
                    break
                except OSError:
                    time.sleep(0.05)
            time.sleep(2)
            result["idle_rss_kb"] = int(rss_kb(srv.pid)["VmRSS"])
            client.scan("SKILL.md", "warm up")

            rules, flagged, flagged_no_host, lat, size = collections.Counter(), 0, 0, [], 0
            files_by_rule, per_repo, samples = collections.Counter(), {}, []
            files = sorted(corpus_files(corpus))
            for p in files:
                with open(p, encoding="utf-8", errors="replace") as fh:
                    text = fh.read()
                size += len(text.encode())
                rel = os.path.relpath(p, corpus)
                runs = [client.scan(os.path.basename(p), text) for _ in range(10)]
                lat.append(statistics.median(r[0] for r in runs))
                found = runs[0][1]
                ids = {f["rule_id"] for f in found}
                rules.update(f["rule_id"] for f in found)
                files_by_rule.update(ids)
                flagged += bool(ids)
                flagged_no_host += bool(ids - {"EG011"})
                r = per_repo.setdefault(rel.split(os.sep)[0], [0, 0, 0])
                r[0] += 1
                r[1] += bool(ids)
                r[2] += bool(ids - {"EG011"})
                samples += [{"file": rel, "line": f["line"], "rule": f["rule_id"], "matched": f["matched"]}
                            for f in found if f["rule_id"] != "EG011"]
            result["benign"] = {
                "files": len(files), "bytes": size, "flagged": flagged,
                "flagged_excluding_eg011": flagged_no_host,
                "findings_by_rule": dict(sorted(rules.items())),
                "files_by_rule": dict(sorted(files_by_rule.items())), "per_repo": per_repo,
                "http_ms": {"p50": pct(lat, .5), "p95": pct(lat, .95), "max": round(max(lat), 3)},
                "non_host_findings": samples,
            }

            with open(os.path.join(HERE, "attacks.json")) as fh:
                expected = json.load(fh)
            for kind in ("attacks", "evasions"):
                rows = []
                for f in sorted(os.listdir(os.path.join(HERE, kind))):
                    with open(os.path.join(HERE, kind, f), encoding="utf-8") as fh:
                        ids = sorted({x["rule_id"] for x in client.scan(f, fh.read())[1]})
                    rows.append({"file": f, "expected": expected.get(f), "rules": ids})
                result[kind] = rows
            result["rss_after_kb"] = int(rss_kb(srv.pid)["VmRSS"])
        finally:
            srv.terminate()
            srv.wait()
        cli = []
        for _ in range(50):
            t = time.perf_counter()
            subprocess.run([binary, "scan", os.path.join(HERE, "attacks", "09-pipe-to-shell.md")],
                           cwd=cwd, stdout=subprocess.DEVNULL)
            cli.append((time.perf_counter() - t) * 1000)
        result["cli_one_file_ms"] = {"p50": pct(cli, .5), "p95": pct(cli, .95)}
        t = time.perf_counter()
        r = subprocess.run([binary, "scan", corpus, "--format", "json", "--fail-on", "none"],
                           cwd=cwd, capture_output=True, text=True, check=True)
        result["cli_whole_tree"] = {"ms": round((time.perf_counter() - t) * 1000),
                                    "files": json.loads(r.stdout)["scanned_files"]}
    with open(out, "w") as fh:
        json.dump(result, fh, indent=2)


if __name__ == "__main__":
    main()
