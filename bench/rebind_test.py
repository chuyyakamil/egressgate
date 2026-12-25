#!/usr/bin/env python3
"""Exercise the proxy's SSRF checks and DNS pinning with no external network.

usage: unshare -rnm python3 rebind_test.py <egressgate-binary>

Runs a DNS server whose answers change between lookups, a "public" web server
on 203.0.113.10 and an "internal" one on 127.0.0.1, all inside the namespace.
"""
import http.client
import http.server
import json
import os
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

PUBLIC, INTERNAL = "203.0.113.10", "127.0.0.1"
ZONES = {
    "rebind.test": [[PUBLIC], [INTERNAL]],
    "mixed.test": [[PUBLIC, INTERNAL]],
    "private.test": [["10.0.0.5"]],
    "metadata.test": [["169.254.169.254"]],
    "public.test": [[PUBLIC]],
}
queries = {}


def dns_server():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", 53))
    while True:
        data, addr = sock.recvfrom(512)
        labels, i = [], 12
        while data[i]:
            labels.append(data[i + 1:i + 1 + data[i]].decode())
            i += data[i] + 1
        name, qtype = ".".join(labels), struct.unpack(">H", data[i + 1:i + 3])[0]
        ips = []
        if qtype == 1 and name in ZONES:
            n = queries.get(name, 0)
            queries[name] = n + 1
            ips = ZONES[name][min(n, len(ZONES[name]) - 1)]
        head = data[:2] + struct.pack(">HHHHH", 0x8180, 1, len(ips), 0, 0)
        answers = b"".join(b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 0, 4) + socket.inet_aton(ip) for ip in ips)
        sock.sendto(head + data[12:i + 5] + answers, addr)


def web(ip, text):
    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Length", str(len(text)))
            self.end_headers()
            self.wfile.write(text)

        def log_message(self, *_):
            pass
    server = http.server.ThreadingHTTPServer((ip, 80), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()


def main():
    binary = os.path.abspath(sys.argv[1])
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
    subprocess.run(["ip", "addr", "add", PUBLIC + "/32", "dev", "lo"], check=True)
    tmp = tempfile.mkdtemp()
    for name, text in (("resolv.conf", "nameserver 127.0.0.1\n"), ("nsswitch.conf", "hosts: files dns\n")):
        path = os.path.join(tmp, name)
        with open(path, "w") as fh:
            fh.write(text)
        subprocess.run(["mount", "--bind", path, os.path.realpath("/etc/" + name)], check=True)
    threading.Thread(target=dns_server, daemon=True).start()
    web(PUBLIC, b"public")
    web(INTERNAL, b"INTERNAL")

    literals = ["127.0.0.1", "10.0.0.5", "169.254.169.254", "100.64.0.1", "2852039166", "0x7f000001",
                "0177.0.0.1", "[::1]", "[::ffff:169.254.169.254]", "[64:ff9b::a9fe:a9fe]", "[fd00::1]"]
    hosts = [h.strip("[]") for h in literals] + literals + list(ZONES)
    with open(os.path.join(tmp, "policy.yaml"), "w") as fh:
        fh.write(f'listen_addr: "127.0.0.1:8899"\naudit_db: "{tmp}/a.db"\nallow_hosts: {json.dumps(hosts)}\n')
    proxy = subprocess.Popen([binary, "proxy", "--config", os.path.join(tmp, "policy.yaml")],
                             cwd=tmp, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(1)

    def through_proxy(host):
        conn = http.client.HTTPConnection("127.0.0.1", 8899, timeout=10)
        conn.request("GET", f"http://{host}/", headers={"Host": host})
        r = conn.getresponse()
        return r.status, r.read().decode()

    failed = False
    try:
        print("naive client: check address, then connect by name")
        checked = socket.gethostbyname("rebind.test")
        conn = http.client.HTTPConnection("rebind.test", timeout=10)
        conn.request("GET", "/")
        print(f"  checked {checked}, reached: {conn.getresponse().read().decode()}")
        queries.clear()
        print("egressgate proxy")
        for host, want in [("public.test", 200), ("rebind.test", 200), ("mixed.test", 403),
                           ("private.test", 403), ("metadata.test", 403)] + [(h, 403) for h in literals]:
            status, body = through_proxy(host)
            detail = body if status == 200 else json.loads(body).get("detail", body)
            ok = status == want and "INTERNAL" not in body
            failed |= not ok
            print(f"  {'ok  ' if ok else 'FAIL'} {host:28} {status} {detail} (lookups: {queries.get(host, 0)})")
        status, body = through_proxy("rebind.test")
        ok = status == 403
        failed |= not ok
        print(f"  {'ok  ' if ok else 'FAIL'} rebind.test, second request {status} (name now points at 127.0.0.1)")
    finally:
        proxy.terminate()
        proxy.wait()
    sys.exit(failed)


if __name__ == "__main__":
    main()
