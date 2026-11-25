#!/usr/bin/env python3
"""SOC Dashboard proxy (hardened).

What it does: serves ONLY soc_dashboard.html and forwards a small allowlist of
read-only Elasticsearch searches, injecting the ES credentials server-side.

Security design:
  * serves a single file only, so files like .env are never reachable
  * endpoint allowlist: only read-only _search calls reach Elasticsearch
    (no /_security, no _delete_by_query)
  * Host + Origin checks (blocks DNS-rebinding and cross-site POSTs from any
    web page the operator happens to visit)
  * JSON content-type required, body size capped, threaded server
  * honours ES_VERIFY_SSL / ES_CA_CERT (TLS verification is on by default)

Bind stays on 127.0.0.1. For remote access use an SSH tunnel:
    ssh -L 8080:127.0.0.1:8080 user@honeypot
Recommended: give it a read-only ES user (see RUNBOOK) instead of `elastic`.
"""
import base64
import http.server
import json
import logging
import os
import re
import ssl
import sys
import urllib.error
import urllib.request

from dotenv import load_dotenv

load_dotenv()

PROJECT_ROOT = os.getenv("PROJECT_ROOT")
ES_URL = os.getenv("ELASTIC_HOST", "https://localhost:9200").rstrip("/")
ES_USER = os.getenv("SOC_PROXY_ES_USER") or os.getenv("ELASTIC_USER", "elastic")
ES_PASS = os.getenv("SOC_PROXY_ES_PASSWORD") or os.getenv("ELASTIC_PASSWORD")

missing = [k for k, v in (("PROJECT_ROOT", PROJECT_ROOT), ("ELASTIC_PASSWORD", ES_PASS)) if not v]
if missing:
    print(f"[FATAL] Missing required environment variables: {', '.join(missing)}", file=sys.stderr)
    sys.exit(1)

AUTH = base64.b64encode(f"{ES_USER}:{ES_PASS}".encode()).decode()

# Accept both the new and the old (.env.example) variable names.
BIND = os.getenv("SOC_PROXY_BIND") or os.getenv("SOC_PROXY_HOST", "127.0.0.1")
PORT = int(os.getenv("SOC_PROXY_PORT", "8080"))
DASHBOARD = os.path.join(PROJECT_ROOT, "soc_dashboard.html")
LOG_FILE = os.path.join(PROJECT_ROOT, "logs_and_reports", "soc_proxy.log")

ALLOWED_HOSTS = {f"127.0.0.1:{PORT}", f"localhost:{PORT}", f"[::1]:{PORT}"}
extra = os.getenv("SOC_PROXY_ALLOWED_HOSTS", "")  # e.g. "myhost.lan:8080"
ALLOWED_HOSTS |= {h.strip() for h in extra.split(",") if h.strip()}
ALLOWED_ORIGINS = {f"http://{h}" for h in ALLOWED_HOSTS}

MAX_BODY = 256 * 1024

# Only read-only searches against the three indices the dashboard uses.
_IDX = r"(?:filebeat|attacker-profiles|ml-anomalies|ml-analysis)[a-z0-9_.*-]*"
SEARCH_RE = re.compile(rf"^/{_IDX}(?:,{_IDX})*/_search$")

# TLS: verify by default; ES_VERIFY_SSL=false only for a throw-away local lab.
VERIFY = os.getenv("ES_VERIFY_SSL", "true").lower() in ("true", "1", "yes")
if VERIFY:
    ctx = ssl.create_default_context(cafile=os.getenv("ES_CA_CERT") or None)
else:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE

os.makedirs(os.path.dirname(LOG_FILE), exist_ok=True)
logging.basicConfig(filename=LOG_FILE, level=logging.WARNING,
                    format="%(asctime)s [%(levelname)s] %(message)s")


class Handler(http.server.BaseHTTPRequestHandler):
    server_version = "soc-proxy"
    sys_version = ""

    # ---- helpers -----------------------------------------------------------
    def _json(self, status, obj):
        data = json.dumps(obj).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self._common_headers()
        self.end_headers()
        self.wfile.write(data)

    def _common_headers(self):
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")

    def _host_ok(self):
        return (self.headers.get("Host") or "").lower() in ALLOWED_HOSTS

    # ---- routes ------------------------------------------------------------
    def do_GET(self):
        if not self._host_ok():
            return self._json(403, {"error": "bad host"})
        path = self.path.split("?", 1)[0]
        if path in ("/", "/soc_dashboard.html"):
            try:
                with open(DASHBOARD, "rb") as f:
                    body = f.read()
            except OSError:
                return self._json(404, {"error": "dashboard not found"})
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Content-Security-Policy",
                             "default-src 'self'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
                             "font-src https://fonts.gstatic.com; script-src 'self' 'unsafe-inline'; "
                             "connect-src 'self'; img-src 'self' data:; frame-ancestors 'none'")
            self._common_headers()
            self.end_headers()
            self.wfile.write(body)
        elif path == "/api/health":
            self._forward("GET", "/_cluster/health", None)
        else:
            self._json(404, {"error": "not found"})

    def do_POST(self):
        if not self._host_ok():
            return self._json(403, {"error": "bad host"})
        origin = self.headers.get("Origin")
        if origin is not None and origin not in ALLOWED_ORIGINS:
            return self._json(403, {"error": "bad origin"})
        if not self.path.startswith("/api/"):
            return self._json(404, {"error": "not found"})
        es_path = self.path[4:].split("?", 1)[0]
        if not SEARCH_RE.match(es_path):
            return self._json(403, {"error": "endpoint not allowed"})
        ctype = (self.headers.get("Content-Type") or "").split(";")[0].strip().lower()
        if ctype != "application/json":
            return self._json(415, {"error": "content-type must be application/json"})
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            return self._json(400, {"error": "bad length"})
        if length < 0 or length > MAX_BODY:
            return self._json(413, {"error": "body too large"})
        body = self.rfile.read(length)
        try:
            json.loads(body or b"{}")
        except ValueError:
            return self._json(400, {"error": "invalid json"})
        self._forward("POST", es_path, body)

    def do_OPTIONS(self):
        # Same-origin dashboard needs no CORS; refuse preflights from anywhere.
        self.send_response(204)
        self._common_headers()
        self.end_headers()

    # ---- upstream ----------------------------------------------------------
    def _forward(self, method, path, body):
        headers = {"Authorization": "Basic " + AUTH}
        if body is not None:
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(ES_URL + path, data=body, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, context=ctx, timeout=30) as r:
                data, status = r.read(), r.status
        except urllib.error.HTTPError as e:
            data, status = e.read(), e.code
        except Exception as e:  # noqa: BLE001
            logging.error("Proxy request failed: %s", e)
            return self._json(502, {"error": "upstream error"})
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self._common_headers()
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, fmt, *args):
        pass


if __name__ == "__main__":
    print(f"[*] SOC Dashboard: http://{BIND}:{PORT}/soc_dashboard.html")
    if BIND not in ("127.0.0.1", "::1", "localhost"):
        print("[!] WARNING: bound to a non-loopback address. Use an SSH tunnel instead.")
    if not VERIFY:
        print("[!] WARNING: ES TLS verification is DISABLED (ES_VERIFY_SSL=false).")
    http.server.ThreadingHTTPServer((BIND, PORT), Handler).serve_forever()
