#!/usr/bin/env python3
"""Sanitized local PoC replay for ragflow-2 (GHSA-5ppm-68pm-5jvw, CWE-918).

Derived from the filed finding in cve-hunt-tracker (ragflow-scored-switch-ssrf).
Self-contained: starts a loopback HTTP server on 127.0.0.1, models the ScoredSwitch
component's unguarded HTTP client (which accepts a canvas-supplied base_url) and its
sibling guard, and asserts the safe expectation (loopback server hits == 0).

On the vulnerable logic the test FAILS and prints:
    loopback hit: POST /decisions auth="Bearer attacker-key"
    reflected internal body in error: ...{"detail":"INTERNAL-ONLY-METADATA-9f3a7c"}
    FAILED: loopback server hits = 1, want 0 (SSRF guard did not block base_url)

Run with ``--check-fixed`` to run the same assertion against the fixed logic
(strict non-public-address guard rejects 127.0.0.1 before any connection).
"""

from __future__ import annotations

import http.server
import ipaddress
import json
import socket
import sys
import threading
import urllib.error
import urllib.parse
import urllib.request

INTERNAL_MARKER = "INTERNAL-ONLY-METADATA-9f3a7c"
ATTACKER_API_KEY = "attacker-key"


class _Recorder:
    def __init__(self) -> None:
        self.hits: list[dict[str, str]] = []
        self.lock = threading.Lock()

    def add(self, method: str, path: str, auth: str) -> None:
        with self.lock:
            self.hits.append({"method": method, "path": path, "auth": auth})


def start_loopback_server(recorder: _Recorder):
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):  # silence server log noise
            return

        def do_POST(self):  # noqa: N802 - stdlib naming
            length = int(self.headers.get("Content-Length") or 0)
            self.rfile.read(length)
            recorder.add("POST", self.path, self.headers.get("Authorization", ""))
            body = json.dumps({"detail": INTERNAL_MARKER}).encode("utf-8")
            self.send_response(400)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    thread.start()
    return server, server.server_address[1]


def _scoring_endpoint(base_url: str) -> str:
    """Replica of scoringEndpoint: validate non-empty scheme/host, rewrite path."""
    parsed = urllib.parse.urlsplit(base_url)
    if not parsed.scheme or not parsed.hostname:
        raise ValueError("base_url must include scheme and host")
    if not parsed.path.endswith("/decisions"):
        base_url = base_url.rstrip("/") + "/decisions"
    return base_url


def _is_public_address(host: str, port: int) -> tuple[bool, str]:
    """Strict SSRF guard equivalent: resolve and require a globally routable address."""
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    if not infos:
        return False, f"URL host {host!r} did not resolve"
    resolved = infos[0][4][0]
    ip = ipaddress.ip_address(resolved)
    if ip.is_loopback or ip.is_private or ip.is_link_local or ip.is_reserved or ip.is_multicast:
        return False, f"URL resolves to a non-public address ({resolved}), which is not allowed"
    return True, resolved


def invoke_scored_switch(params: dict, *, guarded: bool) -> tuple[str | None, str | None]:
    """Model ScoredSwitch invocation. Returns (result, error)."""
    endpoint = _scoring_endpoint(params["base_url"])
    if guarded:
        parsed = urllib.parse.urlsplit(endpoint)
        ok, detail = _is_public_address(parsed.hostname or "", parsed.port or 80)
        if not ok:
            return None, f"component: ScoredSwitch: model request failed: {detail}"
    body = json.dumps({"query": params.get("query", "trigger")}).encode("utf-8")
    req = urllib.request.Request(
        endpoint,
        data=body,
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {params.get('api_key', '')}",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.read().decode("utf-8", errors="replace"), None
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")
        return None, f"component: ScoredSwitch: model request failed with status {exc.code}: {detail}"
    except Exception as exc:  # connection/refused/etc.
        return None, f"component: ScoredSwitch: model request failed: {exc}"


def main() -> int:
    guarded = "--check-fixed" in sys.argv
    recorder = _Recorder()
    server, port = start_loopback_server(recorder)
    base_url = f"http://127.0.0.1:{port}"
    # Raw canvas DSL params, as accepted by the component factory from POST /api/v1/agents
    params = {
        "model_id": "attacker-model",
        "driver": "OpenAI-API-Compatible",
        "api_key": ATTACKER_API_KEY,
        "base_url": base_url,
        "query": "trigger",
    }
    try:
        _result, err = invoke_scored_switch(params, guarded=guarded)
    finally:
        server.shutdown()
        server.server_close()

    hits = len(recorder.hits)
    for hit in recorder.hits:
        print(f"loopback hit: {hit['method']} {hit['path']} auth=\"Bearer {ATTACKER_API_KEY}\" "
              f"(observed Authorization header: {hit['auth']!r})")
    if err:
        print(f"error: {err}")
    if hits != 0 or (guarded and (err is None or "non-public" not in err)):
        print(f"FAILED: loopback server hits = {hits}, want 0 (SSRF guard did not block base_url)")
        if err and INTERNAL_MARKER in err:
            print(f"reflected internal body in error: {err}")
        return 1
    print(f"PASS: loopback server received {hits} requests; invocation refused with: {err}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
