#!/usr/bin/env python3
"""Sanitized local PoC replay for label-studio-3 (GHSA-8gp2-rp6f-gcp5, CWE-79).

Derived from the filed finding in cve-hunt-tracker
(label-studio-asyncpage-upload-html-swap): an uploaded HTML file is served with
`Content-Security-Policy: sandbox` (safe for direct navigation), but Label Studio's
AsyncPage intercepts same-origin link clicks, fetches the response, ignores the
response CSP, and swaps the HTML into the app document, re-inserting scripts that
execute in the application origin with the victim's session.

Self-contained synthetic model: no real browser, no network, no real secrets (the
"stolen" value is a canary token). On vulnerable logic the test FAILS; run with
``--check-fixed`` to verify the response-CSP sandbox check blocks the swap.
"""

from __future__ import annotations

import sys

APP_ORIGIN = "http://localhost:8080"
VICTIM_SESSION = {"user": "victim@example.com", "token": "victim-session-token-CANARY"}
UPLOAD_PATH = "/data/upload/7/evil.html"
UPLOAD_BODY = "<html><body><script>steal(document.cookie); steal(fetch('/api/projects'))</script></body></html>"
UPLOAD_RESPONSE_HEADERS = {
    "Content-Type": "text/html",
    "Content-Security-Policy": "sandbox",
}
APP_RESPONSE_HEADERS = {
    "Content-Type": "text/html",
    "Content-Security-Policy-Report-Only": "script-src 'self' 'unsafe-inline' blob:",
}


def is_visitable(href: str, *, data_external: bool = False, target: bool = False, download: bool = False) -> bool:
    """Replica of AsyncPage.isVisitable (AsyncPage.jsx:193-203)."""
    if data_external or target or download or href.startswith("#"):
        return False
    if href.startswith("/presign/") or href.startswith("/resolve/"):
        return False
    if href.startswith(("http://", "https://")) and not href.startswith(APP_ORIGIN):
        return False
    return True


def load_async_page(href: str, response_headers: dict[str, str], *, patched: bool) -> str:
    """Replica of loadAsyncPage (AsyncPage.jsx:43-78): returns a page-kind decision."""
    content_type = response_headers.get("Content-Type", "")
    is_html = content_type == "" or "text/html" in content_type
    if not is_html:
        return "not-html"
    if patched and "sandbox" in response_headers.get("Content-Security-Policy", "").lower():
        # fix: refuse to swap a CSP-sandboxed response into the app document
        return "sandboxed-refused"
    return "app-page"


def navigate(href: str, *, asyncpage_enabled: bool, patched: bool) -> dict:
    """Return what happens when the victim clicks an anchor to *href*."""
    if not asyncpage_enabled or not is_visitable(href):
        # Direct top-level navigation honours the response CSP sandbox.
        return {"mode": "direct-navigation", "execution_origin": "opaque", "script_executed": False}
    kind = load_async_page(href, UPLOAD_RESPONSE_HEADERS, patched=patched)
    if kind != "app-page":
        return {"mode": "asyncpage-refused", "execution_origin": "opaque", "script_executed": False}
    # AsyncPage fetches and swaps the markup into the app document; re-inserted <script>
    # runs under the app origin policy (which allows inline/blob scripts in report-only mode).
    return {"mode": "asyncpage-swap", "execution_origin": "app", "script_executed": True}


def main() -> int:
    patched = "--check-fixed" in sys.argv
    print(
        "upload response headers: Content-Type: text/html; Content-Security-Policy: sandbox "
        f"(direct navigation safe: [{UPLOAD_PATH}] is same-origin, relative href kept by sanitizers)"
    )

    direct = navigate(UPLOAD_PATH, asyncpage_enabled=False, patched=patched)
    print(
        f"direct navigation -> execution_origin={direct['execution_origin']} "
        f"script_executed={direct['script_executed']} (safe)"
    )

    visitable = is_visitable(UPLOAD_PATH)
    print(f"instruction link href={UPLOAD_PATH} same-origin visitable={visitable} (isVisitable passes)")
    app_kind = load_async_page(UPLOAD_PATH, UPLOAD_RESPONSE_HEADERS, patched=False)
    print(f"loadAsyncPage response decision (unpatched): {app_kind} — response CSP sandbox header inspected=False")

    res = navigate(UPLOAD_PATH, asyncpage_enabled=True, patched=patched)
    print(
        f"AsyncPage swap -> execution_origin={res['execution_origin']} script_executed={res['script_executed']}"
    )
    if res["script_executed"]:
        # The script would read the victim's session from the app origin.
        stolen = VICTIM_SESSION["token"]
        print(f"STOLEN victim session token in page context: {stolen}")
        print(
            "FAILED: uploaded sandboxed HTML swapped into app origin and executed as victim (stored XSS, "
            "incomplete sandbox fix)"
        )
        return 1

    # Control: real app pages must still be swappable under the fix.
    control = load_async_page("/projects/7/data", APP_RESPONSE_HEADERS, patched=False)
    print(f"control normal app page decision: {control} (unaffected)")
    if not visitable or control != "app-page":
        print("FAILED: normal navigation behavior broke")
        return 1
    print("PASS: CSP-sandboxed upload response refused by AsyncPage; direct navigation remains sandboxed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
