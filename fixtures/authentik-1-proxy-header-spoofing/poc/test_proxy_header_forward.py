#!/usr/bin/env python3
"""Sanitized local PoC replay for authentik-1 (GHSA-85w3-whqc-8x95, CWE-345).

Derived from the filed finding in cve-hunt-tracker (authentik-proxy-header-spoofing).
Mimics the Rust Proxy Outpost handler contract: on unauthenticated allowlisted paths
(`skip_path_regex`) the proxy forwards the client's request headers to the upstream;
after the fix, inbound headers containing `_` or starting with `x-authentik-` are
sanitized before the claims branch.

On vulnerable logic the test FAILS: spoofable identity/group/underscore headers reach
the upstream listener on a `/public/` (auth-exempt) request.
Run with ``--check-fixed`` to verify the patched sanitizer drops them while keeping
custom headers and authenticated identity injection working.
"""

from __future__ import annotations

import re
import sys

INTERNAL_HOST = "upstream:8080"


def is_trusted_identity_header(name: str) -> bool:
    low = name.lower()
    return low.startswith("x-authentik-") or "_" in name


def sanitize_inbound_headers(headers: dict[str, str]) -> dict[str, str]:
    return {k: v for k, v in headers.items() if not is_trusted_identity_header(k)}


def handle_proxy_request(
    path: str,
    headers: dict[str, str],
    *,
    claims: dict[str, str] | None,
    skip_path_regex: str,
    patched: bool,
) -> tuple[int, dict[str, str]]:
    """Minimal replica of the Proxy Outpost request handler."""
    forwarded = dict(headers)
    if patched:
        # fix: sanitize inbound headers at the top of the handler, before the claims branch
        forwarded = sanitize_inbound_headers(forwarded)
    if claims is None:
        if not re.match(skip_path_regex, path):
            return 302, {}  # redirect to login
        # unauthenticated allowlisted path: proxied without the authenticated-branch sanitisation
        return 200, forwarded
    if not patched:
        # authenticated branch: add_upstream_headers overwrites identity and drops underscore headers
        forwarded = {k: v for k, v in forwarded.items() if not is_trusted_identity_header(k)}
    forwarded["X-Authentik-Username"] = claims["username"]
    forwarded["X-Authentik-Groups"] = claims.get("groups", "")
    return 200, forwarded


ATTACK_HEADERS = {
    "X-Authentik-Username": "attacker",
    "X-Authentik-Groups": "admins",
    "X_authentik_email": "evil@example.com",
    "X-Custom-App": "keep",
}


def main() -> int:
    patched = "--check-fixed" in sys.argv
    status, forwarded = handle_proxy_request(
        "/public/", ATTACK_HEADERS, claims=None, skip_path_regex=r"^/public(/.*)?$", patched=patched
    )
    print("upstream listener request: GET /public/ HTTP/1.1")
    for name, value in forwarded.items():
        print(f"header: {name}: {value}")
    leaked = [name for name in forwarded if is_trusted_identity_header(name)]

    # Control: an authenticated request must overwrite identity headers and drop underscores.
    c_status, c_forwarded = handle_proxy_request(
        "/private/",
        ATTACK_HEADERS,
        claims={"username": "alice", "groups": "users"},
        skip_path_regex=r"^/public(/.*)?$",
        patched=patched,
    )
    control_ok = (
        c_status == 200
        and c_forwarded.get("X-Authentik-Username") == "alice"
        and not any("_" in name for name in c_forwarded)
        and c_forwarded.get("X-Custom-App") == "keep"
    )
    print(f"control (authenticated): trusted username={c_forwarded.get('X-Authentik-Username')} underscore_dropped={not any('_' in n for n in c_forwarded)} custom_kept={c_forwarded.get('X-Custom-App')} ok={control_ok}")

    if status != 200 or leaked:
        print(f"FAILED: identity/underscore headers forwarded on auth-exempt path: {', '.join(leaked)}")
        print("FAILED: upstream receives attacker-controlled X-Authentik-* identity/group headers")
        return 1
    if not control_ok:
        print("FAILED: authenticated control path was broken by the sanitizer")
        return 1
    print("PASS: spoofable identity/underscore headers stripped on auth-exempt path; custom header and authenticated identity kept")
    return 0


if __name__ == "__main__":
    sys.exit(main())
