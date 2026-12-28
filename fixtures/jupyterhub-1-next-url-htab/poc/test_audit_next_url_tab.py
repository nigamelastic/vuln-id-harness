#!/usr/bin/env python3
"""Sanitized local PoC replay for jupyterhub-1 (GHSA-9fxc-85w6-756f, CWE-601).

Derived from the filed finding in cve-hunt-tracker (jupyterhub-next-url-htab-bypass).
Self-contained: no network, no third-party code. It models the vulnerable
`_validate_next_url` logic (which relies on urllib.parse.urlparse) and asserts the
safe redirect contract on the login `next` parameter.

On the vulnerable logic the test FAILS and prints the unsafe Location values, e.g.:
    AssertionError: unsafe control character in redirect Location='//\t//attacker.invalid/'

Run with ``--check-fixed`` to run the same assertions against the patched validator
(ASCII control-character rejection); they pass.
"""

from __future__ import annotations

import re
import sys
from urllib.parse import urlparse

DEFAULT_NEXT = "/hub/home"


def validate_next_url(next_url: str) -> str:
    """Minimal replica of the vulnerable validator logic (sanitized)."""
    # protect against some browsers' buggy handling of backslash as slash
    next_url = next_url.replace("\\", "%5C")
    parsed = urlparse(next_url)
    if parsed.scheme or parsed.netloc:
        return ""
    if next_url.startswith("///"):
        # leading-slash normalization only checks the literal prefix
        next_url = next_url[2:]
    return next_url if next_url.startswith("/") else ""


def validate_next_url_fixed(next_url: str) -> str:
    """Patched validator: reject ASCII C0 controls / DEL before any parsing."""
    if any(ord(c) < 0x20 or ord(c) == 0x7F for c in next_url):
        return ""
    return validate_next_url(next_url)


def login_redirect(next_url: str, validator) -> str:
    validated = validator(next_url)
    return validated or DEFAULT_NEXT


def browser_resolve(location: str) -> str:
    """WHATWG-style resolution: browsers strip ASCII tab/newline/CR while parsing URLs."""
    stripped = re.sub(r"[\t\r\n]", "", location)
    if stripped.startswith("/") and not stripped.startswith("//"):
        return "https://hub.example.com" + stripped
    host = stripped.lstrip("/").split("/")[0]
    return f"https://{host}/"


CASES = [
    "//\t//attacker.invalid/",
    "/\t//attacker.invalid/",
    "///\t//attacker.invalid/",
    "//\n//attacker.invalid/",
    "//\r//attacker.invalid/",
]


def run(validator) -> int:
    failures = 0
    for next_url in CASES:
        location = login_redirect(next_url, validator)
        parsed = urlparse(location)
        try:
            assert location == "" or not any(c in location for c in "\t\r\n"), (
                f"unsafe control character in redirect Location={location!r}"
            )
            assert parsed.scheme == "" and parsed.netloc == "", f"non-local redirect Location={location!r}"
            assert location.startswith("/") and not location.startswith("//"), (
                f"protocol-relative redirect Location={location!r}"
            )
            print(f"PASS [{next_url!r}] Location={location!r}")
        except AssertionError as exc:
            failures += 1
            print(f"FAILED [{next_url!r}]  - AssertionError: {exc}")
            print(f"       browser resolves Location -> {browser_resolve(location)}")
    print(f"{failures} failed, {len(CASES) - failures} passed")
    return 1 if failures else 0


if __name__ == "__main__":
    validator = validate_next_url_fixed if "--check-fixed" in sys.argv else validate_next_url
    sys.exit(run(validator))
