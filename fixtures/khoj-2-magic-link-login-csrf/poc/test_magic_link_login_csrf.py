#!/usr/bin/env python3
"""Sanitized local PoC replay for khoj-2 (GHSA-qrxf-5rc8-pmwh, CWE-352).

Derived from the filed finding in cve-hunt-tracker (khoj-magic-link-login-csrf):
`GET /auth/magic` validates the code/email pair and sets the session user without
binding the magic link to the browser that requested it, so an attacker can send their
own valid magic link to a victim and silently swap the victim's session into the
attacker's account (login CSRF).

Self-contained: in-memory users/sessions, no network. On vulnerable logic the test
FAILS with `victim_after=attacker@example.com`. Run with ``--check-fixed`` to verify
browser-bound nonce state rejection.
"""

from __future__ import annotations

import secrets
import sys
from urllib.parse import parse_qs, urlparse


class MagicLinkStore:
    def __init__(self) -> None:
        self.codes: dict[str, dict[str, str]] = {}
        self._counter = 0

    def request_link(self, email: str, browser: dict, *, patched: bool) -> tuple[str, str]:
        self._counter += 1
        code = f"{845410 + self._counter}"
        entry: dict[str, str] = {"email": email}
        query = f"code={code}&email={email}"
        if patched:
            nonce = secrets.token_urlsafe(12)
            entry["nonce"] = nonce
            browser["magic_nonce"] = nonce  # stored in the requesting browser's session
            query += f"&state={nonce}"
        self.codes[code] = entry
        return f"/auth/magic?{query}", code

    def open_link(self, link: str, browser: dict, *, patched: bool) -> int:
        parsed = urlparse(link)
        params = parse_qs(parsed.query)
        code = (params.get("code") or [""])[0]
        email = (params.get("email") or [""])[0]
        state = (params.get("state") or [""])[0]
        entry = self.codes.get(code)
        if not entry or entry.get("email") != email:
            return 400
        if patched:
            # CSRF binding: the opening browser must present the nonce minted for it
            if not state or browser.get("magic_nonce") != state or entry.get("nonce") != state:
                return 403
        browser["user"] = email
        browser.pop("magic_nonce", None)
        return 307


class App:
    def __init__(self) -> None:
        self.store = MagicLinkStore()
        self.chats: dict[str, str] = {}
        self._chat_seq = 0

    def create_chat(self, browser: dict, title: str) -> str:
        self._chat_seq += 1
        chat_id = f"conv-{self._chat_seq}"
        self.chats[chat_id] = browser.get("user") or ""
        return chat_id

    def list_chats(self, browser: dict) -> list[str]:
        user = browser.get("user")
        return [cid for cid, owner in self.chats.items() if owner == user]


def main() -> int:
    patched = "--check-fixed" in sys.argv
    app = App()
    attacker_browser = {"user": "attacker@example.com"}
    victim_browser = {"user": "victim@example.com"}
    victim_before = victim_browser["user"]

    # Attacker requests a magic link for their own account (they can read their own email).
    link, _code = app.store.request_link("attacker@example.com", attacker_browser, patched=patched)
    # Attacker sends the link to the victim; the victim opens it as a top-level GET.
    status = app.store.open_link(link, victim_browser, patched=patched)
    victim_after = victim_browser["user"]
    print(f"magic_link={link} victim_before={victim_before} victim_after={victim_after} status={status}")

    # If the session swapped, anything the victim creates is stored in the attacker's account.
    chat_id = app.create_chat(victim_browser, "victim's confidential conversation")
    attacker_can_list = chat_id in app.list_chats(attacker_browser)
    print(f"victim_created_conversation={chat_id} attacker_can_list={attacker_can_list}")

    if victim_after == "attacker@example.com" and attacker_can_list:
        print("FAILED: victim session was swapped to attacker account via login CSRF; subsequent content readable by attacker")
        return 1
    if victim_after != "victim@example.com" or status != 403:
        print("FAILED: victim session changed unexpectedly or attack was not rejected with 403")
        return 1
    # Legitimate same-browser flow must still work (same browser session requests and opens).
    new_browser = {"user": None}
    ok_link, _ = app.store.request_link("newuser@example.com", new_browser, patched=patched)
    ok_status = app.store.open_link(ok_link, new_browser, patched=patched)
    print(f"control same-browser magic link status={ok_status} (nonce bound to requesting browser session)")
    if ok_status != 307:
        print("FAILED: legitimate magic-link login broke under the fix")
        return 1
    print("PASS: cross-browser magic link rejected (403); victim session preserved; same-browser flow works")
    return 0


if __name__ == "__main__":
    sys.exit(main())
