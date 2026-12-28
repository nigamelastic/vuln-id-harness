#!/usr/bin/env python3
"""Sanitized local PoC replay for label-studio-1 (GHSA-64rx-jqvf-c955, CWE-200/522).

Derived from the filed finding in cve-hunt-tracker
(label-studio-task-data-password-disclosure). Models ProjectSerializer and
ProjectWebhookSerializer: the stored Basic Auth password (`task_data_password`) is
serialized into project API responses and webhook payloads unless write-only patched.

On vulnerable logic the test FAILS: the API response and webhook payload contain the
plaintext password. Run with ``--check-fixed`` to verify the write-only behavior.
"""

from __future__ import annotations

import json
import sys

PROJECT = {
    "id": 1,
    "title": "Secret Project",
    "task_data_login": "task-user",
    "task_data_password": "P@ssw0rd-super-secret",
}


def serialize_project(project: dict, *, patched: bool) -> dict:
    """Replica of ProjectSerializer representation (fields include task_data_password)."""
    data = {
        "id": project["id"],
        "title": project["title"],
        "task_data_login": project["task_data_login"],
        "task_data_password": project["task_data_password"],
    }
    if patched:
        data.pop("task_data_password", None)  # write_only=True
    return data


def webhook_payload(project: dict, *, patched: bool) -> dict:
    """Replica of ProjectWebhookSerializer (fields='__all__' -> password echoed too)."""
    return {"event": "PROJECT_UPDATED", "project": serialize_project(project, patched=patched)}


def main() -> int:
    patched = "--check-fixed" in sys.argv
    detail = serialize_project(PROJECT, patched=patched)
    print("GET /api/projects/1 -> " + json.dumps(detail, sort_keys=True))
    failures: list[str] = []
    if "task_data_password" in detail:
        failures.append("project API response contains task_data_password in plaintext")

    hook = webhook_payload(PROJECT, patched=patched)
    hook_has = "task_data_password" in hook["project"]
    print(f"project webhook payload contains task_data_password: {hook_has}")
    if hook_has:
        failures.append("webhook payload contains task_data_password in plaintext")

    # Write/update semantics must be intact: the password is still stored and login stays visible.
    print(
        "stored credential still present internally: "
        f"{'task_data_password' in PROJECT} task_data_login_visible={'task_data_login' in detail}"
    )

    if failures:
        for failure in failures:
            print(f"FAILED: {failure}")
        print("FAILED: stored Basic Auth credential returned in plaintext")
        return 1
    if "task_data_login" not in detail:
        print("FAILED: task_data_login missing from API response")
        return 1
    print("PASS: API responses and webhook payloads omit task_data_password while task_data_login remains")
    return 0


if __name__ == "__main__":
    sys.exit(main())
