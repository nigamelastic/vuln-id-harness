#!/usr/bin/env python3
"""Sanitized local PoC replay for invokeai-1 (GHSA-qqgq-3rm6-vf82, CWE-639/863).

Derived from the filed finding in cve-hunt-tracker
(invokeai-prompt-template-style-preset-idor). `PromptTemplateInvocation.invoke()`
fetches a style preset straight from the unscoped store and returns its templates to
the queueing user without an authorization check, while the REST layer correctly
rejects non-owners (403). Attacker is any authenticated non-admin user who knows the
preset id (IDs are exposed in shared workflows/images).

Self-contained in-memory replica; no network. On vulnerable logic the test FAILS and
prints the leaked private template sentinel. Run with ``--check-fixed`` to verify the
authorization check blocks the leak while owner access still works.
"""

from __future__ import annotations

import sys

ALICE = {"id": "alice-user", "is_admin": False}
BOB = {"id": "bob-user", "is_admin": False}
PRESET_ID = "7b181954-2de1-4b14-a105-7182b4f2963f"
STYLE_PRESETS = {
    PRESET_ID: {
        "id": PRESET_ID,
        "owner": ALICE["id"],
        "is_public": False,
        "preset_type": "user",
        "positive_prompt": "a fox, ALICE-PRIVATE-STYLE-TEMPLATE-SENTINEL",
        "negative_prompt": "bad negative ALICE-PRIVATE-STYLE-TEMPLATE-SENTINEL",
    },
    "pub-preset": {
        "id": "pub-preset",
        "owner": ALICE["id"],
        "is_public": True,
        "preset_type": "user",
        "positive_prompt": "public template",
        "negative_prompt": "public negative",
    },
}


def assert_preset_read(user: dict, preset: dict) -> bool:
    """REST-layer policy (_assert_preset_read): admin, owner, public, or default."""
    return (
        bool(user.get("is_admin"))
        or preset["owner"] == user["id"]
        or bool(preset["is_public"])
        or preset.get("preset_type") == "default"
    )


def rest_get_preset(user: dict, preset_id: str) -> dict:
    preset = STYLE_PRESETS[preset_id]
    if not assert_preset_read(user, preset):
        return {"error": "403 Forbidden"}
    return {"positive_prompt": preset["positive_prompt"], "negative_prompt": preset["negative_prompt"]}


def invoke_prompt_template(user: dict, style_preset_id: str, *, patched: bool) -> dict:
    """Replica of PromptTemplateInvocation.invoke() rendering the referenced style preset."""
    preset = STYLE_PRESETS.get(style_preset_id)
    if preset is None:
        raise ValueError(f"style preset '{style_preset_id}' not found")
    if patched and not assert_preset_read(user, preset):
        raise ValueError(f"The selected style preset '{style_preset_id}' is not accessible to this user.")
    return {
        "positive_prompt": preset["positive_prompt"],
        "negative_prompt": preset["negative_prompt"],
    }


def main() -> int:
    patched = "--check-fixed" in sys.argv
    preset = STYLE_PRESETS[PRESET_ID]
    print(
        f"preset_owner={preset['owner']} preset_is_public={preset['is_public']} preset_id={PRESET_ID}"
    )
    rest_result = rest_get_preset(BOB, PRESET_ID)
    print(f"REST read as bob -> {rest_result.get('error', 'allowed')}")
    if "error" not in rest_result:
        print("FAILED: REST policy unexpectedly allowed bob to read alice's private preset")
        return 1

    try:
        output = invoke_prompt_template(BOB, PRESET_ID, patched=patched)
    except ValueError as exc:
        print(f"BLOCKED: {exc}")
        owner_out = invoke_prompt_template(ALICE, PRESET_ID, patched=patched)
        public_out = invoke_prompt_template(BOB, "pub-preset", patched=patched)
        owner_ok = owner_out["positive_prompt"] == preset["positive_prompt"]
        public_ok = public_out["positive_prompt"] == "public template"
        print(f"control owner can read own preset: {owner_ok}; public preset readable by bob: {public_ok}")
        if not (owner_ok and public_ok):
            print("FAILED: legitimate style preset access broke under the fix")
            return 1
        print("PASS: cross-user private style preset blocked; owner/public access intact")
        return 0

    print(f"LEAKED positive_prompt='{output['positive_prompt']}'")
    print(f"LEAKED negative_prompt='{output['negative_prompt']}'")
    print("FAILED: private style preset disclosed to non-owner via prompt_template node")
    return 1


if __name__ == "__main__":
    sys.exit(main())
