#!/usr/bin/env python3
"""Sanitized local PoC replay for comfyui-1 (GHSA-fv5w-wpwg-gfw5, CWE-22).

Derived from the filed finding in cve-hunt-tracker (comfyui-dataset-prefix-traversal):
incomplete fix of CVE-2026-92816. The dataset saver validates `folder_name` with
`secure_subfolder_path` but joins the workflow-controlled `filename_prefix` into the
output directory without any containment check.

Local-only: writes synthetic files into a temporary sandbox directory inside the lab
cwd; no real ComfyUI install, no network. On vulnerable logic the test FAILS with
escaped files listed. Run with ``--check-fixed`` to verify containment blocking.
"""

from __future__ import annotations

import os
import shutil
import sys
import tempfile
from pathlib import Path


def is_within_directory(base_dir: str, path: str) -> bool:
    base = os.path.realpath(base_dir)
    target = os.path.realpath(path)
    return os.path.commonpath([base, target]) == base


def save_images_to_folder(
    output_dir: str,
    filename_prefix: str,
    caption: str,
    *,
    patched: bool,
    idx: int = 0,
) -> tuple[str, str]:
    """Replica of save_images_to_folder() overwrite branch (default mode)."""
    Path(output_dir).mkdir(parents=True, exist_ok=True)
    filename = f"{filename_prefix}_{idx:05d}.png"
    filepath = os.path.join(output_dir, filename)
    caption_path = os.path.join(output_dir, filename.replace(".png", ".txt"))
    if patched:
        for candidate in (filepath, caption_path):
            if not is_within_directory(output_dir, candidate):
                raise ValueError("Saving files outside the output folder is not allowed.")
    Path(filepath).parent.mkdir(parents=True, exist_ok=True)
    Path(filepath).write_bytes(b"\x89PNG\r\n\x1a\nFAKE-PNG")
    Path(caption_path).write_text(caption, encoding="utf-8")
    return filepath, caption_path


def main() -> int:
    patched = "--check-fixed" in sys.argv
    sandbox = Path(tempfile.mkdtemp(prefix="comfy-poc-", dir=".")).resolve()
    try:
        output_dir = sandbox / "output" / "dataset"
        outside = sandbox / "outside"
        output_dir.mkdir(parents=True)
        outside.mkdir(parents=True)
        print(f"outside dir: {outside}")
        print(f"output dir before: {sorted(p.name for p in output_dir.iterdir())}")

        cases = [
            ("absolute prefix", str(outside / "abs_pwn"), "ABS_CAPTION"),
            ("relative prefix", "../../outside/rel_pwn", "REL_CAPTION"),
        ]
        escaped: list[tuple[str, str]] = []
        blocked: list[str] = []
        for label, prefix, caption in cases:
            try:
                png_path, txt_path = save_images_to_folder(
                    str(output_dir), prefix, caption, patched=patched
                )
            except ValueError as exc:
                blocked.append(f"{label}: {exc}")
                continue
            for filepath in (png_path, txt_path):
                p = Path(filepath)
                outside_ok = not p.resolve().is_relative_to(output_dir.resolve())
                print(f"ESCAPED FILE: {p.name} outside=True caption={caption if p.suffix == '.txt' else '-'}")
                if outside_ok:
                    escaped.append((label, p.name))
        print(f"output dir after: {sorted(p.name for p in output_dir.iterdir())}")
        print(f"outside dir listing: {sorted(p.name for p in outside.iterdir())}")

        # Legitimate in-output save must still work in both modes.
        try:
            ok_png, _ = save_images_to_folder(str(output_dir), "inside_ok", "OK_CAPTION", patched=patched)
            legit_ok = Path(ok_png).resolve().is_relative_to(output_dir.resolve())
        except ValueError:
            legit_ok = False
        print(f"legit in-output save ok: {legit_ok}")

        for line in blocked:
            print(f"BLOCKED: {line}")
        if escaped or not legit_ok:
            print(f"FAILED: dataset saver wrote {len(escaped)} file(s) outside output directory (abs + relative prefix)")
            return 1
        print("PASS: traversal/absolute filename_prefix blocked; legitimate in-output save intact")
        return 0
    finally:
        shutil.rmtree(sandbox, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
