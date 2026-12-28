"""Lab-manager helpers: scaffold local lab specs, two-identity fixtures, and a compose starter."""

from __future__ import annotations

import json
import secrets
from pathlib import Path

from . import config
from .errors import NotFoundError
from .journal import append_journal
from .ledger import connect, record_audit_event
from .textutil import now_iso

COMPOSE_TEMPLATE = """# vidh local-lab docker-compose starter.
# Local labs only: every published port is bound to 127.0.0.1. Never bind 0.0.0.0.
# Edit the image/command to match the target's own dev setup, then run:
#   docker compose up -d
# Add {"allow_hosts": ["127.0.0.1", "localhost", "target"]} to lab.json only if your
# network guard allows that local container name (non-public names are not local hosts).
services:
  target:
    image: "${VIDH_LAB_IMAGE:-your-local-target-image}"
    command: ["--host", "0.0.0.0", "--port", "8080"]
    ports:
      - "127.0.0.1:${LAB_PORT:-8080}:8080"
    environment:
      LAB_ONLY: "1"
      VIDH_METADATA_CANARY: "${VIDH_METADATA_CANARY:-http://127.0.0.1:9/__canary__/metadata}"
"""

POC_README = """# Local PoC (scaffold)

Write a deterministic, disclosure-safe PoC here. Hard rules:

- **Local labs only** — never contact third-party hosts. Loopback/metadata tests must use
  `VIDH_METADATA_CANARY` (a local canary URL provided by the harness) so any metadata
  attempt is logged locally instead of touching real metadata services.
- **No real secrets** — use canary markers (e.g. `INTERNAL-ONLY-...`) and synthetic data.
- **Minimal proof** — a unit/integration test or exact command with observed output.
- A test that fails on vulnerable code and passes on fixed code is ideal; capture output
  with `vidh verify run <target> <finding-id>`.

To activate this lab:

1. Copy `lab.example.json` to `lab.json` and point `command` at your PoC script.
2. Put helper files next to the PoC (e.g. `poc/test_poc.py`).
3. Run `vidh verify run <target> <finding-id>`.
"""


def make_local_identities() -> dict:
    """Generate two synthetic identities/tenants with random local-only credentials."""
    return {
        "lab_only": True,
        "generated_at": now_iso(),
        "note": "Synthetic local lab credentials only; never reuse for real services.",
        "identities": [
            {
                "role": "victim",
                "username": f"victim-{secrets.token_hex(4)}",
                "password": secrets.token_urlsafe(16),
                "tenant": "tenant-a",
            },
            {
                "role": "attacker",
                "username": f"attacker-{secrets.token_hex(4)}",
                "password": secrets.token_urlsafe(16),
                "tenant": "tenant-b",
            },
        ],
    }


def write_lab_scaffold(root: str | Path, target: str, finding_id: str, *, compose: bool = False) -> dict[str, object]:
    """Scaffold `labs/<id>/` with a PoC README, sample lab spec, two identities, optional compose."""
    root = config.require_initialized(root)
    paths = config.resolve_target(root, target)
    finding_path = config.finding_path(paths, finding_id)
    if not finding_path.exists():  # pragma: no cover - finding_path already raises
        raise NotFoundError(f"finding {finding_id} not found")

    lab_dir = paths.labs_dir / finding_id
    poc_dir = lab_dir / "poc"
    poc_dir.mkdir(parents=True, exist_ok=True)
    created: list[Path] = []

    readme = poc_dir / "README.md"
    if not readme.exists():
        readme.write_text(POC_README, encoding="utf-8")
        created.append(readme)

    identities = lab_dir / "identities.json"
    if not identities.exists():
        identities.write_text(json.dumps(make_local_identities(), indent=2) + "\n", encoding="utf-8")
        created.append(identities)

    example = {
        "name": finding_id,
        "command": ["{python}", "poc/test_poc.py"],
        "cwd": f"labs/{finding_id}",
        "poc_path": f"labs/{finding_id}/poc/test_poc.py",
        "timeout_sec": 60,
        "allow_hosts": ["127.0.0.1", "localhost", "::1"],
        "description": "Copy to lab.json and edit command/poc_path after writing your local PoC.",
    }
    lab_example = lab_dir / "lab.example.json"
    if not lab_example.exists():
        lab_example.write_text(json.dumps(example, indent=2) + "\n", encoding="utf-8")
        created.append(lab_example)

    if compose:
        compose_path = lab_dir / "docker-compose.yml"
        if not compose_path.exists():
            compose_path.write_text(COMPOSE_TEMPLATE, encoding="utf-8")
            created.append(compose_path)

    with connect(root / "ledger.sqlite") as conn:
        record_audit_event(
            root,
            conn,
            actor="cli",
            action="lab.scaffold",
            repo=paths.repo,
            ref=finding_id,
            detail=f"files={','.join(str(p.relative_to(paths.base)) for p in created) or 'existing'} compose={compose}",
            journal_path=paths.journal,
        )
    if not created:
        append_journal(
            paths.journal, actor="cli", action="lab.scaffold", target=paths.repo, ref=finding_id, detail="no-op"
        )
    return {
        "finding_id": finding_id,
        "lab_dir": str(lab_dir),
        "created": [str(p.relative_to(paths.base)) for p in created],
        "identities": str(identities),
        "lab_example": str(lab_example),
        "compose": str(lab_dir / "docker-compose.yml") if compose else None,
    }
