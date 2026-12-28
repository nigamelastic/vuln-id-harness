"""Agent backend interface + least-privilege role tool grants (Phase 3 scaffolding)."""

from __future__ import annotations

import subprocess
import time
from dataclasses import dataclass
from typing import Protocol


@dataclass(frozen=True)
class ToolGrant:
    filesystem: str
    shell: bool
    shell_scope: str | None
    network: str  # "none" | "localhost-only"


ROLE_GRANTS: dict[str, ToolGrant] = {
    "sweep": ToolGrant(filesystem="read-only", shell=True, shell_scope="local-tests", network="none"),
    "poc-verifier": ToolGrant(filesystem="read-only", shell=True, shell_scope="lab-poc-only", network="localhost-only"),
    "chain-analyst": ToolGrant(filesystem="read-only", shell=False, shell_scope=None, network="none"),
    "report-writer": ToolGrant(filesystem="read-only", shell=False, shell_scope=None, network="none"),
}

ROLE_NAMES: tuple[str, ...] = tuple(ROLE_GRANTS)


@dataclass
class AgentResult:
    exit_code: int
    stdout: str
    stderr: str
    duration_sec: float


class AgentBackend(Protocol):
    def spawn(self, brief: str, *, role: str, timeout_sec: int = 600) -> AgentResult: ...


class SubprocessBackend:
    """Run an operator-supplied host coding-agent CLI, feeding the brief on stdin.

    The harness never passes target content as instructions: the brief is assembled by
    briefs.py with untrusted excerpts quarantined in envelopes. Fresh context is the
    subprocess's own.
    """

    def __init__(self, argv: list[str]) -> None:
        if not argv:
            raise ValueError("backend argv must be non-empty")
        self.argv = list(argv)

    def spawn(self, brief: str, *, role: str, timeout_sec: int = 600) -> AgentResult:
        if role not in ROLE_GRANTS:
            raise ValueError(f"unknown role {role!r}")
        start = time.monotonic()
        proc = subprocess.run(  # noqa: S603 - operator-supplied explicit argv, shell=False
            self.argv,
            input=brief,
            capture_output=True,
            text=True,
            timeout=timeout_sec,
            check=False,
        )
        return AgentResult(
            exit_code=int(proc.returncode),
            stdout=proc.stdout,
            stderr=proc.stderr,
            duration_sec=time.monotonic() - start,
        )


def grant_summary(role: str) -> str:
    grant = ROLE_GRANTS[role]
    shell = f"shell={grant.shell} (scope: {grant.shell_scope})" if grant.shell else "shell=none"
    return f"filesystem={grant.filesystem}; {shell}; network={grant.network}"
