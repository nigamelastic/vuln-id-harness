"""Agent backend interface, least-privilege role tool grants, budgets, and subprocess adapter."""

from __future__ import annotations

import subprocess
import time
from dataclasses import dataclass
from typing import Protocol

from .errors import VidhError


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

# Explicit tool allowlist per role, enforced by the harness agent runner before dispatch.
ROLE_TOOLS: dict[str, frozenset[str]] = {
    "sweep": frozenset({"read_file", "search", "run_local_tests", "ledger_query"}),
    "poc-verifier": frozenset({"read_file", "search", "run_lab_poc", "ledger_query"}),
    "chain-analyst": frozenset({"read_file", "ledger_query"}),
    "report-writer": frozenset({"read_file"}),
}


@dataclass(frozen=True)
class AgentBudget:
    """Caps for one agent task: max turns + wall-clock seconds + stale-run threshold."""

    max_turns: int = 1
    max_wall_sec: int = 600
    stale_after_sec: int = 3600

    def __post_init__(self) -> None:
        if self.max_turns < 1:
            raise VidhError("agent budget max_turns must be >= 1")
        if self.max_wall_sec < 1:
            raise VidhError("agent budget max_wall_sec must be >= 1")
        if self.stale_after_sec < 1:
            raise VidhError("agent budget stale_after_sec must be >= 1")


def assert_tool_allowed(role: str, tool: str) -> None:
    """Least-privilege tool policy: raise if *role* may not use *tool*."""
    if role not in ROLE_TOOLS:
        raise VidhError(f"unknown role {role!r}")
    if tool not in ROLE_TOOLS[role]:
        raise VidhError(
            f"tool {tool!r} is not permitted for role {role!r} (allowed: {', '.join(sorted(ROLE_TOOLS[role]))})"
        )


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
    subprocess's own. `timeout_sec` kills the process on wall-time budget expiry.
    """

    def __init__(self, argv: list[str]) -> None:
        if not argv or not all(isinstance(a, str) and a.strip() for a in argv):
            raise ValueError("backend argv must be a non-empty list of non-empty strings")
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
    tools = ", ".join(sorted(ROLE_TOOLS[role]))
    return f"filesystem={grant.filesystem}; {shell}; network={grant.network}; tools=[{tools}]"
