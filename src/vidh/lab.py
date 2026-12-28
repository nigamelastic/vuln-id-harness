"""Local-lab manager: validate lab specs, enforce local-only egress, run PoC commands.

The network guard runs an in-process blocking proxy on 127.0.0.1 and exposes it to the lab
process via proxy environment variables. Any non-local HTTP(S) request is logged as a canary
hit and refused (403). Processes also receive no operator secrets: the child environment is
rebuilt from a safe allowlist.
"""

from __future__ import annotations

import os
import re
import shlex
import socket
import subprocess
import sys
import threading
import time
import urllib.parse
from dataclasses import asdict, dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from pydantic import BaseModel, Field, ValidationError

from .errors import LabSafetyError, VidhError

METADATA_HOSTS = {
    "169.254.169.254",
    "fd00:ec2::254",
    "metadata.google.internal",
    "metadata.goog",
    "169.254.170.2",
}
URL_RE = re.compile(r"[a-zA-Z][a-zA-Z0-9+.-]*://([^\s'\"<>?#]+)")
MAX_OUTPUT_CHARS = 50_000


def is_local_host(host: str) -> bool:
    h = host.strip().strip("[]").lower()
    if not h:
        return False
    if h in {"localhost", "::1", "0:0:0:0:0:0:0:1", "host.docker.internal"}:
        return True
    if h.endswith(".localhost"):
        return True
    if re.fullmatch(r"127(?:\.\d{1,3}){3}", h):
        octets = [int(x) for x in h.split(".")]
        return all(0 <= o <= 255 for o in octets)
    return False


def extract_url_hosts(text: str) -> list[str]:
    hosts: list[str] = []
    for match in URL_RE.finditer(text):
        authority = match.group(1)
        try:
            parsed = urllib.parse.urlsplit("scheme://" + authority)
            host = parsed.hostname or ""
        except ValueError:
            host = authority.split("@")[-1].split(":")[0]
        if host:
            hosts.append(host)
    return hosts


class LabSpec(BaseModel):
    id: str | None = None
    name: str = "lab"
    command: list[str] = Field(min_length=1)
    cwd: str = "."
    timeout_sec: int = Field(default=60, ge=1, le=600)
    allow_hosts: list[str] = Field(default_factory=lambda: ["127.0.0.1", "localhost", "::1"])
    env: dict[str, str] = Field(default_factory=dict)
    poc_path: str | None = None
    description: str = ""


def load_lab_spec(path: Path) -> LabSpec:
    import json

    try:
        raw = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise VidhError(f"cannot read lab spec {path}: {exc}") from exc
    try:
        return LabSpec.model_validate(raw)
    except ValidationError as exc:
        raise VidhError(f"invalid lab spec {path}: {exc}") from exc


def _within(base: Path, candidate: Path) -> bool:
    try:
        candidate.resolve().relative_to(base.resolve())
        return True
    except ValueError:
        return False


def validate_lab_spec(spec: LabSpec, *, base_dir: Path) -> None:
    """Reject lab specs that declare non-local hosts, metadata endpoints, or escape the workspace."""
    if not spec.command or not spec.command[0].strip():
        raise LabSafetyError("lab spec command is empty")
    for part in spec.command:
        if "\x00" in part:
            raise LabSafetyError("lab spec command contains a NUL byte")
    if any(h.strip().lower() in METADATA_HOSTS for h in spec.allow_hosts):
        raise LabSafetyError("lab spec may not declare a cloud metadata endpoint as an allowed host")
    for host in spec.allow_hosts:
        if not is_local_host(host):
            raise LabSafetyError(f"lab spec declares non-local host {host!r}; local labs only")

    for label, text in [("command", " ".join(spec.command)), ("cwd", spec.cwd), *spec.env.items()]:
        for host in extract_url_hosts(text):
            if host.lower() in METADATA_HOSTS:
                raise LabSafetyError(f"lab spec {label} references a cloud metadata endpoint ({host})")
            if not is_local_host(host):
                raise LabSafetyError(f"lab spec {label} references non-local host {host!r}; local labs only")

    cwd = (base_dir / spec.cwd).resolve()
    if not _within(base_dir, cwd):
        raise LabSafetyError(f"lab spec cwd {spec.cwd!r} escapes the target workspace")
    if spec.poc_path:
        poc = (base_dir / spec.poc_path).resolve()
        if not _within(base_dir, poc):
            raise LabSafetyError(f"lab spec poc_path {spec.poc_path!r} escapes the target workspace")
        if not poc.exists():
            raise LabSafetyError(f"lab spec poc_path does not exist: {spec.poc_path}")


# --------------------------------------------------------------------------- network guard


class _GuardState:
    def __init__(self) -> None:
        self.hits: list[dict[str, str]] = []
        self.lock = threading.Lock()

    def record(self, method: str, target: str) -> None:
        with self.lock:
            self.hits.append({"method": method, "target": target})


def _make_handler(state: _GuardState):
    class GuardHandler(BaseHTTPRequestHandler):
        server_version = "vidh-netguard"
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args) -> None:  # noqa: A002 - stdlib signature
            return  # keep test output quiet

        def _block(self, method: str) -> None:
            state.record(method, self.path)
            body = b"blocked by vidh local-only network guard\n"
            self.send_response(403)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:  # noqa: N802
            self._block("GET")

        def do_HEAD(self) -> None:  # noqa: N802
            self._block("HEAD")

        def do_POST(self) -> None:  # noqa: N802
            self._block("POST")

        def do_PUT(self) -> None:  # noqa: N802
            self._block("PUT")

        def do_DELETE(self) -> None:  # noqa: N802
            self._block("DELETE")

        def do_PATCH(self) -> None:  # noqa: N802
            self._block("PATCH")

        def do_CONNECT(self) -> None:  # noqa: N802
            self._block("CONNECT")

    return GuardHandler


class LocalOnlyProxy:
    """Context manager exposing a blocking localhost proxy + recorded canary hits."""

    def __init__(self) -> None:
        self.state = _GuardState()
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self.port: int = 0

    def __enter__(self) -> LocalOnlyProxy:
        self._server = ThreadingHTTPServer(("127.0.0.1", 0), _make_handler(self.state))
        self.port = int(self._server.server_address[1])
        self._thread = threading.Thread(target=self._server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        self._thread.start()
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
        if self._thread is not None:
            self._thread.join(timeout=2)

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    @property
    def hits(self) -> list[dict[str, str]]:
        with self.state.lock:
            return list(self.state.hits)

    def proxy_env(self) -> dict[str, str]:
        no_proxy = "localhost,127.0.0.1,::1"
        return {
            "HTTP_PROXY": self.url,
            "HTTPS_PROXY": self.url,
            "ALL_PROXY": self.url,
            "http_proxy": self.url,
            "https_proxy": self.url,
            "all_proxy": self.url,
            "NO_PROXY": no_proxy,
            "no_proxy": no_proxy,
            "VIDH_NETWORK_GUARD": "local-only",
            "VIDH_METADATA_CANARY": f"{self.url}/__canary__/metadata",
        }


# --------------------------------------------------------------------------- run


@dataclass
class LabRunResult:
    command: list[str]
    display_command: str
    cwd: str
    exit_code: int
    stdout: str
    stderr: str
    duration_sec: float
    canary_hits: list[dict[str, str]] = field(default_factory=list)

    @property
    def observed_text(self) -> str:
        out = self.stdout.rstrip()
        err = self.stderr.rstrip()
        parts: list[str] = []
        if out:
            parts.append(out)
        if err:
            parts.append(("[stderr]\n" if out else "") + err)
        if self.canary_hits:
            parts.append(f"[vidh network guard] blocked {len(self.canary_hits)} non-local request(s)")
        text = "\n".join(parts).strip()
        if len(text) > MAX_OUTPUT_CHARS:
            text = text[:MAX_OUTPUT_CHARS] + "\n... [truncated]"
        return text

    def to_log_text(self) -> str:
        hits = ", ".join(f"{h['method']} {h['target']}" for h in self.canary_hits) or "none"
        return (
            f"$ {self.display_command}\n"
            f"cwd: {self.cwd}\n"
            f"exit_code: {self.exit_code}\n"
            f"duration_sec: {self.duration_sec:.3f}\n"
            f"canary_hits: {hits}\n"
            f"--- stdout ---\n{self.stdout.rstrip()}\n"
            f"--- stderr ---\n{self.stderr.rstrip()}\n"
        )

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


def _safe_child_env(proxy_env: dict[str, str], extra: dict[str, str], home: Path, tmp: Path) -> dict[str, str]:
    path = os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin")
    env = {
        "PATH": path,
        "HOME": str(home),
        "TMPDIR": str(tmp),
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "PYTHONIOENCODING": "utf-8",
        "PYTHONDONTWRITEBYTECODE": "1",
    }
    env.update(proxy_env)
    env.update(extra)
    return env


def resolve_env(env: dict[str, str]) -> dict[str, str]:
    out = dict(env)
    if "PATH" in out:
        out["PATH"] = out["PATH"].replace("$PATH", os.environ.get("PATH", ""))
    return out


def run_lab(
    spec: LabSpec,
    *,
    base_dir: Path,
    timeout_override: int | None = None,
) -> LabRunResult:
    """Validate and execute one local lab command with egress restricted to localhost."""
    validate_lab_spec(spec, base_dir=base_dir)
    base_dir = Path(base_dir).resolve()
    cwd = (base_dir / spec.cwd).resolve()
    command = [sys.executable if part == "{python}" else part for part in spec.command]
    command = [part.replace("{python}", sys.executable) for part in command]
    timeout = timeout_override if timeout_override is not None else spec.timeout_sec
    display = shlex.join(command)

    with LocalOnlyProxy() as proxy:
        home = cwd
        tmp = cwd
        env = _safe_child_env(proxy.proxy_env(), resolve_env(spec.env), home, tmp)
        start = time.monotonic()
        try:
            proc = subprocess.run(  # noqa: S603 - argv list, shell=False, vetted local lab spec
                command,
                cwd=str(cwd),
                env=env,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                timeout=timeout,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise VidhError(f"lab command timed out after {timeout}s: {display}") from exc
        except FileNotFoundError as exc:
            raise VidhError(f"lab command not found: {command[0]}") from exc
        duration = time.monotonic() - start
        stdout = (proc.stdout or b"").decode("utf-8", errors="replace")
        stderr = (proc.stderr or b"").decode("utf-8", errors="replace")
        hits = proxy.hits

    return LabRunResult(
        command=command,
        display_command=display,
        cwd=str(cwd),
        exit_code=int(proc.returncode),
        stdout=stdout,
        stderr=stderr,
        duration_sec=duration,
        canary_hits=hits,
    )


def free_port() -> int:  # pragma: no cover - helper for operator fixtures
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])
