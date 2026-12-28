"""FIND-*.md parsing/rendering: YAML frontmatter + the template's markdown sections."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

from pydantic import ValidationError

from .errors import SchemaError
from .schemas import FindingMeta, Gates, dump_yaml, load_yaml
from .textutil import is_placeholder, norm_key, now_iso

# Canonical section headings (kept in sync with templates/FINDING-TEMPLATE.md).
SUMMARY = "Summary"
PRECONDITIONS = "Preconditions / threat model"
REPRODUCTION = "Reproduction (deterministic)"
ROOT_CAUSE = "Root cause"
FIX_VERIFICATION = "Fix verification (if bypass or patch proposed) — METHODOLOGY §2"
COUNTEREVIDENCE = "Counterevidence — METHODOLOGY §1 (mandatory)"
NOVELTY = "Novelty / duplicate check — METHODOLOGY § gate"
CHAIN = "Attack chain — METHODOLOGY §3"
SEVERITY = "Severity / CVSS — METHODOLOGY §4"
GATES = "Four gates (AGENTS.md §1)"
EVIDENCE = "Evidence / artifacts"

SECTION_ORDER: tuple[str, ...] = (
    SUMMARY,
    PRECONDITIONS,
    REPRODUCTION,
    ROOT_CAUSE,
    FIX_VERIFICATION,
    COUNTEREVIDENCE,
    NOVELTY,
    CHAIN,
    SEVERITY,
    GATES,
    EVIDENCE,
)

# Short prefixes accepted by find_section / set_section.
SECTION_PREFIXES: dict[str, str] = {
    "summary": SUMMARY,
    "preconditions": PRECONDITIONS,
    "reproduction": REPRODUCTION,
    "root cause": ROOT_CAUSE,
    "fix verification": FIX_VERIFICATION,
    "counterevidence": COUNTEREVIDENCE,
    "novelty": NOVELTY,
    "attack chain": CHAIN,
    "severity": SEVERITY,
    "four gates": GATES,
    "evidence": EVIDENCE,
}

FRONTMATTER_RE = re.compile(r"\A---\r?\n(.*?)\r?\n---\r?\n?", re.DOTALL)
H1_RE = re.compile(r"^#\s+(.+?)\s*$", re.MULTILINE)


@dataclass
class FindingDoc:
    meta: FindingMeta
    title: str
    sections: dict[str, str] = field(default_factory=dict)

    def get_section(self, prefix: str) -> str | None:
        heading = resolve_heading(prefix)
        if heading in self.sections:
            return self.sections[heading]
        # tolerate headings written with a slightly different suffix
        target = norm_key(prefix)
        for head, body in self.sections.items():
            if norm_key(head).startswith(target):
                return body
        return None

    def set_section(self, prefix: str, content: str) -> None:
        heading = resolve_heading(prefix)
        self.sections[heading] = content.strip("\n")

    def ensure_sections(self) -> None:
        for heading in SECTION_ORDER:
            if heading not in self.sections:
                self.sections[heading] = ""


def resolve_heading(prefix: str) -> str:
    key = norm_key(prefix)
    for short, heading in SECTION_PREFIXES.items():
        if key == norm_key(short) or key.startswith(norm_key(short)):
            return heading
    return prefix


def _split_sections(body: str) -> tuple[str, dict[str, str]]:
    """Split markdown body into (preamble, ordered sections by exact h2 heading)."""
    preamble_lines: list[str] = []
    sections: dict[str, str] = {}
    current: str | None = None
    buf: list[str] = []
    in_fence = False
    fence_char = ""
    fence_len = 0
    for line in body.splitlines():
        if in_fence:
            buf.append(line)
            m = re.match(r"^( {0,3})(`{3,}|~{3,})\s*$", line)
            if m and m.group(2)[0] == fence_char and len(m.group(2)) >= fence_len:
                in_fence = False
            continue
        m_fence = re.match(r"^\s*(`{3,}|~{3,})", line)
        if m_fence:
            in_fence = True
            fence_char = m_fence.group(1)[0]
            fence_len = len(m_fence.group(1))
            buf.append(line)
            continue
        if line.startswith("## "):
            if current is not None:
                sections[current] = "\n".join(buf).strip("\n")
            elif preamble_lines:
                preamble_lines = "\n".join(preamble_lines).strip("\n").splitlines()
            current = line[3:].strip()
            buf = []
            continue
        if current is None:
            preamble_lines.append(line)
        else:
            buf.append(line)
    if current is not None:
        sections[current] = "\n".join(buf).strip("\n")
    return "\n".join(preamble_lines).strip(), sections


def _fenced(output: str, info: str = "") -> str:
    longest = max((len(m) for m in re.findall(r"`+", output)), default=0)
    fence = "`" * max(3, longest + 1)
    return f"{fence}{info}\n{output}\n{fence}"


def _extract_fence_after(text: str, marker: str) -> str | None:
    """Extract the first fenced block after a sub-heading marker (e.g. '### Observed')."""
    idx = text.lower().find(marker.lower())
    if idx == -1:
        return None
    rest = text[idx + len(marker) :]
    lines = rest.splitlines()
    start = None
    for i, line in enumerate(lines):
        m = re.match(r"^\s*(`{3,}|~{3,})", line)
        if m:
            start = i
            fence_char = m.group(1)[0]
            fence_len = len(m.group(1))
            break
    if start is None:
        return None
    collected: list[str] = []
    for line in lines[start + 1 :]:
        if re.match(rf"^\s*{re.escape(fence_char)}{{{fence_len},}}\s*$", line):
            return "\n".join(collected).strip("\n")
        collected.append(line)
    return None


# --------------------------------------------------------------------------- parse/render


def parse_finding_text(text: str) -> FindingDoc:
    m = FRONTMATTER_RE.match(text)
    if not m:
        raise SchemaError("finding file has no YAML frontmatter (--- ... ---)")
    try:
        raw_meta = load_yaml(m.group(1))
    except Exception as exc:  # pragma: no cover - yaml error passthrough
        raise SchemaError(f"invalid finding frontmatter YAML: {exc}") from exc
    if not isinstance(raw_meta, dict):
        raise SchemaError("finding frontmatter must be a YAML mapping")
    try:
        meta = FindingMeta.model_validate(raw_meta)
    except ValidationError as exc:
        raise SchemaError(f"invalid finding frontmatter: {exc}") from exc
    rest = text[m.end() :]
    h1 = H1_RE.search(rest)
    title = h1.group(1).strip() if h1 else meta.id
    prefix = f"{meta.id} — "
    if title.startswith(prefix):
        title = title[len(prefix) :].strip()
    if h1:
        rest = rest[: h1.start()] + rest[h1.end() :]
    _preamble, sections = _split_sections(rest)
    return FindingDoc(meta=meta, title=title, sections=sections)


def render_finding(meta: FindingMeta, title: str, sections: dict[str, str] | None = None) -> str:
    sections = sections or {}
    fm = dump_yaml(meta.model_dump(by_alias=True, exclude_none=False))
    parts = ["---", fm, "---", "", f"# {meta.id} — {title}", ""]
    for heading in SECTION_ORDER:
        content = sections.get(heading, "")
        parts.append(f"## {heading}")
        parts.append("")
        if content:
            parts.append(content.rstrip())
            parts.append("")
        else:
            parts.append("")
    return "\n".join(parts).rstrip() + "\n"


def load_finding(path: Path) -> FindingDoc:
    return parse_finding_text(Path(path).read_text(encoding="utf-8"))


def save_finding(path: Path, doc: FindingDoc) -> None:
    doc.meta.updated_at = now_iso()
    Path(path).write_text(render_finding(doc.meta, doc.title, doc.sections), encoding="utf-8")


# --------------------------------------------------------------------------- section helpers


def parse_kv(text: str | None) -> dict[str, str]:
    """Parse `- Key: value` lines (including a bare `Verdict: ...` line) into a dict."""
    if not text:
        return {}
    out: dict[str, str] = {}
    current: str | None = None
    in_fence = False
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("```") or stripped.startswith("~~~"):
            in_fence = not in_fence
            if current:
                out[current] = (out[current] + " " + stripped).strip()
            continue
        if not in_fence and not line.startswith((" ", "\t")):
            m = re.match(r"^(?:[-*]\s+)?([A-Za-z][A-Za-z0-9 /()_.§-]{0,62}?):\s*(.*)$", line)
            if m:
                current = norm_key(m.group(1))
                out[current] = m.group(2).strip()
                continue
        if current and stripped:
            out[current] = (out[current] + " " + stripped).strip() if out[current] else stripped
    return out


def kv_get(kv: dict[str, str], key_prefix: str) -> str | None:
    target = norm_key(key_prefix)
    for k, v in kv.items():
        if k == target or k.startswith(target):
            return v
    return None


def get_observed(doc: FindingDoc) -> str | None:
    repro = doc.get_section("reproduction")
    if repro is None:
        return None
    return _extract_fence_after(repro, "### Observed")


def get_expected(doc: FindingDoc) -> str | None:
    repro = doc.get_section("reproduction")
    if repro is None:
        return None
    return _extract_fence_after(repro, "### Expected")


def set_reproduction(
    doc: FindingDoc,
    *,
    observed: str,
    expected: str | None = None,
    command: str | None = None,
    exit_code: int | None = None,
    cwd: str | None = None,
) -> None:
    prev_expected = get_expected(doc) or "<describe safe behavior after fix>"
    if expected is not None:
        prev_expected = expected
    steps = "Steps / commands / test code (local lab only):"
    if command:
        loc = f" (cwd: {cwd})" if cwd else ""
        steps += f"\n1. Command: `{command}`{loc}"
        if exit_code is not None:
            steps += f"\n2. Exit code: {exit_code}"
    else:
        steps += "\n1. <not yet run>"
    block = (
        f"{steps}\n\n### Observed (vulnerable)\n{_fenced(observed)}\n\n### Expected (safe)\n{_fenced(prev_expected)}"
    )
    doc.set_section("reproduction", block)


# --------------------------------------------------------------------------- defaults for new findings


def default_sections(
    *,
    component: str,
    summary: str = "",
    preconditions: str = "",
    root_cause: str = "",
) -> dict[str, str]:
    def _or_text(value: str, placeholder: str) -> str:
        return value.strip() if value and value.strip() else placeholder

    return {
        SUMMARY: _or_text(summary, "<not yet written>"),
        PRECONDITIONS: _or_text(
            preconditions,
            "- Attacker position: <unauth / low-priv / admin / local-user>\n"
            "- Required config: <default / non-default (name it)>\n"
            "- Reachability: <remote / local-only / requires user action>",
        ),
        REPRODUCTION: (
            "Steps / commands / test code (local lab only):\n"
            "1. <not yet run>\n\n"
            "### Observed (vulnerable)\n"
            "```\n<not yet run>\n```\n\n"
            "### Expected (safe)\n"
            "```\n<describe safe behavior after fix>\n```"
        ),
        ROOT_CAUSE: (f"- Code path: {component}\n- Why the control fails: {_or_text(root_cause, '<not yet written>')}"),
        FIX_VERIFICATION: (
            "- Original finding/fix: <advisory/commit/PR + intended invariant>\n"
            "- PoC re-test on fixed code: <pass/fail>\n"
            "- Adjacent bypass attempts: <encoding/case/alt entry point/allow-deny boundary + results>\n"
            "- Fix depth: <surface | root-cause>\n"
            "- Our patch: <path or N/A>\n"
            "- Regression test: <fails unpatched / passes patched / legit behavior intact>\n"
            "- Verdict: <incomplete-fix confirmed | fix complete | patch verified>"
        ),
        COUNTEREVIDENCE: (
            "- Strongest case against: <strongest case against the finding or its severity>\n"
            "- Confidence: <High | Medium | Low>\n"
            "- Confidence rationale: <why>\n"
            "- Severity-change conditions: <what would raise/lower severity>"
        ),
        NOVELTY: (
            "- Queries run: <issues/PRs, advisories, OSV/NVD, local dataset>\n"
            "- Matches found: <none | links>\n"
            "- Why not a duplicate / or why it is a bypass: <...>\n"
            "- Checked at: <timestamp>"
        ),
        CHAIN: ("- Chain: none (single-step)\n- End-state impact: <...> (scored by end state; no CVSS sum)"),
        SEVERITY: (
            "- CVSS v3.1 (or v4.0 if project requires): <vector>\n"
            "- Per-metric justification: <AV/AC/PR/UI/S/C/I/A>\n"
            "- Project anchor(s): <comparable advisory + score + delta>\n"
            "- Over/under-scoring checks: <notes>"
        ),
        GATES: (
            "- REAL: <PASS/FAIL> — <evidence>\n"
            "- NOVEL: <PASS/FAIL> — <evidence>\n"
            "- IMPACT: <PASS/FAIL> — <evidence>\n"
            "- QUALITY: <PASS/FAIL> — <evidence>\n"
            "Verdict: <FINDING | DROP | QUEUE | NEAR-MISS | DUPLICATE> — <reason>"
        ),
        EVIDENCE: "- PoC: <path>\n- Patch: <path>\n- Tests: <command + result>\n- Logs/output: <path>",
    }


def has_placeholder_gate(gates: Gates) -> bool:
    return not gates.all_set()


__all__ = [
    "FindingDoc",
    "SECTION_ORDER",
    "CHAIN",
    "COUNTEREVIDENCE",
    "EVIDENCE",
    "FIX_VERIFICATION",
    "GATES",
    "NOVELTY",
    "PRECONDITIONS",
    "REPRODUCTION",
    "ROOT_CAUSE",
    "SEVERITY",
    "SUMMARY",
    "default_sections",
    "get_expected",
    "get_observed",
    "is_placeholder",
    "kv_get",
    "load_finding",
    "parse_finding_text",
    "parse_kv",
    "render_finding",
    "resolve_heading",
    "save_finding",
    "set_reproduction",
]
