"""Novelty / duplicate search battery (read-only) and recording into the finding file."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import urllib.request
from pathlib import Path

from . import config
from .errors import VidhError
from .findings import GATES, NOVELTY, load_finding, parse_kv, save_finding
from .gates import render_novelty
from .ledger import connect, current_audit, record_audit_event, upsert_finding
from .state_machine import assert_transition
from .textutil import is_placeholder, now_iso, one_line

_STOPWORDS = {
    "the",
    "a",
    "an",
    "and",
    "or",
    "of",
    "to",
    "in",
    "on",
    "for",
    "with",
    "via",
    "by",
    "from",
    "is",
    "are",
    "be",
    "that",
    "this",
    "it",
    "as",
    "at",
    "into",
    "through",
    "when",
    "then",
    "bypasses",
    "bypass",
    "fix",
    "incomplete",
    "missing",
    "allows",
    "allow",
}


def _keywords(title: str, max_terms: int = 5) -> list[str]:
    words = re.findall(r"[A-Za-z0-9_.-]{3,}", title.lower())
    out: list[str] = []
    for w in words:
        if w in _STOPWORDS or w in out:
            continue
        out.append(w)
        if len(out) >= max_terms:
            break
    return out


def build_queries(*, repo: str, title: str, cls: str, ecosystem: str = "unknown") -> list[dict[str, str]]:
    kw = " ".join(_keywords(title))
    cwe = ""
    m = re.search(r"CWE-\d+", cls or "")
    if m:
        cwe = m.group(0)
    queries: list[dict[str, str]] = [
        {"kind": "issues_prs", "q": f"repo:{repo} {kw}".strip()},
        {"kind": "issues_prs_state_closed", "q": f"repo:{repo} {kw} is:closed".strip()},
        {"kind": "advisories", "q": f"repos/{repo}/security-advisories (published advisories, open+closed)"},
    ]
    if cwe:
        queries.append({"kind": "issues_prs", "q": f"repo:{repo} {cwe}"})
    name = repo.split("/")[-1]
    if ecosystem and ecosystem != "unknown":
        queries.append({"kind": "osv", "q": f"OSV package {ecosystem}:{name}"})
    else:
        queries.append({"kind": "osv", "q": f"OSV package {name} (ecosystem unknown)"})
    return queries


def _gh_api(args: list[str], timeout: int = 45) -> object | None:
    if shutil.which("gh") is None:
        return None
    proc = subprocess.run(  # noqa: S603 - argv list, shell=False, read-only GET
        ["gh", "api", "--method", "GET", *args],
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )
    if proc.returncode != 0:
        return None
    try:
        return json.loads(proc.stdout)
    except json.JSONDecodeError:
        return None


def _osv_query(ecosystem: str, name: str, timeout: int = 30) -> list[str]:
    if not ecosystem or ecosystem == "unknown":
        return []
    body = json.dumps({"package": {"ecosystem": ecosystem, "name": name}}).encode("utf-8")
    req = urllib.request.Request(  # noqa: S310 - fixed https://api.osv.dev endpoint, read-only query
        "https://api.osv.dev/v1/query",
        data=body,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310
            data = json.loads(resp.read().decode("utf-8"))
    except Exception:
        return []
    return [v.get("id", "") for v in data.get("vulns", []) if isinstance(v, dict)]


def run_online_queries(*, repo: str, title: str, cls: str, ecosystem: str) -> dict[str, object]:
    queries = build_queries(repo=repo, title=title, cls=cls, ecosystem=ecosystem)
    recorded: list[str] = []
    matches: list[str] = []
    for q in queries:
        recorded.append(f"[{q['kind']}] {q['q']}")
        if q["kind"] == "issues_prs" or q["kind"] == "issues_prs_state_closed":
            # omit state qualifier from q when using is:closed already embedded above
            data = _gh_api(["search/issues", "-f", f"q={q['q']}"])
            if isinstance(data, dict):
                total = data.get("total_count", 0)
                recorded.append(f"  -> total_count={total}")
                for item in (data.get("items") or [])[:5]:
                    if isinstance(item, dict) and item.get("html_url"):
                        matches.append(str(item["html_url"]))
        elif q["kind"] == "advisories":
            data = _gh_api([f"repos/{repo}/security-advisories", "--paginate"])
            if isinstance(data, list):
                recorded.append(f"  -> advisories={len(data)}")
                for adv in data:
                    if isinstance(adv, dict):
                        summary = adv.get("summary") or ""
                        ref = adv.get("ghsa_id") or adv.get("html_url") or ""
                        matches.append(f"{ref}: {summary}")
        elif q["kind"] == "osv":
            vulns = _osv_query(ecosystem, repo.split("/")[-1])
            recorded.append(f"  -> osv_vulns={len(vulns)}")
            matches.extend(vulns[:10])
    strace = "; ".join(recorded)
    unique_matches = sorted({m for m in matches if m})
    return {
        "queries": strace,
        "matches": "; ".join(unique_matches) if unique_matches else "none",
        "assessment": "automated keyword/advisory/OSV sweep; review related matches for true duplicates",
        "checked_at": now_iso(),
        "match_list": unique_matches,
    }


def load_results_file(path: Path) -> dict[str, object]:
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise VidhError(f"cannot read dup-check results file {path}: {exc}") from exc
    if not isinstance(data, dict):
        raise VidhError("dup-check results file must be a JSON object")
    return data


def run_dup_check(
    root: str | Path,
    target: str,
    finding_id: str,
    *,
    offline: bool = False,
    results_file: str | Path | None = None,
    duplicate_of: str | None = None,
) -> dict[str, object]:
    root = config.require_initialized(root)
    paths = config.resolve_target(root, target)
    intake = config.load_intake(paths)
    path = config.finding_path(paths, finding_id)
    doc = load_finding(path)

    if results_file is not None:
        data = load_results_file(Path(results_file))
    elif offline:
        raise VidhError("offline dup-check requires --results-file with recorded queries/results")
    else:
        data = run_online_queries(
            repo=paths.repo,
            title=doc.title,
            cls=doc.meta.cls,
            ecosystem=intake.target.package_ecosystem,
        )

    raw_queries = data.get("queries") or data.get("queries_run") or []
    if isinstance(raw_queries, list):
        queries_text = "; ".join(one_line(str(x)) for x in raw_queries if str(x).strip())
    else:
        queries_text = one_line(str(raw_queries))
    matches_raw = data.get("matches", "")
    if isinstance(matches_raw, list):
        matches_text = "; ".join(str(x) for x in matches_raw if str(x).strip()) or "none"
    else:
        matches_text = one_line(str(matches_raw)) or "none"
    assessment = one_line(str(data.get("assessment") or data.get("why_not_duplicate") or ""))
    checked_at = one_line(str(data.get("checked_at") or now_iso()))

    if duplicate_of:
        assessment = (assessment + f" Marked duplicate/known of {duplicate_of}.").strip()
    errors = []
    if is_placeholder(queries_text):
        errors.append("queries must be non-empty")
    if is_placeholder(matches_text) and matches_text.strip().lower() != "none":
        errors.append("matches must be recorded (use 'none' when nothing matched)")
    if is_placeholder(assessment):
        errors.append("assessment is required")
    if errors:
        raise VidhError("invalid dup-check record: " + "; ".join(errors))

    doc.set_section(
        NOVELTY,
        render_novelty(queries=queries_text, matches=matches_text, assessment=assessment, checked_at=checked_at),
    )
    doc.meta.novelty_checked_at = checked_at
    if duplicate_of:
        assert_transition(doc.meta.status, "DUPLICATE")
        existing = doc.get_section(GATES) or ""
        kv = parse_kv(existing)
        lines = []
        for key, label in (
            ("real", "REAL"),
            ("novel", "NOVEL"),
            ("impact", "IMPACT"),
            ("quality", "QUALITY"),
        ):
            lines.append(f"- {label}: {(kv.get(key) or '-').upper()}")
        lines.append(f"Verdict: DUPLICATE — duplicate/known of {one_line(duplicate_of)}")
        doc.set_section(GATES, "\n".join(lines))
        doc.meta.status = "DUPLICATE"
    save_finding(path, doc)

    with connect(root / "ledger.sqlite") as conn:
        audit = current_audit(conn, paths.repo)
        upsert_finding(
            conn, paths.repo, int(audit["id"]) if audit else None, doc.meta, str(path.relative_to(paths.root))
        )
        record_audit_event(
            root,
            conn,
            actor="cli",
            action="dupcheck",
            repo=paths.repo,
            ref=finding_id,
            detail=f"checked_at={checked_at} duplicate_of={duplicate_of or '-'}",
            journal_path=paths.journal,
        )
    return {
        "finding_id": finding_id,
        "queries": queries_text,
        "matches": matches_text,
        "assessment": assessment,
        "checked_at": checked_at,
        "status": doc.meta.status,
    }
