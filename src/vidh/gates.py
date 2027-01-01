"""Gate + evidence validation for candidates (the four gates and the mandatory disciplines)."""

from __future__ import annotations

import re

from .findings import (
    FindingDoc,
    get_observed,
    kv_get,
    parse_kv,
)
from .schemas import validate_cvss_vector
from .textutil import is_placeholder, one_line

PERF_ONLY_RE = re.compile(
    r"\b(?:benchmark(?:ing)?|slow(?:ness|[- ]path)?|quadratic|cpu[- ]only|cpu[- ]time|"
    r"performance[- ]only|performance regression|memory tuning|inefficient algorithm)\b",
    re.IGNORECASE,
)
AMPLIFICATION_RE = re.compile(
    r"\b(?:unbounded|oom|out[- ]of[- ]memory|memory exhaustion|memory corruption|"
    r"decompression bomb|non[- ]?bounded allocation|unbounded allocation|amplif\w*|"
    r"exhaust\w*|worker (?:crash|kill)|availability boundary)\b",
    re.IGNORECASE,
)
IMPACTFUL_GAIN_RE = re.compile(
    r"\b(?:auth(?:entication|orization)?|bypass|idor|cross[- ]tenant|cross[- ]user|ssrf|"
    r"rce|remote code execution|code execution|injection|traversal|takeover|account takeover|"
    r"credential|secret|token|spoof\w*|disclosure|exfil\w*|memory exhaustion|memory corruption|"
    r"dos|denial of service|privilege escalation|open redirect|xss|csrf|path traversal|"
    r"arbitrary file|file read|read another|write another|data leak|leak)\b",
    re.IGNORECASE,
)


def impact_filter_errors(attacker_gain: str | None) -> list[str]:
    """Impact-only filter: reject empty/generic/perf-only attacker-gain statements."""
    errors: list[str] = []
    if is_placeholder(attacker_gain):
        return ["attacker-gain statement is required (named attacker gain, not perf/optimization)"]
    gain = attacker_gain.strip()
    if PERF_ONLY_RE.search(gain) and not AMPLIFICATION_RE.search(gain):
        errors.append(
            "performance-only attacker gain rejected: DoS/resource findings must record an explicit "
            "amplified availability boundary (unbounded allocation/OOM/memory corruption) and attacker control"
        )
    if not IMPACTFUL_GAIN_RE.search(gain):
        errors.append(
            "attacker-gain statement does not name a concrete security impact "
            "(auth/authz bypass, SSRF, secret disclosure, RCE, injection, traversal, amplified DoS, ...)"
        )
    return errors


def check_root_cause(doc: FindingDoc) -> list[str]:
    errors: list[str] = []
    if is_placeholder(doc.meta.component):
        errors.append("named sink/component (file:line) is required")
    section = doc.get_section("root cause")
    kv = parse_kv(section)
    if is_placeholder(kv_get(kv, "code path")):
        errors.append("Root cause: 'Code path' is missing")
    if is_placeholder(kv_get(kv, "why the control fails")):
        errors.append("Root cause: 'Why the control fails' is missing")
    return errors


def check_observed(doc: FindingDoc) -> list[str]:
    errors: list[str] = []
    observed = get_observed(doc)
    if is_placeholder(observed):
        errors.append("PoC observed output is missing (no PoC, no finding — run `vidh verify run`)")
    if is_placeholder(doc.meta.poc_path):
        errors.append("PoC path is missing (run `vidh verify run` or record the PoC artifact)")
    return errors


def check_fix_test(doc: FindingDoc) -> list[str]:
    errors: list[str] = []
    if is_placeholder(doc.meta.patch_path):
        errors.append("proposed patch path is required (FIX-TESTED)")
    if is_placeholder(doc.meta.regression_result):
        errors.append("regression-test result is required (FIX-TESTED)")
    return errors


def parse_counterevidence(doc: FindingDoc) -> dict[str, str]:
    return parse_kv(doc.get_section("counterevidence"))


def check_counterevidence(doc: FindingDoc) -> list[str]:
    errors: list[str] = []
    section = doc.get_section("counterevidence")
    if not section:
        return ["counterevidence block is missing (mandatory per candidate)"]
    kv = parse_counterevidence(doc)
    strongest = kv_get(kv, "strongest case against")
    if is_placeholder(strongest) or (strongest or "").strip().lower() in {
        "none",
        "n/a",
        "no counterevidence",
    }:
        errors.append("Counterevidence: 'Strongest case against' must state a real case (not none/N/A)")
    conf_raw = kv_get(kv, "confidence")
    if is_placeholder(conf_raw):
        errors.append("Counterevidence: confidence is missing")
    else:
        conf = conf_raw.strip().split()[0].strip(".,;:").lower()
        if conf not in {"high", "medium", "low"}:
            errors.append(f"Counterevidence: confidence {conf_raw!r} must be High/Medium/Low")
        elif doc.meta.confidence is not None and conf != doc.meta.confidence.lower():
            errors.append(
                f"Counterevidence confidence ({conf_raw}) does not match frontmatter confidence ({doc.meta.confidence})"
            )
    if is_placeholder(kv_get(kv, "confidence rationale")):
        errors.append("Counterevidence: 'Confidence rationale' is missing")
    if is_placeholder(kv_get(kv, "severity change conditions")):
        errors.append("Counterevidence: 'Severity-change conditions' is missing")
    return errors


def check_cvss(doc: FindingDoc) -> list[str]:
    errors: list[str] = []
    if doc.meta.cvss is None:
        errors.append("CVSS vector is missing")
    else:
        try:
            validate_cvss_vector(doc.meta.cvss)
        except ValueError as exc:
            errors.append(f"invalid CVSS vector: {exc}")
    kv = parse_kv(doc.get_section("severity"))
    if is_placeholder(kv_get(kv, "per metric justification")):
        errors.append("Severity: per-metric CVSS justification is missing")
    if is_placeholder(kv_get(kv, "project anchor")):
        errors.append("Severity: project anchor comparison is missing")
    if is_placeholder(kv_get(kv, "over under scoring checks")):
        errors.append("Severity: over/under-scoring checks are missing")
    return errors


def check_novelty(doc: FindingDoc) -> list[str]:
    errors: list[str] = []
    kv = parse_kv(doc.get_section("novelty"))
    if is_placeholder(kv_get(kv, "queries run")):
        errors.append("Novelty: 'Queries run' is missing (run `vidh dup-check`)")
    matches = kv_get(kv, "matches found")
    if is_placeholder(matches) and (matches or "").strip().lower() != "none":
        errors.append("Novelty: 'Matches found' is missing")
    if is_placeholder(kv_get(kv, "why not a duplicate")):
        errors.append("Novelty: duplicate/prior-art reasoning is missing")
    if is_placeholder(doc.meta.novelty_checked_at):
        errors.append("Novelty: checked-at timestamp is missing (run `vidh dup-check`)")
    return errors


def check_verifier(doc: FindingDoc) -> list[str]:
    if is_placeholder(doc.meta.verifier_verdict):
        return ["independent verifier verdict is missing (GATED requires verifier + calibration done)"]
    return []


def check_fix_verification(doc: FindingDoc, *, required: bool) -> list[str]:
    kv = parse_kv(doc.get_section("fix verification"))
    if not required:
        return []
    errors: list[str] = []
    if is_placeholder(kv_get(kv, "original finding fix")):
        errors.append("Fix verification: original finding/fix + intended invariant is required for bypasses")
    if is_placeholder(kv_get(kv, "poc re test")):
        errors.append("Fix verification: PoC re-test on fixed code is required")
    if is_placeholder(kv_get(kv, "adjacent bypass attempts")):
        errors.append("Fix verification: adjacent bypass attempts (encoding/case/alt entry point/boundary) required")
    depth = kv_get(kv, "fix depth")
    if is_placeholder(depth):
        errors.append("Fix verification: fix depth (surface | root-cause) is required")
    else:
        low = (depth or "").lower()
        if not ("surface" in low or "root" in low):
            errors.append("Fix verification: fix depth must be 'surface' or 'root-cause'")
    if is_placeholder(kv_get(kv, "verdict")):
        errors.append(
            "Fix verification: verdict is required (incomplete-fix confirmed | fix complete | patch verified)"
        )
    return errors


def validate_gated(doc: FindingDoc) -> list[str]:
    """All evidence that must be present before a candidate can be GATED."""
    errors: list[str] = []
    if not doc.meta.gates.all_set():
        errors.append("all four gate verdicts (REAL/NOVEL/IMPACT/QUALITY) must be recorded")
    errors += check_root_cause(doc)
    errors += check_observed(doc)
    errors += check_fix_test(doc)
    errors += impact_filter_errors(doc.meta.attacker_gain)
    errors += check_counterevidence(doc)
    errors += check_cvss(doc)
    errors += check_novelty(doc)
    errors += check_verifier(doc)
    errors += check_fix_verification(doc, required=doc.meta.bypass)
    return errors


def validate_finding(doc: FindingDoc) -> list[str]:
    """Everything that must hold to call a candidate a FINDING (all four gates PASS)."""
    errors = validate_gated(doc)
    if not doc.meta.gates.all_pass():
        errors.append("FINDING requires all four gates PASS (REAL/NOVEL/IMPACT/QUALITY)")
    if doc.meta.confidence not in {"High", "Medium"}:
        errors.append("FINDING requires confidence High or Medium (Low-confidence never files)")
    return errors


# --------------------------------------------------------------------------- section renderers


def render_counterevidence(*, strongest: str, confidence: str, rationale: str, severity_change: str) -> str:
    return "\n".join(
        [
            f"- Strongest case against: {one_line(strongest)}",
            f"- Confidence: {confidence}",
            f"- Confidence rationale: {one_line(rationale)}",
            f"- Severity-change conditions: {one_line(severity_change)}",
        ]
    )


def render_severity(*, vector: str, justification: str, anchors: str, checks: str) -> str:
    return "\n".join(
        [
            f"- CVSS v3.1 (or v4.0 if project requires): {one_line(vector)}",
            f"- Per-metric justification: {one_line(justification)}",
            f"- Project anchor(s): {one_line(anchors)}",
            f"- Over/under-scoring checks: {one_line(checks)}",
        ]
    )


def render_novelty(*, queries: str, matches: str, assessment: str, checked_at: str) -> str:
    return "\n".join(
        [
            f"- Queries run: {one_line(queries)}",
            f"- Matches found: {one_line(matches)}",
            f"- Why not a duplicate / or why it is a bypass: {one_line(assessment)}",
            f"- Checked at: {one_line(checked_at)}",
        ]
    )


def render_fix_verification(
    *,
    original: str | None = None,
    retest: str | None = None,
    adjacent: str | None = None,
    depth: str | None = None,
    patch: str | None = None,
    regression: str | None = None,
    verdict: str | None = None,
) -> str:
    def val(v: str | None, fallback: str) -> str:
        return one_line(v) if v and not is_placeholder(v) else fallback

    return "\n".join(
        [
            f"- Original finding/fix: {val(original, '<advisory/commit/PR + intended invariant>')}",
            f"- PoC re-test on fixed code: {val(retest, '<pass/fail>')}",
            f"- Adjacent bypass attempts: {val(adjacent, '<encoding/case/alt entry point/allow-deny boundary>')}",
            f"- Fix depth: {val(depth, '<surface | root-cause>')}",
            f"- Our patch: {val(patch, '<path or N/A>')}",
            f"- Regression test: {val(regression, '<fails unpatched / passes patched / legit behavior intact>')}",
            f"- Verdict: {val(verdict, '<incomplete-fix confirmed | fix complete | patch verified>')}",
        ]
    )


def render_gates_section(
    *,
    gates: dict[str, str | None],
    evidence: dict[str, str],
    verdict_label: str,
    reason: str,
) -> str:
    lines = []
    for key, label in (("real", "REAL"), ("novel", "NOVEL"), ("impact", "IMPACT"), ("quality", "QUALITY")):
        v = (gates.get(key) or "pending").upper()
        ev = evidence.get(key) or ""
        lines.append(f"- {label}: {v} — {one_line(ev)}")
    lines.append(f"Verdict: {verdict_label} — {one_line(reason) or 'recorded'}")
    return "\n".join(lines)
