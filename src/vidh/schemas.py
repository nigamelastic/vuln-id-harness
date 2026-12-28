"""Pydantic v2 schemas for every on-disk artifact (intake, plan, finding frontmatter, chain)."""

from __future__ import annotations

import re
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from .textutil import is_placeholder

Status = Literal[
    "LEAD",
    "TRIAGED",
    "REPRODUCED",
    "FIX-TESTED",
    "GATED",
    "FINDING",
    "DROP",
    "QUEUE",
    "NEAR-MISS",
    "DUPLICATE",
    "KNOWN",
]
GateVerdict = Literal["pass", "fail"]
Confidence = Literal["High", "Medium", "Low"]

REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
FINDING_ID_RE = re.compile(r"^FIND-[A-Za-z0-9][A-Za-z0-9._-]*-\d{3}$")

_CVSS31_METRICS = {
    "AV": {"N", "A", "L", "P"},
    "AC": {"L", "H"},
    "PR": {"N", "L", "H"},
    "UI": {"N", "R"},
    "S": {"U", "C"},
    "C": {"H", "L", "N"},
    "I": {"H", "L", "N"},
    "A": {"H", "L", "N"},
}
_CVSS40_METRICS = {
    "AV": {"N", "A", "L", "P"},
    "AC": {"L", "H"},
    "AT": {"N", "P"},
    "PR": {"N", "L", "H"},
    "UI": {"N", "P", "A"},
    "VC": {"H", "L", "N"},
    "VI": {"H", "L", "N"},
    "VA": {"H", "L", "N"},
    "SC": {"H", "L", "N"},
    "SI": {"H", "L", "N"},
    "SA": {"H", "L", "N"},
}


def validate_cvss_vector(vector: str) -> str:
    """Validate a CVSS v3.0/v3.1/v4.0 vector string; returns the stripped vector."""
    if not isinstance(vector, str) or not vector.strip():
        raise ValueError("CVSS vector is empty")
    vec = vector.strip()
    parts = vec.split("/")
    prefix = parts[0]
    if prefix in {"CVSS:3.0", "CVSS:3.1"}:
        required = _CVSS31_METRICS
        if len(parts) < 9:
            raise ValueError("CVSS 3.x vector must include all base metrics")
    elif prefix == "CVSS:4.0":
        required = _CVSS40_METRICS
        if len(parts) < 12:
            raise ValueError("CVSS 4.0 vector must include all base metrics")
    else:
        raise ValueError("CVSS vector must start with CVSS:3.0/, CVSS:3.1/ or CVSS:4.0/")
    seen: dict[str, str] = {}
    for token in parts[1:]:
        if ":" not in token:
            raise ValueError(f"malformed CVSS metric {token!r}")
        key, value = token.split(":", 1)
        if key in seen:
            raise ValueError(f"duplicate CVSS metric {key}")
        seen[key] = value
    for key, allowed in required.items():
        if key not in seen:
            raise ValueError(f"CVSS vector missing metric {key}")
        if seen[key] not in allowed:
            raise ValueError(f"CVSS metric {key} has invalid value {seen[key]!r}")
    return vec


class _YamlMixin(BaseModel):
    pass


# --------------------------------------------------------------------------- intake


class TargetInfo(_YamlMixin):
    repo: str
    url: str
    package_ecosystem: str = "unknown"
    default_branch: str = "main"

    @field_validator("repo")
    @classmethod
    def _repo_format(cls, v: str) -> str:
        v = v.strip()
        if not REPO_RE.match(v):
            raise ValueError("repo must be in owner/name form")
        return v


class ScopeInfo(_YamlMixin):
    audit_commit: str
    latest_release_tag: str
    latest_release_commit: str = ""
    in_scope: list[str] = Field(default_factory=lambda: ["source", "local-lab"])
    out_of_scope: list[str] = Field(default_factory=lambda: ["third-party-hosts", "production", "social-engineering"])


class DisclosureInfo(_YamlMixin):
    channel: Literal["github-pvr", "email", "vdp", "other"]
    contact: str
    policy_url: str = ""
    cna: str = "unknown"
    cvss_version: Literal["3.1", "4.0", "unspecified"] = "3.1"
    ai_disclosure_required: bool | str = "unknown"
    human_submits: Literal[True] = True

    @field_validator("contact")
    @classmethod
    def _contact_required(cls, v: str) -> str:
        if not v or is_placeholder(v):
            raise ValueError("disclosure contact must be a real, evidenced channel")
        return v.strip()


class Constraints(_YamlMixin):
    local_labs_only: Literal[True] = True
    no_public_poc: Literal[True] = True
    impact_only: Literal[True] = True
    one_root_cause_per_report: Literal[True] = True


class Intake(_YamlMixin):
    schema_version: int = 1
    target: TargetInfo
    scope: ScopeInfo
    disclosure: DisclosureInfo
    constraints: Constraints = Field(default_factory=Constraints)


# --------------------------------------------------------------------------- plan


class Hypothesis(_YamlMixin):
    id: str
    title: str
    source: str = "surface"
    status: Literal["open", "confirmed", "dropped"] = "open"
    notes: str = ""


class CardOutcome(_YamlMixin):
    card: str
    surfaces: list[str] = Field(default_factory=list)
    variants: list[str] = Field(default_factory=list)
    result: Literal["PASS", "FAIL", "SKIP"] | None = None
    reason: str = ""
    candidate_ids: list[str] = Field(default_factory=list)

    @model_validator(mode="after")
    def _skip_requires_reason(self) -> CardOutcome:
        if self.result == "SKIP" and is_placeholder(self.reason):
            raise ValueError(f"card {self.card}: SKIP requires a reason")
        return self


class Plan(_YamlMixin):
    schema_version: int = 1
    target: str
    audit_commit: str
    status: Literal["planned", "running", "complete"] = "planned"
    surfaces_detected: list[str] = Field(default_factory=list)
    hypotheses: list[Hypothesis] = Field(default_factory=list)
    applicable_cards: list[str] = Field(default_factory=list)
    card_outcomes: list[CardOutcome] = Field(default_factory=list)


# --------------------------------------------------------------------------- finding


class Gates(_YamlMixin):
    real: GateVerdict | None = None
    novel: GateVerdict | None = None
    impact: GateVerdict | None = None
    quality: GateVerdict | None = None

    def all_pass(self) -> bool:
        return all(v == "pass" for v in (self.real, self.novel, self.impact, self.quality))

    def all_set(self) -> bool:
        return all(v is not None for v in (self.real, self.novel, self.impact, self.quality))


class FindingMeta(_YamlMixin):
    model_config = ConfigDict(populate_by_name=True, extra="ignore")

    id: str
    target: str
    status: Status = "LEAD"
    cls: str = Field(alias="class")
    component: str
    audit_commit: str = ""
    latest_release_checked: str = ""
    source: str = "hypothesis"
    confidence: Confidence | None = None
    cvss: str | None = None
    gates: Gates = Field(default_factory=Gates)
    poc_path: str | None = None
    patch_path: str | None = None
    regression_result: str | None = None
    verifier_verdict: str | None = None
    attacker_gain: str | None = None
    novelty_checked_at: str | None = None
    bypass: bool = False
    human_override: str | None = None
    advisory_url: str | None = None
    external_state: str | None = None
    created_at: str | None = None
    updated_at: str | None = None

    @field_validator("id")
    @classmethod
    def _id_format(cls, v: str) -> str:
        if not FINDING_ID_RE.match(v):
            raise ValueError("finding id must look like FIND-<target>-<NNN>")
        return v

    @field_validator("target")
    @classmethod
    def _target_format(cls, v: str) -> str:
        if not REPO_RE.match(v):
            raise ValueError("target must be owner/name")
        return v

    @field_validator("cvss")
    @classmethod
    def _cvss_format(cls, v: str | None) -> str | None:
        if v is None:
            return None
        return validate_cvss_vector(v)


# --------------------------------------------------------------------------- chain


class ChainLink(_YamlMixin):
    src: str
    dst: str
    evidence: str

    @field_validator("evidence")
    @classmethod
    def _evidence_needed(cls, v: str) -> str:
        if is_placeholder(v):
            raise ValueError("chain link requires verified evidence (cannot be empty/placeholder)")
        return v.strip()


class ChainRecord(_YamlMixin):
    target: str
    finding_ids: list[str]
    links: list[ChainLink]
    end_state_impact: str
    combined_cvss: str | None = None
    verified: bool = True

    @model_validator(mode="after")
    def _check_links(self) -> ChainRecord:
        if len(self.finding_ids) < 2:
            raise ValueError("a chain needs at least two findings")
        if len(self.links) != len(self.finding_ids) - 1:
            raise ValueError("every consecutive pair of findings needs exactly one verified link record")
        for i, link in enumerate(self.links):
            if link.src != self.finding_ids[i] or link.dst != self.finding_ids[i + 1]:
                raise ValueError("chain links must connect the findings in order")
        if is_placeholder(self.end_state_impact):
            raise ValueError("chain end_state_impact is required")
        if self.combined_cvss:
            validate_cvss_vector(self.combined_cvss)
        return self


# --------------------------------------------------------------------------- structured agent results


class AgentHypothesis(BaseModel):
    id: str | None = None
    title: str
    source: str = "agent"
    status: Literal["open", "confirmed", "dropped"] = "open"
    notes: str = ""

    @field_validator("title")
    @classmethod
    def _title_needed(cls, v: str) -> str:
        if is_placeholder(v):
            raise ValueError("hypothesis title is required")
        return v.strip()


class AgentCandidate(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    ref: str
    title: str
    cls: str = Field(alias="class")
    component: str
    source: str = "agent"
    summary: str = ""
    preconditions: str = ""
    root_cause: str = ""
    attacker_gain: str | None = None
    bypass: bool = False

    @field_validator("ref", "title", "cls", "component")
    @classmethod
    def _required(cls, v: str) -> str:
        if is_placeholder(v):
            raise ValueError("candidate ref/title/class/component are required")
        return v.strip()


class AgentCardOutcome(BaseModel):
    card: str
    result: Literal["PASS", "FAIL", "SKIP"]
    surfaces: list[str] = Field(default_factory=list)
    variants: list[str] = Field(default_factory=list)
    reason: str = ""
    candidate_refs: list[str] = Field(default_factory=list)

    @field_validator("card")
    @classmethod
    def _card_required(cls, v: str) -> str:
        if is_placeholder(v):
            raise ValueError("card id is required")
        return v.strip()


class SweepAgentResult(BaseModel):
    kind: Literal["sweep"] = "sweep"
    hypotheses: list[AgentHypothesis] = Field(default_factory=list)
    candidates: list[AgentCandidate] = Field(default_factory=list)
    card_outcomes: list[AgentCardOutcome] = Field(default_factory=list)
    notes: str = ""

    @model_validator(mode="after")
    def _consistent_refs(self) -> SweepAgentResult:
        refs = [c.ref for c in self.candidates]
        if len(refs) != len(set(refs)):
            raise ValueError("duplicate candidate ref in sweep result")
        ref_set = set(refs)
        cards = [o.card for o in self.card_outcomes]
        if len(cards) != len(set(cards)):
            raise ValueError("duplicate card outcome in sweep result")
        for outcome in self.card_outcomes:
            if outcome.result == "PASS" and not outcome.candidate_refs:
                raise ValueError(f"card {outcome.card}: PASS requires at least one candidate_ref")
            if outcome.result == "SKIP" and is_placeholder(outcome.reason):
                raise ValueError(f"card {outcome.card}: SKIP requires a reason")
            unknown = [r for r in outcome.candidate_refs if r not in ref_set]
            if unknown:
                raise ValueError(f"card {outcome.card}: unknown candidate_ref(s) {unknown}")
        return self


class VerifierAgentResult(BaseModel):
    kind: Literal["verifier"] = "verifier"
    finding_id: str
    verdict: Literal["confirmed", "denied"]
    reproduces: bool
    control_safe: bool | None = None
    notes: str

    @field_validator("finding_id", "notes")
    @classmethod
    def _required(cls, v: str) -> str:
        if is_placeholder(v):
            raise ValueError("finding_id and notes are required")
        return v.strip()

    @model_validator(mode="after")
    def _verdict_consistency(self) -> VerifierAgentResult:
        if self.verdict == "confirmed" and not self.reproduces:
            raise ValueError("verdict 'confirmed' requires reproduces=true")
        return self


class AgentChainItem(BaseModel):
    finding_ids: list[str]
    link_evidences: list[str]
    end_state_impact: str
    combined_cvss: str | None = None

    @model_validator(mode="after")
    def _check_chain(self) -> AgentChainItem:
        if len(self.finding_ids) < 2:
            raise ValueError("a chain needs at least two findings")
        if len(self.link_evidences) != len(self.finding_ids) - 1:
            raise ValueError("provide exactly one link evidence per consecutive finding pair")
        if any(is_placeholder(ev) for ev in self.link_evidences):
            raise ValueError("chain link evidence must be non-empty (verified links only)")
        if is_placeholder(self.end_state_impact):
            raise ValueError("chain end_state_impact is required")
        if self.combined_cvss:
            validate_cvss_vector(self.combined_cvss)
        return self


class ChainAgentResult(BaseModel):
    kind: Literal["chain"] = "chain"
    chains: list[AgentChainItem] = Field(min_length=1)
    notes: str = ""


class ReportAgentResult(BaseModel):
    kind: Literal["report"] = "report"
    finding_ids: list[str] = Field(min_length=1)
    notes: str = ""


AGENT_RESULT_MODELS: dict[str, type[BaseModel]] = {
    "sweep": SweepAgentResult,
    "poc-verifier": VerifierAgentResult,
    "chain-analyst": ChainAgentResult,
    "report-writer": ReportAgentResult,
}


# --------------------------------------------------------------------------- YAML helpers


class _Dumper(yaml.SafeDumper):
    pass


def _str_representer(dumper: yaml.SafeDumper, data: str) -> yaml.ScalarNode:
    # Quote strings containing newlines or that look like YAML booleans/numbers are handled by PyYAML.
    style = "|" if "\n" in data else None
    return dumper.represent_scalar("tag:yaml.org,2002:str", data, style=style)


_Dumper.add_representer(str, _str_representer)


def dump_yaml(data: object) -> str:
    return yaml.dump(data, Dumper=_Dumper, sort_keys=False, allow_unicode=True).strip()


def load_yaml(text: str) -> object:
    return yaml.safe_load(text)


def model_to_yaml(model: BaseModel) -> str:
    return dump_yaml(model.model_dump(by_alias=True, exclude_none=False))
