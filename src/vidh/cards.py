"""Pattern-card loader, validator, and applicability selection (second-pass library)."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

from .errors import CardValidationError
from .schemas import load_yaml
from .textutil import is_placeholder, norm_key

REQUIRED_FRONTMATTER = ("id", "title", "cwes", "applies_to", "attack_surfaces", "impact_gate")
REQUIRED_SECTIONS = (
    "What to look for",
    "Attack variants to try",
    "Local verification",
    "Evidence to capture",
    "Drop / false-positive conditions",
    "Worked examples",
    "Common false positives",
    "Discipline hooks",
    "References",
)

_FM_RE = re.compile(r"\A---\r?\n(.*?)\r?\n---\r?\n?", re.DOTALL)
_SECTION_RE = re.compile(r"^## (.+)$", re.MULTILINE)
_NOT_RE = re.compile(r"\bNOT\b|\bdrop\b|not a finding|below the bar", re.IGNORECASE)
_TODO_RE = re.compile(r"\b(?:TODO|TBD|FIXME|XXX)\b")


@dataclass
class Card:
    id: str
    title: str
    cwes: list[str]
    applies_to: list[str]
    attack_surfaces: list[str]
    impact_gate: list[str]
    surface_tags: list[str]
    source: str
    path: Path
    body: str
    sections: dict[str, str] = field(default_factory=dict)

    def applies_to_surfaces(self, surfaces: set[str] | list[str]) -> bool:
        if "always" in self.surface_tags:
            return True
        return bool(set(self.surface_tags) & set(surfaces))


def _split_sections(body: str) -> tuple[str, dict[str, str]]:
    matches = list(_SECTION_RE.finditer(body))
    if not matches:
        return body.strip(), {}
    pre = body[: matches[0].start()].strip()
    sections: dict[str, str] = {}
    for i, m in enumerate(matches):
        end = matches[i + 1].start() if i + 1 < len(matches) else len(body)
        sections[m.group(1).strip()] = body[m.end() : end].strip()
    return pre, sections


def parse_card(text: str, *, path: Path | None = None) -> Card:
    path = path or Path("<card>")
    m = _FM_RE.match(text)
    if not m:
        raise CardValidationError(f"{path}: card has no YAML frontmatter")
    try:
        fm = load_yaml(m.group(1))
    except Exception as exc:
        raise CardValidationError(f"{path}: invalid YAML frontmatter: {exc}") from exc
    if not isinstance(fm, dict):
        raise CardValidationError(f"{path}: card frontmatter must be a mapping")
    body = text[m.end() :]
    _pre, sections = _split_sections(body)
    card = Card(
        id=str(fm.get("id", "")).strip(),
        title=str(fm.get("title", "")).strip(),
        cwes=[str(x) for x in (fm.get("cwes") or [])] if isinstance(fm.get("cwes"), list) else [],
        applies_to=[str(x) for x in (fm.get("applies_to") or [])] if isinstance(fm.get("applies_to"), list) else [],
        attack_surfaces=[str(x) for x in (fm.get("attack_surfaces") or [])]
        if isinstance(fm.get("attack_surfaces"), list)
        else [],
        impact_gate=[str(x) for x in (fm.get("impact_gate") or [])] if isinstance(fm.get("impact_gate"), list) else [],
        surface_tags=[str(x) for x in (fm.get("surface_tags") or ["always"])]
        if isinstance(fm.get("surface_tags"), list)
        else ["always"],
        source=str(fm.get("source", "")),
        path=path,
        body=body.strip(),
        sections=sections,
    )
    missing_fm = [k for k in REQUIRED_FRONTMATTER if k not in fm]
    errors: list[str] = []
    if missing_fm:
        errors.append(f"missing frontmatter keys: {', '.join(missing_fm)}")
    errors += [e for e in _content_errors(card) if e not in errors]

    def _validate_fm_types(c: Card) -> list[str]:
        out: list[str] = []
        if not c.id:
            out.append("id must be non-empty")
        if path.stem != "<card>" and c.id and c.id != path.stem:
            out.append(f"id {c.id!r} must match filename stem {path.stem!r}")
        if not c.title:
            out.append("title must be non-empty")
        if not c.cwes or not all(x.startswith("CWE-") for x in c.cwes):
            out.append("cwes must be a non-empty list of CWE ids")
        for name, values in (
            ("applies_to", c.applies_to),
            ("attack_surfaces", c.attack_surfaces),
            ("impact_gate", c.impact_gate),
        ):
            if not values:
                out.append(f"{name} must be a non-empty list")
        if c.impact_gate and not any(_NOT_RE.search(x) for x in c.impact_gate):
            out.append("impact_gate must include at least one explicit NOT/drop condition")
        return out

    errors += _validate_fm_types(card)
    if errors:
        raise CardValidationError(f"{path}: invalid pattern card: " + "; ".join(errors))
    return card


def _content_errors(card: Card) -> list[str]:
    errors: list[str] = []
    for section in REQUIRED_SECTIONS:
        content = card.sections.get(section)
        if content is None:
            errors.append(f"missing required section '## {section}'")
        elif is_placeholder(content) or not content.strip():
            errors.append(f"section '## {section}' is empty")
    if _TODO_RE.search(card.body):
        errors.append("card body still contains TODO/TBD/FIXME placeholders")
    return errors


def validate_card(card: Card) -> list[str]:
    errors = _content_errors(card)
    if not card.cwes or not all(x.startswith("CWE-") for x in card.cwes):
        errors.append("cwes must be a non-empty list of CWE ids")
    if not card.impact_gate or not any(_NOT_RE.search(x) for x in card.impact_gate):
        errors.append("impact_gate must include at least one explicit NOT/drop condition")
    return errors


def load_cards(cards_dir: Path | str) -> list[Card]:
    cards_dir = Path(cards_dir)
    if not cards_dir.is_dir():
        raise CardValidationError(f"pattern cards directory not found: {cards_dir}")
    cards: list[Card] = []
    seen: dict[str, Path] = {}
    for path in sorted(cards_dir.glob("*.md")):
        card = parse_card(path.read_text(encoding="utf-8"), path=path)
        if card.id in seen:
            raise CardValidationError(f"duplicate card id {card.id!r}: {seen[card.id]} and {path}")
        seen[card.id] = path
        cards.append(card)
    if not cards:
        raise CardValidationError(f"no pattern cards found in {cards_dir}")
    return cards


def validate_library(cards_dir: Path | str) -> dict[str, int]:
    cards = load_cards(cards_dir)
    for card in cards:
        errors = validate_card(card)
        if errors:
            raise CardValidationError(f"{card.path}: " + "; ".join(errors))
    return {"cards": len(cards)}


def select_applicable_cards(cards: list[Card], surfaces: list[str]) -> tuple[list[str], list[tuple[str, str]]]:
    """Return (applicable card ids, [(skipped card id, reason), ...]) for the detected surfaces."""
    surface_set = {s.strip().lower() for s in surfaces if s and s.strip()}
    applicable: list[str] = []
    skipped: list[tuple[str, str]] = []
    for card in cards:
        if card.applies_to_surfaces(surface_set):
            applicable.append(card.id)
        else:
            skipped.append(
                (
                    card.id,
                    f"not applicable: no matching surface detected (requires one of: "
                    f"{', '.join(card.surface_tags)}; target surfaces: {', '.join(sorted(surface_set)) or 'none'})",
                )
            )
    return applicable, skipped


def card_by_id(cards: list[Card], card_id: str) -> Card:
    key = norm_key(card_id)
    for card in cards:
        if card.id == card_id or norm_key(card.id).startswith(key) or norm_key(card.id).split(" ")[0] == key:
            return card
    raise CardValidationError(f"unknown pattern card id {card_id!r}")
