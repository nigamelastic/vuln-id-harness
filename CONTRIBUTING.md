# Contributing to vidh

Thanks for helping improve the vulnerability-identification harness. Contributions are
accepted under the Apache License 2.0 (see `LICENSE`). By submitting a pull request you
agree to license your contribution under those terms.

## Non-negotiable safety invariants

Every change must preserve the project's hard constraints (see `README.md` §2,
`SECURITY.md`):

- identification only; **local labs only**; no third-party hosts
- **no submission code path** (no email, no advisory/issue/PR POST); the human submits
- no public PoCs/issues before an advisory is public
- no PoC = no finding; four gates + counterevidence + novelty + CVSS + verifier (+ fix
  verification for bypasses) before `FINDING`
- one root cause per report; performance-only findings are rejected
- target-derived content stays quarantined in the untrusted-input envelope

`vidh safety check` and `tests/test_init_safety_envelope.py` must stay green. Do not add
exceptions to the safety grep-gate without a documented rationale.

## Development setup

Requires Python ≥ 3.11 and [uv](https://docs.astral.sh/uv/).

```bash
uv sync --dev
make test      # pytest (offline; no network required)
make lint      # ruff + safety grep-gate
make replay    # replay both known-finding fixtures end-to-end
```

Optional: `make fmt` auto-formats and fixes lint.

## Project layout

- `src/vidh/` — package (CLI, schemas, state machine, gates, lab guard, acquisition,
  dup-check, report/handoff, replay, cards loader, briefs/agents)
- `src/vidh/seed/` — bundled seed pattern cards + README
- `fixtures/` — offline replay fixtures (sanitized copies of filed findings)
- `docs/` — operator guides (run an audit, triage a candidate, add a card/fixture)
- `templates/` — finding/report/card/brief/state templates
- `tests/` — pytest suite (unit, safety, negative, CLI, replay)
- `README.md`, `METHODOLOGY.md`, `ARCHITECTURE.md`, `ROADMAP.md`, `BUILDER-AGENTS.md` —
  specification (kept in sync with implementation)
- `decisions.md` — implementation decisions / deviations from the spec

## Adding a pattern card

1. Create `patterns/cards/<NN-name>.md` in an initialized workspace (or
   `src/vidh/seed/patterns/cards/` to ship it in the seed library).
2. Follow `templates/PATTERN-CARD-SCHEMA.md`: YAML frontmatter (`id`, `title`, `cwes`,
   `applies_to`, `attack_surfaces`, `impact_gate` with an explicit NOT/drop condition,
   `surface_tags`) and all nine required sections (non-empty, no TODO/TBD).
3. Run `vidh card validate` and `uv run pytest tests/test_cards_audit.py`.

## Adding a replay fixture

1. Create `fixtures/<target>-<n>/fixture.json` (see existing fixtures for the keys:
   `intake`, `surfaces`, `candidate`, `lab`, `poc_dir`, `observed_contains`,
   `patch_file`, `gate`, `expected`).
2. Add a self-contained, offline local PoC under `poc/` and a tested patch under `patch/`.
3. Sanitize: no live secrets, no real third-party host traffic, local-only PoC.
4. Run `vidh replay fixtures/<your-fixture>` and add it to `tests/test_replay.py`.

## Pull requests

- Keep changes focused; add tests for new behavior and negative tests for any new gate.
- `make test` and `make lint` must pass offline.
- Record deviations from the spec in `decisions.md` (what/why).
- Update `CHANGELOG.md` under "Unreleased".
- Commit messages: imperative subject, short body for safety-relevant changes.

## Reporting security issues

See `SECURITY.md` — use GitHub private vulnerability reporting, never a public issue.
