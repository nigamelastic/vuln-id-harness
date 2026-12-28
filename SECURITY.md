# Security Policy

## Reporting a vulnerability in vidh

Please report security issues in this project privately via GitHub's **Report a
vulnerability** flow on this repository (Security → Advisories → Report a vulnerability).
Do **not** open a public issue with vulnerability details.

Include: affected version/commit, reproduction steps, impact, and any suggested fix.
We aim to acknowledge reports within 7 days and keep details private until a fix is
released and an advisory is published.

## Scope — what counts as a vulnerability in vidh

vidh is an identification-only, disclosure-safe harness. Reports must not include live
secrets, real third-party target details, or PoCs against hosts you do not own.

In scope (safety-rail bypasses):

- **Submission path introduced**: any code path that sends email, posts to advisories /
  issues / PRs, or otherwise submits a report without a human (violating the "human
  submits" invariant).
- **Local-lab escape**: lab-spec validation bypass allowing non-local hosts, metadata
  endpoints, path escape outside the target workspace, or unsanitized child environment /
  secret leakage into lab subprocesses.
- **Network guard bypass**: outbound non-local HTTP(S) traffic from a lab process that is
  not blocked/logged by the local-only proxy.
- **Untrusted-input quarantine bypass**: a way for target-derived content to escape the
  untrusted-data envelope and be interpreted as instructions by agents.
- **State-machine / gate bypass**: creating a `FINDING`, rendering or handing off a report
  without observed PoC output, passing gates, counterevidence, novelty record, verified
  CVSS, or required fix-verification; one-root-cause guard bypass.
- **Filesystem / injection issues** in the CLI, workspace paths, YAML/frontmatter
  parsing, or template rendering.

Out of scope: vulnerabilities found *by* vidh in audited upstream targets (report those
to the upstream project via its own documented private disclosure channel — never here);
issues requiring a malicious local operator who already controls the workspace.

## Design invariants

- No submission code path exists; `vidh handoff` writes local files only and `SIGNED-OFF`
  is human-created. A static grep-gate (`vidh safety check`) fails CI if forbidden
  outbound-write patterns appear in `src/vidh/`.
- Labs run with a sanitized environment and an in-process localhost-only egress proxy.
- All target-derived text is wrapped in a randomized untrusted-data envelope in agent
  briefs.
- State transitions are enforced in code; `FINDING` requires PoC observed output, all four
  gates passing, confidence High/Medium, CVSS with justification/anchors/checks,
  counterevidence, novelty record, verifier verdict, and fix verification for bypasses.

## Supported versions

| Version | Supported |
|---|---|
| 1.x     | Yes       |
| < 1.0   | No        |
