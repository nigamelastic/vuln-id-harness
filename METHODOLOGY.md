# METHODOLOGY — the vuln-identification method the harness automates

This file is the authoritative methodology. Every agent the harness spawns (sweep agent,
verifier, reporter, chain analyst) receives the relevant parts of it in its brief. The method
has two layers:

- **Layer 1 — the base pipeline** (from the cve-hunt-tracker workspace): target research,
  hypothesis generation, recent-fix bypass mining, the mandatory pattern-library second pass,
  and the four gates (REAL / NOVEL / IMPACT / QUALITY) that decide whether a candidate is a
  finding.
- **Layer 2 — the Decepticon-derived disciplines**, integrated as first-class pipeline steps
  (not afterthoughts): counterevidence discipline, fix-verification protocol, attack chaining,
  and severity-calibration anchors.

Golden rule for the whole method: **a candidate is a finding only when it has a working,
deterministic, local, disclosure-safe PoC.** "No PoC, no finding." Everything else is a lead.

---

## 1. The four gates (base layer — hard pass/fail)

Every candidate must pass all four gates. Any gate failure ⇒ `DROP` or `QUEUE` with the reason
recorded. There is no "maybe".

| Gate | Question | Evidence required |
|---|---|---|
| **REAL** | Did you reproduce it yourself? | Deterministic local PoC (test or exact commands + observed output) on the cited commit **and** on the latest release tag. Observed vs expected stated. Impact demonstrated, not asserted. |
| **NOVEL** | Is it not known? | Public issues/PRs (open+closed), published advisories for the repo, OSV/NVD for the package, and the local advisory dataset all searched; queries recorded. If it is a bypass/incomplete fix of an existing CVE, say so explicitly and prove the bypass. |
| **IMPACT** | Concrete attacker gain? | Named gain (auth/authz bypass, cross-tenant read/write, SSRF to internal/metadata, secret disclosure, RCE, injection, path traversal, account takeover, or strongly amplified availability loss). CVSS vector justified metric-by-metric; CWE chosen. **Performance-only issues fail this gate by definition.** |
| **QUALITY** | Is it filable? | Minimal deterministic PoC (prefer unit/integration test), preconditions stated, root cause with `file:line`, suggested minimal fix + regression test (fails unpatched, passes patched), credit + AI-disclosure lines, no third-party systems touched. |

**Impact-only filter (enforced at the IMPACT gate).** DoS/resource findings count only when
they cross a real availability boundary with strong amplification and attacker control —
unbounded allocation / OOM of a worker from a tiny input, decompression bombs, memory
corruption. CPU-time / inefficient-algorithm issues are dropped even when quadratic. Prefer
auth bypass, authz/IDOR, SSRF, credential/token leakage, RCE, injection, path traversal,
account takeover.

## 2. Per-target pipeline (base layer)

The harness runs these steps for every target. Each step produces durable artifacts on disk
(see `ARCHITECTURE.md` for the workspace layout).

### Step 1 — Intake & scope
Validate the target has a documented private disclosure channel (SECURITY.md / PVR / VDP /
security email). Record it, plus policy essentials (CVSS version required, AI-disclosure rules,
bounty status), in `intake.yaml`. If no private channel exists, stop and flag for a human —
the harness never improvises a channel.

### Step 2 — Code acquisition
Shallow/full clone into the audit workspace. Pin: audit commit (HEAD at audit time), latest
release tag, and the range between them. Fetch published advisories via the API
(`gh api repos/<r>/security-advisories`) into the local dataset.

### Step 3 — Research & hypothesis generation
- Read the advisory-patterns dataset for the target ecosystem (what keeps getting accepted,
  dominant CWEs, per-target hypotheses if present).
- **Recent-fix bypass mining (highest ROI).** For each recent security fix/advisory:
  1. State the **intended invariant** the fix establishes (e.g., "uploaded HTML must be served
     in an isolated origin", "URL-taking sinks must resolve to public IPs only").
  2. Audit **sibling call sites and newer code** for the same mistake (the fix patched one
     instance; the class survives).
  3. Audit for **incomplete fixes**: bypass variants of the exact patched code path (encoding,
     alternate entry points, values just outside an allowlist, effects not on a denylist).
     Record every such verified bypass as a candidate in its own right — several filed findings
     in the tracker are incomplete-fix bypasses (e.g., jupyterhub HTAB `next`-url bypass,
     bentoml docker.env incomplete fix, comfyui `filename_prefix` traversal).
- Enumerate the target's attack surface: entry points, URL-taking features, parsers, file
  handling, auth/authz middleware, tenant models, integrations (OAuth/OIDC/MCP/webhooks).
- Write 3–10 concrete, testable hypotheses into the audit plan.

### Step 4 — First-pass audit (target-specific)
Run the hypotheses: grep/read sinks and validators, trace call paths, compare the parser used
for the security decision with the parser used for the sink (parser-differential method),
check state edges (revocation, expiry, single-use tokens, timezone boundaries). Produce
**candidates** — hypotheses with a plausible root cause and a named sink. A candidate at this
stage has no PoC and no gate verdicts; it is a `FIND-*.md` record in state `LEAD`.

### Step 5 — Mandatory pattern-library second pass
After the target-specific pass (never instead of it), run every applicable pattern card from
the library (`templates/PATTERN-CARD-SCHEMA.md` defines the schema; the seed library is the
13 cards in `cve-hunt-tracker/patterns/cards/`). Per card:

1. Check applicability from the card header; record `SKIP (reason)` if not applicable.
2. Run the hunt: look-fors, attack variants with minimal local inputs, validator-vs-sink
   parser comparison, state/revocation/timing edges.
3. Record per card: surfaces checked, variants tried, result (`PASS` = produced a candidate /
   `FAIL` / `SKIP`), candidate id if any.
4. A card PASS is **not** a finding; only the four gates count.

Selection heuristic (mirrors SECOND-PASS-CHECKLIST.md): web app + sessions ⇒ cards 01, 02,
04, 07, 09, 10, 12; URL-taking features ⇒ 03, 04, 05, 11, 13; parsers/files/archives/uploads
⇒ 04, 05, 06, 10, 11; OAuth/OIDC/JWT present ⇒ 01, 07, 08; MCP/agent surfaces ⇒ 02, 03, 08,
13; **card 13 (recent-fix bypass mining) always runs**.

### Step 6 — PoC verification loop (per candidate)
For each candidate that survived steps 4–5 with a concrete hypothesis:

1. **Build the local lab.** Use the target's own dev setup (docker-compose, test fixtures,
   in-process request factories). Two identities where the hypothesis needs them (victim +
   attacker; tenant A + tenant B). The lab is started by the harness/operator, locally only.
2. **Write the minimal deterministic PoC.** Prefer a unit/integration test that fails on
   vulnerable code and would pass on fixed code, over ad-hoc scanner output. Include a
   **control** (the same request via the safe path) so the PoC shows the delta.
3. **Run on the cited commit AND the latest release tag.** Record both outcomes verbatim.
4. **Demonstrate impact**, not just behavior difference: what data/privilege crosses the
   boundary; with what attacker precondition.
5. **Propose the minimal fix + regression test.** Apply the patch locally; PoC must flip to
   safe; regression test fails unpatched / passes patched. Record patch under `patches/`.
6. Update the `FIND-*.md` state machine: `LEAD → REPRODUCED → (FIX-TESTED) → GATED`.

If the PoC cannot be made deterministic or the lab cannot be built, the candidate is a near
miss: record it as such with the reason. Never count it.

### Step 7 — Counterevidence discipline (Decepticon-derived; mandatory per candidate)
Before any candidate advances past the gates, the harness requires a counterevidence record
in the finding file (template enforces the fields). This is the strongest case **against**
the finding being real or having the stated severity:

1. **Challenge the root cause.** Could the behavior be a feature? Is there an untested control
   (WAF-equivalent: rate limit, sandbox, allowlist, upstream proxy) that prevents impact? Is
   validation present at a different layer?
2. **Challenge the impact.** Actual blast radius; required preconditions (non-default config?
   single-user deployment? admin-only endpoint?); is the affected data sensitive in context?
   Config-gated candidates (feature flag off by default, e.g. label-studio
   `LOCAL_FILES_SERVING_ENABLED`) must say so and are usually below the bar without a
   chain that reaches the gated path with attacker-controlled placement.
3. **Challenge exploitability.** Does the PoC work against the default configuration of a
   realistic deployment, not just a contrived one? What privilege does the attacker need?
4. **Record honestly:**
   ```
   Counterevidence: [strongest case against]
   Confidence: [high/medium/low]
   Confidence rationale: [why]
   Severity change conditions: [what would raise/lower severity]
   ```
   "None"/"N/A" is a validation error. Confidence calibration: **high** = PoC confirmed in a
   realistic environment, impact demonstrated, no mitigating controls found; **medium** = PoC
   works but impact partly theoretical, or mitigations exist but are bypassable; **low** =
   behavior observed but exploitation unconfirmed.
5. The **independent verifier agent** (our blue-cell analogue — see `ARCHITECTURE.md` §4)
   re-runs the PoC from a fresh context and writes its own verdict; a candidate the verifier
   cannot reproduce independently does not advance.

### Step 8 — Novelty / duplicate search (per gated candidate)
Run and record exact queries: repo issues + PRs (open and closed, keyword + class terms),
published advisories (`gh api repos/<r>/security-advisories`), OSV/NVD for the package, and
the local advisory dataset. **Private duplicates are invisible** (the MLflow lesson: two
findings closed as duplicates of private GHSAs) — so speed matters and less-saturated surfaces
are preferred; the harness records the search date next to the verdict.

### Step 9 — Severity calibration (Decepticon-derived; mandatory per candidate)
Score with CVSS (v3.1 by default; v4.0 when the project requires it, e.g. Authelia). Process:

1. Score every metric with a one-line justification.
2. Compare against **calibration anchors**:
   - **Critical (9.0–10.0):** unauth RCE; full DB dump unauth; auth bypass → admin; supply-chain
     compromise of all users.
   - **High (7.0–8.9):** authed RCE from low priv; stored XSS w/ demonstrated session hijack;
     IDOR exposing bulk PII w/ enumerable ids; SQLi w/ confirmed extraction, limited DB perms.
   - **Medium (4.0–6.9):** reflected XSS w/ user interaction; CSRF on non-critical actions;
     internal path/version disclosure; missing rate limit on non-auth endpoints.
   - **Low (0.1–3.9):** missing headers w/o exploit path; verbose errors w/o sensitive data;
     self-XSS.
3. **Project anchoring beats generic anchors:** fetch the target's own past advisories
   (`gh api repos/<r>/security-advisories/<GHSA>` → `.cvss.vector_string`, `.cwes`) and
   calibrate against how that project has actually scored similar classes.
4. Common calibration errors to reject: scoring theoretical RCE without PoC (downgrade until
   PoC or lower confidence); assuming a WAF/control blocks the exploit without testing it;
   treating all XSS as High (differentiate stored/reflected/self + auth context); rating
   info-disclosure Critical unless it directly enables a critical attack.
5. If the anchored score feels wrong, trust the anchors and explain the delta.

### Step 10 — Attack chaining (Decepticon-derived; runs over verified candidates)
Chaining **informs context and prioritization; it never merges reports** (one root cause per
report). For each pair/triple of verified candidates, test whether they compose:

- **Link signals:** A's output is consumed by B (data flow); A lowers a barrier B needs
  (privilege); A's recon makes B feasible (info); both hit the same trust boundary from
  different angles.
- **Every transition must be demonstrated locally**, not assumed. Record per-link verification.
- **Score the chain by the end state**, with attack complexity raised for step count; never sum
  CVSS scores. Document minimum starting privilege.
- **Anti-patterns rejected by the harness:** fantasy chains (untested transitions); severity
  stacking; ignoring preconditions; chains >4–5 steps (unrealistic).
- Output: a chain record (finding template has a `Chain` section) that (a) can lift a
  below-the-bar candidate above it when the chain end-state has real impact (e.g., a
  config-gated XSS becomes filable when chained with an attacker-controlled placement
  primitive), and (b) prioritizes what to verify next. Chains are recorded as context in each
  member finding; each finding is still filed (or dropped) on its own root cause.

### Step 11 — Fix-verification protocol (Decepticon-derived; two uses)
The harness applies the fix-verification method in two places:

**(a) On our own proposed fixes (QUALITY gate support).** A suggested patch is only "tested"
when: (1) the original PoC now fails with the expected defensive behavior; (2) **adjacent
bypasses** are tested — encoding variants (URL/double/Unicode normalization), case, whitespace,
null bytes, truncation, alternate entry points sharing the code path, values just outside an
allowlist, effects not on a denylist; (3) no regression (legitimate functionality still works,
errors are safe, blocked attempts are logged); (4) fix depth is classified: **surface fix**
(symptom; fragile) vs **root-cause fix** (underlying pattern; durable) — prefer recommending
root-cause fixes and say so in the report. Verdict recorded:
`remediated / partially remediated / not remediated`.

**(b) On published fixes we mine (NOVEL gate support).** When a candidate is a bypass of a
published fix, re-test the published fix's own scope: which entry points did it cover, which
did it miss, and does our bypass survive the maintainers' current HEAD (not just the fix
commit)? This distinguishes "incomplete fix" reports (high value, e.g. several filed tracker
findings) from "already fixed on HEAD" duplicates.

### Step 12 — Report generation & human handoff
For each candidate that passed all four gates + counterevidence + calibration:
generate the report from `templates/REPORT-TEMPLATE.md` (10 sections), attach PoC + patch +
regression-test results, run the final duplicate re-check immediately before handoff, and
present a **submission package** to the human: channel, policy checklist (CVSS version, AI
disclosure, credit line), draft report, and the exact private-submission steps. **The human
submits.** After filing (human confirms), the harness updates the ledger and tracks advisory
state (triage → accepted → fixed → published) and pending-credit checks.

## 3. Candidate state machine

```
LEAD ──(hypothesis + named sink)──► TRIAGED
TRIAGED ──(PoC reproduced on commit + tag)──► REPRODUCED
REPRODUCED ──(patch + regression tested)──► FIX-TESTED
FIX-TESTED ──(counterevidence + verifier + calibration done)──► GATED
GATED ──► four gates: all PASS ──► FINDING (report package ready)
                   any FAIL ──► DROP (reason) or QUEUE (below-bar / needs more work)
Any state ──► NEAR-MISS (no deterministic PoC possible; documented, never counted)
Any state ──► DUPLICATE / KNOWN (novelty search hit; recorded with reference)
```

## 4. What "done" looks like for one target

An audit is complete when: every applicable pattern card has a recorded outcome; every
hypothesis is resolved (finding / drop / queue / near-miss with reason); every finding has a
report package or a recorded drop reason; the ledger and status files are updated; and the
human has received the submission packages (or the "nothing clears the bar" statement).
Negative results are reported too: tested surface, negative results, untested coverage,
limitations — a clean negative audit is a valid outcome.
