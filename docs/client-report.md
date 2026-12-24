# Client report — how to read it, fix from it, close it

The client report (`b0la-hunt3r client-report`, Markdown
or standalone HTML) aggregates evidence packs and,
optionally, an authorization-matrix result into one
deliverable. This page is the reading guide to hand over
with it. The rule on the face of every report: **only
CONFIRMED, contract-valid evidence packs are findings.**
Candidates, inconclusive checks and matrix rows without
a pack are triage/coverage, never counted.

## Executive summary (decision layer)

Read top-down; it answers four questions in order:

1. **How many, how bad?** Confirmed count, severity and
   class tables, and the highest confirmed severity.
2. **What does it mean?** The proven capability in plain
   English (for example, "a second identity could read
   another identity's private object"). That is a proven
   capability against test identities/canary objects —
   **not** evidence that real user data was accessed or
   that the flaw was exploited in production.
3. **What do we fix first?** A fix-first list in severity
   order (`F1`, `F2`, …), mirrored by the
   *Fix recommendations (priority order)* table.
4. **What was not proven?** The executive summary
   carries this on its face, not only in Limitations:
   a *Still open (not findings)* line counts reportable
   matrix rows with no pack, candidate/inconclusive/
   unclassified checks and excluded packs (none of them
   promoted to findings, none closed by fixing the
   confirmed ones); with no matrix supplied it prints
   a coverage note instead — the summary covers only
   the packs handed over. Class names render in plain
   English with the machine code kept for engineers
   (e.g. "Object read — BOLA (object_read)",
   "Function-level — BFLA (function_level)") identically
   in Markdown and HTML, including matrix rows. "No confirmed findings" is never
   a clean bill of health: it means no supplied evidence
   met the confirmation bar, and unexercised surface was
   not tested. The summary names the recommended next
   step for that case instead of implying assurance.
   The next step names every open bucket (reportable,
   candidate, inconclusive, other/unclassified,
   excluded), the fix-first list is severity priority
   with quoted, truncated titles that cannot spoof
   another entry, an unrecognised severity is labelled
   unranked rather than echoed or blanked, and a
   still-open "none" is by count only — row-to-pack
   correspondence is not recorded, so it does not prove
   each reportable row maps to a supplied pack.

## Words used in this report / taxonomy

Every report ends its reading matter with a plain-English
glossary ("Words used in this report": confirmed vs
candidate, BOLA/BFLA, canary, oracle, evidence pack,
SHA-256 hash, OWASP/CWE) and prints booleans as `yes`/`no`,
never `true`/`false`. The taxonomy section is opt-in:
`client-report --taxonomy` (library:
`clientreport.Input.IncludeTaxonomy`) inserts it after
the fix-recommendations table and before Methodology, in
both Markdown and HTML; without the flag the report is
unchanged. Its descriptors are completed only from what
each evidence pack proves (accessed method/path, derived
action, privilege direction) — identifier location and
shared-by-design are never guessed, so a horizontal
finding whose pack records no identifier location shows
as unclassified with the reason, not forced into a
family; a function-level (vertical) finding classifies
from the pack alone. For full family labelling, supply
complete descriptors to the `taxonomy` command (or
`RenderTaxonomySection` / `RenderTaxonomySectionHTML`,
same counted model in both formats), which groups confirmed
findings by the shape of the broken check in plain English
with the machine code kept (e.g. "Direct object — another
identity's object reached by naming its ID
(direct-object)"). It classifies only packs whose verdict
is confirmed — a refused/inconclusive input is listed as
excluded, never counted — counts exact duplicates once
(stated on the face of the section), labels shares as
"Share of confirmed supplied", and states that the
families are B0LA-HUNT3R's own operational grouping, not
the published research's exact scheme.

## Fix recommendations

Each finding carries two layers:

- **Remediation** — the pack's finding-specific text.
  This governs if it ever conflicts with the pattern
  below.
- **Recommended fix (standard pattern)** — the class
  pattern (object read/write/delete, function-level,
  state transition, cache leak): scope by owner/tenant
  or role in the data layer, 404 for non-owned objects
  (identical to nonexistent), server-derived ownership
  fields, the same policy on list/search/export/batch/
  GraphQL sibling paths, denied-attempt logging without
  private values, and a two-identity regression test in
  CI. Hiding the UI or relying on unguessable IDs is
  never the fix.

**Closure rule:** a finding closes only after its
per-finding retest instructions pass twice under clean
controls (owner succeeds; second identity and
unauthenticated refused; proof value absent). A code
change alone, a single pass, or an ML score never
closes it.

## Candidate ranking (ML, test-order only)

When present, this section describes **test order
only**: the model decides which candidates are exercised
first, every candidate is still tested, and it does not
confirm, clear or filter findings. Confirmation comes
only from the deterministic oracle (canary/private-value
proof under a second identity, controls clean, second
clean run). All ML metrics are **synthetic** — an upper
bound from a synthetic evaluation, not a field result
and not evidence about the client's target. A summary
without an explicit synthetic-data label is rejected
rather than rendered with the caveat dropped.

### v5 calibration numbers (synthetic, 2026-12-20)

| Metric | Value | Reading |
|---|---:|---|
| AUC (synthetic evaluation) | 0.97462 | Ranking quality on the synthetic holdout only |
| Calibration ECE after temperature scaling (synthetic) | 0.00201 | Scores closely aligned with observed frequencies **there** |
| Conformal abstention | alpha-based | Ambiguous candidates are deferred, never auto-cleared |

Honest reading of the calibration/conformal numbers:

- A low synthetic ECE does **not** make a score a
  probability on a live target. Distribution shift
  breaks calibration; re-calibrate on real labelled
  data before relying on score values. This report uses
  ordering, not score values.
- Conformal abstention defers ambiguous candidates for
  later/manual testing — deferred candidates are still
  tested. Its coverage guarantee assumes exchangeability
  with the calibration data; drift breaks it.
- Calibration method and ECE must be quoted together,
  and an abstention rate only with the alpha it was
  measured at; the report builder rejects either half
  on its own.

Note: the ML section is currently a library-level
summary (`clientreport.MLRankingSummary`, with the v5
numbers as `V5SyntheticAUC` / `V5CalibrationMethod` /
`V5TemperatureECE` constants so they are not retyped);
`client-report` has no ML flag yet, so do not demo or
promise one.

## Pack integrity labelling

Every finding (and every excluded pack) carries one
honest integrity sentence about its evidence pack, in
both Markdown and HTML. The manifest half reads one
of: "manifest verified by the caller (hash-chain
integrity of the pack files only; the manifest is
unsigned)", "manifest supplied but FAILED
verification — treat the pack contents as untrusted",
"no manifest.json supplied with the pack", or
"manifest status not supplied to this report" (the
library default when the caller supplies no integrity
facts; the `client-report` command checks for a
sibling `manifest.json` and verifies it). The
signature half reads "signature file present but NOT
verified (no key supplied to this report)" or "no
signature file". Duplicate copies of a pack that
disagree on either half render as conflicting, never
resolved towards the flattering copy. Every label
ends the same way: **"pack authenticity is not
verified by this report."** There is deliberately no
"signature verified" state — no key reaches the
report, so it can state hash-chain integrity of the
files as supplied and signature-file presence, never
who produced a pack. Authenticity is checked
separately with `verify-pack --signature` and a
public key obtained out of band. Per-finding
`generated_at` / `run_timestamps` are likewise shown
as the generating tool's attestation inside the pack,
not independently verified.

## Proof and redaction

Proof is hash-only: proof-value and response SHA-256s
bind the report to the redacted evidence-pack captures;
raw canary markers, private values and credentials are
never stored or printed, and operator text is scrubbed
before rendering in both Markdown and HTML. The scrub
is pattern-based (markers, bearer/JWT/labelled-secret
shapes, emails; URLs query-stripped and token-folded),
so an unlabelled phone number or address in free text
can pass through — read the report before sending it
([`security.md`](security.md), "Redaction and hash-only
proof"). Reviewers
who need content re-run the pack's multi-leg
`replay.sh` (baseline opt-in, both runs,
unauthenticated control) against an authorised target
with credentials supplied via environment placeholders.

Matrix rows carry the oracle rule that decided each
check (`rule` in matrix JSON, rendered in findings),
so downgrades such as shared/public access are
explainable to the client without re-running.
