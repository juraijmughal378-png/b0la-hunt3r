# Client deliverables — from confirmed finding to CI gate

A B0LA-HUNT3R audit does not end at the report PDF. Every
confirmed finding ships with client-side artefacts so
the fix can be verified and the bug class stays dead:

1. **Taxonomy label** (`internal/bolataxonomy`) — each
   finding is classified into an operational family
   (direct-object, action-level, GraphQL global-id,
   nested-object, batch-element, vertical-function,
   unauthenticated-object) with a fix recommendation.
   The 2026 empirical study of disclosed BOLA reports
   (arXiv:2605.25865) found action-level BOLA — unauthorised
   state-changing actions on another user's objects — in
   41.7% of confirmed cases, co-dominant with direct object
   reference, 11.9% vertical, with systematic GraphQL
   Global ID exploitation. Our taxonomy is operational and
   informed by that study; it is not the paper's exact
   six-family scheme, and reports must say so.

2. **Negative authorization tests** (`internal/negtest`,
   CLI 192) — generated Go tests + a curl script + JSON
   manifest the client drops into CI:
   `negtest --out-dir <dir> [--workflow] [--force] [--json] <findings.json>`.
   Each case asserts three legs: unauthenticated is
   refused, cross-identity is refused *and* the canary
   marker is absent from the body, and the owner still
   succeeds (positive control, so a broken endpoint
   cannot pass vacuously). Adversarial review
   2026-12-23 hardened the generated suite against
   vacuous passes: DELETE cases run the negative legs
   before the owner leg (owner-first deleted the seed
   and the negatives then 404-passed on a vulnerable
   server), cross-identity enforcement accepts 403/404
   only (a 401 means the attacker token itself failed,
   so authorisation was never exercised; unauthenticated
   401 stays legal), the owner leg must actually contain
   the canary, and the canary scan streams the whole
   body instead of a 1 MiB prefix. Tokens and canary values come
   from environment variables at run time; no secret is
   ever embedded in generated code, and existing
   artefacts are never overwritten without `--force`.
   With `--workflow` a fourth artefact,
   `bola-negative.yml`, is written into `--out-dir` for
   the operator to place at
   `.github/workflows/bola-negative.yml` in the target
   repository. It runs the generated Go suite on
   `pull_request`, push to `main` and manual dispatch
   with `permissions: contents: read`, no persisted
   checkout credentials, pinned runner/actions, a
   10-minute timeout and `go test -count=1`; secrets are
   referenced only as `${{ secrets.NAME }}` in the test
   step's env block, with the required secret names
   listed in the workflow header (configure them against
   a staging/lab target with dedicated test accounts).
   Fork pull requests get no secrets and fail loudly on
   the missing env vars rather than passing vacuously —
   never switch to a privileged pull-request trigger,
   which would run untrusted fork code with the bearer
   tokens in scope.

3. **Report quality gate** (`internal/reportlint`,
   CLI 193) — before a report leaves, it must pass a
   deterministic lint:
   `report-lint [--json|--sarif] <report.json>`. Every
   CONFIRMED finding carries canary/private-value proof,
   a second clean run, an unauthenticated control,
   evidence references and a fix recommendation;
   shared-by-design objects are downgraded with an analyst
   note, never reported as BOLA; placeholder text and
   secret-shaped strings fail the gate (locations are
   reported redacted, secrets are never echoed). Exit 0
   pass (warnings allowed), 1 lint errors, 2 usage/input.
   `--json` prints pass/summary/issues; `--sarif` prints
   a SARIF 2.1.0 log for CI / code scanning (one result
   per issue, ruleId = issue code, e.g.
   `missing_canary_proof` at level `error`; a passing
   report yields empty `rules`/`results`). The two flags
   are mutually exclusive.

4. **Sealed evidence pack** (`internal/packverify`,
   CLI 195) — `verify-pack [--json] <pack-dir>` verifies
   a pack directory against its hash-chain manifest;
   `verify-pack --write-manifest [--force] [--json] <pack-dir>`
   seals a freshly built pack by writing `manifest.json`
   (mode 0600; every pack file's size and SHA-256 in
   sorted order plus a `sha256-chain-v1` chain hash).
   Editing, adding, removing or renaming any covered
   file breaks verification (exit 1, problems named);
   verification also re-runs the proof contract on
   `evidence-pack.json`. A pack missing a required file
   (`evidence-pack.json`, `replay.sh`, `report.md`)
   refuses to seal, and an existing manifest refuses
   without `--force` (exit 2). The manifest is unsigned:
   it proves integrity against the sealed bytes, not
   authenticity against a full directory rewrite and
   re-seal — publish the chain hash out of band if a
   pack must survive an adversarial handoff.
   Pack schema v2 (2026-12-23) additionally records
   `generated_at`, the real reproduction count, a
   `proof {kind, field, value_sha256}` binding — so a
   private-value-only confirmation now ships as a pack,
   raw value never included — and a machine-readable
   `write` record (pre/post state hashes, cleanup
   verified or explicitly not). Schema v1 packs still
   parse and verify; v2 fields under a v1 label are
   rejected as a downgrade tamper.

5. **Profile-diff triage** (`internal/profilediff` over
   `differ.DiffAs`, CLI 196) —
   `profile-diff [--profile <auto|json|html|xml|form|text>] [--content-type <type>] [--json] <a-file> <b-file>`
   compares two recorded bodies under a content-type
   normalisation profile that masks what legitimately
   rotates between fetches (request/trace IDs, ad slots,
   tracking parameters, timings, relative times). Exit
   codes are diff-style: 0 equal, 1 different, 2
   usage/input. Text output carries verdict, profile and
   difference paths/kinds only; `--json` adds normalised,
   truncated excerpts. Equality is triage only — never
   identical-private-body proof — and the honesty note
   travels with every result.

## Enforcement judging note (soft-200)

Status/length comparison — the Autorize model — false-
positives on APIs that return HTTP 200 with a JSON error
body. `internal/soft200` judges enforcement by body shape:
error-shaped bodies (including GraphQL `errors` with null
`data`) are enforced, never bypassed; a canary marker in
the cross-identity body is bypassed regardless of status.
The same package detects batch endpoints that check
ownership only on the first array element.

## Calibration corpora

The judges behind these deliverables are pinned by
labelled, synthetic, offline corpora (test fixtures, not
CLI commands, not field results):

- `internal/differcorpus` — 60 body pairs, 12 per
  profile (JSON, HTML, XML, form, text), half
  dynamic-only (must compare equal) and half
  private-difference (must compare different, usually
  alongside rotating dynamic content). Scoring reports
  false-equal (the dangerous miss) and false-different
  (false-positive noise) separately, overall and per
  profile, so a profile change cannot trade one
  direction for the other inside a single accuracy
  number. It also pins the content-type routing each
  pair relies on.
- `internal/soft200corpus` — 80 owner/cross/canary cases
  across 11 rule families, each pinning the expected
  verdict, the exact expected rule and the soft-200
  flag, with a rationale. Scoring reports the 3x3
  verdict confusion matrix and per-family accuracy.
  Batch first-element authorisation is deliberately
  excluded (judged by `soft200.JudgeBatch`, a different
  input shape, calibrated separately).

All bodies are invented; no real account data,
credentials or lab captures are included. Passing a
corpus is calibration evidence only — corpus accuracy
is not field precision, and profile equality stays
triage-only.

## Honest limits

- Taxonomy/severity hints are triage aids, not CVSS scores.
- The pack manifest is unsigned (integrity, not
  authenticity); profile-diff equality is triage, not proof.
- Corpus scores describe the labelled synthetic corpora
  only, never a target or the field.
- Generated CI tests prove the tested paths stay enforced;
  they do not prove untested endpoints are safe.
- No third-party GraphQL (DVGA) or real Autorize benchmark
  claim is made until those runs actually happen; see
  `docs/graphql-live-lab.md` and
  `docs/autorize-benchmark-protocol.md`.
