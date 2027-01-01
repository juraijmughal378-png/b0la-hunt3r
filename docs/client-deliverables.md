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
   without `--force` (exit 2). Unsigned, the manifest
   proves integrity against the sealed bytes, not
   authenticity against a full directory rewrite and
   re-seal. Since 2026-12-24 the chain hash can be
   signed: `verify-pack --keygen --key-out <file>` makes
   an Ed25519 key pair (private key file mode 0600,
   never printed; public key/fingerprint printed for
   out-of-band publication), `verify-pack --sign
   --signature-out <file> <pack-dir>` verifies the pack
   then writes a detached signature over the chain hash
   (private key from `B0LA_PACK_SIGNING_KEY`, never
   argv; signature file outside the pack directory),
   and `verify-pack --signature <file> --pubkey <hex>
   <pack-dir>` checks it against the recomputed chain.
   Authenticity holds only if the public key reached
   the reviewer out of band — a key inside the pack
   proves nothing — and `signed_at` is the signer's
   clock claim, not a timestamp authority. Since
   2026-12-25 degenerate public keys are refused at
   pin/verify time, including small-scalar keys
   (`A = [a]B` for small known `a`, which anyone can
   forge under) alongside small-order/off-subgroup
   keys; an honest clamped scalar is never small. Unsigned
   verification output says "unsigned" plainly.
   `replay.sh` is multi-leg since 2026-12-24: owner/
   admin baseline (opt-in env credential), both
   cross-identity/low-privilege runs and the
   unauthenticated control, each labelled with its
   recorded status; a state-changing finding still
   auto-replays exactly one leg. Legs run with
   `--noproxy '*'` and `--max-time 30`, auth env values
   containing CR/LF are refused before any leg, and the
   script exits 1 if any auto-run leg fails transport
   (HTTP error statuses are data, not failure). Packs may also record
   `reproduction.run_timestamps` (one UTC timestamp per
   confirmed run, exact count, in order, never after
   `generated_at`).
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
   travels with every result. Held-out probing
   (2026-12-25) tightened the dangerous direction:
   volatile `*_at`/`*_count` and secret/session labels
   no longer mask prose/content compounds
   (`token_balance`, `secret_recipe`, appointment
   times), while narrow dynamic shapes (vendor request
   IDs, captcha tokens, cache-status enums) mask with
   private controls.

## Enforcement judging note (soft-200)

Status/length comparison — the Autorize model — false-
positives on APIs that return HTTP 200 with a JSON error
body. `internal/soft200` judges enforcement by body shape:
error-shaped bodies (including GraphQL `errors` with null
`data`) are enforced, never bypassed; a canary marker in
the cross-identity body is bypassed regardless of status.
The same package detects batch endpoints that check
ownership only on the first array element. Held-out
probing (2026-12-25) closed a false-bypass shape: a
volatile-labelled field (`timestamp`/`csrf`/`etag`/…)
now masks only a value shaped like the rotation it
names — containers recurse, bool/null state and prose
stay visible — so private content hiding under a
volatile label no longer manufactures identical-body
proof.

## Calibration corpora

The judges behind these deliverables are pinned by
labelled, synthetic, offline corpora (test fixtures, not
CLI commands, not field results):

- `internal/differcorpus` — 86 body pairs
  (JSON 20, HTML 24, XML 12, form 18, text 12), plus a
  42-pair held-out set added 2026-12-24; of the 86,
  half dynamic-only (must compare equal) and half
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
- An unsigned pack manifest is integrity, not
  authenticity; a signed pack is authentic only under
  an out-of-band public key. Profile-diff equality is
  triage, not proof.
- Corpus scores describe the labelled synthetic corpora
  only, never a target or the field.
- Generated CI tests prove the tested paths stay enforced;
  they do not prove untested endpoints are safe.
- No third-party GraphQL (DVGA) or real Autorize benchmark
  claim is made until those runs actually happen; see
  `docs/graphql-live-lab.md` and
  `docs/autorize-benchmark-protocol.md`. A first client
  is likewise still open — these deliverables are
  lab/unit-proven, not client-proven.
- `permplan` (CLI 199) rows are planning coverage only:
  no traffic sent, a plan row is not a finding.
- `perm-coverage` (CLI 200, 2026-12-26) accounts a
  permplan plan against the executed record: untested
  rows are explicit, `--require-complete` gates CI,
  `--emit-untested` emits a labelled plan skeleton, and
  `client-report --coverage` renders tested-vs-untested.
  The executed record is operator-supplied; its
  authenticity is not verified by the accounting, and
  plan coverage is not app coverage.
- `perm-diff` (CLI 201, 2026-12-27) diffs two
  perm-coverage snapshots (baseline vs current) as the
  retest/CI regression artefact: new confirmed rows,
  coverage loss, added-untested and removed rows, and
  plan drift are stated per row and never netted.
  Offline accounting; no traffic, no finding. Both
  records are operator-supplied and authenticity is not
  verified by the diff; a removed row is not evidence
  of a fix, and no regression is not a clean bill of
  health.
- `perm-trend` (CLI 202, 2026-12-28) accounts 3+
  perm-coverage snapshots in order: flapping rows,
  coverage sawtooth, never-netted regressions,
  state-changing confirmed counts, CI gates, and
  `client-report --coverage-trend` (MD+HTML). Offline;
  order/authenticity not verified, absent is not fixed.
- `telemetry-bola` (CLI 203, 2026-12-29) passively joins
  access/auth/ownership records; violation labels are
  not evidence packs.
- `fp-triage` (CLI 204, 2026-12-30) triages
  Autorize-style flags; only private-marker proof
  confirms a leak.
- `norm-audit` (CLI 205, 2026-12-31) audits the
  normalisation rules themselves so private paths are
  never stripped before diffing; similarity never
  confirms, and `client-report --norm-audit` renders
  the accounting (MD+HTML). Offline; records and rules
  operator-supplied, authenticity not verified.
- `mutation-audit` (CLI 206, 2027-01-01) confirms
  mutation round-2 attempts only on marker receipt or
  verified state effect; HEAD/OPTIONS spec behaviour
  is never a finding, and `client-report
  --mutation-audit` renders the accounting (MD+HTML).
  Offline; records operator-supplied, authenticity
  not verified.
