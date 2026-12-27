# Permutation coverage (`perm-coverage`, CLI 200)

Added 2026-12-26 (Week 4, Oracle). Offline accounting:
no traffic is sent.

## Why

Replay tools in the Autorize family only test the
traffic the operator happened to generate; the untested
remainder is invisible, so "authorization was tested"
is an unverifiable claim (Praetorian's Hadrian write-up
makes exactly this point: browse 30 of 50 endpoints and
20 are silently untested). `permplan` (CLI 199)
enumerates the full role-pair permutation surface from
a spec. `perm-coverage` closes the loop: it diffs that
plan against the executed-results record and states
the untested surface explicitly.

## Usage

```text
b0la-hunt3r permplan --json request.json > plan.json
b0la-hunt3r perm-coverage [--json] [--require-complete] plan.json executed.json
```

The executed record is a JSON array (or
`{"results": [...]}`) of records matched to plan rows
by `row_id`, or by the
`method`/`path`/`owner`/`accessed_as` tuple:

```json
[{"method": "GET", "path": "/api/notes/{noteId}",
  "owner": "alice", "accessed_as": "bob",
  "verdict": "CONFIRMED", "class": "object_read",
  "rule": "canary_marker_match", "reportable": true,
  "cleanup_verified": true}]
```

Bundled sample: `examples/perm-coverage-plan.json`
(36 planned rows) + `examples/perm-coverage-executed.json`
(4 executed — deliberately partial, so 32 untested rows
are listed in priority order).

## What it reports

- Planned vs executed rows and coverage percent, with
  breakdowns by class (read/write/delete), relation
  (equal/lower/higher privilege) and tier (P1–P4).
- Per-row state: `untested`, `confirmed`, `candidate`
  (confirmed once, not reportable), `not_confirmed`,
  `inconclusive`, `demoted`, `conflicting`.
- Untested rows in execution-priority order — the work
  list for the next run.
- Unknown executions: records matching no planned row
  (unknown `row_id`, tuple mismatch, unrecognised
  verdict), stated with reasons.
- Untestable-by-swap operations carried through from
  the plan, outside the coverage denominator.

`--require-complete` exits 1 when any planned row is
untested or conflicting, or any executed record is
unknown — a CI gate for "the whole permutation surface
was actually exercised". Input errors exit 2.

`--emit-untested` prints an authz-matrix plan skeleton
for the untested rows (priority order): each check
carries method, `https://TARGET<path-template>`,
owner/accessed-as and a todo. It is **not runnable
as-is** — replace TARGET with the authorised host,
substitute a real owned object ID, and supply
`read_url`/restore/marker file per check.

`client-report --coverage <perm-coverage.json>`
renders the tested-vs-untested section (Markdown and
HTML) from `perm-coverage --json` output, with the
same honesty labels; invalid coverage arithmetic is
refused. Menu [10] routes to perm-coverage.

## Honesty rules

- The executed-results record is operator-supplied.
  This report accounts it; it does **not** verify the
  traffic really happened. Authenticity is not verified
  here — evidence packs carry the proof.
- Plan coverage is not app coverage: untestable
  operations and anything outside the spec are not
  covered by a 100% figure.
- A `CONFIRMED` + `reportable` record beside a known
  non-confirming oracle rule (`shared_baseline`,
  binding mismatches, `systematic_refusal`, …) is
  demoted, never counted as a finding — the same shared
  rule set every other surface uses. Disguised verdict
  spellings are normalised before judging.
- Conflicting verdicts for one row are reported as
  conflicting; neither verdict is counted.
- A hand-edited plan whose summary disagrees with its
  rows (or with duplicate row IDs/tuples) is refused —
  shrinking the denominator must not inflate coverage.
- Credential fields in either input are rejected, not
  carried; errors never echo values.

## Snapshots feed `perm-diff`

`perm-coverage --json` output is the input to
[`perm-diff`](perm-diff.md) (CLI 201): keep a baseline
snapshot per release or agreed audit scope, diff the
current snapshot against it, and gate CI on regression
(coverage drop, executed row becoming untested, new
confirmed row, denominator shrink). The JSON shape is
therefore a consumed interface — hand-edited arithmetic
is refused by the diff's validator, and schema changes
need versioning.
