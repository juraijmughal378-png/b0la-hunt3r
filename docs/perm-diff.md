# Permutation coverage diff (`perm-diff`, CLI 201)

Added 2026-12-27 (Week 4, Oracle). Offline accounting:
no traffic is sent and no finding is created. Menu [11]
routes to perm-diff.

## Why

`permplan` (CLI 199) enumerates the role-pair
permutation surface and `perm-coverage` (CLI 200)
accounts one executed snapshot. Neither compared two
snapshots over time, so a client/CI team could not gate
on the recorded tested surface shrinking: coverage
dropping, a previously executed row becoming untested, a
new `confirmed` row, unknown executions growing, or plan
drift silently shrinking the denominator. `perm-diff`
is that baseline-vs-current regression gate — the retest
artefact that gives a client a reason to keep the
baseline and re-run.

## Usage

```text
b0la-hunt3r perm-coverage --json plan.json executed-baseline.json > coverage-baseline.json
b0la-hunt3r perm-coverage --json plan.json executed-current.json  > coverage-current.json
b0la-hunt3r perm-diff coverage-baseline.json coverage-current.json
b0la-hunt3r perm-diff --fail-on-regression coverage-baseline.json coverage-current.json
b0la-hunt3r perm-diff --json coverage-baseline.json coverage-current.json > perm-diff.json
```

Bundled sample: `examples/perm-diff-baseline.json`
(36 planned, 4 executed, 1 confirmed) +
`examples/perm-diff-current.json` (36 planned,
6 executed, still 1 confirmed — a *different* row).
The diff reports `regressions: 1` with confirmed delta
0: transitions are never netted.

```text
b0la-hunt3r perm-diff examples/perm-diff-baseline.json examples/perm-diff-current.json
```

## Gates and exit codes

Without a gate flag the diff is informational (exit 0).
A tripped gate exits 1; usage and input errors exit 2,
so CI can tell a regression from a broken pipeline.

| Flag | Trips exit 1 when |
|---|---|
| `--fail-on-regression` | any regression row, coverage percent drop, untested/unknown/untestable growth, complete coverage lost, or an empty current plan |
| `--fail-on-new-untested` | rows added untested, or executed rows becoming untested |
| `--fail-on-new-confirmed` | a row is confirmed now that was not confirmed in baseline |
| `--min-coverage <pct>` | current coverage is below the floor |
| `--max-change-percent <pct>` | changed rows exceed this share of the larger plan (mass mutation = snapshot corruption or policy reset signal) |
| `--json` | machine-readable diff (`schema_version: 1`, gate verdict included) |
| `--emit-worklist` | authz-matrix plan skeleton (JSON) for added-untested + coverage-lost rows only; gate exit code still applies |

`client-report --coverage-diff <perm-diff.json>` renders
the coverage-change section (Markdown and HTML) from
`perm-diff --json` output, with the same honesty labels;
a hand-edited diff whose headline counts disagree with
its change list is refused.

## What it reports

- Headline counts first, percent second: planned,
  executed, coverage, per-state deltas, unknown and
  untestable movement, complete-flag change.
- Row changes in priority order, sectioned:
  regressions, plan drift, removed rows, added rows,
  ambiguous, improvements, neutral — every section
  present even when empty.
- Breakdown deltas by class, relation and tier, so a
  P1/delete coverage drop cannot hide behind P4/read
  gains in the total.
- Row identity is the
  `method`/`path`/`owner`/`accessed_as` tuple. Same
  tuple with changed class, relation, expectation,
  privilege, restore requirement, object refs or row ID
  is **plan drift**: incomparable, never scored as
  improvement or regression. Renamed identities or path
  templates show as removed + added, never fuzzy-matched.

Transition scoring refuses the dangerous readings by
construction: anything → `confirmed` is a regression
even when coverage rose; `confirmed` → `untested` is a
regression (finding merely unretested), never a fix;
`confirmed` → `candidate`/`demoted`/`inconclusive` is a
regression (the finding left the confirmed count
without a clean retest), never resolved; a removed confirmed row is a
regression, because the finding left the denominator.

## Honesty rules

- Both coverage records are operator-supplied. This
  diff accounts change in the *recorded* tested surface;
  it does not verify the underlying traffic happened.
  Authenticity is not verified here — evidence packs
  carry the proof. A diff of two unverified records is
  not more verified than either.
- Plan coverage is not app coverage: operations outside
  the spec and untestable-by-swap operations are outside
  both denominators.
- A row leaving the plan is not evidence the endpoint
  was removed or fixed. A row moving from `confirmed`
  to `not_confirmed` is a change in the recorded
  verdict, not proof of remediation — a finding closes
  only after retest passes twice under clean controls.
- Rising coverage means more of the planned surface was
  exercised; it does not mean the application is safer,
  and "no regression" is not a clean bill of health.
  `--fail-on-regression` proves the recorded surface did
  not shrink against an operator-supplied baseline —
  nothing more.
- Both inputs are strictly parsed and
  arithmetic-validated before diffing: unknown or
  credential fields, duplicate/case-variant keys,
  null/missing members, a forged honesty notice, summary
  counts that disagree with the rows, a faked coverage
  percent or complete flag, non-canonical
  class/relation/tier/expectation spellings, and
  state/verdict/expectation contradictions are all
  refused (exit 2). Errors name counts and indexes,
  never values. Free-text fields from the reports
  (notes, detail, operation IDs) are never echoed;
  echoed labels are scrubbed of query strings,
  secret-shaped values and terminal controls in both
  text and JSON output.

Pin the baseline snapshot in version control or a
sealed artefact store: the diff cannot authenticate
either side, so a forged clean baseline defeats every
gate. State laundering across many snapshots
(confirmed → demoted → candidate over successive runs)
is likewise only visible against a pinned baseline —
each single step now trips the regression gate, but
the baseline itself must be trusted storage.

Performance (measured 2026-12-27, this machine):
`BenchmarkCompare` over 2,000-row snapshots (validation of
both included) runs at about 16 ms/op — fast enough to
gate every CI build.
