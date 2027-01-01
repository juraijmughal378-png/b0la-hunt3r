# Documentation index

Start with the [README](../README.md) for the overview
and quickstart, then:

## Using the tool

- [Architecture](architecture.md) — command groups
  (pinned against the dispatch table by test), data
  flow from recordings to signals to reports, the
  proof core (canary, replay, oracle, evidence) and
  the client-deliverables/triage layer (CLI 191–196)
  and the `permplan` role-pair planner (CLI 199,
  planning only — a plan row is not a finding) with
  [perm-coverage](perm-coverage.md) execution-coverage
  accounting (CLI 200, untested rows explicit) and
  [perm-diff](perm-diff.md) baseline-vs-current coverage
  diff / regression gate (CLI 201, offline) and
  [perm-trend](perm-trend.md) multi-snapshot trend /
  flapping-row detection (CLI 202, offline) and
  [telemetry-bola](telemetry-bola.md) passive
  access+auth+ownership join (CLI 203, offline) and
  [fp-triage](fp-triage.md) false-positive triage
  (CLI 204, offline) and
  [norm-audit](norm-audit.md) normalisation audit
  (CLI 205, offline) and
  [mutation-audit](mutation-audit.md) mutation
  confirmation audit (CLI 206, offline).
- [CLI catalogue](cli-catalogue.md) — every subcommand's
  usage line, generated from the binary.
- [Tutorial](tutorial.md) — offline walkthrough on the
  bundled sample (§§1–14), then the worked
  verification-first proof walkthrough on the local labs
  (§§15–24: plant-canary, replay private-value + canary,
  verify-write, authz-matrix incl. function checks,
  verify-action, similarity-bench, client-report,
  gql-paths, bench-manifest, gql-live, autorize-import, delete-live;
  §25: taxonomy, negtest incl. `--workflow`, report-lint
  incl. `--sarif`, soft200-judge, verify-pack,
  profile-diff, calibration corpora; §28 evidence-index,
  §29 permplan, §30 perm-coverage, §31 perm-diff,
  §32 perm-trend, §33 telemetry-bola, §34 fp-triage,
  §35 norm-audit, §36 mutation-audit), with
  expected verdicts from the 2026-12-16 live proof and an
  honest-limits section.
- [Security](security.md) — threat model for the tool
  itself: recording handling and header redaction, scope
  guard and `--allow-writes` limits, per-command safety
  shapes (which proof paths are canary-bound and which
  are not), hash-only proof gaps, cleanup verification,
  the shared-content downgrade, offline deliverable
  handling, operator rules, dependency note.
- [Usage guide — signals, reports, safety-policy,
  proof-contract](usage-signals-reports.md) — the
  offline report workflow.
- [Client deliverables](client-deliverables.md) — from
  confirmed finding to CI gate: taxonomy labels
  (`taxonomy`), generated negative authorization tests
  plus GitHub Actions workflow (`negtest --workflow`),
  the report quality gate with SARIF export
  (`report-lint --sarif`), sealed evidence packs
  (`verify-pack` manifest), profile-diff triage
  (`profile-diff`, CLI 196), soft-200 enforcement
  judging (`soft200-judge`), and the labelled
  calibration corpora (`differcorpus`, `soft200corpus`).
- [Write/delete BOLA verification](write-verification.md) — plant-canary,
  verify-write, authz-matrix (incl. function checks) and
  verify-action (BFLA) operator guide.
- [Pitch](pitch.md) — one-page pitch with the claim
  boundary on its face: proven live vs controlled-lab
  vs not proven yet, and the scoped-pilot offer.
- [Demo script](demo-script.md) — five-minute local-lab
  proof-core demo, honestly labelled.
- [Benchmarks](benchmarks.md) — roll-up timing over the
  lab recordings, with reproduction commands and the
  machine-local caveat.
- [GraphQL live lab](graphql-live-lab.md) — controlled local
  GraphQL proof (direct/node/nested/delete, three modes),
  honestly labelled: engine judging, not a third-party result.
- [Autorize benchmark protocol](autorize-benchmark-protocol.md)
  — frozen Week 6 protocol + `bench-manifest` seal/score
  preparation (real Autorize not yet run).
- [Release checklist](release-checklist.md) — what stands
  between the current tree and v1.0 (proof core,
  benchmark, licensing decision), stated without claims.
- [Timing side-channel design](timing-side-channel.md) —
  why no timing module exists yet (recordings carry no
  timing fields) and the statistical rules a future one
  must meet; synthetic schema proposal alongside it.
- [Signals shared-parse design](signals-shared-parse-design.md)
  — design only (2026-12-24): per-`Collect` arena for
  shared URL/header/JSON body facts across the 153
  signals analyzers; cache key, secret retention,
  mutation safety, memory bounds, invalidation, rollout
  phases and benchmark plan. Nothing built.
- [Examples](../examples/README.md) — sanitised fixtures
  for trying the CLI on a fresh clone.
- [Client report](client-report.md) — how to read the
  client report, fix from it and close it.
- [ML ranking layer](ml-ranking.md) — the model ranks
  test order only; the deterministic oracle confirms.
- [Report accessibility](report-accessibility.md) —
  client-report HTML accessibility and i18n audit
  (2026-12-22).
- [GraphQL confirmation prep](graphql-confirmation-prep.md)
  — preparation only; no third-party GraphQL
  confirmation has been run or claimed.
- [DVGA operator runbook](dvga-operator-runbook.md) —
  the operator-gated real-DVGA run: twelve-item
  preflight checklist, anonymous-leg labelling table
  with worked examples, exit codes and the record
  required before any third-party GraphQL claim.
  Preparation only; real DVGA not yet run.
- [Benchmark readiness](benchmark-readiness.md) — Week 6
  Autorize benchmark readiness checklist; real Burp +
  Autorize has not been run.
- [Week 4 oracle audit](week4-oracle-audit.md) and
  [Week 5 false-positive audit](week5-fp-audit.md) —
  gap audits dated 2026-12-22, updated 2026-12-24
  (bound second runs, multi-leg replay, pack signing;
  held-out differ corpus).

## Labs and calibration

- [Lab targets](../labs/README.md) — the crAPI and
  Juice Shop lab setup.
- [Lab signal calibration](../labs/calibration/README.md)
  — truth files, observed signals, labelling rules and
  scorecards. Development-lab consistency only, not
  held-out performance.
- [Lab ownership-map findings](lab-ownership-findings.md)
  — what the ownership map contains on the lab
  recordings (2026-12-03).
- [Live-lab proof 2026-12-16](../labs/verification/live-proof-2026-12-16.md)
  — confirmed read BOLA (crAPI) and write BOLA (Juice
  Shop), defended read/delete, the shared-content canary
  downgrade, and the verify-action refusal without a lab
  admin.
- [Live-lab proof 2026-12-17](../labs/verification/live-proof-2026-12-17.md)
  — labs restored after a VM wipe, accounts
  re-provisioned, first live BFLA confirmation (Juice
  Shop user list as a regular user), write BOLA
  re-confirmed; delete still defended everywhere tried.
- [Live-lab proof 2026-12-21](../labs/verification/live-proof-2026-12-21.md)
  — third-party live delete CONFIRMED: Juice Shop
  feedback DELETE twice via verify-write, basket-item
  DELETE reportable via markerless mode; card and crAPI
  video defended.
- [Similarity-baseline benchmark 2026-12-16](../labs/verification/similarity-bench-2026-12-16.md)
  — offline oracle-vs-similarity calibration; live
  Autorize itself not run.

## Design and research

- [DESIGN.md](../DESIGN.md) — module contracts and the
  design record.
- [Autorize — study notes](autorize-study.md) — the
  incumbent access-control testing tool.
- [Strix — study notes](strix-study.md) — the
  general-purpose AI pentesting agent.
- [CHANGELOG.md](../CHANGELOG.md) — dated build history.
