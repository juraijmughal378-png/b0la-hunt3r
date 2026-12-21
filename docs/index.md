# Documentation index

Start with the [README](../README.md) for the overview
and quickstart, then:

## Using the tool

- [Architecture](architecture.md) — command groups,
  data flow from recordings to signals to reports, and
  the proof core (canary, replay, oracle, evidence).
- [CLI catalogue](cli-catalogue.md) — every subcommand's
  usage line, generated from the binary.
- [Tutorial](tutorial.md) — offline walkthrough on the
  bundled sample (§§1–14), then the worked
  verification-first proof walkthrough on the local labs
  (§§15–24: plant-canary, replay private-value + canary,
  verify-write, authz-matrix incl. function checks,
  verify-action, similarity-bench, client-report,
  gql-paths, bench-manifest, gql-live, autorize-import, delete-live), with
  expected verdicts from the 2026-12-16 live proof and an
  honest-limits section.
- [Security](security.md) — threat model for the tool
  itself: recording handling, header redaction, scope
  guard, dependency note.
- [Usage guide — signals, reports, safety-policy,
  proof-contract](usage-signals-reports.md) — the
  offline report workflow.
- [Write/delete BOLA verification](write-verification.md) — plant-canary,
  verify-write, authz-matrix (incl. function checks) and
  verify-action (BFLA) operator guide.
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
- [Examples](../examples/README.md) — sanitised fixtures
  for trying the CLI on a fresh clone.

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
