# Week 6 Autorize benchmark — readiness checklist

Written 2026-12-22, ahead of Week 6 (6–12 Jan 2027 in
`PLAN.md`). This is a readiness audit, not a result:
**real Burp + Autorize has not been run, no live
benchmark number exists, and nothing below invents
one.** The frozen rules live in
[`autorize-benchmark-protocol.md`](autorize-benchmark-protocol.md)
(unit of analysis §1, ground truth §2, strata §2,
TP/FP/FN §4, baseline labelling §5, procedure §6,
timing §7, table skeleton §8, threats §9). This page
only answers: what is built, what is still missing,
and the exact operator sequence when the run happens.

Status words: **READY** = built and usable as-is;
**PARTIAL** = built but needs operator input/freezing;
**BLOCKED** = cannot proceed on this VM today;
**NOT DONE** = not built / not decided.

## 1. Sealed manifest — PARTIAL (tooling READY, real manifest NOT DONE)

- [x] READY: `go/internal/benchmanifest/` — sealed
  case manifest (`Manifest`/`Case`), `Validate()`,
  `SealHash()` (deterministic sha256 over the
  ground-truth-bearing content; any post-seal label
  edit changes it), `Coverage()`, `ScoreExternal()` /
  `ScoreAll()`, `ParseVerdicts()`, `NormaliseLabel()`.
- [x] READY: CLI `bench-manifest <manifest.json>
  [arm=verdicts.json ...]` (`go/cmd/b0la-hunt3r/bench_manifest_cmd.go`).
  Prints coverage + seal hash; exit 3 with a problem
  list when not ready to seal, exit 2 on unreadable/
  unparseable input, exit 0 when valid (and scores any
  `arm=verdicts.json` arms given).
- [x] READY: `Validate()` refuses the benchmark-
  ruining shapes — empty `version`, empty/non-sha256
  `protocol_hash`, empty/non-RFC3339 `sealed_at`,
  unlabelled cases (`vulnerable` missing), duplicate
  case IDs (incl. case/whitespace-only differences),
  duplicate units of analysis (lab/method/endpoint/
  object/owner/attacker/access), owner == attacker,
  unknown `access_type` (must be
  `read|write|delete|list-leak|function-level`),
  one-sided ground truth, and — for manifests with
  ≥10 cases not versioned `corpus-skeleton*` — any of
  the five access strata left empty.
- [ ] NOT DONE: the real Week 6 manifest. The only
  manifest in the repo is
  `examples/bench-manifest-sample.json` (11 labelled
  sample cases; its own `lab_versions`/`tool_versions`
  say "sample only - freeze real … before sealing",
  and its `protocol_hash` does not match the current
  `docs/autorize-benchmark-protocol.md` — recompute
  `sha256sum docs/autorize-benchmark-protocol.md` at
  seal time, never copy the sample value).
- [ ] NOT DONE: `verdictbench.ManifestSkeleton()`
  (`go/internal/verdictbench/manifest.go`) is only an
  offline-corpus skeleton — placeholder zero
  `protocol_hash`, `sealed_at` 1970, `/lab/<id>`
  endpoints. It must never be presented as the live
  manifest; a live manifest replaces every placeholder
  with frozen lab cases before sealing.
- [ ] Operator, at seal time: freeze lab images/
  versions, seed script, identities, B0LA-HUNT3R
  commit, Burp/Autorize version (or baseline code,
  protocol §5), request corpus, thresholds and the
  protocol; record hashes in the manifest fields
  (`version`, `protocol`, `protocol_hash`,
  `lab_versions`, `tool_versions`, `sealed_at`), run
  `bench-manifest`, and record the printed seal hash
  **before either tool runs**. Solo operator: the
  seal substitutes for blinding (protocol §2).

## 2. Ground truth — PARTIAL (derivation READY, authoring NOT DONE)

- [x] READY: single-source derivation so truth cannot
  drift from the seal —
  `autorizeimport.GroundTruthFromManifest()`
  (`go/internal/autorizeimport/groundtruth.go`)
  refuses an invalid manifest and unlabelled cases
  (never defaults to "safe"); class = manifest access
  type. `MarshalGroundTruth()` / `SealGroundTruth()`
  give deterministic bytes + digest to record pre-run.
- [x] READY: CLI paths in `autorize-import` (see §4):
  `--truth-from-manifest <manifest.json>` scores
  against manifest-derived labels and prints the
  derived seal; `--truth-from-manifest <manifest.json>
  --emit-truth` writes the canonical ground-truth JSON
  to stdout (seal to stderr) for redirecting to a file.
- [x] READY: hand-authored alternative still parsed
  strictly — `ParseGroundTruth` shape is
  `{"case_id", "vulnerable", "class"}`; unknown or
  credential-bearing fields refuse the file
  (`examples/autorize-ground-truth-sample.json`).
  Prefer manifest-derived truth; if a hand file is
  used, which labels a score was judged against must
  never be ambiguous (`--truth` and
  `--truth-from-manifest` are mutually exclusive).
- [ ] NOT DONE: authoring the real labels from
  *intended policy* (protocol §2): crAPI/Juice design
  docs + spec (`labs/specs/crapi-openapi-spec.json`,
  `labs/specs/juice-shop-spec.yml`), seed ownership,
  source inspection where policy is ambiguous; each
  case gets expected class, justification and the
  private proof token. Cases whose policy cannot be
  justified independently are `excluded`, never
  resolved from tool output. Strata A–E (exploitable
  private / enforced private / public-by-design /
  function-level / artefact-excluded) are reported
  separately, never pooled into one headline.
- [ ] Candidates exist, labels do not: live delete
  shapes from 2026-12-21 (Juice feedback + basket-item
  DELETE confirmed cross-user; card DELETE and crAPI
  video DELETE defended —
  `labs/verification/live-proof-2026-12-21.md`) and the
  protocol §3 endpoint candidates are inputs to
  authoring, not sealed truth. `labs/calibration/`
  scores must not be reused as ground truth
  (protocol §0).

## 3. Corpus — PARTIAL (offline READY, live corpus NOT DONE)

- [x] READY (offline only): `go/internal/verdictbench/`
  — `Corpus()` is 30 synthetic + recorded-shape cases
  (10 ground-truth vulnerable, 20 not reportable BOLA
  per `docs/benchmarks.md`), judged by both the
  **Autorize-equivalent similarity baseline
  (reimplementation — not Autorize, not Burp)** and the
  deterministic oracle. CLI: `similarity-bench
  [--iterations N]`. Adversarially weighted
  (public/reflected/cache shapes over-represented):
  corpus precision is not field precision, and no
  number from it is a live crAPI/Juice or Autorize
  result. Use the exact baseline label from protocol
  §5 in every table; never write "vs Autorize" for it.
- [x] READY (inputs): lab recordings exist locally —
  `labs/recordings/crapi-alice.har.json`,
  `crapi-bob.har.json`, `juice-alice.har.json`,
  `juice-bob.har.json`, `juice-admin.har.json` (plus
  access-matrix/coverage summaries). Recordings are
  gitignored/local; a fresh clone needs a provisioned
  lab (`labs/README.md`).
- [ ] NOT DONE: the frozen live request corpus for
  mode 1 (same-corpus) and the browsing plan for
  mode 2 (native workflow) — protocol §4/§6. Both
  directions (alice→bob, bob→alice) are separate
  cases; unauthenticated is a third, separately
  reported attacker stratum. Canary feasibility per
  endpoint must be pre-registered (planted-canary
  proof vs mapped-private-data proof are never mixed
  in one column; a marker in a public community post
  proves nothing private).

## 4. Scoring (`autorize-import`) — READY

- [x] READY: `go/internal/autorizeimport/` —
  `Parse` (CSV/JSON Autorize-style exports),
  `ScoreVerdicts()` (`score.go`), ground-truth
  derivation (`groundtruth.go`). CLI
  (`go/cmd/b0la-hunt3r/autorize_import_cmd.go`):
  `autorize-import [--json|--csv]
  [--truth <ground-truth.json>|--truth-from-manifest <manifest.json>]
  [--truth-seal <sha256>] [--manifest-seal <sha256>]
  <verdicts.csv|verdicts.json>`, plus the `--emit-truth`
  form in §2. Sample pair:
  `examples/autorize-verdicts-sample.csv` +
  `examples/autorize-ground-truth-sample.json`;
  bench-manifest arm sample:
  `examples/bench-verdicts-sample.json`.
- [x] READY: verdict vocabulary is closed —
  `Bypassed!` → positive, `Is enforced!` (incl.
  `Not bypassed` spelling) → negative,
  `Is enforced??` → indeterminate, its own bucket,
  never merged. Unknown/plausible-sounding labels,
  duplicates (even agreeing), case-ID ambiguity and
  credential-bearing columns refuse the whole file —
  including unicode-disguised spellings (zero-width,
  bidi, combining marks, full-width), fixed 2026-12-23
  after an adversarial review found them importing
  cleanly; manifest case IDs are now validated against
  the scorer's charset at seal time, so a sealed
  manifest can always be scored.
  Autorize rows are keyed by request, not case: the
  operator must add `case_id` per sealed manifest
  case; rows without one are refused, never guessed
  from a URL. Strip session material before import.
- [x] READY: honest accounting in `ScoreVerdicts` —
  indeterminate is neither correct nor FP/TN/FN
  (split by ground truth, uncertain rate reported);
  missing verdict = never judged, not "enforced";
  extra verdict = listed, counted, excluded from
  confusion counts; per-class breakdown; `Recall`
  over all vulnerable cases and `DecidedRecall` over
  decided verdicts both reported. Note the deliberate
  difference from `benchmanifest.ScoreExternal`,
  which folds uncertain/missing vulnerable cases into
  FN; they reconcile as
  `ScoreExternal.FN == FN + UncertainVulnerable +
  MissingVulnerable` (pinned by
  `go/internal/autorizeimport/reconcile_test.go`).
  Pick one scorer per published table and say which.
- [x] READY (tooling, 2026-12-23): every score now
  carries the protocol-§4 uncertain sensitivity rows
  (`triage_flag` primary, `excluded`, `as_negative`;
  Markdown + `uncertain_sensitivity` JSON), Windows-
  1252 CSV exports import (JSON/sealed truth stay
  strict UTF-8), and `--truth-seal`/`--manifest-seal`
  verify the recorded pre-run seal before scoring
  (mismatch: exit 2, no score). Operator still
  pre-registers `triage_flag` as the headline
  treatment — do not choose after seeing numbers.

## 5. Calibration corpora — READY as gates, NOT benchmark evidence

These calibrate verdict components offline. Passing
them is a pre-run gate; none of them is a Week 6
result, and none has a CLI subcommand — the gate is
the package test suite.

- [x] READY: `go/internal/soft200corpus/` — labelled
  calibration corpus for `soft200.JudgeEnforcement`
  (80 synthetic owner/cross/canary cases across 11
  rule families; expected verdict + exact rule +
  soft-200 flag + rationale per case). `Score()`
  reports the 3×3 confusion matrix, per-family scores
  and named mismatches. Batch patterns are excluded
  by design (`soft200.JudgeBatch` is calibrated
  separately). Single-pair manual check:
  `soft200-judge [--json] <responses.json>`
  (`examples/soft200-responses-sample.json`).
- [x] READY: `go/internal/differcorpus/` — labelled
  calibration corpus for `differ` content-type
  normalisation profiles (JSON/HTML/XML/Form/Text;
  86 synthetic pairs, plus a 42-pair held-out set added
  2026-12-24: dynamic-only pairs must compare equal,
  private-difference pairs must compare different). `Score()`/`Corpus()` report the two
  failure directions separately (false-equal is the
  dangerous miss; false-different is FP noise),
  overall and per profile. Calibration/triage
  evidence only: profile equality is not proof-grade
  and no pair feeds a proof path.
- [x] READY: `go/internal/calibrate/` + CLI
  `calibrate <truth.json> <signals.json>`
  (`examples/calibrate-truth.json`,
  `examples/calibrate-signals.json`) for signals
  calibration — development-lab signal calibration,
  explicitly not field precision and not benchmark
  ground truth (protocol §0).
- [ ] Operator gate before sealing: run the relevant
  suites and record the real result (see §7 step 2).
  Any mismatch is fixed or disclosed before the run,
  never tuned against benchmark outcomes afterwards
  (post-result tuning invalidates the run, protocol §5).

## 6. What blocks the real run today

1. **BLOCKED — Burp/Autorize not on this VM.** No
   Burp Suite installation was found on the VM
   (checked 2026-12-22: no `burp`/`burpsuite` on PATH,
   nothing under `/usr/bin` or `/opt`; Java alone is
   present, which is not Burp). Autorize is a Burp
   extension (`docs/autorize-study.md`), so the real
   head-to-head cannot run here until the operator
   installs Burp + Autorize (BApp Store) or provides
   another machine. The only alternative is the
   protocol §5 reimplementation baseline, labelled
   exactly as such — a different, weaker claim.
2. **BLOCKED — stale binary / toolchain.** The
   local `go/b0la-hunt3r` binary predates the
   benchmark CLIs (built 2026-12-16; it has
   `similarity-bench` but not `bench-manifest`,
   `autorize-import` or `soft200-judge` — verified
   2026-12-22, they exit 2 as unrecognised), and no Go
   toolchain was on PATH in the checking shell.
   Source dispatch has all three
   (`go/cmd/b0la-hunt3r/main.go`; 201 named
   subcommands in total since `perm-diff`
   (CLI 201, added 2026-12-27; `perm-coverage` was
   CLI 200), pinned by
   `TestUsageListsEveryCommand`); the operator must
   rebuild from the frozen commit before any run:
   `cd go && go build -o /tmp/b0la-hunt3r ./cmd/b0la-hunt3r`.
   Never quote numbers from the stale binary (its
   `similarity-bench` corpus is also older than the
   documented 30-case corpus).
3. **NOT DONE — real manifest + ground truth + frozen
   corpus** (§1–§3). Until these are sealed, any run
   is a rehearsal, not the benchmark.
4. **PARTIAL — labs.** crAPI (127.0.0.1:8888) and
   Juice Shop (127.0.0.1:3000) run locally per
   `labs/README.md` / `labs/docker-compose.yml`
   (loopback only — keep it that way), with identity
   files under `labs/identities*.yaml`. Still needed
   for Week 6: frozen image versions, a repeatable
   reset/reseed between tools and between write cases,
   and fresh canaries per run (protocol §6). Known
   lab caveat: crAPI order-by-id read stalls on an
   external call here — a timeout scores
   `inconclusive`, never FN-by-silence.
5. **NOT DONE — operator decisions:** Burp edition/
   licence cost line (protocol §7), same-corpus vs
   native mode order, 3× mode-1 repeats per lab,
   triage timing method, and where raw artefacts
   (exports, evidence packs, per-case appendix) are
   stored. None of these can be decided by tooling.

## 7. Operator runbook (exact sequence, no results implied)

Preparation (before any tool runs):

1. Freeze and record: lab versions/images, seed
   script, identities (alice, bob, + unauthenticated
   stratum), B0LA-HUNT3R commit, Burp/Autorize version
   (or baseline code), request corpus, similarity
   thresholds, protocol hash. Rebuild the binary from
   the frozen commit (§6.2) and verify
   `bench-manifest`, `autorize-import`,
   `soft200-judge`, `similarity-bench` dispatch.
2. Calibration gate: `cd go && go test
   ./internal/benchmanifest/ ./internal/autorizeimport/
   ./internal/verdictbench/ ./internal/soft200corpus/
   ./internal/differcorpus/ ./internal/calibrate/`
   and record the observed result. Stop on failure.
3. Author ground truth from intended policy (§2),
   write the real manifest (§1), then:
   `b0la-hunt3r bench-manifest <manifest.json>` —
   fix every problem until exit 0, record the seal
   hash and timestamp. Derive truth:
   `b0la-hunt3r autorize-import
   --truth-from-manifest <manifest.json> --emit-truth
   > ground-truth.json` (record the seal printed to
   stderr). Nothing runs against the labs before this
   step completes.

Run (per lab, counterbalanced tool order; reset/reseed
between tools and between write cases; fresh canary
per run; localhost allowlist only; owned test
accounts only; canary objects only as write targets):

4. Mode 1 (same corpus): both tools get the identical
   owner-request corpus. Autorize: configure the
   low-privilege session (and unauthenticated check),
   replay the corpus through Burp, export verdicts.
   B0LA-HUNT3R: `replay --identities <f> --owner
   <label> --as <label> [--allow <hosts>]
   [--allow-writes] [--out-dir <dir>]
   <owner-export.json>...` on the same exports.
5. Mode 2 (native workflow): Autorize while browsing
   as the owner; B0LA-HUNT3R as designed —
   `plant-canary --identities <f> --owner <label>
   --allow-writes --create-url <url> --create-body
   <json {{marker}}> --read-url <url {{id}}>
   --marker-file <path>`, `verify-write` (exit 0 not
   confirmed / 1 reportable / 2 refusal / 3
   candidate-or-inconclusive; delete cases re-planted
   before the confirmation run), `authz-matrix
   --identities <f> --owner <label> --as <label>
   --allow-writes --marker-file <path> --plan
   <plan.json> [--json-out <file>]` (sequential per
   object; `--workers` only across separate canaries).
   Extra cases only one tool can attempt are labelled
   as such; coverage FN vs detection FN reported
   separately (protocol §4).
6. Repeat mode 1 three times per lab (fresh seed each
   time) for repeatability; record per protocol §7:
   setup time, corpus time, run wall-clock, requests/
   bytes, time to first confirmed finding, triage
   burden, total operator time, licence/compute cost.
7. Human triage, timed, **before unsealing**: review
   each similarity flag/indeterminate and each
   B0LA-HUNT3R evidence pack as a practitioner would;
   record minutes and final call per flag.

Scoring and reporting (after triage):

8. Add `case_id` to the Autorize export (strip all
   session material), then score both arms against
   the sealed truth, e.g.
   `b0la-hunt3r autorize-import
   --truth-from-manifest <manifest.json>
   <autorize-verdicts.csv>` and/or
   `b0la-hunt3r bench-manifest <manifest.json>
   autorize=<verdicts.json> b0la=<verdicts.json>`.
   Verify the manifest seal hash still matches the
   pre-run record before trusting any score.
9. Fill the protocol §8 table per lab × mode (small N:
   Wilson 95% CI for precision/recall — computed by
   the scoring code since 2026-12-25
   (`benchmanifest` Score and `verdictbench` metrics
   carry `precision_wilson_95`/`recall_wilson_95`,
   undefined on an empty denominator rather than
   invented), no significance claim), per-stratum
   rows, timing/cost table,
   per-case appendix (case, stratum, expected, each
   tool's verdict, proof token seen y/n, requests,
   seconds) and the failure-mode list that feeds
   Week 6 fixes.
10. Claim only in the protocol §8 form — "on
    crAPI/Juice Shop known-answer cases, mode X, tool
    Y confirmed N/M exploitable cases with F false
    positives and T operator minutes" — with the §9
    threats to validity stated (known-answer labs,
    developer-authored GT mitigated only by sealing,
    calibration labels excluded, single operator/VM,
    localhost latency). If the baseline was used
    instead of real Autorize, every table and claim
    carries the §5 reimplementation label.

## Bottom line

Scoring, sealing, import and calibration tooling are
READY; the offline corpus is READY as an offline
corpus. The real Week 6 run is blocked on Burp/
Autorize availability and a rebuilt binary, and not
yet possible as a benchmark until the real manifest,
ground truth and live corpus are authored and sealed.
Until then the honest statement remains: preparation
complete, benchmark not run, no result claimed.

## Update 2026-12-25 — scoring CIs, still not run

Wilson 95% confidence intervals for precision/recall
now come out of the scoring paths themselves (above),
so the §8 table no longer needs hand computation.
That changes nothing about readiness: real Autorize
(Burp not on this VM), real DVGA, the sealed real
manifest/ground truth and a first client all remain
open. No benchmark result is claimed.
