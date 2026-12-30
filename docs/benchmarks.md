# Benchmarks

Offline timing of the unified signals roll-up
(`bench` subcommand) over recorded exports. File
loading is not timed; each iteration re-runs the full
roll-up over the same exchanges.

**Machine-local caveat:** these numbers were measured
on one development VM (Linux x86_64, 4 vCPUs,
2026-12-10) and will differ on other hardware, under
load, and between runs. The counts (iterations,
exchanges, signals, loud) are deterministic; the
milliseconds are not a performance claim or a
comparison against any other tool. Reproduce before
quoting.

## Results (2026-12-10, wave 3)

Largest available input then was the crAPI lab recording
pair (25 + 25 = 50 exchanges); the bundled example
exports were all ≤ 14 exchanges then. (Historical
inputs: the current saved crAPI pair is 18 + 18 = 36
exchanges and the largest bundled example list is now
26 exchanges — see the 2026-12-22 evening verification
at the end of this page. Dated rows below are snapshots
of their day, not current figures.)

| Input | Exchanges | Signals/iter | ms/iteration | ms/exchange |
|---|---:|---:|---:|---:|
| crAPI recordings + spec | 50 | 29 (5 loud) | 25.695 / 24.254 (two runs) | 0.514 / 0.485 |
| crAPI recordings, no spec | 50 | 29 (5 loud) | 21.891 | 0.438 |
| Juice Shop recordings | 10 | 3 (1 loud) | 1.529 | 0.153 |
| `examples/sample-export.json` | 9 | 1 (1 loud) | 0.779 | 0.087 |

100 iterations each. Note the signal count is the raw
roll-up count; `signals --json` deduplicates identical
(module, verdict, subject, loud) entries, which is why
the crAPI calibration snapshot holds 22 entries for the
same recordings. Signals are not findings.

## Profile + optimisation (2026-12-10, wave 4)

`go test ./internal/signals/ -bench CollectCrAPI
-cpuprofile` over the crAPI recordings: the top module
hotspot was jwtalg (~15% cumulative, its candidate-token
regex scanning every URL and body; `jsonx.Parse` was
~36% across all modules). The regex now skips sources
that cannot match it (under 12 bytes, or fewer than two
dots — exact, same tokens found). Bench command, crAPI
50 exchanges, 100 iterations, before/after interleaved
in one session: 0.418/0.401 → 0.371/0.375 ms/exchange;
with `--spec` 0.483 before, 0.457 after. Machine-local,
same caveat as above.

## Reproduce

Recordings are gitignored and stay local, so the lab
rows need a provisioned lab (see
[`../labs/README.md`](../labs/README.md)). The example
row runs on a fresh clone:

```bash
cd go && go build -o /tmp/b0la-hunt3r ./cmd/b0la-hunt3r && cd ..

/tmp/b0la-hunt3r bench --iterations 100 \
  --spec labs/specs/crapi-openapi-spec.json \
  labs/recordings/crapi-alice.har.json \
  labs/recordings/crapi-bob.har.json

/tmp/b0la-hunt3r bench --iterations 100 \
  labs/recordings/juice-alice.har.json \
  labs/recordings/juice-bob.har.json

/tmp/b0la-hunt3r bench --iterations 100 examples/sample-export.json
```

Per-module Go benchmarks (`go test -bench .` in
`go/internal/<module>`) cover the individual
inventories; this page covers the end-to-end roll-up
an operator actually waits for.

## Large-input stress (2026-12-10, wave 7)

The lab recordings are small (≤ 50 exchanges), so
large-recording behaviour is pinned synthetically:
`TestCollectLargeInputStress` builds 10,000
deterministic synthetic exchanges (two identities, 25
endpoint families, JSON bodies with IDs) and runs the
full signals roll-up. Observed on this VM:
**≈1.4–1.7 s total, ≈0.14–0.17 ms/exchange**, 10,051
signals, deterministic across runs. The test asserts
only a generous 30 s bound — it exists to catch
quadratic blowups (a per-exchange scan over all
previous exchanges), not to pin a performance figure;
the same machine-local caveat applies. Reproduce:

```bash
cd go
go test ./internal/signals/ -run TestCollectLargeInputStress -v
go test ./internal/signals/ -bench Collect10k -run '^$'
# BenchmarkCollect10k-4   3   ~1.94e9 ns/op (machine-local)
```

Update 2026-12-23: the roll-up now runs its 153
module scans on a bounded worker pool (order-preserving,
identical output, 4,802 signals on the current stress
fixture). Same-conditions A/B on this VM:
BenchmarkCollect10k ≈21.1 s/op sequential → ≈10.6 s/op
parallel (~2× wall; total CPU work unchanged, the
deeper cost is ~3 GB/op of allocations across the
module scans). The 30 s stress bound is unchanged.

Per-module benchmarks for the wave-7 modules
(1,000 exchanges, 100 iterations, machine-local):
`apikeyleak` ≈11.0 ms/op (after an exact literal-hint
prefilter; ≈24.8 ms/op before it), `deserial`
≈10.4 ms/op.

2026-12-12 update (eighteen inventories added, 79 CLI
commands): the same stress fixture now runs
**≈2.11 s total, ≈0.211 ms/exchange**, 10,051 signals —
the per-exchange cost grew with the module count, still
linear, no quadratic blowup. A second synthetic
10,000-exchange export (header-carrying exchanges,
login/operator/tunnel shapes) benches at ≈0.478
ms/exchange through `b0la-hunt3r bench --iterations 3`
(15 signals) on this VM; fixture shapes differ, so the
two figures are not directly comparable. Machine-local,
as always.

2026-12-13 update (thirteen inventories added, 92 CLI
commands): `b0la-hunt3r bench --iterations 20` over the
saved crAPI recordings (50 exchanges, 56 signals, 7
loud) runs **≈64.2 ms/iteration, ≈1.283 ms/exchange**;
over `examples/sample-export.json` (9 exchanges, 3
signals, 2 loud) **≈2.22 ms/iteration, ≈0.246
ms/exchange**. Fixtures differ from the synthetic stress
export above, so figures are not directly comparable;
counts deterministic, timing machine-local.

Scale check (2026-12-13, same machine): a synthetic
10,000-exchange export runs the full 74-inventory
roll-up at 1,325 ms per iteration, 0.133 ms per
exchange, 4 signals (0 loud) — linear, no blow-up
at 10k scale.

2026-12-14 update (39 inventories added, 131 CLI):
bench over saved crAPI recordings ≈1.416 ms/exchange
(56 signals, 7 loud); synthetic 10,000-exchange export
(repeated crAPI recordings) ≈1.046 ms/exchange through
the full roll-up — linear, no blow-up. Machine-local.

2026-12-14 continuation update (39 more inventories,
170 CLI): bench over saved crAPI recordings
≈1.37 ms/exchange (56 signals, 7 loud); synthetic
10,000-exchange export ≈1.156 ms/exchange through the
full roll-up — linear, no blow-up. Machine-local.

2026-12-15 proof-core micro-benchmarks (176 CLI):
`BenchmarkCanonicalHash` on a 4 KiB object body
≈64 µs/op; `BenchmarkJudgeWrite` ≈0.71 µs/op — the
oracle is never the bottleneck; network round-trips
and the 250 ms replay rate limiter are. Matrix checks
report per-check `duration_ms`; `--workers` parallelises
across separate canary objects. Machine-local.

2026-12-18 update (187 CLI): `BenchmarkCollect10k`
(1 iteration) measured ≈14.0 s on this VM; profiling
showed per-snippet regexp recompilation in the
file-picker guard's shadow check plus shadow scans in
three sibling guards. Caching the per-name patterns
and adding a name-presence early exit (semantics
unchanged; guard suites green) brought it to
**≈9.0 s, ≈0.90 ms/exchange**. Still linear; the
stress test's 30 s bound flaked once under parallel
full-suite load (47 s) and passed isolated
(28.4 s for two Collect runs) — the bound catches
quadratic blowups, it is not a performance promise.
Machine-local.

## Verdict benchmark: similarity baseline vs oracle (2026-12-16, corpus extended 2026-12-17)

`similarity-bench` (182nd CLI) runs both verdict styles
over the same built-in corpus — 30 synthetic +
recorded-shape cases (10 ground-truth vulnerable, 20 not
reportable BOLA), modelled on the 2026-12-16 live-proof
shapes with synthetic values. The 2026-12-17 extension
added a collection-endpoint private-value leak, a
shared-feed post (the crAPI community shape: marker in
the attacker's own feed baseline) and a defended
own-list case. The baseline is the
**Autorize-equivalent similarity baseline
(reimplementation — not Autorize, not Burp)**: status +
normalised-body token-Jaccard similarity, frozen
thresholds 0.85/0.50, frozen enforcement-detector
patterns (Week 6 protocol §5). **Live-lab Autorize
itself was not run (no Burp)**; these are not live
crAPI/Juice Shop or field numbers, and the corpus is
adversarially weighted (public/reflected/cache shapes
over-represented), so corpus precision is not field
precision.

| Tool | TP | FP | FN | TN | Indeterminate | Precision | Recall | F1 | Flags/TP |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Similarity baseline (primary: "Is enforced??" = triage flag) | 6 | 11 | 4 | 9 | 2 | 0.353 | 0.600 | 0.444 | 2.833 |
| Deterministic oracle (reportable only, confirmed twice) | 9 | 0 | 1 | 10 | 10 | 1.000 | 0.900 | 0.947 | 1.000 |

Reading the table: the similarity row's indeterminate
count overlaps its TP/FP counts (primary analysis
counts `Is enforced??` as a triage flag, so those
cases are already inside TP/FP and the row sums past
30); the oracle row's indeterminate cases are disjoint
and its row sums to the 30-case corpus.

Sensitivity: indeterminate excluded → similarity
P 0.333 / R 0.556; indeterminate as negative →
P 0.333 / R 0.500. Bypass threshold 0.75 and 0.95 give
identical primary metrics — the false positives are
identical public/reflected bodies at similarity 1.000,
which no threshold below 1.0 separates from a real
bypass; threshold tuning does not fix that shape.

Where each tool misses, honestly: the baseline
false-positives on identical public, reflected,
cache-leak and public-access bodies and misses leaks
in a 403 error body, a small private-value body and a
list/collection leak. The oracle misses one vulnerable case with
no usable proof token (none planted/extracted; a marker
returned base64-encoded now confirms, wave 14C) and stays indeterminate on 10
negative shapes (reflected, field-stripped, cache,
public-access, shared-baseline/feed, empty, redirect, 500)
rather than calling them findings or clean negatives.

Judging time only (200 iterations, this VM,
machine-local, noisy under concurrent load):
similarity ≈44–62 µs/case in quiet runs, oracle
≈3.5–13 µs/case. Both are negligible next to network
round-trips and the 250 ms replay rate limiter, which
this offline harness does not measure. Reproduce:

```bash
cd go && go build -o /tmp/b0la-hunt3r ./cmd/b0la-hunt3r && cd ..
/tmp/b0la-hunt3r similarity-bench
```

## GraphQL lab proof timing (2026-12-19)

`gql-live` (controlled local lab, loopback): full suite
— 3 read paths judged twice + delete mutation verified
twice with cleanup — observed ~5–7 ms total per mode on
this VM (machine-local). `BenchmarkRunProofsVulnerable`
≈4.7 ms/op in a quiet run (30 iterations). Timing proves the
engine is not the bottleneck; it is not a benchmark
against Autorize or any third-party product.

2026-12-20 extension (9 read paths incl. nodes/alias/
batch/fragment/literal + delete + second-identifier
update, each twice): CLI total 6–12 ms per mode;
`BenchmarkRunProofsVulnerable` ≈9.9 ms/op (20
iterations, same VM, labs also running). Still
machine-local engine timing, not a product benchmark.

After the 2026-12-20 reviewer hardening (validation +
selection-set filtering) and connection path:
`BenchmarkRunProofsVulnerable` ≈8.6 ms/op (30
iterations, same VM). CLI per-mode totals remain
single-digit ms per path.

2026-12-20 evening extension (14 read paths + delete +
update; 18-mode delete lab): timing not re-measured —
the session ran dozens of parallel reviewer waves, so
any number would be contention, not engine cost.
Re-measure on a quiet machine before quoting.

Signals roll-up re-measured 2026-12-20 on the fresh
crAPI recordings (36 exchanges, 36 signals, 7 loud):
`bench --iterations 30` ≈139 ms/iteration
(≈3.87 ms/exchange) on this 1.5-CPU VM;
`BenchmarkCollectCrAPI` ≈141.7 ms/op. CPU profile is
regexp-dominated spread across ~151 sequential module
`Analyze` calls — no single culprit module (top
cumulative ≈6%). Per-exchange cost is not comparable
with the richer-recording rows above (fixed module
cost over fewer exchanges). Parallelising `Collect`
module blocks into ordered slots is the candidate
speed wave (Week 5); not done today — deterministic
output order must be preserved and proven first.

After the second gqllab re-review hardening
(selection validation, mutation atomicity):
`BenchmarkRunProofsVulnerable` ≈7.9 ms/op (30
iterations). Validation cost is not measurable at
this scale.

Final 2026-12-20: `BenchmarkRunProofsVulnerable`
≈6.4 ms/op (30 iterations) after all five reviewer
passes.

## Delete + GraphQL verdict shapes (sample, not a result)

`examples/delete-graphql-verdicts-sample.json` shows
the matrix-row verdict shapes behind the numbers
above, as labelled fixture rows (controlled-lab and
defended shapes; not findings, not a benchmark run):
GraphQL `document` read `NOT_CONFIRMED` (partial-fix
shape, soft-200 `null` + FORBIDDEN, no finding class
beside `NOT_CONFIRMED`), `node(id:)` read `CONFIRMED`
reportable (`object_read`, reproduced), `deleteDocument`
`CONFIRMED` candidate only (`object_delete`, no
restore in plan, so no second clean run — never
counted as a finding until re-planted and reproduced),
second-identifier `updateDocument` `CONFIRMED`
reportable (`state_transition`), a defended REST
`DELETE` `NOT_CONFIRMED` (owner post-state identical),
and an unreadable-post-state delete `INCONCLUSIVE`
(its own bucket, neither finding nor clean negative).
The file is `authz-matrix --json-out` shaped, so it
also feeds `client-report --matrix` for rendering;
matrix rows are coverage, never added to a confirmed
count. See `docs/graphql-live-lab.md` for the live
controlled-lab runs these shapes mirror and
`docs/write-verification.md` for the delete contract.

## Signals speed profile (2026-12-21)

Profile of `BenchmarkCollect10k` (10,000 exchanges,
153 analyzers): linear, not quadratic — the constant
is regex batteries, GC/allocation, repeated URL
parsing/templating and per-call `strings.NewReplacer`
construction. Fixes: ASCII fast path in lookalike
folding, package-level whitespace-strip replacers
(~71 packages), trigger prefilters (usbguard,
serviceworker), cached anchored refs (secondpath).
Isolated result: 13.9s → 8.8–12.0s/op (bounded FoldPathSegment memo + bluetooth/broadcast trigger prefilters added same day). The 30s
stress bound remains load-sensitive under full-suite
parallelism; isolated reruns are the honest figure.
Speed work continues in Phase 2; no output changes
(reviewer-verified).

Markerless delete judge: `BenchmarkJudgeMarkerlessDelete`
≈8.6 µs/op (10,000 iterations, 2026-12-21) — token
counting over the owner view dominates; negligible
beside network round-trips.

## Micro-benchmark optimisations (2026-12-22)

Before/after medians measured 2026-12-22 on this
development VM (Linux x86_64, 1.5 shared CPUs; same
machine-local caveat as the top of this page — figures
will differ on other hardware, under load, and between
runs, and are not a performance claim or a comparison
against any other tool). Method: Go micro-benchmarks
(`go test -bench`) over synthetic inputs only — the
500 KB differ body and the soft200 identical body are
synthetic fixtures, and the reportlint/negtest batches
are generated inputs. These are offline engine timings,
not live-target, lab-proof, or field numbers; no
field performance is claimed. Reproduce before quoting.

| Benchmark (synthetic input) | Before (median) | After (median) |
|---|---:|---:|
| reportlint `Lint100` (shorthand — exact funcs are `BenchmarkLint100FindingsClean` / `BenchmarkLint100FindingsWithIssues`; which variant this row measured was not recorded, so reproduce both before quoting) | 24.77 ms | 1.96 ms |
| negtest `BenchmarkGenerate100` | 8.75 ms | 3.21 ms |
| differ `BenchmarkNormalizeBodyText500K`, ~500 KB synthetic text body | 1.388 s | 32.3 ms |
| differ `BenchmarkDiffText500K`, ~500 KB synthetic text body | 3.277 s | 69.4 ms |
| soft200 `BenchmarkJudgeIdenticalBodyNoCanary` (synthetic body) | 573 µs | 512 µs |

The differ figures show the large-synthetic-body path
is no longer second-scale on this VM; the soft200
change is small and within the range where run-to-run
noise on a shared-CPU VM matters, so treat it as
roughly unchanged rather than a proven gain.

## Evening verification (2026-12-22, wave 16D, docs only)

Every number on this page was re-checked against the
evening tree. What holds, and what is only a dated
snapshot:

- **Deterministic counts verified in code/fixtures:**
  similarity corpus 30 cases (10 vulnerable / 20 not,
  `internal/verdictbench/corpus.go`; the table above
  matches the pinned test — similarity TP6/FP11/FN4/TN9
  + 2 indeterminate, oracle TP9/FP0/FN1/TN10 + 10
  indeterminate, P/R/F1/flags-per-TP arithmetic
  re-derived); GraphQL lab 14 read paths (+ delete +
  update = 16 judged, `internal/gqllab` reads list);
  delete lab 18 modes (`stateverify.DeleteLabModes`);
  signals roll-up 153 `Analyze` calls in
  `internal/signals/signals.go`; saved recordings
  crAPI 18 + 18 = 36 exchanges, Juice Shop 5 + 5 = 10;
  `examples/sample-export.json` 9 exchanges; 179
  `examples/**/*.json` parse, largest example list 26
  exchanges; CLI catalogue 197 usage lines (196 named
  + `<target-url>`). All ms/exchange and ratio figures
  on this page re-derive from their inputs within
  rounding.
- **Dated snapshots, not current figures:** the
  2026-12-10/12/13/14/18/20/21 timing rows and the
  10,051-signal stress count describe their day's
  recordings, module set and machine load. The stress
  fixture's signal count has since moved (a single run
  of the 16:11 UTC `signals.test` binary logged 4,802
  signals over the 10,000 synthetic exchanges); its
  timing that run is discarded — the VM was under
  heavy parallel load (load average ≈15), far past the
  stress test's 30 s bound, so no evening timing is
  quoted here. Re-measure on a quiet machine with a
  fresh binary before quoting any current timing or
  stress count.
- **Drift fixed in this wave:** README's similarity
  bullet still quoted the original 27-case corpus
  (now 30, metrics above); the micro-benchmark table
  now names the exact benchmark functions (reportlint
  variant unrecorded, flagged in the table); the
  `BenchmarkCollectCrAPI` code comment said 50
  exchanges (current saved pair: 36). No code
  behaviour change, no new CLI. Benchmark-function
  count was still moving between evening lanes when
  checked (99 `func Benchmark…` at 16:53 UTC vs the
  98 in the wave-13D snapshot); the wave-21D final
  recount (2026-12-22 17:17 UTC) confirms 99
  benchmarks alongside 7,985 Go test functions and
  184 fuzz targets — parent recounts before push if
  any lane lands after that snapshot.

## Differ/jsonx allocation wins (2026-12-24)

Two same-day lanes cut allocations on the differ
normalise/diff path, behaviour unchanged (differ +
differcorpus suites green, held-out corpus included).
Method: `go test -bench -benchmem`, benchtime 200x, on
this development VM while parallel lanes were running —
allocation counts are deterministic and are the quoted
figure; ns/op swung widely under that load (identical
runs 1.2 ms → 5.0 ms in lane AI), so time is
directional only and no time claim is made. Same
machine-local caveat as the top of this page.

- **Lane AI (differ):** the per-field key classifiers
  (`isIDSnake` / `isSessionCredentialSnake` /
  `isSecretSnake`) each materialised an
  underscore-stripped copy of every underscored field
  name (`strings.ReplaceAll`) just to run suffix /
  equality checks. Allocation-free scanning helpers
  (`compactHasSuffix` / `compactEquals` /
  `compactEqualsAny`) replaced them; name lists and
  semantics identical.
- **Lane AM (jsonx):** `jsonx.Canonical` now renders
  directly (`writeCanonical` + `writeJSONString`,
  sorted keys, HTML escaping off, `encoding/json`
  string rules replicated exactly) instead of building
  a plain tree and reflect-encoding it. Byte-equality
  against the old path is pinned by
  `canonical_direct_20261224_test.go` (escapes, unicode,
  big numbers, duplicates, nils, invalid UTF-8).

Cumulative, before lane AI → after lane AM:

| Benchmark (synthetic input) | Allocs/op before | Allocs/op after | Bytes/op |
|---|---:|---:|---:|
| differ `BenchmarkNormalizeBody` | 8,629 | 7,726 (−10.5%) | ~290 KB → ~244 KB (−16%) |
| differ `BenchmarkDiff` | 17,257 | 15,453 (−10.5%) | ~578 KB → ~488 KB (−16%) |

Intermediate step (after lane AI alone):
`BenchmarkNormalizeBody` 8,428 allocs/op,
`BenchmarkDiff` 16,856 allocs/op (−2.3% each); lane AM
contributed the remaining −8.3%.

Honest limit: JSON parsing still dominates — in the
2000x `BenchmarkNormalizeBody` memprofile,
`json.Decoder.Token` was 57.3% of allocation objects
(`jsonx.parseValue` cumulative 67.9%). A bigger step
needs a hand-written strict parser with its own
adversarial review (duplicates, caps, trailing data,
number-literal preservation); deliberately not
attempted in these lanes. Reproduce on a quiet machine
before quoting any ns/op figure.

### Client-report + evidence allocation wins (2026-12-24, later)

Two more same-day lanes, same method and caveats as
above (`-benchmem`, parallel lanes running, allocation
counts quoted, ns/op noisy under load so no time claim
is made; behaviour unchanged, package suites green).

- **Lane AU (clientreport):** `scrub` called
  `canary.MaskCanaries` unconditionally on every short
  field, and its encoded-marker scan lower-cased the
  string plus seven signatures per call. A
  necessary-condition gate now skips the call only when
  a marker echo is impossible (under 59 chars and no
  `%` / `&` / `\` introducer and no case-folded
  "canary"); the skip is exact, not heuristic, and
  equivalence against the ungated chain is pinned by
  `scrub_mask_gate_20261224_test.go`. Benchtime 50x.
- **Lane BB (evidence):** `mdText` / `mdRemediation`
  built a fresh `strings.Replacer` (trie tables) on
  every rendered field; both Markdown replacers are
  now package-level vars, byte-identical output.
  Benchtime 200x, count=2.

| Benchmark (synthetic input) | Allocs/op before | Allocs/op after | Bytes/op |
|---|---:|---:|---:|
| clientreport `BenchmarkBuild100Packs` | 37,310 | 20,848 (−44.1%) | ~1.55 MB → ~1.28 MB (−17.4%) |
| clientreport `BenchmarkMarkdown100Findings` | 52,608 | 36,820 (−30.0%) | ~4.14 MB → ~3.88 MB (−6.3%) |
| clientreport `BenchmarkHTML100Findings` | 50,623 | 34,781 (−31.3%) | ~4.59 MB → ~4.33 MB (−5.6%) |
| clientreport `BenchmarkRenderTaxonomySection100` | 13,187 | 10,579 (−19.8%) | ~1.16 MB → ~1.10 MB (−5.7%) |
| evidence `BenchmarkBuildPack` | 4,982 | 4,554 (−8.6%) | ~468 KB → ~193 KB (−59%) |

The evidence byte drop is the per-call replacer trie
tables across ~40 field renders per pack. Honest
limits: clientreport's remaining cost is still scrub /
marker masking on fields that can carry an echo, and
evidence's is regex redaction (`MaskMarkers` +
credential scrubbers) plus builder growth — redaction
fast paths need their own adversarial review, since a
fast-path bug there leaks. Reproduce on a quiet
machine before quoting any ns/op figure.

### Evidence credential gates + signals JWT gate (2026-12-24, later still)

Two more same-day lanes, same method and caveats as
above (`-benchmem`, parallel lanes running, allocation
counts quoted, ns/op noisy under load so no time claim
is made; behaviour unchanged, package suites green).

- **Lane BM (evidence):** `scrubCredentialText` ran its
  four credential regexes (header / bearer / JSON /
  form) ungated on every rendered field. They now sit
  behind exact necessary-condition gates from one
  allocation-free ASCII-fold scan (header keyword +
  `:`, `bearer` / `basic`, sensitive keyword + `":` or
  `=`); any non-ASCII byte opens all gates, since the
  patterns' `(?i)` folding is Unicode. Equivalence
  against the ungated chain is pinned by
  `scrub_credential_gate_20261224_test.go`, including
  Unicode-fold spellings; keyword-free fields now
  scrub in 0 allocs. Benchtime 200x. Attribution was
  checked by forcing the gates open and re-benching
  (back to ~2,936 allocs/op), so the win is this
  gate's, not a parallel lane's.
- **Lane BG (signals / models):** `Collect` fans 153
  `Analyze` calls over the same exchanges and no single
  module dominates, but `models.isJWTShapedSegment`
  was 3.88% of all allocation objects: it called
  `strings.Split(segment, ".")` for every path segment,
  so every dotless route segment paid a slice
  allocation just to learn it is not a JWT. It now
  slices on the two dot positions in place (exactly-
  two-dots check, no `Split`); semantics identical,
  equivalence pinned by
  `template_jwt_gate_20261224_test.go`, whose dotless
  benchmark is 0 B/op, 0 allocs/op. Benchtime 3x.

| Benchmark (synthetic input) | Allocs/op before | Allocs/op after | Bytes/op |
|---|---:|---:|---:|
| evidence `BenchmarkBuildPack` | 2,938 | 367 (−87.5%) | ~166 KB → ~87 KB (−48%) |
| signals `BenchmarkCollect10k` | 36,447,330 | 35,288,453 (−3.2%) | ~1.35 GB → ~1.33 GB (−1.4%) |
| signals `BenchmarkCollectCrAPI` | 331,648 | 325,583 (−1.8%) | — |

The evidence baseline here (2,938) is lane BM's own
pre-gate measurement, after the lane BB / BF wins
above, not the 4,982 the BB table started from.
Honest limits: non-ASCII evidence text still runs all
four credential regexes (conservative exactness
trade-off), and the signals win is small by design —
the real `Collect` cost is 153 analyzers each
scanning/parsing the same exchanges (~36M allocs,
~1.35 GB per `Collect10k`), with regexp backtracking
~20% of CPU cumulative spread across guard modules.
The next real step is shared body parsing / shared
per-exchange precomputation across modules, which
needs its own design and adversarial review (cache
retention of secrets, mutation safety), not a
drive-by. Reproduce on a quiet machine before quoting
any ns/op figure.

### Client-report tight scrub gates (2026-12-24, later still)

One more same-day lane (BS), same method and caveats
as above (`-benchmem`, parallel lanes running,
allocation counts quoted, ns/op noisy under load so
no time claim is made; behaviour unchanged, package
suite green). Benchtime 50x.

`scrub`'s remaining regexes sat behind word-anywhere
gates: a labelled-secret pattern ran if a word like
"private" or "auth" appeared anywhere in the field
(prose titles included), the URL-credential pattern
on any `://` with no `@` required, and so on. Each
regex now sits behind an allocation-free
point-of-use exact necessary-condition scan — a
redactable label shape plus separator and value, a
quoted JSON label plus colon and value,
`authorization` / `cookie` plus `[:=]`,
`bearer` / `basic` plus a token-shaped value,
`://` plus userinfo `@`, and likewise for query
secrets, email, JWT, marker-variant and token-shape
patterns. Only ſ / K open the fold gates (the two
non-ASCII runes that fold to ASCII under `(?i)`);
other non-ASCII prose no longer disables every gate.
Equivalence against the ungated chain is pinned by
`scrub_gates_20261224_test.go`, including ſ / K
spellings and leak assertions; ordinary fields and
prose now scrub in 0 allocs. Attribution was checked
by forcing all gates open (140,641 / 154,804 /
154,710 allocs/op, the fully ungated chain).

| Benchmark (synthetic input) | Allocs/op before | Allocs/op after | Bytes/op |
|---|---:|---:|---:|
| clientreport `BenchmarkBuild100Packs` | 13,242 | 9,038 (−31.7%) | ~1.24 MB → ~1.10 MB (−11.3%) |
| clientreport `BenchmarkMarkdown100Findings` | 28,220 | 19,999 (−29.1%) | ~4.04 MB → ~3.45 MB (−14.8%) |
| clientreport `BenchmarkHTML100Findings` | 24,502 | 12,039 (−50.9%) | ~4.44 MB → ~3.71 MB (−16.5%) |

The baselines here are lane BS's own pre-gate
measurements, taken after the lane AU clientreport
gate and the lane BF central canary mask gate above,
not the 37,310 / 52,608 / 50,623 the AU table started
from — the three tables chain, they do not repeat
each other. Honest limits: the `MaskCanaries` gate is
untouched, so long strings (59+ chars) still call it
(the BF gate already makes short / marker-free calls
allocation-free in the bench prose); ſ / K anywhere
opens all fold gates (rare, conservative); the label
scan is O(n × shapes) CPU-wise though
allocation-free, so no CPU win is claimed from loaded
timings; and the summary / ML-section regexes outside
`scrub` were not gated. Reproduce on a quiet machine
before quoting any ns/op figure.

## Speed micro-benchmarks (2026-12-25)

Measured 2026-12-25 on this local development machine
only (same machine-local caveat as the top of this
page). These are local-machine before/after figures
for offline engine paths on synthetic/benchmark
inputs — **not product claims**, not a comparison
against any other tool, and not live-target or field
numbers. They will differ on other hardware, under
load, and between runs; reproduce before quoting.
Method: Go micro-benchmarks (`go test -bench`,
`-benchmem` for the allocation row) over the named
benchmark inputs, before/after the same day's speed
work; the 2026-12-25 `CHANGELOG.md` entry records
the differ, canary and canonical-hash figures.

| Path (benchmark input) | Before | After (2026-12-25) |
|---|---:|---:|
| differ text normalise/diff throughput | 1.19 MB/s | 12.78 MB/s |
| canary `MaskMarkers`, marker-free body (`BenchmarkMaskMarkersMarkerFreeJSON`, ~1 KB synthetic JSON with no marker/signature) | 87 µs/op | 12 µs/op |
| oracle canonical hash allocations (`BenchmarkCanonicalHash`, ~4 KiB synthetic object body) | ~159 KB/op | ~31 KB/op (−80%, as recorded in the changelog) |
| permplan `Build` (`BenchmarkBuild`: 200 synthetic operations × 6 identities = 5,000 plan rows) | — (new 2026-12-25) | 13.9 ms/op for 5,000 rows |

Honest limits: the marker-free row is the common
no-marker case only — bodies that actually carry a
marker or an encoded echo take the full masking
path. The permplan row times planning only: a plan
row is coverage intent, no traffic is sent, and it
is not a finding. Allocation bytes are the
deterministic figure on the canonical-hash row;
wall-clock rows are directional on a shared-CPU VM.

## Signals stress regression profile (2026-12-30)

`TestCollectLargeInputStress` is over its 30 s bound:
82.2 s under full-suite parallel load, 63.9 s isolated
(6.39 ms/exchange, 4,822 signals, deterministic). CPU
profile of the isolated run: `regexp/syntax.parse`
≈23.4 s cumulative (≈25% of samples) and regexp
backtracking ≈20.5 s — guard packages compile
per-alias regexps inside per-exchange scans
(`normalize20261229b/c`, `declared29b`, `reflectForms29c`
in keyboard/location/mediarecorder/webcodecs guards are
the top cumulative frames, ≈9–10 s each). The roll-up
breadth (153 module scans) is no longer the main cost;
repeated regexp compilation is. Next speed step:
cache compiled alias regexps per package (or hoist to
package level where the pattern is static) and
re-measure; until then the stress bound stays red and
is reported, not raised. First step done same day:
`declared29b` regexp cached (capped) in the 11 guard
packages carrying it — isolated stress 63.9 s →
53.7 s, same 4,822 signals, all 11 packages' tests
pass. Still over the bound; the remaining compile
sites are the next step.
Scope of the remaining work, counted 2026-12-30:
≈790 in-function `regexp.MustCompile` sites across the
guard packages (top: screenguard 40, wakelockguard and
vibrateguard 32 each) — the next speed wave caches or
hoists these, then re-measures the stress bound.
