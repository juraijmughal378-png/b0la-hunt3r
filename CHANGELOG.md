# Changelog

## 2027-01-01 (Week 5 day 3, local-only) — mutation confirmation audit, adversarial waves

- **mutation-audit (CLI 206)**: offline confirmation
  audit for mutation round-2 attempts (verb swap,
  method override, content-type swap, duplicate
  field). `confirmed` only on private-marker receipt
  or verified state effect (planted read-back / object
  gone 404-410) with the unmutated baseline refused;
  HEAD/OPTIONS spec behaviour and Allow-header recon
  are never findings; 2xx alone is
  `accepted_no_effect`; marker in a refusal body is
  inconclusive. Menu [16]; client-report
  `--mutation-audit` MD+HTML. Example 6 cases,
  gate exit 1 verified.
- **Wave 2**: report rows bind methods/content
  types (ParseReport forgery), split/transformed
  marker receipt, oracle verb-binding + base32/
  UTF-16 proof, proofcontract/existoracle/evidence
  verb guards, client-report render-size bound and
  Build pre-validation, menu overlong-line refusal, central checked-writer
guard (write failure exits 2, never silent 0/1).
- **Adversarial waves**: encoded-marker detection
  (percent/JSON/HTML/base64/hex/zero-width/fullwidth/
  homoglyph/gzip-base64), no-mutation and label-echo
  refusal, delete/planted effect forgery closed,
  schema-exact strict parsing, ParseReport forgery
  recount; cmd marker redaction (case/escaped/
  cross-case, query-token scrub, convertible labels);
  client-report gate-reason folding and honesty
  lines; methodoverride LINK/UNLINK/PURGE/QUERY and
  carrier spellings, contenttypeguard MathML/SVG
  scanner, fptriage/soft200/normaudit encoded-marker
  and verb coverage, replay/mutation override
  carriers.
- Tests: 11,960 Go tests, 210 fuzz, 138 benchmarks,
  224 internal packages, CLI 206, Python 202.

## 2026-12-31 (Week 5 day 2, local-only) — normalisation audit, adversarial waves

- **norm-audit (CLI 205)**: audits whether response
  normalisation (volatile-field stripping, similarity)
  can hide a private leak: dangerous/risky/safe/
  unexplained/inconclusive per case, similarity-after
  never explains a dangerous case, CI gate, strict
  ParseReport recount. Menu [15]; client-report
  `--norm-audit` MD+HTML. Example 5 cases, 1 each class.
- **Adversarial waves**: oracle identity binding
  (exchange tag/owner label), HEAD-body inconclusive,
  hex MarkerHash binding; replay nested-bracket and
  purpose-credential carriers, scrubber DoS 100s->2.4s;
  GraphQL fabricated cross-serve refusal; identities
  same-principal JWT/Basic/cookie duplicate refusal;
  fptriage truncated-search inconclusive; telemetry
  public state-changing violation; perm diff/plan/
  coverage/trend fixes; report calibration validation
  and PII redaction order; regexcache bounded cache
  applied to 1,071 dynamic compile sites (signals
  stress 53.7s isolated -> 31.2s under parallel load,
  30s bound still not met, not raised); menu/install
  input hardening; Python parity 202 tests.
- Tests: 11,739 Go tests, 205 fuzz, 134 benchmarks,
  223 internal packages, CLI 205, Python 202.
  Full suite: 220 packages ok; cmd/clipboard/differ
  failures fixed or timing flakes re-verified isolated;
  signals stress bound still red under load.

## 2026-12-30 (Week 5 day 1, local-only) — false-positive triage, adversarial waves

- **fp-triage (CLI 204)**: offline triage of Autorize-style
  flags from owner baseline, owner repeat, attacker,
  attacker-own and unauthenticated records plus private
  markers. `confirmed_leak` only on marker proof, never
  status alone; false-positive classes for public data,
  empty/redacted success and session-alias (me/current)
  responses; `enforced` on refusal; `inconclusive` is
  never clean. State-changing confirmed counted
  separately. Optional response `headers` join the proof
  surface (marker in Location/ETag/Set-Cookie confirms;
  data-bearing headers block the empty class; refusal
  allowlist for redirect/auth headers). CI gates
  (`--fail-on-confirmed`, `--fail-on-inconclusive`,
  `--max-confirmed`), strict ParseInput/ParseReport
  recount, duplicate/case-variant key refusal, encoded
  marker forms (JSON escape, URL, HTML entity, zero-width,
  fullwidth, base64/hex, UTF-16 NUL) recognised. Menu
  [14]; client-report `--fp-triage` MD+HTML section.
  Example: 6 cases, 1 confirmed, 1 each public/empty/
  alias/enforced/inconclusive, gate PASS; the
  `--fail-on-confirmed` gate exits 1 on it. Offline;
  records operator-supplied, authenticity not verified,
  a triage verdict is not an evidence pack.
- **Adversarial waves** (failing test first, minimal fix,
  positive controls) across fp-triage itself, the oracle/
  proof core (wrapped-token controls, sharing spellings,
  duplicate-key read-back, GraphQL directive binding,
  mandatory body hash, markerless token strength), replay/
  crawl/recorder/mutation/massassign/sessionvalues
  (credential carriers in URL/body/XML/YAML, method-tunnel
  spellings, destructive dispatch), GraphQL/enumeration
  (fragment and global-ID spellings, duplicate keys,
  context pooling), telemetry/perm family (recounts, gate
  coherence, NaN/overflow), evidence/findingstore/
  proofcontract (credential-name exactness, identity
  folding, IP host canonicalisation), signals/differ/
  soft200 (secret-label families, compound assignments,
  variance refusal), client-report (gate contradiction
  checks, truncation disclosure, homoglyph honesty
  guards), cmd argument parsing (duplicate flags, `=`
  forms, flag-like values refused), install.sh (5 bugs),
  the guard/inventory packages (alias/Reflect/string-eval,
  duplicate keys/headers, host folding, secret-label
  parity), and the Python reference (session-value
  redaction, credential folding, repr/CLI/YAML leak
  closure). CSP shape: 'strict-dynamic' + nonce no longer
  flags the legacy https: fallback as a wildcard.
- **Counts**: 11,199 Go tests, 201 fuzz, 126 benchmarks,
  CLI 204, 221 internal packages, menu [1]-[14], Python
  198 tests. Full suite: 220 packages ok; cspguard
  failure found by the suite fixed and re-verified;
  signals functional tests pass, its large-input stress
  test still over the 30s bound (82.2s under parallel
  load, 63.9s isolated; pre-existing, 48.9s on
  2026-12-29) — profiled: repeated per-alias regexp
  compilation in guard packages; caching `declared29b`
  in 11 guard packages cut isolated stress to 53.7s,
  same signal count, still over the bound and reported,
  not hidden. `go vet` clean.
- **Gaps unchanged**: real DVGA (needs owner approval),
  real Autorize benchmark, first client. Week 5
  (false-positive killers) continues 2026-12-31.

## 2026-12-29 (Week 4 Oracle day 7, local-only) — passive telemetry join, adversarial waves

- **telemetry-bola (CLI 203)**: passive join of access +
  authentication + ownership records into reader/object/
  owner/status tuples; successful cross-principal access
  to a private object is a violation label, shared/public/
  admin guards, unknown rows inconclusive, state-changing
  violations counted separately (research arXiv:2605.25865
  action-level 41.7%; SSRN passive BOLA join, shared-owner
  guard), numeric-id sequentiality flags enumeration, CI
  gates (`--fail-on-violation`, `--fail-on-state-changing`,
  `--fail-on-enumeration`, `--max-violations`), strict
  ParseReport recount, menu [13], client-report
  `--telemetry` MD+HTML. Offline; records operator-supplied,
  authenticity not verified, a label is not an evidence
  pack, absence is not proof of authorisation. Example:
  6 rows, 2 violations (1 read, 1 DELETE), 1 refused.
- **Adversarial waves** (failing test first, minimal fix,
  positive controls) across the oracle/proof core
  (identity folding NFC/NFD/ZWSP/fullwidth, parser-ambiguous
  duplicate-key JSON downgrades, no DELETE on ambiguous
  sharing), replay/crawl/recorder/massassign (method-tunnel
  carrier spellings, double-encoded and encoded-separator
  carriers, redirect hops into writes), GraphQL/enumeration/
  taxonomy/negtest, client-report/report-lint/Autorize/ML
  (overflow, duplicate lines, secret labels, ratio recount),
  permplan/perm-coverage/perm-diff/perm-trend (identity
  folding, relation/expectation, gate recount), signals/
  differ/soft200/exposure (secret-label families), and the
  guard/inventory packages (alias chains, Reflect.get,
  named frames, string-eval, HTML insertion modes, srcdoc,
  duplicate keys/attrs, encoding layers, host folding).
  Signals calibration snapshot regenerated for the new
  paramtype/bizflow signals; mlrank duplicate-view refusal
  scoped to the same object URL.
- **Counts**: 10,926 Go tests, 199 fuzz, 125 benchmarks,
  CLI 203, 220 internal packages, menu [1]-[13]. Full
  suite: 219 packages ok; cmd failures found by the suite
  fixed and cmd re-verified; signals
  `TestCollectLargeInputStress` over its 30s wall-clock
  bound on this machine (48.9s; verified pre-existing by
  revert-check in lane BK) — timing bound only, no
  functional failure. Gaps unchanged: real DVGA (needs
  approval), real Autorize benchmark, first client.
  Week 4 (Oracle) closes; Week 5 starts 2026-12-30.

## 2026-12-28 (Week 4 Oracle day 6, local-only) — coverage trend, adversarial waves

- **perm-trend (CLI 202)**: 3-52 perm-coverage snapshots
  in given order; confirmed/coverage flapping rows
  (confirmed -> not_confirmed -> confirmed nets to
  nothing in a two-snapshot diff), coverage sawtooth,
  never-netted step regressions/improvements/new
  confirmed, state-changing confirmed counts (research
  arXiv:2605.25865: action-level BOLA 41.7%), CI gates
  (`--fail-on-flap`, `--fail-on-any-regression`,
  `--fail-on-coverage-drop`, `--fail-on-final-confirmed`,
  `--min-final-coverage`). Strict ParseTrend recount
  (snapshot counts vs histories, gate reasons exact);
  menu [12]; client-report `--coverage-trend` MD+HTML.
  Example triple: 36 planned, coverage
  11.11% -> 16.67% -> 11.11%, 1 confirmed flap.
  Offline; order/authenticity not verified, absent is
  not fixed, a flap is recorded-verdict instability.
- **Adversarial waves** (failing test first, minimal
  fix, positive controls) across oracle/stateverify/
  bfla/evidence/packverify/proofcontract (soft deletes,
  snowflake IDs, double-encoded disguises, garbage
  HTML/SARIF bar), replay/crawl/recorder/mutation/
  ownership/tenantid/oauth/massassign (destructive and
  credential carriers, host-scoped ownership),
  GraphQL/enumeration/globalid/actionlevel/taxonomy/
  negtest, client-report/report-lint/evidence-index/
  packsign/specsecurity/accessmatrix/bench-manifest/
  autorize-import/verdictbench/mlrank, permplan/
  perm-coverage/perm-diff, and the guard/inventory
  packages (origin pooling, secret-label redaction,
  frame qualifiers, browser-spelled URLs, shadowed
  globals, string-eval surfaces). Full Go suite PASS
  (219 internal packages + cmd ok; one menu test fixed
  for [12] then cmd re-run PASS); 10,238 Go tests,
  198 fuzz, 124 benchmarks, CLI 202, menu [1]-[12].
  Gaps unchanged: real DVGA (needs approval), real
  Autorize benchmark, first client.

## 2026-12-27 (Week 4 Oracle day 5, local-only) — coverage diff regression gate, adversarial waves

- **perm-diff (CLI 201)**: baseline-vs-current diff of two
  `perm-coverage --json` snapshots. Transitions are never
  netted (a new confirmed row beside a resolved one still
  counts as a regression), removed/drift rows are
  incomparable rather than fixes, and CI gates
  (`--fail-on-regression`, `--fail-on-new-untested`,
  `--fail-on-new-confirmed`, `--min-coverage`,
  `--max-change-percent`) exit 1 when tripped, 2 on input
  error. `--emit-worklist` emits an authz-matrix skeleton
  for added-untested and coverage-lost rows only. Offline;
  both records are operator-supplied and authenticity is
  not verified — evidence packs carry the proof, removed
  is not fixed, and no regression is not a clean bill of
  health. Menu [11] routes to it; client-report gained a
  coverage-change section (`--coverage-diff`) with the
  same honesty text. Coverage reports are now strictly
  validated (recount, arithmetic, canonical spellings)
  before diffing, so hand-edited snapshot arithmetic is
  refused.
- **Adversarial waves**: oracle (private-value substring
  proof, refusal beside failed owner baseline, snowflake
  ID hash collapse, org-visibility downgrade, markerless
  delete key-reorder), stateverify (foreign-id body
  binding, admin-path markerless delete), evidence/
  packverify/proofcontract (stray-file allowlist at
  verify time, empty report/replay refusal, credential
  shapes in free text), clientreport (gate/percent
  cross-checks, gate-name scrubbing), permplan/planlint
  (mutating GET actions), importmapguard (zero verdict
  no longer renders as the good shape), replay/crawl
  (destructive-action GETs and recorded credential
  carriers refused at the engine), soft200 (public/
  shared identical bodies and non-serving statuses no
  longer confirm), differ (content fields never learned
  as volatile), evidenceindex (hidden pack directories
  indexed), packsign (producer self-check),
  specsecurity/accessmatrix/benchmanifest/identities
  (per-type scheme fields, canary reflection control,
  skeleton-only strata exemption, principal-bearing
  credential required), mutation (finished mutations
  reclassified — a swap can create the destructive
  carrier), labplan (root create URL refused, object
  binding cannot be disabled), models (signature/CSRF/
  OTP header values withheld), negtest (total sort,
  input-order-independent artefacts), packnegtest
  (reproduction hash binding, implausible proof status
  refused), bolataxonomy (refused rows never counted as
  shared-by-design), scope (host-only, any-port limit
  documented), gqlpaths (write-verb parity),
  graphql/enumeration (full identity label, compound
  sensitive fields), mlrank (conformal small-sample
  honesty), recorder (per-request headers cannot
  override identity auth), exposure (metadata-token
  laundering), adminpath (write success not masked by
  refusal), actionlevel (failed touch is not ownership
  evidence), bizflow (unlabelled hits are not one
  identity), bench (duplicate flags refuse),
  accessmatrix (canary echo is not access), signals
  (per-module panic isolation), permplan (money/state
  mutating GET verbs), ownership (refused touch
  claims nothing), tenantid (outcome-gated verdict),
  oauth (302 issuance verdicts), massassign
  (cross-origin re-read refused before auth leaves),
  apikeyleak (anonymous recipient wins over own-echo).
  Full Go suite PASS on the finished tree (219
  packages ok); 9,605 Go tests, CLI 201, menu [1]-[11].

## 2026-12-26 (Week 4 Oracle day 4, local-only) — permutation coverage accounting, learned variance, adversarial waves

- **perm-coverage (CLI 200)**: executed-results record vs
  the permplan plan -> planned/executed/untested rows,
  coverage %, breakdowns by class/relation/tier, row
  states (confirmed/candidate/not_confirmed/inconclusive/
  demoted/conflicting/expected_access), untested rows in
  priority order, unknown executions, duplicates.
  `--require-complete` exits 1 on any untested/conflicting
  row or unknown execution; `--emit-untested` prints an
  authz-matrix plan skeleton (not runnable as-is).
  Offline; the executed record is operator-supplied and
  its authenticity is not verified — evidence packs carry
  the proof, and plan coverage is not app coverage.
  Demotion uses the shared proofcontract rule set;
  disguised verdicts normalised; conflicting verdicts
  count for neither side; hand-edited plans refused.
  Menu [10] routes to it.
- **Bridges**: authz-matrix JSON rows now carry
  owner/accessed_as/path so real matrix records feed
  perm-coverage directly; client-report gained a
  permutation-coverage section (`--coverage`) with the
  same honesty text; report-lint wires cleanup_verified /
  integrity_label; profile-diff gained repeatable
  `--baseline` learned-variance advisory (Week 5
  pull-forward: volatile JSON paths learned from 3+
  same-identity baselines, private paths never learned,
  advisory only — the deterministic oracle still decides).
- **Adversarial waves** (failing test first, minimal fix,
  positive controls): oracle, stateverify/bfla, GraphQL
  (graphql/gqlpaths/gqllab), permplan, evidence/
  proofcontract (SARIF fail-closed on mutated contracts),
  packverify/evidenceindex/packsign, differ/soft200
  held-out pairs, clientreport/reportlint, signals,
  replay/crawl, identities/canary/canaryfile, coverage/
  specsecurity/accessmatrix, bolataxonomy/negtest/
  packnegtest, benchmanifest/autorizeimport/verdictbench,
  models/scope, labplan/planlint/mutation, and guard
  samples (cors/cookie/csp/frame, jwt/apikey/credential,
  hpp/host/cache, enumeration/exist/id/globalid, csrf/
  session/oauth/saml, ssrf/redirect/signedurl/upload,
  massassign/bulk/tenant/ownership, ratelimit/throttle/
  otp/password, headerpolicy/piileak/errorleak/dirlisting,
  session/sessionvalues/grants/actionlevel, recorder/
  readbody/methodoverride/pathnorm, report/sarif/
  matrixreport/findingstore, exposure/debugpath/
  sensitivefile/adminpath, amplify/apicost/bizflow/
  chainleak, similarity/calibrate/mlrank/bench, depgraph/
  jslib/versiondrift/zombieapi, authasym/fieldvis/
  paramtype/pageable, share/rel/targetblank/referrer,
  charset/contenttype/csv/jsonp, websocket/grpc/soap/xxe,
  autocomplete/basetag/captcha/clipboard, deserial/
  domsink/download/eventhandler, fetch/formtransport/
  history/idle, injectmark/isolation/loginform/
  mixedcontent). One own-code hang found
  by fuzzing
  (duplicate-key scanner) and fixed.
- Counts: 9,565 Go test functions, 196 fuzz, 122
  benchmarks, CLI 200, 217 internal packages. Full suite
  `go test ./... -count=1` PASS (218 packages ok, exit 0,
  at 9,409 tests before the final guard wave;
  golden/e2e snapshots updated for bizflow loopback
  canonicalisation 127.0.0.1 -> localhost, the only
  drift; final-wave packages and golden/e2e spot checks
  pass after it). Lab proofs re-verified: gql-live
  vulnerable CONFIRMED / defended NOT_CONFIRMED,
  delete-live modes exact. No live third-party target;
  real DVGA, real Autorize benchmark and first client
  still open.

## 2026-12-25 (Week 4 Oracle day 3, local-only) — permutation planner, bound-proof hardening, speed

- **permplan (CLI 199)**: spec operations x ordered identity
  pairs x object-ID locations -> deterministic plan rows
  (read/write/delete, priority tiers) with untestable /
  unknown-privilege / skipped accounting. Planning only:
  no traffic sent, a plan row is not a finding; credential
  fields refused. Menu [9] routes to it; install.sh fixed
  (any cwd, Go >= 1.23 check, PATH/smoke checks).
- **Oracle/bound proof**: GraphQL ID-pairing swap, idSecret,
  markerless proof, function body binding (wired in bfla),
  shared/public encoded-proof and spelling gaps, gid://
  global IDs (dialects never equated), stateverify
  method-override tunnel gate, bfla throttled controls +
  verify pairs.
- **Evidence/reporting honesty**: packsign small-scalar key
  refusal, packverify covered-signature/empty artefacts,
  evidenceindex Integrity column + disguise/redaction,
  clientreport/reportlint/SARIF/matrixreport/negtest/
  taxonomy/signals disguised-rule and claim forcing,
  Wilson 95% CIs in all scoring packages.
- **FP killers**: differ/soft200 held-out false-equal fixes
  (volatile labels, schedule times, security counters) and
  narrow dynamic masking; coverage/specsecurity/
  accessmatrix/ownership proof fixes; replay/recorder
  guardrails; models/session/canary redaction; Python
  parity honesty (184 tests).
- **Speed**: differ text 1.19 -> 12.78 MB/s, canary
  MaskMarkers marker-free 87us -> 12us, canonical-hash
  allocs -80%, scrubber guards cut race-suite replay
  307s -> 6.6s. Race clean (18 pkgs), fuzz ~854k execs.
- Counts: 8,950 Go test functions, 194 fuzz, 121
  benchmarks, CLI 199, 216 internal packages, Python 184.
  Full suite `go test ./... -count=1` PASS (217 packages
  ok, exit 0; first run 4 template-fold failures fixed
  and re-run). Lab proofs re-verified: gql-live 16/16
  vulnerable CONFIRMED / defended NOT_CONFIRMED, delete-
  live 18 modes exact.
- Honest limits: no live third-party target; real DVGA,
  real Autorize, first client still open; signed_at is
  signer clock; exchange hashes attest, not prove.

## 2026-12-24 (Week 4 Oracle day 2, local-only) — second run bound everywhere, packs signable

- **GraphQL second-run binding** (`oracle.ConfirmTwiceGraphQL`):
  endpoint + operation + object IDs from variables/literals/
  input objects/batch, hash-only, typed IDs, credential values
  never hashed. Wired into all gqllab judged paths.
- **BFLA second-run binding** (`oracle.ConfirmTwiceFunction`):
  method + function URL across both low-privilege legs; wired
  into internal/bfla.
- **Multi-leg replay.sh**: baseline + both runs + unauthenticated
  control; state-changing findings auto-replay one leg only.
- **Pack signing** (`internal/packsign`, verify-pack
  --keygen/--sign/--signature --pubkey): Ed25519 detached
  signature over the manifest chain; env-only private key.
- **Per-run timestamps** `reproduction.run_timestamps`;
  tool version ldflags-stampable.
- Counts/full-suite: 8,678 Go test functions, 192 fuzz targets, 112 benchmarks, CLI 198 (`menu`), 215 internal packages, 2,210 Go files (1,796 `*_test.go`), 27 `docs/*.md`, 181/181 examples JSON parse, 153 sample exports, signals 153 Analyze calls, 158 Python tests. Full suite `go test ./... -count=1` PASS (216 packages ok, exit 0, 2m53s; first run failed only TestSignalsSARIFGolden, golden regenerated after hand-review — diff was exactly the new `isFinding:false`/`authenticatedFinding:false` properties).
- Honest limits: no live third-party target today; real DVGA,
  real Autorize, first client still open; signed_at is signer
  clock; exchange hashes attest, not prove, offline.

### Later 2026-12-24 — shared handling, honesty labels, canary, speed

- **REST second run bound harder**: method + exact request-body
  hash join object URL + proof; same-object write paths
  (verify-write, authz-matrix write) move from plain
  `ConfirmTwice` to the bound combine. Delete-lab/markerless
  stay deliberately fresh-object (marker/controls/cleanup bind).
- **Shared-object handling closed**: matrix plan gains optional
  `"shared_with": ["bob"]` — accessed-as sharee downgrades to
  INCONCLUSIVE/`shared_baseline` with no traffic sent, unknown
  label refuses the plan pre-traffic, other identities unchanged;
  `draft-plan` never invents it (operator attestation only).
  `verify-action` shared/public proof object downgrades response
  proof (state proof untouched). Sharing-declaration review:
  public-read no longer downgrades write/delete (public-write
  does), capability deny/revoked vetoes, entry bounds
  (can_edit/active/expiry) honoured, numeric snowflake IDs exact,
  stateverify pre-traffic gate follows the public-write split.
- **Rule demotion everywhere**: hand-edited CONFIRMED+reportable
  beside a known non-confirming rule (binding mismatch, shared,
  refusal, …) no longer counts/renders as a finding on any
  interpreting surface — proofcontract, packnegtest, matrix
  report, client report, evidence index, evidence SARIF,
  taxonomy, negtest, report-lint (new rule field + gate). One
  shared rule set in proofcontract (drift fixed:
  `systematic_refusal` was missing from packnegtest); spelling
  variants bind; unknown free-text rules still bind nothing.
- **Honesty labels on every surface**: fixed not-verified labels
  — client report per-finding pack integrity (no
  signature-verified state exists), evidence index signature
  presence-only column, evidence pack md/html integrity section,
  matrix report, SARIF evidence/signals/analyze/report-lint
  (`packAuthenticity`, `isFinding: false`,
  `authenticatedFinding: false`, forced at marshal), negtest
  artefact provenance/exclusions/re-seed notes, taxonomy
  classification-only, bench-manifest/autorize-import seal-is-a-
  hash + provenance + labels-only (`autorize_run_by_this_tool:
  false`). Timestamps labelled tool attestation, not verified.
- **replay.sh execution hardening**: `--noproxy '*'` (proxy env
  cannot steer a leg with its Authorization header),
  `--max-time 30`, CR/LF in auth env refused exit 2 before any
  leg, transport failures tallied → exit 1 (HTTP errors remain
  data), NUL legs comment-only, body-less HEAD uses `--head`.
- **Canary masking**: encoded echoes masked at every base64
  alignment/prefix variant (alignment-2 signature hole closed),
  hex upper/lower, glued/wrapped/percent/entity/fullwidth/
  zero-width spellings, introducer-glued literal marker
  (`%b0la-canary-…` fuzz corpus kept); central exact mask gate
  (0 allocs on short fields). Known-spelling list, not proof
  against novel encodings.
- **Differ FP band closed item by item**: held-out corpus 42
  pairs; ad/rotation/session containers no longer collapse
  wholesale over private content; pagination cursors, cloud
  request IDs, utm, A/B attrs, ETags (profiles only),
  HTML-in-JSON masked narrowly; feature-flag bools, display
  timestamps (unkeyed), analytics measurement IDs kept on
  evidence. soft200 timing keys kept unmasked on evidence.
- **menu CLI 198** registered in usage/catalogue/architecture
  with tests; [4] routes to `client-report`; extra args are a
  usage error; EOF never hangs.
- **Allocation wins** (allocs quoted, ns directional under load;
  docs/benchmarks.md): differ/jsonx NormalizeBody allocs
  8,629 → 7,726 (−10.5%, bytes −16%); client-report Build100Packs
  37,310 → 20,848 (−44%); evidence BuildPack 4,982 → 367 allocs
  cumulative (−87.5% at the credential-gate step); signals
  Collect10k allocs −3.2% (JWT segment gate). Shared-parse
  design recorded, not built.
- **Staticcheck sweep**: 80 unused declarations removed across
  53 files / 47 packages (~868 lines), no behaviour change;
  remainder style/intentional fixtures recorded.

## 2026-12-23 (scratch-probe cleanup + recount + manifest regen, local-only) — probe files deleted, deletions must ship

- **Scratch probes deleted**: all 7 `zz_probe*`/`probe_ak*` test files removed from the local tree — `go/internal/deserial/zz_probe_test.go`, `go/internal/existoracle/probe_ak_test.go`, `go/internal/pageable/probe_ak_test.go`, `go/internal/searchfilter/probe_ak_test.go` (changed in the pending-push window, previously excluded from the manifest) and `go/internal/matrixreport/zz_probe_test.go`, `go/internal/matrixreport/zz_probe2_test.go`, `go/internal/findingstore/zz_probe_test.go`. Safety check before deletion: all 10 probe test functions were print/log-only with no assertions, and no file outside the probes referenced their test/helper names. Copies kept outside the repo in the goal `hidden_files/runs/probe-scratch-backup-2026-12-23/` for recovery. **All 7 paths appear in today's pushed sync record (commits `43a6c03`..`3a01af4`), so the remote tree has them: the deletions are listed explicitly in the regenerated pending-push manifest and must ship with that push — an mtime scan alone would never surface a deletion, and without it the remote keeps the scratch files while README counts 8,456.**
- **Recount (2026-12-23 17:48 UTC, grep-verifiable)**: 8,456 Go test functions, 187 fuzz targets, 105 benchmarks, CLI 197 (`round2-plan`; 198 catalogue usage lines incl. `<target-url>`), 214 internal packages (215 with `cmd`), 158 Python test functions, 2,126 Go files (1,725 `*_test.go`), 26 `docs/*.md`, 181/181 `examples/**/*.json` parse, 152 `*-sample-export.json` fixtures, signals roll-up 153 `Analyze` calls. Supersedes the 17:41 UTC snapshot below (8,466 / 187 / 105 / CLI 197): -10 tests and -7 Go files, exactly the deleted probes; every other count unchanged. Recount: `grep -rhoE '^func Test[A-Za-z0-9_]*\(' --include='*_test.go' go | wc -l` (likewise `Fuzz`/`Benchmark`), `ls -d go/internal/*/ | wc -l`, `grep -rhoE '^[[:space:]]*def test_' --include='test_*.py' tests | wc -l`, `grep -c '^  b0la-hunt3r' docs/cli-catalogue.md`, `find go -name '*.go' | wc -l`. README badge + Tests bullet brought to these numbers; dated historical snapshots left untouched. The 6 touched packages (deserial, existoracle, pageable, searchfilter, matrixreport, findingstore) pass `go test -count=1` (go1.23.12); no full-suite pass claim — parent verifies the suite and the landed ledger before pushing.
- **Pending-push manifest regenerated** (goal `hidden_files/runs/pending-push-2026-12-23-evening.md`, 9 pieces, cutoff mtime after 2026-12-23 15:58 UTC, last recorded pushed head `3a01af4`): `*.test` binaries excluded, no scratch probe files remain to exclude, and a "Deletions to ship" section lists the 7 probe paths above. Local only — not pushed.

## 2026-12-23 (final recount + pending-push manifest, local-only) — counts frozen for the evening push window

- **Final recount (2026-12-23 17:41 UTC, grep-verifiable)**: 8,466 Go test functions, 187 fuzz targets, 105 benchmarks, CLI 197 (`round2-plan`; 198 catalogue usage lines incl. `<target-url>`), 214 internal packages (215 with `cmd`), 158 Python test functions, 2,133 Go files (1,732 `*_test.go`), 26 `docs/*.md`, 181/181 `examples/**/*.json` parse, 152 `*-sample-export.json` fixtures, signals roll-up 153 `Analyze` calls. Supersedes the 17:28 UTC snapshot below (8,453 / 187 / 101 / CLI 197): +13 tests and +4 benchmarks net (28 new test functions in `proofcontract_binding_20261223_test.go` and the clipboardguard wave44/56/57 + fetchguard wave54/55 hardening tests, minus the deleted clipboardguard/fetchguard `zz_probe_test.go` scratch files; benchmarks +2 clipboardguard, +2 fetchguard), +3 Go files net; fuzz, CLI, package, Python, docs, example and signals counts unchanged. Recount: `grep -rhoE '^func Test[A-Za-z0-9_]*\(' --include='*_test.go' go | wc -l` (likewise `Fuzz`/`Benchmark`), `ls -d go/internal/*/ | wc -l`, `grep -rhoE '^[[:space:]]*def test_' --include='test_*.py' tests | wc -l`, `grep -c '^  b0la-hunt3r' docs/cli-catalogue.md`, `find go -name '*.go' | wc -l`. README badge + Tests bullet brought to these numbers; dated historical snapshots left untouched (DESIGN/release-checklist snapshots still carry the 17:28 numbers).
- **Pending-push manifest regenerated** (goal `hidden_files/runs/pending-push-2026-12-23-evening.md`, 9 pieces, cutoff mtime after 2026-12-23 15:58 UTC, last recorded pushed head `3a01af4`): `*.test` binaries and scratch probe files (`zz_probe*`/`probe_ak*`) are excluded — 4 probe files changed in the window (deserial, existoracle, pageable, searchfilter; 5 test functions, still counted in the local-tree total above) do not ship in this push. Touched packages `clipboardguard`/`fetchguard`/`proofcontract` pass `go test -count=1` (go1.23.4); no full-suite pass claim — parent verifies the suite and the landed ledger before pushing. Local only — not pushed.

## 2026-12-23 (memo-cache hardening + recount, local-only) — caches no longer retain secrets verbatim

- **Memo caches hardened (adversarial review)**: the process-lifetime memoisation caches capped entry count only, so (a) a folded/token/ID path segment, sensitive field name or detail word was retained verbatim as a map key — the redaction boundary defeated in memory — and distinct values could fill the cap ahead of the repeatable vocabulary the caches exist for, and (b) 50,000 hostile keys of unbounded length were not a memory bound. Shared helpers in `internal/models/template.go` now govern every cache (`models` fold, `signals` word, `fieldvis`/`secondpath` sensitive-name): `MemoKeySafe` (≤256 bytes, not token/email/UUID/ObjectId/numeric-shaped) keys store verbatim via `MemoStore` (atomic slot reservation, so the cap is hard under concurrency; key cloned so a substring cannot pin its parent URL/body); unsafe/oversize keys memoise only their verdict under a truncated SHA-256 hash key (`MemoHashStore`/`MemoHashLoad`, 16 fixed bytes, verdict/sentinel values only, never the key itself). `filepickerguard`'s shadow-regexp cache, previously unbounded on the assumption every caller passed a constant, now caches only the fixed picker names; any other name compiles uncached.
- **Tests**: 14 new memo-cache tests (`memo_cache_20261223_test.go` in `models` (8), `signals` (3), `fieldvis`, `secondpath`, `filepickerguard` (1 each)) pinning: secret/ID/oversize keys never retained verbatim, hash-memoised verdicts still served, ordinary vocabulary still memoised (perf fix kept), and the hard cap under concurrency.
- **Recount (2026-12-23 17:28 UTC, grep-verifiable)**: 8,453 Go test functions, 187 fuzz targets, 101 benchmarks, CLI 197 (`round2-plan`; 198 catalogue usage lines incl. `<target-url>`), 214 internal packages (215 with `cmd`), 158 Python test functions, 2,130 Go files (1,729 `*_test.go`), 26 `docs/*.md`, 181/181 `examples/**/*.json` parse, 152 `*-sample-export.json` fixtures, signals roll-up 153 `Analyze` calls. Supersedes the 16:48 UTC snapshot below (8,423 / 187 / 101 / CLI 197): +30 tests (14 memo-cache + 12 identities/methodmix review + 4 evidence/signals race-sweep), +9 Go files (all test files); fuzz, benchmark, CLI, package, Python, docs, example and signals counts unchanged. Recount: `grep -rhoE '^func Test[A-Za-z0-9_]*\(' --include='*_test.go' go | wc -l` (likewise `Fuzz`/`Benchmark`), `ls -d go/internal/*/ | wc -l`, `grep -rhoE '^[[:space:]]*def test_' --include='test_*.py' tests | wc -l`, `grep -c '^  b0la-hunt3r' docs/cli-catalogue.md`, `find go -name '*.go' | wc -l`. README badge + Tests bullet and the DESIGN counts snapshot brought to these numbers; dated historical snapshots left untouched. No Go toolchain in this lane, so no suite-"passing" claim is made — parent session verifies the suite before push. Local only — not pushed.

## 2026-12-23 (release-checklist + Week 5 audit update, local-only) — honest status refresh, no claim upgraded

- **`docs/release-checklist.md`** brought from 2026-12-22 to 2026-12-23 evening: proof-contract schema v2 + `ConfirmTwiceBound` read binding, shared-by-design/systematic-refusal/pack-seal hardening, DVGA operator runbook, Autorize harness dialects/uncertain-sensitivity/seal verification, CLI 197 (`round2-plan`, planning only), demo offline dry-run re-verification (live core NOT re-run — lab ports down), `differcorpus` 60→86 pairs, `client-report --taxonomy` wiring, identities/methodmix review. Blockers stay unchecked: real DVGA, real Autorize, held-out calibration, licensing, install/distribution, demo video, pre-release safety review, first client. Recount 17:27 UTC (8,453 Go test functions / 187 fuzz / 101 benchmarks / CLI 197 / 214 internal packages) is grep-only with other lanes still landing; no Go toolchain in this lane, no suite-pass claim — parent verifies/recounts before push.
- **`docs/week5-fp-audit.md`** updated 2026-12-23: residual HTML/form-`;` normalisation, corpus 86 pairs (author-labelled synthetic, not field precision; stale "60 pairs" quotes remain in README/`docs/client-deliverables.md`), mutation round 2 planning-complete but **not live-executed**, profile wiring verified unchanged (`similarity`/`existoracle` still legacy `NormalizeBody`, deliberate), still open: HTML-in-JSON-strings, analytics measurement IDs as content, soft200 `duration_ms` keys (safe direction), multipart → Auto. Every FP-killer is triage-only or downgrades toward INCONCLUSIVE; none exercised against a live third-party target today.
- Docs only, no code, no new CLI. Local only — not pushed.

## 2026-12-23 (adversarial review of Lane AA/AI, local-only) — identities/methodmix bypasses closed

- **Identities — same principal across carriers**: the distinct-credentials check keyed on the whole name=value pair, so the same token as `Authorization` on one label and a session cookie (or `PHPSESSID`, `authToken`, `X-User-Token`, underscore/case/`__Secure-` spellings, bare/`Token`-scheme Authorization, attribute-tail/percent-encoded/padding cookie spellings) on the other loaded as two accounts. Principal sharing now keys on the credential value under any principal carrier; principal cookie/header name detection widened (`*-token` headers, token/auth/remember/logged-in cookies; CSRF and `token_type`-style metadata excluded, shared app API key still allowed, one identity carrying its own token twice still loads).
- **Identities — containment exact at any count**: the 128-owner per-pair cap could be saturated with filler identities so a contained pair was never compared; replaced with representative-pair + rarest-pair candidate indexes (exact, no cap; 140 distinct principals sharing one app key still load). Empty/scheme-only credentials refuse at load and in `CheckFunctionRoles` (material-less or empty-label hand-built sides too; role-test helpers now carry fake material). Unread-auth fields refuse in plural/separator/camelCase/compound spellings (`tokens:`, `api-key:`, `session_cookie:`, `client_secret:`) and the YAML merge key `<<` refuses instead of silently dropping merged material. Styled-letter labels (math bold, circled, small caps, long s, dotless i) refuse/fold as duplicates. Non-ASCII and cookie quote/backslash values refuse (Go's cookie writer strips those bytes, so sent != configured).
- **Methodmix — encoded secrets and route folding**: secret-shape detection now normalises percent-encoding (bounded), fullwidth and zero-width splices before the prefix check (double-encoded/fullwidth `sk-live-…` segments printed verbatim before), prefix list widened (`whsec_`, `pk_live`, `xapp-`, …), long digit/underscore "verbs" and bare auth words (`TOKEN <secret>`) are not inventoried, unicode line separators/format chars strip from templates, and a hand-built asymmetry/open entry with no unusual success no longer prints the served-method sentence. Single-trailing-digit route segments (`oauth2`, `phase1`, `v2beta`) no longer fold to `{id}` and merge distinct routes (separator IDs like `cust_1` still fold); version segments pair across case (`V2.0`/`v2.0`).
- **Tests**: 12 new tests (`identities_review_20261223_test.go`, `methodmix_review_20261223_test.go`; fake canaries assembled at runtime). Containment algorithm cross-checked against brute force in a Python simulation (3,000 random cases) and the cap-saturation construction. No Go toolchain in this lane, so no suite-pass claim — parent verifies; counts snapshots above predate these tests. Local only — not pushed.

## 2026-12-23 (final recount, local-only) — counts snapshot superseding Lane H

- **Final counts recount (docs only, no code, 2026-12-23 16:48 UTC, grep-verifiable)**: 8,423 Go test functions, 187 fuzz targets, 101 benchmarks, CLI 197 (`round2-plan`; 198 catalogue usage lines incl. `<target-url>`, dispatch-table named cases == catalogue names == 197, no drift either way), 214 internal packages (215 with `cmd`), 158 Python test functions, 2,121 Go files (1,720 `*_test.go`), 26 `docs/*.md` (index lists the other 25), 181/181 `examples/**/*.json` parse, 152 `*-sample-export.json` fixtures, signals roll-up 153 `Analyze` calls. Supersedes the Lane H 16:05 UTC snapshot below (8,367 / 186 / 99 / CLI 197; +56 tests, +1 fuzz target, +2 benchmarks, +23 Go files, +1 docs page and +1 example JSON since — the DVGA operator runbook and its anonymous-leg sample; CLI, package, Python, sample-export and signals counts unchanged). Recount: `grep -rhoE '^func Test[A-Za-z0-9_]*\(' --include='*_test.go' go | wc -l` (likewise `Fuzz`/`Benchmark`), `ls -d go/internal/*/ | wc -l`, `grep -rhoE '^[[:space:]]*def test_' --include='test_*.py' tests | wc -l`, `grep -c '^  b0la-hunt3r' docs/cli-catalogue.md`, `find go -name '*.go' | wc -l`, `ls docs/*.md | wc -l`, `find examples -name '*.json' | wc -l`. README badge + Tests bullet (and its stale "full list of all 196" command-line intro, now 197) and the DESIGN counts snapshot brought to these numbers; every `examples/` file is named in `examples/README.md`. Dated historical snapshots (Lane H, wave-21D/13D and earlier) left untouched as history. No Go toolchain in this lane, so no suite-"passing" claim is made — parent session verifies the suite before push. Local only — not pushed.

## 2026-12-23 (Autorize harness, local-only) — CSV dialects, uncertain sensitivity, sealed-truth CLI verification

- **CSV dialects**: Windows-1252 verdict sheets (Excel Western-locale smart quotes/NBSP/accented notes) now transcode and import identically to UTF-8 (`internal/autorizeimport/dialect.go` `transcodeCSVText`; undefined cp1252 bytes refuse; JSON and sealed ground truth stay strict UTF-8, kept columns still pass strict ASCII/vocabulary checks, credential columns still refuse), and an Excel `sep=` directive after leading blank lines is honoured with exact error line numbers.
- **Uncertain bucket**: every `ScoreVerdicts` result now carries the protocol-§4 sensitivity rows (`UncertainSensitivity`: `triage_flag` primary with triage-flag count + flags-per-TP, `excluded`, `as_negative`; Markdown section + `uncertain_sensitivity` JSON; undefined metrics stay null, missing stays missing in all rows) so the headline treatment is pre-registered in the output, not chosen after seeing numbers. Primary TP/FP/TN/FN/uncertain counts unchanged.
- **Sealed truth**: `autorize-import --truth-seal <sha256>` / `--manifest-seal <sha256>` verify the recorded pre-run seal before any score prints (either truth source; manifest seal also gates `--emit-truth`); mismatch/malformed seal = exit 2, no score, supplied value never echoed. Usage updated in binary help, package header and `docs/cli-catalogue.md`. No new CLI.
- **Tests**: 5 new tests (`harness_20261223_test.go`, `autorize_seal_cmd_20261223_test.go`). No Go toolchain in this lane, so no suite-pass claim — parent verifies. **Real Autorize still not run (no Burp on this VM); preparation only, no benchmark result.** Local only — not pushed.

## 2026-12-23 (DVGA operator prep, local-only) — runbook, anonymous-leg examples, preflight checklist

- **DVGA operator runbook** (`docs/dvga-operator-runbook.md`, new; docs/examples only, no code, no DVGA downloaded or run): single operator page consolidating the scattered prep — hard gate (no download/build/start without the operator's explicit go-ahead; command injection by design, tool never starts it), the five judged paths and their proof shapes, the twelve-item preflight checklist item-by-item (7 config-derived + 5 operator-attested, IDs verified against `internal/dvgaprobe/preflight.go`), operator-side prep the probe cannot check (gitignored `0600` identities, marker handling, stop conditions), exit codes (1 reportable / 0 none / 2 setup refusal, no judging traffic), and the `labs/verification/` record required before any third-party GraphQL claim, with defended/candidate paths at equal prominence.
- **Anonymous-leg labelling examples**: full cross-account × anonymous truth table (anonymous CONFIRMED is `unauthenticated_disclosure`/`unauthenticated_*`, never BOLA, even beside a cross-account confirmation; BOLA requires a clean anonymous refusal; unjudgeable anonymous leg = candidate, label withheld; both refused = defended) plus `examples/dvga-anonymous-leg-labelling-sample.json` — 6 illustrative rows in the exact `gql-live --dvga-url --json` shape covering every classification and all three unauthenticated classes, machine-checked against the `classifyLegs` truth table. Fixtures, not a run.
- **Wiring**: `docs/index.md` lists the runbook (26 `docs/*.md`), `docs/graphql-live-lab.md` runbook section and `docs/graphql-confirmation-prep.md` point to it, `examples/README.md` names the sample (181 `examples/**/*.json` parse). Counts snapshots elsewhere predate this page/sample — parent recounts before push. Real DVGA still not run; third-party GraphQL proof still open. Local only — not pushed.

## 2026-12-23 (demo/pitch verification, local-only) — claims re-checked, offline demo dry-run

- **Demo script + pitch verified against the current tree (docs only, no code)**: fresh binary built; every offline demo command dry-run as written and matched its documented expected output/exit code — `validate-config` (both lab files), `taxonomy` (5 findings, 4 classified), `soft200-judge` (enforced, exit 0), `negtest --workflow` (2 cases, 4 files mode 0600), `report-lint` + `--sarif` (PASS, exit 0), `verify-pack` seal/verify/tamper (5 files, exit 0/0/1), `client-report` on the recorded 2026-12-16 pack (1 confirmed, 2 matrix checks), `evidence-index`, `gql-paths`, `bench-manifest`, `profile-diff`, `gql-live --mode partial` (7 read CONFIRMED / 7 NOT_CONFIRMED / 2 mutations CONFIRMED of 16), `delete-live --all` (4/4/10 of 18, exit 0), `round2-plan` sample (17 entries, exit 0). Stale claims fixed: Juice identities file now lists 3 identities incl. the admin baseline (was described as alice/bob only); `client-report --taxonomy` (wired earlier today) added to demo + pitch with its honest recorded-pack result (0 of 1 classified — identifier location not in pack, never guessed); `round2-plan` (CLI 197) added as a planning-only demo add-on; gql/delete counts sharpened to the dry-run numbers. ML v5 figures (AUC 0.97462, ECE 0.00201, synthetic only) and "no ML flag on client-report" re-verified against the tree; DVGA/Autorize/licensing/first-client remain open per `docs/release-checklist.md`. Live core flow (plant-canary/replay/verify-write/verify-action) NOT re-run: no lab ports (3000/8888) listening at dry-run time, so the script's labelled-fallback path is the current truth — no live claim refreshed. Local only — not pushed.

## 2026-12-23 (taxonomy wiring, local-only) — client-report --taxonomy opt-in

- **Finding-taxonomy section wired into the report (was a library renderer with no caller)**: `client-report --taxonomy` (library `clientreport.Input.IncludeTaxonomy` / `Report.IncludeTaxonomy`, off by default — existing reports unchanged) inserts the taxonomy section after Fix recommendations and before Methodology in both Markdown (`RenderTaxonomySection`) and HTML (`RenderTaxonomySectionHTML`, same counted model). Inputs are the report's confirmed findings only, in severity order, with empty descriptors completed solely from pack-proven fields (`CompleteTaxonomyDescriptor`): identifier location and shared-by-design are never guessed, so a horizontal finding with no location in its pack renders unclassified with the reason shown (function-level/vertical classifies from the pack alone); excluded packs stay in Triage only, never double-listed or counted, and a hand-built Report cannot promote a refused pack (verdict re-checked at render). Full family labelling still needs complete descriptors via the `taxonomy` command. Duplicate `--taxonomy` / `--taxonomy=yes` are usage errors (exit 2). Usage updated in binary help, package header and `docs/cli-catalogue.md` (parity test green); reading guide in `docs/client-report.md`. 4 new tests (`taxonomy_wiring_20261223_test.go`, `client_report_taxonomy_cmd_20261223_test.go`). No new CLI. Local only — not pushed.

## 2026-12-23 (Lane H, local-only) — docs/examples accuracy audit vs CLI 197

- **Counts recount (docs only, no code, 2026-12-23 16:05 UTC, grep-verifiable)**: 8,367 Go test functions, 186 fuzz targets, 99 benchmarks, CLI 197 (`round2-plan`; 198 catalogue usage lines incl. `<target-url>`, dispatch-table named cases == catalogue names, no drift either way), 214 internal packages (215 with `cmd`), 158 Python test functions, 2,098 Go files (1,701 `*_test.go`), 25 `docs/*.md`, 180/180 `examples/**/*.json` parse, 152 `*-sample-export.json` fixtures, signals roll-up 153 `Analyze` calls. Supersedes the 2026-12-22 17:17 UTC wave-21D snapshot below (7,985 / 184 / 99 / CLI 196; package, Python, docs-page and signals counts unchanged). Recount: `grep -rhoE '^func Test[A-Za-z0-9_]*\(' --include='*_test.go' go | wc -l` (likewise `Fuzz`/`Benchmark`), `ls -d go/internal/*/ | wc -l`, `grep -rhoE '^[[:space:]]*def test_' --include='test_*.py' tests | wc -l`, `grep -c '^  b0la-hunt3r' docs/cli-catalogue.md`, `find go -name '*.go' | wc -l`. README badges + Tests bullet and the DESIGN counts snapshot brought to these numbers; `docs/architecture.md` 214-package / 197-command counts already matched (package count re-dated); `docs/pitch.md` claims table audited — evidence files exist, 16 GraphQL judged paths and 18 `DeleteLabModes` verified in code/docs, ML v5 figures consistent with `docs/demo-script.md`/`docs/client-report.md`, no stale CLI/test numbers there; every `examples/` file is named in `examples/README.md` and local Markdown links in README/pitch resolve. Dated historical snapshots (wave-13D/21D and earlier) left untouched as history. Snapshot only — other lanes were still landing when counted, so the parent recounts before push and these numbers must not be quoted as final; the test count moved 8,308 -> 8,362+ during this audit alone. No Go toolchain in this lane, so no suite-"passing" claim is made — parent session verifies the suite before push. Local only — not pushed.

## 2026-12-22 (evening waves, local-only) — hardening: client report, Autorize import, mutation operators, DVGA preflight, safefile

- **Secret-scan literal fix (wave 21B, test fixtures only, no behaviour change)**: scanned every file touched in the last 36 hours (the unpushed evening tree; gitignored `labs/identities*.yaml` lab tokens and `REDACTED-…` example placeholders excluded as already-safe) for provider-shaped literals — GitHub/Slack/AWS/OpenAI-style prefixes, JWT segments, `ya29.` and PEM `BEGIN … PRIVATE KEY` headers. 32 fake fixture literals across 5 test files (`clientreport/scrub_gate_wave4c_20261222_test.go`, `differ/wave4c_perf_20261222_test.go`, `differ/wave13a_20261222_test.go`, `tenantid/tenantid_hardening_wave5a_test.go`, `sri/sri_hardening_20261219_test.go`) are now assembled at runtime by string concatenation (`"gh"+"p_…"`, `"ey"+"J…"`, `"-----BEGIN "+"…"`, …) with byte-identical runtime values, so no complete credential-shaped string sits in the evening diff for a secret scanner to flag. Re-scan of the same window: 0 hits. Affected packages vetted and tested (`clientreport`, `tenantid`, `sri` full packages pass; the touched `differ` tests pass — one unrelated timing-ratio perf test flaked under load). Older, already-pushed hardening fixtures still contain provider-shaped fakes (402 pattern hits / 103 files by the same scan, mostly `sk-live-FAKE…` canaries) — left untouched in this wave; a whole-tree sweep is a separate decision. Local only — not pushed.

- **Counts final snapshot (wave 21D, docs only, no code, 2026-12-22 17:17 UTC, grep-verifiable)**: 7,985 Go test functions, 184 fuzz targets, 99 benchmarks, CLI 196 (unchanged; 197 catalogue usage lines incl. `<target-url>`), 214 internal packages (215 with `cmd`), 158 Python test functions, 1,988 Go files (1,601 `*_test.go`), 25 `docs/*.md` (index lists the other 24), 179/179 `examples/**/*.json` parse, 151 `*-sample-export.json` fixtures, signals roll-up 153 `Analyze` calls. Supersedes the wave-13D 16:36 UTC snapshot below (7,838 / 183 / 98; +147 tests, +1 fuzz target, +1 benchmark since, from the intervening evening lanes; package/CLI/Python/example counts unchanged). Recount: `grep -rhoE '^func Test[A-Za-z0-9_]*\(' --include='*_test.go' go | wc -l` (likewise `Fuzz`/`Benchmark`), `ls -d go/internal/*/ | wc -l`, `grep -rhoE '^[[:space:]]*def test_' --include='test_*.py' tests | wc -l`, `grep -c '^  b0la-hunt3r' docs/cli-catalogue.md`, `find go -name '*.go' | wc -l`. README badge + Tests bullet and the `docs/benchmarks.md` benchmark-count note brought to these numbers; `docs/architecture.md` 214-package / 196-command counts already matched. Two recounts a minute apart agreed and the tree's last code edit preceded the snapshot, but no Go toolchain in this lane (`go: command not found`), so no evening suite-"passing" claim is made — parent session verifies the suite, and recounts if any lane lands after this snapshot, before push. Local only — not pushed.

- **Tutorial stale client/plant lines + plant-canary flag catalogue (wave 20D, docs/usage only, no behaviour change)**: `plant-canary --out-export <export.json>` was accepted in code (`write_cmd.go` parseFlags) but omitted from every usage surface — now listed in the binary usage, package header comment, per-command usage and `docs/cli-catalogue.md` (README quick line too), so catalogue == printed usage stays pinned by `TestUsageListsEveryCommand`. `docs/tutorial.md` §15.1 expected output corrected to the current path-free lines (`raw marker in the marker file`, `owner export written` — paths no longer echoed) and the old "usage line omits `--out-export`" quirk note retired (remaining accepted-but-unlisted flags named: `authz-matrix --workers`/`--md-out`/`--store`, `verify-write --json-out`); §22 client-report line re-run against a fresh binary (`client report written (1 confirmed finding(s), 2 matrix check(s))`, exit 0, no `--out` path echoed) and its description brought to the evening executive summary (highest severity, what-this-means, fix-first, still-open, recommended decision, priority fix-recommendations + closure rule). No new CLI (still 196). Local only — not pushed.

- **Replay class honesty (wave 19A, final hardening)**: the wave-8A leftover in `replay_cmd.go` — it cleared the finding class only beside NOT_CONFIRMED, so an INCONCLUSIVE replay exported the oracle's would-be class in `--json-out` rows (`object_read` when the second clean run did not reproduce, `cache_leak` after the cache-control downgrade). Replay rows now use the shared `honestClass` (only CONFIRMED earns a class, parity with matrix/action/write), and `reportable` is gated on CONFIRMED for the row, summary count and evidence pack. 3 regression tests (`wave19a_replay_class_honesty_test.go`: flaky-inconclusive and cache-leak-inconclusive export no class/reportable/candidate, failing-first; confirmed keeps `object_read`, defended exports none). Local only — not pushed.

- **Client report**: executive-summary + fix-recommendation helpers shared by Markdown/HTML renderers (`internal/clientreport/summary.go`, language discipline: confirmed capability with test identities, not evidence of real-data access); HTML accessibility fixes (row headers etc., `docs/report-accessibility.md`, `docs/client-report.md`).
- **Client-report executive-summary hardening (wave 16B)**: unknown/hand-built severities are labelled unrecognised/unranked (never a blank highest line, never echoed to spoof a fix-first entry); fix-first and capability order are severity priority even for an unsorted hand-built report (original F labels kept); fix-first titles are scrubbed on their own, quoted, separator-neutralised and truncated so a title cannot spoof another entry or let whole-line header redaction eat the entries after it; the no-findings next step names every open bucket (reportable/candidate/inconclusive/other-unclassified/excluded) instead of the first match; still-open "none" now qualifies that row-to-pack correspondence is not recorded. 9 regression tests (`hardening_wave16b_20261222_test.go`), failing-first. Local only — not pushed.
- **Replay-plan + GraphQL inventory hardening (wave 18B)**: drafted GraphQL envelopes refuse credential/canary VALUES in innocuously named variables and inline string literals (inert `basic-auth` still drafts); auth root verb phrases (`authenticateUser`, `logInUser`, `signInUser`, `authentication`) refuse while `author`/`signage` draft; GraphQL endpoint dedupe/snapshot pairing folds host case/trailing dot/default port/query order; drafted URLs strip Basic and double-percent-encoded credential names/values; an encoded slash (`/notes/42%2Fexport`) no longer invents an export action or parent-object set (fail closed); peer swap matching ignores ordinary query strings. GraphQL inventory: bare/directive inline fragments without a type condition contribute root fields; a refused-only global ID no longer becomes `node_global_id_served` via a plain served sibling; `ID`/`Id`/`IDs`/`IDS` names, list values under a singular id name and `[ID!]!` defaults harvest; variable/global IDs attribute only to roots whose subtree uses the variable (input-object and fragment-spread roots included), so a sibling root no longer inherits a cross serve. 10 regression tests, failing-first. Local only — not pushed.
- **Autorize/benchmark prep**: verdict-CSV dialect handling (`internal/autorizeimport/dialect.go` — semicolon/TSV/pipe/UTF-16LE/full-width, header-driven conservative detection), ground-truth derivation hardening, sealed bench-manifest verification (`internal/benchmanifest/seal.go` `VerifySeal`, validates before verifying). Real Autorize run still not done.
- **Mutation round 2 operators** (`internal/mutation/round2_operators_20261222.go`): ID-swap variants (all-locations, duplicate-param, JSON type flip, double percent-encode, case-flip), method-override tunnelling (safety class follows target verb), header probes — planning only, gated like round 1.
- **DVGA/GraphQL prep**: operator-attested preflight checklist (`internal/dvgaprobe/preflight.go`, `docs/graphql-confirmation-prep.md` §0) and `gql-live` parser hardening. Preparation only — real DVGA/third-party GraphQL still not run, no confirmation claimed.
- **gqllab introspection/directive hardening (wave 15A)**: the standard `getIntrospectionQuery` shape now answers in every mode (description, `subscriptionType`, `types[].fields`, `fields/enumValues(includeDeprecated:)`, `inputFields`, `interfaces`, `enumValues`, `possibleTypes`, `ofType` wrappers with typed args, directive `args`/`isRepeatable`; `@skip`/`@include` locations corrected to `FIELD`), selection-guided with a payload-node budget so `types{fields{type{...}}}` branching refuses whole before any sibling executes; Boolean-position variables (`@skip`/`@include`, `includeDeprecated`) declared non-Boolean refuse even when the envelope supplies a JSON boolean. Controlled local lab only — no third-party GraphQL claim.
- **Evidence integrity**: new `internal/safefile` (214th internal package; `O_NOFOLLOW|O_NONBLOCK` pack opens, symlink/FIFO swap refusal), evidence-manifest artefact allowlist (refuses sealing stray/incomplete packs), `packverify`/`evidenceindex` hardening.
- **Proof-core hardening**: oracle + stateverify (write/private-value/markerless-delete), scope, recorder headers, canary and replay reviewer-wave fixes with regression tests.
- **Security/guardrails consistency (wave 15D, docs only, no code)**: `docs/security.md` brought to the 2026-12-22 tree — recorder/owner exports are `0600` not `0644`; the stale "nothing checks read/write/restore name the same object" limit replaced with the actual pre-traffic URL-shape binding (same scheme/host, equal/child-under-id path, nested swap, GraphQL body ID; routing/collection-read residual stated); proof-command table completed (`delete-live`, `verify-pack`/`safefile`, `negtest`, offline `taxonomy`/`report-lint`/`soft200-judge`/`profile-diff`; `gql-live --dvga-url` external-code gate: loopback + `--allow-writes` + operator ack + preflight, amplification caps bound the in-process lab only); markerless-delete exception named in the scope guard; operator rules 11–12 (DVGA gate, offline deliverables are client data, sealed ≠ authentic). Cross-doc absolutes that contradicted the threat model softened to match it: README Guardrails ("secrets stay out of exports"/"non-destructive"/"every request is logged" → auth-material + verbatim URL/body gap, opt-in/canary-bound scope with `replay`/`verify-action` unbound, replayable packs; default scope = loopback hosts, host not endpoint), `docs/architecture.md` guardrails + `replay`/`stateverify` rows, `docs/write-verification.md` safety contract (method-name gate, canary binding scope), `docs/release-checklist.md` safety checkbox, `docs/client-report.md` pattern-based scrub qualifier, `docs/pitch.md`/`docs/demo-script.md` credential wording, `docs/index.md` security entry. Verified against code (`stateverify` binding, `recorder.DumpExchanges` 0600, `safefile`, `dvgaprobe` loopback/preflight, negtest/verify-pack modes, `go.mod` single require); local links in edited files resolve, security table columns check. Local only — not pushed.
- **Docs/examples consistency (wave 3D)**: CLI catalogue = dispatch table = 196 named subcommands (+ `<target-url>` usage line); `docs/index.md` lists every other `docs/*.md` (24 of 25; the index does not list itself); every `examples/` file besides `examples/README.md` itself is named in that README, all 179 `examples/**/*.json` parse; local Markdown links in README/CHANGELOG/DESIGN/docs/examples resolve (wave-12D recheck: 61 local links, 0 broken, code spans/fences excluded). Wave 6C examples smoke (fresh binary): all 15 documented `examples/README.md` commands exit 0, all 151 `*-sample-export.json` fixtures run exit 0 under their documented subcommand (bulk/shadow with their `--spec`), and the 2026-12-22 commands (taxonomy/negtest incl. `--workflow`/`--json`, report-lint incl. `--sarif` pass+fail, soft200-judge, verify-pack seal/verify/tamper, profile-diff equal+different) match `docs/tutorial.md` §25 expected output/exit codes; `report-lint` was the only one of the six without a bundled fixture, so `examples/reportlint-sample.json` was added and the tutorial now uses it instead of a heredoc.
- **Counts (wave-13D recount, 2026-12-22 16:36 UTC, grep-verifiable)**: 7,838 Go test functions, 183 fuzz targets, 98 benchmarks, CLI 196 (unchanged; 197 catalogue usage lines incl. `<target-url>`), 214 internal packages (215 with `cmd`), 158 Python test functions. Recount: `grep -rhoE '^func Test[A-Za-z0-9_]*\(' --include='*_test.go' go | wc -l` (likewise `Fuzz`/`Benchmark`), `ls -d go/internal/*/ | wc -l`, `grep -rhoE '^[[:space:]]*def test_' --include='test_*.py' tests | wc -l`, `grep -c '^  b0la-hunt3r' docs/cli-catalogue.md`. Snapshot only — other evening lanes were still landing, so the parent recounts before push and these numbers must not be quoted as final. Full-suite PASS was verified for the morning tree (7,534 tests, 214 packages); the evening tree's suite re-run was not available in the docs wave (no Go toolchain there), so no evening "passing" claim is made here — parent session to verify before push.
- **Pitch/demo final polish (wave 7D, docs only, no code)**: new `docs/pitch.md` one-pager — problem, proof standard, proven-live table (read/write/BFLA/delete with evidence files), controlled-lab GraphQL/delete labelled engine-only, not-proven list on its face (no client/production deployment, no third-party GraphQL, no Autorize head-to-head, synthetic-only ML, licensing undecided, no completeness claim), scoped-pilot offer with closure rule, objection answers, 30-second spoken version. `docs/demo-script.md`: core 0:00–5:00 vs add-ons timing stated honestly (add-ons extend past five minutes unless swapped), tangled ML-add-on/close paragraph untangled, pitch cross-linked; `docs/index.md` lists the pitch. No test/CLI counts quoted in the pitch (volatile across waves).
- **Docs/architecture/catalogue consistency (wave 8D)**: the catalogue claimed to be generated from the binary usage but 5 of 197 usage lines had drifted (catalogue was right: `draft-plan --peer`, optional `authz-matrix --marker-file`, `verify-write` markerless-delete mode, `ml-export --v2`, `gql-live --dvga-url` mode) and both surfaces omitted real flags (`analyze --sarif`, `verify-action` body/header/expect-absent/restore/allow/json-out, `plant-canary` allow/create-method/force, `authz-matrix --allow`, `verify-write` allow/write-body/restore/post-reads/settle-ms, `autorize-import --emit-truth` mode). Binary usage, package header comment and `docs/cli-catalogue.md` now carry the same complete lines; `TestUsageListsEveryCommand` additionally pins catalogue == printed usage line-for-line in order, the `docs/architecture.md` command-group table (per-row counts, exact dispatch set, total 196) and `docs/index.md` listing every other `docs/*.md` (stale "true count is 92" test comment corrected). `docs/architecture.md` gains the client-deliverables/triage layer (CLI 191–196 packages, data-flow nodes, `safefile` pack opens) it previously only listed in the command table. No new CLI, no behaviour change beyond usage text. Go toolchain unavailable in this lane, so the strengthened test is parent-verified, not claimed passing here.
- **Release-checklist/demo consistency (wave 10D, docs only)**: `docs/demo-script.md` now shows explicit `plant-canary --create-method POST`, the current `client-report` output line (path not echoed), `negtest --workflow` (fourth artefact `bola-negative.yml`), `report-lint` on the bundled `examples/reportlint-sample.json` incl. `--sarif` (heredoc removed), the full soft200 output line and verify-pack tamper/safefile wording; claims table labels DVGA preflight and `autorize-import` parsing as preparation only. `docs/release-checklist.md` records the same (workflow/SARIF/sample, evening hardening with no new CLI — still 196, Autorize-import/DVGA-preflight prep) and labels the 2026-12-10/11 coverage snapshots historical. Offline add-on + client-report commands re-run against a fresh binary with the documented exit codes; live segments unchanged, still labelled by recorded proof dates.
- **Evening-entry verifiability audit (wave 12D, docs only, no code)**: every concrete path named in this entry was checked to exist (`internal/clientreport/summary.go`, `internal/autorizeimport/dialect.go`, `internal/benchmanifest/seal.go` with `func (m Manifest) VerifySeal`, `internal/mutation/round2_operators_20261222.go`, `internal/dvgaprobe/preflight.go`, `internal/safefile/` with `O_NOFOLLOW|O_NONBLOCK` in `safefile_unix.go`, plus the named `docs/`/`examples/` files); 179/179 `examples/**/*.json` parse, 151 `*-sample-export.json` fixtures present, 61 local Markdown links resolve with 0 broken, catalogue carries 197 usage lines (196 named + `<target-url>`). Stale wave-8D counts (7,753 tests / 179 fuzz) replaced by the timestamped wave-12D recount above with its exact commands; "lists every" claims corrected to exclude the listing file itself. No Go toolchain in this lane (`go: command not found`), so no suite-pass claim is added — parent verifies before push.
- **Examples/docs final smoke (wave 11D, fresh binary built 16:34 UTC)**: all 15 documented `examples/README.md` commands exit 0; all 151 `*-sample-export.json` fixtures exit 0 under their documented subcommand (bulk/shadow with `--spec`; the 10 grouped-bullet fixtures — cache-deception/cors-preflight/debugpath/graphql/host-inject/jwt-alg/oauth/proto-pollution/sensitive-file/xxe — run under the subcommands their cmd tests pin); 179/179 `examples/**/*.json` parse, every `examples/` file/dir besides the README itself is named in it, `docs/index.md` lists the other 24 `docs/*.md`, 65 local Markdown/HTML links resolve (29 files, code excluded), printed usage == `docs/cli-catalogue.md` line-for-line (197 lines, 196 named), `TestExamplesParseAndDocumentedCommandsRun` + `TestUsageListsEveryCommand` PASS, `gofmt -l` clean, Python `compileall` clean. Tutorial/demo single-line offline commands: 36/40 exit 0, the 4 non-zero are documented sequence/expected exits (plan-lint warning exit 3, verify-pack needs its `mkdir`/`cp` setup then seal+verify exit 0 with the documented chain hash, profile-diff different exit 1). Fixes: README Go-tests badge/body were stale (7,655/7,753, 179 fuzz) — now 7,838 tests / 183 fuzz / 98 benchmarks / 214 internal packages, wave-11D snapshot 16:35 UTC (parent recounts before push; wave-12D's 16:30 recount above already superseded in the same evening); tutorial plan-lint paragraph now mentions both warnings (settle polling + no `restore_url`, exit 3). Only literal secret shape in examples/docs is the intentional fake `AKIA`+16×`Z` in `examples/apikeyleak-sample-export.json`. No code change, no new CLI.
- **Tutorial evening commands smoke (wave 14D, docs only, fresh binary)**: every offline `docs/tutorial.md` command re-run — §§1–14 inventories/signals/html/calibrate/bench/proof-contract exit 0 with documented counts (bench counts 9/3/2, timing machine-local), `validate-config` x2, `plan-lint` juice plan exit 3 with both documented warnings + §18.1 function plan `OK (2 checks, no problems)`, `similarity-bench`, `client-report`, `gql-paths`, `bench-manifest`, `autorize-import` (plain/`--truth`/`--truth-from-manifest --emit-truth` seal to stderr), `delete-live --all` (18 modes) and `gql-live --mode partial` (16 paths) exit 0, §25 chain exact (taxonomy, negtest plain+`--workflow` 0600 artefacts + overwrite refusal exit 2, report-lint PASS/`--sarif` pass+fail `missing_canary_proof` exit 1/both-flags exit 2, soft200 enforced, verify-pack seal+verify chain `9a6cde84…` + tamper exit 1, profile-diff equal exit 0/different exit 1). Live §§15–20 not re-run (labs down; `verify-action` correctly INCONCLUSIVE `admin_baseline_failed` exit 3, no low-privilege traffic). Drift fixed in the tutorial: §1 piileak quiet signal is now `piileak_pii_field`/`owner_email` (was value-shape), §2 report.html 6,494 bytes (was 5,738), §15 `validate-config` prints no path and juice file has 3 identities incl. seeded `admin` (was 2/no-admin), §17/§24 delete proof is the 2026-12-21 feedback+basket confirmation with address/card/crAPI defended (was "still outstanding"/not-proven), §18.1 matrix-function shape is test-lab-verified only (standalone §19 is the live proof), §19 rewritten from the 2026-12-16 no-admin refusal to the recorded 2026-12-17 CONFIRMED BFLA command incl. `--expect-contains`, §21 similarity corpus 30 cases (10/20, was 27) and 10 indeterminate negative shapes (was 9), §22 client-report line no longer echoes the output path. No code change, no new CLI.
- **Benchmarks evening numbers verification (wave 16D, docs only, no code behaviour change)**: every number in `docs/benchmarks.md` re-checked against the evening tree — deterministic counts verified in code/fixtures (similarity corpus 30 = 10/20 with pinned TP6/FP11/FN4/TN9+2 vs oracle TP9/FP0/FN1/TN10+10, P/R/F1 arithmetic re-derived; GraphQL 14 read + delete + update = 16 judged; delete lab 18 modes; signals 153 `Analyze` calls; saved recordings crAPI 36 / Juice 10 exchanges; sample-export 9; 179 example JSON parse, largest list 26; catalogue 197 usage lines / 196 named; all ms/exchange and micro-bench ratios re-derive within rounding). Dated timing rows and the 10,051-signal stress count are now labelled snapshots of their day, not current figures: a single run of the 16:11 UTC `signals.test` binary logged 4,802 stress signals, timing discarded (VM load average ≈15, past the 30 s bound — no evening timing quoted; parent re-measures quiet with a fresh binary). Drift fixed: README similarity bullet was still the original 27-case corpus/metrics (now 30, current pinned metrics), micro-bench table names the exact benchmark funcs (reportlint `Lint100` variant unrecorded, flagged), `BenchmarkCollectCrAPI` comment said 50 exchanges (saved pair now 36). Benchmark-function count still moving between lanes (99 at 16:53 UTC vs wave-13D 98) — parent recounts before push. Local only — not pushed.
- **Examples README smoke (wave 17D, evening, fresh binary)**: all 15 documented `examples/README.md` commands exit 0 with their quoted counts re-verified; all 151 `*-sample-export.json` fixtures exit 0 under their documented subcommand (bulk/shadow with `--spec`); 179/179 `examples/**/*.json` parse and every `examples/` file besides `examples/README.md` itself is named in that README. Drift fixed: collection-leak `as_expected` 4 -> 6, plan-lint quote now `plan: OK (2 checks, no problems)`, `negtest --json` clarified (still needs `--out-dir`, suite still written), `similarity-bench-sample-cases.json` note 27-case -> 30-case corpus, and `verify-action-identities.example.yaml` placeholders made distinct opaque values so its own suggested `validate-config` passes instead of tripping the duplicate-credential guard. New `go/cmd/b0la-hunt3r/examples_smoke_wave17d_test.go` (4 tests) pins the recursive inventory/JSON, all 151 fixture runs, the quoted output lines, and the unextracted claims (plan-lint exit-3 warning plan, mutate-plan output == `mutations-sample.json`, proof-contract packs, bench-manifest/Autorize/calibrate sample scoring, report-lint `--json`+`--sarif` exit 2 and flipped-canary exit 1, similarity sample rows). Local only — not pushed.
- **Verdict benchmark oracle TP8 -> TP9 (wave 19D, docs only, no code behaviour change)**: CHANGELOG/DESIGN brought to the current `internal/verdictbench` scorecard already pinned in `TestCorpusMetrics` and quoted in `docs/benchmarks.md`, `docs/tutorial.md` and README (wave 16D re-verification) — corpus unchanged at 30 cases (10 vulnerable / 20 not reportable), Autorize-equivalent similarity baseline (reimplementation — not Autorize, not Burp) unchanged at TP6/FP11/FN4/TN9 + 2 indeterminate, precision 0.353, recall 0.600, F1 0.444; deterministic oracle now TP9/FP0/FN1/TN10 + 10 indeterminate, precision 1.000, recall 0.900, F1 0.947, flags/TP 1.000 (was TP8/FN2, recall 0.800, F1 0.889 in the 2026-12-17 entry below, which stands as that day's record). The one-case move is `vuln-encoded-marker`: since wave 14C the oracle decodes whole-value/token base64 (std/url, padded or not) and hex spellings when hunting canary markers/private values (`encodedTokenMarkers`/`encodedSpellings` in `internal/oracle`, bounded token-length and total-decoded-byte caps), and the reflection/public/baseline controls match the same spellings, so an encoded echo or encoded shared baseline still downgrades instead of confirming. Remaining oracle FN is the vulnerable case with no usable proof token planted/extracted; 10 negative shapes stay indeterminate rather than findings or clean negatives. Offline adversarial corpus only — real Autorize still not run (no Burp), not live-lab numbers, not field precision. Local only — not pushed.
- **Honest gaps unchanged**: real DVGA run, real Autorize benchmark, first client. Local only — **not pushed**.

## 2026-12-22 (daily build, local-only) — client deliverables: taxonomy, negtest CI, report-lint, soft200 judge, pack verify, profile diff

- **Research first**: arXiv:2605.25865 BOLA-in-the-wild (action-level 41.7% of confirmed, 11.9% vertical, GraphQL Global IDs systematic); DVGA `pastes(public:)` resolver pattern; Dec 2026 BOLA tool comparisons ("no tool has a verified detection-rate benchmark" — Autorize semi-manual); soft-200 Autorize false positives; negative-authorization CI suite as best-ROI fix; batch first-element-only ownership checks. Steering: client-payable deliverables around the confirmed finding. Note: goal `hidden_files/research/2026-12-22-research.md`.
- **Taxonomy** (`internal/bolataxonomy`, `taxonomy` CLI 191): operational family classification (direct-object/action-level/graphql-global-id/nested/batch/vertical/unauthenticated) with deterministic precedence, shared-by-design downgrade, severity hint, per-family fix, largest-remainder summary percentages. Informed by arXiv:2605.25865, explicitly not the paper's exact six families. Wired into client-report taxonomy section.
- **Negative-authorization CI tests** (`internal/negtest`, `negtest` CLI 192, `--workflow`): generated Go tests + curl script + JSON manifest + GitHub Actions workflow; owner positive control, unauthenticated and cross-identity legs, canary-absence assertion, tokens/canary from env only, missing env fails (never skips), injection-hardened generation. `internal/packnegtest` converts confirmed evidence packs, skipping non-confirmed/shared with reasons.
- **Report quality gate** (`internal/reportlint`, `report-lint` CLI 193, `--sarif`): CONFIRMED findings must carry canary proof, second clean run, unauthenticated control, evidence refs and fix text; shared-by-design downgrade enforced; placeholder/secret-shaped text fails with redacted locations; SARIF 2.1.0 export.
- **Soft-200 enforcement judge** (`internal/soft200`, `soft200-judge` CLI 194): error-shaped 2xx bodies are enforced, never bypassed; canary proof (min length 8), identical-private-body proof with distinctiveness bar, refusal-status-with-data inconclusive, batch first-element-only pattern judge. Calibration corpus `internal/soft200corpus`: 80 cases, 80/80.
- **Evidence pack integrity** (`internal/packverify`, `verify-pack` CLI 195): packs now seal `manifest.json` (SHA-256 per file + chain hash) at write time; verifier detects tamper/add/remove/rename. Unsigned: integrity, not authenticity.
- **Profile diff** (`internal/differ` profiles + `internal/profilediff`, `profile-diff` CLI 196): content-type normalisation profiles (JSON/HTML/XML/form/text: request IDs, ad slots, tracking params, timings, relative times) — triage only, never identical-private-body proof. Calibration corpus `internal/differcorpus`: 60 pairs, 60/60. Week 4/5 audits: `docs/week4-oracle-audit.md`, `docs/week5-fp-audit.md`; mutation round-2 verb/content-type planning (`internal/mutation`).
- **Reviewer waves**: security review found and fixed soft200 exponential shape walk, negtest shell `--data-binary @file` exfiltration, reportlint secret echo via placeholder match, plus 11 further issues; remaining R1-R6 items then fixed (weak canary, generic identical body, refusal+data, taxonomy unknown fields, new secret shapes). Fuzz: 7 new targets, ~640k execs, 2 further bugs fixed (soft200 envelope error match, differ auto-profile path loss). Performance: reportlint 12.6x, negtest Generate100 2.7x, differ text path ~43x (500KB normalize 1.39s -> 32ms), soft200 canonicalisation -27% bytes.
- **Tests**: 7,534 Go test functions, 173 fuzz targets, 84 benchmarks, CLI 196, 213 internal packages. Full suite `go test ./... -count=1 -p 2`: PASS, 214 packages, exit 0. Race clean on today's packages (count=3). Coverage: bolataxonomy 98.7%, negtest 96.7%, reportlint 96.7%, soft200 86.9%, packverify 87.1%, profilediff 98.2%. Python reference compileall clean (pytest unavailable in VM).
- **Honest gaps unchanged**: real DVGA run (operator approval + loopback start; source download hit an execution-risk check on 2026-12-22 and was not run), real Autorize benchmark (no Burp on VM), first client. Local only — **not pushed**; push only on the user's "push kar do" in 8-10 larger pieces.

## 2026-12-21 (daily build, local-only) — live delete CONFIRMED, QUERY/action/swap coverage, DVGA probe, signals speed

- **Research first**: OWASP WSTG APIT-02 (every method incl. DELETE, GraphQL IDs, bulk, QUERY), GraphQL nested-field resolver inheritance, nested parent/child + bulk + custom-action (`/export`, `/share`) BOLA shapes, Autorize soft-200 false positives, DVGA `pastes(public:)`/`paste(id:)` shapes. Steering: alternate transports and action endpoints are the same canary proof; no finding without deterministic confirmation. Note: `hidden_files/research/research-2026-12-21.md` in the goal workspace.
- **Live delete CONFIRMED (third-party)**: Juice Shop feedback DELETE as bob confirmed twice through `verify-write` (owner re-read 404, marker absent, cleanup verified; publicly-readable comments, so class is cross-user delete, not read leak); basket-item DELETE confirmed twice by owner read-back and later tool-proven reportable via markerless mode; card DELETE defended NOT_CONFIRMED; crAPI video DELETE + PUT-rename as bob defended NOT_CONFIRMED. Record: `labs/verification/live-proof-2026-12-21.md`. Remaining gaps: third-party GraphQL, real Autorize run, first client.
- **QUERY method**: safe-read-body gate in shared `internal/readbody` (GraphQL single query or mutation-free JSON filter; destructive/carrier keys and values refused, decoded-key checks), enforced in the replay engine itself, matrix empirical gate vs pre-QUERY plain-GET owner baseline (fail-closed), `verify-write --read-method QUERY`, draft-plan QUERY checks with decode-first sanitised bodies.
- **Custom actions + nested swaps**: draft-plan emits read checks for `/export`-style and write checks for `/share`-style actions in recorded-method direction only, bound to the concrete canary object; `draft-plan --peer` emits parent/child swap reads (marker-only judging, identical ids skipped); write verification binds parent-swap deletes/updates; plan-lint + matrix refuse destructive/state action read URLs and carrier parameters.
- **Markerless delete judge** (`oracle.JudgeMarkerlessDelete`): composite object token + surviving control token for surfaces with no plantable marker (basket items); weak/overlapping/volatile tokens and refused-but-gone are INCONCLUSIVE. Wired into `verify-write` markerless mode (DELETE only, second fresh object for reportable) and tool-proven live same day on Juice basket items 14/15 (REPORTABLE, cleanup verified).
- **DVGA probe** (`gql-live --dvga-url`, loopback only): five paths (paste read, pastes private/default, edit, delete) with fresh markers, id+public=false binding, control paste, cleanup verification; fake-server verified vulnerable 5/5 / defended 5/5. Real DVGA not run — operator starts it loopback with two provisioned accounts.
- **Signals speed**: profile-driven fixes (ASCII fast path, hoisted replacers across ~71 packages, trigger prefilters, cached URL parsing): `BenchmarkCollect10k` 13.9s → ~8.8–12.0s isolated; full-suite timing still load-sensitive, reported as observed.
- **Reviewer waves**: three independent reviewers; QUERY carrier/escaped-key, engine-gate, child-swap private-value manufacture, drafted-URL carrier, DVGA false-CONFIRMED and markerless holes all fixed with regression tests.
- **Tests**: 7,316 Go test functions, 166 fuzz targets, 56 benchmarks, CLI 190, 204 internal packages. Full suite `go test ./... -count=1 -p 2`: PASS, 205 packages, exit 0 (signals stress load-flake seen in an overlapped run, 31.7s vs 30s bound; clean rerun green, isolated Collect10k ~11.5s). Python reference unchanged; pytest unavailable in VM, compileall clean. Coverage: oracle 93.6%, planlint 90.3%, replayplan 85.0%, stateverify 81.9%, readbody 74.7%, dvgaprobe 71.9%. Matrix rows now carry the oracle rule. Local only — **not pushed**; merges with the 2026-12-20 evening work into one 8–10 piece push on the user's "push kar do".

## 2026-12-20 (evening extra session, local-only) — DVGA-style GraphQL matrix, 18-mode delete lab, Autorize ground-truth sealing, reviewer hardening waves

- **Research first**: GraphQL batching/alias/directive amplification and search/node resolver inheritance, delete-confirmation shapes (tombstone/async/lying-204/resurrection), Autorize ground-truth derivation from sealed bench manifests. Steering: alternate transports are the same canary proof — CONFIRMED still requires canary/private-value proof, controls and a second clean run; introspection is recon only. Note: `hidden_files/research/research-2026-12-20-evening.md` in the goal workspace.
- **GraphQL lab expanded** (`internal/gqllab`): 9 → **14 read proof paths** (added alias.document, node.directive, batch.alias.node, search.documents, search.wildcard/LIKE) + delete + second-identifier update = **16 judged paths**, each reproduced twice. Vulnerable: 14 read CONFIRMED; defended: 14 NOT_CONFIRMED; partial: aliasing a fixed resolver NOT_CONFIRMED, forgotten node/directive/batch/search/delete/update CONFIRMED. Second reviewer pass fixed oversized-body truncation executing a padded delete, nested-alias amplification, numeric-literal coercion, unselected-operation and fragment validation holes. Controlled local lab only; third-party GraphQL/DVGA still unproven.
- **Delete lab expanded to 18 modes** (`stateverify.DeleteLabModes`, new **`delete-live` CLI 190**): 410 tombstone, async completion, existence-hiding 404, lying 204, resurrection, delayed async, 429, 401. Systematic refusals (401/408/429/3xx/5xx, unchanged post-state) now downgrade to INCONCLUSIVE in `oracle.JudgeWrite` itself, not just the runner — two identical throttled runs can no longer read as "confirmed enforced". Engine evidence only; third-party live delete still outstanding.
- **Autorize harness**: ground truth derived from the sealed bench manifest (`GroundTruthFromManifest`), canonically marshalled and SHA-256 sealed (`SealGroundTruth`); `autorize-import --truth-from-manifest [--emit-truth]` wired in CLI. Undefined precision/recall/F1/specificity emit JSON null; uncertain verdicts and order invariance pinned. Preparation only — Autorize itself still not run.
- **Client report polish**: executive decision summary, severity-ordered fix-first list, per-class fix recommendations, closure rule (two clean retests), HTML/Markdown parity, ML v5 calibration section (synthetic AUC 0.97462, temperature ECE 0.00201, always labelled synthetic; model ranks, oracle confirms). Reviewer pass fixed hand-built-report hash/class leaks, duplicate-scope understatement, ML honesty bypasses ("model verified", "isn't synthetic") and Markdown injection.
- **Oracle/evidence/replay/session hardening**: self-access confirmation, downgraded-proof masking, email-substring and encoded-leak false positives, marker/credential redaction leaks, method-tunnel bypasses, proxy identity spoofing, cookie-jar carryover, credential-bearing redirect following, same-account masquerade spellings — all probe-confirmed failing-first, then fixed.
- **Reviewer second passes across the guard/platform packages** (access matrix, BFLA, tenant/scope, upload/signed URL, WebSocket/webhook, cache, CSRF/CORS, deserialization/XXE, SSRF, credentials, session, browser-signal guards and more): false positives/negatives, secret leaks in Detail/templates, quadratic DoS paths (nested-template lexing, alias rescans), nondeterministic ordering — fixed with regression tests and inert lookalike controls.
- **Integration fixes**: CLI catalogue gained `delete-live` (190 commands, usage/catalogue parity test green); signals HTML golden regenerated after reviewed diff (CSP/referrer meta, dark/print CSS; signal content unchanged); synthetic-20261212 signals snapshot regenerated after reviewed diff (7 added true-positive signals: captchaguard origin split, contenttypeguard missing-content-type ×3, isolationguard COOP-missing ×3; calibrate still TP 15, FP 0, FN 0, TN 11).
- **Tests**: 7,296 Go test functions (was 6,405), 164 fuzz targets, 56 benchmarks, CLI 190, 202 internal packages. `gofmt` clean, `go build ./...` and `go vet ./...` clean; cmd package green; core packages (gqllab/stateverify/oracle/autorizeimport/clientreport) green; `internal/signals` large-input stress PASS on a quiet machine (Collect 13.9s vs 30s bound; repeated failures under parallel-wave CPU contention were load, not regression). Full suite `go test ./... -count=1`: 202/203 packages ok; sole failure `internal/signals` stress timing (33.1s vs 30s bound under full-suite parallel load; 13.9s PASS isolated — load flake, not a correctness failure). Race clean on core packages (gqllab/stateverify/autorizeimport/clientreport); Python reference 158 passed; fuzz PASS (autorizeimport FuzzParse 45s, gqllab root-field targets 45s+30s). Key-shaped test fixtures found by scan were rebuilt at runtime (no literal AKIA/ghp_ shapes ship). Touched packages passed individually in each wave. Local only — **not pushed** (2026-12-20 already landed 10 contributions, head `b83123c`); evening work merges into the next day's 8–10 piece push. Manifest: goal `hidden_files/runs/pending-push-2026-12-20-evening.md`.
- **Honest gaps unchanged**: third-party live delete confirmation, third-party GraphQL/DVGA confirmation, real Autorize benchmark run, first client.

## 2026-12-20 (daily build, local-only) — GraphQL path matrix completed, live re-proofs, reviewer hardening

- **Research first**: OWASP WSTG APIT-02 (every method incl. DELETE, GraphQL IDs, bulk), GraphQL global-ID/alias/fragment/node resolver inheritance research, Autorize soft-200 false positives. Steering: extend the controlled GraphQL lab to the prep-checklist paths not yet exercised and wire Autorize scoring into the CLI. Multi-AI panel: Gemini review (directives/connection/defaults were genuine gaps, built; nested-input point already built); OpenRouter key expired (401), not retried.
- **GraphQL lab path matrix** (`internal/gqllab`): 9 read paths (document, node, viewer.documents, nodes bulk, alias.node, JSON-array batch.node, document.fragment, document.literal, documents.connection Relay pagination) + deleteDocument + updateDocument second-identifier mutation (server compares session vs client-supplied input.ownerId). @skip/@include, variable defaults, operationName selection, partial-data shapes (defended alias/nodes nulls with error paths), batch cap 10, duplicate response keys refused, introspection served. Vulnerable: all CONFIRMED twice; defended: all NOT_CONFIRMED; partial: document/viewer/nodes/fragment/literal/connection fixed, node/alias/batch/delete/update CONFIRMED — partial-fix shape named per path. Controlled local lab only; third-party GraphQL still unproven.
- **`gql-live --serve`**: loopback-only demo server for authz-matrix (marker/identities files O_EXCL 0600, hash-only stdout); example plan expanded to 6 checks (document/node/nodes/alias/update/delete) — partial mode: node+alias+second-identifier update reportable (update cleanup restored hash-identical), delete candidate, exit 1.
- **`autorize-import --truth`**: ground-truth scoring in the CLI (text/JSON; sample precision/recall 0.500, decided recall 1.000), reconciled against benchmanifest scoring in tests. Preparation only — Autorize itself not run.
- **Live re-proofs 2026-12-20**: Juice Shop write BOLA CONFIRMED twice (full-field restore; partial restore correctly stopped as candidate first), BFLA CONFIRMED, DELETE defended NOT_CONFIRMED; crAPI vehicle-location read BOLA CONFIRMED twice, community post analyst-downgraded (shared by design). Two real bugs found live and fixed: replay evidence packs overwriting each other in one out-dir (now per-finding subdirectories), client-report redactor mangling "authorization in the data layer" prose. Record: `labs/verification/live-proof-2026-12-20.md`.
- **Independent reviewer hardening** (failing-first tests): unreferenced-variable fallback could route a stray variables.id into deleteDocument (removed); operation type validated (delete inside query/subscription never runs, unknown sibling/argument refuses whole document before execution); selection sets honoured (unrequested body no longer returns the canary — no manufactured proof in serve mode); inline-fragment directives and directive-condition validation; update ownerId omission refused (missing check is a different bug than the labelled second-identifier); duplicate arguments/input keys refused; nodes list strict (cap 50, no silent element dropping); connection endCursor set, strict first; serve writes files before listening, HTTP timeouts, response written outside the lab mutex.
- **Second reviewer pass** (delete lab, Autorize scoring, ML section, `--truth` CLI): no high findings; ML claim guard widened beyond "confirm" synonyms, synthetic-label negations rejected, sub-1 tests-to-first refused, unknown-flag values never echoed, `--truth` flag-like value refused, undefined score metrics emit JSON null, invalid ML summary visibly omitted (not silent), delete-lab identity requires strict Bearer prefix.
- **Tests**: full suite `go test -p 1 ./... -count=1` PASS, 203 packages (final run after all reviewer edits); 6,405 test functions, 164 fuzz targets, CLI 189, 202 internal packages; Python reference 158 passed; `go vet ./...` clean; race clean on touched packages; fuzz PASS (gqllab parser 40s/281k execs, graphql, oracle judge-write, autorizeimport parse — 30s each). Coverage: gqllab 82.7%, autorizeimport 91.8%, clientreport 94.8%, evidenceindex 90.3%. Local only — not pushed, 0 contributions today.
- **Third reviewer pass** (replay packs, matrix/write class, scrub): scrub password-family/quoted/short-digit secrets now redact (`pwd` label added); replay rows clear class beside NOT_CONFIRMED and redact URLs; verify-write JSON class cleared and NOT REPORTABLE path writes JSON (no stale file); pack dir names sanitise method and fold short alphanumeric IDs; pack writing refuses non-empty/symlink dirs (no cross-run overwrite). Bench sample extended to 6 live-shaped cases; matrix example plan 6 checks verified in all modes; DVGA identified as third-party GraphQL candidate but not run (no Docker daemon; source run needs operator go-ahead).
- **Fourth reviewer pass** (gqllab re-review): selection fallback closed (empty/nil selection never renders full object; viewer/connection/introspection rendered through selection with aliases/directives/spreads), mutation atomicity (per-field shapes pre-validated), nested selection validation (fragment types, directive conditions, unknown fields, scalar subselection, dup keys, cycles), defined-variable enforcement, duplicate variable/operation refusal, all operations validated, update body required + unknown input fields + enum non-coercion, duplicate envelope keys refused, root-field cap 100, serve file rollback on failure.
- **Fifth reviewer pass**: directive slice-aliasing could un-skip a skipped field (fresh copies now); fragment-diamond complexity bounded (5000-node budget in validation/render/expansion); duplicate JSON keys refused anywhere in envelope incl. batch/variables; cross-fragment duplicate response keys refused; strict Bearer scheme; update body-size pre-validated (atomicity); nested field arguments refused.
- **Recording-dependent test pins fixed**: signals roll-up and ids entropy tests pinned exact numbers from gitignored lab recordings; re-seeding crAPI broke both. They now pin the invariant (text count == JSON count; entropy float format), not the recording-dependent value.

## 2026-12-19 (evening extra session, local-only) — Delete lab harness, Autorize scoring, ML report section

- **Controlled delete lab** (`stateverify.RunDeleteLab`): loopback HTTP lab, 10 modes; vulnerable/soft-delete CONFIRMED twice with controls+cleanup, defended/soft-200 NOT_CONFIRMED, shared/public/partial INCONCLUSIVE. Engine evidence only; third-party live delete still defended/open.
- **Autorize benchmark scoring** (`autorizeimport.ScoreVerdicts`): verdicts vs ground truth, TP/FP/TN/FN, precision/recall/F1, uncertain counted separately (neither correct nor FP), missing/extra listed, per-class breakdown, Markdown summary. Preparation only — Autorize itself not run.
- **Client-report ML section**: optional synthetic-labelled ranking summary wired into report Markdown; model ranks, oracle confirms disclaimer; ML-confirmed claims rejected.
- **GraphQL confirmation prep** doc: per-path checklist, prep only, no third-party claim.
- Tests: 6,351 test functions; touched packages pass. Local only — not pushed.

## 2026-12-19 (daily build, local-only) — Controlled GraphQL live lab, Autorize verdict import, proof-core hardening waves

- **Research first**: IDOR replay across read/update/delete/export, GraphQL node/global-ID paths inheriting no protection from a patched direct resolver, 107-disclosure study (action-level state-changing 41.7%, global IDs systematically exploited), Autorize soft-200 enforcement-detector false positives. Steering: prove GraphQL read+delete judging in a controlled lab and make Autorize verdicts importable without claiming a third-party GraphQL proof or a real Autorize run.
- **`gql-live` (CLI 188, `internal/gqllab`)**: loopback-only controlled GraphQL service (vulnerable/defended/partial modes, alice/bob canary documents, Relay global IDs). Direct `document`, `node(id:)`, nested `viewer.documents` reads and `deleteDocument` mutation judged over real HTTP through replay + oracle + state verification, each reproduced twice. Vulnerable: all CONFIRMED; defended: all NOT_CONFIRMED (soft-200 `data:null` + FORBIDDEN not flagged); partial: direct+nested defended, node+delete CONFIRMED — the partial-fix shape named per path. Raw markers never printed (hash only); ~5-7 ms per mode. Honest label: self-built controlled lab proving engine judging, not any third-party product; third-party delete/GraphQL still open. Record: `labs/verification/graphql-lab-2026-12-19.md`, doc `docs/graphql-live-lab.md`.
- **GraphQL snapshot gate** (`stateverify`): snapshot reads may POST only a provably single GraphQL query operation; mutation/subscription/batch/multi-operation/operationName mismatch, duplicate or case-variant envelope keys, dual body+URL carriers and comment-smuggled mutations are refused. `verify-write --read-method/--read-body`, `authz-matrix` `read_method`/`read_body`, `plan-lint` and `draft-plan` all carry the same rule — a recorded mutation drafts a write check with a same-endpoint query snapshot, never a mutation read leg (fuzz-pinned invariant).
- **`autorize-import` (CLI 189, `internal/autorizeimport`)**: Autorize-style CSV/JSON verdict exports parsed into bench-manifest labels; `Bypassed!` positive, `Is enforced!` negative, `Is enforced??` indeterminate (never merged). Duplicates, case-fold ID clashes, ambiguous verdicts, ragged rows, duplicate JSON keys and credential-named columns are refused whole-file; errors never echo verdict/URL/secret text. Operator adds the `case_id` mapping; URL auto-mapping deliberately refused. Preparation only — Autorize itself has not been run.
- **Hardening waves (failing-first, then fixed)**: oracle GraphQL/soft-delete judging shapes, gqlpaths embedded-delete planning, benchmanifest duplicate-key ground-truth flips, clientreport/matrixreport/evidence/sarif secret and marker leakage, bfla unrun controls and identity headers, accessmatrix collection bridging, scope wildcard/percent hosts, replay trace/header leakage and method tunnelling, identities same-credential refusal, session identical-token masquerade refusal, crawl/recorder/canary/models/findingstore leakage, safetypolicy fragment secrets and method-override destructive detection, differ secret masking, exposure sensitive-name gaps (Python mirror synced), coverage phantom rows, specsecurity malformed scopes, authasym HEAD baseline and parameter-segment leakage, plus inventory waves across bulk/shadow/tenantid/grants/workflow/chainleak/rebind/versiondrift/idanalysis/fieldvis/enumeration/massassign/existoracle/jwtclaims/jwtalg/oauth/sessionvalues/redirect/corspreflight/headerpolicy/errorleak/apikeyleak/piileak/signedurl/webhook/adminpath/actionlevel/depgraph/graphql/raceguard/amplify (fragment-cycle hang fixed)/pathnorm/csrfguard/cachepoison/hpp/ratelimit/sessionfix/injectmark/methodoverride/paramtype/sri/loginform/frameguard/referrerleak/cookieprefix/smuggleguard/cspguard/isolationguard/captchaguard/jsonpguard/domsink — mostly secret/email identity-label leakage, lookalike identity/method splitting, template credential-pair leakage and vocabulary gaps, each failing-first. Signals snapshot regenerated for one justified new signal (`_method=DELETE` tunnel now flagged destructive).
- **Tests**: full suite `go test -p 1 ./... -count=1`: 202 internal packages ok, cmd had one pinned-count failure (signals roll-up 59/8 -> 60/9: piileak pinCode vocabulary now flags crAPI vehicles' real pincode field loud — justified, pin updated with dated comment, cmd rerun PASS, so 203 packages green); 6,330 test functions, 163 fuzz targets, CLI 189, 202 internal packages; Python reference 158 passed; `go vet ./...` clean, gofmt clean, race clean on touched packages checked, selected fuzz PASS (stateverify gate, gqlpaths, gqllab, autorizeimport, oracle, planlint, replayplan invariant, benchmanifest, jwtalg, jwtclaims, oauth, corspreflight, redirect, raceguard, sessionfix, jsonpguard). One signals timing flake under parallel load passed isolated; reported, not hidden. Local only — not pushed.

## 2026-12-18 (daily build, local-only) — Delete-proof hardening, GraphQL multi-path plan, Autorize benchmark seal

- **Research first**: OWASP API1:2023 (every ID-bearing action needs object-level authz; GraphQL delete mutation is the example), write/delete paths forgotten after GET is patched, DELETE 204 proves nothing, GraphQL one-object-many-paths (direct/node/nested/mutation), Autorize soft-200/enforcement-detector false positives. Steering: close the three Phase 1 gaps (live delete, GraphQL, real Autorize prep) without claiming any of them live.
- **Delete judging hardened** (`oracle.JudgeWrite`, `stateverify`): ambiguous owner post-states (401/408/429/3xx/empty-2xx/status-0, GraphQL errors without explicit not-found null) are INCONCLUSIVE — they repeat on the second clean run; state change with write answered 4xx/5xx is unattributed INCONCLUSIVE; 202-unchanged and version/etag-only moves inconclusive; already-soft-deleted baseline refuses before any write; GraphQL `data:{field:null}` is explicit-gone `object_delete` + verified-gone cleanup; soft-delete under data/result/object/item/record envelopes, type-strict spellings (epoch-0/zero-time not deleted, nested child ignored); view/read counters volatile; marker found in decoded JSON strings (unicode-escaped spelling); settle polling (`PostReads`/`SettleDelay`, `verify-write --post-reads/--settle-ms`, flapping = inconclusive); cleanup verified only on pre-state-identical final read.
- **`gql-paths` (CLI 186, `internal/gqlpaths`)**: GraphQL multi-path probe plan from recordings — delete-like mutations and node refetch first, safety class + deterministic proof requirement per path, aliased read query (mutations never rendered), coverage/partial-fix naming. Planning only, no traffic.
- **`bench-manifest` (CLI 187, `internal/benchmanifest`)**: Week 6 Autorize benchmark preparation — sealed case-manifest validation (unlabelled/duplicate-unit/one-sided ground truth refused), seal hash that changes on any label edit, external-label scoring (Bypassed!/enforced/enforced?? normalised, indeterminate its own bucket, missing vulnerable = FN). Protocol frozen into `docs/autorize-benchmark-protocol.md`. No Autorize run, no result claimed.
- **Live**: Juice Shop restored natively; stale identities re-provisioned (`reprovision.py --juice-only`, seeded-admin block now preserved); alice canary address DELETE as bob defended again — NOT_CONFIRMED, cleanup verified, also with settle polling. Card canary plant 400 both shapes, nothing planted. Live delete/GraphQL/Autorize proofs still outstanding.
- **Independent review fixes (same day)**: write/restore target binding to the canary object (same host, equal/parent-child path, or GraphQL body naming the object ID) + scope pre-check of every leg before traffic; DELETE access-loss post-states (400/403/405/409…) are inconclusive, only 404/410/ObjectNull/SoftDeleted confirm delete (PUT/PATCH ownership-transfer stays altered); write 3xx/GraphQL-errors/success:false attribution refusal; ObjectNull beside UNAUTHENTICATED error no longer confirms; ConfirmTwice requires same owner/accessed-as/class/marker; volatile keys matched spelling-insensitively; gqlpaths mutation-is-authoritative (mutation `node` is state-changing, delete-named query never rendered), coverage key includes endpoint, type filter segment-matches; benchmanifest seal covers every field, trailing JSON refused, RFC3339/sha256 validation, scoring validates first, duplicate CLI arms refused; verify-write URLs redacted in output/JSON.
- **Continuation waves (same day)**: marker JSON-path binding (marker surviving only in another field = altered), partial 206 pre/post inconclusive, replay default 30s timeout, bench-manifest input size cap, `gql-paths --tested` coverage/partial-fix output, bench-manifest strata completeness (≥10 cases must cover read/write/delete/list-leak/function-level), impersonation-header refusal, Collect10k 14.0s→9.0s (shadow-regexp cache + name-presence early exit in four guards; semantics unchanged). Live re-proofs after a Juice Shop restart/reseed + re-provision: write BOLA CONFIRMED twice with hash-identical cleanup, BFLA CONFIRMED, DELETE defended NOT_CONFIRMED (also via authz-matrix), evidence pack + client report clean (no marker leak).
- **Tests**: final full suite `go test -p 1 ./... -count=1` PASS, 201 packages, 5,726 test functions, 4m01s; Python reference 158 passed; `go vet` clean, race clean on touched packages, extended fuzz PASS (gqlpaths/benchmanifest/oracle/planlint/graphql). Two timing-stress flakes under parallel full-suite load (contenttypeguard, signals Collect) passed isolated; reported, not hidden. Multi-AI panel: Gemini answered (CQRS-transient point already mitigated; invented points stripped), OpenRouter key expired.
- Local only — not pushed. The 2026-12-17 ML v2 heavy-session work remains local-only and listed separately in the pending-push manifest.

## 2026-12-17 (night, local-only) — ML heavy session: dataset v2, drift proof, calibration, conformal

- **Dataset v2** (`ml-export --v2`, 200k/50k, prevalence 22%): hard negatives (shared+private keys, auth-required public, defended 200-empty, cache/collection-leak), stripped/anon-succeeds confirmed, decorrelated signals. **Drift proof:** v1 model on v2 AUC 0.982->0.789, ECE 0.007->0.213; v2 model holds both. Marginal PSI max 0.144 — conditional drift PSI alone misses.
- **Best model** LightGBM 300/0.06/leaves31: v2 AUC 0.976, p@1000 1.00, CV 0.9805±0.0009, bootstrap CI [0.980,0.982]. Field-session sim mean tests-to-first 3.16 vs heuristic 78.3 vs unranked 147.5 (simulation). Adversarial all-flips AUC 0.881. Prevalence 1%: p@100 1.00. Ablation: overlap features carry it.
- **Calibration:** Platt worse; beta best ECE 0.005; none shipped pre-real-labels. **Active learning:** uncertainty 0.972 @4.5k oracle labels, top-score collapses 0.916.
- **Go:** `mlrank` metrics (AUC/Brier/ECE/NDCG/DriftPSI), conformal abstention, extractor hardening (nesting/key caps, no URL echo), Jaccard>1 generator bug fixed + datasets regenerated. Coverage 87.5%, fuzz 3 targets PASS, full suite 199 packages PASS, 5,685 Go tests.
- **Notebook v2** recursive CSV finder (Kaggle mount varies), executed locally. Owner-only lab exports score ~0 (other/anon views needed). Local only — not pushed.

## 2026-12-17 (evening, local-only) — ML ranking layer (Ultra Pro Max): dataset, Kaggle notebook, Go inference

- **Hard rule unchanged**: ML ranks candidates only; CONFIRMED remains deterministic-oracle only. Rank is order, never a filter or verdict.
- **`internal/mlrank`** (new package): frozen 22-feature structural schema (method class, ID type incl. Relay global-ID, status triple, length ratios, JSON key-set overlap, private-field presence counts — no tokens/values/URLs/emails/canaries), deterministic synthetic generator with taxonomy priors (state-changing 41.7%, global-ID) and hard negatives (public/shared return 200 like true BOLA), extractor from recorded exports (structure only, leak-tested), CSV export, pure-Go LightGBM JSON-weight inference (no cgo, schema-drift rejected), precision@k.
- **CLI 184 `ml-export`** (synthetic dataset or `--export` extraction) and **CLI 185 `ml-rank`** (rank recorded candidates, templates only). Dispatch/usage/header/catalogue parity pinned by test (185).
- **Dataset** (`labs/ml/`): 60,000 train + 10,000 holdout synthetic rows, dataset card README, Kaggle notebook `bola-rank-kaggle.ipynb` (LightGBM GPU T4 x2 when enabled + logreg, precision@k vs random and status/similarity heuristic, weight export; honest TPU note — no LightGBM TPU backend).
- **Local CPU validation of the notebook logic** (before Kaggle upload): LightGBM holdout AUC 0.984, precision@100/500/1000 = 1.00, recall@1000 = 0.338; heuristic proxy AUC 0.807, precision@1000 = 0.66; random AUC 0.498. Synthetic holdout is an upper bound, not a field result. Weights 120 trees, ~666 KB. Notebook code cells executed locally end-to-end.
- Remaining: upload dataset+notebook to Kaggle and run on GPU T4 x2 (commit run), then live-lab time-to-first-CONFIRMED ranked vs unranked. Local only — not pushed.

## 2026-12-17 (daily build, local-only) — Collection-leak bridging, shared-feed baseline warning, benchmark corpus 30

- **Research first**: BOLA verification guides (a 200 is not proof — shared/published records and cache answers are the everyday false positives), OWASP WSTG BFLA, Autorize soft-200 enforcement-detector limits. Steering: close the collection-leak gap and make the missing-baseline control loud, both shapes from the 2026-12-16 live proofs. Notes in the goal's hidden research file.
- **Access-matrix collection bridging** (`internal/accessmatrix`): the 2026-12-15 known gap is closed. An object learned from a detail endpoint (`api/things/{id}`) leaking through the parent collection (`GET /api/things` -> `[{"id":42,...}]`) now classifies `policy_violation` instead of inconclusive, and the reverse (list-learned object returned by the detail endpoint) works too. Conservative: element-identity fields only (`id`, `<envelope>.id` for items/data/results/records/entries/list/rows/content); sibling collections reusing a bare ID, nested `owner.id` and foreign keys never bridge. New fuzz targets (30s each, ~118k + ~94k execs, PASS, no corpus retained) pin contained-implies-ID-in-body, exact canary containment, and no violation for the owner. Runnable example: `examples/collection-leak-sample-export.json` (analyze: 4 as_expected, 1 policy_violation, 0 inconclusive).
- **Shared-feed baseline warning**: `replay` with zero accessed-as baseline bodies now warns on stderr that shared-object access cannot be ruled out and names `--baseline-export`; evidence packs record the baseline-body count and carry the same caveat in Markdown when it is zero (unrecorded count adds no line, older packs byte-stable). Verdicts unchanged — the missing control is no longer silent (crAPI community post, 2026-12-16).
- **Verdict benchmark corpus 27 -> 30**: collection private-value leak, shared-feed post (marker in the attacker's own feed baseline), defended own-list. Oracle TP8/FP0/FN2/TN10 + 10 indeterminate, precision 1.000, recall 0.800, F1 0.889; Autorize-equivalent similarity baseline TP6/FP11/FN4/TN9, precision 0.353, recall 0.600, F1 0.444. Offline adversarial corpus only — not Autorize/Burp, not live-lab, not field precision. `docs/benchmarks.md` and tutorial numbers updated from the actual run.
- **Labplan crAPI recipe corrected** to the live-verified `/community/api/v2/community/posts` path (was `/identity/...`) with the shared-by-design feed warning and baseline requirement pinned by test.
- Baseline full suite PASS before changes; race clean on accessmatrix/oracle/verdictbench/replay/bfla/stateverify. Local only — not pushed.
- **Live labs restored + first live BFLA CONFIRMED**: VM replacement had wiped nginx/PostgreSQL and both lab databases; labs restored natively (smoke test 6/6), alice/bob re-provisioned on both targets. Juice Shop's seeded admin identity unblocked `verify-action`: bob's `GET /api/Users` **CONFIRMED** `function_level` (proof value only the admin baseline serves, unauthenticated 401, reflection clean, second clean run, 1027 ms, evidence pack written). Juice Shop address write BOLA re-confirmed on the fresh DB (two clean runs, cleanup verified). Defended, honestly: Juice address DELETE, crAPI community-post PUT and DELETE as bob — live delete confirmation still outstanding. Detail: `labs/verification/live-proof-2026-12-17.md`; marker files gitignored (`*-marker.txt`).
- **Hardening wave 25** (shareguard, wakelockguard, serialguard, contactsguard, displaymediaguard; +25 tests): JS-surface lexing so comments/strings/prose/non-JS scripts no longer flag, qualified/bracket/feature-detection spellings now count, serial writer requires a tracked port receiver, display-media requires the real `navigator.mediaDevices` shape; loopback spellings (127/8, `localhost.`, inet_aton forms, percent-encoded hosts) no longer loud. Two stale pins corrected with rationale (comment-only WakeLockSentinel, untracked serial writer). Signals stress re-checked under the bound after a keyword prefilter.
- **Hardening wave 26** (webtransportguard, usbguard, presentationguard, protocolhandlerguard, authasym; +25 tests): same lexing/loopback/identity fixes; protocol-handler loud rule now requires the real API with a WHATWG-safelisted scheme (was any receiver, wrong scheme list); presentation receiver judged browser-style on literal args; authasym route spellings unified, ID/query secrets folded out of output, deterministic tie-breaks. One pin changed with rationale (5000 param-name spellings of one write dedupe to 1; distinct-route volume pinned separately).
- **Hardening wave 27** (canary, canaryfile, evidenceindex, findingstore, proofcontract; +25 tests, 1 root skip): partial re-registration no longer erases the planted binding; spoofing owner labels rejected; marker-bearing paths redacted in errors; other-writable directory and Lstat→Open TOCTOU guards; evidence index/finding store redact raw markers and URL credentials at rest; proof contract rejects a raw marker anywhere, non-http(s)/credentialed exchange URLs, blank attestations, duplicate/case-variant JSON keys. Downstream: `clientreport` now sanitises packs before validating (free-text marker scrubbed, finding preserved; raw marker in `marker_sha256` still rejected — proof binding never fabricated), and `matrixreport` masks markers in Markdown/HTML row text.
- **Hardening wave 28** (bench, referrerleak, methodmix, similarity, verdictbench; +26 tests, corpus/metrics/thresholds untouched): whitespace-only file names rejected, negative counts clamped; empty sensitive query values no longer loud, control/bidi folding in details, WHATWG srcset parsing; methodmix groups per origin with deterministic ordering and bounded method tokens; similarity Jaccard false-means-absent and combining-mark tokens; verdictbench rejects bidi/format case IDs and clamps hand-built report numbers.
- **Hardening wave 29** (replayplan, methodoverride, scope, sri, pushguard; +25 tests): **scope safety fix** — an empty/whitespace allowlist entry approved hostless targets (`http:///path`, `http://:3000/`, `""`) and a nil scope panicked; constructors drop empty entries, `Check` refuses empty host/nil scope, bracketed IPv6 entries normalise. Replayplan no longer drafts write checks for non-http(s) schemes and no longer leaks semicolon-pair or `pwd`/`code`/`csrf`-style query secrets; auth-surface segments excluded. Methodoverride label/method injection normalised, ASCII-only `_method` trim, BOM JSON, OPTIONS tunnels loud. SRI canonical host/port comparison (leading-zero default ports, expanded IPv6) and percent-encoded hosts judged. Pushguard inert raw-text/template content no longer scanned. Replay+recorder re-verified after the scope change.
- **Hardening waves 30–63** (guard/inventory FP-killer series, ~25 tests per wave, every internal package covered): shared JS-surface fixes propagated — inert raw-text/template/textarea/title/noscript content no longer scanned as executable, non-handler `on*` attributes excluded, script-tag handlers collected, optional-chain bracket access normalised, unicode/zero-width identity padding folded, WHATWG tab/space URL spellings judged, loopback spellings (127/8, aton forms, percent-encoded hosts, `localhost.`) quiet, secrets never in Detail/template. Safety fixes along the way: recorder/replay cross-origin redirect auth stripping and same-identity bypass closed; crawl 401 refresh storm and nil-scope widening fixed; stateverify cleanup honesty (altered/unreadable post-state no longer reports verified); jsonx trailing-delimiter misparse and nil panic; multiple exponential/quadratic lexer hangs and Kelvin-sign offset panics. Per-wave specifics are recorded in each wave's test files; no pin weakened without a stated rationale in the test.
- **Integration (2026-12-17 evening)**: full suite `go test -count=1 ./...` PASS (198 packages ok, 5,663 top-level Go tests, `go vet`/`gofmt` clean). Signals snapshots/goldens regenerated after diff review (new quiet bizflow export-flow signals, injectmark operator bracket-key case, loopback subject folding to `localhost`, adminpath management segment loud on crAPI); example hosts for zombie-api/grpc-guard moved off loopback so their demo verdicts still fire. Local only — not pushed; pending-push manifest in the goal's hidden files.

## 2026-12-16 (fix wave, local-only) — full-suite failures: cmd/b0la-hunt3r, raceguard, smuggleguard

- **Root causes, not pin-weakening**: three of the five failures were stale fixtures/docs left behind by today's intentional hardening; two were a real semantic collision with wave 17's trimming header lookup. No assertion was weakened; two pins that already encoded the right contract were restored by fixing code, and the signals snapshot was NOT regenerated (see below).
- **`raceguard` padded guard names stay loud (code fixed)**: `TestHardeningGuardHeaderForms` pinned `" Idempotency-Key"` / `"Idempotency-Key "` as non-guards, but wave 17's `models.HasHeader` trimming made them suppress `raceguard_no_idempotency_guard`. Decision: padding is invalid in an HTTP field name (no whitespace before the colon in RFC 9110 field-line grammar; a leading space is the obsolete folding shape), so whether the server honoured the header cannot be assumed — a strict server ignores it. The signal stays loud. `hasGuardHeader` now matches guard names exactly (ASCII case aside, unicode fold lookalikes excluded), deliberately stricter than `models.HasHeader`, whose trimming still suits presence/value inventory lookup; rationale documented in code and test.
- **`smuggleguard` padded framing names are obfuscated-only (code fixed)**: `TestCoverageObfuscatedAggregation` gained a spurious quiet `smuggleguard_chunked_request` entry because the same trimming lookup counted `" transfer-encoding"` as canonical Transfer-Encoding beside the loud obfuscated-name verdict — one wire shape double-reported (not a wave-4 duplicate-framing verdict). Canonical CL/TE detection is now exact-name (`canonicalHeader`, both request and response sides, matching `duplicateFraming` which never trimmed): a padded name is the obfuscated shape only, so padded CL beside canonical TE is obfuscated-CL (plus quiet chunked), not canonical CL+TE. No loud verdict is lost.
- **SRI fixtures carried unenforceable digests (fixtures fixed, expectations kept)**: wave 10 made integrity count only when a browser would enforce it (sha384 = 48-byte digest), and corrected the sri/signals pins — but `examples/sri-sample-export.json` (`sha384-FAKEHASHFORFIXTURE`) and the 20261212 calibration export (`sha384-fixture`) still carried short fake digests, so `TestSRICommand` lost `sri_integrity_observed` and the e2e signals snapshot gained one extra loud `sri_script_no_integrity` on `GET /quay/settings`. Both fake digests are padded to the correct 64-char base64 length (still visibly fake; the example keeps the `FAKEHASHFORFIXTURE` leak-check substring). The calibration truth already pinned `/quay/settings` as quiet `sri_integrity_observed`, so the drift was a stale fixture, not an intentional verdict change: snapshot and truth are unchanged and `signals --json` again matches the committed snapshot byte-for-byte.
- **`examples/README.md` documented commands are single-line runnable forms (docs fixed)**: `plan-lint` and `client-report` were wrapped across lines inside inline code spans, so the documented-command extractor truncated them to usage errors (exit 2); `client-report` also used quoted multi-word `--title`/`--client` values that a Fields-split cannot carry. All three wrapped commands (`plan-lint`, `similarity-bench`, `client-report`) are now one line each, with single-token title/client values for `client-report`.
- **Verification**: `go test -count=1` green on `cmd/b0la-hunt3r` (incl. `TestEndToEnd20261212Workflow`, `TestExamplesParseAndDocumentedCommandsRun`, `TestSRICommand`), `internal/raceguard`, `internal/smuggleguard`, `internal/signals` (and `internal/sri`); `go vet` clean on the four packages, gofmt clean. Local only — not pushed.

## 2026-12-16 (hardening wave 24, local-only) — FP-killer hardening: batteryguard, geolocationguard, pointerlockguard, webauthnguard, pipguard

- **Selection**: the next five thinnest stub hardening files (~1.27–1.30 kB each, mtimes 2026-12-14) after wave 23, claimed with placeholder wave-24 test files before editing. +25 top-level adversarial tests (FP/TP, boundary, unicode, huge input); every behaviour change was confirmed failing first (152 failing assertions, all 25 new tests red before the fix, after adding only the five new verdict constants so the tests compiled).
- **Shared bugs fixed (all five)**: only executable code is scanned now (shared-shape `lex.go`: JS-typed script elements without `src`, inline event handlers, or a non-HTML JS body; comments, string/template text, regex literals, prose, `application/json` scripts and `src=`-script inline bodies no longer flag, while template-literal interpolation still does); global-qualified (`window.`/`globalThis.`/`self.`), bracket, optional-chain, comment-separated, NBSP-separated and unicode-escape-spelled spellings now inventory; lookalikes (member lookalikes, prefixed/suffixed identifiers, bare references without a call where a call is required, fullwidth/ZWJ spellings) stay inert; the lower-case prefilter that hid escape-spelled shapes is gone. Loopback now covers trailing-dot `localhost.`, `*.localhost.`, the whole 127/8 range, expanded `::1`, inet_aton spellings (`127.1`, `0x7f000001`, `2130706433`, with browser part bounds so `127.1.2.999` stays loud) and percent-encoded hosts (`%31%32%37.0.0.1`). Identity labels are trimmed and stripped of control characters (padded spellings aggregate as one identity, no line injection into details), methods are normalised, and control characters are stripped from template segments.
- **`batteryguard` bugs fixed**: a bare `BatteryManager` word (comment, local class, object key, plain reference) no longer flags — a feature test (`'BatteryManager' in window`, literal-concatenated included), `typeof`, `instanceof` or a global-qualified reference does; `'getBattery' in navigator` feature-tests inventory; the missing change-event shape (`levelchange`/`chargingchange`/`chargingtimechange`/`dischargingtimechange` listener or handler on a variable assigned from `navigator.getBattery()`, a `.then` parameter, or a chained awaited call) is the new `batteryguard_change_event` verdict, while an untracked receiver, a dynamic event name and a handler comparison stay inert. Existing tests, the sorting fixture and the sample export moved from a `/* BatteryManager */` comment to a real feature test for the new contract.
- **`geolocationguard` bugs fixed**: a tracked alias (`const geo = navigator.geolocation`, destructured `const {geolocation} = navigator` / `{geolocation: geo}`) inventories its calls, while an untracked `geo.getCurrentPosition()` or an alias of `foo.geolocation` stays inert; the missing symmetric `clearWatch()` shape is the new `geolocationguard_clear_watch` verdict.
- **`pointerlockguard` bugs fixed**: vendor-prefixed shapes inventory (`webkitRequestPointerLock`/`mozRequestPointerLock`, `webkitExitPointerLock`/`mozExitPointerLock`); exit requires the document (`el.exitPointerLock()`, bare `exitPointerLock()` and `foo.document.…` stay inert) and request requires an element receiver (bare `requestPointerLock()` stays inert); the missing `pointerlockchange`/`pointerlockerror` document listener/handler shape is the new `pointerlockguard_change_event` verdict, while an element listener, a dynamic name and a handler comparison stay inert.
- **`webauthnguard` bugs fixed**: a tracked alias (`const creds = navigator.credentials`, destructured `const {credentials} = navigator` / `{credentials: creds}`) inventories its `create` calls, while an untracked `creds.create()` stays inert; a bare `PublicKeyCredential` word (local class, object key, plain reference) no longer flags — its static availability methods, a feature test, `typeof`, `instanceof` or a global-qualified reference do, while `foo.PublicKeyCredential.…` stays inert; the missing `PublicKeyCredential.getClientCapabilities()` shape is the new `webauthnguard_get_client_capabilities` verdict.
- **`pipguard` bugs fixed**: exit requires the document (`v.exitPictureInPicture()`, bare `exitPictureInPicture()` and `foo.document.…` stay inert) and request requires a video-element receiver (bare `requestPictureInPicture()` stays inert); the missing `enterpictureinpicture`/`leavepictureinpicture` listener/handler shape is the new `pipguard_change_event` verdict, while a bare window listener, a dynamic name and a handler comparison stay inert.
- **Verification**: `go test -race -cover` on the five packages (batteryguard 80.0%, geolocationguard 78.2%, pointerlockguard 78.8%, webauthnguard 79.8%, pipguard 78.9%), `go vet` clean on the five plus `signals` and `cmd/b0la-hunt3r`, gofmt clean, and caller tests green (`signals` wave4/wave6 collect tests; CLI `TestBatteryGuard/GeolocationGuard/PointerLockGuard/WebauthnGuard/PipGuardCommand`). Local only — not pushed.

## 2026-12-16 (hardening wave 23, local-only) — FP-killer hardening: keyboardguard, mediarecorderguard, webnnguard, pushguard, midiguard

- **Selection**: the five thinnest remaining stub hardening files (~1.15 kB each, mtimes 2026-12-14; the set wave 21's entry assumed wave 20 would take, but no wave-20 files or entry ever landed), claimed with placeholder wave-23 test files before editing. +25 top-level adversarial tests (FP/TP, boundary, unicode, huge input); every behaviour change was confirmed failing first (139 failing assertions, 23 of 25 new tests red before the fix, after adding only the five new verdict constants so the tests compiled).
- **Shared bugs fixed (all five)**: only executable code is scanned now (shared-shape `lex.go`: JS-typed script elements without `src`, inline event handlers, or a non-HTML JS body; comments, string/template text, regex literals, prose, `application/json` scripts and `src=`-script inline bodies no longer flag, while template-literal interpolation still does); global-qualified (`window.`/`globalThis.`/`self.`), bracket, optional-chain, comment-separated, NBSP-separated and unicode-escape-spelled spellings now inventory; lookalikes (member lookalikes, prefixed/suffixed identifiers, bare references without a call where a call is required, fullwidth/ZWJ spellings) stay inert; the lower-case prefilter that hid escape-spelled shapes is gone. Loopback now covers trailing-dot `localhost.`, `*.localhost.`, the whole 127/8 range, expanded `::1`, inet_aton spellings (`127.1`, `0x7f000001`, `2130706433`, with browser part bounds so `127.1.2.999` stays loud) and percent-encoded hosts (`%31%32%37.0.0.1`). Identity labels are trimmed and stripped of control characters (padded spellings aggregate as one identity, no line injection into details), methods are normalised, and control characters are stripped from template segments.
- **`keyboardguard` bugs fixed**: a tracked alias (`const kb = navigator.keyboard`, destructured `const {keyboard} = navigator` / `{keyboard: kb}`) inventories its `lock`/`unlock` calls, while an untracked `kb.lock()` or an alias of `foo.keyboard` stays inert; the missing `getLayoutMap()` shape is the new `keyboardguard_layout_map` verdict.
- **`mediarecorderguard` bugs fixed**: `new window.MediaRecorder`, `new (window.MediaRecorder)`, bare `new MediaRecorder`, `Reflect.construct(MediaRecorder, …)`, feature tests (`'MediaRecorder' in window`, `typeof MediaRecorder`) and a tracked alias (`const MR = window.MediaRecorder; new MR()`) inventory; a local `class MediaRecorder` / object key / bare reference / bare `MediaRecorder()` call stays inert; the missing static shape is the new `mediarecorderguard_is_type_supported` verdict, while a generic `.isTypeSupported()` stays inert.
- **`webnnguard` bugs fixed**: a bare `MLGraphBuilder` word (local class, object key, plain reference) no longer flags — construction (`new MLGraphBuilder`, qualified/bracket/`Reflect.construct`/tracked alias) or a feature test does; a tracked `navigator.ml` alias (assignment or destructured) inventories `createContext`, while an untracked `ml.createContext()` stays inert; the missing `createTensor()` shape on a variable assigned from `navigator.ml.createContext()` is the new `webnnguard_create_tensor` verdict, while a generic `.createTensor()` stays inert.
- **`pushguard` bugs fixed**: a tracked alias (`const pm = reg.pushManager`, destructured `const {pushManager} = reg` / `{pushManager: pm}`) inventories its `subscribe`/`getSubscription` calls, while an untracked `pm.subscribe()` stays inert; the missing `permissionState()` shape is the new `pushguard_permission_state` verdict.
- **`midiguard` bugs fixed**: `sysex:true` no longer flags anywhere in the body — it counts only at the options object's own depth inside a `requestMIDIAccess(...)` call (quoted/escape-spelled key and minified `!0` included; `{sysex:false}`, `{sysex2:true}`, a nested options object and an unrelated `{sysex:true}` stay inert); `'requestMIDIAccess' in navigator` feature-tests inventory; the missing statechange shape (`onstatechange` assignment or `addEventListener('statechange', …)` on a variable assigned from `navigator.requestMIDIAccess()`) is the new `midiguard_state_change` verdict, while an untracked handler/listener stays inert.
- **Verification**: `go test -race -cover` on the five packages (keyboardguard 78.2%, mediarecorderguard 79.7%, webnnguard 79.1%, pushguard 78.0%, midiguard 79.4%), `go vet` clean on the five plus `signals` and `cmd/b0la-hunt3r`, gofmt clean, and caller tests green (`signals` collect/redaction tests; CLI `TestMidiGuard/KeyboardGuard/PushGuard/WebnnGuard/MediaRecorderGuardCommand`). Local only — not pushed.

## 2026-12-16 (hardening wave 22, local-only) — FP-killer hardening: idleguard, motionguard, hidguard, filepickerguard, screenguard

- **Selection**: rechecked sizes/mtimes after waves 20–21; the next five thinnest stub hardening files (~1.2 kB each, mtimes 2026-12-14), claimed with placeholder wave-22 test files before editing. +25 top-level adversarial tests (FP/TP, boundary, unicode, huge input); every behaviour change was confirmed failing first.
- **Shared bugs fixed (all five)**: only executable code is scanned now (shared-shape `lex.go`: JS-typed script elements without `src`, inline event handlers, or a non-HTML JS body; comments, string/template text, regex literals, prose, `application/json` scripts and `src=`-script inline bodies no longer flag, while template-literal interpolation still does); global-qualified (`window.`/`globalThis.`/`self.`), bracket, optional-chain, comment-separated, NBSP-separated and unicode-escape-spelled spellings now inventory; lookalikes (member lookalikes, prefixed/suffixed identifiers, bare references without a call where a call is required, fullwidth/ZWJ spellings) stay inert; the lower-case prefilter that hid escape-spelled shapes is gone. Loopback now covers trailing-dot `localhost.`, `*.localhost.`, the whole 127/8 range, expanded `::1`, inet_aton spellings (`127.1`, `0x7f000001`, `2130706433`, with browser part bounds so `127.1.2.999` stays loud) and percent-encoded hosts (`%31%32%37.0.0.1`). Identity labels are trimmed and stripped of control characters (padded spellings aggregate as one identity, no line injection into details), methods are normalised, and control characters are stripped from template segments.
- **`idleguard` bugs fixed**: `new (window.IdleDetector)`, bare `new IdleDetector`, `Reflect.construct(IdleDetector, …)`, feature tests (`'IdleDetector' in window`, `typeof IdleDetector`) and a tracked alias (`const D = window.IdleDetector; new D()`) inventory; a local `class IdleDetector` / object key / bare reference stays inert; the missing instance shape (`start()` on a variable assigned from `new IdleDetector()`, or chained) is the new `idleguard_start` verdict, while a generic `.start()` stays inert.
- **`motionguard` bugs fixed**: a generic `.requestPermission()` (`Notification.requestPermission`, `foo.requestPermission`) no longer counts as motion permission — only `DeviceMotionEvent`/`DeviceOrientationEvent` receivers do, and the permission occurrence no longer double-counts as an event; the real event shapes now inventory (window-level `addEventListener('devicemotion'/'deviceorientation', …)` with literal or literal-concatenated names, `ondevicemotion` handler assignments, feature tests), while element/document listeners, dynamic or dynamically-glued names, handler comparisons and local class/object-key declarations stay inert; the missing `deviceorientationabsolute` event/handler shape inventories under the orientation verdict.
- **`hidguard` bugs fixed**: a tracked alias (`const h = navigator.hid`, destructured `const {hid} = navigator` / `{hid: h}`) inventories its `requestDevice`/`getDevices` calls, while an untracked `hid.requestDevice()` stays inert; the missing connect/disconnect shapes (`navigator.hid.addEventListener('connect'/'disconnect', …)`, `onconnect` handler, tracked-alias forms) are the new `hidguard_device_event` verdict.
- **`filepickerguard` bugs fixed**: pickers count only when called (bare or global-qualified) or feature-tested (`'showSaveFilePicker' in window`, literal-concatenated included) — a bare reference and `foo.showSaveFilePicker()` stay inert; the missing `getAsFileSystemHandle()` shape is the new `filepickerguard_filesystem_handle` verdict.
- **`screenguard` bugs fixed**: vendor-prefixed shapes inventory (`webkitRequestFullscreen`/`webkitRequestFullScreen`, `mozRequestFullScreen`, `msRequestFullscreen`; `webkitExitFullscreen`, `mozCancelFullScreen`, `msExitFullscreen`); exit requires the document (`el.exitFullscreen()`, bare `exitFullscreen()` and `foo.document.…` stay inert) and request requires an element receiver (bare `requestFullscreen()` stays inert); the missing `fullscreenchange` listener/handler shape (vendor event names included) is the new `screenguard_change_event` verdict, while an element listener and a handler comparison stay inert.
- **Verification**: `go test -race -cover` on the five packages (idleguard 82.4%, motionguard 81.3%, hidguard 80.6%, filepickerguard 80.8%, screenguard 79.7%), `go vet` clean on the five plus `signals` and `cmd/b0la-hunt3r`, gofmt clean, and caller tests green (`signals` wave4/wave5/wave6 collect tests; CLI `TestFilePickerGuard/IdleGuard/FullscreenGuard/HidGuard/MotionGuardCommand`). Local only — not pushed.

## 2026-12-16 (hardening wave 21, local-only) — FP-killer hardening: speechguard, locksguard, webgpuguard, opfsguard, bluetoothguard

- **Selection**: the five packages with the next-thinnest stub hardening files (~1.2 kB each) after the five thinner stubs (keyboardguard/mediarecorderguard/webnnguard/pushguard/midiguard, wave 20's by size order), claimed with placeholder wave-21 test files before editing. +25 top-level adversarial tests (FP/TP, boundary, unicode, huge input); every behaviour change was confirmed failing first (4 of 5 new tests failed in each package before the fix).
- **Shared bugs fixed (all five)**: only executable code is scanned now (shared-shape `lex.go`: JS-typed script elements without `src`, inline event handlers, or a non-HTML JS body; comments, string/template text, regex literals, prose, `application/json` scripts and `src=`-script inline bodies no longer flag, while template-literal interpolation still does); global-qualified (`window.`/`globalThis.`/`self.`), bracket (`navigator['locks']`), optional-chain, comment-separated, NBSP-separated and unicode-escape-spelled (`requ\u0065st`) spellings now inventory; lookalikes (`foo.navigator.…`, `mynavigator`, suffixed method names, bare references without a call, fullwidth/ZWJ spellings) stay inert; the lower-case prefilter that hid escape-spelled shapes is gone. Loopback now covers trailing-dot `localhost.`, `*.localhost.`, the whole 127/8 range, expanded `::1`, inet_aton spellings (`127.1`, `0x7f000001`, `2130706433`, with browser part bounds so `127.1.2.999` stays loud) and percent-encoded hosts (`%31%32%37.0.0.1`). Identity labels are trimmed and stripped of control characters (padded spellings aggregate as one identity, no line injection into details), methods are normalised, and control characters are stripped from path-template segments.
- **`speechguard` bugs fixed**: `new window.webkitSpeechRecognition()`, `new globalThis.SpeechRecognition()`, `new window['SpeechRecognition']()` and parenthesis-free `new SpeechRecognition` now inventory; `new foo.SpeechRecognition()` / `new foo.webkitSpeechRecognition()` and `foo.speechSynthesis.speak()` no longer flag.
- **`webgpuguard` bugs fixed**: `adapter.requestDevice` no longer flags other APIs sharing the method name — `navigator.bluetooth.requestDevice()`, `navigator.usb.requestDevice()` and `navigator.requestDevice()` stay inert, while a plain adapter receiver (`adapter.`/`a.`/bracket/escape-spelled) still inventories.
- **Verification**: race clean and coverage speechguard 80.8%, locksguard 79.8%, webgpuguard 79.7%, opfsguard 79.8%, bluetoothguard 79.8% (the new lex.go copies are the uncovered tail); `go vet` and gofmt clean on touched packages; downstream `signals` and `calibrate` pass. Local only — not pushed.

## 2026-12-16 (hardening wave 19, local-only) — FP-killer hardening: indexeddbguard, syncguard, vibrateguard, gamepadguard, broadcastguard

- **Selection**: the five untouched-today packages with the next-thinnest stub hardening files (~1.1 kB each, mtimes 2026-12-14) after wave 18, claimed with placeholder wave-19 test files before editing. +25 top-level adversarial tests (FP/TP, boundary, unicode, huge input); every behaviour change was confirmed failing first.
- **Shared bugs fixed (all five)**: only executable code is scanned now (shared-shape `lex.go`: JS-typed script elements without `src`, inline event handlers, or a non-HTML JS body; comments, string/template text, regex literals, prose, `application/json` scripts and `src=`-script inline bodies no longer flag, while template-literal interpolation still does); global-qualified (`window.`/`globalThis.`/`self.`), bracket (`navigator['vibrate']`), optional-chain, comment-separated, NBSP-separated and unicode-escape-spelled (`vibr\u0061te`) spellings now inventory; lookalikes (`foo.navigator.vibrate`, `mynavigator`, `vibrate2`, bare references without a call, fullwidth/ZWJ spellings) stay inert; the lower-case prefilter that hid escape-spelled shapes is gone. Loopback now covers trailing-dot `localhost.`, `*.localhost.`, the whole 127/8 range, expanded `::1`, inet_aton spellings (`127.1`, `0x7f000001`, `2130706433`, with browser part bounds so `127.1.2.999` stays loud) and percent-encoded hosts (`%31%32%37.0.0.1`). Identity labels are trimmed and stripped of control characters (padded spellings aggregate as one identity, no line injection into details), methods are normalised, and control characters are stripped from template segments.
- **`indexeddbguard` bugs fixed**: `window.webkitIndexedDB.open` inventories, and the missing `indexedDB.databases()` enumeration shape is the new `indexeddbguard_databases` verdict.
- **`syncguard` bugs fixed**: a generic `.sync.register()` (`db.sync.register`, `queue.sync.register`, `regulator.sync.register`) no longer counts as Background Sync — register requires registration evidence (a reg/registration-named or `.registration` receiver, a variable assigned from `navigator.serviceWorker.ready`/`register(...)` in the same snippet, or the directly chained ready shape); `SyncManager` in a comment/string/object-key/local class declaration is inert, while real references (`'SyncManager' in window`, `window.SyncManager`, `typeof SyncManager`) inventory; the missing periodic shape (`registration.periodicSync.register`, `'PeriodicSyncManager' in window`) is the new `syncguard_periodic_register` verdict. Existing tests and the sample export moved from a `/* SyncManager */` comment to a real feature test for the new contract.
- **`gamepadguard` bugs fixed**: `gamepadconnected` counts only as a window-level listener (bare/`window`/`self` `addEventListener` with a decoded literal or literal-concatenated event name, or an `ongamepadconnected` handler assignment) — a bare string, an element/document listener, a dynamic or dynamically-glued name and a handler comparison stay inert; the symmetric `gamepaddisconnected` shape is the new `gamepadguard_disconnected_event` verdict.
- **`vibrateguard` / `broadcastguard` bugs fixed**: the shared fixes above; BroadcastChannel also inventories bare constructions without parentheses, double-parenthesised constructors and `Reflect.construct(...)`, while a bare `BroadcastChannel()` call (which throws) stays inert.
- **Verification**: `go test -race -cover` on the five packages (indexeddbguard 80.1%, syncguard 82.4%, vibrateguard 79.7%, gamepadguard 79.7%, broadcastguard 80.8%), `go vet` clean on the five plus `signals` and `cmd/b0la-hunt3r`, gofmt clean, and caller tests green (`signals` wave5/wave6 collect tests; CLI `TestIndexeddb/BackgroundSync/Vibrate/Gamepad/BroadcastGuardCommand`). Local only — not pushed.

## 2026-12-16 (hardening wave 18, local-only) — FP-killer hardening: nfcguard, audioguard, cachestorageguard, sensorguard, webcodecsguard

- **Selection**: only three packages had no hardening test file at all and all three were touched today (clientreport, matrixreport, planlint), so this wave took the five untouched-today packages with the thinnest stub hardening files (~1.1 kB each, mtimes 2026-12-14), claimed with placeholder wave-18 test files before editing. +25 top-level adversarial tests (FP/TP, boundary, unicode, huge input); every behaviour change was confirmed failing first.
- **Shared bugs fixed (all five)**: only executable code is scanned now (shared-shape `lex.go`: JS-typed script elements without `src`, inline event handlers, or a non-HTML JS body; comments, string/template text, regex literals, prose, `application/json` scripts and `src=`-script inline bodies no longer flag, while template-literal interpolation still does); global-qualified (`window.`/`globalThis.`/`self.`), bracket (`window['AudioContext']`), optional-chain, comment-separated, NBSP-separated and unicode-escape-spelled (`Audio\u0043ontext`) spellings now inventory, as do bare constructions without parentheses, double-parenthesised constructors and `Reflect.construct(...)`; lookalikes (`MyAudioContext`, `AudioContext2`, `foo.AudioContext`, bare `AudioContext()` calls, fullwidth/ZWJ spellings) stay inert; the lower-case prefilter that hid escape-spelled shapes is gone. Loopback now covers trailing-dot `localhost.`, `*.localhost.`, the whole 127/8 range, expanded `::1`, inet_aton spellings (`127.1`, `0x7f000001`, `2130706433`, with browser part bounds so `127.1.2.999` stays loud) and percent-encoded hosts (`%31%32%37.0.0.1`). Identity labels are trimmed and stripped of control characters (padded spellings aggregate as one identity, no line injection into details), methods are normalised, and control characters are stripped from template segments.
- **`nfcguard` bugs fixed**: a generic `.scan()` (barcode scanner, `document.scan()`) no longer counts as Web NFC — scan/write require NFC evidence (a variable assigned `new NDEFReader` in the same snippet, an ndef-named receiver, or a directly chained construction); the documented write shape now inventories as the new `nfcguard_write` verdict. Existing tests and the sample export moved from `r.scan()` to `ndef.scan()` for the new contract.
- **`audioguard` bugs fixed**: `new window.webkitAudioContext()` and `new window.OfflineAudioContext(...)` inventory (previously only the bare spellings did).
- **`cachestorageguard` bugs fixed**: `foo.caches.open(...)` member lookalikes no longer flag, a bare `caches.open` reference without a call is not a use, and `caches?.open?.(...)` / `caches['open'](...)` now inventory.
- **`sensorguard` / `webcodecsguard` bugs fixed**: the shared fixes above; WebCodecs also gains the missing symmetric `new AudioDecoder` shape as the new `webcodecsguard_audio_decoder` verdict.
- **Verification**: `go test -race -cover` on the five packages (nfcguard 81.0%, audioguard 80.2%, cachestorageguard 80.1%, sensorguard 80.2%, webcodecsguard 80.2%), `go vet` clean on the five plus `signals` and `cmd/b0la-hunt3r`, gofmt clean, and caller tests green (`signals` collect/wave tests; CLI `TestNfc/Sensor/Audio/Webcodecs/CacheStorageGuardCommand`). Local only — not pushed.

## 2026-12-16 (hardening wave 17, local-only) — FP-killer hardening: globalid, similarity, models, verdictbench, bfla

- **Selection**: five packages with no hardening test file, claimed with placeholder hardening files before editing. Only two no-hardening packages were strictly untouched today (recorder, replayplan) and a parallel wave claimed both at 06:46 UTC as this wave started; these five were the longest-idle remainder (mtimes 05:22–05:35 UTC, earlier completed build waves, rechecked before claiming). +30 top-level adversarial tests (boundary, unicode, huge input, encoding tricks, false-positive shapes that must not flag, true-positive shapes that must); every behaviour change was confirmed failing first (the cyclic-variables case OOM-killed the pre-fix test run, which was the bug).
- **`globalid` bugs fixed**: `CollectFromVariables` recursed forever on cyclic/hand-built deeply nested variables (depth cap now) and missed Go integer ID values (`int64`/`uint64` userId); GraphQL variable default values (`query($id: ID = "…")`) inventory, while `node(id:)` shapes inside block strings (description text) no longer do; a GraphQL body with trailing garbage after the envelope is rejected whole and a non-object `variables` value no longer blinds the query scan; bare `ID`/`Id`/`IDS` are ID names and `User.:42`-style type names are rejected (the deliberate `Note:~` local-ID pin stands).
- **`similarity` bugs fixed**: NaN thresholds passed validation (every comparison false, verdicts meaningless) and are now rejected; non-ASCII bodies tokenised to two empty sets and scored similarity 1 — two different unicode private bodies flagged "Bypassed!" — tokens are now unicode letters/digits and length ratio counts runes; a zero-value `Flagger` bypassed at similarity 0 on threshold 0 and now reports enforced-unknown with the config error; padded deny patterns are trimmed before matching.
- **`models` bugs fixed**: backslash-glued and standard-alphabet (`+`) base64 token segments and unsigned JWTs (empty signature) survived verbatim into endpoint templates and now fold to `{redacted}` (double-percent-encoded tokens already folded, pinned); comma-joined duplicate CSP policies are parsed as separate policies and intersected, and merging with a script-unrestricted policy (`img-src 'self'`) no longer erases the other policy's unsafe-inline/wildcard shape; `script-src-attr`/`style-src-elem`/`style-src-attr` `'unsafe-inline'` counts, and empty/unclosed/non-base64 `'nonce-'`/`'sha256-'` values earn no nonce shape; `Identity.String` folds control characters in the label, an unrecognised declared role defaults to `user` instead of being echoed, and header lookup trims padded names.
- **`verdictbench` bugs fixed**: a valid primary config with not-bypassed threshold above 0.75 made the whole run error on the unscoreable sensitivity row (row now skipped); whitespace-padded/control-carrying case IDs are rejected and `Text()` folds controls so a hostile ID cannot forge report lines; a backwards-stepping clock reported negative judging time (clamped); F1 is a defined 0 when precision and recall are both 0 instead of n/a.
- **`bfla` bugs fixed**: admin and low identities carrying the same credential (auth-shaped header value or session cookie) manufactured proof and are now refused before traffic — the baseline-failure test fixture that reused the low credential was corrected to a third credential; restore legs now get the same method whitelist, non-empty URL and auth-shaped-header refusal as the action leg; `authShaped` matches whole segments (`x_api_key`/`x-password`/`x-credential` count, `author`/`secretary` do not); proof values riding in the recorded request percent-encoded, JSON-escaped or in a header value are refused as reflection shapes; short unicode proof values are judged by rune count, padded/reserved/control-carrying identity labels are refused, leg traces redact proof values from transport errors and header values too, and an unreadable post-action verify no longer reports cleanup verified.
- **Verification**: race clean and coverage similarity 100.0%, verdictbench 98.7%, globalid 92.0%, models 94.1%, bfla 89.2%; `go vet` and gofmt clean on touched packages, `go build ./...` clean; downstream `graphql`, `mutation`, `cspguard` and `signals` packages pass. Local only — not pushed.

## 2026-12-16 (hardening wave 16, local-only) — FP-killer hardening: recorder, replayplan, replay, mutation, evidence

- **Selection**: five core pipeline packages with no hardening test file, claimed with placeholder hardening files before editing. Only `recorder`/`replayplan` were strictly untouched today (mtimes 2026-12-15); `replay`/`mutation`/`evidence` were the oldest-touched remaining candidates (2026-12-16 05:19–05:22 UTC) since every other unhardened package was touched later today. +19 top-level adversarial tests (boundary, unicode, huge input, encoding tricks, false-positive shapes that must not flag, true-positive shapes that must); every behaviour change was confirmed failing first.
- **`recorder` bugs fixed**: response bodies are capped at 4 MiB (`MaxResponseBytes`, oversized is an error, never recorded whole or silently truncated); the recorder is mutex-guarded and race-free under concurrent requests, and `Exchanges()` deep-copies header/cookie/CSP records; nil scope/client default safely (localhost scope, direct client) instead of panicking; captured-but-empty headers stay non-nil (that coverage pin corrected); `LoadExchanges`/`LoadHar` reject trailing garbage, nonsense statuses and empty method/URL, HAR base64 tolerates whitespace/case/alphabet variants and form `params` without a text body import as a urlencoded body; sanitisation drops payloads on not-present records, an overflowing/overlong duplicate join poisons the value instead of a later part resurrecting a partial policy, and policy-bearing headers win the 100-record cap over junk-name floods.
- **`replayplan` bugs fixed**: auth paths spelled with extensions (`login.json`), camelCase (`resetPassword`, `signIn`) or recovery/verification words (`verify-email`, `otp`, `mfa`, `magic-link`) are never drafted, while `authors`/`tokenizer`/`verification-reports` still draft; drafted URLs strip userinfo, credential query/matrix parameters and fragments so a saved draft plan is not a credential leak; templates canonicalise default ports, trailing-dot hosts, doubled slashes and query order, so one object is one draft set.
- **`replay` bugs fixed**: recorded method-override/range/host/framing headers never ride along (a "non-destructive" GET cannot become a DELETE), credential-shaped recorded headers (`X-Credential`, `X-Signature`, `X-Api_Key`, …) are neither carried nor shown unmasked; the trace URL and transport errors are scrubbed of userinfo, fragments and credential query/matrix values; `ReplayFresh` inserts its cache-buster before any fragment so the server actually sees it; method spelling is normalised consistently (`" get "` is non-destructive, `" delete "` is not).
- **`mutation` bugs fixed**: lowercase-hex and fully percent-encoded ID spellings swap, while opaque URIs (`mailto:`) and backslash authorities never swap inside the authority; BOM-prefixed JSON bodies swap as JSON (never misread as form data) and unicode-escaped/`\/`-escaped JSON ID spellings match; form content type is judged by media-type essence, not substring; hostile exponents cannot blow up numeric comparison; mutation descriptions fold control/bidi characters in parameter names, and a unicode-letter flank makes an ID part of a larger token.
- **`evidence` bugs fixed**: recorded URLs are scrubbed (userinfo/fragment dropped, credential query/matrix values redacted, canary hashed) in every artefact — contract JSON, Markdown, HTML, replay script and SARIF — and the marker is masked in title/detail/identities/Markdown, so the redaction attestation holds; Markdown interpolations fold controls and escape table/link/code syntax so hostile labels/reasons cannot forge report structure; a hostile recorded method is shell-quoted in `replay.sh`, never shell syntax; `writes_excluded` is derived from the exchanges, not trusted from the caller, and a decision without a second reproduction is refused; SARIF labels BFLA packs `BFLA-`, not `BOLA-`, and scrubs fragment/signature credentials (the HTML URL-markup pin now expects the scrub's percent-encoding).
- **Verification**: `gofmt` clean, `go vet` clean on the five packages, `go build ./...` OK; `go test -race -cover` green — recorder 96.5%, replayplan 91.7%, replay 86.9%, mutation 88.8%, evidence 91.1%; downstream `signals`, `calibrate`, `differ`, `clientreport`, `bfla`, `crawl`, `massassign`, `oracle`, `proofcontract` and `globalid` pass. Local only — not pushed; no live-lab claim.

## 2026-12-16 (hardening wave 15, local-only) — FP-killer hardening: bench, canary, canaryfile, findingstore, labplan

- **Selection**: five inventory/analysis packages with no hardening test file, untouched today (mtimes 2026-12-10/14/15), claimed with placeholder hardening files before editing. +14 top-level adversarial tests (boundary, unicode, huge input, encoding tricks, false-positive shapes that must not flag, true-positive shapes that must); every behaviour change was confirmed failing first.
- **`bench` bugs fixed**: an empty `--spec` value no longer silently means "no spec" (the roll-up ran without the operator's spec while looking like a spec run), a flag-like `--spec` value is refused instead of swallowing the next flag as a path, `--spec=<path>` works symmetrically with `--iterations=N`, and an empty export name is a usage error; a backwards clock is an error instead of negative timing, and a hand-built negative `Result` renders 0 ms, never negative.
- **`canary` bugs fixed**: the zero-value `Registry` no longer panics on `Register` (nil map); owner labels are normalised (padding cannot split one owner into two or manufacture a reassignment error) and control characters in a label are refused, while unicode labels still register; re-registering the bare mint record no longer erases the planted object binding the cleanup list depends on. Huge/unicode/invalid-UTF-8 bodies and fullwidth/uppercase lookalikes pin `FindMarkers`.
- **`canaryfile` bugs fixed**: the no-overwrite guarantee is atomic — without force the marker is hard-linked into place, so concurrent writers cannot all pass the existence check and silently overwrite each other (exactly one wins, the rest get `ErrExists`); `Read` bounds its load (4 KiB) and refuses non-regular files, so a huge file cannot exhaust memory and a FIFO/device cannot block it, and a UTF-8 BOM is tolerated; `CheckPermissions`/`Read` judge the path itself via `Lstat`, so a symlink to a locked-down target no longer passes as a regular 0600 marker file, and force-writing over a symlink replaces the link, never its target.
- **`findingstore` bugs fixed**: the fingerprint is length-prefixed — the old `|`-joined tuple let class `bola|read` + owner `victim` collide with class `bola` + owner `read|victim`, deduping a distinct finding away; URL templates canonicalise drifted spellings of one route (percent-encoded ids/letters, `//`/`.`/`..`/trailing-slash, default ports, trailing-dot hosts, scheme-relative hosts) and template signed, unicode-digit, braced-UUID, email, JWT and matrix-parameter instance segments, while route vocabulary (`v2`, `oauth2`, long lowercase words, filenames, encoded slashes, path case) survives; `Load` rejects `null`, missing/null `findings`, unknown keys, null entries and trailing data instead of silently wiping the store.
- **`labplan` bugs fixed**: `Validate` enforces the placeholder contract — `{{marker}}` only in create/restore bodies (never in a URL, never in a tamper body that would re-plant the canary), `{{id}}` only where the id is known, no unknown/unbalanced placeholders; URL templates must be absolute http(s) on one origin with no userinfo/query/fragment, bodies must be valid JSON after substitution, DELETE checks are bodyless and restored by re-creating (POST) while update checks carry a body and restore in place, and duplicate/control-character write-check names flag. The shipped crAPI/Juice Shop recipes still validate clean.
- **Verification**: `go test -race -cover` on the five packages (bench 98.8%, canary 96.8%, canaryfile 81.8%, findingstore 89.5%, labplan 89.3%), `go vet ./...` clean, gofmt clean, and caller packages (`cmd/b0la-hunt3r` bench/matrix/canary tests, oracle, replay, evidence, verdictbench, signals) green. Local only — not pushed.

## 2026-12-16 (hardening wave 14, local-only) — FP-killer hardening: rebind, webhook, webmanifest, passwordpolicy, evidenceindex

- **Selection**: five inventory/analysis packages with no hardening test file, untouched today (mtimes 2026-12-11/15), claimed with placeholder hardening files before editing. +28 top-level adversarial tests (boundary, unicode, huge input, encoding tricks, false-positive shapes that must not flag, true-positive shapes that must); every behaviour change was confirmed failing first.
- **`rebind` bugs fixed**: words merely ending in "id" (`valid`, `paid`, `grid`, `android`) and credential compounds (`x_session_id`, `refresh_token_id`, `csrf_token_id`) are not object references, while `project_id` still is; one identifier spelled differently is one value (UUID/ObjectId hex case, leading-zero integers, surrounding space) for both own-disclosure suppression and cross-identity detection; integral JSON floats (`123456.0`) and negative ids count, a 4-rune/8-byte string is not an 8-char strong value; bracket shapes (`project_id[]`, `project[id]`) and a nested `{"workspace":{"id":…}}` bind, an envelope `data.id` does not; padded methods count, `project_id`/`projectId` group as one field, and `Detail` folds control characters so a hostile identity cannot forge report lines.
- **`webhook` bugs fixed**: callback destinations classify in bare-host (`169.254.169.254/…`, `localhost:8080/…`), backslash, trailing-dot, `*.localhost`, IPv4-mapped and inet_aton spellings (`127.1`, `0177.0.0.1`, `0x7f000001`, integer), and the ECS/IPv6 metadata endpoints (`169.254.170.2`, `fd00:ec2::254`) are metadata, while userinfo lookalikes judge the real host; `x-hub-signature-256`/`stripe-signature` count as signature fields and an empty/null signature no longer dresses a payload as signed; `callback_uri`/`webhook_endpoint`/bracket names register, and an unclassifiable callback value is a registration attempt, never an unsigned receiver payload; `hook-receiver`/`my-hooks`/`hooks.json`/percent-encoded webhook paths inventory while `hookworm`/`shook` stay quiet, endpoint templates drop matrix parameters and group default-port/trailing-dot hosts; DELETE is a write, and same/empty/padded identity spellings cannot manufacture cross-identity registration.
- **`webmanifest` bugs fixed**: a default port spelled out and a trailing-dot host are the same origin (no false cross-origin), a non-default port still is; entity-encoded and backslash hrefs inventory; only real link elements are scanned (htmlscan shape) — comment/script/template links and `data-rel`/`data-href` lookalikes are inert, a quoted `>` does not truncate the tag, first duplicate attribute wins; manifest JSON reads escaped `start\u005furl` keys and a BOM, one non-string field no longer blinds the other, and the content-type gate is a real media-type check; `Detail` folds controls.
- **`passwordpolicy` bugs fixed**: real-element scanning (htmlscan shape with text/closing tags) — comment/script/template forms and `data-type`/`data-minlength` lookalikes are inert, unquoted attributes count, an unclosed form still inventories (two coverage pins corrected: unclosed form/tag render in a browser); autocomplete is a token list (`section-blue new-password` counts, `… current-password` is skipped); a huge minlength is strong rather than absent, `minlength="12abc"` and an empty `pattern=""` are no policy; form-kind phrases match on word boundaries (`registered` is not `register`) and entity/NBSP text (`Sign&nbsp;up`) classifies; `Detail` folds controls.
- **`evidenceindex` bugs fixed**: hidden directories (`.git`) are not failed packs; a symlinked, FIFO, device or directory `evidence-pack.json` is reported not-a-regular-file instead of being followed or blocking `Scan` forever, and pack reads are capped at 8 MiB with the cap named in the problem; Markdown cells escape HTML/link/backtick syntax and strip tabs, controls and bidi overrides so a hostile title cannot inject markup into the index.
- **Verification**: `gofmt` clean, `go vet` clean on the five packages, `go build ./...` OK; `go test -race -cover` green — rebind 98.5%, webhook 93.2%, webmanifest 93.6%, passwordpolicy 95.1%, evidenceindex 91.8%. Local only — not pushed; no live-lab claim.

## 2026-12-16 (hardening wave 12, local-only) — FP-killer hardening: apicost, jslib, domsink, dirlisting, paramtype

- **Selection**: five inventory/analysis packages with no hardening test file, untouched today (mtimes 2026-12-12/13), claimed with placeholder hardening files before editing. +17 top-level adversarial tests (boundary, unicode, huge input, encoding tricks, false-positive shapes that must not flag, true-positive shapes that must); every behaviour change was confirmed failing first.
- **`apicost` bugs fixed**: GraphQL alias counting is selection-set aware — argument names, variable definitions, directive arguments and input-object keys (all inside parentheses) no longer count as aliases, while true aliases interleaved with arguments do; block-string `\"""` escapes no longer end the string early. Pagination reads bracket/dotted names (`pagination[limit]`, `limit[]`, `page.limit`) and `;`-separated query/form pairs; duplicate JSON keys are judged worst-first for limit fields, list wrappers and GraphQL `query` (form-body `query=` also read); unpaginated lists are found through nested wrappers (`data.items`, `data.data`) and an empty/non-numeric pagination value (`limit=`, `limit=abc`, `page=xyz`, `cursor=`) no longer suppresses the verdict; `limit=Inf`/`Infinity`/hex/underscore spellings are not page sizes and a huge digit string clamps loud instead of being missed.
- **`jslib` bugs fixed**: only real script elements are scanned (htmlscan shape) — commented/textarea/template scripts, `data-src`, non-JS `type` (incl. importmap), title-attribute lookalikes, a library named only in the query string or host, prefix names (`notjquery-…`) and `data:` payloads no longer flag, and duplicate `src` keeps the first; unquoted/entity-encoded/percent-encoded/backslash/tab-cleaned srcs and `type="module"` now inventory (the unquoted-src coverage pin corrected); a prerelease of the threshold version (`jquery-3.5.0-beta`) is below the fix, version components compare as big integers (a 40-digit major no longer overflows to 0 and flags loud), and leading zeros compare numerically.
- **`domsink` bugs fixed**: only executable code is scanned (JS-type script elements without src, inline handlers, or a bare JS body; lex.go shape) — sinks/sources quoted in comments, strings, regexes, prose, textarea/template and non-JS blocks are inert; `innerHTML ==`/`===` comparisons, `foo.eval`/`foo.setTimeout`/`foo.document.write` members, `data-href` and commented/title `javascript:` lookalikes no longer flag; bracket sinks (`el["innerHTML"]=`, unicode-escaped identifiers, `window.eval`, indirect `(0, eval)(…)`, `Function(…)` without `new`, template-interpolation sources, `location.href` and string-concatenation timers now inventory; `javascript:` URIs are read from real href/src/action/formaction attributes with WHATWG cleanup (unquoted, entity-encoded, tab-split and leading-control forms count; NBSP-prefixed does not).
- **`dirlisting` bugs fixed**: markers are structural (htmlscan shape) — listings quoted in comments, textarea, template, script strings and title attributes no longer flag, and commented anchors no longer reach the parent-link threshold; Python http.server / Tomcat `Directory listing for /…` titles/headings inventory (including as the 403 blocked-but-enabled title proof), title attributes, entity-encoded slashes, nested-span headings, and single-quoted/unquoted nginx/parent anchors with nested/entity parent-link text now count.
- **`paramtype` bugs fixed**: every bracket group is judged — nested operators (`id[foo][$ne]`, `id[][$ne]`) are loud and an array of objects (`id[0][name]`) is object inventory; operators are case-sensitive (`$NE` is a field — that classify pin corrected); `;`-separated query/form pairs are read; duplicate JSON keys (including unicode-escaped duplicates and a BOM-prefixed body) are all read, so `{"id":"42","id":42}` in one body is multi-type.
- **Verification**: race clean and coverage apicost 94.3%, jslib 91.4%, domsink 82.0%, dirlisting 92.3%, paramtype 97.4%; `go vet` and gofmt clean on touched packages; downstream `signals` and `calibrate` packages pass. Local only — not pushed.

## 2026-12-16 (hardening wave 13, local-only) — FP-killer hardening: injectmark, loginform, referrerleak, sessionfix, sessionvalues

- **Selection**: five inventory/analysis packages with no hardening test file, untouched today (mtimes 2026-12-12), claimed with placeholder hardening files before editing (wave 12 claimed apicost/dirlisting/domsink/jslib/paramtype mid-selection, so those were dropped). +19 top-level adversarial tests (boundary, unicode, huge input, encoding tricks, false-positive shapes that must not flag, true-positive shapes that must); every behaviour change was confirmed failing first, including a sessionvalues data race under `-race`.
- **Shared HTML-parsing fixes** (`loginform`/`referrerleak`/`sessionvalues`, new per-package `htmlscan.go` in the wave-9 shape): only real elements are scanned — comments, template content and script/style/textarea/title raw text are inert; attribute names match exactly (`data-action`/`data-src`/`data-name` lookalikes neither flag nor teach), first duplicate attribute wins, unquoted and entity-encoded attributes count, `>` inside a quoted value does not truncate, and URL cleanup/canonical hosts apply (backslash authorities, tab-in-scheme, leading C0 controls, `:443`/trailing-dot same-origin).
- **`injectmark` bugs fixed**: short markers need word context — "Gibson"/"Saxon" no longer read as BSON/XPath errors, while `BSON type error` and `net.sf.saxon` still flag; NoSQL operators are read as parsed JSON keys (unicode-escaped `$n\u0065`/`\u0024ne`, `$or`/`$expr` and kin count, the same text inside a string value or prose does not); a probe in the URL fragment (never sent) is inert while a double-encoded probe and a form-encoded body probe count; HTML-entity/JSON-escape-encoded signatures decode; request/response scans are bounded at 256 KiB, a nonsense status (999) flags nothing, and an accepted operator object is no longer hidden by a soft error in the same exchange.
- **`loginform` bugs fixed**: forms are judged by the effective submission a browser makes — nested `<form>` starts ignored, unclosed forms still submit, `form="id"` association, submitter `formaction`/`formmethod` overrides, a cross-origin `<base href>` retargeting relative actions, invalid methods defaulting to GET, `method="dialog"` submitting nothing, and a disabled password field not counting; script/data-URI actions flag loud under new `loginform_script_action`; autocomplete token lists (`section-blue current-password`) and form-level `autocomplete="off"` are restrictions.
- **`referrerleak` bugs fixed**: sensitive names match across spellings (`resetToken`, `api-key`, `client_secret`, any `…token` suffix — `tokenizer` stays quiet), matrix parameters (`;jsessionid=…`) and `;` query separators count; only fetched subresources count (srcset/poster/object/input-image/track in, dns-prefetch/canonical/non-JS-script/data-src out, `<base>` retargeting honoured, https->http same-host is cross-origin); the effective referrer policy decides — a safe document/element policy protects the load and drops the loud verdict, an unsafe meta in either attribute order or unsafe element policy flags, and policy text in prose invents nothing.
- **`sessionfix` bugs fixed**: cookie evidence must precede the exchange it convicts (a session cookie first set after login is the deferred rotation, not pre-auth; one first set after logout does not make that logout loud); host pairing folds default ports/trailing dots and an unknown relative-URL host never pairs; session-ID URL shapes widen to matrix variants (`;PHPSESSID=`/`;sid=`), `;` query separators and framework names (`connect.sid`, `ASP.NET_SessionId`, `session-id`) while an empty value or fragment parameter is not an ID; POST `/session`/`/auth` are login-shaped and DELETE `/session` logout-shaped; only a session-like cookie on logout is the clearing shape (the plain-cookie pin corrected).
- **`sessionvalues` bugs fixed**: extraction reads real input/meta elements only with entity-decoded values; an empty placeholder never overwrites a learned token and oversized (>16 KiB) values are not learned; BOM-prefixed JSON bodies parse for extraction and substitution; anti-forgery/ViewState/form_key field names count while bare/auth tokens stay identity material; a numeric session field keeps its JSON number type on refresh; the store is mutex-guarded and race-free under concurrent observe/substitute.
- **Verification**: race clean and coverage injectmark 96.2%, loginform 91.8%, referrerleak 85.4%, sessionfix 98.7%, sessionvalues 93.9% (the new htmlscan copies are the uncovered tail); `go vet` and gofmt clean on touched packages; downstream `signals`, `calibrate` and `differ` packages pass and the cmd binary builds. Local only — not pushed.

## 2026-12-16 (hardening wave 11, local-only) — FP-killer hardening: depgraph, authasym, deserial, cachedeception, xloc

- **Selection**: guard packages exhausted, so five non-guard inventory/analysis packages with no hardening test file, untouched today (mtimes 2026-12-11), claimed with placeholder hardening files before editing. +25 top-level adversarial tests (boundary, unicode, huge input, encoding tricks, false-positive shapes that must not flag, true-positive shapes that must); every behaviour change was confirmed failing first.
- **`depgraph` bugs fixed**: a producer is read from every declared 2xx response, so a 201-only create (the canonical producer) and a 202 feed consumers; a bare `{id}`/`{uuid}` parameter is fed by any id-like field (`postId`, `docUuid` — `postUuid` is id-like now) and an id-like parameter by a bare `id`/`uuid`/`guid` field; words that merely end in "id" (`valid`, `paid`, `grid`, `android`, `hybrid`) no longer manufacture producers or feed parameters, while `userid` still counts; a nested relation's `author.id` is not the produced object's id, an envelope's `data.id`/`data[*].id` is; embedded-parameter segments (`{postId}.json`, `file-{id}`) are parameterised consumers; producers are indexed by path prefix instead of a quadratic scan.
- **`authasym` bugs fixed**: method/state spelling is normalised (case, padding) so it can neither hide nor manufacture an asymmetry; trailing slashes, `{id}.json` and `%7Bid%7D` item templates group with their collection; a HEAD read is the baseline when no GET is declared (GET wins ties); an exact duplicate write entry is reported once; an unknown write state is labelled `write-unknown-while-read-*`, not dressed up as undeclared-while-secured; `Detail` folds control characters so a hostile path cannot forge report lines; writes are indexed by (path, method) instead of a quadratic scan.
- **`deserial` bugs fixed**: Java/.NET base64 prefixes count only as a token at a boundary with stream after it (a bare prose mention and a prefix glued inside a longer token are quiet; `data=<token>` still counts), and the .NET type name must not be glued to a longer name (`…BinaryFormatterFactory`); a PHP object must be well-formed — declared class-name length matching the class, a real class name, and the `:<count>:{` tail — so prose mentions with a lying length are quiet; YAML `!!python/name` and `!!python/module` (both spellings) inventory; a form-glued base64 pickle (`data=<pickle>`) and CRLF/JSON-escaped-CRLF protocol-0 pickles inventory; one invalid percent escape elsewhere no longer blinds the decoded pass; a protocol-relative URL templates to `//host/path`, not `://host/path`, and default-port/trailing-dot hosts group together.
- **`cachedeception` bugs fixed**: acronym-prefixed private fields (`IDToken`, `APIToken`) read as private JSON while `tokenizer` stays quiet; default-port/trailing-dot hosts and private-segment case in any position group as one endpoint; a matrix parameter value (`;jsessionid=…`) and decoded separators/controls never land in the endpoint or `Detail` (re-escaped, no forged segments or lines); browser URL cleanup applies (tab/LF/CR removed, backslash spellings normalise, `/account/.css` inventories with suffix `/.css`).
- **`xloc` bugs fixed**: session/token material is never an observation in any location or spelling — compound names (`csrfToken`, `access_token`, `refreshToken`), a `/sessions/<uuid>` or `/reset-token/<uuid>` path, and a bare `id` nested under a session object are all excluded, while `author_id` still collects; the same identifier spelled differently is one value (UUID/ObjectId hex case, leading-zero integers, JSON `42.0`/`4.2e1`/beyond-int64 integers); a nested path's two resource ids and bare ids under different body parents are not duplicate-params (aliased named keys at one level still are); semicolon separators, an invalid-escape sibling, bracket parameters (`user_id[]`, `user[id]`), plural ids (`ids`, `userIds`), `companies`/`company_id` singularisation and a BOM JSON body all carry identifiers; a non-identifier value under an id name (controls, a JWT, an over-long token) is never collected or printed, while a short slug id still conflicts.
- **Verification**: race clean and coverage depgraph 99.0%, authasym 97.4%, deserial 98.0%, cachedeception 98.3%, xloc 95.0%; `go vet` and gofmt clean on touched packages; downstream `signals` and `calibrate` packages pass. Local only — not pushed.

## 2026-12-16 (fuzz wave, local-only) — fuzz targets for identities, planlint, matrixreport; identities YAML loader crashes fixed

- **Targets added** (parsers that lacked one; the client-report evidence-pack parser is `proofcontract.Parse`, already fuzzed, and `globalid` already had a target): `FuzzParseIdentitiesYAML` (the exact `LoadIdentities` parse path — yaml.v3 node tree → `nodeToAny` → `ParseIdentities` — minus the file read; success invariants: ≥2 identities, unique trimmed labels, valid declared role, non-empty auth material), `FuzzParseLintPlan` (`planlint.Parse`+`Lint`: deterministic, severities only error/warning, `HasErrors` agrees, empty plan errors, JSON round-trip preserves the Lint verdict), `FuzzParseRowsRender` (`matrixreport.ParseRows` non-nil + JSON round-trip; Markdown/HTML deterministic, planted `<script>` markup escaped in HTML and flattened in Markdown). Seed corpora mirror the existing fixtures with non-credential placeholder values only.
- **Crashes found and fixed in `identities`** (both confirmed failing before the fix, now pinned as fuzz seeds): a complex YAML mapping key (`? [1, 2]: x`, `? {a: b}: x`, `? !!binary …: x`) panicked with "hash of unhashable type" when `nodeToAny` used the decoded key as a Go map key — unhashable keys are now a config error; a self-referential alias (`a: &x {b: *x}`) recursed until stack overflow — `nodeToAny` now walks with an active-path cycle check (sibling anchor reuse still works), a 128-level depth cap, and a 100,000-node expansion budget so anchor blow-ups error instead of exhausting memory (worst synthetic expansion now errors in ~42ms).
- **Fuzz runs (30s each, local)**: identities 127,700 execs, planlint 477,710 execs, matrixreport 488,970 execs — no crashes after the identities fix (the identities run's exec rate stalled late under parallel-wave CPU contention; its saved corpus and synthetic worst cases all replay in milliseconds). `gofmt`/`go vet` clean on touched packages; identities/planlint/matrixreport/clientreport tests pass and the cmd binary builds. Local only — not pushed.

## 2026-12-16 (hardening wave 10, local-only) — FP-killer hardening: jwtalg, methodoverride, pathnorm, sri, xxe

- **Selection**: five guard packages with no hardening test file, untouched today (mtimes 2026-12-12/13). +20 top-level adversarial tests (boundary, unicode, huge input, encoding tricks, false-positive shapes that must not flag, true-positive shapes that must); every behaviour change was confirmed failing first.
- **`jwtalg` bugs fixed**: duplicate JSON header keys are judged worst-first (a second `alg:"none"` or an injection-shaped `kid` in either position inventories loud — verifiers disagree on first-vs-last, including unicode-escaped duplicate keys); kid shapes widened to absolute paths, drive paths, `file:`/http(s) URL kids, `..;/`, double-encoded and overlong-UTF-8 traversal, while an ordinary `union-key-2024` kid no longer flags on the bare word union (UNION SELECT still does); an empty-payload alg=none token inventories, a candidate glued to padding junk (`token=extra`, `token===`) does not, NBSP-padded `none` is not the none algorithm, and a double-percent-encoded token in the URL is seen.
- **`methodoverride` bugs fixed**: `_method` is read only from a real field — a query/form pair (percent-decoded name, `;` separator honoured), a top-level JSON field (unicode escapes decode, duplicate keys all read), a multipart field or an XML element — so prose, nested JSON, an escaped fake inside a JSON string, a form value, and junk-suffixed values (`DELETEfoo`, `DELETE%00`) no longer manufacture a tunnel; `_method=POST` through GET/HEAD is a non-safe tunnel and loud (the old no-verdict pin corrected; through POST it stays a no-op).
- **`pathnorm` bugs fixed**: canonical-refused evidence and trailing-slash/case twins are scoped to one authority host, so a refusal on one host no longer promotes a variant served on another; a scheme only counts at the start (`://` inside a path is path text) and backslash authorities (`https:\\host\admin`, `\\host\admin`) resolve as authorities with the backslash spelling kept as the variant shape; encoded matrix parameters (`%3bjsessionid=…`) and encoded dotdot segments (`%2e%2e`, now loud — that pin corrected) inventory as their raw spellings, overlong `%c0%af`, IIS `%u002f` and unicode slash spellings fold to separators, and decoded control characters fold to `{redacted}` in templates instead of forging report lines.
- **`sri` bugs fixed**: markup is tokenised as a browser reads it — comments, script-string/textarea/template content, `data-src`/`data-integrity` lookalikes, non-JS script types, duplicate `src` (first wins), `rel="notstylesheet"`/NBSP/alternate stylesheets and default-port/trailing-dot same-origin scripts no longer flag; unquoted/entity-encoded `src`, a quoted `>` before `src`, backslash/tab-cleaned authorities, a cross-origin `<base href>` retargeting a relative script, and non-default-port origins now inventory; integrity metadata only counts when a browser would enforce it (sha256/384/512, right digest length — the `sha384-abc`/`sha384-x` pins in sri and signals corrected to a real digest), and mixed content covers `srcset` candidates and video posters; oversized hosts are labelled, not echoed.
- **`xxe` bugs fixed**: a marker quoted in an XML comment or CDATA section, commented inside the internal subset, trailing after the DOCTYPE/root with no subset, a PUBLIC declaration missing its system literal, and a form-feed separator no longer flag — entities are read only from the internal subset, external DTDs only from the declaration head; UTF-16 (BOM or bare), double-percent-encoded, JSON `\u`-escaped and HTML-entity-encoded documents now inventory; a protocol-relative recording templates to `//host/path`, not `://host/path`.
- **Verification**: race clean and coverage jwtalg 96.2%, methodoverride 96.6%, pathnorm 96.6%, sri 89.6%, xxe 89.1%; `go vet` and gofmt clean on touched packages; downstream `signals` and `calibrate` packages pass. Local only — not pushed.

## 2026-12-16 (hardening wave 9, local-only) — FP-killer hardening: xhrguard, storageguard, speculationguard, relguard, mediaguard

- **Selection**: five guard packages with no hardening test file, untouched today (mtimes 2026-12-14), claimed with placeholder hardening files before editing to avoid parallel-wave picks. +25 top-level adversarial tests (boundary, unicode, huge input, encoding tricks, false-positive shapes that must not flag, true-positive shapes that must); every behaviour change was confirmed failing first.
- **Shared JS-lexing fixes** (`xhrguard`/`storageguard`, lex.go in the wave-7 shape): only executable code is scanned (script elements with a JS type and no src, inline handlers, bare JS bodies; comments blanked, string/template literals placeholdered with decoded values, regexes skipped, unicode whitespace folded, bracket/optional-chain normalised), so calls quoted in comments/strings/regexes/prose/non-JS blocks are inert and lookalikes (`$x` vs `x`, `mylocalStorage`, case variants) do not flag; executed spellings inventory — bracket access, optional chaining, unicode-escaped identifiers, JS escapes in literals, literal concatenation (a literal glued to a dynamic part is dynamic, not a literal), template-interpolation calls.
- **`xhrguard` bugs fixed**: `withCredentials` is judged by its last simple assignment per receiver (later `false`/`0`/`""`/unknown or a compound `true && false` clears an earlier `true`; `!0`/`1`/`'yes'`/bracket/escaped forms count; `==` is not an assignment); URL cleanup and origin folding apply (backslash authorities and C0/tab tricks reach the other host, `:0443`/trailing-dot/host-case/WHATWG IPv4 spellings `127.1`/`0x7f000001` are same-origin, userinfo does not hide the host).
- **`storageguard` bugs fixed**: sensitive keys match name segments and known compounds, not substrings — `tokenizer`/`secretary`/`passwordless` and metadata keys (`token_type`, `jwt_issuer`, `password_hint`) are quiet, while `accessToken`/`client_secret`/`apiKey`/`bearer`/`authorization`/`auth`/`pwd`/`credentials` flag; keys longer than the old 128-byte cap, escaped/concatenated keys, `globalThis`/`self` receivers and logical assignment (`??=`) count; a dynamic-concatenated key is dynamic, not loud.
- **Shared HTML-parsing fixes** (`speculationguard`/`relguard`/`mediaguard`, htmlscan.go): only real elements are scanned — comments, template content and script/style/textarea/title raw text are inert; attribute names match exactly with quoted values consumed whole and entity-decoded, first duplicate wins, `>` inside a quoted value does not truncate, solidus-separated attributes parse; URL cleanup/origin folding as in `xhrguard` (backslash authorities, `:0443`, trailing dot, IPv4 spellings).
- **`speculationguard` bugs fixed**: rule parsing is strict and per-rule per the HTML Standard (exact `source`/`eagerness` enums — `" Document "`/`"IMMEDIATE"`/`"whenever"` invalidate the rule, unknown keys and urls+where conflicts discard it, document source is inferred from `where`, a non-string URL discards its whole rule, invalid referrer-policy/tag/requires/predicate values discard it; the old case-insensitive/unknown-eagerness/empty-rule coverage pins were corrected); an invalid rule or non-array action no longer discards valid siblings; entity-encoded `type` counts while NBSP-padded type and duplicate-type-first-wins are honoured.
- **`relguard` bugs fixed**: NBSP does not separate rel tokens, a duplicated rel token is one judgement, `as` is an enumerated attribute with no trimming (`as=" script "` is other-as, not loud code preload; the old padded-`as` coverage pin was corrected), empty `hreflang` is not an hreflang alternate.
- **`mediaguard` bugs fixed**: `data-src` and title-attribute lookalikes (`title="src=http://…"`, `title="muted"`) no longer flag or suppress, duplicate `src` keeps the first value, NBSP-prefixed `http:` is not an http source, boolean attributes keep HTML semantics (`autoplay="false"` autoplays, `muted="false"` mutes), cross-origin folding covers trailing-dot/IPv4/userinfo/backslash hosts.
- **Verification**: race clean and coverage xhrguard 88.2%, storageguard 82.9%, speculationguard 88.9%, relguard 91.9%, mediaguard 91.6% (new lex/htmlscan copies are the uncovered tail); `go vet` and gofmt clean on touched packages; downstream `calibrate` passes and `signals` passes without `-race` (its 30s stress bound trips under `-race` with parallel waves running — 46.5s there vs 8.2s plain, a timing bound, not a correctness failure). Local only — not pushed.

## 2026-12-16 (hardening wave 8, local-only) — FP-killer hardening: notificationguard, svgguard, webrtcguard, workerguard, serviceworker

- **Selection**: the four remaining `*guard` packages with no hardening test file, untouched today (mtimes 2026-12-14/15), plus `serviceworker` (the guard-style registration inventory workerguard defers to) as the fifth, since a concurrent wave claimed mediaguard/relguard/speculationguard/storageguard/xhrguard mid-selection; the five were claimed with placeholder hardening files first. +31 top-level adversarial tests (boundary, unicode, huge input, encoding tricks, false-positive shapes that must not flag, true-positive shapes that must); every behaviour change was confirmed failing first and is documented in the test comments.
- **Shared JS-view fixes** (new per-package `jsview.go` in notificationguard/webrtcguard/workerguard/serviceworker): comments (JS and HTML) and regex literals are blanked, identifier unicode escapes decode (the old substring prefilters hid `Notific\u0061tion`, `Work\u0065r`), unicode whitespace folds, and hosts canonicalise as browsers compare origins (case, trailing dot, IPv6 and WHATWG IPv4 spellings `127.1`/`0x7f000001`/`0177.0.0.1`, default ports with leading zeros `:0443`); loopback secure contexts cover the whole 127/8 range and trailing-dot `localhost`/`*.localhost` (the notificationguard 127.0.0.2 pin corrected), while `127.0.0.1.evil…` and `localhost.evil…` stay loud. Code quoted inside a string literal is still counted, as in earlier waves.
- **`notificationguard` bugs fixed**: receiver-exact, case-sensitive matching — `foo.Notification`, `$Notification`, `foo.window.Notification` and `NOTIFICATION` no longer flag, while `self`/`globalThis`/`top` prefixes, bracket notation and optional chaining inventory; commented-out calls are inert and a comment marker inside a string does not hide the real call.
- **`svgguard` bugs fixed**: bodies are tag-scanned with SVG depth tracking — commented-out SVG, CDATA, text content, `title`-attribute lookalikes, script/style/textarea content and `data-href`/`data-onload` no longer flag; nested SVG (script after an inner `</svg>`), unclosed inline `<svg onload>` (that coverage pin corrected) and self-closing `<svg/>` are blocks as browsers build them; attribute names are exact with first-duplicate-wins, `>` inside a quoted value does not truncate the tag, named entities (`&Tab;`, `&colon;`) decode once while `&nbsp;javascript:` stays relative; served context is the content-type essence (`text/html; note=image/svg+xml` is inline) and an XML SVG document is case-sensitive (`<SCRIPT>`/`ONLOAD=` there are unknown names, the same bytes as `text/html` execute).
- **`webrtcguard` bugs fixed**: `RTCPeerConnection` must be constructed on the global object (bare calls, `new foo.RTCPeerConnection`, `$RTCPeerConnection` and commented constructions are inert; `window`/`self`/`globalThis` bracket forms and `webkitRTCPeerConnection` inventory); ICE entries are quoted literal values with a host shape, so prose `turn:over`/`stun:gun` and unquoted documentation URLs invent no server, while IPv6 hosts and trailing-dot same-host judge canonically; a TURN credential is an effective top-level `credential` entry in the same object as the `urls` entry (last duplicate wins) — a neighbouring object's field, an empty value, a fetch-style `credentials:"include"` and plural/capitalised keys browsers ignore (that coverage pin corrected) no longer make it loud, and a credential beyond the old 256-byte window in a long object now does; signalling hints match whole host/path/identifier segments (`heartc`, `peerless`, `socketry`, `signalement` are ordinary words), and cleartext URLs are read from decoded literals (escapes, `http:\/\/`, literal concatenation; a dynamic suffix is not guessed).
- **`workerguard`/`serviceworker` bugs fixed**: receiver-exact, case-sensitive construction/registration (`new foo.Worker`, `new $Worker`, `NAVIGATOR.SERVICEWORKER.REGISTER`, `foo.serviceWorker.register`, bare `serviceWorker.register` and commented calls are inert; `self`/`globalThis`/`top` prefixes, bracket/optional-chain and escape spellings inventory); script literals decode JS escapes and join literal concatenation, a literal glued to a dynamic part is not guessed (the dynamic part can carry an `@authority`), and URLs get browser cleanup (backslash and extra-slash authorities are cross-origin — the serviceworker `https:///no-host` classify pin corrected — tab-in-scheme, leading C0 controls, `:0443`/trailing-dot same-origin, non-default port cross-origin); `serviceworker` scope is read as JavaScript evaluates the options object (nested objects and `}`-bearing strings do not hide it, quoted keys count, last duplicate wins, a spread after scope makes it unknown, a cross-origin root scope a browser refuses is not broad).
- **Verification**: race clean and coverage notificationguard 92.9%, svgguard 92.4%, webrtcguard 84.7%, workerguard 86.9%, serviceworker 84.8% (the four JS guards carry the duplicated JS view); `go vet` and gofmt clean on touched packages; downstream `signals` and `calibrate` packages pass. Local only — not pushed.

## 2026-12-16 (hardening wave 7, local-only) — FP-killer hardening: clipboardguard, credentialguard, deviceguard, fontguard, importmapguard

- **Selection**: five guard packages with no hardening test file, untouched today (mtimes 2026-12-15), avoiding waves 2–6 and Week-5 packages. +28 top-level adversarial tests (boundary, unicode, huge input, encoding tricks, false-positive shapes that must not flag, true-positive shapes that must); every behaviour change was confirmed failing first.
- **Shared JS-lexing fixes** (`clipboardguard`/`credentialguard`/`deviceguard`, new per-package `lex.go`): only executable code is scanned — JS-typed script elements without `src` plus inline event-handler attributes, a non-HTML body is one script — and bodies are lexed (comments/HTML comments blanked, string/template literals replaced by decoded placeholders, regex literals skipped, template interpolations still scanned, unicode whitespace folded, unterminated literals marked inert), so calls quoted in comments/strings/prose/regexes, a non-JS script block or an external script's ignored inline body no longer flag, and `$navigator`/`x.navigator`/`mydocument` lookalikes stay inert; executed spellings now inventory — bracket member access (`navigator['clipboard']['writeText'](document['cookie'])`), optional chaining/call, unicode-escaped identifiers (`clipbo\u0061rd`, which the old substring prefilters hid), NBSP-separated tokens and inline handlers.
- **`clipboardguard` bugs fixed**: the sensitive source is judged inside the exact balanced `writeText` argument list — a semicolon inside a string no longer truncates it, a cookie read in the next statement (semicolon or ASI) is not blamed on the write, a source beyond the old 300-byte window is seen (that coverage pin corrected), and the literal text `"document.cookie"` / `document.cookieJar` is not a source; `execCommand` takes any quote form with ASCII case-insensitive `copy` (`COPY`, backtick, escape-spelled).
- **`credentialguard` bugs fixed**: only the `provider`/`providers` field decides cross-origin — a cross-origin `iconURL` no longer manufactures a federated-provider verdict; provider URLs resolve as browsers resolve them (backslash authority, protocol-relative, `:0443` and trailing-dot same-origin, userinfo does not hide a foreign host); `credentials.get` is classified by top-level option keys (quoted/shorthand keys count, a `'password'` string value and `password:false` request nothing); a string or lookalike identifier naming `PasswordCredential` in `store` is a generic store, while `new window.FederatedCredential(...)` counts.
- **`deviceguard` bugs fixed**: `geolocation.watchPosition` inventories beside `getCurrentPosition` (new shape `geolocation:watchPosition`); loopback secure contexts cover the whole 127/8 range, expanded `::1` and trailing-dot `localhost`/`*.localhost` (the old 127.0.0.2 pins corrected in both deviceguard and credentialguard), while `localhost.example.test` and `128.0.0.1` stay loud.
- **`fontguard` bugs fixed**: commented-out/quoted/prose `@font-face` blocks are inert (style-element extraction, comment/string-aware block scan, a comment may sit between `@font-face` and its block, an unclosed block is closed by EOF — that coverage pin corrected); declarations split at top-level semicolons only, so a `font-family` string naming `font-display`/`src` neither suppresses nor invents, and a `local("url(http://…)")` name is not a fetch; font/hint URLs resolve as browsers resolve them (backslash authority cross-origin, `:0443`/trailing-dot same-origin, a `:443` or entity-encoded preconnect hint covers a portless font, commented/title-lookalike hints do not, `>` inside a quoted link attribute does not hide the hint); CSS escapes in `url()` decode (`\68 ttp:` is the http font it loads).
- **`importmapguard` bugs fixed**: commented-out import maps are inert and script attributes are tokenised (title `type=importmap` lookalikes inert, `>` inside a quoted attribute and solidus-before-`type` parse, entity-encoded `type` decodes, first duplicate `type` wins); targets resolve as browsers resolve them (backslash authority, tab-in-scheme, leading C0 controls, `:0443`/trailing-dot same-origin, userinfo foreign); a non-URL-like address (`mod.js`, `#frag`, `?q`) is malformed, not same-origin; an integrity key spelling the same resolved URL (default port, protocol-relative) covers the target. Shared with fontguard: WHATWG authority parsing makes `http:///host` name that host (both classify pins corrected).
- **Verification**: race clean and coverage clipboardguard 88.8%, credentialguard 87.7%, deviceguard 87.4%, fontguard 94.3%, importmapguard 96.0% (the three JS guards carry the duplicated lexer); `go vet` and gofmt clean on touched packages; downstream `signals` and `calibrate` packages pass. Local only — not pushed.

## 2026-12-16 (hardening wave 6, local-only) — FP-killer hardening: grpcguard, isolationguard, otpguard, locationguard, windowopenguard

- **Selection**: five guard packages with no hardening test file, untouched today (mtimes 2026-12-12–14), avoiding the wave-5 picks (beaconguard, captchaguard, contenttypeguard, eventsourceguard, fetchguard — captchaguard/contenttypeguard were dropped mid-wave when wave 5 claimed them concurrently) and waves 2–4/Week-5. +22 top-level adversarial tests (boundary, unicode, huge input, encoding tricks, false-positive shapes that must not flag, true-positive shapes that must); every behaviour change was confirmed failing first and is documented in the test comments.
- **`grpcguard` bugs fixed**: content-type is judged by essence — invented suffixes (`application/grpc-foo`, `grpc-webfoo`), a bare `+`/`-` and junk after a space no longer manufacture gRPC, while `grpc-web-text(+proto)` and `;` parameters detect; method spelling normalises (`post`/` POST `/`Post` aggregate as one POST entry); sensitive keywords match at a camel/underscore segment start, so `MigrantList`/`Readministration` are ordinary methods while `DeleteUser`/`UserDelete`/`deleteuser`/`EXPORTDATA` still flag loud.
- **`isolationguard` bugs fixed**: COEP `unsafe-none`/unrecognised values are no embedder policy, not a failed isolation attempt (`require-corp`/`credentialless` and valueless COEP still flag); missing-COOP needs a real HTML document — content-type essence decides (`application/json; note=text/html`, `text/htmlx` are not pages, `application/xhtml+xml` is) and the body sniff anchors at the document start (BOM/doctype/comment prologs count, `<html` in a JSON string or `<htmlx>` does not); Permissions-Policy parsing is structured-field honest (NBSP is not whitespace, quoted `"*"` is not the wildcard, quoted origins containing commas/parens do not split directives, a second Permissions-Policy header counts); NBSP-padded COOP is not `same-origin`.
- **`otpguard` bugs fixed**: specifically-named code parameters in API spellings (`verificationCode`, `one_time_code`, `otp_code`, `totp_code`) are code parameters anywhere; a 429 on the template suppresses attempt-volume even when the throttled request carries no recorded code (per method); JSON bodies parse properly (unicode-escaped keys decode, floats like `1234.5` are not 4-digit codes, huge codes report true length); form/query pairs split on `&`/`;` with malformed siblings skipped; non-ASCII decimal digits count by digits, not bytes.
- **`locationguard` bugs fixed**: `self`/`top`/`parent`/`globalThis` prefixes and bracket notation (`location["href"]`, `window["location"].assign`) navigate like bare `location`, while `$location`/`foo?.location` lookalikes do not flag; JS escapes are the literal value (`\u006aavascript:`, `\x6a…`, escaped identifiers, comments between tokens, commented-out code inert); browser URL cleanup applies (backslash authorities are cross-origin, leading C0 controls strip, NBSP does not, default ports fold with leading zeros `:0443`).
- **`windowopenguard` bugs fixed**: identifiers are case-sensitive (`WINDOW.open`/`window.Open`/`$window.open`/`foo.window.open` are not `window.open`; `top`/`parent`/`window["open"]` are); literal arguments decode JS escapes and reject concatenation (`"java"+"script:…"` is dynamic, a comment before the literal is not); URL cleanup applies (tab-in-scheme and C0-prefixed `javascript:` flag loud, backslash authorities are cross-origin, `"_self "` is a named context not the keyword, `:0443` folds); argument scanning is capped so many unbalanced calls cannot make it quadratic or swallow a later real call.
- **Verification**: race clean and coverage grpcguard 100.0%, isolationguard 98.3%, otpguard 98.1%, locationguard 95.4%, windowopenguard 92.5%; `go vet` and gofmt clean on touched packages; downstream `signals` and `calibrate` packages pass. Local only — not pushed.

## 2026-12-16 (hardening wave 5, local-only) — FP-killer hardening: beaconguard, captchaguard, contenttypeguard, eventsourceguard, fetchguard

- **Selection**: five guard packages with no hardening test file, untouched today (mtimes 2026-12-13/14), avoiding waves 2–4 and Week-5 packages. +30 top-level adversarial tests (boundary, unicode, huge input, encoding tricks, false-positive shapes that must not flag, true-positive shapes that must); every behaviour change was confirmed failing first.
- **Shared JS-lexing fixes** (`beaconguard`/`eventsourceguard`/`fetchguard`): bodies are now lexed (comments and HTML comments blanked, string/template literals replaced by decoded placeholders, regex literals skipped with keyword-aware division disambiguation, template interpolations still scanned, unicode whitespace folded), so calls quoted in comments/strings/regexes/template text are inert and lookalike identifiers (`$fetch`, `fetch$`, `$navigator`, `new $EventSource`) do not flag; executed spellings inventory — unicode-escaped identifiers (`sendBe\u0061con`, the old substring prefilter hid those), bracket notation (`navigator["sendBeacon"]`, `window["fetch"]`), optional chain/call, `globalThis` receivers, parenthesised and concatenated literals, and JS escapes in the literal (`\x68ttp:`, `\u0068ttps:`, octal, line continuations); a literal glued to a dynamic part (`"https://host/" + path`) is no longer read as a literal target. URL classification gets browser cleanup (C0 trim, tab/LF/CR removal, backslash separators) and canonical hosts (leading-zero default ports `:0443`, WHATWG IPv4 spellings `127.1`/`0x7f000001`/`2130706433`/`0177.0.0.1`, IPv6 folding); a huge identifier run cannot make lexing quadratic.
- **`fetchguard`/`eventsourceguard` option semantics**: options are evaluated as JavaScript evaluates them — last duplicate wins (`credentials:"include"` then `"omit"` is not loud, and vice versa), nested objects do not leak options, quoted/escaped keys and template values count, a spread of a literal object merges while an unknown spread/computed key clears earlier values, and option-shaped text in strings/comments inside the call is inert. `withCredentials` uses WebIDL truthiness (`!0`, `1`, `"false"` are credentialed; `0`, `null`, `""` are not).
- **`captchaguard` bugs fixed**: a captcha word in a comment, prose, an unrelated attribute, a script string or a submitted username no longer suppresses the loud verdict — a marker is a widget class/id token (NBSP does not separate class tokens, entity-encoded classes count), a provider script/iframe, a `grecaptcha/hcaptcha/turnstile.render|execute` call, or a submitted token field; sensitive shapes a browser routes now count (entity-encoded `type="pass&#119;ord"`, unquoted form action, `>` inside a quoted attribute before the action, `/login.html`, `/userLogin`, `/sign-in`, `/login;jsessionid=…`) while commented markup, `data-type`/`title` lookalikes, script-string tags and space-padded `type=" password"` stay inert; token replay compares decoded values across JSON escapes and multipart bodies, counts requests not fields (same value under two fields in one request is not a replay), honours last-duplicate JSON keys, and measures the placeholder bound in characters, not bytes.
- **`contenttypeguard` bugs fixed**: tag names need a real boundary (`<htmlx>`/`<svgx>`/`<scriptx>` are not HTML/SVG), fragments after comments/BOM and `<a\thref>` shape as HTML, an `<html>` inside an XML root stays XML, UTF-16 HTML shapes as HTML, JSON scalars shape as JSON while JSON with trailing garbage does not, and WebP/AVIF/ICO/TIFF/gzip/bzip2/xz/7z/rar/zstd magic is recognised; charset parameters parse as MIME parameters (a semicolon inside a quoted note is not a parameter, single quotes do not quote, first duplicate wins, spacing inside quotes is fine), an invalid media-type essence is `other` rather than a text type, and an NBSP-only body is content, not emptiness.
- **Verification**: race clean and coverage beaconguard 95.4%, captchaguard 97.5%, contenttypeguard 96.6%, eventsourceguard 93.0%, fetchguard 94.1%; `go vet` and gofmt clean on touched packages; downstream `signals` and `calibrate` packages pass. Local only — not pushed.

## 2026-12-16 (hardening wave 4, local-only) — FP-killer hardening: frameguard, postmessageguard, samlguard, smuggleguard, soapguard

- **Selection**: five guard packages with no hardening test file, untouched today (mtimes 2026-12-12/13). +22 top-level adversarial tests (boundary, unicode, huge input, encoding tricks, false-positive shapes that must not flag, true-positive shapes that must); every behaviour change was confirmed failing first.
- **`frameguard` bugs fixed**: commented-out iframes, `title` attribute lookalikes and `data-src`/`data-sandbox` no longer flag or hide; `>` inside a quoted value no longer truncates the tag; `srcdoc` takes precedence over `src`; unquoted/entity-encoded/solidus attributes, backslash and tab-cleaned URLs, and entity-tab `data:` frames are judged as browsers resolve them; default ports (incl. `:0443`), host case and trailing dot are same-origin; NBSP does not separate sandbox tokens while entity-encoded escape-combo tokens still flag. (Same HTML-parsing treatment wave 3 gave `iframesandbox`.)
- **`postmessageguard` bugs fixed**: bodies are now lexed (comments blanked, string/template literals replaced by placeholders, regex literals skipped, unicode whitespace folded), so code quoted in comments/strings neither invents a listener/wildcard nor poses as an origin check or `JSON.parse`; `onmessage ==` comparison and lookalike identifiers (`notpostMessage`) are inert; wildcard/explicit sends are read from the real argument list — extra transfer argument, `{targetOrigin: ...}` options, template literals, long/semicolon-bearing payloads, upper-case schemes, escape-spelled literals (`'\x2a'`, `'mess\u0061ge'` — the old substring prefilter hid those); backtick/NBSP/bracket-`onmessage` listeners and `onmessage` content attributes count; explicit-target userinfo is never recorded.
- **`samlguard` bugs fixed**: exact Signature/SignedInfo element names only (`NotSignature`, comment/CDATA-quoted signatures no longer sign; commented assertions do not flag); extra assertions beyond the signed count surface as the unsigned/wrapping shape instead of hiding behind a signature; duplicate SAMLResponse/RelayState values are all judged (stacks disagree on first-vs-last); RelayState gets browser cleanup (backslash authority, tab/C0 stripping) and trailing-dot same-host is not external, oversized hosts are labelled not echoed; empty SAML parameters over http and the whole 127/8 loopback range no longer flag plaintext; metadata needs an EntityDescriptor/EntitiesDescriptor element or a `/saml/metadata` path boundary, not the word in prose or a lookalike path.
- **`smuggleguard` bugs fixed**: obfuscated Content-Length names (`content_length`, `x-content-length`, padded) flag loud under new `smuggleguard_cl_obfuscated_name` — the mirror desync primitive previously read as plain chunked; duplicate canonical CL/TE records served flag loud under new `smuggleguard_duplicate_framing_header` (CL.CL/TE.TE shape); TE/CL variant list widened to control-padded, internal-space and trailing-colon spellings (the old near-miss coverage pin for the last two was corrected); response-side obfuscated/duplicate framing is judged like the request side, and canonical+obfuscated response pairs count as ambiguous response framing.
- **`soapguard` bugs fixed**: a foreign `Security` element with no WS-Security namespace/prefix no longer suppresses the loud verdict (custom prefixes bound to the WS-Security namespace still count); a foreign-prefixed `Envelope` with no SOAP namespace is not SOAP surface (custom prefixes bound to a SOAP namespace are); unicode operation names scan and inventory; fault detail inside CDATA or entity-encoded categorises; sensitive markers match whole name segments (`GetAdministeredDoses` is not admin, `GetUsers` still flags); SOAP 1.2 content-type `action=` without a SOAPAction header is detected; action spellings naming the same operation (trailing slash, query, percent-encoding) are not mismatches; DOCTYPE internal subsets with quoted brackets no longer swallow the envelope.
- **Verification**: race clean and coverage frameguard 97.2%, postmessageguard 90.1%, samlguard 97.7%, smuggleguard 97.9%, soapguard 99.5%; `go vet` and gofmt clean on touched packages; downstream `signals` and `calibrate` packages pass. Local only — not pushed.

## 2026-12-16 (architecture docs wave, local-only) — docs/architecture.md updated to the current tree

- **Counts verified from the tree/binary, not carried over**: **183 named subcommands** (built binary usage output: 184 usage lines including the bare `<target-url>` scope check; the three since the 180-command tree are `verify-action` 181st, `similarity-bench` 182nd, `client-report` 183rd) and **197 internal packages** (`go/internal/` directory count). Command-group table re-summed to 183 (proof core live 5, proof-core offline 7, bench 2); every usage command checked present in the doc; stale "113 offline modules" diagram label corrected to the 152 recording-inventory commands.
- **Proof core section added**: per-package roles for `canary`/`canaryfile`, `replay`, `oracle`, `stateverify`, `bfla`, `evidence` and `clientreport`, grounded in each package's doc comment — canary-only write targets, second-clean-run reportable bar, BFLA response/state proof shapes, hash-only evidence packs, confirmed-only client-report counting. Intro updated to the 2026-12-16 live status (crAPI read + Juice Shop write CONFIRMED; live delete/BFLA/GraphQL/Autorize still pending) and the data-flow diagram extended with `client-report` and the similarity calibration path.
- **Identity roles, globalid, similarity/verdictbench sections added**: declared `role: admin|user|anonymous` semantics (absent = user, never enforced; unknown = load error; declared mismatch refuses pre-traffic); strict Relay global-ID recognition feeding `graphql`/`mutate-plan` as candidates, never findings; Autorize-equivalent similarity baseline (reimplementation, frozen 0.85/0.50 thresholds) vs oracle calibration in `verdictbench`, explicitly offline with no live Autorize claim. Exit-code bullet corrected: `1` also covers confirmed/reportable findings (CI gating).
- Docs only, local only — not pushed; no code or live claim changed.

## 2026-12-16 (hardening wave 3, local-only) — FP-killer hardening: autocompleteguard, downloadguard, pingguard, iframesandbox, formtransport

- **Selection**: five guard packages with no hardening test file, untouched today (mtimes 2026-12-14), avoiding the wave-2 and Week-5 packages. +20 top-level adversarial tests (boundary, unicode, huge input, encoding tricks, false-positive shapes that must not flag, true-positive shapes that must); every behaviour change was confirmed failing first and is documented in the test comments.
- **Shared HTML-parsing fixes** (all five): commented-out markup (including unterminated comments) no longer flags or hides a real tag; attribute lookalikes inside a quoted `title` value are inert (exact attribute names, quoted values consumed whole, first duplicate attribute wins); `>` inside a quoted value before the real attribute no longer truncates the tag; attribute values are entity-decoded (`cc&#45;number`, `po&#115;t`, `allow&#45;scripts`, `&#106;avascript:`); URL references get browser cleanup (tab/LF/CR stripped, `https:\\host` and `\\host` read as slashes, query backslashes preserved); solidus-before-attribute (`<form/method=...>`, `<iframe/src=...>`) parses; default ports fold including leading zeros (`:443`, `:0443`, `:080` same-origin; `:0` and non-default ports stay cross).
- **`autocompleteguard` bugs fixed**: unclosed forms extend to EOF and nested form start tags are ignored, so their fields keep the outer form's GET judgement; an NBSP-padded or otherwise invalid method defaults to GET instead of reading as POST; autofill token grammar is enforced (`cc-number shipping`, `shipping off`, NBSP-joined tokens are invalid, not proper/off); disabled fields and checkbox/button/submit-type inputs are inert; name hints match whole segments (`hotpot` is not an OTP field).
- **`downloadguard` bugs fixed**: `<area download>` is inventoried like `<a download>`; an entity-tab `java&#9;script:` href is the dangerous scheme it executes as; the unguarded attribute-regex cache map that concurrent `Analyze` calls raced on is gone (concurrent-use test added).
- **`pingguard` bugs fixed**: NBSP does not separate ping targets (one target, not a multi-target); multi-origin counting normalises host case and default ports, so one origin spelled three ways is not multi-target.
- **`iframesandbox` bugs fixed**: bare `srcdoc` is present; NBSP does not separate sandbox tokens (`allow-scripts\u00a0allow-same-origin` is one unknown token, not the escape combo); invented `allow-*` tokens are counted, not echoed into shapes (a planted value could ride out verbatim before — only known sandbox token names are recorded now).
- **`formtransport` bugs fixed**: enabled submit controls with `formaction`/`formmethod` overrides are judged as their own submissions (a safe POST form with an http `formaction` button flags loud; inert `type=button`/disabled controls do not); unclosed forms extend to EOF (the old unclosed-form coverage pin was corrected); NBSP-padded method defaults to GET; prefixed autocomplete tokens (`billing cc-number`, `section-x one-time-code`) declare their field class; disabled fields are not submitted; name hints match whole segments (`cardinal_direction`, `hotpot`, `tokenizer` stay plain).
- **Verification**: race clean and coverage autocompleteguard 99.6%, downloadguard 99.4%, pingguard 97.0%, iframesandbox 98.0%, formtransport 98.3%; `go vet` and gofmt clean on touched packages; downstream `signals` and `calibrate` packages pass. Local only — not pushed.

## 2026-12-16 (examples wave, local-only) — Examples for the new proof commands, each validated by running the binary

- **`examples/verify-action-plan.sh` + `examples/verify-action-identities.example.yaml`**: `verify-action` is flag-driven (no plan file), so the script is the plan — read proof (`--marker-file`) and state proof (`{{marker}}` create + admin read-back + restore DELETE) against `http://127.0.0.1:8888` by default, env-overridable; identities example shows `role: admin|user` tags with placeholder values only. Validated against a throwaway local lab (not shipped): both shapes CONFIRMED `function_level` (`function_privileged_proof` / `function_state_effect_verified`), exit 1 each, cleanup verified; `validate-config` OK on the identities example.
- **`examples/authz-matrix-function-plan.json`**: two `"kind": "function"` checks (expect-contains read + templated state) with named admin/as. `plan-lint` → `OK (2 checks, no problems)`; run against the same throwaway lab (port-adjusted copy) → 2 CONFIRMED `function_level` reportable rows, exit 1, cleanup verified.
- **`examples/similarity-bench-sample-cases.json`**: honest shape documentation — `similarity-bench` takes **no input file** (`[--iterations N]`, 27-case corpus built in; passing a file exits 2), so this records three corpus case shapes with synthetic bodies and the exact verdict rows the command prints for them, verified by running `similarity-bench --iterations 20` (baseline P 0.375/R 0.667, oracle P 1.000/R 0.778).
- **`examples/client-report-sample-pack.json` + `examples/client-report-sample-matrix.json`**: labelled fixture pack (confirmed BFLA `function_level`, API5:2023/CWE-863, hash-only proof, localhost) plus a two-row matrix sample. `proof-contract` valid; `client-report` in both md and html → `1 confirmed finding(s), 2 matrix check(s)`, class derived `function_level`.
- `examples/README.md` index updated with all six files and the exact try-it commands. No credential-shaped literals (placeholder auth text, hash-only proof values); localhost only. Examples/docs only, local only — not pushed; no live-lab claim (throwaway local fixture lab only).

## 2026-12-16 (security docs wave, local-only) — Proof-command threat model in docs/security.md

- **`docs/security.md` updated to the 2026-12-16 tree** with a per-command threat-model table for `plant-canary` / `replay` / `verify-write` / `verify-action` / `authz-matrix` / `client-report` (traffic, write gate, target constraint, cleanup), every claim grounded in the code (`internal/scope`, `internal/replay`, `internal/stateverify`, `internal/bfla`, `internal/oracle/private.go`, `internal/evidence`, `internal/clientreport`, the cmd wiring) — no invented guarantees.
- **Scope allowlist limits stated**: exact hostname match only (default localhost trio, `--allow` adds and cannot remove), http/https + no userinfo, but any port/path/method on an allowed host is in scope; no DNS resolution/pinning; redirects never followed, no env proxy, 250 ms spacing, 4 MiB body cap. Batch pre-check unevenness called out: `verify-action` and matrix function checks refuse whole-run before traffic, matrix read/write checks and `replay` exchanges are checked per leg (earlier traffic may already have sent).
- **`--allow-writes` semantics**: mandatory for plant/verify-write/matrix, optional-but-required-for-state-changing in replay/verify-action; GET/HEAD/OPTIONS pass without it (a mutating GET is not gated); the flag binds neither target nor count, and confirmation multiplies writes (second clean run + unauthenticated/cache legs), so `replay --allow-writes` on a non-idempotent recording executes repeatedly incl. unauthenticated. Declared role tags enforced, undeclared admin designation trusted; failed admin baseline stops verify-action before low-privilege traffic.
- **Canary-only property scoped honestly**: holds for verify-write/matrix write (owner pre-state marker + stability double-read, no write on unstable state) but binds the read URL, not the write/restore URLs — same-object is operator discipline. Does not hold for replay writes, verify-action targets, or plant-canary's create endpoint.
- **Redaction/hash-only with named gaps**: 128-bit markers, 0600 atomic marker file after read-back, hash-only console/packs, env-placeholder replay.sh, client-report offline + contract-refusal + scrub/RedactURL — versus `--out-export` 0644 raw marker/body, negative-control marker/private-value in URL query (target logs), raw expect-values on argv/in plan JSON, pack URL-query/body secrets not scrubbed (only canary/proof values masked), pattern-based client-report scrub, 0644 outputs.
- **Cleanup verification semantics**: restored/unchanged/deleted-gone shapes, candidate-only without restore+verified cleanup, reportable-with-unverified-cleanup warning preserved, verify-action per-leg restore read-back, and the narrowness of the check (marker/proof presence only — ownership transfer, related records and notifications unchecked; plant leaves objects, failed read-back = manual cleanup, no automatic teardown).
- **Shared-content downgrade lesson** from the 2026-12-16 crAPI community post: mechanically CONFIRMED, analyst-downgraded — authenticated-shared is the analogue of public access, unauthenticated control cannot see it, baseline downgrade only when baseline bodies supplied (replay only, 1024 cap; matrix read/verify-action have none); operator must judge intended audience and check feed/list/share surfaces.
- **Private-value extraction FP controls**: sensitive-field/whole-email only, metadata-qualifier veto, length/placeholder/request-reflection exclusions, coordinate-only numerics with precision/range rules, caps as misses, second-run/reflection/unauthenticated/cache/baseline controls, hash-bound proof — plus residual paths (owner response assumed private, substring-anywhere match, fail-open control legs in replay/matrix-read vs fail-closed verify-action). Operator rules extended accordingly.
- Docs only, local only — not pushed; no code or live claim changed.

## 2026-12-16 (hardening wave 2, local-only) — FP-killer hardening: basetag, metarefresh, targetblank, mixedcontent, documentdomain

- **Selection**: five guard/inventory packages with no hardening test file, avoiding everything touched earlier today (oracle, evidence, bfla, globalid, graphql, mutation, signals, identities, similarity, verdictbench, clientreport, and the Week-5 wave's cspguard/csvguard/jsonpguard/cookieprefix/protopollution). +20 top-level adversarial tests (boundary, unicode, huge input, encoding tricks, false-positive shapes that must not flag, true-positive shapes that must); every behaviour change was confirmed failing first and is documented in the test comments.
- **Shared HTML-parsing fixes** (basetag/metarefresh/targetblank/mixedcontent): commented-out markup (including unterminated comments) no longer flags or hides a real tag; `data-href`/`data-src`-style lookalikes and attribute names inside a quoted `title` value are inert (exact attribute names, quoted values consumed whole, first duplicate attribute wins, valueless first `href` wins for `<base>`); `>` inside a quoted value before the real attribute no longer truncates the tag (basetag/metarefresh); attribute values are entity-decoded (`https://evil&#46;example.test`, `target="_bl&#97;nk"`, `rel="noopen&#101;r"`); URL references get browser cleanup (tab/LF/CR stripped, `https:\\host` and `\\host` read as slashes); solidus-before-attribute (`<base/href=...>`) parses; default ports fold (`https://host:443`, `:0443` same-origin; `:0` and non-default ports stay cross).
- **`metarefresh` bugs fixed**: refresh grammar now accepts a comma separator and fractional delay with no integer part (`content=".5;url=..."`); an absurd/overflow delay (thousands of digits) still inventories its target with a bounded `delay=huge` shape instead of dropping the refresh or blowing up the detail string (the old overflow-drops-refresh test pin was corrected).
- **`targetblank` bugs fixed**: `<area href target="_blank">` is inventoried like `<a>`; a `rel=noopener` inside a quoted title no longer manufactures protection; NBSP does not separate rel tokens (`rel="x\u00a0noopener"` is one token, not protection).
- **`mixedcontent` bugs fixed**: passive loads beyond `src` are inventoried — `img`/`source` `srcset`, `link[rel=preload]` `imagesrcset`, `video poster`; submit-control `formaction` (button/input, inert `type=button`/`type=text` excluded) flags like an http form action; protocol-relative same-host subresources now shape as `same-origin`, not `cross-origin`.
- **`documentdomain` bugs fixed**: matching is case-sensitive as JavaScript is (`Document.domain`, `DOCUMENT.DOMAIN`, `document['Domain']` no longer flag; the old `DOCUMENT.DOMAIN` coverage pin was corrected); `$`/unicode-glued identifiers (`$document`, `document.domain$`) are different names and do not flag; unicode-escaped spellings (`document.dom\u0061in`, `docu\u006dent.domain`, bracket-string escapes), template-literal bracket form and comments between tokens are recognised, while punctuation escapes (`document\u002edomain`) are not manufactured into member access; logical assignment (`&&=`/`||=`/`??=`) counts as assignment. The documented comment/string-literal counting is unchanged.
- **Verification**: race clean and coverage basetag 99.4%, metarefresh 99.5%, targetblank 97.8%, mixedcontent 99.0%, documentdomain 98.5%; `go vet` and gofmt clean on touched packages; downstream `signals` and `calibrate` packages pass. Local only — not pushed.

## 2026-12-16 (tutorial wave, local-only) — Verification-first tutorial + operator docs for the proof commands

- **`docs/tutorial.md` §§15–23 rewritten/added** as a worked verification-first walkthrough on the local labs, replacing the short generic proof-core sketch: prerequisites + `validate-config` (real output), per-command exit-code table (incl. `replay` inconclusive exiting 0 and `client-report` write failure exiting 1), `plant-canary` (Juice Shop address, `--out-export`), `replay` private-value CONFIRMED (crAPI vehicle location, `owner_private_value_match` on `email`, exit 1) and canary CONFIRMED mechanically then analyst-downgraded as shared forum content (crAPI community), defended Juice read NOT_CONFIRMED, the crAPI unauthenticated order endpoint as broken-auth/not-BOLA, `verify-write` PUT CONFIRMED twice with cleanup verified plus the defended DELETE and the candidate/exit-3 rule, `authz-matrix` on the live Juice plan (PUT reportable / DELETE not confirmed; the saved matrix JSON's stale pre-fix `object_delete` class label flagged) incl. `"kind": "function"` checks with batch pre-traffic refusal, `verify-action` refusal without a lab admin (exact error, exit 2, re-run) plus the two proof-shape templates labelled not live-proven, a verdict-reading table, `similarity-bench` (summary lines re-run: baseline P 0.375/R 0.667 vs oracle P 1.000/R 0.778, timing machine-local), `client-report` (re-run: 1 confirmed finding, 2 matrix checks; confirmed-only counting, matrix-as-coverage), and §23 honest limits (live delete/BFLA/GraphQL/Autorize outstanding, intended-audience operator judgement, private-value extraction bounds, lab fragility incl. community `*:8087` bind, cleanup-vs-cascade, no CVSS claim). Every flag checked against the built binary's usage output (`--help` per command, Go via `~/workspace/tools/go/bin`); accepted-but-unlisted flags (`plant-canary --out-export`, `verify-write --json-out`, `authz-matrix --workers`/`--md-out`) are called out as usage-line drift instead of silently relied on. Expected verdicts come from `labs/verification/live-proof-2026-12-16.md` — no invented flags or output; template commands (generic notes plan, admin/widgets routes) are labelled placeholders.
- **`docs/index.md` updated**: tutorial entry now describes §§1–14 offline + §§15–23 proof walkthrough; write-verification entry mentions function checks/`verify-action`; live-proof and similarity-bench records linked under Labs and calibration.
- Docs only, local only — not pushed; no new live claim.

## 2026-12-16 (demo wave, local-only) — Runnable demo script + release gates updated

- **`docs/demo-script.md` rewritten** as a runnable, timed 5-minute demo on today's live proof flow: build + `validate-config`, `plant-canary` (Juice Shop address, read-back verified), `replay` CONFIRMED (crAPI vehicle location, private-value proof), `verify-write` CONFIRMED (Juice Shop address PUT, cleanup verified), `verify-action` refusal without an admin identity (exit 2, before traffic — shown as a feature), evidence-pack tour (`evidence-index`, `report.html`, `replay.sh`), and `client-report` close. Every command checked against the built CLI's usage output; `validate-config`, the `verify-action` refusal, `evidence-index` and `client-report` additionally run for real. Expected verdicts are taken from `labs/verification/live-proof-2026-12-16.md` — no invented output; defended/pending items (Juice read + DELETE, live delete/BFLA/GraphQL) are stated as such in the script.
- **`docs/release-checklist.md` gates updated honestly** to 2026-12-16: live read + write proof checked done; live delete, BFLA (no lab admin) and GraphQL confirmation open; similarity-baseline benchmark checked built (offline calibration, baseline P 0.375/R 0.667 vs oracle P 1.000/R 0.778) with live Autorize itself still pending; licensing decision still pending the user; demo script + `client-report` (183 CLI) checked, demo video and real-engagement report still open; pre-release safety review reworded now that the engine exists (still not done).
- Local only — not pushed.

## 2026-12-16 (client-report wave, local-only) — Week 7 pulled forward: client-grade report aggregation

- **`client-report` (183rd CLI, `internal/clientreport`)**: aggregates one or more evidence-pack JSONs (proof-contract packs from `replay`/`verify-write`/`verify-action`) plus an optional `authz-matrix --json-out` file into a single client deliverable — Markdown or standalone HTML (inline CSS, no scripts/external assets). `--title/--client/--date/--owner/--as/--format/--out`; pack paths positional; matrix-only reports allowed.
- **Confirmed only**: executive summary counts by severity and by class (derived from pack title/OWASP — the contract has no class field, labelled as derived) include only CONFIRMED, contract-valid packs. Non-confirmed packs are listed as triage; matrix candidates/inconclusive rows are coverage, never findings; reportable matrix rows are not added to the count (row+pack may be the same issue) and a reportable-rows-without-packs gap is flagged on the face of the report; exact duplicate packs count once; contract-invalid packs refuse the whole report.
- **Per finding**: title, severity, OWASP/CWE, hash-only proof summary (proof SHA-256, oracle rule/detail, reproductions/second clean run), exchange comparison matrix with response hashes, the pack's remediation, and concrete retest instructions (fresh canary, replay.sh with env-placeholder credential, fixed behaviour, twice + controls, CI regression test). Plus methodology (verification-first, unauthenticated/reflection/cache controls, second clean run), scope/guardrails (hosts/methods/writes union from packs), matrix coverage table with cleanup warnings, and honest limitations (supplied-evidence-only, coverage bounds, hash-only proof, no CVSS claim).
- **Redaction asserted**: every operator-supplied string is scrubbed before emission (canary markers hash-masked, bearer/JWT/labelled-secret values and emails placeholdered) and URLs render via `models.RedactURL` (query/fragment/userinfo dropped, token path segments folded), so a hand-edited pack cannot smuggle a raw marker/token/private value into the deliverable; HTML additionally escapes all dynamic values. Tests plant secrets in title/detail/remediation/URL/matrix detail and assert absence from both formats while the proof hash remains.
- **Verification**: new package tests (aggregation/counts/sort, redaction, matrix-only gap, invalid/empty refusal, class derivation, determinism/HTML escaping, writes/scope union) + CLI end-to-end (md/html/matrix-only/usage errors, leak assertions); CLI catalogue/README badge/parity updated 182 → 183. Local only — not pushed; no live claim.

## 2026-12-16 (build wave, local-only) — Week-5 FP-killer hardening: cspguard, csvguard, jsonpguard, cookieprefix, protopollution

- **Selection**: five guard/inventory packages with no hardening test file (protopollution also had no fuzz file), avoiding the packages touched earlier today. +22 top-level adversarial tests (boundary, unicode, huge input, encoding tricks, false-positive shapes that must not flag, true-positive shapes that must); every behaviour change was confirmed failing first and is documented in the test comments.
- **`cspguard` bugs fixed**: a commented-out meta policy, `data-http-equiv`/`data-content` lookalikes suppressed the missing-CSP verdict; unquoted meta attributes, entity-encoded values and `>` inside a quoted content value were missed; multiple meta policies and header+meta now intersect like duplicate headers (a weak policy neutralised by a strong one no longer flags, an empty first meta no longer hides a later one); `frame-ancestors` in a meta policy (ignored by browsers) no longer earns the strong shape; content-type essence decides HTML (`application/json; note=text/html` and `text/htmlx` are not pages) and body sniffing anchors at the document start.
- **`csvguard` bugs fixed**: signed spreadsheet numbers in scientific/thousands/percent spelling (`-5e-3`, `-1,000`) were flagged as formulas; mixed space/tab/CR prefixes (`" \t=2+5"`) and BOM-prefixed first cells slipped through; a content-type parameter mentioning `text/csv` invented an export (essence now decides); semicolon-delimited exports declared by content type/path now parse with `;` so formula cells are seen (body-shape recognition stays comma-only, per the existing pin).
- **`jsonpguard` bugs fixed**: content-type substrings invented verdicts (`application/json; note=javascript` read as JavaScript, `application/jsonp` as plain JSON; essence now decides, `+json` suffixes still count); a sensitive resource behind a format suffix or matrix parameter (`/api/account.json`, `/api/me.json`, `account;jsessionid=…`) lost its sensitive verdict; reflection shapes a JS engine executes are recognised (repeated `/**/` guards, leading `;`, comment before the call parenthesis, BOM, unicode callback identifiers), while `cb1.`/`cb1..x` no longer count as call shapes.
- **`cookieprefix` bugs fixed**: loopback spellings beyond `127.0.0.1` (`127.0.0.2`, the whole 127/8 range, `localhost.`, `dev.localhost.`) were flagged insecure-transport; lookalike hosts (`localhost.evil.example`, unicode homographs) stay flagged; a spaced `Set-Cookie` header name is still judged.
- **`protopollution` bugs fixed**: key matching is now exact as JavaScript property access is — spaced or literally-quoted keys (`{" __proto__ ": …}`, `{"'__proto__'": …}`), spaced bracket steps and unbalanced brackets (`a[__proto__`) no longer flag, while quoted bracket steps (`a["__proto__"]`) and unicode-escaped keys still do.
- **Verification**: race clean and coverage cspguard 100.0%, csvguard 98.9%, jsonpguard 100.0%, cookieprefix 100.0%, protopollution 99.4%; `go vet` and gofmt clean on touched packages; downstream `signals` and `calibrate` packages pass. Local only — not pushed.

## 2026-12-16 (build wave, local-only) — Identity roles + matrix function checks

- **Identity role tags**: identities YAML entries may declare `role: admin|user|anonymous` (`internal/identities`, `models.Identity.Role`/`EffectiveRole`). Absent = `user` and never enforced (old files unchanged); unknown/non-string role is a load error, never silently dropped. `identities.CheckFunctionRoles` refuses before traffic when a declared `--admin` is not role admin or a declared `--as` is role admin — enforced in `verify-action`, in `internal/bfla` validation (every caller), and as a whole-plan pre-check in `authz-matrix`. The tag is operator metadata, never proof; `role: anonymous` still requires auth material (the synthetic unauthenticated leg sends no credentials).
- **Matrix function checks**: `authz-matrix` plans accept `"kind": "function"` — one privileged request (`url`/`method`/`body`, `{{marker}}` templating supported) delegated to the `internal/bfla` probe, with `expect_contains`/`expect_absent`/`verify_url`/`restore_*` proof shapes or marker-file proof, and optional per-check `admin`/`as` identity labels defaulting to the matrix `--owner`/`--as`. Rows carry `kind` in console detail and JSON (`matrixreport.Row` round-trips it); reportable function rows enter the finding store under the admin/low labels. Unknown labels, admin==as, declared-role mismatches and out-of-scope URLs refuse the whole matrix before any traffic.
- **Plan lint**: `plan-lint` validates function checks offline against the shapes bfla refuses pre-traffic (missing/relative url, bad method, both/short expect values, expect_absent/restore without verify_url, templating without verify_url, fixed effect without restore, proof value inside the recorded request, spaced `{{ marker }}`, admin==as) and warns on cross-kind fields that would be ignored.
- **Tests**: role loading/normalisation/unknown-role and `CheckFunctionRoles` table; bfla declared-role refusals with zero lab hits; planlint function valid/error/warning shapes; cmd end-to-end matrix function rows on vulnerable (CONFIRMED, reportable, `function_level`) and defended (NOT_CONFIRMED) admin routes, expect-contains with named admin, verify-action and matrix role refusals pre-traffic. No new CLI command in this wave. Local only — not pushed; no live-lab claim.

## 2026-12-16 (benchmark wave, local-only) — Similarity baseline vs oracle calibration

- **`similarity-bench` (182nd CLI, `internal/similarity` + `internal/verdictbench`)**: the Autorize-equivalent similarity baseline (reimplementation — not Autorize, not Burp) from the Week 6 benchmark protocol §5 — status + normalised-body token-Jaccard similarity (differ normaliser), frozen 0.85/0.50 thresholds, frozen enforcement-detector deny patterns, "Bypassed!" / "Not bypassed" / "Is enforced??" verdicts — run against the deterministic oracle (reportable = CONFIRMED twice, cache classification included) over the same 27 synthetic + recorded-shape cases (9 ground-truth vulnerable, 18 not reportable; vulnerable/defended/public/reflected/field-stripped/cache-leak shapes, values synthetic, shapes modelled on the 2026-12-16 live proof).
- **Actual corpus numbers (deterministic counts)**: similarity TP6/FP10/FN3/TN8 + 2 indeterminate, precision 0.375, recall 0.667, F1 0.480, 2.667 flags/TP (primary: "Is enforced??" counts as a triage flag); oracle TP7/FP0/FN2/TN9 + 9 indeterminate, precision 1.000, recall 0.778, F1 0.875. Sensitivity: indeterminate excluded P 0.357/R 0.625, as negative P 0.357/R 0.556; bypass thresholds 0.75/0.95 identical to primary (FP bodies are identical at similarity 1.000 — threshold tuning cannot fix that shape). Corpus is adversarially weighted, so corpus precision is not field precision.
- **Honest misses both ways**: baseline false-positives on identical public/reflected/cache/public-access bodies and misses 403 error-body, small-body and list leaks; oracle misses vulnerable cases with no proof token and a base64-encoded marker, and stays indeterminate on 9 negative shapes instead of calling them findings. Judging time ≈44–62 µs/case (similarity) vs ≈3.5–13 µs/case (oracle) in quiet runs, 200 iterations, machine-local; network/rate-limiter costs not measured. **Live-lab Autorize itself was not run (no Burp)** — the live crAPI/Juice Shop benchmark remains pending, no live claim. Record: `labs/verification/similarity-bench-2026-12-16.md`; numbers also in `docs/benchmarks.md`.
- Local only — not pushed.

## 2026-12-16 (daily build, local-only) — First live-lab CONFIRMED proofs

- **Live read BOLA confirmed on crAPI**: bob replaying alice's `GET /identity/api/v2/vehicle/{uuid}/location` received her coordinates and email (unauthenticated: 401). Verdict CONFIRMED via owner private value, second clean run, reflection/public/cache controls clean; evidence pack written. Full record: `labs/verification/live-proof-2026-12-16.md`.
- **Live write BOLA confirmed on Juice Shop**: bob's `PUT /api/Addresss/{id}` rewrote alice's canary address and transferred ownership; verify-write CONFIRMED twice with cleanup verified. Juice address read and DELETE remained defended (NOT_CONFIRMED). Live delete confirmation still outstanding.
- **Bugs found live, fixed**: replay CLI never populated oracle private values (only canaries could confirm) — new `oracle.ExtractPrivateValues` wired in with controls; evidence packs refused private-value-only proof — proof now bound by SHA-256 hash; write class followed disappearance instead of method (PUT gone mislabelled object_delete) — class now follows method.
- **Honest negatives**: crAPI order endpoint serves owner email/phone unauthenticated (broken-auth/public class, correctly not BOLA); crAPI community service died after seeding; no live BFLA or GraphQL claim.

## 2026-12-16 (build wave, local-only) — Vertical (BFLA) confirmation probe

- **`verify-action` (181st CLI, `internal/bfla`)**: the missing live BFLA probe the `adminpath` inventory named. One recorded privileged request (method/URL/headers/body) runs as the admin baseline, is replayed as a low-privilege identity, replayed unauthenticated (public baseline), checked against a reflection control, and replayed low-privilege a second clean time (cache-busted for non-destructive methods). New oracle class `function_level`.
- **Deterministic verdicts only**: CONFIRMED requires the canary marker / declared private value in the low-privilege response, or the privileged effect in an admin verify read-back (`--verify-url`) that was absent before the low-privilege action — with unauthenticated and reflection controls clean, reproduced twice. Status/size/timing similarity never confirms: served-but-unproven is INCONCLUSIVE, defended is NOT_CONFIRMED, proof visible unauthenticated is INCONCLUSIVE (public access, a different bug). A failed admin baseline stops the probe before any low-privilege traffic.
- **Write attribution**: `{{marker}}` templating plants a fresh canary per leg, so the admin baseline can never contaminate the low-privilege leg's state proof; a fixed effect value (`--expect-contains`/`--expect-absent`) requires a `--restore-*` reset leg verified by read-back, and is refused before traffic without one. State-changing methods require `--allow-writes`; scope allowlist (localhost default) is pre-checked for action, verify and restore URLs before any traffic; recorded auth headers are refused.
- **Evidence packs**: function-level packs map to OWASP API5:2023 / CWE-863 with role-check remediation, an admin/low/unauthenticated/reflection comparison matrix, redacted per-leg traces, and a curl `replay.sh` using the `$B0LA_LOW_PRIV_AUTH` placeholder. Private-value proofs now bind a pack by proof-value hash.
- **Tests**: httptest lab (vulnerable/defended/public admin routes, reflection echo, templated state write, fixed effect with restore, expect-absent delete, baseline-failure stop, pre-traffic refusals with zero requests sent) plus a judge table; CLI end-to-end with evidence-pack redaction assertions. +25 top-level tests (bfla 20, cmd 4, evidence 1), bfla coverage 88.9%, race clean on touched packages, full cmd package pass. Local only — not yet pushed; live-lab BFLA proof still pending, no live claim.

## 2026-12-16 (build wave, local-only) — GraphQL Relay global-ID support

- **New package `internal/globalid`**: strict recognition of Relay global IDs — canonical base64 only (standard and URL alphabets, padded and unpadded, never mixed; re-encoding must reproduce the candidate, so non-canonical spellings and double-encoded values are rejected, never unwrapped), decoded shape `Type:local` split on the first colon, numeric/UUID/opaque local-ID classification, nested global IDs flagged not trusted, bounded input. `ScanQuery`/`ScanBody`/`CollectFromVariables` recognise `node(id:)`/`nodes(ids:)` shapes and harvest global IDs by value under any variable name (`cursor`/`ref`/`key` — the 2026-12-16 audit gap, arXiv:2605.25865). `GenerateSwaps` builds same-type re-encoded swap candidates; type-confusion variants are always flagged separately with `AutoConfirm: false`.
- **GraphQL inventory**: global IDs harvested by value join cross-identity judging (std/URL spellings of one object count once); new verdicts `global_id_cross_served` (loud), `global_id_type_confusion_observed` (same local ID served under 2+ type prefixes), `node_global_id_served` and `global_id_served` (quiet surface inventory), all in the `signals` roll-up with global-ID remediation text. Entries carry type names and counts only, never ID values.
- **Mutation / `mutate-plan`**: whole-string global IDs in JSON bodies swap semantically — owner given as local ID or any global spelling, replacement re-encoded under the same type/alphabet/padding (kind `global_id`), plain textual swap suppressed on that span. Different-type victims are never emitted by default; `--include-type-confusion` opts in under kind `global_id_type_confusion`, described as never auto-confirm. No new CLI command (count unchanged by this wave).
- **Verification**: +34 top-level tests in touched packages (globalid 20 incl. adversarial invalid-base64/nested/huge/unicode/colon cases, graphql 6, mutation 6, signals 1, cmd 1), globalid coverage 97.8%, race clean on globalid/graphql/mutation, `go vet`/gofmt clean, fuzz `FuzzDecodeRoundTrip` 20s PASS (~88k execs). No live GraphQL lab proof — fixture/unit verified only; labs still not running, no live claim.
- Local only — not pushed.

## 2026-12-15 (daily build, local-only) — Write/delete CLI + authorization matrix

- **CLI wiring**: `plant-canary` (172nd: owner creates canary object, read-back verifies marker, marker file 0600 atomic via `internal/canaryfile`, `--out-export` owner export for `replay`), `verify-write` (173rd: state verification with second clean run, candidate exit 3 for delete-without-restore, evidence pack + `--json-out`), `authz-matrix` (174th: plan-file batch of read+write checks, `--workers` concurrency across separate canaries, `--json-out`/`--md-out`, plan lint pre-flight), `plan-lint` (175th, offline), `matrix-report` (176th, matrix JSON to Markdown/HTML client report), `draft-plan` (177th), `lab-recipes` (178th), `evidence-index` (179th) and `mutate-plan` (180th, offline ID-swap mutations).
- **Controls added**: cache-leak fresh-conditions control wired into `replay` and matrix read checks; pre-state stability double-read (background-mutated object = INCONCLUSIVE, no write sent); soft-delete detection (`deleted_at`/`is_deleted`/`status=deleted` = object_delete, null deleted_at never confirms); recorded idempotency/request-id/conditional headers stripped before replay (Gemini panel review 2026-12-15).
- **Evidence packs**: class-aware titles (deleted/modified/transitioned), data-layer scoped-lookup + 404 + two-user-test remediation, destructive-write warning in replay script, new `report.html` (standalone, escaped, print/dark aware) and `report.sarif` (SARIF 2.1.0) artefacts; pack validates against proof contract end-to-end.
- **Bug fixed**: replay engine never captured response headers into the exchange, so the oracle ETag snapshot was always empty; allowlisted ETag/Last-Modified/Content-Type now captured, Set-Cookie never.
- **New packages**: `planlint` (100% coverage), `matrixreport` (Markdown+HTML), `canaryfile` (atomic 0600 marker files), `replayplan` (draft matrix plan from recordings), `findingstore` (fingerprint dedupe across runs).
- **Docs**: `docs/write-verification.md` operator guide; README/architecture/security/release-checklist/tutorial updated from stale "proof core not built" to built + lab-verified, live crAPI/Juice benchmark still pending (labs not running in build environment; no live claim).
- **Hardening waves 1–8**: adversarial tests across the guard/inventory packages; real bugs fixed in recorder redirect scope, report escaping, SARIF redaction, jsonx, exposure, idanalysis, chainleak, grants, shadow, workflow, ratelimit, bulk, hpp, raceguard, graphql, adminpath, secondpath, specsecurity, piileak, fieldvis, existoracle, versiondrift, actionlevel, zombieapi, bizflow, pageable, searchfilter, cachepoison, amplify, methodmix, csrfguard, redirect, signedurl, massassign, oauth, upload, websocket, ssrf, hostinject, corspreflight, jwtclaims, enumeration, loginthrottle, recovery, sensitivefile, debugpath, apikeyleak and the central opaque-ID template rule. Synthetic calibration P/R/F1 1.000 (15 signals); crAPI roll-up 58 signals, 7 loud.
- **Verification**: full suite **4157 top-level Go tests** (5399 pass events incl. subtests), 180 CLI, coverage 97.7% over 193 packages, `go vet` clean, gofmt clean, race clean on touched/core packages, fuzz PASS (flags, evidence, oracle, redirect, ssrf, jwtclaims).
- Pushed 2026-12-15 (20 pieces, head 7f3e261).

## 2026-12-14 (extra session) — Write/delete BOLA via state verification

- **State verification** (`internal/stateverify`): snapshot canary object as owner A -> replay PUT/PATCH/DELETE/state-transition POST as identity B -> snapshot again as A -> oracle judges pre vs post -> restore attempted and cleanup verified; cleanup failure flagged prominently. Refuses before traffic unless allow-writes opted in AND pre-state proves the target is the owner's canary object (real user data is never a write target).
- **Write oracle** (`internal/oracle` write.go): CONFIRMED when post-state shows the canary object deleted or content/marker altered under B's write (canonical hash, volatile fields stripped — timestamp bumps never confirm); unchanged = NOT_CONFIRMED; unreadable/ambiguous post-state = INCONCLUSIVE. Finding classes separated: object_read / field_stripped_read / object_write / object_delete / state_transition / cache_leak.
- **Cache-busting control**: `replay.ReplayFresh` (cache-buster + no-cache headers, fresh conditions) + `oracle.ClassifyCache` — marker on plain replay but absent fresh = cache_leak, not proven missing ownership check.
- **Evidence pack**: optional state-verification section (pre/post canonical hashes, verdict class, cleanup result with warning when unverified).
- Verified on httptest lab (vulnerable delete/put CONFIRMED + restore verified; defended NOT_CONFIRMED; opt-in and non-canary refusals). CLI wiring for write verification is NOT done yet — library-level only (superseded 2026-12-15: CLI wiring landed, see entry above). Local only; lands in tomorrow's push pieces.

## 2026-12-14 (Week 3, user lifted the stop) — Canary + replay + oracle + evidence pack

- **Canary system** (`internal/canary`): 128-bit unguessable markers, registry with single-owner invariant, hash-only reporting, marker discovery in bodies.
- **Replay engine** (`internal/replay`): cross-identity auth swap, scope allowlist before traffic (localhost default), non-destructive methods only by default (`--allow-writes` opt-in), redirects captured not followed, rate limiting, redacted trace (auth masked, markers hashed).
- **Deterministic oracle** (`internal/oracle`): CONFIRMED only on owner canary marker or owner-only private value in the other identity's response; negative-control reflection check and unauthenticated public-access check downgrade to INCONCLUSIVE (Gemini design review 2026-12-14); status/body similarity never confirms (no timing/status-only proof); second clean run required before reportable.
- **Evidence pack** (`internal/evidence`): proof-contract JSON (validated before return), Markdown report with identity manifest + comparison matrix (A->A, B->A x2, B->B, controls) + exact JSON field path of the marker match, curl replay script with token placeholder. Raw markers/tokens never in artefacts.
- **CLI**: `replay` subcommand (171st) — owner export replayed as another identity twice, controls on candidate confirmations, evidence pack to `--out-dir`, exit 1 when reportable findings exist.
- **Verification**: end-to-end httptest lab (vulnerable endpoint CONFIRMED twice + pack; defended NOT_CONFIRMED; public/reflected downgrades tested); saved crAPI/Juice recordings carry no canary markers (expected — planting on live labs is the remaining Week 3/6 step). Suite **4040 tests**, 171 CLI, 98.9% over 184 packages, race clean on new packages, canary fuzz 20s PASS.
- Local only — pending push manifest prepared; user approved pushing today as extra contributions.

## 2026-12-14 (daily build, local-only) — Thirteen HTML-surface inventories

- **Thirteen new inventories** (93rd–105th named subcommands): mixed-content, form-transport, target-blank, iframe-sandbox, meta-refresh, base-tag, service-worker, web-manifest, autocomplete-guard, download-guard, content-type-guard, charset-guard, ping-guard. All offline over recordings, loud verdicts into the `signals` roll-up with remediation. Overlap with sri/loginform/frameguard noted and differentiated by shapes.
- **Calibration**: synthetic-20261214 TP 13 / FP 0 / FN 0 / TN 13, P/R/F1 1.000; caught+fixed contenttypeguard fragment sniffing. Older sets re-scored unchanged (snapshots regenerated).
- **Lab verification**: all thirteen 0/0 on saved recordings; roll-up unchanged crAPI 56/7, Juice 6/1.
- Go suite: **2788 tests passing** (was 2511), 105 CLI commands, coverage 99.3% over 115 packages, race clean.
- **Wave 2 (extra)**: thirteen more inventories (106th–118th): worker-guard, svg-guard, event-handler, style-guard, import-map, speculation-rules, rel-guard, font-guard, media-guard, storage-guard, device-guard, clipboard-guard, webrtc-guard; calibration wave2 TP 13/FP 0/FN 0/TN 13. Final suite **3156 tests**, 118 CLI, 99.2% over 128 packages.
- **Wave 3 (extra)**: thirteen more inventories (119th–131st): csp-report, trusted-types, document-domain, window-open, location/fetch/xhr/beacon/eventsource/history/notification/payment/credential guards; calibration wave3 TP 13/FP 0/FN 0/TN 13. Final suite **3419 tests**, 131 CLI, 99.2% over 141 packages.
- **Waves 4–6 (continuation)**: thirty-nine more powerful-browser-API inventories (132nd–170th): usb/serial/file-picker/wake-lock/share/battery/idle/contacts/presentation/pip/fullscreen/pointer-lock/protocol-handler; midi (sysex loud)/hid/nfc/sensor/speech/gamepad/audio/vibrate/keyboard/web-locks/broadcast/push/background-sync; webtransport/webcodecs/webgpu/webnn/bluetooth/geolocation/motion/indexeddb/cache-storage/opfs/media-recorder/display-media/webauthn. Protocol-handler built-in-scheme and presentation http-receiver shapes are loud. Calibration wave4/5/6 each TP 13/FP 0/FN 0/TN 13; labs unchanged crAPI 56/7, Juice 6/1; 45s fuzz PASS × 39 new packages plus 90s signals/calibrate fuzz. Final suite **4014 tests**, 170 CLI, 99.1% over 180 packages, race clean.
- Local only — not yet pushed.

## 2026-12-13 (daily build, local-only) — Thirteen inventories: request smuggling, CSP quality, cross-origin isolation, anti-automation, JSONP, DOM sinks, postMessage, outdated JS libraries, directory listing, SAML, OTP, CSV formula injection, password policy

- **Thirteen new inventories** (80th–92nd named
  subcommands): `smuggle-guard` (CL+TE both served,
  obfuscated Transfer-Encoding names, response framing),
  `csp-guard` (missing/report-only CSP, unsafe-inline
  without nonce, unsafe-eval, wildcard/data: script
  sources), `isolation-guard` (COOP/COEP/CORP shapes,
  Permissions-Policy wildcard grants), `captcha-guard`
  (sensitive flows with no anti-automation marker,
  replayed captcha tokens), `jsonp-guard` (callback
  answered as JavaScript/reflected/on sensitive paths),
  `dom-sink` (source+sink co-occurrence, eval family,
  javascript: URIs), `postmessage-guard` (listeners
  without origin checks, wildcard targetOrigin),
  `js-lib` (versioned script URLs below known-fixed/EOL
  thresholds, npm-CDN `@` versions included),
  `dir-listing` (autoindex served, listing markers
  behind a 403), `saml-guard` (unsigned assertion shape,
  external RelayState, plaintext SAML), `otp-guard`
  (codes in URLs, short codes accepted, attempt volume
  without throttling), `csv-guard` (formula-leading
  cells in served CSV exports), `password-policy`
  (signup/change forms with no/weak minlength). All
  offline over recordings, loud verdicts into the
  `signals` roll-up with remediation.
- **Recorder CSP shape**: Content-Security-Policy now
  yields a boolean directive-category shape computed at
  capture (like Set-Cookie flags); policy text, nonces
  and host lists are discarded and never stored,
  exported or re-imported. Duplicate policies merge by
  intersection, as browsers apply them.
- **Panel guards applied** (Gemini review; OpenRouter
  key expired, Claude/OpenAI/DeepSeek credit-blocked):
  javascript: URI verdict, postMessage JSON.parse sink,
  dirlisting blocked-but-enabled, JSONP text/html
  callback. Coverage review fixed four real bugs:
  jsonpguard/samlguard case-variant parameter
  nondeterminism, cspguard shape-less-header order
  dependence, samlguard same-host RelayState with port,
  passwordpolicy weak+strong dual verdict; plus jslib
  npm-CDN versions and csvguard `= 2+5` formula cells.
- **Lab verification**: all thirteen observe nothing on
  the saved recordings (headerless API traffic) — honest
  negatives; roll-up unchanged (crAPI 56 signals, 7
  loud; Juice Shop 6, loud 1).
- **Calibration**: new synthetic-20261213 set — TP 13 /
  FP 0 / FN 0 / TN 13, P/R/F1 1.000. Older sets
  re-scored, labelled scores unchanged (unlabelled
  2 → 4 and 51 → 57 from the new modules).
- **Fuzz**: 120s each on all thirteen new modules, all
  PASS. Race clean.
- Fuzz hardening: ratelimit/upload assertion fixes
  (corpus retained); new fuzz targets for
  corspreflight, jwtalg, xxe, oauth, redirect —
  redirect fuzz caught a real leak: protocol-relative
  values like `//?m=...` recorded query text as an
  external "host" in Detail; host extraction now
  validates hostname shape.
- Go suite: **2511 tests passing** (was 2123), 92 CLI
  commands, coverage 99.5% over 102 packages. Python
  reference: 158 passing.
- Local only — not yet pushed.

## 2026-12-12 (daily build + extra session, local-only) — Eighteen inventories: race, amplification, path, CSRF, cache, HPP, gRPC, SOAP, rate limit, session fixation, injection markers, method override, parameter types, SRI, login forms, iframe framing, referrer leakage, cookie prefixes

- **Nine morning inventories** (62nd–70th named
  subcommands): `race-guard`, `amplify`, `path-norm`,
  `csrf-guard`, `cache-poison`, `hpp`, `grpc-guard`,
  `soap-guard`, `rate-limit` — offline over recordings,
  all feeding the `signals` roll-up with remediation.
- **Nine extra-session inventories** (71st–79th):
  `session-fix` (pre-auth cookie surviving login,
  session IDs in URLs, logout clearing nothing),
  `inject-mark` (probe-correlated and soft error
  signatures, NoSQL operators accepted),
  `method-override` (`_method`/override-header
  tunnelling), `param-type` (operator objects,
  multi-type parameters), `sri` (cross-origin scripts
  without integrity, mixed content), `login-form`
  (password over http / via GET, action downgrade),
  `frame-guard` (unsandboxed cross-origin iframes,
  sandbox escape combo, http framing), `referrer-leak`
  (sensitive URL parameters + cross-origin
  subresources), `cookie-prefix` (__Host-/__Secure-
  contract violations, wrong-case prefixes, prefix over
  plaintext http; recorder stores prefix category +
  Domain/Path-root flags, name/value still discarded).
- **Panel guards applied** (Gemini review; OpenRouter
  key expired, Claude/OpenAI/DeepSeek credit-blocked):
  logout-no-clear loud only on cookie-session hosts;
  legacy override headers (`X-Original-HTTP-Method`,
  `X-Forwarded-Method`) recognised; additive
  scalar+array excluded from loud multi-type;
  JSON-in-query counted as its own type family;
  wrong-case cookie prefixes and insecure-transport
  prefixes loud (round 4).
- **Lab verification**: crAPI roll-up 54 → 56 (2 quiet
  raceguard coupon-surface), loud 7 unchanged; Juice
  Shop unchanged (6, loud 1); seventeen modules observe
  nothing on the recordings — honest negatives.
- **Calibration**: synthetic set extended to the new
  modules — TP 15 / FP 0 / FN 0 / TN 11, P/R/F1 1.000,
  51 unlabelled.
- **Fuzz**: 120s each on all eighteen new modules, all
  PASS. Race clean on the new packages.
- Go suite: **2123 tests passing** (was 1618), 79 CLI
  commands, coverage 99.5% over 89 packages.
- Local only — not yet pushed.

## 2026-12-11 (extra session, local-only) — Unbounded pagination + excessive data exposure + expensive search

- **New inventory modules** from the extra session's research
  (API4 unbounded pagination; API3 excessive data exposure
  with the Nov 2026 pre-auth PII leak case and Gravity SMTP
  CVE-2026-4020; API4 search-side costs): `pageable` (59th
  CLI, `internal/pageable` — large pages, deep offsets,
  unpaged lists, large unpaged bodies), `pii-leak` (60th
  CLI, `internal/piileak` — secret/PII fields, PII value
  shapes with Luhn-checked cards, values never recorded)
  and `search-filter` (61st CLI, `internal/searchfilter`
  — deep filter nesting, sort parameters, wildcard terms).
  All three joined `signals` + remediation, carry fixtures,
  fuzz targets (120s each, all PASS) and benchmarks.
- **Lab verification** (read-only, saved recordings):
  `pageable` 1 signal on crAPI, 0 on Juice Shop;
  `pii-leak` 19 quiet on crAPI, 3 quiet on Juice Shop;
  `search-filter` 0 on both labs. Roll-up on crAPI 34 → 54
  signals, loud unchanged at 7. Synthetic calibration
  snapshot unchanged; score TP 7 / FP 0 / FN 0 / TN 5.
- **Coverage hardening**: new modules 90.2% / 93.0% /
  94.6%; webhook 88.3% → 95.3%. One real gap found
  (phone regex missed a leading parenthesis) and fixed.
- **Scale check**: synthetic 10,000-exchange export —
  `pageable` 0.19s, `pii-leak` 0.16s, `search-filter`
  0.10s, full `signals` roll-up 1.59s.
- Go suite: **1618 tests passing** (was 1178), 61 CLI
  commands. `go vet ./...` clean, `gofmt -l cmd
  internal` clean, race clean on all 32 packages
  touched this session (30 in the first two race runs,
  plus piileak and searchfilter in the closing check). Total coverage 99.6% over
  71 packages (12136/12190 statements; the total
  sits on the 99.55% rounding boundary — the
  previous full run read 99.549%, one
  scheduler-dependent crawl statement flipping
  between runs). Lowest crawl 97.0% in the
  full-suite profile (every package ≥ 97.0%). Coverage hardening continued across 65
  packages in total — see README for the
  per-package table; the rounds pinned sort
  tiebreaks, Detail sentences for every verdict,
  unparseable-URL guards, token/placeholder shapes
  and config-loader rejections, and caught
  eighteen test-side errors (SSRF label rule allows
  underscores; a piileak phone fixture too long for
  the regex; xloc path observations also carry a bare
  "id" key; the inventory reads only the first
  security alternative; plain numerics are not tokens;
  a webhook "#field" body ref bypasses the
  URL-carries-ID guard; hostinject's attribute regex
  matches quoted values only; sessionvalues' depth
  bound is 6 levels from the root; cachedeception's
  "profile" and "dashboard" are themselves private
  segments; apicost's unserved large response verdict
  is resource_cost_refused; recovery's long digit run
  is token-shaped; differ's 1234567890 epoch is in
  range; session's `io.ReadAll` does fail on a short
  read; recovery's JWT test hit the `isLongToken`
  case first, not `IsTokenPathSegment`; "email" is not
  a sensitive-name token in exposure; jwt-claims needs
  at least 2 identities; calibrate truth cases use
  `expected_verdict` with `expected` "signal"/"quiet";
  cmdSignals' --calibration only runs with --html)
  and no code bug. Python untouched. Local
  only — not yet pushed.

## 2026-12-11 (daily build, local-only) — Zombie APIs + sensitive business flows

- **New inventory modules** from the day's research
  (OWASP API Top 10 2023 still current; BOLA still the
  most common critical API flaw; real 2026 cases:
  Langflow CVE-2026-55255 BOLA, Hoppscotch
  CVE-2026-50160 mass assignment CVSS 10.0): `zombie-api`
  (57th CLI, `internal/zombieapi` — API9: deprecation
  evidence, old version still served, non-production
  host) and `business-flow` (58th CLI,
  `internal/bizflow` — API6: client-priced checkouts,
  negative quantities, repeated one-time flows,
  skipped workflow steps). Both joined `signals` +
  remediation, carry fixtures, 60s value-leak fuzz runs
  (zombieapi 67,283 execs; bizflow PASS) and benchmarks
  (~5.5 ms / ~7.5 ms per 1000 exchanges), and coverage
  tests (96.7% / 97.2%).
- **Multi-AI panel review** (Gemini answered; OpenRouter
  key expired 401; Claude/OpenAI/DeepSeek still
  credit-blocked): two findings applied the same day —
  client-priced signals only on mutating methods (a GET
  estimate endpoint legitimately calculates with a price
  key), and repeated-use entries now note by body hash
  whether repeats were identical (retry-shaped) or
  varied. Full synthesis saved with the day's research
  notes in the goal workspace.
- **Bug found and fixed in verification**: `signals
  --json` deduped on the printed fields alone and
  silently dropped 7 of 11 secondpath signals from the
  crAPI JSON (same subject, different objects in
  Detail). The dedupe key now includes Detail (output
  schema unchanged); regression test
  `TestSignalsJSONMatchesTextCount` pins text == JSON
  (34 signals / 7 loud on crAPI).
- **Lab verification** (read-only, saved recordings):
  `zombie-api` 0 families on both labs; `business-flow`
  5 signals on crAPI (2 loud client-priced coupon
  endpoints — one honestly ambiguous coupon-*creation*
  case) and 0 on Juice Shop. Synthetic calibration
  snapshot gained one quiet bizflow signal; score
  unchanged (TP 7, FP 0, FN 0, TN 5, 2 unlabelled).
- **Panel follow-up the same day**: `bizflow_distributed_use`
  (5+ distinct identities, none reaching the repeat
  threshold — the distributed-automation shape the Gemini
  review named) and coverage hardening on the lowest
  packages (apicost 86.2% → 97.2% with every Detail
  verdict now tested, tenantid 86.3% → 94.1%).
- **Closing fuzz**: 120s each on both new modules, both
  PASS; one small corpus entry retained (zombieapi 1),
  bizflow none.
- **Coverage hardening continued**: models 86.0% →
  95.0% (shared token-shape helpers: glued/invalid
  JWTs, percent-decoding splits and errors, name=value
  edges, hex/UUID boundaries, RedactURL shapes);
  grants 87.4% → 95.5% (every Detail verdict, ID
  shapes, delivery shapes); bulk 87.3% → 94.7%
  (schema resolution, bulk shapes, auth rank);
  session 87.7% → 90.8% (labels, duplicate/unknown
  labels, LoginAll failure stop, EnsureFresh errors);
  jwtclaims 87.8% → 96.7% (malformed JWTs, jsonType,
  comparison edges); secondpath 87.8% → 91.0%
  (floating refs, hints, collections); coverage
  88.1% → 99.0% (YAML loading, spec errors);
  graphql 88.4% → 93.6% (every Detail verdict, rank,
  judge branches). Every package now ≥ 88%.
- **Zombie low-traffic note**: a family seen exactly
  once in a recording of 50+ exchanges now carries a
  `LowTraffic` flag and a Detail note that it could be
  a canary or a rarely-hit route — the panel's
  canary-routing point, applied without hiding the
  signal (verdict and loudness unchanged).
- **Scale check**: synthetic 10,000-exchange export —
  `zombie-api` 0.13s, `business-flow` 0.10s, full
  `signals` roll-up 1.03s (~0.1 ms per exchange).
- Go suite: **1178 tests passing** (was 1078), 58 CLI
  commands. `go vet ./...` clean, `gofmt -l cmd
  internal` clean, race clean on touched packages.
  Total coverage 93.7% over 68 packages, lowest
  webhook 88.3%. Python untouched. Local only — not
  yet pushed.

## 2026-12-10 (evening, local-only wave 11, true closing) — Fuzz jwtclaims/sarif/bulk, crawl coverage

- **New fuzz targets** for three previously unfuzzed pure
  packages (crawl needs a network mock and the header
  sanitiser was already 120s-fuzzed in wave 6), each run
  120s: `jwtclaims`
  (`FuzzInventoryNeverLeaksClaimValues`, 517,784 execs —
  arbitrary token text never panics, planted claim values
  never reach inventory/comparison, claim types from the
  JSON set, lists sorted), `sarif`
  (`FuzzBuildLogNeverLeaksTokenSegment`, 89,396 execs —
  planted token path segment + query never reach the
  marshalled log, deterministic valid JSON, levels in
  error/warning/note, empty results `[]`), `bulk`
  (`FuzzAnalyzeNeverLeaksBodyValues`, 908,817 execs —
  arbitrary spec/bodies, deterministic, closed
  shape/item/auth/visibility sets, canary never in
  Detail, spec input unmutated). All PASS, no corpus
  retained, no production code changed.
- **Crawl coverage**: genuine logic-path tests
  (`crawl_paths_test.go`) — header-capture plumbing
  on/off (allowlisted values only, planted response
  secret absent, nil headers when off), second 401 after
  refresh recorded as-is with exactly one refresh per
  URL, refresh-failure aborts (sequential and parallel),
  parallel 401 refresh/retry keeping seed order,
  unknown-label/empty-seeds/workers>seeds, RecordAll
  partial map on error. Crawl 85.0% → 97.0% (full-suite
  profile; 84.2% → 97.0% package-alone), total coverage
  92.2% → 92.4% over 66 packages, lowest now models
  86.0%. Snapshot updated in
  `docs/release-checklist.md`.
- Go suite: **1078 tests passing** (was 1056), 56 CLI
  commands (unchanged). `go vet ./...` clean,
  `gofmt -l cmd internal` clean, race clean on
  crawl/jwtclaims/sarif/bulk. Python untouched. Local
  only — not yet pushed.

## 2026-12-10 (evening, local-only wave 10) — Closing fuzz, coverage, docs audit

- **New fuzz targets** for the least-fuzzed parsers:
  `bench` argument parsing
  (`FuzzParseArgsNeverEchoesValues`: in-range iterations,
  non-empty exports, deterministic parse, planted secret
  in a flag/`--iterations` value never echoed) and
  `calibrate` truth/signals parsing + scoring
  (`FuzzParseAnalyzeNeverEchoesLabels`: confusion-matrix
  bounds, scores in [0,1], sorted modules, planted secret
  in a case id/subject/expected value never echoed).
  The existing proof-contract validator target gained
  sorted-problems and determinism invariants. Each run
  120s each: bench 871,097 execs, calibrate 774,954,
  proofcontract 1,509,589 — all PASS, no corpus retained.
- **Error-echo hardening** found by designing those
  invariants: `bench` unknown-flag and non-integer
  `--iterations` errors, and `calibrate` invalid-expected,
  reused-id, conflicting-truth/signals and missing-`loud`
  errors, no longer echo operator flag/label text
  (module name at most).
- **Coverage final**: `go test -coverprofile ./...`
  92.2% of statements, 66 packages; lowest own-package
  coverage crawl 85.0%, jwtclaims 85.4%, sarif 85.5%,
  bulk 86.0%, models 86.0%. Models was the one package
  under 80% (76.0% — header presence/value lookup had no
  in-package tests); genuine lookup tests raised it to
  86.0%. Snapshot recorded in `docs/release-checklist.md`.
- **Docs audit**: README dev-log waves 1–10 accurate
  (wave 1 labelled, wave 9 no longer "final"), CHANGELOG
  wave entries 1–10, CLI catalogue byte-identical usage
  lines to the binary (dispatch = usage = catalogue =
  56 named subcommands), relative links in repo Markdown
  verified (0 broken; vendored lab runtimes excluded).
- Go suite: **1056 tests passing** (was 1046), 56 CLI
  commands (unchanged). Python untouched. Local only —
  not yet pushed.

## 2026-12-10 (evening, local-only wave 9) — Endpoint-template redaction

- **Shared token-segment folding rule**
  (`go/internal/models/template.go`): token-shaped URL
  path segments — JWT-shaped (whole or glued), hex ≥32
  with a letter, base64url ≥24 mixing upper/lower/digit
  (≥32 also digit+one letter class with enough distinct
  characters, or upper+lower at high entropy), the same
  after one percent-decoding pass or as a `name=value`
  value, and email-shaped segments — render as
  `{redacted}` in every endpoint template codebase-wide.
  Slugs (`password-reset-confirmation`), camelCase route
  words, filenames and ID shapes (numeric, UUID, 24-hex
  ObjectId) keep their existing rendering; recovery
  keeps `{token}` and jwtalg keeps `{jwt}`.
- **Verbatim-URL surfaces found by the planted-token
  regression test**: xloc conflict URL and SARIF
  artifact URI/logical location now render via
  `models.RedactURL` (query/fragment/userinfo dropped);
  `analyze` flagged-verdict print likewise; existoracle,
  chainleak and workflow no longer return the raw URL on
  a parse error.
- **Tests**: models rule table (tokens vs route
  structure), planted token across templates/SARIF and
  through `signals.Collect` over every sample fixture.
  Calibration snapshots and signals report goldens
  unchanged (verified passing, not regenerated).
- **Fuzz**: models `FuzzFoldPathSegment` 120s
  (2,902,990 execs) and signals
  `FuzzCollectNeverLeaksPlantedToken` 120s (154,400
  execs), both PASS, no corpus retained.
- Go suite: **1046 tests passing** (was 1027), 56 CLI
  commands (unchanged). Python untouched. Local only —
  not yet pushed.

## 2026-12-10 (evening, local-only wave 8) — Timing design (not built), self-review fixes, manifest audit

- **Timing side-channel: design only, no module.** The
  exchange model, recorder export and HAR import carry no
  timing fields (HAR `time`/`timings`/`startedDateTime`
  are dropped on import), so a timing inventory today
  could only fabricate. `docs/timing-side-channel.md`
  records the design — operator-declared auth/enumeration
  cohorts, minimum samples per cohort, median ratio plus
  absolute-difference and IQR-overlap rules, opt-in
  duration-only capture — with
  `docs/timing-synthetic-schema.json` as the synthetic
  schema proposal. No CLI command added.
- **Self-review fixes** (bench, apicost, webhook,
  signedurl, headerpolicy, apikeyleak, deserial), each
  with a regression test in the package's
  `review_regression_test.go`: headerpolicy no longer
  echoes the raw URL (userinfo/query secret) on a parse
  error; apikeyleak redacts key-shaped path segments in
  endpoint templates; signedurl judges expiry parameters
  in sorted order with the longest proven lifetime
  winning (was map-order nondeterministic),
  epoch-before-issue is unjudgeable instead of a negative
  "short" lifetime, and dedupe hashes the candidate URL
  instead of retaining the signature; webhook records the
  smallest signature field name deterministically;
  apicost clamps huge float page sizes instead of wrapping
  negative (NaN rejected); deserial raw-pickle scan is
  linear instead of quadratic on header-shaped noise.
- **Manifest audit**: the pending-push manifest was
  checked by script — every listed file exists, numbering
  sequential, no duplicates, no gitignored, recording or
  secret-looking paths.
- Go suite: **1027 tests passing** (was 1020), 56 CLI
  commands (unchanged), `go vet`/gofmt clean, full
  `go test -race ./...` clean (66 packages). Python
  untouched. Local only — not yet pushed.

## 2026-12-10 (evening, local-only wave 7) — API-key leakage, deserialization split, report accessibility, E2E + stress

- **API-key leakage inventory** (`internal/apikeyleak`,
  new `api-key-leak` subcommand — 55th named
  subcommand; its own module because value-shape +
  ownership is neither safetypolicy's parameter-name
  replay audit nor errorleak's error categories):
  provider prefix shapes (AWS/GitHub/GitLab/Slack/
  Stripe-live/Google/OpenAI-style/PEM) and labelled
  secret fields in request URLs, request/response
  bodies and error responses. Ownership is resolved by
  SHA-256 value hash across the recording:
  `cross_identity_key_served` and
  `public_endpoint_key_exposure` (anonymous identity,
  `public` path segment, or same value served to ≥2
  identities with no sender), `key_in_error_response`
  and `key_in_url_served` are loud;
  `key_in_response_body` is non-loud (legitimate
  issuance looks identical); `own_key_echo` and
  request-side shapes are quiet and omitted from the
  roll-up. Values are hashed at scan time and never
  stored or printed — pattern kind and location only.
  Stripe test keys, placeholders and labelled JWTs are
  not inventoried. Joined `signals` + remediation;
  fixture `examples/apikeyleak-sample-export.json`
  (fake shape-only keys, 6 shapes). Exact literal-hint
  prefilter for the provider regexes.
- **Deserialization split**: `internal/xxe` conflated
  XML external-reference resolution with native object
  reconstruction, so the Java/PHP/.NET
  BinaryFormatter/YAML `!!python/object`/pickle
  markers moved unchanged to `internal/deserial` (new
  `deserial` subcommand, 56th) with their own verdict
  family (`deserialization_marker_served`), signals
  module name and remediation; `xxe` keeps only the
  XML shapes. Tests split with the code; each module
  pins that the other's markers are ignored. Fixture
  `examples/deserial-sample-export.json`.
- **HTML report accessibility/print**: semantic
  landmarks (header/main/footer, `aria-labelledby`
  sections and signal articles, captioned tables with
  `scope="col"`), skip link to `#main`, contrast-safe
  palette (loud `#9c1c0e` on white, loudness also in
  `[loud]` text), visible focus outline, print CSS
  (`@page` margins, white/black, break-inside avoid,
  skip link hidden). Golden HTML regenerated, diff
  reviewed — structure/palette only, content
  unchanged; escaping tests extended.
- **End-to-end CLI integration test**
  (`cmd/b0la-hunt3r/e2e_test.go`): synthetic
  calibration export through the dispatch table —
  signals text/JSON (byte-identical to the committed
  snapshot)/Markdown/HTML/SARIF, calibrate
  (TP 7 FP 0 FN 0 TN 5, 1 unlabelled), bench,
  header-policy (fixture judged, synthetic
  unjudgeable), proof-contract — exit codes and key
  substrings asserted.
- **Large-input stress**: 10,000 synthetic exchanges
  through `signals.Collect` in ≈1.4–1.7 s
  (≈0.14–0.17 ms/exchange, machine-local), asserted
  under a generous 30 s anti-quadratic bound,
  deterministic; `BenchmarkCollect10k` added and
  documented in `docs/benchmarks.md`.
- **Verification**: fuzz apikeyleak 120s (1,061,210
  execs PASS) and deserial 60s (171,877 execs PASS),
  value-leak invariants, no corpus retained. Lab
  recordings (read-only): `api-key-leak`, `deserial`
  and `xxe` all 0 shapes on crAPI (50 exchanges) and
  Juice Shop (10) — honest negative, fixture-verified.
  Synthetic calibration snapshot byte-identical.
- Go suite: **1020 tests passing** (was 995), 56 CLI
  commands, `go vet`/gofmt clean, race clean on
  touched packages. Python untouched. Local only —
  not yet pushed.

## 2026-12-10 (evening, local-only wave 6) — Hardening posture, cookie flags, credential-presence forwarding

- **Header-policy hardening verdicts** (`internal/headerpolicy`
  extended, not a new module — same target-posture question
  over the same records): `hsts_missing`/`hsts_weak`
  (https, max-age < 31536000), `content_type_options_missing`/
  `_invalid`, `frame_protection_missing`/`_weak`,
  `referrer_policy_missing`/`_weak` (effective unsafe-url),
  `permissions_policy_missing`. Absence is judged only when
  response-header capture was on (non-nil records); nil
  capture is counted unjudgeable, never claimed. A recorded
  Content-Security-Policy suppresses the frame verdict —
  the CSP value is never stored, so frame-ancestors cannot
  be verified — and counts as frame CSP-only in coverage.
  `permissions-policy`/`feature-policy` join the value
  allowlist.
- **Set-Cookie attribute capture**: per cookie, Secure /
  HttpOnly / SameSite category / Path presence plus a
  `session_like` boolean computed from the cookie name at
  capture time; name and value are discarded and never
  stored. Sanitisation at capture/export/load/HAR-import
  keeps flags only on set-cookie records and coerces any
  SameSite text outside {lax, strict, none} to `invalid`,
  so planted cookie secrets cannot survive. New verdicts:
  `session_cookie_missing_secure`, `_missing_httponly`,
  `_missing_samesite`, `_samesite_invalid`,
  `_samesite_none_without_secure` (specific form replaces
  the generic missing-Secure verdict). Only session-like
  cookies are judged; the name heuristic's limits are
  stated in the package doc.
- **Credential-presence forwarding** (`internal/safetypolicy`):
  `credential_header_cross_host` — Authorization/Cookie
  presence for one identity on a different host than first
  seen. Presence cannot prove the same value travelled;
  without header capture it is unjudgeable and counted
  (`safetypolicy.CoverageOf`, printed by `safety-policy`).
- All new verdicts joined `signals` (loud: session-cookie
  Secure/HttpOnly/None-without-Secure and credential-header
  cross-host; hardening/SameSite-shape non-loud) and
  remediation. Fixture `examples/headerpolicy-sample-export.json`
  extended: 5 signals (cache, CORS, cookie Secure/HttpOnly,
  HSTS), 1 unjudgeable. Tutorial header-policy section
  recaptured from the binary. Golden report files updated
  for the safetypolicy remediation wording only (diff
  reviewed: one line per file).
- **Verification**: fuzz 120s each — headerpolicy
  1,399,444 execs PASS, header sanitiser 706,069 execs
  PASS, no corpus retained; deterministic random-header
  property test (planted secrets never survive on
  non-allowlisted headers or in cookie fields).
- Go suite: **995 tests passing** (was 967), 54 CLI
  commands (unchanged), `go vet`/gofmt clean. Python
  untouched. Local only — not yet pushed.

## 2026-12-10 (evening, local-only wave 5) — Opt-in header capture, header-policy, tutorial, security model

- **Recorder header-schema**: opt-in capture
  (`Recorder.SetHeaderCapture`, `record --headers`,
  `import-har --headers` / `LoadHarWithHeaders`) storing
  header names + presence flags, values only for a
  conservative allowlist of policy headers (content-type,
  cache-control, access-control-allow-*, origin, accept,
  vary, pragma, expires, hardening directives).
  Authorization/Cookie/Set-Cookie/API-key and any
  unclassified header are presence-only (allowlist, not
  denylist); CSP/Location/ETag deliberately excluded.
  Backward-compatible JSON (`request_headers` /
  `response_headers`, omitempty): old recordings parse
  unchanged, default recordings are byte-for-byte the old
  format, and sanitisation re-runs at capture, export,
  load and HAR import so a foreign export cannot smuggle
  a secret value in or out. Planted-secret tests pin it.
- **Header-policy inventory** (`internal/headerpolicy`,
  new `header-policy` subcommand — **54 named
  subcommands**; its own module because target header
  posture is a different question from safetypolicy's
  replay safety): `private_response_public_cache`,
  `private_response_shared_cacheable` (s-maxage),
  `cors_wildcard_with_credentials`,
  `cors_null_origin_with_credentials`,
  `cors_credentialed_external_origin` (non-loud). Judged
  only from recorded values; absent/uncaptured headers
  are counted unjudgeable, never claimed. Joined
  `signals` + remediation; fixture
  `examples/headerpolicy-sample-export.json`.
- **Full verification**: `go test -race ./...` clean
  (37.1s, 64 packages), `go test -shuffle=on -count=2
  ./...` clean (10.9s) — no flakes found, none fixed.
- **Docs**: new `docs/tutorial.md` (offline end-to-end
  walkthrough on the sample export — signals, HTML
  report, header-policy, calibrate, bench,
  proof-contract — with outputs captured from the real
  binary) and `docs/security.md` (tool threat model:
  recording handling, redaction, scope guard, and the
  dependency note — one direct dependency,
  `gopkg.in/yaml.v3 v3.0.1`, `go mod verify` clean).
- Go suite: **967 tests passing** (was 953),
  `go vet`/gofmt clean. Python untouched. Local only —
  not yet pushed.

## 2026-12-10 (evening, local-only wave 4) — Command-count audit, synthetic calibration, profile, example verification, release checklist

- **Command-count audit**: dispatch table, printed usage
  and `docs/cli-catalogue.md` each name **53 subcommands**;
  the package header comment and README command list were
  missing 12 (upload, login-throttle, ssrf, debugpath,
  xxe, cors-preflight, sensitive-file, cache-deception,
  oauth, jwt-alg, host-inject, proto-pollution — plus
  websocket/recovery in the README list). The command
  outside the historical ordinal chain is **`signals`**:
  added 2026-12-08 as the unified roll-up, never given an
  ordinal, and every later total (signed-url = "52nd")
  counted only the other commands. Counts fixed to 53
  (README badge 49 → 53, "34-command CLI" → 53, wave-2
  total), ordinal mentions annotated, and
  `TestUsageListsEveryCommand` now asserts exact
  dispatch/usage/catalogue/header parity at 53.
- **Synthetic calibration set**
  (`labs/calibration/synthetic/`): 25 hand-authored
  exchanges (invented identities/host/paths, shapes not
  copied from tuning fixtures — BOLA served/refused,
  public catalogue, own-data, recovery enumeration
  split, enumeration walk/spread, signed-url long/short,
  webhook metadata/external), 12 cases labelled from
  construction intent **before** running `signals`, then
  scored: TP 7, FP 0, FN 0, TN 5, precision/recall/F1
  1.000, 1 unlabelled (ssrf `url_param_served` on the
  external callback, deliberately unlabelled). No genuine
  FP/FN, so no module code changed for it. Synthetic
  consistency only — not field performance; see its
  README for the honest limits.
- **Performance**: CPU profile of the signals roll-up on
  the crAPI recordings (`BenchmarkCollectCrAPI`, new,
  skips without the gitignored recordings): top module
  hotspot jwtalg (~15% cumulative; `jsonx.Parse` ~36%
  across all modules). The jwtalg candidate regex now
  skips sources that cannot match (under 12 bytes or
  fewer than two dots — an exact prefilter, same tokens
  found). Bench command, crAPI 50 exchanges, 100
  iterations, interleaved before/after: 0.418/0.401 →
  0.371/0.375 ms/exchange (machine-local). See
  `docs/benchmarks.md`.
- **Example verification**: new
  `TestExamplesParseAndDocumentedCommandsRun` — every
  `examples/*.json` parses and every `b0la-hunt3r ...`
  command documented in `examples/README.md` runs
  successfully on the bundled fixtures (expected-failure
  allowlist exists and is empty).
- **Release checklist**: new `docs/release-checklist.md`
  — proof core missing (Week 3 stopped), Autorize
  benchmark missing, licensing decision pending (MIT/
  public today), install/demo/commercial gaps, no
  claims.
- Go suite: **953 tests passing** (was 952),
  `go vet`/race (cmd, jwtalg, signals)/gofmt clean.
  Python untouched. Local only — not yet pushed.

## 2026-12-10 (evening, local-only wave 3) — Calibration refresh, cmd coverage, docs, long fuzz, bench verification

- **Calibration**: re-ran `signals --json` over the lab
  recordings with the current roll-up. Juice Shop
  snapshot byte-identical (left untouched); crAPI
  snapshot regenerated — the ssrf module adds 2 loud
  `internal_host_referenced` signals, deliberately left
  unlabelled (labelling seen output would inflate
  recall by construction) and excluded from the matrix.
  Labelled scores unchanged: crAPI TP 5, FP 2, FN 0,
  TN 2, precision 0.714 / recall 1.000 / F1 0.833
  (15 unlabelled); Juice Shop 1.000/1.000/1.000.
  api-cost/webhook/signed-url/graphql: 0 shapes on both
  labs — honest negative.
- **cmd coverage 81.6% → 95.8%**: new
  `dispatch_errors_test.go` pins the shared error
  contract (exit 2 + usage/ERROR text) for every
  inventory command (no args / missing export / empty
  export), spec commands, signals report/calibration
  flag errors, proof-contract (missing/unparseable =
  2, contract-breaking = 1), calibrate, bench,
  safety-policy, analyze, validate-config, jwt-claims,
  import-har and login/record flag + loadManager errors
  (including no password leakage). Remaining gap is
  mostly `main()` itself.
- **Docs**: new `docs/architecture.md` (Mermaid data
  flow recordings → modules → signals → reports;
  command groups totalling the 53 named subcommands in
  the dispatch table — historical ordinals call
  signed-url the 52nd because `signals` (added
  2026-12-08) was never given an ordinal and later
  totals counted only the other commands; `signals`
  is the one command outside that chain),
  `docs/index.md` linking all docs, and
  `docs/benchmarks.md`. README relative-link audit:
  all targets exist; README now links the docs index
  and architecture page.
- **Long fuzz (120s each, sequential)**: apicost
  861,914 execs PASS; webhook 1,209,585 PASS;
  signedurl 1,831,380 PASS; safetypolicy 1,186,359
  PASS. GraphQL had no fuzz target — new
  `graphql_fuzz_test.go` (value-leak invariant over
  variable/response values) ran 396,915 execs PASS.
  No crashes, no corpus files retained.
- **Bench verification**: largest input (crAPI
  recordings, 50 exchanges, 100 iterations) — with
  spec 25.695/24.254 ms per iteration
  (0.514/0.485 ms/exchange, two runs), without spec
  21.891 ms (0.438); Juice Shop 1.529 ms (0.153);
  sample export 0.779 ms (0.087). Machine-local
  caveat and reproduction commands in
  `docs/benchmarks.md`.
- Go suite: **952 tests passing** (was 935),
  `go vet`/race (cmd, graphql)/gofmt clean. Python
  untouched. Local only — not yet pushed.

## 2026-12-10 (evening, local-only wave 2) — API4, webhook-trust, presigned-URL inventories (Go)

- **`api-cost` subcommand** (new `internal/apicost`, 50th
  CLI): OWASP API4 resource-consumption inventory over
  recordings with fixed deterministic thresholds — large
  pagination (`limit`/`page_size`/`per_page`/… ≥ 1000 or
  the -1 sentinel), unpaginated lists (≥ 100 elements, no
  pagination parameter), expensive GraphQL (brace depth
  ≥ 10 or aliases ≥ 20, only where query text is
  observable), large responses (≥ 1 MB) and repeated
  byte-identical expensive requests (≥ 5 × ≥ 100 KB).
  Value-free details (names and numbers only); joined
  `signals` (large-page/unpaginated/GraphQL loud) +
  remediation; fixture, 60s fuzz, benchmark.
- **`webhook` subcommand** (new `internal/webhook`, 51st
  CLI): webhook-trust inventory from observable data
  only — callback-field destination category
  (metadata/internal/external, value never kept),
  unsigned-looking receiver payloads (signature headers
  are not recorded, so absence is never claimed),
  signature-field-present (quiet), and cross-identity
  webhook writes (privilege not recorded). Joined
  `signals` + remediation; fixture, 60s fuzz, benchmark.
- **`signed-url` subcommand** (new `internal/signedurl`,
  52nd CLI): presigned-URL lifetime inventory. Its own
  module rather than folded into apicost/safetypolicy —
  lifetime of a server-minted capability is neither a
  resource-cost shape nor a client-sent secret. Lifetime
  proven only from the recording (duration expiry, or
  paired issue/expiry timestamps; epoch expiry alone is
  unjudgeable, never wall-clock guessed); > 7 days loud,
  > 24h quiet, signature-without-expiry its own verdict.
  Scheme://host only — no path or signature kept.
  Fixture, 60s fuzz, benchmark.
- Labs (read-only recordings): 0 shapes for all three
  modules on crAPI (50 exchanges) and Juice Shop (10) —
  honest negative; verdicts fixture-verified. Recordings
  were not modified or committed.
- Coverage hardening (lowest packages): bulk 84.2% →
  86.0%, recovery 84.9% → 91.9%, redirect 85.2% → 92.2%
  (Detail/verdict and path-token-shape tests).
- Go suite: **935 tests passing** (was 903), 53 CLI
  commands (52 in the historical ordinal chain plus
  the never-numbered `signals`), `go vet`/race
  (touched)/gofmt clean. Python
  untouched. Local only — not yet pushed.

## 2026-12-10 (evening, local-only wave 1) — Bench harness + report golden tests (Go)

- **`bench` subcommand** (new `internal/bench`, 49th CLI):
  offline timing of the unified signals roll-up over
  Recorder exports — `--iterations N` (default 10, cap
  10000), optional `--spec` mirroring `signals`; reports
  total, per-iteration and per-exchange milliseconds.
  Counts (iterations, exchanges, signals, loud) are
  deterministic; timing is local to the machine and run,
  and a signal count drifting between iterations is an
  error, not an averaged number. File loading is not timed.
- **Report golden tests**: golden files pin the signals
  `--json` output (`schema_version: 1` was already emitted
  and unit-tested; now also shape-pinned), Markdown, HTML
  and SARIF reports over
  `examples/adminpath-sample-export.json` (4 exchanges,
  3 signals, 2 loud). Goldens live in
  `go/cmd/b0la-hunt3r/testdata/golden/`; regenerate with
  `-update-golden` only after reviewing the diff by hand.
- CLI catalogue completed (sensitive-file, cache-deception,
  oauth, jwt-alg, host-inject, proto-pollution were missing)
  and `bench` added; usage guide gained a bench section.
- Go suite: **903 tests passing** (was 889; 7 bench package
  + 2 bench CLI + 5 golden/schema), `go vet` and race
  (touched packages) clean. Python untouched. Local only —
  not yet pushed.

## 2026-12-10 (extra session 2) — HTML report, WebSocket + recovery inventories, coverage (Go)

- **`signals --html <report.html>`**: self-contained client
  HTML triage report (inline CSS only, no scripts/external
  resources, XSS-escaped signal text, summary + per-module
  counts, loud first, fix-if-confirmed, optional calibration
  section). Usage guide: `docs/usage-signals-reports.md`.
- **WebSocket inventory** (new `internal/websocket`, 35th
  CLI): plaintext ws, tokens in socket URLs, cross-identity
  served upgrades. **Account-recovery inventory** (new
  `internal/recovery`, 36th CLI): reset tokens in
  URL/response, enumeration splits. Cache/CORS header
  verdicts are unobservable in headerless recordings, so
  the planned cache module pivoted to recovery. Both joined
  `signals` + remediation. Labs: 0 endpoints on crAPI/Juice
  Shop recordings (honest negative, fixture-verified).
- **Coverage hardening**: signals 59.7% -> 88.2% (fixture
  roll-up test), crawl 68.2% -> 85.3% (RecordAllParallel),
  massassign 76.4% -> 92.9%, identities 76.7% -> 80.0%.
- **SSRF / upload / login-throttle inventories** (37th-39th
  CLI): destination parameters referencing metadata/internal
  hosts (crAPI lab: 2 internal-host signals), executable/
  traversal uploads served, login failures with no throttle
  observed. All joined `signals` + remediation, fuzz targets
  for secret-leak invariants. HTML report gained
  `--calibration` scorecards; recorder/sessionvalues/
  specsecurity coverage raised (82->91%, 81->89%, 81->94%).
- **Debugpath / XXE / CORS-preflight inventories**
  (40th-42nd CLI) joined the roll-up; 0 endpoints on lab
  recordings, fixture-verified. Usage list now complete
  (import-har/ids/spec-security were missing) with a
  completeness test.
- **OAuth / cache-deception / sensitive-file inventories**
  (43rd-45th CLI) joined the roll-up; 0 endpoints on lab
  recordings. Calibrate/scope coverage raised.
- **JWT-alg / host-inject / proto-pollution inventories**
  (46th-48th CLI) joined the roll-up; 0 endpoints on lab
  recordings.
- Go suite: **889 tests passing** (was 593), `go vet` and
  race (touched packages) clean. Python untouched.

## 2026-12-10 (extra session) — Fuzz targets (Go)

- **Fuzz targets** for the new parsers:
  `FuzzAnalyzeNeverLeaksSecrets` (safety-policy: arbitrary
  recorded traffic never crashes the audit or leaks a
  planted secret; 60s run, ~225k execs, PASS) and
  `FuzzParseValidate` (proof-contract: arbitrary bytes
  never crash strict parsing/validation; 60s run,
  ~572k execs, PASS).

## 2026-12-10 (extra session) — Markdown triage report (Go)

- **`signals --md <report.md>`** (new `internal/report`
  package): client-readable Markdown triage report from
  the unified roll-up — summary table, loudest first,
  observed shape plus fix-if-confirmed per signal, and
  the guardrails on its face. Explicitly a triage report:
  signals are not findings. Toward the Week 7
  client-grade report.
- Go suite: **585 tests passing** (was 581; 3 report +
  1 CLI), `go vet` clean. Python untouched.

## 2026-12-10 (extra session) — Signals SARIF export (Go)

- **`signals --sarif <report.sarif>`:** the unified roll-up
  now exports SARIF 2.1.0 for CI / GitHub Code Scanning,
  alongside `analyze --sarif`. Conservative mapping: loud
  signals are `warning`, lesser signals `note`, nothing is
  ever `error` — signals are not findings, and the rule
  text says so. Per module+verdict rules, remediation in
  the message, stable fingerprints for deduplication.
- Go suite: **581 tests passing** (was 577; 3 SARIF +
  1 CLI), `go vet` and race clean. Python untouched.

## 2026-12-10 (extra session) — Calibration hardening + property tests (Go)

- **Calibration snapshots regenerated** after safety-policy
  joined the roll-up (crAPI signals 7 -> 20, 13 unlabelled
  unsafe-write signals excluded from the matrix).
  **True negatives added** only for evaluated quiet
  verdicts with independent justification (generic-500
  error body, catalogue-only fields, own-identity whoami);
  absence-only labels rejected as guaranteed TNs.
  Scorecards: crAPI TP 5 / FP 2 / FN 0 / TN 2 (precision
  0.714, recall 1.000, F1 0.833); Juice Shop TP 2 / FP 0 /
  FN 0 / TN 1 (1.000 across).
  Development-lab consistency only.
- **Property + benchmark tests** for the new modules:
  secrets never emitted, deterministic analysis,
  single-field proof-pack mutations always invalidate;
  benchmarks ~21.7ms per 1000 exchanges (safety-policy)
  and ~8.7us per pack validation (proof-contract).
- Go suite: **577 tests passing** (was 574; 3 property),
  `go vet` clean. Python untouched at 158.

## 2026-12-10 (extra session) — Offline proof contract (Go)

- **Proof contract (new `internal/proofcontract` package +
  `proof-contract` subcommand, 34th):** the evidence-pack
  bar, defined in code before the Week 3/4 engine exists.
  Strict versioned JSON validation: distinct owner /
  accessed-as identities, canary marker as SHA-256 only,
  owner-baseline + accessed + reproduction exchanges with
  request/response hashes, oracle verdict with its
  deterministic rule, confirmed verdicts requiring a
  second confirming run, safety attestation checked
  against the exchanges themselves (scope hosts, methods,
  no redirect following, writes excluded), redaction
  attestation, mandatory remediation. Contract only —
  nothing is replayed or confirmed by this command.
- Example fixture `examples/proof-contract-example.json`
  (labelled fixture, not a real finding).
- Go suite: **574 tests passing** (was 554; 18 module +
  2 CLI), `go vet` clean. Python untouched at 158.
  CLI subcommands: 34.

## 2026-12-10 (extra session) — Safety-policy audit (Go)

- **Safety-policy audit (new `internal/safetypolicy`
  package + `safety-policy` subcommand, 33rd):** the
  pre-replay safety question — is it safe to point this
  tool at a client? Offline audit of recorded traffic for
  the same credential sent to multiple hosts (compared by
  hash, never printed), secrets in URLs/userinfo,
  redirects leaving scope, scope escapes, recorded
  destructive/financial writes, and successful writes
  with no idempotency key observed. Joined the `signals`
  roll-up with remediation guidance. Honest limit: the
  Exchange model records no headers, so header credential
  forwarding is not observable.
- Example fixture `examples/safetypolicy-sample-export.json`;
  lab verification `labs/verification/safetypolicy-2026-12-10.md`
  (crAPI: 13 unsafe-write signals, signals roll-up now
  27/3 loud; Juice Shop: 0, unchanged 3/1).
- Go suite: **554 tests passing** (was 536; 16 module +
  2 CLI), `go vet` clean. Python untouched at 158.
  CLI subcommands: 33.

## 2026-12-10 — GraphQL access-control inventory (Go)

- **GraphQL inventory (new `internal/graphql` package +
  `graphql` subcommand, 32nd):** the alternate-route gap
  from today's research — REST second paths were covered,
  GraphQL resolvers were invisible. Parses recorded
  operations (body, batch, GET, persisted-query), root
  fields, object-ID variables and inline arguments,
  sensitive selected fields and introspection. Loudest
  verdict `cross_id_served`: same object-ID value served
  to 2+ identities (signal only; shared/public objects
  look identical). GraphQL `errors[]` on HTTP 200 with no
  data counts as refused. Joined the `signals` roll-up.
- Example fixture `examples/graphql-sample-export.json`;
  lab verification honest negative (both labs are REST:
  0 GraphQL operations, signals unchanged).
- Go suite: **536 tests passing** (was 514; 16 module + 3 remediation +
  2 CLI + 1 signals), `go vet` clean. Python untouched
  at 158. CLI subcommands: 32.

## 2026-12-09 (more multi-AI extra work) — Lab calibration scorecards (Go)

- **`signals --json`** emits the versioned calibrate schema,
  deduplicated by module+subject+verdict+loud, with an empty
  array for zero signals. Human roll-up output is unchanged.
- **Lab calibration files** under `labs/calibration/`:
  provenance-labelled crAPI and Juice Shop truth cases plus
  generated signal JSON. `expected: signal` means suspicious
  shape requiring verification, not a proven vulnerability.
  Methodology reviewed with Gemini and an OpenRouter free
  model; both warned these are development-lab consistency
  scores, not held-out generalisation.
- Scores: crAPI TP 5, FP 2, FN 0, TN 0, precision 0.714,
  recall 1.000, F1 0.833; Juice Shop TP 2, FP 0, FN 0,
  TN 0, precision/recall/F1 1.000 on two cases. See
  `labs/verification/lab-calibration-2026-12-09.md`.
  2 CLI tests. Go suite: **514 tests passing** (was 512),
  `go vet` clean, race clean on CLI + calibrate + signals.
  Python untouched at 158. CLI subcommands: 31.

## 2026-12-09 (multi-AI extra work) — Signal calibration (Go)

- **Signal calibration (new `internal/calibrate` package +
  `calibrate` subcommand):** scores observed signals against
  seeded lab ground truth. Versioned strict JSON envelopes,
  exact module+subject matching, deterministic deduplication,
  hard errors on conflicting labels, overall and per-module
  TP/FP/FN/TN with precision/recall/F1 (`n/a` when undefined),
  verdict mismatches, high-noise flags, unlabelled coverage
  gaps excluded from the confusion matrix, and input SHA-256
  hashes in the report. Design reviewed with Gemini and an
  OpenRouter free model; Claude, OpenAI and DeepSeek were
  attempted but had insufficient credit/balance.
- Verification — see `labs/verification/calibrate-2026-12-09.md`:
  bundled fixture scores TP 1, FP 1, FN 1, TN 1,
  precision/recall/F1 0.500, one unlabelled signal.
  14 package tests + 2 CLI tests. Go suite: **512 tests
  passing** (was 496), `go vet` clean, race clean on
  calibrate + CLI. Python untouched at 158.
  CLI subcommands: 31.

## 2026-12-09 (extra session) — Object-rebinding inventory (Go)

- **Object-rebinding inventory (new `internal/rebind`
  package + `rebind` subcommand):** the remaining named
  family from the 84-report BOLA taxonomy. Inventories
  named foreign-key references sent in state-changing
  requests, split by disclosure provenance
  (cross-identity / unknown) and outcome (served /
  inconclusive / refused). Strong values only, counted and
  never printed; own/shared disclosures omitted. Joined
  the `signals` roll-up.
- Lab verification — see
  `labs/verification/rebind-2026-12-09.md`: 0 entries on
  crAPI and Juice Shop recordings, signals unchanged
  (crAPI 14/3 loud, Juice Shop 3/1). Honest negative;
  verdicts proven on the bundled fixture.
  11 package tests + 2 CLI tests. Go suite: **496 tests
  passing** (was 483), `go vet` clean, race clean on
  rebind + signals + CLI. Python untouched at 158.
  CLI subcommands: 30.

## 2026-12-09 — Chained-disclosure + workflow-context inventories (Go)

- **Chained-disclosure inventory (new `internal/chainleak`
  package + `chainleak` subcommand):** the Chained Disclosure
  family from the 84-report BOLA taxonomy — the identifier is
  harvested from an earlier response, not guessed. Tracks
  strong identifier values disclosed in id-like fields of 2xx
  responses and flags later use by an identity never
  disclosed the value; verdicts served / inconclusive /
  refused. Values are never printed (opaque path segments
  collapse to `{id}`; a first lab run leaked one into the
  template and was fixed with a regression test).
- **Workflow-context inventory (new `internal/workflow`
  package + `workflow` subcommand):** state-transition action
  routes (POST /orders/{id}/cancel and kin) that verb-based
  actionlevel misses; verdicts cross-identity served /
  served / refused-only.
- Both joined the `signals` roll-up. Lab verification — see
  `labs/verification/chainleak-workflow-2026-12-09.md`: crAPI
  1 chained entry (public community post, documented
  artefact), Juice Shop 0; workflow 0 templates on both labs
  (honest negative, verdicts proven on the bundled fixture).
  Signals now crAPI 14 (3 loud), Juice Shop 3 (1 loud).
  11 + 9 package tests + 4 CLI tests. Go suite: **483 tests
  passing** (was 459), `go vet` clean, race clean on the new
  packages + signals + CLI. Python suite untouched at 158.
  CLI subcommands: 29.

## 2026-12-08 (fifth extra block) — Unified signal roll-up (Go)

- **Unified signal roll-up (new `internal/signals` package
  + `signals` subcommand):** the integration build chosen
  when the user delegated the steering. Runs every
  recordings-side inventory (actionlevel, versiondrift,
  adminpath, fieldvis, tenantid, redirect, enumeration,
  errorleak, methodmix, existoracle, grants, secondpath,
  xloc) over the same exports and rolls the non-quiet
  verdicts into one triage list, loudest first; `--spec`
  adds shadow and bulk. Quiet verdicts are omitted; detail
  lines are each module's own. Signals are not findings.
  Live verification — see
  `labs/verification/signals-2026-12-08.md`: crAPI 13
  signals, 2 loud; Juice Shop 3 signals, 1 loud.
  6 package tests + 2 CLI tests. Go suite: **459 tests
  passing** (was 451), `go vet` clean. Python suite
  untouched at 158 passing.

## 2026-12-08 (fourth extra block) — Verbose-error + verb-mix inventories (Go)

- **Verbose-error disclosure inventory over recordings
  (new `internal/errorleak` package + `errorleak`
  subcommand):** a stack trace, SQL query or file path in
  an error response hands the attacker the stack, versions
  and query shape (CWE-209). Per template over error
  responses, leak categories matched in bodies
  (stack_trace, sql_error, file_path, internal_host,
  framework_debug, version_banner); category names and
  counts only, body text never copied. Verdicts:
  `error_leak_observed` / `error_generic`. 10 package
  tests + 2 CLI tests.
- **HTTP verb-mix inventory over recordings (new
  `internal/methodmix` package + `methodmix` subcommand):**
  verb tampering exploits authorisation scoped to specific
  verbs; HEAD/OPTIONS/TRACE are the forgotten gaps. Per
  template with an unusual method observed: method
  outcomes and verdicts `verb_asymmetry` (unusual method
  succeeded where a standard method was refused) /
  `unusual_method_open` / `unusual_method_refused`.
  9 package tests + 2 CLI tests.
- Live verification — see
  `labs/verification/errorleak-methodmix-2026-12-08.md`:
  crAPI errors all generic, Juice Shop none recorded, no
  unusual methods in either lab; verdicts proven on the
  bundled fixtures. Go suite: **451 tests passing** (was
  428), `go vet` clean. Python suite untouched at 158
  passing.

## 2026-12-08 (third extra block) — Open-redirect + ID-enumeration inventories (Go)

- **Open-redirect parameter inventory over recordings
  (new `internal/redirect` package + `redirect`
  subcommand):** open redirect (CWE-601) launders trust
  through login/post-action parameters and chains into
  OAuth redirect_uri validation; naive validators fall to
  protocol-relative and backslash values. Redirect-shaped
  parameters in query/body are inventoried with value
  shapes (relative / absolute_external /
  protocol_relative / backslash / absolute_same_host),
  external hosts named, 3xx outcomes recorded. Verdicts:
  `redirect_external_observed` / `redirect_external_sent`
  / `redirect_relative_only`. A flag is a signal, not a
  finding: the export has no Location header. 10 package
  tests + 2 CLI tests.
- **ID-enumeration pattern inventory over recordings
  (new `internal/enumeration` package + `enumeration`
  subcommand):** enumeration is BOLA's scale sibling —
  sequential IDs with no rate limit turn one IDOR into a
  database walk. Per identity and family: distinct numeric
  IDs, longest consecutive run, monotonic +1 steps,
  success/refusal split; families below five distinct IDs
  are omitted. Verdicts: `enumeration_walk` /
  `enumeration_spread`. A flag is a signal, not a finding:
  a crawler or export walks identically; ownership
  decides. 10 package tests + 2 CLI tests.
- Live verification — see
  `labs/verification/redirect-enumeration-2026-12-08.md`:
  honest negatives on both modules in both lab recordings;
  verdicts proven on the bundled fixtures. Go suite:
  **428 tests passing** (was 404), `go vet` clean. Python
  suite untouched at 158 passing.

## 2026-12-08 (second extra block, continued) — Client-supplied tenant-ID inventory (Go)

- **Client-supplied tenant-ID inventory over recordings
  (new `internal/tenantid` package + `tenantid`
  subcommand):** tenant isolation is a separate control
  from authentication, and deriving the tenant from the
  client — a tenant/org/account/workspace/company/customer
  ID in the query string or JSON body — is a recurring
  break: if the browser sends it, an attacker can change
  it. Per (template, field, location) the module records
  identities and distinct-value counts (values never
  recorded). Verdicts: `tenant_id_varies_per_identity`
  (one identity sent ≥2 distinct values) /
  `tenant_id_client_supplied`. A flag is a signal, not a
  finding: the server may ignore the field and derive the
  tenant from the session. Live verification — see
  `labs/verification/tenantid-2026-12-08.md`: 0 entries in
  either lab recording; both verdicts proven on the
  bundled fixture. 10 package tests + 2 CLI tests. Go
  suite: **404 tests passing** (was 392), `go vet` clean.
  Python suite untouched at 158 passing.
- **Examples README** now lists every bundled fixture and
  the subcommand each one exercises.

## 2026-12-08 (second extra block) — Privileged-route (BFLA) + field-visibility inventories (Go)

- **Privileged-route inventory over recordings (new
  `internal/adminpath` package + `adminpath` subcommand):**
  Broken Function Level Authorization (OWASP API5:2023),
  the vertical sibling of BOLA — the admin button is
  hidden, the endpoint answers anyone with a valid
  session. Every recorded route carrying a privileged
  segment (admin/internal/manage/management/support/ops/
  console/backoffice/superuser/root) is inventoried with
  identities, methods, successes, write successes,
  refusals, and validation failures counted apart (the
  suspicious class: passed authorisation, failed later).
  Verdicts: `privileged_route_open` /
  `privileged_route_inconclusive` /
  `privileged_route_refused`. A flag is a signal, not a
  finding: recordings do not carry caller roles. Live
  verification — see
  `labs/verification/adminpath-2026-12-08.md`: crAPI's
  `/workshop/api/management/users/all` flags open (served
  both identities, no refusal ever); Juice Shop recordings
  carry no privileged route. 10 package tests + 2 CLI
  tests.
- **Response field-visibility inventory over recordings
  (new `internal/fieldvis` package + `fieldvis`
  subcommand):** excessive data exposure (OWASP API3:2023),
  the read-side mirror of mass assignment — the serializer
  emits the whole model and UI filtering is cosmetic. Per
  template, the JSON field paths each identity actually
  received (nested dot paths, arrays traversed), flagging
  `sensitive_fields_exposed` (password/token/secret/hash/
  role/admin/ssn/... by name), `field_set_differs`
  (server projects by caller; the differing fields are the
  role-gated ones) and `field_set_uniform`. Field names
  only, never values. Live verification — see
  `labs/verification/fieldvis-2026-12-08.md`: crAPI
  dashboard serves a `role` field to both identities
  (1 of 23 templates sensitive); Juice Shop Cards serves
  `data.cardNum` (1 of 5). 10 package tests + 2 CLI tests.
- Go suite: **392 tests passing** (was 368), `go vet`
  clean. Python suite untouched at 158 passing.

## 2026-12-08 (extra session) — API-version drift inventory (Go)

- **API-version drift inventory over recordings (new
  `internal/versiondrift` package + `versiondrift`
  subcommand):** from the afternoon research — version
  drift is a classic authorisation bypass (refused on
  `/api/v2/images`, served on unversioned `/api/images`;
  old versions deprecated but still deployed, OWASP API9).
  Per version-stripped family the module inventories the
  variants observed (v1/v2/v2.7/beta/legacy/unversioned)
  with identities, successes and refusals. Verdicts:
  `version_asymmetry` (one variant refuses while another
  serves with no refusal ever — the version-stripping
  shape) / `version_uniform`. Single-variant families are
  omitted. A flag is a signal, not a finding. Live
  verification — see
  `labs/verification/versiondrift-2026-12-08.md`: 0
  multi-variant families in either lab recording, so the
  asymmetry verdict is proven on the bundled fixture.
  11 package tests + 2 CLI tests. Go suite: **368 tests
  passing** (was 355), `go vet` clean. Python suite
  untouched at 158 passing.

## 2026-12-08 (daily build, resumed) — Action-level BOLA inventory + spec↔runtime drift inventory (Go)

- **Action-level BOLA inventory over recordings (new
  `internal/actionlevel` package + `actionlevel`
  subcommand):** from the day's research — Kaur (2026)
  puts Action-Level Object BOLA (state-changing actions on
  another user's object) at 41.7% of confirmed HackerOne
  BOLA cases, with PUT the most frequent verb. Per object
  family the module inventories which state-changing verbs
  were exercised (PUT/PATCH/DELETE plus POST sub-actions,
  reported in research priority order), by which
  identities, and whether any write landed cross-identity
  — on an object another identity also touched. Verdicts:
  `write_cross_identity_succeeded` /
  `write_cross_identity_inconclusive` /
  `write_cross_identity_refused` /
  `write_own_identity_only` / `write_unexercised`, plus a
  re-read-after-cross-write check (verify changes from the
  owner's account). A flag is a signal, not a finding:
  recordings cannot prove ownership. Live verification —
  see `labs/verification/actionlevel-2026-12-08.md`: no
  cross-identity write exists in either lab recording
  (crAPI orders PUT is own-identity only; vehicle, Addresss
  and basket families are read-only), so the loud verdict
  is proven on the bundled fixture. 17 package tests + 2
  CLI tests.
- **Spec↔runtime drift inventory (new `internal/shadow`
  package + `shadow` subcommand):** the extra build from
  the same research note — shadow, zombie and orphan
  endpoints linger after deprecation, and spec-only
  inventories are incomplete. Recorded routes matching no
  declared operation flag `shadow_route_open` (serving, no
  refusal ever) / `shadow_route_inconclusive` /
  `shadow_route_refused`; declared operations no recording
  exercised flag `zombie_operation`. Matching reuses the
  coverage module, so drift and coverage can never
  disagree. Live verification — see
  `labs/verification/shadow-2026-12-08.md`: crAPI has 0
  shadow routes and 20 zombie operations of 44 declared
  (24 exercised, matching the recorded coverage figure);
  the Juice Shop spec declares 1 operation and all 10
  recorded exchanges are shadow traffic across 5 open
  templates. 10 package tests + 2 CLI tests.
- Go suite: **355 tests passing** (was 324), `go vet`
  clean. Python suite untouched at 158 passing. The
  morning session was blocked by a system safety check on
  the workspace and resumed only after the user's explicit
  go-ahead; the research half had already been saved.

## 2026-12-07 (third extra session, continued) — Bulk-endpoint inventory (Go)

- **Bulk-endpoint inventory over spec + recordings (new
  `internal/bulk` package + `bulk` subcommand):** the fourth
  build from the round-4 research note — bulk endpoints that
  accept arrays of IDs are a second path to the same data,
  and the batch route taking fifty IDs in one request may
  check once, or not at all, per item, while a single 200
  hides fifty per-item decisions. Per bulk operation the
  module reports its shape (`array-body` / `ids-property`;
  items `id-scalars` / `id-objects`, with `#/components/
  schemas` $refs resolved and allOf/anyOf/oneOf documented
  as not followed), its declared auth against its
  single-item sibling (`auth_matches_single` /
  `auth_weaker_than_single` / `auth_stronger_than_single` /
  `no_single_sibling`, from specsecurity's inventory), and
  its per-item visibility (`partial_success_visible` when a
  207 is declared or observed or the recordings show mixed
  statuses; `per_item_auth_unverifiable` when nothing shows
  per-item outcomes; `unexercised` when no recording hit
  it), plus hits and MaxBatch. A flag is a signal, not a
  finding: proving the server checks each item needs
  cross-identity probes (Week 3, stopped) and the Week 4
  oracle. Live verification — see
  `labs/verification/bulk-2026-12-07.md`: neither lab spec
  declares a bulk operation (crAPI 65 operations, Juice Shop
  1), so the lab half is an honest zero; the module is proven
  on the bundled fixtures, where the public batch op with a
  declared 207 flags weaker auth + visible outcomes and the
  secured bulk-update op with no 207 flags matching auth +
  unverifiable outcomes. 18 package tests + 2 CLI tests. Go
  suite: **324 tests passing** (was 304), `go vet` clean, `go
  test -race` clean. Python suite untouched at 158 passing.

## 2026-12-07 (third extra session) — Second-path inventory (Go)

- **Second-path inventory over recordings (new
  `internal/secondpath` package + `secondpath` subcommand):**
  the third build from the round-4 research note — SoundsCode's
  "second path to the same data": the reviewed `GET
  /resource/:id` route is usually fine, and the bugs live where
  the same object is reachable another way (nested routes, bulk
  endpoints, exports, search indexes, webhook payloads, admin
  panels that bypass the service layer). Per object family
  (one object ID on one collection — the segment immediately
  before the ID in the path, so `/api/documents/123`,
  `/api/admin/documents/123` and `/api/documents/123/comments`
  all name the documents family, while numeric 7 as a product
  and as an order stays distinct), the module reports the
  primary route (the detail shape: a GET with exactly one ID
  segment wins first) and every second path, classified as
  `nested` / `bulk` / `export` / `search` / `webhook` /
  `admin` / `other`, with MaxBatch and 207 partial-success
  evidence on bulk paths and a 401/403/404 check-evidence flag
  on every path. Verdicts: `second_path_checked` /
  `second_path_unchecked`. Object IDs come from path segments,
  query `id`/`*_id` values, and JSON request/response bodies
  under `id`/`*_id` keys (plus `ids`/`*_ids` arrays); unlike
  grants, the response body is consulted, because the question
  is "was this object served here". Attribution is strict on
  purpose: a body/query ID joins the single anchored family
  only with positive evidence (a long UUID/24-hex ID, a
  field-name hint naming the collection, the route's own
  collection matching, or the route naming the collection
  anywhere in its path) — the live run caught the reason: the
  crAPI recordings carry a bare `"id": 6` in the dashboard,
  vehicles and contact-mechanic replies that is NOT order 6,
  and the first attribution rule merged them. Two test-caught
  refinements followed (the collection is the segment before
  the ID, not the full prefix; the last-segment rule must skip
  `{id}`). A flag is a signal, not a finding: the spec-side
  half (whether the alternate operation declares the same auth
  as the primary) is Phase 2 intake, and GraphQL resolvers are
  a named second path the module does not cover. Checked on
  the saved lab recordings — see
  `labs/verification/secondpath-2026-12-07.md`: 11 families
  on crAPI (50 exchanges), 2 on Juice Shop (10 exchanges),
  all `second_path_unchecked`, all second paths kind `other`
  (the labs' recorded traffic is plain CRUD — no bulk, export,
  search, webhook or admin route appears in it); the bundled
  sample export has 0 families. A crafted 4-exchange smoke
  export flags a nested + bulk + export family end-to-end.
  Benchmark: ~5.5 ms per 400 exchanges. 20 package tests + 2
  CLI tests. Go suite: **304 tests passing** (was 282), `go
  vet` clean, `go test -race` clean. Python suite untouched at
  158 passing.

## 2026-12-07 (second extra session) — Standing-grant inventory (Go)

- **Standing-grant inventory over recordings (new
  `internal/grants` package + `grants` subcommand):** the
  second build from the round-4 research note — the
  implicit/standing-grant class (Frappe Document Follow chain
  CVE-2026-66000/66058/66059: a follow/subscribe feature
  converts a momentary read into a standing grant nobody
  re-validates, outliving revocation). Designed before coding:
  a grant-creating request is a POST/PUT whose body action or
  path segment names a deferred-disclosure feature (follow,
  subscribe, watch, share, notify, alert, digest, webhook,
  schedule, reminder, saved-search); a revocation is never a
  grant; the body action is the precise signal on generic
  endpoints; `export` counts only with a schedule word; the
  collection nouns `notifications`/`alerts` count on the path
  only when the request names an object. The granted object is
  the first ID in the request (path, then request-body
  `id`/`*_id` — never the response, which names the new
  subscription record). Per grant the lifetime pass tracks
  revocation (DELETE on the grant route, the
  subscription-record form, or an explicit un- action),
  post-revocation delivery (a later 2xx exchange still serving
  the object — short numeric IDs matched only as `id`/`*_id`
  JSON values, never by bare substring), and re-validation (a
  later 401/403/404 on the object). Verdicts:
  `outlives_revocation` / `revoked_cleanly` / `revalidated` /
  `unvalidated` / `inconclusive`. A flag is a signal, not a
  finding: the live half (revoke, then watch the digest or
  webhook fire) stays a Week 4 neighbour. Checked on the saved
  lab recordings: 0 grants on crAPI (50 exchanges) and Juice
  Shop (10 exchanges) — honest negative; a crafted 4-exchange
  smoke export flags `outlives_revocation` end-to-end.
  Benchmark: ~22 ms per 400 exchanges (request object IDs
  extracted once per exchange). 18 package tests + 2 CLI
  tests. Go suite: **282 tests passing** (was 262), `go vet`
  clean, `go test -race` clean. Python suite untouched at 158
  passing.

## 2026-12-07 (extra session) — Existence-oracle analysis (Go)

- **Existence-oracle analysis over recordings (new
  `internal/existoracle` package + `existoracle` subcommand):**
  the offline half of the check from the 2026-12-06 extra
  research, refined by the round-4 intake (atomicvulns DIFF.md:
  the fix is one guard with one exit; SoundsCode: the bugs live
  on the second path to the same data). Per endpoint template it
  flags the status split (same template returns both 403 and
  404 — the canonical CWE-566 leak), the body split (distinct
  normalised error bodies within one status class, compared
  through the differ so timestamps and tokens cannot fake a
  split), and the cross-class split (every 403 body different
  from every 404 body — collapsing the statuses alone would not
  close the channel). A flag is a signal, not a finding: the
  full check needs foreign-object and nonexistent-object probes
  (Week 3 traffic, stopped by the user), so the live half stays
  a Week 4 neighbour. Only 403/404 are oracle classes; 401 and
  other 4xx are ignored. Checked on the saved lab recordings:
  0 templates with 403/404 errors on crAPI (50 exchanges) and
  Juice Shop (10 exchanges) — honest negative; a crafted
  4-exchange smoke export flags both channels end-to-end.
  Benchmark: ~2.45 ms per 400 exchanges. 13 package tests + 2
  CLI tests.
- **Research intake, round 4:** existence-oracle refinement
  (one guard, one exit; second-path inventory as a Phase 2
  intake) and the implicit/standing-grant class — Frappe
  Document Follow chain CVE-2026-66000/66058/66059: a
  follow/subscribe feature converts a momentary read into a
  standing grant nobody re-validates, outliving revocation.
  Design sketched for a grant inventory as the ranked next
  extra; it needs a design round first.

## 2026-12-07 — Identifier-conflict inventory (Go)

- **Identifier conflicts across parameter locations (new
  `internal/xloc` package + `xloc` subcommand):** the HPP
  sibling for access control, ranked next extra in the
  2026-12-06 extra research and confirmed by the 2026-12-07
  research intake (FireCompass BOLA guide: test identifiers "in
  path, query, body, headers and nested objects, including batch
  endpoints that accept arrays of IDs"). Per recorded exchange
  it flags cross-location conflicts (one identifier, different
  values in path vs query vs body — `user_id`, `userId` and the
  path segment before an ID are one parameter), duplicate
  parameters in one location (`?user_id=123&user_id=456`), and
  array-typed IDs (`{"user_id": [42, 99]}` — the batch shape).
  A flag is a signal, not a finding: it proves ambiguity, never
  access — only the Week 4 oracle can confirm it. Session/auth
  names are never observations, so no auth material can land in
  a report; headers stay out of reach (not in the Exchange
  model). Checked on the bundled sample: 0 conflicts.
  Benchmark: ~3.76 ms per 400 exchanges. 14 package tests + 2
  CLI tests.
- **Research intake 2026-12-07:** BOLA still #1 (API attacks
  +137% 2024–2026, BOLA 31% of API breaches; BOLA+BFLA ~55% of
  critical findings in 200+ SaaS pentests); scanners reliably
  detect only 1 of 10 OWASP API categories. New Dolibarr
  CVE-2026-71505 (CVSS 8.1, portal takeover) — same
  read-vs-write asymmetry family as 71507, write path the more
  damaging half. Deferred: existence-oracle check (needs Week 3
  traffic), implicit-grant inventory (needs a design round),
  GraphQL Global-ID handling (Phase 2 intake).

## 2026-12-06 (extra session) — Response differ + SARIF export (Go)

- **Response differ + dynamic-content normalisation (new
  `internal/differ` package):** the pipeline's component 7,
  built ahead of its consumers (extra-research round 3:
  existence oracles + identifier-conflict angles). Masking by
  name (volatile keys — the ownership core-projection rule —
  and session-field names) and by value shape (ISO-8601
  timestamps, JWTs verified by their `alg` header, plausible
  epoch strings, long hex tokens); shape masking never applies
  under ID-shaped keys, and UUIDs are never shape-masked in
  JSON (a UUID is an object ID first). `Diff` is exact after
  masking — no subset mode, so a field-stripped leak response
  cannot compare equal to the full one (the shared-marking
  lesson, pinned by a test). Differences carry structural
  paths and normalised (never raw-secret) excerpts. Library
  only, like the mass-assignment prober: its consumer is the
  Week 3/4 replay→oracle path. Benchmarks on this VM:
  normalise ~1.24 ms, diff ~2.45 ms per 50-object body.
  10 new tests.
- **SARIF 2.1.0 export (new `internal/sarif` package +
  `analyze --sarif <path>`):** flagged verdicts and exposure
  findings as a SARIF log for CI / GitHub Code Scanning —
  policy_violation → error, inconclusive → note, exposure →
  warning; stable `b0la/v1` fingerprints for dedupe;
  deterministic result ordering. Field paths and verdict
  metadata only — no values, no auth material. Smoke-tested
  on the bundled sample: 2 results, 4 rules. 5 package tests
  + 2 CLI tests.
- **Tests: 231 Go passing** (was 214), `go vet` clean,
  `go test -race` clean (differ, sarif, cmd); **158 Python
  passing, untouched.**
- **Research (extra session):** round-3 intake saved at
  `goals/crossaccount-verification-first-bola-agent/hidden_files/research/bola-extra-research-20261206.md`
  — existence oracles (403-vs-404 + body channel; the differ
  is their comparison primitive) and cross-location identifier
  conflicts (HPP's sibling; ranked as the next extra).

## 2026-12-06 — Parallel crawl + read-vs-write asymmetry check (Go)

- **Parallel crawl (Week 2, speed requirement):** `record` now
  takes `--workers N` (default 1, sequential — existing flows
  unchanged). `RecordParallel` / `RecordAllParallel` run up to N
  requests concurrently per identity with a bounded worker pool
  and reassemble exchanges in seed order; each worker owns its
  own Recorder, 401 refreshes are serialised (one login for two
  simultaneous expiries). Pinned by 4 new crawl tests + 2 CLI
  tests. Honest numbers: on loopback the parallel path is slower
  (~1.55 ms vs ~0.89 ms for 10 URLs x 2 identities — overhead
  dominates at ~0.08 ms/request); the win is on latent targets,
  where 8 x 100 ms requests finish in ~200 ms instead of ~800 ms.
- **Read-vs-write authorisation asymmetry (new `auth-asym`
  subcommand):** from the spec alone, flags every write whose
  declared auth is weaker than the GET on the same resource
  (collection + item templates grouped; ladder
  secured/global > undeclared > public). The pattern is the
  CVE-2026-71507 Dolibarr shape, and the evidence behind it is
  Kaur arXiv:2605.25865 (Action-Level BOLA 41.7%) + KushoAI State
  of API Security 2026. A flag is a signal, not a finding — the
  Week 4 oracle confirms it. Live on the crAPI spec: 0
  asymmetries (honest negative). 7 new authasym tests + 2 CLI
  tests. No replay, no canary: Week 3 stays stopped.
- **Tests: 214 Go passing** (was 199), `go vet` clean,
  `go test -race` clean (crawl, authasym, cmd); **158 Python
  passing, untouched.**
- **Research (rule 6):** today's intake saved at
  `goals/crossaccount-verification-first-bola-agent/hidden_files/research/access-control-2026-12-06.md`.

## 2026-12-05 — Shared-conflict split in `analyze` + benchmarks (Go)

- **Conflicts on public objects are no longer counted as targets:**
  the ownership map already marked shared objects, but `analyze`
  printed every conflict as one undifferentiated "true conflicts"
  count — the evening live run showed 46 conflicts on Juice Shop's
  public product list, all of them public-data noise. New
  `SharedConflicts()` / `NonSharedConflicts()` split the count
  (Go only; the Python side is the frozen reference): `analyze`
  now prints `true conflicts: N (M on shared/public objects — not
  BOLA targets)`, lists the non-shared conflicts as the targets
  and the shared ones under their own heading. The split labels,
  never hides: together they partition `Conflicts()` exactly, and
  the stored family (first recorded = path family) keeps the check
  conservative — a body family shared on core projection alone
  never hides a conflict whose path family differs.
- **Benchmarks (speed requirement baseline):** `BenchmarkObserve`
  ~83 ms for a 500-exchange map build, `BenchmarkExtractObjectRefs`
  ~0.78 ms per 50-object list response, `BenchmarkRecordAll` ~0.80 ms
  for 10 URLs x 2 identities on loopback (first numbers on this VM).
- **Research (rule 6):** today's intake — arXiv:2605.25865 (107
  HackerOne BOLA disclosures: action-level BOLA 41.7% of confirmed
  cases) and verb-frequency data (PUT > PATCH > GET > DELETE) —
  recorded in DESIGN.md as a Week 3 design input: the replay engine
  must be verb-first, state-changing replays before GET reads.
  Research note:
  `goals/crossaccount-verification-first-bola-agent/hidden_files/research/access-control-2026-12-05-evening.md`.
- **Live verification:** labs died mid-session (all ports refused)
  and were restarted (crAPI via `start-crapi.sh`, Juice Shop via
  `node start-localhost.js`), accounts re-provisioned, then the new
  binary drove `login` → `record` → `analyze` on both: crAPI 27/27
  conflicts shared, Juice Shop 46/46 shared, 0 `policy_violation`
  verdicts on the public seeds — correct, no finding without proof.
  Go suite: **199 tests passing** (was 197), `go vet` clean,
  `go test -race` clean. Python suite untouched at 158 passing.
  See DESIGN.md, `internal/ownership`.

## 2026-12-05 — `record` takes a seeds file

- `record --seeds-file <file>` reads seed URLs from a file (one
  per line, `#` comments and blank lines ignored); file URLs come
  first, command-line URLs after. 2 new CLI tests. Go suite:
  **197 tests passing** (was 195). Python suite untouched at 158
  passing.

## 2026-12-05 — Crawl hardening: 401 refresh + concurrent identities (Go)

- **`Crawler.Record` refreshes once on a 401** mid-crawl and
  retries the URL with the fresh session (both the 401 and the
  retry stay in the recording; a second 401 is recorded and the
  crawl moves on; a failed refresh aborts that identity).
- **Speed (new official requirement):** `SessionManager` is now
  safe for concurrent use (mutex guards the maps only, never the
  network I/O) and `RecordAll` runs the identities concurrently —
  one goroutine each, per-identity request order preserved. Pinned
  by a timing test and verified with `go test -race` (clean). Go
  suite: **195 tests passing** (was 193). Python suite untouched
  at 158 passing. See DESIGN.md, `internal/crawl` /
  `internal/session`.

## 2026-12-05 — Week 2, second step: per-identity crawl driver + `record` (Go)

- **New Go package `internal/crawl`** (4/4 tests) — the Week 2
  "per-identity crawl/record" step: `Crawler.Record` visits seed
  URLs as one identity's live session through its own Recorder,
  `RecordAll` does every logged-in identity in label order. Scope
  refusal aborts before traffic; non-2xx is recorded, not hidden;
  sessions are never mixed (each exchange carries its identity's
  label, proven by the response echoing the caller's label).
- **New `record` subcommand** — `b0la-hunt3r record --flows
  <flows.yaml> --creds <creds.yaml> --out-dir <dir> <url> [...]`
  logs in, records every URL as every identity, and writes one
  Recorder export per identity (`<label>.json`). A failed login or
  visit exits 1 and writes nothing. 3 new CLI tests, including the
  `record` → `analyze` round-trip. `loadManager` is now shared by
  `login` and `record`. Go suite: **193 tests passing** (was 186),
  `go vet ./...` clean. Python suite untouched at 158 passing.
  See DESIGN.md, `internal/crawl`.

## 2026-12-05 — Week 2, first step: login flows + session management (Go)

- **New Go package `internal/session`** (17/17 tests) — the first
  module with no Python counterpart: login flows and per-identity
  session management. `Login` scope-checks the login URL first,
  POSTs email/password as JSON, extracts the token by dotted JSON
  path (`token` for crAPI, `authentication.token` for Juice Shop)
  and plants it as `Authorization: Bearer` and/or cookies
  (`token` cookie for Juice `/rest` endpoints). `SessionManager`
  holds one live session per label, `Refresh` re-logs in, and
  `EnsureFresh` refreshes exactly once on a 401 probe. Errors
  carry a status code and a fixed reason only — no token, password
  or response body ever leaks. Flows + credentials load from YAML
  (`LoadLoginFlows`, `LoadCredentials`).
- **New `login` subcommand** — `b0la-hunt3r login --flows
  <flows.yaml> --creds <creds.yaml> --out <identities.yaml>` logs
  in every identity and writes the identities file (0600, never to
  be committed); missing credentials, stray credentials and
  sub-two flows are refused (exit 2), a failed login exits 1 and
  writes nothing. 5 new CLI tests, including a round-trip through
  `validate-config`. Go suite: **186 tests passing** (was 164),
  `go vet ./...` clean. Python suite untouched at 158 passing.
  See DESIGN.md, `internal/session`.
- **Push recovery (same day):** the morning's connector push of
  the finished Go migration was killed 5 times by service
  restarts; the main agent re-pushed the 28 files module by module
  from the user's Chrome. All 14 commits verified live
  (blob-SHA identical to local for every file, per-commit
  attribution checked) and the sync record corrected — 14
  short-SHA docs-only entries that mis-attributed the docs to
  every commit were removed; the record now holds the true
  per-module paths.

## 2026-12-05 — Go migration complete: all modules ported, full CLI wired, parity verified

- **Remaining nine modules ported** (tests mirrored from the Python
  suite): `internal/sessionvalues` (12/12), `internal/massassign`
  (13/13), `internal/coverage` (7/7), `internal/jwtclaims` (8/8),
  `internal/idanalysis` (8/8), `internal/specsecurity` (6/6),
  `internal/exposure` (12/12), `internal/depgraph` (4/4),
  `internal/accessmatrix` (13/13). Every Python module now has a Go
  counterpart.
- **Full CLI wired** — all nine subcommands (`validate-config`,
  `analyze`, `coverage`, `exposure`, `jwt-claims`, `depgraph`,
  `import-har`, `ids`, `spec-security`) with the Python messages and
  exit codes, plus the legacy no-args status and bare-target scope
  check. 9 new CLI tests (19 in total), mirroring
  `tests/test_cli.py`.
- **CLI-level parity verified against Python on the same inputs:**
  `analyze` on `examples/sample-export.json` and `depgraph` on
  `labs/specs/crapi-openapi-spec.json` produce byte-identical output
  in Go and Python (depgraph: 22 edges, 1 unresolved consumer on
  the crAPI spec).
- **Lab-recording CLI parity verified on the real captures:**
  `analyze`, `coverage`, `exposure` and `ids` on the crAPI +
  Juice Shop recordings produce byte-identical output in Go and
  Python. (The crAPI `analyze` counts — 100 objects / 28 conflicts
  / 33 shared / 7 ambiguous — match Python exactly on the same
  input; the 102-object figure from `labs/rebuild_map.py` uses a
  different canary-first replay order.) One divergence found and
  fixed: `ids` printed entropy as `~122 bits` where Python prints
  `~122.0 bits` (`pythonFloat`, pinned by a CLI test).
- **`internal/jsonx` tests added** (7/7) — the last package without
  tests: key order, literal numbers, Canonical sorting, Dumps
  separators.
- Go suite: **164 tests passing** (was 64), `go vet ./...` clean.
  Python suite untouched at 158 passing. See DESIGN.md, "Go
  migration", for the parity checklist and the Go-specific semantics
  notes (ordered JSON, manual query encoding, base64url padding,
  `FieldPair` export, `Expected`/`ExpectationFor` nil rules).

## 2026-12-05 — Go migration, day 2: recorder + ownership ported, parity verified on the lab recordings

- **`internal/recorder`** — the per-identity traffic capture:
  scope-checked requests (out-of-scope returns `*OutOfScopeError`
  before any traffic), session auth headers + cookies, per-request
  header merge, export/load of HAR-like JSON (auth material never
  written), and `LoadHar` for HAR 1.2 captures (headers/cookies
  dropped by construction, base64 bodies decoded, malformed entries
  skipped). Tests mirrored 13/13 from `test_recorder.py`.
- **`internal/ownership`** — the ownership map, in full: ID
  extraction from path segments and JSON bodies (order-preserving
  JSON parse, per-field families), first-owner-wins claiming, true
  conflicts vs cross-collection reuse (`AmbiguousIDs`), and both
  shared-object rules — identical-content fetches and the
  representation-tolerant core projection (volatile fields removed,
  equality-only matching, thin cores rejected). Tests mirrored 29/29
  from `test_ownership.py`.
- **CLI: `import-har` wired** — `import-har <file.har> --as <label>
  --out <export.json>` with the Python messages and exit codes (4
  new CLI tests).
- **Parity verified on the real recordings, not just unit tests:**
  the Go ownership map replayed the saved crAPI + Juice Shop
  recordings through `labs/rebuild_map.py`'s exact replay and
  reproduced the Python numbers exactly — crAPI 102 objects / 28
  true conflicts (27 on shared IDs) / 33 shared objects / 7
  ambiguous bare IDs; Juice Shop 16 / 0 / 0 / 1 — including the
  full conflict, ambiguous-ID and shared-object lists.
- Go suite: **64 tests passing** (was 18), `go vet ./...` clean.
  Python suite untouched at 158 passing.

## 2026-12-04 (evening) — Go migration begins: scope guard, models, identities loader

The user decided (2026-12-04) to port B0LA-HUNT3R from Python to
Go. The Python implementation stays untouched as the working
reference; the port is built module by module under `go/` against
the same DESIGN.md contracts, tests mirrored per module (see
DESIGN.md, "Go migration", for the parity checklist).

- **Toolchain** — Go 1.23.4.
- **`internal/scope`** — the scope guard: default allowlist
  (localhost / 127.0.0.1 / ::1), typed `OutOfScopeError` with the
  Python message text. Tests mirrored 4/4 from `test_scope.py`.
- **`internal/models`** — every `models.py` dataclass as a Go
  struct; `None` defaults become zero-value sentinels
  (`ExposureFinding.Declared` is a `*bool`).
- **`internal/identities`** — the identities loader with the same
  strict validation and error text; YAML via `gopkg.in/yaml.v3`
  (the port's only external dependency — Go's standard library has
  no YAML parser), decoded through `yaml.Node` into PyYAML-shaped
  values. Tests mirrored 5/5 from `test_identities.py`.
- **`cmd/b0la-hunt3r`** — the CLI's legacy front end (banner,
  no-args status, bare-target scope check, refusal exit 2) plus
  `validate-config`. Remaining subcommands land as their modules
  are ported.
- Go suite: 18 tests passing, `go vet` clean. Python suite
  untouched at 158 passing.

## 2026-12-04 (afternoon) — Extra-research round 2: shared-marking fix, HAR import, ID analysis, spec security inventory

From the second extra-research session
(`~/workspace/research_notes/bola-extra-research-20261204/report.md`).
Four builds, all off-plan extras in the same lane; Week 3 remains
stopped at the user's word.

**Representation-tolerant shared marking** (`ownership.py`,
`models.ObjectRef.core_projection`). Shared marking now also
fires when two identities' fetches of the same (family, ID)
carry exactly equal *core projections* — the containing object
flattened to scalar leaves with volatile bookkeeping fields
(timestamps, counters) removed. Equality only: a subset variant
was built first and rejected the same day, because a server
stripping a private field for a non-owner produces a subset —
it reclassified the sample export's genuine leak as shared.
Validated on the saved recordings: crAPI shared objects
32 -> 33, `policy_violation` verdicts 3 -> 2 (the posts/recent
post-token artefact resolved; the remaining two are the
documented sentinel / bare-ID-reuse artefacts), Juice Shop
unchanged.

**HAR import** (`recorder.load_har`, `recorder.dump_exchanges`,
CLI `import-har`). Real HAR 1.2 captures (Chrome DevTools, Burp,
mitmproxy) become Recorder exports under one caller-asserted
identity label; the capture's headers and cookies are dropped by
construction. Base64 response bodies decoded; malformed entries
skipped; non-HAR files rejected.

**Identifier-format analysis** (`idanalysis.py`,
`models.IdFamilyProfile`, CLI `ids`). Per-family ID profiles:
dominant shape (uuid / hex / token / short / numeric), dense
integers called `sequential` and flagged predictable only with
>= 3 samples filling >= half their span, rough entropy for the
opaque shapes. Descriptive statistics — a profile is
prioritisation context, never a finding.

**Spec security inventory** (`specsecurity.py`,
`models.OperationSecurity`, CLI `spec-security`). Per-operation
declared-auth state (secured / public / global / undeclared),
scheme definitions, and dangling scheme references. crAPI spec:
35 secured, 9 explicitly public (the auth flows +
`receive_report`), 0 undeclared — matching the lab ground truth.

Tests: **158 passing** (was 130).

## 2026-12-04 — Lab reset recovery + off-plan extras (exposure detector, JWT claim inventory)

**Lab reset (2026-12-04 morning).** The VM restarted overnight
and both lab databases were lost with it: the Postgres cluster
came back without the `crapi` database (the crAPI accounts were
gone — logins answered "Given Email is not registered!"), and
Juice Shop reseeded a fresh SQLite database (the stored JWTs
pointed at user rows that no longer existed, so address creation
failed with a foreign-key error). Both labs were restored the
same morning: `labs/reprovision.py` (new) re-registers the
missing accounts and refreshes the JWTs in the gitignored
identities files — crAPI signup needs the `number` field (a dummy
lab value, unique per account; a reused number is rejected with
403 "Number already registered!") — and
`labs/seed_and_record.py` re-seeded canary objects and
re-recorded. Verified: smoke test 6/6, crAPI 25 objects with all
4 canary checks PASS, Juice Shop 16 objects, ownership
verification PASS. The workshop service then needed its Django
migrations + seed re-run against the fresh database
(`relation "product" does not exist` — the same repair as
2026-12-03); after it, `labs/record_coverage.py` restored the
full set: **24/44 operations covered by both identities**,
111 objects in the map, ownership verification PASS. The full
recovery is documented in `labs/README.md`.

**Off-plan extras** (2026-12-04, from the second extra-research
session — `bola-extra-research-20261204.md` in the goal's hidden
research notes; apiguard-cli's passive response analysis and
AuthMatrix-Reloaded's verdict layering were the new inputs):

### `exposure.py` — excessive data exposure detector (API3 read side)
- Scans Recorder exports against the OpenAPI spec: response
  fields absent from the operation's declared response schema
  are `undeclared_field`; fields whose names mark them sensitive
  (`password`, `token`, `pincode`, … — whole-token matching, so
  `author` and `shipping` stay clean) are `sensitive_field`,
  whether declared or not. Deterministic, passive (zero new
  requests), findings name field paths only — never values.
- Live results (`labs/validate_exposure.py`): crAPI — 46 findings
  over 50 exchanges (45 `undeclared_field`, 1 `sensitive_field`):
  the shape is spec drift, not a leak — 25 undeclared fields come
  from `GET /community/api/v2/community/posts/recent` alone (the
  spec's `Post` schema never declares the pagination fields or the
  full author/comment objects the API actually returns), and the
  workshop list endpoints repeat the pattern (no pagination
  envelope in the spec). The one sensitive field is `[*].pincode`
  on vehicle listing — *declared* by the spec itself. Juice Shop
  — 0 findings over 10 exchanges (sensitive-name scan only; no
  spec on file).
- This completes the BOPLA class alongside `massassign.py`
  (write side).

### `jwtclaims.py` — passive JWT claim inventory
- The in-lane piece of the 2026-12-03 candidate #8: decode each
  identity's *own* token (no verification, no forging) and record
  claim names + types only, expanding nested objects to dotted
  paths (`data.role`); flag authorisation-weight claims and
  compare claim sets across identities.
- Live results (`b0la-hunt3r jwt-claims`): crAPI tokens — RS256,
  claims `exp`/`iat`/`role`/`sub`, `role` shared, both carry
  expiry. Juice Shop tokens — RS256, **no `exp`** on either
  token, and the `data` object embeds the full user record as
  claims, including claim names `data.password` and
  `data.totpSecret` (Juice Shop's own design in this lab build;
  names only recorded, values never read out).

- CLI: new `exposure --spec <spec> <exports...>` and
  `jwt-claims <identities.yaml>` subcommands.
- Tests: 125 passing (103 baseline + 12 exposure + 8 JWT-claims
  + 2 CLI wiring tests).

### `depgraph.py` — spec dependency graph (apiguard axis)
- Infers producer -> consumer edges from the spec alone:
  which operation's response declares the identifier another
  operation's path parameter consumes (shared collection prefix
  + parameter/id match; `GET` lists count as producers).
- Live results (`labs/validate_depgraph.py`): crAPI — **22 edges,
  1 unresolved consumer** (`DELETE /identity/api/v2/admin/videos/{video_id}`,
  whose identifiers come from the `user` videos collection, not
  its own `admin` prefix — the replay engine must learn those
  ids from traffic). Juice Shop ships no spec for its main API
  (its `swagger.yml` covers only the 1-operation B2B `/orders`
  endpoint — copied to `labs/specs/juice-shop-spec.yml`), so
  there is no Juice graph.
- CLI: new `depgraph --spec <spec>` subcommand.
- Tests: 130 passing (125 + 4 depgraph + 1 CLI wiring test).

### Mass-assignment live re-check (saved driver)
- `labs/probe_massassign.py` (new) makes the 2026-12-03 ad-hoc
  live checks repeatable: 18 probes per surface (17 defaults +
  the `UserId` owner-reassignment probe) as alice on her own
  objects. Re-run 2026-12-04 on the fresh labs: Juice Shop
  `PUT /api/Addresss/:id` 18/18 `not_stored`, crAPI `PUT
  /community/posts/:id` 18/18 `rejected` — still 0 stored live.
- `docs/lab-ownership-findings.md` re-measured on the restored
  recordings: crAPI 111 objects, 27 true conflicts (25 on
  shared-marked IDs), 30 shared, 6 ambiguous; Juice unchanged.

## 2026-12-03 — CLI wiring

The built modules are wired into the `b0la-hunt3r` command:

- `validate-config <file>` — identities check; prints labels and
  auth-material names only, never values; exit 2 on a bad file.
- `analyze <export.json> [...]` — the one-command flow: ownership
  map + access matrix + verdicts over Recorder exports, with every
  `policy_violation` / `inconclusive` verdict printed in full.
- `coverage --spec <spec> <export.json> [...]` — spec operation
  inventory vs the recordings, per identity, with uncovered count.
- The bare-target scope check and no-arg banner are unchanged
  (stale "skeleton / engine not wired" text removed).
- `examples/` ships a sanitised sample export (synthetic shop,
  9 exchanges: 7 as_expected, 1 inconclusive, 1 policy_violation),
  a sample spec and a placeholder identities config, so the flow
  runs on a fresh clone.
- The mass-assignment prober stays library-only: it consumes a
  recorded update exchange, whose body no CLI flag can supply
  honestly (see DESIGN.md, "CLI").
- Tests: 103 passing (12 new CLI tests).

## 2026-12-03 — off-plan extras (extra-research session)

Four modules/changes built outside the week-by-week plan, from the
extra-research session of 2026-12-03
(`~/workspace/research_notes/bola-extra-research-20261203/report.md`).
All follow the project rules: deterministic verdicts only, scope
checked before any traffic, lab targets and provisioned accounts only.

### `massassign.py` — property-level authorisation prober
- Tests the OWASP API3:2023 (BOPLA) write side: injects privileged
  properties (`role`, `is_admin`, `balance`, …) into a legitimate
  update of the identity's *own* object, then re-reads the object;
  verdicts are `stored` / `not_stored` / `rejected` / `inconclusive`.
- Live results, stated plainly: no `stored` verdict anywhere. crAPI's
  community-post route answers PUT with 405 (all probes `rejected`);
  Juice Shop's `PUT /api/Users/:id` is `denyAll` by design in the
  app's own source; against a genuine self-update surface
  (`PUT /api/Addresss/:id`) all 17 default probes and an owner-
  reassignment (`UserId`) probe came back `not_stored`.

### `sessionvalues.py` — session-value extraction & substitution
- Burp Auth Analyzer's core technique, which Autorize lacks:
  session-bound values (CSRF tokens, nonces, one-time form tokens)
  are harvested from an identity's own responses and substituted
  into its replayed requests, so replays stop failing for
  stale-token reasons. Pure and deterministic; one store serves one
  identity — values are never substituted across identities.
- Built ahead of its consumer: the Week 3 replay engine will refresh
  each recorded exchange through the replaying identity's store.

### `coverage.py` — OpenAPI-spec-driven coverage
- Diffs the app's own operation inventory against recorded traffic,
  so endpoint coverage is measured instead of assumed. crAPI exposes
  no spec endpoint, so the lab uses the canonical upstream spec
  (`labs/specs/crapi-openapi-spec.json`).
- `labs/record_coverage.py` expanded the crAPI recordings with it:
  of 44 spec operations, 24 are covered, all 24 by both identities;
  operations that cannot be exercised are listed with their reason.

### `ownership.py` — endpoint-aware conflict semantics
- `conflicts()` now reports only *true* conflicts: the same
  (endpoint family, ID) claimed by two identities. Cross-collection
  ID reuse — the same bare ID under different identities in
  different families — is stored per family, resolves via
  `owner_of_at`, and is reported separately by the new
  `ambiguous_ids()`. The bare-ID API (`owner_of`, `observe`,
  `register`, `objects_owned_by`, `all_objects`) is unchanged.
- Measured on the saved lab recordings (`labs/rebuild_map.py`,
  write-up in `docs/lab-ownership-findings.md`): crAPI's 22 recorded
  "conflicts" become 19 true conflicts + 6 ambiguous bare IDs;
  Juice Shop's 1 becomes 0 true conflicts + 1 ambiguous ID. The 19
  remaining crAPI conflicts are mostly shared public posts and
  nested `*_id` fields inside list responses — documented, not
  hidden.
- Tests: 66 → 70 (4 new ownership tests; 1 existing test updated to
  assert the new conflict semantics).

### `accessmatrix.py` — expected-access matrix with policy verdicts
- Research candidate #5 (the AuthMatrix axis): the expected-access
  matrix AuthMatrix makes the tester write by hand is instead
  *derived* from the OwnershipMap — owner → allowed, non-owner →
  denied, shared/public → allowed for all — with declarative
  `PolicyOverride`s (exact-object or identity-wide "*") for the
  expectations ownership cannot express. Verdicts are
  deterministic and content-based: `policy_violation` requires
  the object's content to actually be in the non-owner's response
  (canary marker, or the ID identified in the body in its family
  context) — a bare 2xx is `inconclusive`, never a violation.
- Validated offline on the saved recordings
  (`labs/validate_access_matrix.py`): crAPI — 158 expectations
  (79 owner / 62 non-owner / 17 shared), 99 verdicts over the 50
  saved exchanges: 93 `as_expected`, 2 `inconclusive`, 4
  `policy_violation`; Juice Shop — 20 expectations, all 10 saved
  exchanges `as_expected`. Each of the 4 crAPI flags was traced
  in the recordings and is a documented map artefact (the
  `video_id` 0 sentinel, public posts/recent identifiers whose
  shared-marking did not fire, the public product catalogue
  under bare ID 4) — no genuine private-object leak is present
  in the saved set. Full account in DESIGN.md.
- Tests: 78 → 91 (13 new access-matrix tests).

## 2026-12-05 — Live verification against real crAPI + Juice Shop

- The native crAPI stack and Juice Shop were started on this VM,
  accounts re-provisioned, and the Go binary drove `login` →
  `validate-config` → `record` → `analyze` live on both targets:
  crAPI login (flat token) and Juice login (nested token +
  cookie) both work; exports contain no auth material. Caveat:
  the tiny 2-URL samples flag raw ownership conflicts that are
  NOT verified findings (shared/public data) — the oracle
  (Week 4) is what turns a signal into a finding. Labs left
  running (loopback only). See DESIGN.md, "Live verification".
