# Release-readiness checklist (local, honest)

State as of 2026-12-23 evening (local-only, not pushed;
recount 17:27 UTC: 8,453 Go test functions, 187 fuzz
targets, 101 benchmarks, CLI 197, 214 internal packages,
181 example JSON — grep counts only, other lanes were
still landing, and **no Go toolchain in this lane, so
no suite-pass claim for the current tree**; the parent
session verifies before any push). Update 2026-12-24:
CLI 198 (`menu`, added 2026-12-23 evening, registered
2026-12-24), Ed25519 pack signing, multi-leg
`replay.sh`, bound GraphQL/BFLA second runs and
optional per-run timestamps landed (items below);
the counts above remain the 2026-12-23 recount, not
re-run in this docs lane. Update 2026-12-25: CLI 199
(`permplan`, planning only, menu [9]), 216 internal
packages, 8,950 Go test functions (counts dated
2026-12-25, per that day's `CHANGELOG.md` entry). Update
2026-12-26: CLI 200 (`perm-coverage`, menu [10]).
Update 2026-12-27: CLI 201 (`perm-diff`, menu [11]),
218 internal packages. Update 2026-12-28: CLI 202
(`perm-trend`, menu [12]), 219 internal packages. Update 2026-12-29: CLI 203
(`telemetry-bola`, menu [13]), 220 internal packages. Update 2026-12-30: CLI 204
(`fp-triage`, menu [14]), 221 internal packages. Update 2026-12-31: CLI 205
(`norm-audit`, menu [15]), 223 internal packages. Update 2027-01-01: CLI 206
(`mutation-audit`, menu [16]), 224 internal packages; final test counts in that day's
`CHANGELOG.md` entry. This is a
checklist of what stands between the current tree and a
v1.0 release a client could be charged for. Nothing here
is a claim that any unchecked item is done. Signals are
not findings; the proof core below is the product, and
live read + write + BFLA proof now exists (below); the
live benchmark against Autorize and the licensing
decision are the remaining v1.0 blockers.

## Proof core — built, live read + write + BFLA proof done

- [x] Canary objects provisioned per identity
      (`plant-canary`, read-back verified, marker 0600).
- [x] Cross-identity replay engine (`replay`, Week 3
      stop lifted by the user 2026-12-14).
- [x] Deterministic oracle confirming/refuting from
      replay evidence (read + write/delete state
      verification, reflection/public/cache controls).
- [x] Replayable evidence packs produced by the engine
      (JSON contract, Markdown, HTML, SARIF, replay
      script; validated against the proof contract).
- [x] Clean-run reproduction (second confirming run
      required before reportable).
- [x] Canary planting + confirmation on live crAPI and
      Juice Shop (2026-12-16,
      `labs/verification/live-proof-2026-12-16.md`):
      read BOLA CONFIRMED on crAPI vehicle location
      (private-value proof, second clean run, controls
      clean, evidence pack written); write BOLA
      CONFIRMED on Juice Shop address PUT (two clean
      runs, cleanup verified). Juice address read and
      DELETE were defended (NOT_CONFIRMED).
- [x] Live delete BOLA confirmation on a third-party
      lab (2026-12-21, `labs/verification/
      live-proof-2026-12-21.md`): Juice Shop feedback
      DELETE CONFIRMED twice via verify-write,
      basket-item DELETE REPORTABLE via markerless
      mode; card DELETE and crAPI video DELETE/PUT
      defended NOT_CONFIRMED. Address DELETE stayed
      defended 2026-12-16/17/20.
- [x] Live BFLA confirmation (2026-12-17,
      `labs/verification/live-proof-2026-12-17.md`):
      Juice Shop seeded admin as baseline, bob's
      `GET /api/Users` CONFIRMED `function_level`
      (unauthenticated 401, reflection clean, second
      clean run, evidence pack written). Write BOLA
      re-confirmed the same day on the fresh lab DB.
- [x] Evidence-pack integrity manifest (2026-12-22):
      every pack written by `replay`/`verify-write`/
      `verify-action` now ends with `manifest.json`, a
      SHA-256 hash-chain over all pack files;
      `verify-pack` (CLI 195) verifies a pack against
      it or seals one with `--write-manifest`
      (`--force` to re-seal). Unsigned, the manifest is
      integrity against the sealed bytes, not
      authenticity against a full directory rewrite and
      re-seal; since 2026-12-24 `verify-pack` can also
      sign it (Ed25519 detached signature over the chain
      hash, `--keygen`/`--sign`/`--signature --pubkey`,
      private key env-only), authentic only under an
      out-of-band public key.
- [x] Proof-contract schema v2 + bound reproduction
      (2026-12-23, `docs/week4-oracle-audit.md`):
      optional `generated_at`, `proof {kind, field,
      value_sha256}` (private-value-only proof now binds
      a pack, hash-only) and `write` (owner pre/post
      state hashes, `cleanup_verified` explicit even
      when false) sections; v2 fields under a v1 label
      rejected, legacy v1 packs still validate (and
      carry none of the v2 bindings — check
      `schema_version`). Real reproduction count
      recorded (understating refused). Read paths use
      `ConfirmTwiceBound` (same object URL + same
      proof-value hash across both runs); write/delete
      keep plain `ConfirmTwice` by design. Since
      2026-12-24 the second run is also bound for
      GraphQL (operation + object IDs) and BFLA (method
      + function URL), and packs may record optional
      per-run `reproduction.run_timestamps`.
- [x] False-CONFIRMED hardening (2026-12-23):
      shared-by-design declarations downgrade
      read/write/markerless proof (bounded shares,
      deny/revoked vetoes; `stateverify` refuses the
      write against a shared/public canary at all);
      systematic-refusal shapes are INCONCLUSIVE, not
      "confirmed enforced"; pack seal/verify hardened
      (anchored directory, artefact allowlist,
      hardlink refusal, bounded listing, no secret
      echo). These recognisers are spelling heuristics
      — an unrecognised sharing/refusal spelling can
      still mislead; controls remain the primary
      defence. Unit/lab-proven only; no new live proof.
- [ ] Live GraphQL confirmation on a third-party lab.
      Engine half closed 2026-12-19, extended
      2026-12-20 evening: `gql-live` (CLI 188) proves 14 read
      paths (document/node/viewer/nodes/alias/batch/
      fragment/literal/connection/search/directive
      variants) plus delete and
      second-identifier update mutations over HTTP in
      vulnerable/defended/partial modes, reviewer-
      hardened against manufactured proof
      (`docs/graphql-live-lab.md`); `gql-paths` planning
      shipped 2026-12-18 (CLI 186). The DVGA real run
      is prepared (operator-attested preflight checklist
      and `--dvga-operator-ack` gate,
      `docs/graphql-confirmation-prep.md`) but **pending
      operator approval** — not run, no third-party
      GraphQL claim until it is; the preflight is
      preparation, not proof. Operator runbook added
      2026-12-23 (`docs/dvga-operator-runbook.md`:
      hard gate, 12-item preflight, anonymous-leg
      labelling examples) — documentation, not a run.

Live claims may cover exactly the confirmed proofs
above (read, write, delete, BFLA), labelled as local-lab
results, plus GraphQL read/write/delete labelled
"controlled local lab (self-built)". The Autorize
benchmark may not be claimed until Autorize itself
has run.

## Benchmark proof — similarity baseline built, live Autorize pending

- [x] Similarity baseline built and calibrated offline
      (2026-12-16, `similarity-bench`, 182nd CLI): the
      Autorize-equivalent status + body-similarity
      baseline (reimplementation — not Autorize, not
      Burp) vs the deterministic oracle over 30
      synthetic + recorded-shape cases (corpus extended
      2026-12-17). Baseline precision 0.353 / recall
      0.600; oracle precision 1.000 / recall 0.800
      (corpus adversarially
      weighted; corpus precision is not field
      precision). Record:
      `labs/verification/similarity-bench-2026-12-16.md`.
- [x] Benchmark preparation (2026-12-18): protocol
      frozen into `docs/autorize-benchmark-protocol.md`;
      `bench-manifest` (CLI 187) validates/seals the
      case manifest (unlabelled/duplicate/one-sided
      refused, seal hash) and scores external labels;
      `autorize-import` (CLI 189) parses Autorize
      verdict exports (incl. CSV dialects), derives
      ground truth from the sealed manifest and verifies
      the seal. Preparation only, no result — parsing a
      verdict format is not running Autorize.
      Extended 2026-12-23: CSV dialects (incl.
      Windows-1252 transcode, Excel `sep=`), pre-
      registered uncertain-bucket sensitivity rows on
      every score, and `--truth-seal`/`--manifest-seal`
      verification before any score prints (mismatch =
      exit 2, no score). Still preparation only.
- [ ] Live crAPI/Juice benchmark against Autorize
      itself (the named comparator) on the same seeded
      cases — **pending Burp**: not run, no Burp in
      this environment. The similarity baseline above
      does not substitute for it.
- [ ] Held-out calibration on traffic the author did not
      construct (lab scorecards and the synthetic set in
      `labs/calibration/synthetic/` are consistency checks,
      not field precision/recall).
- [ ] Published benchmark numbers with reproduction
      commands (roll-up timing in `benchmarks.md` is
      machine-local speed only, not detection quality).

## Licensing — decision pending

- [ ] Licensing decision before v1.0 — pending the
      user: the repository is MIT/public today. Selling
      to security companies, a paid audit service, or keeping MIT are different
      products; the decision is the user's and has not
      been made. Do not relicense, add a commercial tier,
      or promise exclusivity before it is.
- [ ] Dependency licence audit for the Go module tree
      (small tree — `go.mod` has one require,
      `gopkg.in/yaml.v3` — but the audit has not been
      done; do not claim it from the size).
- [ ] Trademark/name check for any commercial offering.

## Install & distribution — partial

- [ ] One-command install (release binaries or
      `go install` path verified on a clean machine).
      A source installer exists (`install.sh`, Kali/
      Debian: builds from the clone, `--yes` for
      scripted installs, `B0LA_INSTALL_DIR` override),
      but it has not been verified on a clean machine
      and there are no release binaries yet, so this
      stays unchecked.
- [ ] Versioned releases with changelog entries per tag
      (today: version is ldflags-stampable since
      2026-12-24 — `evidence.ToolVersion`/`main.version`
      — but unstamped builds still say the pre-release
      `0.1.0`, and there is no release process).
- [ ] Windows/macOS build verification (developed and
      tested on Linux only).
- [ ] Upgrade/rollback story for the signals JSON schema
      (`schema_version: 1` is pinned by golden tests;
      a v2 needs a migration note).

## Demo & docs — partial

- [x] README quickstart, CLI catalogue (201 named
      subcommands — `perm-diff` (CLI 201, coverage-diff
      regression gate) added 2026-12-27; `perm-coverage`
      (CLI 200, coverage accounting) added 2026-12-26; `permplan`
      (CLI 199, planning only) added 2026-12-25; `menu` (CLI 198) added 2026-12-23
      evening, registered 2026-12-24; `round2-plan`
      (CLI 197) added 2026-12-23 —
      mutation round-2 verb/content-type planning,
      redacted; planning only, no round-2 entry
      executed against a live lab), architecture and
      usage docs.
- [x] Runnable 5-minute demo script
      (`docs/demo-script.md`, updated 2026-12-22 with
      the client-deliverables add-on and re-checked the
      same evening, wave 10D: explicit
      `plant-canary --create-method POST`, current
      `client-report` output line, `negtest --workflow`,
      `report-lint` on the bundled sample incl.
      `--sarif`; offline add-on commands run against
      the bundled samples/temp dirs, live segments
      still labelled by their recorded proof dates).
      Re-verified 2026-12-23 (fresh binary, every
      offline demo command dry-run and matched,
      incl. `round2-plan` sample and
      `client-report --taxonomy`); the live core flow
      was NOT re-run that day (lab ports not
      listening), so no live claim was refreshed.
- [x] Client-grade report aggregation (`client-report`,
      183rd CLI): confirmed-only findings from
      evidence packs + optional matrix coverage,
      Markdown/HTML, redaction asserted by tests.
- [x] Client deliverables (2026-12-22,
      `docs/client-deliverables.md`): `taxonomy`
      (CLI 191, operational family + fix per confirmed
      finding; shared-by-design downgraded, never
      forced), `negtest` (CLI 192, generated negative-
      authorization Go tests + curl script + manifest
      for client CI, plus a GitHub Actions workflow
      with `--workflow`; tokens from environment only),
      `report-lint` (CLI 193, pre-delivery quality
      gate: proof elements, count agreement, no
      placeholders or secret-shaped strings; `--sarif`
      export for code scanning),
      `soft200-judge` (CLI 194, soft-200 error bodies
      judged enforced, bypass only on deterministic
      proof), `verify-pack` (CLI 195, above) and
      `profile-diff` (CLI 196, content-type
      normalisation triage over `differ.DiffAs`;
      equality is triage only, never proof).
      Calibration corpora: `differcorpus` (86 pairs
      since 2026-12-23, was 60) and `soft200corpus`
      (80 cases), synthetic/offline — author-labelled
      calibration, not field precision; a 42-pair
      held-out differ set was added 2026-12-24.
      `client-report --taxonomy` wired 2026-12-23
      (opt-in, off by default; unclassifiable findings
      render unclassified with the reason, never
      guessed — on the recorded 2026-12-16 pack it
      honestly classifies 0 of 1).
      Bundled samples:
      `examples/taxonomy-findings-sample.json`,
      `examples/negtest-findings-sample.json`,
      `examples/reportlint-sample.json`,
      `examples/soft200-responses-sample.json`.
      Evening hardening (2026-12-22, no new CLI, still
      196): client-report executive summary +
      accessibility fixes, `internal/safefile`
      symlink/FIFO-safe pack opens and the evidence-
      manifest artefact allowlist, DVGA preflight and
      Autorize-import preparation above — none of it
      upgrades any unproven claim. 2026-12-23
      identities/methodmix adversarial review closed
      same-principal-across-carriers and encoded-secret
      bypasses (12 new tests; no suite-pass claim in
      that lane).
- [x] Bundled examples verified by test (every
      `examples/*.json` parses; every documented example
      command runs).
- [ ] Demo video / recorded walkthrough on a lab target.
- [ ] Docs site (the `docs/` folder is the site today).
- [ ] Client report proven on a real client engagement
      (the template exists and is test-verified; it has
      only ever aggregated lab packs. A report of
      unconfirmed signals must not be sold as a
      findings report — the tool already refuses to
      count them.)

## Safety & scope — built, keep verifying

- [x] Scope allowlist in code; out-of-scope targets
      refused before traffic.
- [x] Owned test identities only; no credential guessing.
- [x] Auth material never stored in exports; secret
      values not printed by signals/reports; fuzz targets
      pin the no-leak invariants. (URLs/bodies are
      recorded verbatim — recordings and packs are
      sensitive files; gaps itemised in `security.md`.)
- [ ] Pre-release safety review of the replay/write
      paths (write exclusion, rate limits, kill switch)
      — the engine exists and ran live 2026-12-16, but
      no dedicated pre-release review has been done.
- [ ] Responsible-disclosure / authorised-use terms for
      any distributed build.

## Commercial — not started

- [ ] Audit-service offer (planned Week 8 Fiverr add-on)
      — only after benchmark proof, per the standing
      order: audit service first, licensing after proof,
      company sale last.
- [ ] Pricing, support terms, and who answers when a
      client run goes wrong.
- [ ] First paying client. None yet; no revenue claim
      may be made.

## Coverage snapshots (historical, 2026-12-10/11)

The three snapshots below are dated records, not the
current tree's coverage; test/package counts move with
every wave and are recounted by the parent session
before any push, so no current count is quoted here.

### Coverage snapshot (2026-12-10, wave 11)

`go test -coverprofile ./...` over all 66 packages:
**92.4% of statements** in total (92.2% at wave 10).
Lowest packages in the full-suite profile: models
86.0%, apicost 86.2%, tenantid 86.3%, bulk 87.3%,
grants 87.4%. Crawl, lowest at wave 10 (85.0%), rose
to 97.0% via genuine logic-path tests (header-capture
plumbing, refresh failure, second-401, parallel 401
retry, RecordAll error map). No package remains under
80%; coverage is a floor check, not proof of
correctness.

### Coverage snapshot (2026-12-11, daily build)

`go test -coverprofile ./...` over all 68 packages:
**93.7% of statements** in total (92.4% at wave 11;
92.5% before the same-day coverage hardening).
Lowest packages in the full-suite profile: webhook
88.3%, sarif 88.4%, existoracle 88.5%, differ 88.9%,
sessionvalues 89.0%. New modules: zombieapi 96.8%,
bizflow 97.2%. Hardened the same day: apicost 86.2% →
97.2%, tenantid 86.3% → 94.1%, models 86.0% → 95.0%,
grants 87.4% → 95.5%, bulk 87.3% → 94.7%, session
87.7% → 90.8%, jwtclaims 87.8% → 96.7%, secondpath
87.8% → 91.0%, coverage 88.1% → 99.0%, graphql
88.4% → 93.6%. Every package ≥ 88%.

### Coverage snapshot (2026-12-11, extra session)

`go test -coverprofile ./...` over all 71 packages:
**99.6% of statements** in total (12136/12190; the
total sits on the 99.55% rounding boundary — the
previous full run read 99.549%, one
scheduler-dependent crawl statement flipping
between runs) (93.7% at the daily
build, 93.8% after the first hardening pass, 96.2%
after the second, 96.6% after the third, 97.1% after
the fourth, 97.4% after the fifth, 97.7% after the
sixth, 98.0% after the seventh, 98.6% after the
eighth, 98.8% after the ninth, 99.0% after the
tenth, 99.2% after the eleventh, 99.3% after the
twelfth, 99.4% after the thirteenth). Lowest
packages in the full-suite profile: crawl 97.0%,
sarif 97.1%, jsonx 97.6%, pageable 98.3%,
massassign 98.4%. New modules:
pageable 98.3%, piileak 99.3%, searchfilter
99.2%. Hardened the same session across 66
packages: webhook 88.3% → 95.3%,
sarif 88.4% → 97.1%, existoracle 88.5% → 100%,
signals 89.8% → 100%, shadow 91.0% → 100%,
signedurl 91.5% → 100%, redirect 92.2% → 100%,
enumeration 92.3% → 100%, corspreflight 92.4% →
100%, ownership 93.3% → 100%, xxe 93.1% → 100%,
depgraph 93.8% → 100%, tenantid 94.1% → 100%,
fieldvis 94.2% → 100%, safetypolicy 94.4% → 100%,
oauth 94.5% → 99.6%, bulk 94.7% → 99.1%,
scope 94.7% → 100%, errorleak 94.9% → 100%,
deserial 94.9% → 100%, models 95.0% → 99.4%,
actionlevel 95.1% → 100%, adminpath 95.3% → 100%,
webhook 95.3% → 98.6%, idanalysis 95.5% → 100%,
grants 95.5% → 99.5%, accessmatrix 95.6% → 99.3%,
calibrate 95.7% → 97.8%, hostinject 95.7% → 100%,
recorder 95.8% → 98.8%, main CLI 95.8% → 97.8%,
sessionvalues 95.8% → 99.0%, upload 96.1% → 100%,
jsonx 96.4% → 97.6%, authasym 96.5% → 100%,
versiondrift 96.6% → 100%, ssrf 96.7% → 100%,
jwtclaims 96.7% → 99.2%, zombieapi 96.8% → 100%,
crawl 97.0% → 97.7%, cachedeception 97.2% → 100%,
sensitivefile 97.2% → 100%, apicost 97.2% →
99.6%, bizflow 97.3% → 100%, chainleak 97.4% →
100%, workflow 97.6% → 98.8%, recovery 97.7% →
98.9%, xloc 97.9% → 99.5%, session 97.9% → 99.0%,
differ 98.1% → 99.1%, main CLI 97.8% → 98.2%,
calibrate 97.8% → 100%, secondpath 98.3% → 100%,
jwtalg 98.3% → 99.4%, loginthrottle 98.5% →
100%, webhook 98.6% → 100%, rebind 98.7% →
100%, workflow 98.8% → 100%, recorder 98.8% →
99.4%, exposure 98.9% → 100%, recovery 98.9% →
100%, main CLI 98.2% → 99.1% (full table in
README). Every package ≥ 97.0%.

## Later 2026-12-24 — hardening and honesty pass

- [x] Matrix `shared_with` declaration: a check naming
      the accessed-as identity as a legitimate sharee
      downgrades to INCONCLUSIVE/`shared_baseline`
      with no traffic sent; unknown labels refuse the
      plan before traffic, and naming only other
      identities changes nothing. The declaration is
      operator attestation — a wrong declaration can
      hide a real finding, so the lint warning and
      row detail state it loudly. `draft-plan` never
      invents it from recorded metadata.
- [x] `verify-action` shared/public downgrade: a
      shared-with-the-low-identity or public proof
      object no longer confirms a function finding
      from response proof; state proof is untouched,
      since sharing an object does not grant the
      privileged function.
- [x] `replay.sh` execution hardening: legs run with
      `--noproxy '*'` and a per-leg timeout, CR/LF in
      auth environment values is refused before any
      leg, transport failures are tallied and exit
      non-zero (HTTP error statuses remain data),
      NUL-bearing legs are comment-only, and
      body-less HEAD legs do not hang.
- [x] Honesty labels across outputs: SARIF
      (evidence/signals/analyze), client-report,
      evidence-index, matrix-report, evidence pack
      reports, generated `negtest` artefacts and
      bench-manifest/`autorize-import` now state on
      their face what was not verified — pack
      authenticity, signature presence vs
      verification, labels-only benchmark scoring
      (seal is a hash, not a signature), and
      timestamps as tool attestation. Rule-
      interpreting surfaces demote hand-edited
      CONFIRMED rows carrying a known non-confirming
      rule instead of counting them as findings.
- [x] Canary alignment check: base64/hex/percent/
      entity spellings of the canary marker are masked
      at every alignment and prefix variant (the
      alignment-2 prefix hole was closed 2026-12-24;
      tests in `internal/canary/
      encoded_echo_20261224_test.go` and
      `mask_fuzz_20261224_test.go`, per
      `docs/security.md`).
- [x] Staticcheck sweep: unused declarations removed
      across the tree with no behaviour change;
      remaining findings are style or intentional
      hostile fixtures, recorded in the lane report
      rather than silently fixed.
- [x] Allocation wins in differ/jsonx, client-report
      and evidence rendering (exact-gate and
      hoisted-renderer changes, behaviour pinned by
      equivalence tests; see `docs/benchmarks.md`).
      Allocation counts are quoted there with method
      caveats; no wall-clock claim is made from
      loaded-machine timings.

## Honest limits (2026-12-24)

- DVGA real run pending operator approval: no
  third-party GraphQL claim until it runs; GraphQL
  proof remains controlled-local-lab only.
- Autorize real run pending Burp: no benchmark claim
  against Autorize until Autorize itself has run; the
  similarity baseline is a reimplementation.
- An unsigned evidence-pack `manifest.json` is
  integrity against the sealed bytes, not authenticity
  against a full directory rewrite and re-seal;
  signing is optional (above) and authentic only
  under an out-of-band public key.
- Taxonomy/severity hints are triage aids, not CVSS
  scores; generated `negtest` suites prove tested
  paths stay enforced, not that untested endpoints
  are safe.
- Exchange hashes in a pack attest, they do not prove
  offline (bodies deliberately absent); `replay.sh` is
  multi-leg since 2026-12-24 (baseline opt-in, both
  runs, unauthenticated control; one auto-leg for
  state-changing findings). Unsigned packs are
  integrity, not authenticity, and unstamped builds
  still report tool version `0.1.0` (stampable via
  ldflags since 2026-12-24); a low-entropy private
  value is dictionary-guessable from its SHA-256.
- Mutation round 2 and the Week 5 FP-killers
  (`docs/week5-fp-audit.md`) are plan/triage-proven,
  not live-executed; profile normalisation cannot
  confirm, and soft200's narrower proof normaliser
  still breaks equality on `duration_ms`-style keys
  (safe direction).
- No first client, no revenue, no production
  deployment; licensing undecided (MIT/public today).

## Release gate

v1.0 ships when the proof core (live read + write done
2026-12-16, live BFLA done 2026-12-17, live
third-party delete done 2026-12-21; GraphQL
read+delete proven in the controlled local lab
2026-12-19, third-party GraphQL/DVGA still open),
the live Autorize benchmark (similarity baseline built;
Autorize itself not run, pending Burp) and the
licensing decision
(pending the user) are done — in that order of honesty,
whatever the calendar says. The planned date
(31 Jan 2027) does not waive any item above.
