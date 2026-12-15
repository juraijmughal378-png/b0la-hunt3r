# Release-readiness checklist (local, honest)

State as of 2026-12-15 (daily build, local-only). This is a
checklist of what stands between the current tree and a
v1.0 release a client could be charged for. Nothing here
is a claim that any unchecked item is done. Signals are
not findings; the proof core below is the product, and it
is built and lab-verified; live-lab benchmark proof is the remaining blocker.

## Proof core — built, live-lab proof pending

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
- [ ] Canary planting + confirmation on live crAPI and
      Juice Shop (labs not running in the build
      environment on 2026-12-15; no live claim made).

The tool confirms findings on a local lab. No release
note, demo or pitch may claim live crAPI/Juice results
until the benchmark below exists.

## Benchmark proof — missing

- [ ] crAPI benchmark against Autorize (the named
      comparator) on the same seeded cases.
- [ ] Held-out calibration on traffic the author did not
      construct (lab scorecards and the synthetic set in
      `labs/calibration/synthetic/` are consistency checks,
      not field precision/recall).
- [ ] Published benchmark numbers with reproduction
      commands (roll-up timing in `benchmarks.md` is
      machine-local speed only, not detection quality).

## Licensing — decision pending

- [ ] Licensing decision before v1.0: the repository is
      MIT/public today. Selling to security companies, a
      paid audit service, or keeping MIT are different
      products; the decision is the user's and has not
      been made. Do not relicense, add a commercial tier,
      or promise exclusivity before it is.
- [ ] Dependency licence audit for the Go module tree.
- [ ] Trademark/name check for any commercial offering.

## Install & distribution — missing

- [ ] One-command install (release binaries or
      `go install` path verified on a clean machine).
- [ ] Versioned releases with changelog entries per tag
      (today: version string `0.1.0`, no release process).
- [ ] Windows/macOS build verification (developed and
      tested on Linux only).
- [ ] Upgrade/rollback story for the signals JSON schema
      (`schema_version: 1` is pinned by golden tests;
      a v2 needs a migration note).

## Demo & docs — partial

- [x] README quickstart, CLI catalogue (170 named
      subcommands), architecture and usage docs.
- [x] Bundled examples verified by test (every
      `examples/*.json` parses; every documented example
      command runs).
- [ ] Demo video / recorded walkthrough on a lab target.
- [ ] Docs site (the `docs/` folder is the site today).
- [ ] Client-grade report template beyond the triage
      Markdown/HTML/SARIF exports (needs the proof core
      first; a report of unconfirmed signals must not be
      sold as a findings report).

## Safety & scope — built, keep verifying

- [x] Scope allowlist in code; out-of-scope targets
      refused before traffic.
- [x] Owned test identities only; no credential guessing.
- [x] Secrets never printed or stored in exports, signals
      or reports; fuzz targets pin the no-leak invariants.
- [ ] Pre-release safety review of the replay path once
      it exists (write exclusion, rate limits, kill
      switch) — cannot be done before the engine.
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

## Coverage snapshot (2026-12-10, wave 11)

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

## Coverage snapshot (2026-12-11, daily build)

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

## Coverage snapshot (2026-12-11, extra session)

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

## Release gate

v1.0 ships when the proof core, the Autorize benchmark
and the licensing decision are done — in that order of
honesty, whatever the calendar says. The planned date
(31 Jan 2027) does not waive any item above.
