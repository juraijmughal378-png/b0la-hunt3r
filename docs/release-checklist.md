# Release-readiness checklist (local, honest)

State as of 2026-12-10 (local-only wave 11, true closing). This is a
checklist of what stands between the current tree and a
v1.0 release a client could be charged for. Nothing here
is a claim that any unchecked item is done. Signals are
not findings; the proof core below is the product, and it
is not built yet.

## Proof core — missing (the blocker)

- [ ] Canary objects provisioned per identity.
- [ ] Cross-identity replay engine (Week 3 work — stopped
      on the user's word; do not start without it).
- [ ] Deterministic oracle confirming/refuting a signal
      from replay evidence.
- [ ] Replayable evidence packs produced by the engine
      (the offline proof-contract validator exists; no
      engine produces packs yet).
- [ ] Clean-run reproduction (second confirming run).

Until these exist, the tool inventories suspicious shapes
and calibrates them; it does not confirm findings, and no
release note, demo or pitch may say otherwise.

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

- [x] README quickstart, CLI catalogue (58 named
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

## Release gate

v1.0 ships when the proof core, the Autorize benchmark
and the licensing decision are done — in that order of
honesty, whatever the calendar says. The planned date
(31 Jan 2027) does not waive any item above.
