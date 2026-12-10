<p align="center"><img src="docs/assets/banner.svg" alt="B0LA-HUNT3R — Proof Before Findings" width="100%"></p>

<h1 align="center">B0LA-HUNT3R — Verification-First BOLA Agent</h1>

<p align="center"><b>Cross-account access testing with deterministic proof.</b><br>
Signals are cheap. Findings need evidence.</p>

<p align="center">
  <a href="LICENSE"><img alt="License MIT" src="https://img.shields.io/badge/license-MIT-red"></a>
  <img alt="Go" src="https://img.shields.io/badge/Go-1.23-00ADD8">
  <img alt="Go tests" src="https://img.shields.io/badge/Go%20tests-593%20passing-brightgreen">
  <img alt="CLI commands" src="https://img.shields.io/badge/CLI%20commands-34-orange">
  <a href="https://doi.org/10.5281/zenodo.24779286"><img alt="DOI" src="https://zenodo.org/badge/DOI/10.5281/zenodo.24779286.svg"></a>
  <a href="https://github.com/juraijmughal378-png/b0la-hunt3r/stargazers"><img alt="GitHub stars" src="https://img.shields.io/github/stars/juraijmughal378-png/b0la-hunt3r?style=flat&color=yellow"></a>
</p>

<p align="center">
  <a href="#quickstart"><b>Quickstart</b></a> ·
  <a href="#what-it-does"><b>What it does</b></a> ·
  <a href="#calibration"><b>Calibration</b></a> ·
  <a href="DESIGN.md"><b>Design</b></a> ·
  <a href="CHANGELOG.md"><b>Changelog</b></a> ·
  <a href="https://juraijmughal378-png.github.io/juraij-cyber-portfolio/"><b>Author portfolio</b></a>
</p>

> **Project status:** Active development, Dec 2026 → Jan 2027. The identity engine, recorder, ownership map, 34-command CLI, signal inventories, calibration layer, offline safety-policy audit and proof contract are built and tested. The canary + cross-identity replay engine, deterministic oracle and replayable evidence packs are the next core milestones — they are **not claimed as finished**.

*"Another access-control scanner? Let us guess — it swaps an ID and calls every 200 a finding."*

B0LA-HUNT3R is built to reject that shortcut. It records an authorised application as 2–3 owned identities, maps which objects belong to whom, inventories access-control risk signals, calibrates those signals against seeded ground truth, and is designed to report a finding only when deterministic code proves one identity received another identity's private data.

**The model proposes. Deterministic code disposes.**

## Demo

```text
$ b0la-hunt3r analyze examples/sample-export.json

B0LA-HUNT3R analysis
  exports: 1 file(s), 9 exchanges
  identities seen: alice, bob

Ownership map
  objects: 8
    alice: 6 objects
    bob: 2 objects

Access matrix
  expectations: 8 (allowed 5, denied 3)

Verdicts
  as_expected: 7
  inconclusive: 1
  policy_violation: 1
```

## Quickstart

Prerequisites: Go 1.23+.

```bash
git clone https://github.com/juraijmughal378-png/b0la-hunt3r.git
cd b0la-hunt3r/go
go build -o b0la-hunt3r ./cmd/b0la-hunt3r
./b0la-hunt3r analyze ../examples/sample-export.json
./b0la-hunt3r signals ../examples/sample-export.json
./b0la-hunt3r calibrate ../labs/calibration/crapi-truth.json ../labs/calibration/crapi-signals.json
./b0la-hunt3r safety-policy ../examples/safetypolicy-sample-export.json
./b0la-hunt3r proof-contract ../examples/proof-contract-example.json
```

Run the test suite:

```bash
go test ./...
go vet ./...
```

The Python implementation remains in the repository as the preserved reference implementation (158 tests).

## What it does

| Layer | Capability |
|---|---|
| **Scope guard** | Machine-checked allowlist; out-of-scope targets are refused before traffic |
| **Identity engine** | Login flows, session refresh, per-identity crawl and recording |
| **Ownership map** | Object → owner attribution with shared/public and conflict handling |
| **Access matrix** | Expected allowed/denied access with deterministic verdicts |
| **Signal inventories** | BOLA, BFLA, workflow, rebinding, second-path, chain-leak, field-visibility and more |
| **Calibration** | Precision, recall and F1 against seeded lab ground truth |
| **Safety policy** | Offline audit of recordings for replay hazards: secrets in URLs, credentials across hosts, scope escapes, unsafe writes |
| **Proof contract** | Versioned evidence-pack schema + validator: identity/canary binding, exchange hashes, oracle verdict, second-run reproduction, redaction attestation |
| **Reporting** | Human output, JSON signals and SARIF 2.1.0 export |
| **Proof core — next** | Canaries, cross-identity replay, deterministic oracle, evidence packs |

## Calibration

Signals are scored against labelled development-lab cases. These numbers measure consistency on the seeded labs, not held-out field performance.

| Lab | Cases | Precision | Recall | F1 |
|---|---:|---:|---:|---:|
| OWASP crAPI | 9 | 0.714 | 1.000 | 0.833 |
| OWASP Juice Shop | 3 | 1.000 | 1.000 | 1.000 |

See [`labs/calibration/`](labs/calibration/) for the truth files, observed signals and labelling rules.

## Architecture

```mermaid
flowchart LR
    A[Owned identities] --> B[Scope guard]
    B --> C[Per-identity recorder]
    C --> D[Ownership map]
    D --> E[Access matrix]
    C --> F[Signal inventories]
    F --> G[Calibration]
    E --> H[Deterministic oracle]
    G --> H
    H --> I[Evidence pack]
```

The oracle and evidence-pack stages are the designed proof core and remain roadmap work until implemented and verified.

## Guardrails

- **Authorised targets only.** Default scope is local labs: OWASP crAPI and OWASP Juice Shop.
- **Owned accounts only.** No credential guessing and no third-party accounts.
- **Secrets stay out of exports.** Auth material, token values and sensitive field values are not printed.
- **Signals are not findings.** A loud signal is a reason to verify, never proof by itself.
- **Non-destructive proof design.** Canary objects belong to the test identities themselves.

## Roadmap

| Milestone | Status |
|---|---|
| Scope, identities, recorder, ownership map | Built |
| Signal inventories + unified roll-up | Built |
| Lab calibration scorecards | Built |
| Canary objects + cross-identity replay | Next core |
| Deterministic oracle + clean-run reproduction | Planned |
| Replayable evidence packs | Planned |
| crAPI benchmark vs Autorize | Planned |
| Client-grade report + v1.0 | Planned |

<details>
<summary><b>Development log — detailed build history</b></summary>

🚧 **In active development** — Dec 2026 → Jan 2027 build. Follow the commits; every day adds working code, not promises.

Progress so far:

- **Week 1** — scope guard, identity loader and DESIGN module contracts; the crAPI and Juice Shop labs run natively with two provisioned test accounts (alice / bob) on each.
- **Week 2, built early** — the **recorder** (per-identity traffic capture; HAR-like export that never contains auth material) and the **ownership map** (object → owner attribution, first-owner-wins, endpoint- and per-field families, shared-object marking, conflicts kept visible for the Oracle).
- **Off-plan extras** (2026-12-03, from an extra-research session) — the **mass-assignment prober** (property-level authorisation, OWASP API3), **session-value extraction & substitution**, **OpenAPI-spec-driven coverage**, and the **expected-access matrix** with deterministic policy verdicts.
- **Off-plan extras, day 2** (2026-12-04) — the **excessive data exposure detector** (API3 read side: undeclared and sensitive-named response fields vs the spec), the **passive JWT claim inventory** (claim names/types per identity, cross-identity comparison; no token values ever printed), and the **spec dependency graph** (producer → consumer edges: which operation creates the identifiers another consumes; 22 edges on the crAPI spec). Lab reset the same morning: both lab databases were lost to a VM restart and re-provisioned (`labs/reprovision.py`).
- **Off-plan extras, round 2** (2026-12-04, second extra-research session) — **representation-tolerant shared marking** (public objects are recognised across differing list/detail representations via core projections — equality only, never subset, so a field-stripped leak response cannot pass as public; crAPI false `policy_violation` verdicts on the saved recordings drop 3 → 2), **HAR import** (real browser/Burp/mitmproxy captures become Recorder exports; the capture's headers and cookies are dropped, never stored), the **identifier-format analysis** (per-family ID profiles: enumerable sequential vs unguessable UUID/token — prioritisation context, never a finding), and the **spec security inventory** (each operation's declared-auth state: secured / public / global / undeclared; crAPI's spec: 35 secured, 9 explicitly public, 0 undeclared).
- **CLI** — the modules are wired into subcommands (below), so the record → map → matrix → verdict flow runs as one command over a Recorder export.
- **Off-plan extras, round 3** (2026-12-06, second extra session) — the **response differ** (`internal/differ`: dynamic-content normalisation — timestamps, JWTs, session tokens and counters masked, identifiers never — plus an exact structural diff; the Week 4 oracle's comparison primitive, with benchmarks) and **SARIF 2.1.0 export** (`analyze --sarif report.sarif`: flagged verdicts in the format CI and GitHub Code Scanning ingest).
- **Tests: 158 Python passing; 593 Go passing.**
- **Chained-disclosure + workflow-context inventories** (2026-12-09, Week 2 day 1) — `chainleak` tracks identifier provenance (an ID disclosed to one identity, later used by another that never received it) and `workflow` inventories state-transition action routes (`POST /orders/{id}/cancel` and kin) with cross-identity verdicts; both feed the `signals` roll-up. On the lab recordings: crAPI 1 chained entry (a public community post — documented artefact), Juice Shop 0, workflow 0 templates on both (honest negative).
- **Object-rebinding inventory** (2026-12-09, extra session) — `rebind` inventories named foreign-key references sent in writes, split by disclosure provenance: cross-identity, unknown, served/refused/inconclusive. It covers the taxonomy family left after chainleak/workflow and feeds `signals`. Lab recordings: 0 entries on both labs (honest negative); verdicts proven on the bundled fixture. See `labs/verification/rebind-2026-12-09.md`.
- **Go port complete** (2026-12-05, user's language decision) — B0LA-HUNT3R is ported from Python to Go module by module under `go/`; every Python module now has a Go counterpart and all thirty-four CLI subcommands are wired with the Python messages and exit codes (**593 Go tests passing**, `go vet` clean, `go test -race` clean). Parity was verified against the saved lab recordings, not just unit tests: the Go ownership map reproduces the Python numbers exactly on crAPI (102 objects / 28 conflicts / 33 shared / 7 ambiguous) and Juice Shop (16 / 0 / 0 / 1), and the Go CLI's `analyze` and `depgraph` output is byte-identical to Python's on the same inputs. The Python implementation remains the working reference until the port is retired by decision. See DESIGN.md, "Go migration".
- **Week 2, first step** (2026-12-05 evening) — **login flows + session management** (`internal/session`, Go-first): the tool logs in each identity itself (crAPI flat `token`, Juice Shop nested `authentication.token` + `token` cookie), refreshes a session once on a 401, and the new `login` subcommand writes the identities file (0600). No tokens or passwords are ever printed.
- **Week 2, second step** (2026-12-05 evening) — **per-identity crawl driver** (`internal/crawl`, Go-first) and the `record` subcommand: log in, visit seed URLs as each identity, write one Recorder export per identity — the recordings `analyze` consumes. Scope refusal aborts before traffic; a failed visit writes nothing.
- **Parallel crawl** (2026-12-06) — `record --workers N` runs up to N requests concurrently per identity (default 1, sequential), reassembling exchanges in seed order; on latent targets 8 × 100 ms requests finish in ~200 ms instead of ~800 ms. On loopback the parallel path is slightly slower (overhead dominates at ~0.08 ms/request) — reported honestly in DESIGN.md.
- **Read-vs-write authorisation asymmetry** (2026-12-06) — new `auth-asym` subcommand: from the spec alone, flags every write whose declared auth is weaker than the GET on the same resource (the CVE-2026-71507 Dolibarr shape; Action-Level BOLA is 41.7% of confirmed HackerOne cases). A flag is a signal, not a finding — only the Week 4 oracle can confirm it. Live on the crAPI spec: 0 asymmetries.
- **Identifier-conflict inventory** (2026-12-07) — new `xloc` subcommand: per recorded exchange, flags the same identifier with different values across path/query/body, duplicate parameters in one location, and array-typed IDs — the HPP sibling for access control (the check may read one value while the data layer acts on another). A flag is a signal, not a finding — only the Week 4 oracle can confirm it. Checked on the bundled sample: 0 conflicts.
- **Existence-oracle analysis** (2026-12-07, extra session) — new `existoracle` subcommand: per endpoint template, flags the status split (same template returns both 403 and 404), the body split (distinct normalised error bodies within one status class), and the cross-class split — the offline half of the existence-oracle check, built on the differ. A flag is a signal, not a finding — the live half needs cross-identity probes (Week 3 traffic). Checked on the saved lab recordings: 0 templates with 403/404 errors on either lab.
- **Standing-grant inventory** (2026-12-07, second extra session) — new `grants` subcommand: inventories follow/subscribe/watch/share/notify grants over recorded exchanges and tracks each grant's lifetime — revoked cleanly, re-validated, or still delivering after revocation (the Frappe Document Follow shape, CVE-2026-66000). A flag is a signal, not a finding — the live half (revoke, then watch the digest/webhook fire) needs Week 3-style traffic. Checked on the saved lab recordings: 0 grants on either lab.
- **Second-path inventory** (2026-12-07, third extra session) — new `secondpath` subcommand: per object family, the routes that reach the same object — nested routes, bulk endpoints, exports, search, webhooks, admin panels — with per-path evidence of any authorisation check (a 401/403/404 ever observed). A flag is a signal, not a finding — only the Week 4 oracle can confirm a second path actually serves another user's object. Attribution is strict on purpose: a short numeric ID joins a family only with positive evidence (long ID, field-name hint, or a route naming the collection), because the crAPI recordings carry a bare `"id": 6` in the dashboard, vehicles and contact-mechanic replies that is NOT order 6. Checked on the saved lab recordings: 11 families on crAPI (50 exchanges), 2 on Juice Shop (10 exchanges), all `second_path_unchecked`; see `labs/verification/secondpath-2026-12-07.md`.
- **Bulk-endpoint inventory** (2026-12-07, third extra session, continued) — new `bulk` subcommand: per bulk operation declared in the spec, its shape (bare array body or `ids` property), its declared auth against the single-item sibling, and whether per-item outcomes are visible at all (207 declared/observed or mixed statuses — otherwise `per_item_auth_unverifiable`). A flag is a signal, not a finding — proving the server checks each item needs cross-identity probes (Week 3 traffic). Neither lab spec declares a bulk operation, so the lab half is an honest zero; the module is proven on the bundled fixtures in `examples/` — see `labs/verification/bulk-2026-12-07.md`.
- **Action-level BOLA inventory** (2026-12-08) — new `actionlevel` subcommand: per object family, which state-changing verbs (PUT/PATCH/DELETE/POST sub-actions, in research priority order) were exercised and whether any write landed cross-identity — Action-Level BOLA is 41.7% of confirmed HackerOne cases (Kaur 2026), and writes are the severe half. Verdicts from `write_cross_identity_succeeded` down to `write_unexercised`. A flag is a signal, not a finding — recordings cannot prove ownership. No cross-identity write exists in either lab recording; see `labs/verification/actionlevel-2026-12-08.md`.
- **Spec↔runtime drift inventory** (2026-12-08, extra) — new `shadow` subcommand: recorded routes the spec does not declare (`shadow_route_open` when serving with no refusal ever) and declared operations no recording exercised (`zombie_operation`). crAPI: 0 shadow, 20 zombie of 44 declared. Juice Shop: the spec declares 1 operation and all recorded traffic is shadow. A flag is a signal, not a finding; see `labs/verification/shadow-2026-12-08.md`.
- **API-version drift inventory** (2026-12-08, extra session) — new `versiondrift` subcommand: per version-stripped family, the variants observed (v1/v2/v2.7/beta/legacy/unversioned) and whether refusal evidence is asymmetric — one variant refusing while another serves is the version-stripping bypass shape. A flag is a signal, not a finding. No multi-variant family exists in either lab recording; see `labs/verification/versiondrift-2026-12-08.md`.
- **Privileged-route (BFLA) inventory** (2026-12-08, second extra block) — new `adminpath` subcommand: recorded routes carrying an admin-ish segment (admin/internal/management/ops/...), with refusal evidence — Broken Function Level Authorization (OWASP API5) is BOLA's vertical sibling. crAPI's `/workshop/api/management/users/all` flags open: served both identities, no refusal ever. A flag is a signal, not a finding — recordings do not carry caller roles; see `labs/verification/adminpath-2026-12-08.md`.
- **Response field-visibility inventory** (2026-12-08, second extra block) — new `fieldvis` subcommand: per template, the JSON fields each identity actually received, flagging sensitive-named fields (password/token/role/...) and per-identity field differences — excessive data exposure (OWASP API3), field names only, never values. crAPI dashboard serves a `role` field; Juice Shop Cards serves `data.cardNum`. A flag is a signal, not a finding; see `labs/verification/fieldvis-2026-12-08.md`.
- **Client-supplied tenant-ID inventory** (2026-12-08, second extra block) — new `tenantid` subcommand: tenant/org/account IDs taken from the query string or request body, flagging identities that sent several distinct values — tenant context should come from the session, not the request. Values are never recorded, only counts. No entry exists in either lab recording. A flag is a signal, not a finding; see `labs/verification/tenantid-2026-12-08.md`.
- **Open-redirect parameter inventory** (2026-12-08, third extra block) — new `redirect` subcommand: redirect-shaped parameters (next/return_to/url/...) with value shapes, external hosts named, 3xx outcomes — including the protocol-relative and backslash validator bypasses. A flag is a signal, not a finding (no Location header in the export); see `labs/verification/redirect-enumeration-2026-12-08.md`.
- **ID-enumeration pattern inventory** (2026-12-08, third extra block) — new `enumeration` subcommand: per identity and family, distinct numeric IDs, consecutive runs and monotonic steps — BOLA's scale sibling. A flag is a signal, not a finding (a crawler walks identically); see `labs/verification/redirect-enumeration-2026-12-08.md`.
- **Verbose-error disclosure inventory** (2026-12-08, fourth extra block) — new `errorleak` subcommand: leak categories in error bodies (stack traces, SQL errors, file paths, internal hosts, debug pages, version banners), category names only, never body text. A flag is a signal, not a finding; see `labs/verification/errorleak-methodmix-2026-12-08.md`.
- **HTTP verb-mix inventory** (2026-12-08, fourth extra block) — new `methodmix` subcommand: unusual methods (HEAD/OPTIONS/TRACE/other) per template and verb asymmetry against refused standard methods. A flag is a signal, not a finding; see `labs/verification/errorleak-methodmix-2026-12-08.md`.
- **Signal calibration** (2026-12-09, multi-AI extra work) — new `calibrate` subcommand: scores observed signals against seeded lab ground truth with overall and per-module TP/FP/FN/TN, precision, recall and F1, verdict mismatches, unlabelled coverage gaps and input SHA-256 hashes. Undefined metrics print `n/a`, conflicting labels are hard errors, and unlabelled signals are excluded rather than silently counted as false positives. Signals are not findings; see `labs/verification/calibrate-2026-12-09.md`. Lab scorecards now live in `labs/calibration/` via `signals --json`: crAPI precision 0.714 / recall 1.000 / F1 0.833 on nine labelled cases (TN 2), Juice Shop 1.000/1.000/1.000 on three cases (TN 1); development-lab consistency only, not held-out performance.
- **GraphQL inventory** (2026-12-10) — new `graphql` subcommand: recorded GraphQL operations per root field, cross-identity object-ID values, introspection and sensitive-field selection; `errors[]` on HTTP 200 counts as refused. Both labs are REST (0 operations, honest negative).
- **Safety-policy audit + proof contract** (2026-12-10, extra session) — new `safety-policy` subcommand audits recordings offline for replay hazards (same credential across hosts by hash, secrets in URLs, redirects leaving scope, scope escapes, destructive/non-idempotent writes; crAPI 13 unsafe-write signals, Juice Shop 0), and `proof-contract` validates evidence packs against the versioned offline contract (identity/canary binding, exchange hashes, oracle verdict, second-run reproduction, safety + redaction attestation). Contract only — no replay or oracle execution.
- **Unified signal roll-up** (2026-12-08, fifth extra block) — new `signals` subcommand: every inventory module's non-quiet verdicts in one triage list, loudest first (`--spec` adds shadow + bulk). crAPI: 13 signals, 2 loud. Juice Shop: 3 signals, 1 loud. Signals are not findings; see `labs/verification/signals-2026-12-08.md`.

</details>

## Command line

```bash
b0la-hunt3r http://127.0.0.1:3000     # scope-check a target (refused if out of scope)
b0la-hunt3r validate-config identities.yaml   # check an identities file (names only, never values)
b0la-hunt3r login --flows flows.yaml --creds creds.yaml --out identities.yaml   # log in all identities, write the identities file
b0la-hunt3r record --flows flows.yaml --creds creds.yaml --out-dir exports --workers 4 http://127.0.0.1:8888/identity/api/v2/user/dashboard   # record seed URLs as each identity
b0la-hunt3r analyze alice.json bob.json       # ownership map + access matrix + verdicts
b0la-hunt3r analyze --sarif report.sarif alice.json bob.json   # …and the flagged verdicts as SARIF 2.1.0 (CI / Code Scanning)
b0la-hunt3r coverage --spec labs/specs/crapi-openapi-spec.json alice.json   # spec coverage
b0la-hunt3r exposure --spec labs/specs/crapi-openapi-spec.json alice.json bob.json   # excessive data exposure
b0la-hunt3r jwt-claims labs/identities.lab.yaml   # passive JWT claim inventory (names only)
b0la-hunt3r depgraph --spec labs/specs/crapi-openapi-spec.json   # producer → consumer edges
b0la-hunt3r import-har alice.har --as alice --out alice.json   # HAR capture → Recorder export
b0la-hunt3r ids alice.json bob.json   # identifier-format profile per endpoint family
b0la-hunt3r spec-security --spec labs/specs/crapi-openapi-spec.json   # declared-auth inventory
b0la-hunt3r auth-asym --spec labs/specs/crapi-openapi-spec.json   # read-vs-write auth asymmetries (signals, not findings)
b0la-hunt3r xloc alice.json bob.json   # identifier conflicts across path/query/body (signals, not findings)
b0la-hunt3r existoracle alice.json bob.json   # existence-oracle analysis per endpoint template (signals, not findings)
b0la-hunt3r grants alice.json bob.json   # standing-grant inventory: follow/subscribe grants and whether they outlive revocation (signals, not findings)
b0la-hunt3r secondpath alice.json bob.json   # second-path inventory: same object family via more than one route (signals, not findings)
b0la-hunt3r bulk --spec spec.json alice.json bob.json   # bulk-endpoint inventory: batch routes, auth vs sibling, per-item visibility (signals, not findings)
b0la-hunt3r actionlevel alice.json bob.json   # action-level BOLA inventory: state-changing verbs per object family, cross-identity writes (signals, not findings)
b0la-hunt3r shadow --spec spec.json alice.json bob.json   # spec↔runtime drift: shadow routes + zombie operations (signals, not findings)
b0la-hunt3r versiondrift alice.json bob.json   # API-version drift: version variants per family, refusal asymmetry (signals, not findings)
b0la-hunt3r adminpath alice.json bob.json   # privileged-route (BFLA) inventory: admin-ish routes, role-check evidence (signals, not findings)
b0la-hunt3r fieldvis alice.json bob.json   # response field visibility: sensitive fields + per-identity field sets (signals, not findings)
b0la-hunt3r tenantid alice.json bob.json   # client-supplied tenant IDs in query/body (signals, not findings)
b0la-hunt3r redirect alice.json bob.json   # open-redirect parameters + external targets (signals, not findings)
b0la-hunt3r enumeration alice.json bob.json   # ID-enumeration walks per identity/family (signals, not findings)
b0la-hunt3r errorleak alice.json bob.json   # verbose-error leak categories in error bodies (signals, not findings)
b0la-hunt3r methodmix alice.json bob.json   # unusual HTTP methods + verb asymmetry (signals, not findings)
b0la-hunt3r chainleak alice.json bob.json   # chained disclosure: IDs disclosed to one identity, used by another (signals, not findings)
b0la-hunt3r workflow alice.json bob.json   # workflow-context transitions, cross-identity served (signals, not findings)
b0la-hunt3r rebind alice.json bob.json   # object rebinding: foreign-key references in writes by provenance (signals, not findings)
b0la-hunt3r graphql alice.json bob.json   # GraphQL access-control inventory: root fields, cross-identity IDs, introspection (signals, not findings)
b0la-hunt3r safety-policy alice.json bob.json   # offline replay-safety audit (signals, not findings)
b0la-hunt3r proof-contract pack.json   # validate an evidence pack against the offline proof contract (no replay)
b0la-hunt3r signals alice.json bob.json   # unified signal roll-up, loudest first (signals, not findings)
b0la-hunt3r signals --json alice.json bob.json   # versioned JSON for calibration
b0la-hunt3r signals --sarif report.sarif alice.json bob.json   # roll-up as SARIF 2.1.0 (CI / Code Scanning)
b0la-hunt3r signals --md report.md alice.json bob.json   # client-readable Markdown triage report
b0la-hunt3r calibrate labs/calibration/crapi-truth.json labs/calibration/crapi-signals.json   # precision / recall / F1
```

Try the bundled sample on a fresh clone:

```bash
b0la-hunt3r analyze examples/sample-export.json
```

The mass-assignment prober is library-only for now: it consumes a *recorded* update exchange (with its original JSON body), which no set of CLI flags can supply honestly — see DESIGN.md.

## Research notes

- [Autorize study](docs/autorize-study.md) — how the incumbent access-control testing tool works, where it is weak, and what this design does differently.
- [Strix study](docs/strix-study.md) — how the general-purpose AI pentesting agent behaves on access control, and what this design does differently.

## Guardrails (built in, not bolted on)

- Targets are checked against a **scope allowlist in code**; out-of-scope targets are refused before any request is sent. Default scope is local lab targets (OWASP crAPI, OWASP Juice Shop).
- Only **owned, provisioned test accounts** are used. No credential guessing, no third-party accounts.
- Proof is **non-destructive**: canary objects belong to the test accounts themselves.
- **Every request the agent makes is logged** and auditable.

## Roadmap

| Phase | What |
|---|---|
| Identity engine | Multi-account sessions, per-identity crawl/record |
| Ownership map | Object → owner mapping from recorded traffic |
| Canary system | Planted markers per identity |
| Replay engine | Cross-identity replay + ID mutation |
| The Oracle | Deterministic confirmation + clean-run reproduction |
| Evidence packs | Replayable proof for every finding |
| Benchmark | Head-to-head vs Autorize and Strix on OWASP crAPI, numbers published |

## Author

**Juraij Sadaqat** — Web Application Penetration Tester | CEH
GitHub: [juraijmughal378-png](https://github.com/juraijmughal378-png)

## Licence

MIT
