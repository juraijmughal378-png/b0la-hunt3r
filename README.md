<p align="center"><img src="docs/assets/banner.svg" alt="B0LA-HUNT3R — Proof Before Findings" width="100%"></p>

<h1 align="center">B0LA-HUNT3R — Verification-First BOLA Agent</h1>

<p align="center"><b>Cross-account access testing with deterministic proof.</b><br>
Signals are cheap. Findings need evidence.</p>

<p align="center">
  <a href="LICENSE"><img alt="License MIT" src="https://img.shields.io/badge/license-MIT-red"></a>
  <img alt="Go" src="https://img.shields.io/badge/Go-1.23-00ADD8">
  <img alt="Go tests" src="https://img.shields.io/badge/Go%20tests-8678-brightgreen">
  <img alt="CLI commands" src="https://img.shields.io/badge/CLI%20commands-198-orange">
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

> **Project status:** Active development, Dec 2026 → Jan 2027. The identity engine, recorder, ownership map, signal inventories, calibration layer, offline safety-policy audit and proof contract are built and tested. The proof core is live: canary planting (`plant-canary`), cross-identity replay (`replay`), write/delete state verification (`verify-write`, `authz-matrix`), vertical function-level verification (`verify-action`, 181st CLI), the offline similarity-baseline benchmark (`similarity-bench`, 182nd), client-grade report aggregation (`client-report`, 183rd), the deterministic oracle and replayable evidence packs. **Live-lab proof landed 2026-12-16** (see [`labs/verification/live-proof-2026-12-16.md`](labs/verification/live-proof-2026-12-16.md)): read BOLA **CONFIRMED** on crAPI (bob replaying alice's vehicle-location request received her coordinates and email; unauthenticated 401; private-value proof, second clean run, controls clean) and write BOLA **CONFIRMED** on Juice Shop (bob's address `PUT` rewrote alice's canary address and transferred ownership; `verify-write` confirmed twice, cleanup verified). **Live BFLA proof landed 2026-12-17** (see [`labs/verification/live-proof-2026-12-17.md`](labs/verification/live-proof-2026-12-17.md)): with Juice Shop's seeded admin as the baseline identity, bob's `GET /api/Users` was **CONFIRMED** `function_level` (admin proof value served to a regular user, unauthenticated 401, reflection clean, second clean run), and the Juice Shop write BOLA was re-confirmed on the fresh lab database. Honest limits: Juice Shop address read and `DELETE` stayed defended (`NOT_CONFIRMED`), crAPI community-post PUT/DELETE as bob were also refused/no-op, live delete confirmation landed 2026-12-21 (below); `similarity-bench` is an offline reimplementation baseline, **not** Autorize/Burp, and the live benchmark against Autorize itself has not been run (`autorize-import`, CLI 189, now parses Autorize verdict exports for that benchmark, but no Autorize run has happened; ground truth can now be derived from the sealed bench manifest and sealed by SHA-256). Delete judging is proven in an 18-mode controlled local lab (`delete-live`, CLI 190, 2026-12-20 evening: vulnerable/soft-delete/tombstone/async CONFIRMED, defended/lying-204 NOT_CONFIRMED, systematic refusals INCONCLUSIVE) — engine evidence, since joined by the third-party live delete below. GraphQL judging is proven in a self-built controlled local lab (`gql-live`, CLI 188, 2026-12-19, extended 2026-12-20 evening to 14 read paths (direct/node/nodes/alias/batch/fragment/literal/connection/search/wildcard/directive variants) plus delete and second-identifier update mutations — 16 judged paths, CONFIRMED when vulnerable, NOT_CONFIRMED when defended, partial-fix shape named per path) — engine evidence only, not a third-party GraphQL proof. Juice write BOLA + BFLA re-confirmed live 2026-12-20, DELETE defended again (see `labs/verification/live-proof-2026-12-20.md`). **Live delete proof landed 2026-12-21** (see [`labs/verification/live-proof-2026-12-21.md`](labs/verification/live-proof-2026-12-21.md)): on Juice Shop, bob's `DELETE` of alice's feedback **CONFIRMED** twice through `verify-write` (owner re-read 404, marker absent; feedback comments are publicly readable, so the finding is cross-user delete of an owned object, not a read leak), basket-item DELETE confirmed twice by owner read-back (markerless surface), card DELETE defended `NOT_CONFIRMED`, and crAPI video DELETE/PUT-rename as bob defended `NOT_CONFIRMED`. QUERY-method reads, custom-action (`/export`, `/share`) drafting, nested parent/child swap checks and a DVGA-shaped GraphQL probe (`gql-live --dvga-url`, fake-server verified, real DVGA not yet run) also landed 2026-12-21. A crAPI community canary post mechanically confirmed, then was analyst-downgraded as shared forum content by design — not a reportable BOLA (see dev log). **Client deliverables landed 2026-12-22** (local-only, not yet pushed): operational BOLA taxonomy (`taxonomy`, CLI 191), negative-authorization CI test generation incl. GitHub Actions workflow (`negtest`, 192), client report quality gate with SARIF export (`report-lint`, 193), soft-200 enforcement judge (`soft200-judge`, 194), evidence-pack integrity manifest + verifier (`verify-pack`, 195; packs now seal `manifest.json`, unsigned — integrity, not authenticity), and content-type profile body diff (`profile-diff`, 196; triage only, never proof). Calibration corpora: soft200 80 cases, differ profiles 86 pairs — engine calibration, not field precision. Real DVGA and real Autorize runs remain outstanding (operator-gated). **Week 4 Oracle day 2 landed 2026-12-24** (local-only): the second clean run is now bound for GraphQL (operation + object IDs in the body, wired into every `gqllab` path) and BFLA (method + function URL, wired into `internal/bfla`), joining REST object-URL binding; `replay.sh` is multi-leg (baseline, both runs, unauthenticated control; one auto-leg for state-changing findings); evidence packs can be Ed25519-signed (`verify-pack --keygen/--sign/--signature --pubkey`, env-only private key, authenticity only under an out-of-band public key) and may record per-run reproduction timestamps. No live third-party target was touched; real DVGA, real Autorize and first client remain open. **Later hardening landed 2026-12-24** (local-only): REST second runs now also bind method + exact request-body hash and same-object write paths use the bound combine; matrix plans accept an operator `shared_with` declaration (accessed-as sharee downgrades to INCONCLUSIVE/`shared_baseline`, no traffic) and shared/public proof objects downgrade `verify-action`; every report surface carries fixed honesty labels (pack authenticity not verified, SARIF `isFinding: false`) and hand-edited CONFIRMED rows beside known non-confirming rules are demoted everywhere; canary masking covers encoded echoes at every base64 alignment; allocation wins across differ/jsonx, client-report, evidence and signals; and a staticcheck sweep removed dead code with no behaviour change. **Evening hardening landed 2026-12-22** (local-only): client-report executive summary + accessibility fixes, Autorize verdict-CSV dialects + sealed-manifest verification, mutation round-2 operators, DVGA preflight attestation (preparation only — real DVGA still not run), `internal/safefile` symlink/FIFO-safe pack opens, evidence-manifest artefact allowlist, and oracle/stateverify/scope/recorder/canary/replay hardening; no new CLI (still 196).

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
  true conflicts: 4 (1 on shared/public objects — not BOLA targets)
    object 42: owner alice kept, also claimed by bob
    object 44: owner alice kept, also claimed by bob
    object 43: owner bob kept, also claimed by alice
  shared-object conflicts (public content, not BOLA targets):
    object 7: owner alice kept, also claimed by bob
  shared objects: 2
  ambiguous bare IDs: 0

Access matrix
  expectations: 8 (allowed 5, denied 3)

Verdicts
  as_expected: 7
  inconclusive: 1
  policy_violation: 1

Flagged verdicts (policy_violation and inconclusive, in full)
  [policy_violation] bob -> object 42 (expected denied)
      GET http://127.0.0.1:3000/api/things/42 -> HTTP 200
      bob does not own this object (alice does) but received its content (HTTP 200)
  [inconclusive] bob -> object 44 (expected denied)
      GET http://127.0.0.1:3000/api/things/44 -> HTTP 200
      HTTP 200 but the object's content was not in the response
```

## 🐲 Live on Kali Linux

<p align="center"><img src="docs/menu-demo.png" width="900" alt="B0LA-HUNT3R Kali menu"></p>
<p align="center"><img src="docs/analysis-demo.png" width="900" alt="B0LA-HUNT3R analysis output"></p>
<p align="center"><img src="docs/verdicts-demo.png" width="900" alt="B0LA-HUNT3R verdicts output"></p>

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
| **Reporting** | Human output, JSON signals, SARIF 2.1.0 export and `client-report` client deliverables (confirmed-only counts; non-confirmed packs are triage, never findings) |
| **Proof core** | Canary planting, cross-identity replay, write/delete state verification, authorization matrix, vertical `verify-action` (BFLA) probe, deterministic oracle, evidence packs; live read (crAPI) + write (Juice Shop) BOLA confirmed 2026-12-16 |
| **Verdict benchmark** | `similarity-bench`: offline Autorize-equivalent similarity baseline (reimplementation, not Autorize/Burp) vs the deterministic oracle on the same cases |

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

The oracle and evidence-pack stages are implemented and verified on a local httptest lab (vulnerable confirms twice, defended does not confirm) **and** on the live labs on 2026-12-16: crAPI read BOLA and Juice Shop write BOLA both CONFIRMED with a second clean run and controls clean, while defended Juice Shop read/`DELETE` stayed `NOT_CONFIRMED` ([`labs/verification/live-proof-2026-12-16.md`](labs/verification/live-proof-2026-12-16.md)). Live BFLA proof followed on 2026-12-17 and live delete confirmation on 2026-12-21 (see the project-status note above). Still open: a third-party GraphQL/DVGA proof and a live run against Autorize itself — `similarity-bench` is the offline baseline comparison, not that run.

Full command grouping and data flow: [`docs/architecture.md`](docs/architecture.md). All documentation: [`docs/index.md`](docs/index.md).

## Guardrails

- **Authorised targets only.** Default scope is loopback
  only (`localhost`, `127.0.0.1`, `::1` — the local crAPI /
  Juice Shop labs); any other host must be allowlisted
  explicitly by an operator holding authorisation. Scope
  authorises a host, not an endpoint.
- **Owned accounts only.** No credential guessing and no third-party accounts.
- **Auth material stays out of exports.** Recordings never
  store auth headers/cookies (header capture is opt-in and
  allowlist-only), and markers/proof values are printed as
  hashes — but URLs and bodies are recorded verbatim, so a
  secret in a query string or body *is* in the recording.
  Treat recordings, packs and reports as sensitive files;
  the known gaps are itemised in
  [`docs/security.md`](docs/security.md).
- **Signals are not findings.** A loud signal is a reason to verify, never proof by itself.
- **Writes are opt-in and, where the design allows,
  canary-bound.** State-changing proof needs
  `--allow-writes`; `verify-write` writes only against an
  object the owner's pre-state proves is a canary (or, in
  markerless-delete mode, a token-bound owned object).
  `replay --allow-writes` and `verify-action` targets are
  *not* canary-bound — see `docs/security.md` before
  opting in. A state-changing GET passes the method gate:
  method name is not a safety property.
- **Proof is replayable.** Confirmed findings ship an
  evidence pack (hash-only proof, comparison matrix,
  multi-leg `replay.sh` with credential placeholders,
  integrity manifest — unsigned by default, optionally
  Ed25519-signed under an out-of-band public key) a
  reviewer can re-run and verify.

## Roadmap

| Milestone | Status |
|---|---|
| Scope, identities, recorder, ownership map | Built |
| Signal inventories + unified roll-up | Built |
| Lab calibration scorecards | Built |
| Canary objects + cross-identity replay | Built |
| Deterministic oracle + clean-run reproduction | Built |
| Replayable evidence packs | Built |
| Live-lab proof — crAPI read + Juice Shop write BOLA | Confirmed 2026-12-16 |
| Vertical (BFLA) probe `verify-action` | Built; live proof confirmed 2026-12-17 |
| Live delete proof (Juice Shop feedback + basket-item) | Confirmed 2026-12-21 |
| Client deliverables (`taxonomy`/`negtest`/`report-lint`/`soft200-judge`/`verify-pack`/`profile-diff`, CLI 191–196) | Built 2026-12-22 (local-only) |
| Bound second runs (REST/GraphQL/BFLA), multi-leg `replay.sh`, Ed25519 pack signing, `menu` (CLI 198) | Built 2026-12-23/24 (local-only) |
| Similarity-baseline verdict benchmark (offline) | Built |
| crAPI benchmark vs Autorize itself (live) | Planned |
| Client-grade report (`client-report`) | Built |
| v1.0 | Planned |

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
- **Tests: 158 Python test functions (reference suite); 8,678 Go test functions, 192 fuzz targets, 112 benchmarks, CLI 198 (`menu`, added 2026-12-23 evening, registered 2026-12-24), 215 internal packages — recount 2026-12-24, grep-verifiable (`grep -rn "^func Test" go --include="*_test.go" | wc -l`, likewise Fuzz/Benchmark). Full suite `go test ./... -count=1` result recorded in CHANGELOG 2026-12-24 entry.**
- **Chained-disclosure + workflow-context inventories** (2026-12-09, Week 2 day 1) — `chainleak` tracks identifier provenance (an ID disclosed to one identity, later used by another that never received it) and `workflow` inventories state-transition action routes (`POST /orders/{id}/cancel` and kin) with cross-identity verdicts; both feed the `signals` roll-up. On the lab recordings: crAPI 1 chained entry (a public community post — documented artefact), Juice Shop 0, workflow 0 templates on both (honest negative).
- **Object-rebinding inventory** (2026-12-09, extra session) — `rebind` inventories named foreign-key references sent in writes, split by disclosure provenance: cross-identity, unknown, served/refused/inconclusive. It covers the taxonomy family left after chainleak/workflow and feeds `signals`. Lab recordings: 0 entries on both labs (honest negative); verdicts proven on the bundled fixture. See `labs/verification/rebind-2026-12-09.md`.
- **Go port complete** (2026-12-05, user's language decision) — B0LA-HUNT3R is ported from Python to Go module by module under `go/`; every Python module now has a Go counterpart and all CLI subcommands (61 named in the dispatch table) are wired with the Python messages and exit codes (**1618 Go tests passing**, `go vet` clean, `go test -race` clean). Parity was verified against the saved lab recordings, not just unit tests: the Go ownership map reproduces the Python numbers exactly on crAPI (102 objects / 28 conflicts / 33 shared / 7 ambiguous) and Juice Shop (16 / 0 / 0 / 1), and the Go CLI's `analyze` and `depgraph` output is byte-identical to Python's on the same inputs. The Python implementation remains the working reference until the port is retired by decision. See DESIGN.md, "Go migration".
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
- **API4 + webhook-trust + presigned-URL inventories** (2026-12-10, evening local-only wave 2) — new `api-cost` (50th CLI, `internal/apicost`: large pagination, unpaginated lists, expensive GraphQL depth/aliases, large and repeated-expensive answers, all with fixed deterministic thresholds), `webhook` (51st CLI, `internal/webhook`: callback destination category, unsigned-looking receivers — signature headers are not recorded and never claimed absent — and cross-identity registration) and `signed-url` (52nd in the historical ordinal chain, `internal/signedurl`: presigned-URL lifetime proven from the recording itself, no wall-clock guessing; its own module because lifetime is neither a resource-cost shape nor a client-sent secret). All three joined `signals` + remediation, with fixtures, fuzz targets (60s each, value-leak invariants) and benchmarks. Lab recordings: 0 shapes on crAPI (50 exchanges) and Juice Shop (10) for all three — honest negative, fixture-verified. Coverage hardening: bulk 84.2% → 86.0%, recovery 84.9% → 91.9%, redirect 85.2% → 92.2%.
- **Benchmark harness + report golden tests** (2026-12-10, evening local-only wave 1) — new `bench` subcommand (49th CLI, `internal/bench`) times the unified signals roll-up offline over recordings (N iterations; total / per-iteration / per-exchange ms; counts deterministic, timing local to the run), and golden-file tests pin the signals JSON (`schema_version: 1`), Markdown, HTML and SARIF outputs over a small fixed fixture.

- **Calibration refresh + cmd coverage + docs + long fuzz + bench verification** (2026-12-10, evening local-only wave 3) — crAPI calibration snapshot regenerated (ssrf module adds 2 loud unlabelled signals, excluded from the matrix; labelled scores unchanged at precision 0.714 / recall 1.000 / F1 0.833, Juice Shop snapshot byte-identical), dispatch/error-path tests raise `cmd` coverage 81.6% → 95.8%, new `docs/architecture.md` (Mermaid data flow, command groups), `docs/index.md` and `docs/benchmarks.md` (crAPI roll-up ≈0.49–0.51 ms/exchange, machine-local), a new GraphQL fuzz target, and 120s fuzz runs for apicost/webhook/signedurl/graphql/safetypolicy all passing. **952 Go tests passing.**
- **Command-count audit + synthetic calibration + profile + example verification + release checklist** (2026-12-10, evening local-only wave 4) — dispatch/usage/catalogue/header parity pinned by test at **53 named subcommands** (`signals` is the command outside the historical ordinal chain that calls signed-url 52nd; badge and stale counts fixed, 12 missing header/README command lines added); new synthetic calibration set in `labs/calibration/synthetic/` (labels written from construction intent before running the roll-up: TP 7, FP 0, FN 0, TN 5, 1 unlabelled — synthetic consistency, not field performance); CPU profile of the crAPI roll-up found the jwtalg candidate-regex scan the top module hotspot, skipped exactly for sources that cannot match (crAPI bench ≈0.41 → ≈0.37 ms/exchange interleaved, machine-local); every `examples/*.json` parses and every documented example command runs, pinned by test; `docs/release-checklist.md` states the proof-core/benchmark/licensing gaps without claims. **953 Go tests passing.**

- **Opt-in header capture + header-policy + tutorial + security model** (2026-12-10, evening local-only wave 5) — recordings can now opt into header capture (`record --headers` / `import-har --headers`): header names + presence for every header, values only for a conservative allowlist of policy headers (cache-control, CORS, content-type, …); Authorization/Cookie/Set-Cookie and any unclassified header are presence-only, sanitisation re-runs at capture/export/load/HAR-import, and old recordings parse unchanged. New `header-policy` subcommand (54 named subcommands in total; `internal/headerpolicy`, its own module because target header posture is not safetypolicy's replay-safety question) judges cache privacy (`private_response_public_cache`, `private_response_shared_cacheable`) and credentialed CORS (wildcard/null/external origin) only from recorded values — absent headers are counted unjudgeable, never claimed. Joined `signals` + remediation with a fixture. New `docs/tutorial.md` (offline walkthrough with verified outputs) and `docs/security.md` (tool threat model; one direct dependency, yaml.v3). Full verification: `go test -race ./...` and `go test -shuffle=on -count=2 ./...` clean, no flakes. **967 Go tests passing.**

- **Hardening posture + cookie flags + credential-presence forwarding** (2026-12-10, evening local-only wave 6) — `headerpolicy` extended (same module: target posture, not replay safety) with absent/weak verdicts judged only when response-header capture was on: HSTS missing/weak on https, X-Content-Type-Options, frame protection (a recorded CSP suppresses the verdict — its frame-ancestors cannot be verified from presence-only capture, counted as frame CSP-only), Referrer-Policy, Permissions-Policy. Set-Cookie capture now stores attribute flags only (Secure/HttpOnly/SameSite category/Path presence plus a `session_like` boolean computed from the cookie name at capture, name and value discarded; sanitiser coerces planted SameSite text to the `invalid` category), feeding session-cookie verdicts. `safetypolicy` gains `credential_header_cross_host`: Authorization/Cookie presence for one identity appearing on a different host than first seen (presence cannot prove the same value travelled; unjudgeable without capture, counted). All joined `signals` + remediation; fixture extended (5 signals). Fuzz 120s each: headerpolicy 1,399,444 execs, header sanitiser 706,069 execs, both PASS, plus a deterministic random-header property test. **995 Go tests passing**, 54 CLI commands (unchanged).
- **API-key leakage + deserialization split + report accessibility + E2E/stress** (2026-12-10, evening local-only wave 7) — new `api-key-leak` (55th CLI, `internal/apikeyleak`: provider prefix shapes + labelled secret fields in URLs, bodies and error responses, ownership resolved by value hash — cross-identity served and public-endpoint exposure loud, own-key echo quiet; values never printed) and unsafe deserialization split out of `xxe` into `deserial` (56th CLI, Java/PHP/.NET/YAML/pickle markers unchanged, own verdict family/remediation). HTML report gains semantic landmarks, skip link, contrast-safe palette and print CSS (golden diff reviewed: structure only). End-to-end CLI test drives the synthetic calibration export through signals JSON/Markdown/HTML/SARIF, calibrate, bench, header-policy and proof-contract; 10,000-exchange stress test runs the roll-up in ≈1.4–1.7 s under a 30 s anti-quadratic bound. Fuzz: apikeyleak 120s (1,061,210 execs), deserial 60s (171,877 execs), both PASS. Lab recordings: 0 shapes for all three commands on crAPI/Juice Shop — honest negative. **1020 Go tests passing**, 56 CLI commands.
- **Timing design + self-review fixes + manifest audit** (2026-12-10, evening local-only wave 8) — timing side-channel inventory deliberately **not built**: the exchange model, recorder export and HAR import carry no timing fields, so `docs/timing-side-channel.md` records the design (operator-declared cohorts, minimum samples, median ratio + absolute-difference and IQR-overlap rules, opt-in duration-only capture) with a synthetic schema proposal instead of fabricating a module. Self-review of today's modules fixed six genuine issues with regression tests: headerpolicy raw-URL leak on parse error, apikeyleak key-in-path-segment printing, signedurl map-order nondeterminism (longest proven lifetime now wins; epoch-before-issue unjudgeable; dedupe by hash), webhook signature-field nondeterminism, apicost huge-float page-size wrap, deserial quadratic raw-pickle scan. Pending-push manifest audited by script: every file exists, no duplicates, no gitignored/recording/secret paths. **1027 Go tests passing**, 56 CLI commands (unchanged), full `go test -race ./...` clean.
- **Endpoint-template redaction** (2026-12-10, evening local-only wave 9) — the wave-8 residual closed: one shared folding rule in `internal/models` (`FoldPathSegment`/`IsTokenPathSegment`/`RedactPath`/`RedactURL`) now runs in every endpoint-template renderer codebase-wide, so a non-key-shaped token riding in a path segment (JWT-shaped, hex ≥32, base64url ≥24 with mixed classes, percent-encoded, `name=value`, email-shaped) renders as `{redacted}` instead of verbatim, while slugs, filenames and ID shapes keep their existing rendering (`{id}` unchanged; recovery keeps `{token}`, jwtalg keeps `{jwt}`). The planted-token regression test found and fixed two more verbatim-URL surfaces (xloc conflict URL, SARIF artifact URI/logical location, plus the `analyze` flagged-verdict print and raw-URL-on-parse-error returns in existoracle/chainleak/workflow). Calibration snapshots and report goldens unchanged — no regeneration needed. Fuzz 120s each: models template folding 2,902,990 execs, signals collect with planted token 154,400 execs, both PASS, no corpus retained. **1046 Go tests passing**, 56 CLI commands (unchanged).
- **Closing fuzz + coverage + docs audit** (2026-12-10, evening local-only wave 10) — new fuzz targets for the least-fuzzed parsers: `bench` argument parsing and `calibrate` truth/signals parsing+scoring (planted-secret error-echo invariants; bench and calibrate errors no longer echo operator flag/label text), proof-contract validator fuzz strengthened with sorted/deterministic-problem invariants, each run 120s. Coverage final: 92.2% of statements over 66 packages, lowest crawl 85.0% — models raised 76.0% → 86.0% with header presence/value lookup tests, no package under 80%. Docs audit: dev-log waves 1–10, CHANGELOG, CLI catalogue parity with dispatch/usage (56 named subcommands) and relative links all verified. **1056 Go tests passing**, 56 CLI commands (unchanged).
- **True-closing fuzz + crawl coverage** (2026-12-10, evening local-only wave 11, true closing) — new fuzz targets for three previously unfuzzed pure packages, each run 120s: `jwtclaims` (517,784 execs; planted claim values never reach the inventory/comparison, names+types only), `sarif` (89,396 execs; planted token segment/query never reaches the marshalled log, deterministic valid JSON), `bulk` (908,817 execs; arbitrary spec/bodies, closed verdict sets, canary never in Detail, spec unmutated) — all PASS, no corpus retained. Crawl, the lowest-coverage package, gained genuine logic-path tests (header-capture plumbing on/off with planted-secret check, second-401 recorded as-is, refresh-failure aborts sequential + parallel, parallel 401 refresh/retry in seed order, unknown-label/empty/workers>seeds, RecordAll partial map on error): crawl 85.0% → 97.0%, total coverage 92.2% → 92.4% over 66 packages, lowest now models 86.0%. **1078 Go tests passing**, 56 CLI commands (unchanged).
- **Unbounded pagination, excessive data exposure, expensive search** (2026-12-11, extra session, local-only) — three research-steered inventory modules built to complete the day's 3-hour floor (daily build did 66 min): `pageable` (59th CLI, `internal/pageable`: API4 — pages of 1000+ records served, offsets of 10000+ / page 100+, unpaged lists of 10+ items, unpaged bodies of 100 KB+; only served 2xx count, a refused large page is evidence the cap works), `pii-leak` (60th CLI, `internal/piileak`: API3 — secret-named fields loud, personal-data fields quiet inventory, PII-shaped values under generic field names with Luhn-checked card numbers loud; values never recorded, field names and shapes only), `search-filter` (61st CLI, `internal/searchfilter`: API4 search side — deep filter nesting 3+ or 5+ filter keys loud, sort parameters quiet inventory, lone wildcard/empty search term loud). Lab verification (read-only, saved recordings): `pageable` 1 signal on crAPI (18-item unpaged recent-posts list) and 0 on Juice Shop; `pii-leak` 19 quiet signals on crAPI (email fields on 11 endpoints, phone shapes on 5; the management users list returns every user's email and phone to both identities — corroborating its existing `privileged_route_open` signal) and 3 quiet on Juice Shop; `search-filter` 0 on both labs (no search-shaped endpoint in the recordings). Roll-up on crAPI grew 34 → 54 signals, loud unchanged at 7; synthetic calibration snapshot unchanged (TP 7, FP 0, FN 0, TN 5, P/R/F1 1.000). Coverage hardening the same session: new modules 90.2% / 93.0% / 94.6%, webhook 88.3% → 95.3% (destination classifier, JSON parameter collector, rank/refused/path helpers); the hardening caught one real gap (phone regex missed a leading parenthesis) and two test-expectation errors. Fuzz 120s each on all three new modules, all PASS; two small corpus entries retained (piileak 1, searchfilter 1), pageable none. Scale check on a synthetic 10,000-exchange export: `pageable` 0.19s, `pii-leak` 0.16s, `search-filter` 0.10s, full `signals` roll-up 1.59s (~0.16 ms per exchange). **1618 Go tests passing**, 61 CLI commands, coverage 99.6% over 71 packages (full-suite profile; lowest crawl 97.0%, every package ≥ 97.0%). Coverage hardening continued the same session across 65 packages in total: sarif 88.4% → 97.1%, existoracle 88.5% → 100%, differ 88.9% → 93.5%, sessionvalues 89.0% → 95.8%, calibrate 89.1% → 95.7%, jsonx 89.3% → 96.4%, recorder 89.7% → 95.8%, chainleak 89.7% → 92.3%, headerpolicy 89.8% → 99.5%, signals 89.8% → 100%, identities 90.0% → 98.9%, pageable 90.2% → 98.3%, workflow 90.2% → 97.6%, jwtalg 90.2% → 93.1%, session 90.8% → 97.9%, recovery 90.8% → 97.7%, exposure 90.9% → 98.9%, apikeyleak 91.0% → 98.9%, secondpath 91.0% → 98.3%, rebind 91.0% → 98.7%, shadow 91.0% → 100%, signedurl 91.5% → 100%, protopollution 91.6% → 99.4%, ssrf 91.9% → 96.7%, redirect 92.2% → 100%, chainleak 92.3% → 97.4%, enumeration 92.3% → 100%, corspreflight 92.4% → 100%, massassign 92.9% → 98.4%, piileak 93.0% → 99.3%, searchfilter 94.6% → 99.2%, jwtalg 93.1% → 98.3%, xxe 93.1% → 100%, ownership 93.3% → 100%, differ 93.5% → 98.1%, graphql 93.6% → 99.6%, methodmix 93.8% → 100%, depgraph 93.8% → 100%, tenantid 94.1% → 100%, fieldvis 94.2% → 100%, xloc 94.3% → 97.9%, specsecurity 94.3% → 99.0%, safetypolicy 94.4% → 100%, oauth 94.5% → 99.6%, bulk 94.7% → 99.1%, scope 94.7% → 100%, errorleak 94.9% → 100%, deserial 94.9% → 100%, models 95.0% → 99.4%, actionlevel 95.1% → 100%, adminpath 95.3% → 100%, webhook 95.3% → 98.6%, idanalysis 95.5% → 100%, grants 95.5% → 99.5%, accessmatrix 95.6% → 99.3%, calibrate 95.7% → 97.8%, hostinject 95.7% → 100%, recorder 95.8% → 98.8%, main CLI 95.8% → 97.8%, sessionvalues 95.8% → 99.0%, upload 96.1% → 100%, jsonx 96.4% → 97.6%, authasym 96.5% → 100%, versiondrift 96.6% → 100%, ssrf 96.7% → 100%, jwtclaims 96.7% → 99.2%, zombieapi 96.8% → 100%, crawl 97.0% → 97.7%, cachedeception 97.2% → 100%, sensitivefile 97.2% → 100%, apicost 97.2% → 99.6%, bizflow 97.3% → 100%, chainleak 97.4% → 100%, workflow 97.6% → 98.8%, recovery 97.7% → 98.9%, xloc 97.9% → 99.5%, session 97.9% → 99.0%, differ 98.1% → 99.1%, main CLI 97.8% → 98.2%, calibrate 97.8% → 100%, secondpath 98.3% → 100%, jwtalg 98.3% → 99.4%, loginthrottle 98.5% → 100%, webhook 98.6% → 100%, rebind 98.7% → 100%, workflow 98.8% → 100%, recorder 98.8% → 99.4%, exposure 98.9% → 100%, recovery 98.9% → 100%, main CLI 98.2% → 99.1%. The hardening pinned sort tiebreaks, Detail sentences for every verdict, unparseable-URL guards, token/placeholder shapes and config-loader rejections; it caught six more test-side errors in the final hardening rounds (an SSRF label expectation — underscores are allowed by the label rule; "email" is not a sensitive-name token; jwt-claims needs at least 2 identities; calibrate truth cases use `expected_verdict` with `expected` "signal"/"quiet"; cmdSignals' --calibration only runs with --html; recovery's JWT test hit the `isLongToken` case first) and no code bug. Local only — not yet pushed.
- **Zombie APIs + sensitive business flows** (2026-12-11, daily build, local-only) — two research-steered inventory modules closing the last uncovered OWASP API Top 10 classes: `zombie-api` (57th CLI, `internal/zombieapi`: API9 — Deprecation/Sunset header presence or `"deprecated": true` body marker, old version still serving successes beside a newer one, same family on a non-production host; distinct from `versiondrift` auth asymmetry and spec-based `shadow`) and `business-flow` (58th CLI, `internal/bizflow`: API6 — client-supplied price keys on mutating requests only, negative/zero quantities, repeated one-time flows with identical-vs-varied body-hash note, skipped multi-step workflow steps proven against another identity's trace). Multi-AI panel review (Gemini answered; OpenRouter key expired 401; Claude/OpenAI/DeepSeek still credit-blocked): two findings applied the same day — mutating-method-only pricing and the retry-shape note. Lab verification (read-only, saved recordings): `zombie-api` 0 families on both labs; `business-flow` 5 signals on crAPI (2 loud client-priced coupon endpoints, one honestly ambiguous coupon-*creation* case) and 0 on Juice Shop. The same verification caught a real bug — `signals --json` had deduped on the printed fields alone and silently dropped 7 of 11 secondpath signals; fixed with Detail in the dedupe key and a regression test pinning text == JSON (34 signals / 7 loud on crAPI). Synthetic calibration snapshot gained one quiet bizflow signal; score unchanged (TP 7, FP 0, FN 0, TN 5, 2 unlabelled). Fuzz 120s each, both PASS, no corpus retained; coverage 96.8% / 97.2% for the new modules, total 93.7% over 68 packages, lowest webhook 88.3%. Panel follow-up the same day: `bizflow_distributed_use` (5+ distinct identities, none repeating — the botnet shape the panel named), a `LowTraffic` canary note on zombie families seen once in a recording of 50+ exchanges, and coverage hardening on the lowest packages (apicost 86.2% → 97.2%, tenantid 86.3% → 94.1%, models 86.0% → 95.0%, grants 87.4% → 95.5%, bulk 87.3% → 94.7%, session 87.7% → 90.8%, jwtclaims 87.8% → 96.7%, secondpath 87.8% → 91.0%, coverage 88.1% → 99.0%, graphql 88.4% → 93.6%). Scale check on a synthetic 10,000-exchange export: `zombie-api` 0.13s, `business-flow` 0.10s, full `signals` roll-up 1.03s. **1178 Go tests passing**, 58 CLI commands.
- **Eighteen inventories in one day** (2026-12-12, daily build + extra session, local-only) — research-steered offline inventories, all feeding the `signals` roll-up with per-signal remediation: `race-guard` (62nd: one-time/balance endpoints succeeding twice, unguarded race surface), `amplify` (63rd: GraphQL batching/aliasing and REST array packs packing many operations into one HTTP request), `path-norm` (64th: non-canonical path spellings served where the canonical was refused), `csrf-guard` (65th: cookie-auth state changes with no CSRF defence visible), `cache-poison` (66th: unkeyed headers on shared-cacheable responses, foreign-host reflection), `hpp` (67th: duplicated parameters, security parameters with differing values loud), `grpc-guard` (68th: server reflection, sensitive methods, plaintext), `soap-guard` (69th: WSDL served, sensitive operations without WS-Security), `rate-limit` (70th: sensitive endpoints with many served hits and zero throttle evidence), then the extra session's `session-fix` (71st: pre-auth session cookie surviving login, session IDs in URLs, logout clearing nothing), `inject-mark` (72nd: injection-shaped input answered with engine error signatures, soft errors in 2xx, NoSQL operators accepted), `method-override` (73rd: mutating verbs tunnelled through `_method`/override headers), `param-type` (74th: operator objects via bracket syntax, parameters served in multiple type families) `sri` (75th: cross-origin scripts without integrity hashes, mixed content), `login-form` (76th: password forms over http / via GET, action downgrade), `frame-guard` (77th: cross-origin iframes without sandbox, escape combo, http framing), `referrer-leak` (78th: sensitive URL parameters + cross-origin subresources) and `cookie-prefix` (79th: __Host-/__Secure- contract violations, wrong-case prefixes, prefix over plaintext http — recorder now stores prefix category + Domain/Path-root flags, name/value still discarded). Lab verification on the saved recordings: crAPI roll-up 54 → 56 signals (2 quiet raceguard coupon-surface entries), loud unchanged at 7; Juice Shop unchanged (6, loud 1); the other seventeen observe nothing there — honest negatives, fixture-verified. Synthetic calibration set extended to the new modules: TP 15 / FP 0 / FN 0 / TN 11, precision/recall/F1 1.000. Panel review (Gemini, 4 rounds; other connected AIs credit-blocked/expired) applied guards including: logout-no-clear loud only on cookie-session hosts, legacy override headers, additive scalar+array excluded from loud multi-type, wrong-case prefixes and insecure-transport cookie prefixes loud. Fuzz 120s each on all eighteen new modules, all PASS. **2123 Go tests passing**, 79 CLI commands, coverage 99.5% over 89 packages. Local only — not yet pushed.
- **Thirteen inventories + CSP-shape recording** (2026-12-13, daily build, local-only) — research-steered offline inventories, all feeding the `signals` roll-up with per-signal remediation: `smuggle-guard` (80th: Content-Length + Transfer-Encoding both served, obfuscated TE names, response framing), `csp-guard` (81st: missing/report-only CSP, unsafe-inline without nonce, unsafe-eval, wildcard/data: script sources — the recorder now stores a boolean CSP directive shape computed at capture, policy text and nonces still discarded), `isolation-guard` (82nd: COOP/COEP/CORP shapes, Permissions-Policy wildcard grants), `captcha-guard` (83rd: sensitive flows with no anti-automation marker, replayed captcha tokens), `jsonp-guard` (84th: callback answered as JavaScript/reflected/on sensitive paths), `dom-sink` (85th: DOM source+sink co-occurrence, eval family, javascript: URIs), `postmessage-guard` (86th: listeners without origin checks, wildcard targetOrigin), `js-lib` (87th: outdated/EOL JS library versions incl. npm-CDN `@` URLs), `dir-listing` (88th: autoindex served, listing markers behind a 403), `saml-guard` (89th: unsigned assertion shape, external RelayState, plaintext SAML), `otp-guard` (90th: codes in URLs, short codes accepted, unthrottled attempt volume), `csv-guard` (91st: formula-leading cells in served CSV exports) and `password-policy` (92nd: signup/change forms with no/weak minlength). Lab verification: all thirteen observe nothing on the saved headerless API recordings — honest negatives; roll-up unchanged (crAPI 56 signals, 7 loud; Juice Shop 6, loud 1). New synthetic calibration set: TP 13 / FP 0 / FN 0 / TN 13, precision/recall/F1 1.000; older sets re-scored with labelled scores unchanged. Panel review (Gemini; other connected AIs credit-blocked/expired) added javascript:-URI, postMessage JSON.parse, blocked-listing and JSONP-HTML verdicts; coverage review fixed case-variant parameter nondeterminism in two modules. Fuzz 120s each on all thirteen new modules, all PASS. **2511 Go tests passing**, 92 CLI commands, coverage 99.5% over 102 packages. Local only — not yet pushed.
- **Thirteen HTML-surface inventories** (2026-12-14, daily build, local-only) — research-steered offline inventories over the recorded HTML document itself, all feeding the `signals` roll-up loud-only with remediation: mixed-content, form-transport, target-blank, iframe-sandbox, meta-refresh, base-tag, service-worker, web-manifest, autocomplete-guard, download-guard, content-type-guard, charset-guard, ping-guard (93rd–105th CLI). Mixed-content/form-transport/iframe-sandbox overlap older sri/loginform/frameguard shapes and are differentiated by tag/field-class/token shapes. Calibration synthetic-20261214: TP 13 / FP 0 / FN 0 / TN 13, P/R/F1 1.000 — it caught a real contenttypeguard gap (HTML fragment bodies sniffed as non-HTML), fixed. Labs: all thirteen observe nothing on saved recordings; roll-up unchanged (crAPI 56/7 loud, Juice 6/1). **2788 Go tests passing**, 105 CLI commands, coverage 99.3% over 115 packages, race clean. Wave 2 same day (extra work to fill the 3-hour floor): thirteen more inventories — worker-guard, svg-guard, event-handler, style-guard, import-map, speculation-rules, rel-guard, font-guard, media-guard, storage-guard, device-guard, clipboard-guard, webrtc-guard (106th–118th CLI), calibration synthetic-20261214-wave2 TP 13/FP 0/FN 0/TN 13, labs unchanged. Wave 3 same day: thirteen more — csp-report, trusted-types, document-domain, window-open, location-guard, fetch-guard, xhr-guard, beacon-guard, eventsource-guard, history-guard, notification-guard, payment-guard, credential-guard (119th–131st CLI), calibration wave3 TP 13/FP 0/FN 0/TN 13, labs unchanged. Wave 3 final: 3419 tests, 131 CLI. Continuation same day (waves 4–6): thirty-nine more powerful-browser-API inventories (132nd–170th) — usb/serial/file-picker/wake-lock/share/battery/idle/contacts/presentation/pip/fullscreen/pointer-lock/protocol-handler, midi/hid/nfc/sensor/speech/gamepad/audio/vibrate/keyboard/web-locks/broadcast/push/background-sync, webtransport/webcodecs/webgpu/webnn/bluetooth/geolocation/motion/indexeddb/cache-storage/opfs/media-recorder/display-media/webauthn; calibration wave4/5/6 each TP 13/FP 0/FN 0/TN 13; labs unchanged (crAPI 56/7, Juice 6/1); trigger-gate bugs caught and fixed (usb/serial/nfc/webtransport/webgpu/share/webnn). Final: **4014 Go tests passing**, 170 CLI, coverage 99.1% over 180 packages, race clean. Pushed 2026-12-15 (20 pieces, head 7f3e261).
- **Week 3 complete (2026-12-14, user lifted the stop)**: canary system (128-bit markers, registry, hash-only reporting), cross-identity replay engine (auth swap, scope allowlist, non-destructive default, rate limit, redacted capture), deterministic oracle (canary/private-value proof only; negative-control reflection check and unauthenticated public-access check downgrade to INCONCLUSIVE; status/similarity never confirms), second clean run before reportable, evidence packs (proof-contract JSON + Markdown comparison matrix + curl replay script) via the new `replay` CLI (171st). Verified end-to-end against a local httptest lab (vulnerable confirms twice, defended NOT_CONFIRMED). **4040 Go tests passing**, 171 CLI, coverage 98.9% over 184 packages, race clean on new packages.
- **Vertical (BFLA) confirmation probe (2026-12-16)**: `verify-action` (181st CLI, `internal/bfla`) replays a recorded privileged request as a low-privilege identity against an admin baseline, with unauthenticated + reflection controls and a second clean run. CONFIRMED only on canary/private-value proof or an admin-verified state effect (`{{marker}}` per-leg templating, or fixed effect + verified restore); status/size/timing similarity is INCONCLUSIVE at most, defended is NOT_CONFIRMED. Evidence packs map to OWASP API5:2023 / CWE-863 with an admin/low/unauthenticated comparison matrix and redacted traces. Verified on a local httptest lab (vulnerable/defended/public routes); live-lab proof still pending, no live claim. Local only — not yet pushed.
- **Client-grade report aggregation (2026-12-16)**: `client-report` (183rd CLI, `internal/clientreport`) aggregates one or more evidence-pack JSONs plus an optional authz-matrix JSON into a single client deliverable (Markdown or standalone HTML): executive summary with confirmed-only counts by severity/class, per-finding OWASP/CWE, hash-only proof summary, comparison matrix, remediation and retest instructions, methodology (verification-first, controls, second clean run), scope/guardrails and honest limitations. Non-confirmed packs and matrix candidates are triage, never counted; reportable matrix rows without a pack are flagged as a gap, not double-counted; duplicate packs count once; contract-invalid packs are refused. Every operator string is scrubbed (canary markers, bearer/JWT/labelled secrets, emails) and URLs are query-stripped/token-folded, asserted in tests with planted secrets. Local only — not yet pushed.
- **Similarity-baseline verdict benchmark (2026-12-16, corpus extended 2026-12-17)**: `similarity-bench` (182nd CLI, `internal/similarity` + `internal/verdictbench`) builds the Autorize-equivalent similarity baseline (reimplementation — not Autorize, not Burp; status + normalised-body token-Jaccard, frozen 0.85/0.50 thresholds) and runs it against the deterministic oracle over the same 30 synthetic + recorded-shape cases (10 vulnerable, 20 not reportable; public/reflected/field-stripped/cache/shared-feed shapes included). Actual corpus run (pinned in tests, re-verified 2026-12-22 wave 16D): similarity TP6/FP11/FN4/TN9 + 2 indeterminate, precision 0.353, recall 0.600, F1 0.444; oracle TP9/FP0/FN1/TN10 + 10 indeterminate, precision 1.000, recall 0.900, F1 0.947 — corpus is adversarially weighted, so this is not field precision, and live-lab Autorize itself was not run (no Burp). Judging ≈44–62 µs/case similarity vs ≈3.5–13 µs/case oracle, machine-local (2026-12-16 measurement). Local only — not yet pushed.
- **Write/delete proof core + matrix (2026-12-15)**: `plant-canary` (read-back verified planting, atomic 0600 marker file, owner export for `replay`), `verify-write` (state verification, second clean run, candidate exit 3, evidence pack), `authz-matrix` (batch read+write checks, workers, finding-store dedupe, JSON/Markdown reports), `plan-lint`, `matrix-report`, `draft-plan`, `lab-recipes`, `evidence-index`, `mutate-plan` — CLI 172–180. Controls: cache-leak fresh replay, pre-state stability double-read, soft-delete detection, idempotency-header stripping. Evidence packs gained HTML + SARIF artefacts and class-aware remediation. Eight adversarial hardening waves across the guard inventories fixed real bugs (identity/method normalising, template/host grouping, value leakage, spelling coverage); synthetic calibration still P/R/F1 1.000, crAPI roll-up 58 signals / 7 loud. **4157 Go tests passing**, 180 CLI, coverage 97.7% over 193 packages, race clean on touched packages, fuzz PASS. Live crAPI/Juice planting still pending — labs were not running in the build environment, no live claim.
- **First live-lab CONFIRMED proofs (2026-12-16)**: labs restored natively (no docker; crAPI identity/workshop/nginx, Juice Shop loopback; owned alice/bob re-provisioned). **Read BOLA CONFIRMED on crAPI** — bob replaying alice's `GET /identity/api/v2/vehicle/{uuid}/location` received her coordinates and email (unauthenticated 401); verdict CONFIRMED via `owner_private_value_match` (field `email`), second clean run reproduced, reflection/public/cache controls clean, evidence pack written (`labs/verification/live-2026-12-16/evidence/`). **Write BOLA CONFIRMED on Juice Shop** — bob's `PUT /api/Addresss/{id}` rewrote alice's canary address and transferred ownership; `verify-write` CONFIRMED on two clean runs with cleanup verified, and `authz-matrix` reproduced it. Defended, honestly `NOT_CONFIRMED`: Juice Shop address read (bob refused 400) and address `DELETE` (owner post-state identical, marker intact) — so live delete confirmation is still outstanding. Bugs found live and fixed the same day: the replay CLI never populated oracle private values (only canaries could confirm, so this real BOLA first judged `NOT_CONFIRMED`; `oracle.ExtractPrivateValues` now wired in with controls), evidence packs refused private-value-only proof (proof now bound by SHA-256 of the value, raw value never stored), and write class followed disappearance instead of method (a `PUT` mislabelled `object_delete`; class now follows method). Also observed, correctly **not** called BOLA: crAPI `GET /workshop/api/shop/orders/{id}` serves owner email/phone to bob and unauthenticated (broken-auth/public-exposure class; the public-access control refuses the BOLA label). Full record: `labs/verification/live-proof-2026-12-16.md`. Local only — not yet pushed.
- **Community shared-content downgrade (2026-12-16, later)**: crAPI community service restored (it had been terminated with its launching session — no crash/OOM evidence; restarted detached, seeded, `GET /community/home` 200). `plant-canary` as alice created a community post (owner read-back verified) and `replay --owner alice --as bob` returned mechanical **CONFIRMED** (`canary_marker_match`, second clean run, unauthenticated control 401). **Analyst downgrade — not a reportable BOLA:** a community forum post is shared content by design; bob receives the identical marker-bearing post in the authenticated recent-posts feed, so cross-identity visibility proves shared access, not an object-level authorization failure — the authenticated-shared analogue of the public-access downgrade. The mechanical oracle cannot know an object's intended audience; the operator must check feed/list/share surfaces before reporting. No private crAPI community object was found to plant on. Same day, `verify-action` against Juice Shop was attempted and **refused before traffic** (exit 2: no admin identity in the lab identities file) — the correct outcome without a real admin baseline; live BFLA proof remains pending a provisioned lab admin. Local only — not yet pushed.

- **Live delete + QUERY/action/swap (2026-12-21, daily build, local-only)**: Juice Shop feedback DELETE CONFIRMED twice via verify-write; basket-item DELETE REPORTABLE via new markerless mode (verify-write + matrix kind, composite object/control tokens, reviewer-hardened); card + crAPI video defended. QUERY safe-read-body gate enforced in replay engine with pre-QUERY GET baseline; custom-action drafting and nested parent/child swap checks; DVGA-shaped probe fake-server verified (real DVGA operator-gated); signals Collect10k 13.9s → ~11.5s. Full suite PASS 205 packages. Gaps: third-party GraphQL, real Autorize, first client. Record: `labs/verification/live-proof-2026-12-21.md`.

</details>

## Command line

Selected commands — full list of all 198 in [docs/cli-catalogue.md](docs/cli-catalogue.md).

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
b0la-hunt3r graphql alice.json bob.json   # GraphQL access-control inventory: root fields, cross-identity IDs, Relay global IDs (node/nodes, decoded Type:local), introspection (signals, not findings)
b0la-hunt3r websocket alice.json bob.json   # WebSocket surface inventory (signals, not findings)
b0la-hunt3r recovery alice.json bob.json   # account-recovery inventory (signals, not findings)
b0la-hunt3r upload alice.json bob.json   # upload inventory (signals, not findings)
b0la-hunt3r login-throttle alice.json bob.json   # login-throttle inventory (signals, not findings)
b0la-hunt3r ssrf alice.json bob.json   # SSRF-surface inventory (signals, not findings)
b0la-hunt3r debugpath alice.json bob.json   # debug/actuator-path inventory (signals, not findings)
b0la-hunt3r xxe alice.json bob.json   # XXE inventory (signals, not findings)
b0la-hunt3r cors-preflight alice.json bob.json   # CORS preflight inventory (signals, not findings)
b0la-hunt3r sensitive-file alice.json bob.json   # sensitive-file inventory (signals, not findings)
b0la-hunt3r cache-deception alice.json bob.json   # cache-deception inventory (signals, not findings)
b0la-hunt3r oauth alice.json bob.json   # OAuth inventory (signals, not findings)
b0la-hunt3r jwt-alg alice.json bob.json   # JWT header inventory (signals, not findings)
b0la-hunt3r host-inject alice.json bob.json   # host-injection inventory (signals, not findings)
b0la-hunt3r proto-pollution alice.json bob.json   # prototype-pollution inventory (signals, not findings)
b0la-hunt3r safety-policy alice.json bob.json   # offline replay-safety audit (signals, not findings)
b0la-hunt3r proof-contract pack.json   # validate an evidence pack against the offline proof contract (no replay)
b0la-hunt3r signals alice.json bob.json   # unified signal roll-up, loudest first (signals, not findings)
b0la-hunt3r signals --json alice.json bob.json   # versioned JSON for calibration
b0la-hunt3r signals --sarif report.sarif alice.json bob.json   # roll-up as SARIF 2.1.0 (CI / Code Scanning)
b0la-hunt3r signals --md report.md alice.json bob.json   # client-readable Markdown triage report
b0la-hunt3r calibrate labs/calibration/crapi-truth.json labs/calibration/crapi-signals.json   # precision / recall / F1
b0la-hunt3r api-cost alice.json bob.json   # API4 resource-consumption inventory (signals only)
b0la-hunt3r webhook alice.json bob.json   # webhook-trust inventory (signals only)
b0la-hunt3r signed-url alice.json bob.json   # presigned-URL lifetime inventory (signals only)
b0la-hunt3r header-policy alice.json bob.json   # cache/CORS + hardening posture + session-cookie flags from recorded headers (signals only)
b0la-hunt3r api-key-leak alice.json bob.json   # API-key/token leakage inventory by value shape + hash ownership (signals only)
b0la-hunt3r deserial alice.json bob.json   # unsafe-deserialization marker inventory, split from xxe (signals only)
b0la-hunt3r zombie-api alice.json bob.json   # deprecated/zombie API inventory (signals, not findings)
b0la-hunt3r business-flow alice.json bob.json   # sensitive business-flow inventory (signals, not findings)
b0la-hunt3r pageable alice.json bob.json   # unbounded-pagination inventory (signals, not findings)
b0la-hunt3r pii-leak alice.json bob.json   # excessive-data-exposure inventory, values never recorded (signals, not findings)
b0la-hunt3r search-filter alice.json bob.json   # expensive-search inventory (signals, not findings)
b0la-hunt3r race-guard alice.json bob.json   # race-condition surface: duplicate one-time successes, idempotency guards (signals, not findings)
b0la-hunt3r amplify alice.json bob.json   # request amplification: GraphQL batching/aliasing, REST array packs (signals, not findings)
b0la-hunt3r path-norm alice.json bob.json   # path-normalisation spellings served vs canonical refused (signals, not findings)
b0la-hunt3r csrf-guard alice.json bob.json   # CSRF defences on cookie-auth state changes (signals, not findings)
b0la-hunt3r cache-poison alice.json bob.json   # unkeyed headers on shared-cacheable responses (signals, not findings)
b0la-hunt3r hpp alice.json bob.json   # duplicated parameters with differing values (signals, not findings)
b0la-hunt3r grpc-guard alice.json bob.json   # gRPC reflection, sensitive methods, plaintext (signals, not findings)
b0la-hunt3r soap-guard alice.json bob.json   # SOAP WSDL, WS-Security, action mismatch (signals, not findings)
b0la-hunt3r rate-limit alice.json bob.json   # rate-limit posture on sensitive endpoints (signals, not findings)
b0la-hunt3r replay --identities <f> --owner <label> --as <label> [--allow <host,host>] [--allow-writes] [--out-dir <dir>] [--baseline-export <export.json>] <owner-export.json> [...]   # cross-identity replay + deterministic oracle + evidence pack (--baseline-export: accessed-as baseline downgrades shared values)
b0la-hunt3r plant-canary --identities <f> --owner <label> --allow-writes --create-url <url> --create-body <json> --read-url <url> --marker-file <path> [--out-export <export.json>]   # plant a read-back-verified canary object (owner export feeds replay)
b0la-hunt3r verify-write --identities <f> --owner <label> --as <label> --allow-writes --marker-file <path> --read-url <url> --write-method <m> --write-url <url> [--restore-url <url>] [--out-dir <dir>]   # write/delete state verification, second clean run
b0la-hunt3r authz-matrix --identities <f> --owner <label> --as <label> --allow-writes --marker-file <path> --plan <plan.json> [--json-out <file>]   # batch read+write authorization checks from a plan
b0la-hunt3r plan-lint <plan.json> [...]   # offline lint of an authz-matrix plan
b0la-hunt3r matrix-report --owner <label> --as <label> --in <matrix.json> [--out <report.md>]   # matrix JSON to client report
b0la-hunt3r draft-plan --owner <label> [--out <plan.json>] <export.json> [...]   # draft a matrix plan from recordings
b0la-hunt3r lab-recipes [--lab <name>]   # lab planting recipes
b0la-hunt3r evidence-index [--out <index.md>] <packs-dir>   # index of evidence packs
b0la-hunt3r mutate-plan --owner-id <id> --other-id <id> [--include-type-confusion] [--out <mutations.json>] <export.json> [...]   # offline ID-swap mutations for a plan (Relay global IDs re-encoded; type-confusion probes opt-in only)
b0la-hunt3r verify-action --identities <f> --admin <label> --as <label> --url <url> [--allow-writes] [--out-dir <dir>]   # vertical (BFLA) confirmation probe vs admin baseline; refuses without a real admin identity
b0la-hunt3r client-report [--matrix <matrix.json>] [--taxonomy] [--format md|html] [--out <report>] <pack.json> [...]   # client-grade report from evidence packs (confirmed-only counts)
b0la-hunt3r bench --iterations 20 alice.json bob.json   # offline signals roll-up timing (total / per-iteration / per-exchange ms)
b0la-hunt3r similarity-bench   # offline verdict benchmark: similarity baseline (reimplementation, not Autorize/Burp) vs deterministic oracle
b0la-hunt3r gql-live --mode partial   # controlled local GraphQL lab proof: 9 read paths + delete/update, three modes (loopback, self-built)
b0la-hunt3r autorize-import --truth ground-truth.json verdicts.csv   # score Autorize verdicts vs sealed labels (uncertain neither correct nor FP; Autorize not run)
b0la-hunt3r round2-plan examples/round2-plan-sample-export.json   # verb/content-type mutation plan incl. QUERY (planning only, redacted; CLI 197)
b0la-hunt3r menu   # interactive launcher (CLI 198)
```

Try the bundled sample on a fresh clone:

```bash
b0la-hunt3r analyze examples/sample-export.json
```

The mass-assignment prober is library-only for now: it consumes a *recorded* update exchange (with its original JSON body), which no set of CLI flags can supply honestly — see DESIGN.md.

## Research notes

- [Autorize study](docs/autorize-study.md) — how the incumbent access-control testing tool works, where it is weak, and what this design does differently.
- [Strix study](docs/strix-study.md) — how the general-purpose AI pentesting agent behaves on access control, and what this design does differently.

## Author

**Juraij Sadaqat** — Web Application Penetration Tester | CEH
GitHub: [juraijmughal378-png](https://github.com/juraijmughal378-png)

## Licence

MIT
