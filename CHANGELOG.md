# Changelog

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
- Go suite: **841 tests passing** (was 593), `go vet` and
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
