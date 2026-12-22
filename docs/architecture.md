# Architecture

B0LA-HUNT3R is a verification-first BOLA/access-control
testing tool. The built system today is: scope-guarded
recording as 2–3 owned identities, an ownership map and
access matrix, a large set of offline signal inventories
over the recordings, a unified signals roll-up with
reports, calibration against labelled lab cases, an
offline safety-policy audit, a proof-contract validator
for evidence packs, benchmark harnesses, and the proof
core: canary planting, cross-identity replay,
write/delete state verification, function-level (BFLA)
verification, the deterministic oracle, replayable
evidence packs and a client-report aggregator (built
2026-12-14–16; first live-lab CONFIRMED proofs
2026-12-16 — crAPI read BOLA and Juice Shop write
BOLA, see
[`../labs/verification/live-proof-2026-12-16.md`](../labs/verification/live-proof-2026-12-16.md);
live BFLA CONFIRMED 2026-12-17 — Juice Shop
`GET /api/Users` as a regular user against the
seeded-admin baseline, see
[`../labs/verification/live-proof-2026-12-17.md`](../labs/verification/live-proof-2026-12-17.md).
GraphQL read/write/delete judging (14 read paths incl.
nodes/alias/batch/search, delete + second-identifier update)
is proven in the controlled local lab (2026-12-19/20,
`gql-live`, also `--serve` demo mode, plus the
DVGA-shaped probe `gql-live --dvga-url` 2026-12-21,
fake-server verified, real DVGA not yet run);
third-party live delete CONFIRMED 2026-12-21 (Juice
Shop feedback + basket item; card and crAPI video
defended); third-party GraphQL and the live Autorize
benchmark are still pending). QUERY-method reads,
custom-action drafting and nested parent/child swap
checks landed 2026-12-21; the safe-read-body gate
lives in leaf package `internal/readbody` so the
replay engine enforces it for every caller.

The Go tree has **213 internal packages**
(`go/internal/<package>`, counted 2026-12-22) plus the
`cmd/b0la-hunt3r` dispatch package. Most internal
packages are offline signal inventories; the proof
core and its supporting packages are described below.

Signals are not findings. Every inventory emits
suspicious shapes requiring verification; only the
oracle confirms a finding, and only after a second
clean run.

## Command groups

The binary's dispatch table has **196 named
subcommands**, plus the bare `<target-url>` scope check
and `--version` (counted 2026-12-22: 197 usage lines
including `<target-url>`, see `cli-catalogue.md`). The three commands added since the
180-command tree are `verify-action` (181st),
`similarity-bench` (182nd) and `client-report`
(183rd), all 2026-12-16; `ml-export` (184th) and
`ml-rank` (185th) joined 2026-12-17, `gql-paths`
(186th) and `bench-manifest` (187th) on 2026-12-18; `gql-live` (188th) and `autorize-import` (189th) joined 2026-12-19; `delete-live` (190th, controlled local DELETE lab) joined 2026-12-20 evening;
`taxonomy` (191st), `negtest` (192nd), `report-lint`
(193rd), `soft200-judge` (194th), `verify-pack` (195th)
and `profile-diff` (196th) joined 2026-12-22. (Historical dev-log ordinals call
`signed-url` the "52nd CLI" because `signals` — added
2026-12-08 as the unified roll-up — was never given an
ordinal, and every later total counted only the other
commands. `signals` is the one command outside that
chain; the true total was then 92 (eighteen inventories joined
2026-12-12, thirteen more 2026-12-13: `race-guard`, `amplify`, `path-norm`,
`csrf-guard`, `cache-poison`, `hpp`, `grpc-guard`,
`soap-guard`, `rate-limit`, plus extra-session
`session-fix`, `inject-mark`, `method-override`,
`param-type`, `sri`, `login-form`, `frame-guard`,
`referrer-leak`, `cookie-prefix`). The grouping below counts
the actual dispatch table, verified against the usage
output and `cli-catalogue.md` by
`TestUsageListsEveryCommand`.)

| Group | Count | Commands |
|---|---:|---|
| Session & recording (live, scope-guarded) | 4 | `validate-config`, `login`, `record`, `import-har` |
| Core analysis | 5 | `analyze`, `coverage`, `exposure`, `jwt-claims`, `depgraph` |
| Spec inventories (`--spec`) | 4 | `spec-security`, `auth-asym`, `bulk`, `shadow` |
| Recording inventories | 152 | `ids`, `xloc`, `existoracle`, `grants`, `secondpath`, `actionlevel`, `versiondrift`, `adminpath`, `fieldvis`, `tenantid`, `redirect`, `enumeration`, `errorleak`, `methodmix`, `chainleak`, `workflow`, `rebind`, `graphql`, `websocket`, `recovery`, `upload`, `login-throttle`, `ssrf`, `debugpath`, `xxe`, `cors-preflight`, `sensitive-file`, `cache-deception`, `oauth`, `jwt-alg`, `host-inject`, `proto-pollution`, `api-cost`, `webhook`, `signed-url`, `header-policy`, `api-key-leak`, `deserial`, `zombie-api`, `business-flow`, `pageable`, `pii-leak`, `search-filter`, `race-guard`, `amplify`, `path-norm`, `csrf-guard`, `cache-poison`, `hpp`, `grpc-guard`, `soap-guard`, `rate-limit`, `session-fix`, `inject-mark`, `method-override`, `param-type`, `sri`, `login-form`, `frame-guard`, `referrer-leak`, `cookie-prefix`, `smuggle-guard`, `csp-guard`, `isolation-guard`, `captcha-guard`, `jsonp-guard`, `dom-sink`, `postmessage-guard`, `js-lib`, `dir-listing`, `saml-guard`, `otp-guard`, `csv-guard`, `password-policy`, `mixed-content`, `form-transport`, `target-blank`, `iframe-sandbox`, `meta-refresh`, `base-tag`, `service-worker`, `web-manifest`, `autocomplete-guard`, `download-guard`, `content-type-guard`, `charset-guard`, `ping-guard`, `worker-guard`, `svg-guard`, `event-handler`, `style-guard`, `import-map`, `speculation-rules`, `rel-guard`, `font-guard`, `media-guard`, `storage-guard`, `device-guard`, `clipboard-guard`, `webrtc-guard`, `csp-report`, `trusted-types`, `document-domain`, `window-open`, `location-guard`, `fetch-guard`, `xhr-guard`, `beacon-guard`, `eventsource-guard`, `history-guard`, `notification-guard`, `payment-guard`, `credential-guard`, `usb-guard`, `serial-guard`, `file-picker-guard`, `wake-lock-guard`, `share-guard`, `battery-guard`, `idle-guard`, `contacts-guard`, `presentation-guard`, `pip-guard`, `fullscreen-guard`, `pointer-lock-guard`, `protocol-handler-guard`, `midi-guard`, `hid-guard`, `nfc-guard`, `sensor-guard`, `speech-guard`, `gamepad-guard`, `audio-guard`, `vibrate-guard`, `keyboard-guard`, `web-locks-guard`, `broadcast-guard`, `push-guard`, `background-sync-guard`, `webtransport-guard`, `webcodecs-guard`, `webgpu-guard`, `webnn-guard`, `bluetooth-guard`, `geolocation-guard`, `motion-guard`, `indexeddb-guard`, `cache-storage-guard`, `opfs-guard`, `media-recorder-guard`, `display-media-guard`, `webauthn-guard` |
| Safety | 1 | `safety-policy` |
| Signals & reports | 1 | `signals` (text / `--json` / `--sarif` / `--md` / `--html`) |
| Calibration | 1 | `calibrate` |
| Proof contract | 1 | `proof-contract` |
| Bench | 4 | `bench`, `similarity-bench`, `bench-manifest`, `autorize-import` |
| ML ranking | 2 | `ml-export`, `ml-rank` (order only, oracle confirms) |
| Proof core (live, scope-guarded) | 7 | `plant-canary`, `replay`, `verify-write`, `verify-action`, `authz-matrix`, `gql-live` (controlled local GraphQL lab), `delete-live` (controlled local DELETE lab) |
| Proof-core offline tools | 8 | `draft-plan`, `plan-lint`, `matrix-report`, `lab-recipes`, `evidence-index`, `mutate-plan`, `client-report`, `gql-paths` |
| Client deliverables & triage (offline) | 6 | `taxonomy`, `negtest`, `report-lint`, `soft200-judge`, `verify-pack`, `profile-diff` |
| **Total** | **196** | |

Full usage lines: [cli-catalogue.md](cli-catalogue.md).
Report workflow: [usage-signals-reports.md](usage-signals-reports.md).

## Data flow

```mermaid
flowchart LR
    subgraph live["Live, scope-guarded"]
        ID[Owned identities<br/>validate-config / login]
        REC[Recorder<br/>record / import-har]
        ID --> REC
    end
    REC --> EXP[(Recorder exports<br/>per-identity JSON,<br/>no auth material)]
    SPEC[(OpenAPI spec)] --> SPECI[Spec inventories<br/>spec-security, auth-asym,<br/>bulk, shadow]
    EXP --> CORE[Core analysis<br/>analyze: ownership map<br/>+ access matrix]
    EXP --> INV[Recording inventories<br/>152 offline commands]
    EXP --> SAFE[Safety-policy audit<br/>replay hazards]
    INV --> SIG[Signals roll-up<br/>signals.Collect]
    SPECI --> SIG
    SAFE --> SIG
    SIG --> REP[Reports<br/>text, JSON, SARIF,<br/>Markdown, HTML]
    SIG --> CAL[Calibration<br/>calibrate vs labelled<br/>lab truth]
    SIG --> BENCH[Bench<br/>roll-up timing]
    PACK[(Evidence pack)] --> PROOF[Proof-contract<br/>validator, offline]
    CORE --> ORACLE[Deterministic oracle<br/>+ cross-identity replay<br/>+ state / function verification]
    SIG -.-> ORACLE
    ORACLE --> PACK
    PACK --> CLIENT[Client report<br/>client-report, offline]
    MATRIX[(authz-matrix JSON)] --> CLIENT
    SIM[Similarity baseline<br/>similarity + verdictbench] -.->|calibration only,<br/>never a finding| ORACLE
```

Reading the diagram:

- **Recordings are the boundary.** Everything after the
  Recorder export is offline and deterministic: the same
  exports always produce the same signals. Exports never
  contain auth headers or cookies (`import-har` drops
  them; the recorder never stores them).
- **Inventories are independent modules**
  (`go/internal/<module>`), each scanning the exchanges
  and emitting value-free verdicts — names, categories
  and counts, never secret values, tokens, destinations
  or file contents. Each also has its own CLI command
  for focused inspection.
- **The signals roll-up** (`internal/signals`) collects
  every inventory's non-quiet verdicts, loudest first,
  attaches fix-if-confirmed remediation text, and feeds
  all report formats. With `--spec` it also includes the
  spec-side `shadow` and `bulk` inventories.
- **Calibration** scores the roll-up's JSON form
  (`signals --json`, `schema_version: 1`) against
  labelled lab truth files. Unlabelled signals are
  excluded from the confusion matrix and listed, never
  silently counted as false positives. See
  [`../labs/calibration/`](../labs/calibration/).
- **Safety-policy** is an offline audit of the
  recordings themselves (secrets in URLs, credentials
  across hosts, scope escapes, unsafe-to-replay writes)
  and also joins the roll-up.
- **Proof-contract** validates the *shape* of an
  evidence pack (identity/canary binding, exchange
  hashes, oracle verdict, reproduction, redaction). It
  replays nothing and confirms no finding.
- **Bench** times the roll-up over the same exports;
  counts are deterministic, timing is machine-local.
  See [benchmarks.md](benchmarks.md).

## Proof core

The proof core is the only part of the system that can
confirm a finding. Its packages under `go/internal/`:

| Package | Role |
|---|---|
| `canary` + `canaryfile` | 128-bit `b0la-canary-<32 hex>` markers planted in owner objects; marker file persisted 0600 (parent dir 0700, atomic replace); reports carry only the SHA-256 hash. `plant-canary` creates the object and reads it back. |
| `replay` | Cross-identity replay engine: scope allowlist before traffic, non-destructive methods unless `--allow-writes`, redirects captured never followed, total auth swap (recordings carry no usable auth), redacted capture. Drives `replay`. |
| `oracle` | The deterministic judge — the only code allowed to declare one identity received another's private data. CONFIRMED needs a canary-marker or owner-private-value match; status/body similarity never confirms; reportable only after a second clean run. Also judges write/delete state changes. |
| `stateverify` | Write/delete verification (`verify-write`, matrix write/delete checks): owner pre-state snapshot must contain the canary (canary objects only, never real user data), cross-identity write, owner post-state, oracle judgement, restore/cleanup attempted and verified. Refuses before traffic without `--allow-writes`. |
| `bfla` | Function-level probe (`verify-action`, matrix function-kind checks): admin baseline vs low-privilege replay, unauthenticated public baseline, reflection control, second clean run. Proof is response proof (marker/declared private value) or state proof (admin read-back of the privileged effect); no proof supplied means INCONCLUSIVE at most. |
| `evidence` | Builds the replayable evidence pack for a reportable decision: proof-contract pack (validated before shipping), Markdown/HTML/SARIF artefacts and a standalone replay script reading the credential from an environment variable. Hash-only markers, no raw auth. |
| `clientreport` | Offline aggregator (`client-report`): evidence packs plus an optional `authz-matrix --json-out` file into one Markdown/HTML client deliverable. Only CONFIRMED, contract-valid packs count as findings; matrix rows are coverage, never added to the count; every operator string is scrubbed and URLs redacted before emission. |

`authz-matrix` runs a plan of read/write/delete/function
checks through the same engines and reports per-check
rows; `proof-contract` validates pack shape offline and
confirms nothing by itself.

## Identity roles

Identities YAML entries may declare
`role: admin|user|anonymous` (`internal/identities`,
`models.Identity.Role`/`EffectiveRole`). Absent means
`user` and is never enforced, so old files behave
exactly as before; an unknown role is a load error.
When a role is declared, function-level checks refuse
before any traffic if the `--admin` identity is not
role admin or the low-privilege identity is role admin
(`identities.CheckFunctionRoles`, enforced in
`verify-action`, `internal/bfla` and as a whole-plan
pre-check in `authz-matrix`). The tag is operator
metadata, never proof of privilege; `role: anonymous`
still requires auth material — the synthetic
unauthenticated leg is what sends no credentials.

## GraphQL global IDs

`internal/globalid` recognises Relay-style global IDs
(base64 `Type:local-id`) in `node(id:)`/`nodes(ids:)`
and in ordinary ID variables. Recognition is strict —
canonical encoding only, one base64 alphabet, bounded
length, printable `Type:local` shape; double-encoded
values are rejected and nested global IDs flagged, not
trusted. It feeds the `graphql` inventory and
`mutate-plan` swap candidates (type-confusion candidates
are flagged separately, never auto-confirmed).
Pure and offline: candidates are plans for the
replay/oracle pipeline, never findings.

## Similarity baseline and verdict benchmark

`internal/similarity` is an Autorize-equivalent
similarity baseline (a reimplementation — not Autorize,
not Burp): status class plus normalised-body
token-Jaccard similarity with frozen 0.85/0.50
thresholds, emitting `Bypassed!` / `Not bypassed` /
`Is enforced??`. It has no ownership model, no canary
and no proof; a flag is a triage candidate only.
`internal/verdictbench` runs that baseline and the
deterministic oracle over the same built-in corpus
(synthetic plus recorded-shape cases, no live-lab
claim) and scores both against reportable-BOLA ground
truth; `similarity-bench` is its CLI (no input file).
This is offline calibration of the oracle against the
incumbent approach — the live crAPI/Juice Shop run
against real Burp + Autorize has not been run. See
[benchmarks.md](benchmarks.md).

## Guardrails in the architecture

- Scope allowlist is checked before any live traffic;
  the default scope is local labs only.
- Only owned test identities are used; no credential
  guessing, no third-party accounts.
- Secret values are never printed or stored in exports,
  signals or reports; fuzz targets pin the no-leak
  invariants for the value-handling modules.
- Exit codes are part of the contract: `0` success /
  no confirmed finding, `1` a confirmed/reportable
  finding or a contract-breaking proof pack (CI
  gating), `2` usage / read / parse errors and
  pre-traffic refusals (pinned by the dispatch error
  tests).

Design contracts per module live in
[`../DESIGN.md`](../DESIGN.md); the Python
implementation remains the preserved reference while
the Go tree under `go/` is the active build.
