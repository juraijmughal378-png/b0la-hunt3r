# Architecture

B0LA-HUNT3R is a verification-first BOLA/access-control
testing tool. The built system today is: scope-guarded
recording as 2–3 owned identities, an ownership map and
access matrix, a large set of offline signal inventories
over the recordings, a unified signals roll-up with
reports, calibration against labelled lab cases, an
offline safety-policy audit, a proof-contract validator
for evidence packs, a benchmark harness, and the proof
core: canary planting, cross-identity replay,
write/delete state verification, the deterministic
oracle and replayable evidence packs (built
2026-12-14/15, verified on a local lab; live
crAPI/Juice benchmark still pending).

Signals are not findings. Every inventory emits
suspicious shapes requiring verification; only the
oracle confirms a finding, and only after a second
clean run.

## Command groups

The binary's dispatch table has **180 named
subcommands**, plus the bare `<target-url>` scope check
and `--version`. (Historical dev-log ordinals call
`signed-url` the "52nd CLI" because `signals` — added
2026-12-08 as the unified roll-up — was never given an
ordinal, and every later total counted only the other
commands. `signals` is the one command outside that
chain; the true total is 92 (eighteen inventories joined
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
| Bench | 1 | `bench` |
| Proof core (live, scope-guarded) | 4 | `plant-canary`, `replay`, `verify-write`, `authz-matrix` |
| Proof-core offline tools | 6 | `draft-plan`, `plan-lint`, `matrix-report`, `lab-recipes`, `evidence-index`, `mutate-plan` |
| **Total** | **180** | |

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
    EXP --> INV[Recording inventories<br/>113 offline modules]
    EXP --> SAFE[Safety-policy audit<br/>replay hazards]
    INV --> SIG[Signals roll-up<br/>signals.Collect]
    SPECI --> SIG
    SAFE --> SIG
    SIG --> REP[Reports<br/>text, JSON, SARIF,<br/>Markdown, HTML]
    SIG --> CAL[Calibration<br/>calibrate vs labelled<br/>lab truth]
    SIG --> BENCH[Bench<br/>roll-up timing]
    PACK[(Evidence pack)] --> PROOF[Proof-contract<br/>validator, offline]
    CORE --> ORACLE[Deterministic oracle<br/>+ cross-identity replay<br/>+ state verification]
    SIG -.-> ORACLE
    ORACLE --> PACK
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

## Guardrails in the architecture

- Scope allowlist is checked before any live traffic;
  the default scope is local labs only.
- Only owned test identities are used; no credential
  guessing, no third-party accounts.
- Secret values are never printed or stored in exports,
  signals or reports; fuzz targets pin the no-leak
  invariants for the value-handling modules.
- Exit codes are part of the contract: `0` success,
  `1` a contract-breaking proof pack, `2` usage / read /
  parse errors (pinned by the dispatch error tests).

Design contracts per module live in
[`../DESIGN.md`](../DESIGN.md); the Python
implementation remains the preserved reference while
the Go tree under `go/` is the active build.
