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
evidence packs, a client-report aggregator (built
2026-12-14–16) and the offline client-deliverables /
triage layer (taxonomy, negative-test generation,
report lint, soft-200 judging, pack verification,
profile diff — CLI 191–196, built 2026-12-22; first live-lab CONFIRMED proofs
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

The Go tree has **218 internal packages**
(`go/internal/<package>`, recount 2026-12-27;
`internal/permplan` joined 2026-12-25,
`internal/permcoverage` joined 2026-12-26,
`internal/permdiff` joined 2026-12-27) plus the
`cmd/b0la-hunt3r` dispatch package. Most internal
packages are offline signal inventories; the proof
core and its supporting packages are described below.

Signals are not findings. Every inventory emits
suspicious shapes requiring verification; only the
oracle confirms a finding, and only after a second
clean run.

## Command groups

The binary's dispatch table has **201 named
subcommands**, plus the bare `<target-url>` scope check
and `--version` (counted 2026-12-27: 202 usage lines
including `<target-url>`, see `cli-catalogue.md`). The three commands added since the
180-command tree are `verify-action` (181st),
`similarity-bench` (182nd) and `client-report`
(183rd), all 2026-12-16; `ml-export` (184th) and
`ml-rank` (185th) joined 2026-12-17, `gql-paths`
(186th) and `bench-manifest` (187th) on 2026-12-18; `gql-live` (188th) and `autorize-import` (189th) joined 2026-12-19; `delete-live` (190th, controlled local DELETE lab) joined 2026-12-20 evening;
`taxonomy` (191st), `negtest` (192nd), `report-lint`
(193rd), `soft200-judge` (194th), `verify-pack` (195th)
and `profile-diff` (196th) joined 2026-12-22;
`round2-plan` (197th) joined 2026-12-23; `menu`
(198th, interactive launcher) joined 2026-12-23 evening
(registered in usage/catalogue 2026-12-24); `permplan`
(199th, spec-driven role-pair permutation planner,
planning only) joined 2026-12-25; `perm-coverage`
(200th, permutation plan execution-coverage
accounting, untested rows explicit, offline) joined
2026-12-26; `perm-diff` (201st, baseline-vs-current
coverage diff and regression gate, offline) joined
2026-12-27; `perm-trend` (202nd, multi-snapshot
coverage trend, flapping rows, offline) joined
2026-12-28; `telemetry-bola` (203rd, passive
access+auth+ownership join, offline) joined
2026-12-29; `fp-triage` (204th, false-positive triage
with marker proof, offline) joined 2026-12-30;
`norm-audit` (205th, normalisation audit, offline)
joined 2026-12-31; `mutation-audit` (206th, mutation
confirmation audit, offline) joined 2027-01-01. (Historical dev-log ordinals call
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
| Proof-core offline tools | 18 | `draft-plan`, `plan-lint`, `matrix-report`, `lab-recipes`, `evidence-index`, `mutate-plan`, `client-report`, `gql-paths`, `round2-plan`, `menu`, `permplan`, `perm-coverage`, `perm-diff`, `perm-trend`, `telemetry-bola`, `fp-triage`, `norm-audit`, `mutation-audit` |
| Client deliverables & triage (offline) | 6 | `taxonomy`, `negtest`, `report-lint`, `soft200-judge`, `verify-pack`, `profile-diff` |
| **Total** | **206** | |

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
    PACK --> SEAL[Pack integrity<br/>verify-pack manifest,<br/>safefile-safe opens]
    CLIENT --> LINT[Report quality gate<br/>report-lint, SARIF]
    CLIENT --> TAX[Taxonomy + negative tests<br/>taxonomy, negtest CI]
    RESP[(Recorded responses)] --> TRIAGE[Triage judges<br/>soft200-judge,<br/>profile-diff]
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
- **Client deliverables** consume only already-judged
  artefacts (evidence packs, client reports, findings
  JSON, recorded responses) and never confirm anything
  themselves: `verify-pack` checks pack integrity,
  `report-lint` gates report quality, `taxonomy` labels
  confirmed findings, `negtest` generates regression
  tests from them, and `soft200-judge` / `profile-diff`
  are triage over recorded responses. See
  [client-deliverables.md](client-deliverables.md).
- **Proof-contract** validates the *shape* of an
  evidence pack (identity/canary binding, exchange
  hashes, oracle verdict, reproduction, redaction). It
  replays nothing and confirms no finding.
- **Bench** times the roll-up over the same exports;
  counts are deterministic, timing is machine-local.
  Allocation wins on the differ/jsonx, client-report and
  evidence-rendering paths (2026-12-24, allocation counts
  quoted, wall-clock directional only under load) are
  recorded in [benchmarks.md](benchmarks.md).

## Proof core

The proof core is the only part of the system that can
confirm a finding. Its packages under `go/internal/`:

| Package | Role |
|---|---|
| `canary` + `canaryfile` | 128-bit `b0la-canary-<32 hex>` markers planted in owner objects; marker file persisted 0600 (parent dir 0700, atomic replace); reports carry only the SHA-256 hash. `plant-canary` creates the object and reads it back. Marker masking (`MaskMarkers`) rewrites known spellings of a marker in rendered text to the `canary-sha256:` hash form — plain/case-folded/percent/entity/unicode spellings and encoded echoes (base64 at every alignment/prefix variant, hex) — a known-spelling list, not a proof that a novel encoding cannot carry the marker. |
| `replay` | Cross-identity replay engine: scope allowlist before traffic, GET/HEAD/OPTIONS only unless `--allow-writes` (method name, not target safety — a mutating GET passes), redirects captured never followed, total auth swap (recordings carry no usable auth), redacted capture. Drives `replay`. |
| `oracle` | The deterministic judge — the only code allowed to declare one identity received another's private data. CONFIRMED needs a canary-marker or owner-private-value match; status/body similarity never confirms; reportable only after a second clean run — bound to the same method, object URL, exact request-body hash and proof-value hash on REST paths (`ConfirmTwiceBound`; body/method binding and bound write paths 2026-12-24), to the same operation + object IDs on GraphQL paths and to the same method + function URL on BFLA paths (both 2026-12-24; hash-only, a swapped second run downgrades to INCONCLUSIVE `*_binding_mismatch`/`_unbound`, binding never upgrades). Sharing declarations in the owner view are judged here too: a legitimately shared or public object downgrades instead of confirming (public-read does not downgrade a write/delete; public-write does). Also judges write/delete state changes. |
| `stateverify` | Write/delete verification (`verify-write`, matrix write/delete checks): owner pre-state snapshot must contain the canary (canary objects only; markerless-delete mode instead binds composite object/control tokens on an owned object), write/restore URL-shape-bound to the read object before traffic, cross-identity write, owner post-state, oracle judgement, restore/cleanup attempted and verified. Refuses before traffic without `--allow-writes`. |
| `bfla` | Function-level probe (`verify-action`, matrix function-kind checks): admin baseline vs low-privilege replay, unauthenticated public baseline, reflection control, second clean run bound to the same method + function URL (2026-12-24). Proof is response proof (marker/declared private value) or state proof (admin read-back of the privileged effect); no proof supplied means INCONCLUSIVE at most. A shared/public proof object downgrades response proof (2026-12-24); state proof is untouched, since sharing an object does not grant the function. |
| `evidence` | Builds the replayable evidence pack for a reportable decision: proof-contract pack (validated before shipping), Markdown/HTML/SARIF artefacts and a standalone multi-leg replay script (owner/admin baseline opt-in, both runs, unauthenticated control; one auto-leg for state-changing findings) reading credentials from environment variables. Hash-only markers, no raw auth. Packs seal a `manifest.json` (SHA-256 per file + chain hash; unsigned by default — integrity, not authenticity — and optionally Ed25519-signed via `verify-pack`, detached signature, env-only private key), may record optional per-run `reproduction.run_timestamps`, and are opened through `internal/safefile` (`O_NOFOLLOW|O_NONBLOCK`, symlink/FIFO swap refusal). |
| `clientreport` | Offline aggregator (`client-report`): evidence packs plus an optional `authz-matrix --json-out` file into one Markdown/HTML client deliverable. Only CONFIRMED, contract-valid packs count as findings; matrix rows are coverage, never added to the count; every operator string is scrubbed and URLs redacted before emission. Each finding carries a pack-integrity label (manifest verified/invalid/absent, signature file present-but-not-verified or absent) ending "pack authenticity is not verified by this report" — there is deliberately no signature-verified state, since no key reaches the aggregator. |

`authz-matrix` runs a plan of read/write/delete/function
checks through the same engines and reports per-check
rows; `proof-contract` validates pack shape offline and
confirms nothing by itself. A check may declare
`"shared_with": ["bob"]` (2026-12-24): when it names the
accessed-as identity the row downgrades to
INCONCLUSIVE/`shared_baseline` with no traffic sent —
sharee access is indistinguishable from unauthorized
access by response alone — while an unknown label
refuses the whole plan before traffic and naming only
other identities changes nothing. The declaration is
operator attestation (a wrong one suppresses a real
finding); `draft-plan` never invents it.

## Client deliverables and triage layer

Built 2026-12-22 (CLI 191–196), all offline, none of
them able to confirm a finding — they package, gate or
triage what the proof core already judged. Their outputs
carry fixed honesty labels (2026-12-24): authenticity is
stated as not verified wherever no pack directory or key
reaches the renderer (client report, evidence index,
matrix report, SARIF, negtest artefacts, taxonomy,
report-lint), and surfaces that interpret verdict + rule
demote a hand-edited CONFIRMED row beside a known
non-confirming rule instead of counting it as a finding:

| Package | CLI | Role |
|---|---|---|
| `bolataxonomy` | `taxonomy` | Operational family classification (direct-object / action-level / graphql-global-id / nested / batch / vertical / unauthenticated) with deterministic precedence; shared-by-design downgrades stay non-reportable. |
| `negtest` (+ `packnegtest`) | `negtest` | Generated negative-authorization CI tests (Go tests, curl script, JSON manifest, optional GitHub Actions workflow) from confirmed findings, with owner positive control. Artefacts carry honesty notes: source-pack authenticity is not verified by the suite, shared/public objects are excluded upstream, and seeded objects must be re-seeded before every run. |
| `reportlint` | `report-lint` | Pre-delivery quality gate: CONFIRMED findings must carry canary proof, second clean run, unauthenticated control, evidence refs and fix text; a known non-confirming oracle rule beside CONFIRMED (or a confirming rule beside a non-confirmed verdict) fails the gate, using the shared proof-contract rule set. `--sarif` export for CI, results labelled `isFinding: false` / `authenticatedFinding: false`. |
| `soft200` (+ `soft200corpus`) | `soft200-judge` | Error-shaped 2xx bodies are enforced, never bypassed; identical-private-body proof needs the distinctiveness bar. Calibration corpus: 80 cases, engine calibration only. |
| `packverify` | `verify-pack` | Evidence-pack integrity: seals/verifies `manifest.json` (tamper/add/remove/rename detection) through `safefile`-safe opens, and can sign/verify a detached Ed25519 signature over the chain hash (`--keygen`/`--sign`/`--signature --pubkey`, private key env-only). Unsigned: integrity, not authenticity; signed: authenticity only under an out-of-band public key. |
| `profilediff` (+ `differ`, `differcorpus`) | `profile-diff` | Content-type normalisation-profile body diff (JSON/HTML/XML/form/text) for triage only — never identical-private-body proof. Calibration corpus: 86 pairs, plus a 42-pair held-out set (2026-12-24). |

Operator guide: [client-deliverables.md](client-deliverables.md);
worked examples: [tutorial.md](tutorial.md) §25.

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

## Mutation round 2 planning

`internal/mutation` round 2 (2026-12-22/23) plans the
orthogonal single-variable mutations round 1 does not:
verb swaps on the same object URL (including `QUERY`,
the safe body-carrying read verb) and content-type
swaps re-encoding the ID fields as form/XML/multipart.
Exchange-level plans (`Round2Plan`, printed redacted by
`round2-plan`, CLI 197) carry concrete bodies for the
replay engine; shape-level plans (`PlanShapeMutations`,
`round2-plan --shape`) work from method/path/body-kind
alone with three safety tiers (read-only /
state-changing / destructive), a per-entry oracle
binding, refusals as data, and a cap that drops the
most dangerous entries first. DELETE-tier entries are
always operator-gated and require cleanup. Planning
only: no round-2 entry has run against a live lab yet.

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
  the default scope is loopback only (`localhost`,
  `127.0.0.1`, `::1`), and scope authorises a host, not
  an endpoint. Writes need the explicit `--allow-writes`
  opt-in, and only `verify-write`/matrix write checks
  are canary-bound — `replay` writes and `verify-action`
  targets are not.
- Only owned test identities are used; no credential
  guessing, no third-party accounts.
- Auth material is never stored in exports and secret
  values are not printed by signals or reports; fuzz
  targets pin the no-leak invariants for the
  value-handling modules. URLs and bodies are recorded
  verbatim, though — a secret in a query string or body
  is in the recording, and pack redaction does not scrub
  arbitrary URL/body secrets. The full threat model and
  its known gaps: [`security.md`](security.md).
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
