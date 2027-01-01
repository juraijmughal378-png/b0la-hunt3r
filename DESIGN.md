# B0LA-HUNT3R — Design

## Thesis
LLM proposes, deterministic execution disposes. The model may suggest where access
control looks weak; only the Oracle (pure code) may declare a finding.

## Pipeline
```
 scope check ──► identity engine ──► ownership map ──► canary planter
                                                              │
        evidence pack ◄── oracle ◄── differ ◄── replay engine ┘
```

## Components
1. **Scope guard** (`scope.py`) — parses the target, enforces the allowlist
   (default: localhost labs). Refuses before any network traffic.
2. **Identity engine** (`identities.py`) — owns sessions for 2–3 provisioned
   accounts (cookie/token auth), keeps them strictly separated, labels every
   artefact with the identity that produced it.
3. **Recorder/crawler** — drives each identity through the app, stores a
   HAR-like request/response log per identity.
4. **Ownership map** (`ownership.py`) — extracts object identifiers from URLs,
   bodies and responses; records object → owning identity. Seeded and
   cross-checked with canaries.
5. **Canary system** (`go/internal/canary`, BUILT 2026-12-14) — 128-bit
   markers, single-owner registry, hash-only reporting. Planting into a
   live app object is app-specific and remains the lab step.
6. **Replay engine** (`go/internal/replay`, BUILT 2026-12-14) — replays identity A's requests using
   identity B's session; mutates identifiers in path, query, JSON body and
   headers. Rate-limited, fully logged. Verb-first (research note,
   2026-12-05): state-changing replays come first — PUT/PATCH/DELETE of
   another identity's objects before GET reads. An empirical taxonomy of
   107 HackerOne BOLA disclosures (Kaur, arXiv:2605.25865, May 2026)
   puts Action-Level Object BOLA — unauthorised state-changing actions
   on another user's objects — at 41.7% of confirmed cases, and
   verb-frequency data (vibe-eval, Nov 2025–Apr 2026) ranks PUT highest,
   then PATCH, GET, DELETE; read-only replay would miss the dominant
   family. (Week 3 built 2026-12-14 after the user lifted the stop; non-destructive
   methods are the default, state-changing replay is explicit opt-in.)
7. **Differ** (`differ.py`) — normalises dynamic content (timestamps, CSRF
   tokens, nonces, ads) before comparing responses, to kill false positives.
8. **Oracle** (`go/internal/oracle`, BUILT 2026-12-14) — a finding exists IFF a cross-identity response
   contains another identity's canary marker or mapped private fields, AND the
   result reproduces on a second clean run. No LLM in this path. Private
   values are extracted from the owner's recorded response
   (`ExtractPrivateValues`: sensitive-field or email-shaped values only,
   request-reflected values excluded) and bound into evidence packs by
   SHA-256 hash, never raw. Live-proven 2026-12-16: crAPI vehicle-location
   read BOLA and Juice Shop address write BOLA confirmed on native labs
   (see labs/verification/live-proof-2026-12-16.md).
9. **Evidence pack** (`go/internal/evidence`, BUILT 2026-12-14) — per finding: original request, replayed
   request, both responses, the oracle verdict, and a standalone replay script.

## Data model (v1)
- `Identity`: label, auth material (kept in memory / local secrets file only).
- `OwnedObject`: id, owner identity, source endpoint, canary marker (optional).
- `Exchange`: one recorded request/response, tagged with its identity.
- `Candidate`: a cross-identity replay whose response differs suspiciously.
- `Finding`: a candidate the Oracle confirmed twice + its evidence pack.

## Non-goals (v1)
- No other vulnerability classes (no XSS/SQLi scanning) — depth over breadth.
- No credential attacks of any kind.
- No testing of targets outside the allowlist.

## Benchmark plan
OWASP crAPI (primary) and OWASP Juice Shop (secondary), head-to-head against
Autorize on identical accounts and time budget, and against Strix (the
general-purpose AI pentesting agent) on the same target — see
`docs/autorize-study.md` and `docs/strix-study.md`. Published metrics:
verified findings, false positives, wall-clock time, and cost (Strix needs a
paid LLM API key; B0LA-HUNT3R costs nothing per run). The numbers go in the
README whatever they are.

## Client deliverables layer (built 2026-12-22)

Downstream of the Oracle, never upstream of it: this layer
packages, gates and regression-tests findings the Oracle has
already confirmed — it creates no finding of its own, and no
LLM sits in any of its verdicts. Detail: `docs/client-deliverables.md`.

- **Taxonomy** (`go/internal/bolataxonomy`, CLI `taxonomy`, 191) —
  classifies a confirmed finding into an operational family
  (direct-object, action-level, GraphQL global-id, nested-object,
  batch-element, vertical-function, unauthenticated-object) with a
  per-family fix. Informed by the 2026 disclosed-BOLA study
  (arXiv:2605.25865); explicitly not that paper's exact scheme,
  and severity hints are triage aids, not CVSS scores.
- **Negative tests** (`go/internal/negtest`, CLI `negtest`, 192) —
  generates Go tests, a curl script, a JSON manifest and
  (with `--workflow`) a GitHub Actions workflow for the client's
  CI. Each case asserts unauthenticated refused, cross-identity
  refused with the canary absent, and owner still succeeding, so
  a broken endpoint cannot pass vacuously. Tokens/canaries come
  from environment variables only; no secret is embedded, and
  existing artefacts are not overwritten without `--force`.
- **Report lint** (`go/internal/reportlint`, CLI `report-lint`,
  193) — deterministic quality gate before a report ships: every
  CONFIRMED finding must carry canary/private-value proof, a
  second clean run, an unauthenticated control, evidence
  references and a fix; shared-by-design objects must be
  downgraded with an analyst note; placeholder and secret-shaped
  text fails (locations redacted, secrets never echoed).
  `--sarif` exports the same issues as SARIF 2.1.0 for CI.
- **Soft-200 judge** (`go/internal/soft200`, CLI `soft200-judge`,
  194) — judges enforcement by body shape, not status/length:
  an error-shaped 2xx body is enforced, never a bypass, while a
  canary in the cross-identity body is a bypass regardless of
  status. Also detects batch endpoints that check ownership only
  on the first array element.
- **Pack verify** (`go/internal/packverify`, CLI `verify-pack`,
  195) — seals an evidence pack with a hash-chain `manifest.json`
  (per-file size + SHA-256, `sha256-chain-v1`) and verifies it,
  re-running the proof contract on `evidence-pack.json`. Unsigned,
  that is integrity against the sealed bytes, not authenticity
  against a full rewrite and re-seal; since 2026-12-24
  `internal/packsign` adds an optional Ed25519 detached
  signature over the chain hash (`verify-pack --keygen/--sign/
  --signature --pubkey`, private key env-only, signature outside
  the pack) — authenticity only under an out-of-band public key.
  `replay.sh` is multi-leg (baseline, both runs, unauthenticated
  control; one auto-leg for state-changing findings), the second
  clean run is bound for REST, GraphQL and BFLA alike, and packs
  may record per-run reproduction timestamps.
- **Profile diff** (`go/internal/profilediff` over
  `differ.DiffAs`, CLI `profile-diff`, 196) — compares two
  recorded bodies under a content-type normalisation profile
  (JSON/HTML/XML/form/text) that masks what legitimately rotates.
  Equality is triage only, never identical-private-body proof.

Honest limits: generated CI tests prove the tested paths stay
enforced, not that untested endpoints are safe; the calibration
corpora pinning these judges (`soft200corpus`, `differcorpus`)
are labelled synthetic fixtures, so corpus scores are not field
precision; and none of this substitutes for the outstanding
third-party GraphQL (DVGA) or real Autorize benchmark runs.

## Module contracts (Week 2 build order)

The Week 2 build implements `identities.py`, `recorder.py` and `ownership.py`
in that order — each module only consumes the contracts of the ones before it.
All data crosses module boundaries as the dataclasses in `models.py`
(`Identity`, `Exchange`, `OwnedObject`); no module passes raw dicts or
unlabelled traffic to another. Every artefact carries the label of the
identity that produced it.

### `identities.py` — loading and holding provisioned accounts (built)

- `load_identities(path: str | Path) -> list[Identity]`
  Reads the YAML identities file (format: `b0la-hunt3r.example.yaml`) and
  returns one `Identity` per entry, in file order, with `label`,
  `auth_headers` and `cookies` populated exactly as configured.
  Raises `IdentityConfigError` when: the file is unreadable or not valid
  YAML; the top level is not a mapping with an `identities` list; fewer than
  2 identities are defined; two entries share a label; a label is empty; or
  an identity has no auth material (both `auth_headers` and `cookies` absent
  or empty). Performs no network I/O.
- `parse_identities(data: object) -> list[Identity]`
  The same validation applied to already-parsed YAML data; `load_identities`
  is a thin file-reading wrapper around it.
- `IdentityConfigError(Exception)` — the only exception this module raises
  for bad input, so callers can catch configuration problems in one place.

Consumed by: the recorder (one `Identity` per recording session) and the CLI.
Nothing downstream reads the YAML file itself.

### `recorder.py` — per-identity traffic capture (built)

- `Recorder.__init__(self, identity: Identity, scope: Scope) -> None`
  Binds one identity to one recorder. The recorder owns an HTTP session
  pre-loaded with `identity.auth_headers` and `identity.cookies`; sessions
  of different identities are never mixed. `scope` is the `Scope` guard
  from `scope.py`.
- `Recorder.request(self, method: str, url: str, *, headers: Mapping[str, str] | None = None, body: str = "") -> Exchange`
  Calls `scope.check(url)` first — an out-of-scope URL raises
  `OutOfScopeError` before any traffic is sent. Sends the request with the
  identity's session (per-request `headers` are merged over the session
  headers), appends exactly one `Exchange` to the recording, and returns it.
  The returned `Exchange` has `identity_label` set to this recorder's
  identity, plus the final `method`, `url`, response `status`,
  `request_body` and `response_body` as sent/received.
- `Recorder.exchanges(self) -> list[Exchange]`
  Returns a copy of this identity's recorded exchanges, in the order they
  were made. One recorder only ever returns its own identity's exchanges.
- `Recorder.export(self, path: str | Path) -> None`
  Writes the recording as HAR-like JSON: a list of objects with the
  `Exchange` fields (`identity_label`, `method`, `url`, `status`,
  `request_body`, `response_body`). Auth material is never exported —
  headers and cookies stay out of the file.
- `load_exchanges(path: str | Path) -> list[Exchange]`
  Reads a file written by `Recorder.export` back into `Exchange` objects,
  so ownership building and benchmarking can run offline on recordings.
- `load_har(path: str | Path, identity_label: str) -> list[Exchange]`
  (Added 2026-12-04, off-plan extra.) Imports a real HAR 1.2
  capture (Chrome DevTools, Burp, mitmproxy) as exchanges labelled
  `identity_label`. HAR has no identity concept — the caller
  asserts which provisioned account produced the capture (one
  browser profile per account, exported separately). Only the
  `Exchange` fields are imported; the capture's headers and
  cookies, where its auth material lives, are dropped by
  construction, exactly as `export` drops them. Base64-encoded
  response bodies are decoded; entries lacking a method/URL/status
  are skipped; a file without `log.entries` raises ValueError.
  Paired with the module-level `dump_exchanges(exchanges, path)`
  (which `Recorder.export` now delegates to) and the
  `import-har` CLI subcommand, any HAR source feeds the existing
  offline pipeline unchanged.

Consumed by: `ownership.py` (takes `Exchange` lists) and the replay engine
(Week 3, replays from recorded exchanges).

### `ownership.py` — object → owner mapping (built)

- `extract_object_ids(exchange: Exchange) -> list[str]`
  Pure function. Extracts candidate object identifiers from one exchange:
  ID-shaped path segments and ID fields in JSON request/response bodies
  (e.g. `id`, `*_id`, UUIDs). Returns them deduplicated, in first-seen
  order. Makes no ownership claim by itself.
- `extract_object_refs(exchange: Exchange) -> list[ObjectRef]`
  The family-carrying form of `extract_object_ids` (added 2026-12-03,
  off-plan extra). Each ref pairs an ID with the family it is claimed
  in and a fingerprint of the object's own content. Path-segment IDs
  carry the endpoint family (content = the response body). Body IDs
  carry the endpoint family plus `#` and the JSON field path they were
  found at — `vehicle/vehicles#vehicles.owner_id` — so nested IDs
  naming different kinds of sub-objects in one response do not
  collide in a single list family (content = the containing JSON
  object). `extract_object_ids` is the bare-ID view of the same walk.
- `OwnershipMap.__init__(self) -> None` — an empty map.
- `OwnershipMap.observe(self, exchange: Exchange) -> list[OwnedObject]`
  Learns from one exchange recorded under the identity that made it: every
  object ID extracted from the exchange is recorded as owned by
  `exchange.identity_label`, with `source_endpoint` set to
  `"<METHOD> <url>"`. Returns only the `OwnedObject`s this call newly
  learned. An object ID already attributed to a different identity
  *in the same endpoint family* is a conflict: the first owner is kept
  and the conflict is left visible via `conflicts()` rather than
  silently overwritten. The same bare ID attributed to a different
  identity in a *different* family is cross-collection ID reuse, not
  a conflict — both attributions are kept (see `ambiguous_ids()`).
  Body-extracted IDs are claimed in per-field families (see
  `extract_object_refs`), not the bare endpoint family. A 2xx GET
  also feeds shared-object detection (see `is_shared`).
- `OwnershipMap.register(self, obj: OwnedObject) -> None`
  Inserts a pre-built `OwnedObject` directly — used by the canary system
  (Week 3) to seed the map with planted objects whose `canary_marker` is
  set. Registering an ID already owned by another identity in the same
  endpoint family is a conflict, handled as in `observe`.
- `OwnershipMap.owner_of(self, object_id: str) -> str | None`
  Returns the first-seen owning identity's label, or `None` if the
  object is unknown. Only meaningful for unambiguous IDs — when
  `ambiguous_ids()` names the ID, use `owner_of_at` instead.
- `OwnershipMap.owner_of_at(self, object_id: str, endpoint: str) -> str | None`
  Returns the owner of the object within `endpoint`'s family, or
  `None` if the map has no such attribution. This is the lookup the
  Oracle trusts for reused bare IDs.
- `OwnershipMap.objects_owned_by(self, owner_label: str) -> list[OwnedObject]`
  All objects attributed to one identity, in first-seen order.
- `OwnershipMap.all_objects(self) -> list[OwnedObject]`
  Every known object, in first-seen order.
- `OwnershipMap.conflicts(self) -> list[tuple[str, str, str]]`
  `(object_id, kept_owner_label, rejected_owner_label)` for every
  *true* ownership conflict seen so far: the same object ID claimed
  by two identities within one endpoint family. The Oracle treats
  conflicted objects as unusable evidence.
- `OwnershipMap.ambiguous_ids(self) -> dict[str, list[tuple[str, str]]]`
  Bare IDs attributed to different identities in different endpoint
  families: `{object_id: [(family, owner_label), ...]}`, pairs in
  first-seen order. This is cross-collection ID reuse, not a
  conflict — each (family, ID) attribution is sound — but the bare
  ID is unusable as evidence on its own. An ID owned by a single
  identity across several families is unambiguous and absent here.
  (Added 2026-12-03, off-plan extra: the lab maps showed the old
  conflicts() drowning in reuse — see
  `docs/lab-ownership-findings.md`.)
- `OwnershipMap.is_shared(self, object_id: str, endpoint: str | None = None) -> bool`
  True when two different identities fetched the same (family, ID)
  with a 2xx GET and received identical content for that object —
  the response body for a path ID, the containing JSON object for a
  body-extracted ID. Such an object is public/shared content, not
  one identity's private object. With `endpoint` given, only that
  endpoint's family (and its per-field families) counts; without
  it, any family counts. A shared object may still carry a recorded
  conflict (first-owner-wins is unchanged) — `is_shared` is the
  separate signal that explains the conflict. (Added 2026-12-03,
  off-plan extra.)
- `OwnershipMap.shared_objects(self) -> list[OwnedObject]`
  Every object marked shared (see `is_shared`), in first-seen
  order. Evidence logic excludes these: both identities were
  supposed to be able to read them.
- Representation-tolerant shared marking (amendment, 2026-12-04,
  off-plan extra). The identical-digest rule above misses public
  objects whose representations *differ* between identities — the
  documented case is crAPI's community posts: the list
  representation changed between alice's fetch and bob's (a
  comment was added; timestamps are serialised at different
  precision), so alice's own public post was never marked shared
  and bob's legitimate read of it classified as a
  `policy_violation`. `ObjectRef.core_projection` is the fix: for
  body-extracted IDs, the containing object flattened to its
  scalar leaves (dicts descended to depth 4, lists not descended,
  paths `_`-joined so nested `author.id` and flat `author_id`
  land on the same key), with volatile bookkeeping leaves
  (timestamps `*_at` in snake or camelCase, counters `*_count`,
  `count`/`views`/`likes`/`downloads`/`timestamp`) removed. When
  a *different* identity's fetch of the same (family, ID) carries
  an **exactly equal** core, the object is marked shared.
  Equality is the whole rule, deliberately: a subset rule was
  built first and rejected the same day, because a server that
  strips a private field when answering a non-owner produces
  exactly a subset — the bundled sample export's genuine leak
  (bob receives alice's thing with `owner_email` stripped) was
  reclassified as shared by it. A core requires at least two
  non-ID scalar leaves, so a bare `{id: …}` slice can never match
  on the ID alone. Validation (2026-12-04,
  `labs/validate_access_matrix.py` on the saved recordings):
  crAPI shared objects 32 -> 33, `policy_violation` verdicts
  3 -> 2 (the post-token artefact resolved; the two remaining
  verdicts are the documented artefacts of other classes — the
  `video_id` 0 sentinel and the cross-family bare ID 3), Juice
  Shop unchanged.
- Shared-conflict split (amendment, 2026-12-05, off-plan extra, Go
  only — the Python side is the frozen reference). `Conflicts()` still
  returns every conflict, but `analyze` now splits the count: a
  conflict whose object is marked shared is printed under
  "shared-object conflicts (public content, not BOLA targets)" and
  excluded from the target list, because the evening live run showed
  the raw count drowning the signal — 46 conflicts on Juice Shop's
  public product list, all of them shared. The split is a label, not
  a filter: `SharedConflicts()` / `NonSharedConflicts()` partition
  `Conflicts()` exactly. The family stored on a conflict is the first
  recorded one (path refs are extracted before body refs, so it is
  the path family); the check is conservative in that direction — a
  path family is shared only when whole response bodies match, which
  also makes every body family shared, while a body family shared on
  core projection alone never hides a conflict whose path family
  differs. Live verification (2026-12-05, after a lab restart):
  crAPI 27/27 conflicts shared, Juice Shop 46/46 shared, 0
  `policy_violation` verdicts on the public seeds — correct, since
  no finding exists without proof. Benchmarks added the same day
  (`BenchmarkObserve` ~83 ms for a 500-exchange map build,
  `BenchmarkExtractObjectRefs` ~0.78 ms per 50-object list,
  `BenchmarkRecordAll` ~0.80 ms for 10 URLs x 2 identities on
  loopback; first numbers on this VM, the baseline for the speed
  requirement).

Consumed by: the canary system and replay engine (Week 3 — they take target
objects from `objects_owned_by` / `all_objects`) and the Oracle (Week 4 —
ownership plus canary markers are its ground truth).

## Off-plan extras

Modules built outside the week-by-week plan, from the extra-research
session of 2026-12-03
(`~/workspace/research_notes/bola-extra-research-20261203/report.md`).
They follow the same rules as planned modules: dataclasses from
`models.py` across every boundary, scope checked before any traffic,
deterministic verdicts only.

### `massassign.py` — property-level authorisation prober (extra, built 2026-12-03)

Tests OWASP API3:2023 (BOPLA) write side — mass assignment (CWE-915):
whether an update endpoint binds properties the server should own
(`role`, `is_admin`, `balance`, …) when they are injected into a
legitimate update of the identity's *own* object. The verdict is the
project's canary discipline applied to properties: plant a unique
value, re-read the object, compare.

- `new_run_marker() -> str` — a unique per-run marker (`b0la-<hex>`);
  planted string values carry it, so a value found on re-read can only
  have come from this run's injection.
- `default_probes(run_marker: str) -> list[PropertyProbe]` — the
  default candidate privileged properties: string fields planted with
  the marker, boolean fields planted with `True`, numeric fields
  planted with a distinctive marker-derived integer. Field names are
  unique within the list.
- `MassAssignProber.__init__(self, recorder: Recorder) -> None` —
  bound to one identity's recorder; every request it makes (injected
  updates and verification re-reads) goes through that recorder, so
  each is scope-checked and recorded under the identity.
- `MassAssignProber.probe(self, update: Exchange, reread_url: str, probes: list[PropertyProbe] | None = None) -> list[PropertyProbeResult]`
  `update` is a recorded POST/PUT/PATCH exchange with a JSON object
  body, made by the prober's identity against its own object;
  `reread_url` is a GET endpoint returning that object as JSON. A
  baseline re-read is taken first; then each probe resends the update
  with one property injected and re-reads the object. Returns one
  `PropertyProbeResult` per probe, in probe order, with verdict
  `"stored"` (planted value persisted on re-read), `"not_stored"`
  (update accepted, planted value absent or different), `"rejected"`
  (update refused, 4xx), or `"inconclusive"` (verification impossible:
  the field already held the planted value at baseline, or the
  verification re-read failed). Raises `ValueError` when no verified
  verdict is possible at all: the exchange belongs to a different
  identity, the method is not an update method, the update body is not
  a JSON object, or the baseline re-read does not return the object
  with status 200. An out-of-scope URL raises `OutOfScopeError` via
  the Recorder before any traffic.
  Field lookup on re-read is a depth-limited recursive search, so
  wrapped responses (`{"data": {...}}`) verify the same as bare ones;
  value comparison is type-strict for booleans (a JSON `1` never
  confirms a planted `true`) and numeric across int/float.
  A `"stored"` result is a verified probe outcome, not yet a
  `Finding` — the Oracle (Week 4) decides, under the same second-run
  reproduction rule as every other class.

Supporting change: `Recorder.identity_label` (read-only property) was
added so consumers can enforce the own-objects rule without touching
recorder internals.

Live verification (2026-12-03; diagnosis corrected the same day):
the prober ran end-to-end against both labs through the real
Recorder/scope/identity stack. On crAPI, the community-post route
answers PUT with 405 in this build, so every probe was `"rejected"`.
On Juice Shop, `PUT /api/Users/:id` likewise returned 401 for all
17 default probes — at first attributed to the runtime, but the
app's own source (`build/server.js`) shows that route is mounted
with `security.denyAll()`: an express-jwt middleware keyed with a
random secret, so it refuses every caller *by design*, and the
RS256 token fails key decoding inside it (`DECODER
routines::unsupported`). RS256 auth itself is healthy on the stock
Node 24 runtime — `GET /api/Users/:id` under `isAuthorized()`
returns 200 with alice's token. The prober was therefore re-run
the same day against a genuine self-update surface,
`PUT /api/Addresss/:id` (alice's own address, created via
`POST /api/Addresss`): all 17 default probes were accepted (200)
and classified `"not_stored"` — the binder ignores properties the
model does not own — and an added `UserId` probe (planted with
bob's id: an owner-reassignment attempt) was also `"not_stored"`,
because the `appendUserId` middleware overwrites `UserId` from
the caller's token before the handler runs. No `"stored"` verdict
has been observed live yet; the stored path remains covered by
unit tests against a faithful in-memory API. One lookup quirk
observed live: for the `status` probe, the re-read matched the
response envelope's own `status` field rather than an object
field — the verdict was unaffected, but the differ/oracle work
should treat envelope fields with care.

Re-checked 2026-12-04 on the fresh post-reset labs via the saved
driver `labs/probe_massassign.py` (18 probes per surface: the 17
defaults + the `UserId` owner-reassignment probe): Juice Shop
`PUT /api/Addresss/:id` — 18/18 `"not_stored"`; crAPI `PUT
/community/posts/:id` — 18/18 `"rejected"` (405). Still 0
stored live; the documented verdicts reproduce exactly on the
fresh databases.

### `sessionvalues.py` — session-value extraction & substitution (extra, built 2026-12-03)

Research candidate #2: Burp Auth Analyzer's *parameter
auto-extraction*, the technique Autorize lacks. Values bound to a
session (CSRF tokens, nonces, one-time form tokens) are harvested
from an identity's own responses and substituted into its replayed
requests, so replays stop failing for stale-token reasons and any
remaining failure is authorisation signal. Pure and deterministic:
no network I/O, inputs are never mutated, and all data crosses the
boundary as `models.py` dataclasses (`Exchange` in, `SessionValue`
and refreshed `Exchange` out). One store serves one identity —
substituting across identities would plant one session's tokens
into another's requests, the confusion this module exists to
remove. The replay engine (Week 3) is the intended consumer: it
will refresh a recorded exchange through the *replaying*
identity's store before sending it through that identity's
Recorder.

- `is_session_field(name: str) -> bool`
  Conservative name matching: the name is normalised (lowercased,
  non-alphanumerics stripped) and must contain a session marker
  (`csrf`, `xsrf`, `nonce`) or be a known session field
  (`authenticitytoken`, `requestverificationtoken`, `formtoken`,
  `sessiontoken`, …). A bare `token` never matches — bearer/auth
  tokens are identity material owned by the identity engine.
- `SessionValueStore.__init__(self) -> None` — an empty store.
- `SessionValueStore.observe(self, exchange: Exchange) -> list[SessionValue]`
  Scans the exchange's response body — JSON (depth-limited
  recursive walk) and HTML (`<input>` values, `<meta>` content) —
  for session fields with scalar values. The newest value wins;
  returns only the values this call newly learned or changed,
  each with `source_endpoint` set to `"<METHOD> <url>"`.
- `SessionValueStore.learn(self, exchanges: list[Exchange]) -> list[SessionValue]`
  `observe` over a whole recording, in order.
- `SessionValueStore.value_of(self, name: str) -> str | None`
  Current value for a field name, matched normalised
  (`CSRF-Token` finds a value learned as `csrf_token`).
- `SessionValueStore.all(self) -> list[SessionValue]`
  Every stored value, in first-seen order.
- `SessionValueStore.substitute(self, exchange: Exchange) -> Exchange`
  Returns a copy of the exchange with session-bound fields in the
  URL query and request body (JSON or form-encoded) refreshed
  from the store, matched by normalised name. Unknown fields and
  non-session fields pass through untouched; the input is never
  mutated; identity label, method, status and response body are
  carried over unchanged — labelling and sending stay with the
  replay engine and Recorder.
- `extract_session_values(exchanges: list[Exchange]) -> list[SessionValue]`
  Offline convenience: learn a whole recording and return the
  final value of every session field it contained.

### `coverage.py` — OpenAPI-spec-driven coverage (extra, started 2026-12-03)

Research candidate #4 (the AuthProbe axis): diff the app's own
operation inventory against recorded traffic, so coverage is
measured instead of assumed. Pure and deterministic — parsing
and matching only, no network I/O. The spec itself is an input:
crAPI's services expose no spec endpoint (the identity JAR ships
no springdoc, verified by inspection), so the lab uses the
canonical spec from the upstream OWASP/crAPI repository, saved
at `labs/specs/crapi-openapi-spec.json`.

- `load_spec(path: str | Path) -> dict`
  Reads a JSON (or YAML) OpenAPI file; raises `ValueError` when
  it does not parse to a mapping with a `paths` object.
- `spec_operations(spec: dict) -> list[Operation]`
  Every declared operation as an `Operation` (method, path
  template, operationId when present), sorted by (path, method).
- `operation_for_url(operations: list[Operation], method: str, url: str) -> Operation | None`
  Matches a concrete request onto a template: method equal
  (case-insensitive), path equal segment-for-segment with
  `{param}` accepting any single segment. Ties break toward
  fewer parameters, then longer paths — literal routes beat
  parameterised ones. `None` means traffic the spec does not
  declare (or a spec that has drifted from the app).
- `coverage_report(operations: list[Operation], exchanges: list[Exchange]) -> list[OperationCoverage]`
  Per operation, in spec order: the sorted labels of identities
  that exercised it and the total matching exchange count.
- `uncovered_operations(operations: list[Operation], exchanges: list[Exchange]) -> list[Operation]`
  The operations no recorded exchange matched — the gaps a
  spec-driven run should drive next.

Measured live (2026-12-03): against the crAPI spec's 44
operations, the first alice/bob recordings covered 4. The
expanded recording run (`labs/record_coverage.py`, same day)
drove both identities through every remaining operation the live
APIs genuinely allow: **24 of 44 operations are now covered, each
by both identities** — all of community, the identity vehicle and
dashboard routes, forget-password, and the workshop shop/mechanic/
management flows. The OwnershipMap built from these recordings
holds 78 objects (alice 51, bob 27). The 20 uncovered operations
are listed with their reasons in `labs/README.md`: credential-body
flows that Recorder exports must never carry (login, check-otp —
both verified live with a raw client instead), binary multipart
uploads the text-body Recorder cannot send (pictures, videos, and
the video operations that depend on an owned upload), account-
creating signups outside the two provisioned identities, the
emailed-token logins no spec operation issues a token for, the
email-change round trip, server-side receive_report, and the
by-id order read, whose server-side external call stalls in this
environment. The gap is the module's point: it is now a number,
not an impression.

### `accessmatrix.py` — expected-access matrix with policy verdicts (extra, built 2026-12-03)

Research candidate #5 (the AuthMatrix axis). AuthMatrix's
expected-access matrix is written by hand and its oracle is a
human-written response regex; here the matrix is *derived* from
the OwnershipMap — the ground truth already exists — and the
verdict replaces the regex with the project's content-presence
discipline: a success status alone never confirms anything.

- `build_access_matrix(ownership: OwnershipMap, identities: list[str] | None = None, overrides: list[PolicyOverride] | tuple[PolicyOverride, ...] = ()) -> AccessMatrix`
  One `AccessExpectation` per (identity, object): the owner is
  "allowed" (basis "owner"); a shared/public object is "allowed"
  for every other identity too (basis "shared"); any other
  identity is "denied" (basis "non-owner"). `identities` defaults
  to every identity the map has evidence about — owners first,
  then the parties of recorded conflicts; a caller that knows
  its full roster passes it explicitly. A `PolicyOverride`
  (identity, object, expected — object "*" means every object)
  replaces the derived cell with basis "override"; an
  exact-object override beats the identity-wide one. Raises
  ValueError for an override whose expected is not "allowed" or
  "denied". Identical cells (a bare ID the map holds in several
  families of one endpoint) are stored once.
- `AccessMatrix.identities(self) -> list[str]` — every identity
  with at least one expectation, first-seen order.
- `AccessMatrix.expectations(self) -> list[AccessExpectation]` —
  every cell, in build order.
- `AccessMatrix.expectation_for(self, identity_label: str, obj: OwnedObject) -> AccessExpectation | None`
  The cell for one pair, or None when there is none — or when
  cells disagree (a bare ID held under one source endpoint with
  different owners in different families is genuinely ambiguous;
  no expectation is invented for it).
- `AccessMatrix.expected(self, identity_label: str, object_id: str, endpoint: str | None = None) -> str | None`
  "allowed" / "denied" aggregated over the pair's cells; None
  when uncovered or when the cells disagree. `endpoint` is an
  object's `source_endpoint` and restricts the lookup to that
  exact object — the form to use for ambiguous bare IDs.
- `response_contains_object(obj: OwnedObject, exchange: Exchange) -> bool`
  Whether the exchange's response actually carries the object's
  content: the canary marker, when the object has one; otherwise
  the object's ID extracted from the response *body* in the
  object's own family context (a per-field sub-family ref, or a
  bare-family ref when the ID is not already a segment of the
  request URL). A 2xx whose body never identifies the object —
  empty shell, metadata-only, error payload — does not count.
- `classify_access(matrix: AccessMatrix, obj: OwnedObject, *, identity_label: str, status: int, content_returned: bool) -> AccessVerdict`
  Pure policy check. Expected denied + 2xx + content present is
  "policy_violation" — the BOLA signal: a non-owner actually
  received the object. Expected denied + a clean refusal
  (401/403/404) is "as_expected", as is expected allowed + 2xx +
  content present. Everything else — 2xx without the content,
  errors, redirects, expected access refused, or no expectation
  for the pair — is "inconclusive". A "policy_violation" verdict
  classifies one observed access; it is not yet a `Finding` —
  the Oracle (Week 4) decides, under the second-run
  reproduction rule.
- `verdicts_for_exchange(matrix: AccessMatrix, ownership: OwnershipMap, exchange: Exchange) -> list[AccessVerdict]`
  Classifies every map-known object one recorded exchange
  touched, for the identity that made it: one verdict per
  distinct extracted object ID, first-seen order; unknown
  objects are skipped (no ground truth, no verdict).

Validation (2026-12-03, `labs/validate_access_matrix.py`,
offline on the saved recordings; no live traffic): crAPI's map
(95 entries, 79 distinct (object, endpoint) pairs) yields 158
expectations — 79 per identity: 79 owner, 62 non-owner, 17
shared; 96 allowed, 62 denied. Classifying all 50 saved crAPI
exchanges produced 99 verdicts: 93 "as_expected", 2
"inconclusive", 4 "policy_violation". Juice Shop: 16 entries,
10 distinct pairs, 20 expectations (10 owner, 10 non-owner, 0
shared); all 10 saved exchanges classified "as_expected".
The 4 crAPI "policy_violation" verdicts were each traced in the
recordings, and none is a genuine leak of a private object:
one is the documented `video_id` 0 sentinel in bob's own
dashboard; two are public community-post identifiers in the
public posts/recent feed (one is in fact bob's own vehicle UUID
embedded in his public post; the other is alice's public post
ID) — flagged because shared-marking requires identical
containing content and the list representations differed
between the recordings; one is the public workshop product
catalogue under the heavily reused bare ID 4, where the map
holds several attributions and the verdict's candidate was
alice's product-creation claim (the same product is attributed
to bob in the products-list family). The 2 "inconclusive"
verdicts are order-creation POSTs whose responses did not echo
the product's identifying content. Stated plainly: the matrix
flagged every case where an object attributed to one identity
appeared in the other's response; each flag traces to a map
artefact already documented in
`docs/lab-ownership-findings.md` (sentinel values, public-list
embedding, bare-ID reuse), not to private data exposure in the
recordings.

Re-validated 2026-12-04 after the lab reset and workshop repair
(`labs/validate_access_matrix.py` on the restored 50-exchange
set): 111 map entries, 178 expectations (89 per identity: 89
owner, 62 non-owner, 27 shared), 118 verdicts — 113
"as_expected", 2 "inconclusive" (the same order-creation POSTs),
3 "policy_violation", all three the known artefacts (the
`video_id` 0 sentinel, a public post in the recent feed, the
public product catalogue under bare ID 3). Juice Shop unchanged:
20 expectations, all 10 exchanges "as_expected". Re-run again
the same day after a second VM replacement wiped the lab a
second time (102 map entries, 172 expectations): 106
"as_expected", 6 "inconclusive", 3 "policy_violation" (the same
three artefacts). The 4 extra "inconclusive" verdicts are the
bare vehicle row ids 1 and 6 in the vehicles list, seen by both
identities — the map holds those ids under several families, so
the matrix honestly reports no expectation for the pair instead
of inventing one.

### `exposure.py` — excessive data exposure detector (extra, built 2026-12-04)

The API3:2023 read side, completing the class `massassign.py`
covers on the write side. Research trigger: apiguard-cli's
passive response analysis (see the goal's hidden research notes,
`bola-extra-research-20261204.md`). Pure and offline: it scans
`Recorder` exports against the OpenAPI spec — no new requests,
no values stored or printed (findings name field paths only).

- `scan_exchanges(exchanges: list[Exchange], spec: dict | None) -> ExposureReport`
  For each 2xx JSON response: resolve the operation with
  `coverage.operation_for_url`; when the spec declares a
  response schema for that operation + status, diff the
  response's field paths against the schema's declared fields
  (`declared_field_pairs`, following `$ref`s, `allOf` merges,
  `oneOf`/`anyOf` unions, array items under `[*]`) — every
  present-but-undeclared field is an `ExposureFinding` of kind
  `undeclared_field` (`declared=False`). Independently, every
  field whose name marks it sensitive (`is_sensitive_name` —
  whole-token matching on snake_case/camelCase tokens, so
  `author` never trips `auth` and `shipping` never trips `pin`)
  is a `sensitive_field` finding, with `declared` True when the
  spec declares it ("exposed by design"), False when it does not,
  and None when no schema exists to judge by. Without a spec
  (`spec=None`) only the sensitive-name scan runs. Findings are
  deduplicated by (operation, field path, kind), tracking the
  identities that showed the field and the occurrence count.
  Non-2xx and non-JSON exchanges are counted as skipped, never
  judged.
- `ExposureReport` — `findings`, `scanned`, `skipped_non_2xx`,
  `skipped_non_json`, `operations_without_schema` (operations
  whose responses the spec does not describe at all).

Validation (2026-12-04, `labs/validate_exposure.py`, offline on
the saved recordings after the lab reset and the workshop repair;
50 crAPI exchanges, 10 Juice Shop exchanges): crAPI — 46
findings (45 `undeclared_field`, 1 `sensitive_field`). The shape
of the result is spec drift, not a leak: 25 of the 45 undeclared
fields come from one operation, `GET
/community/api/v2/community/posts/recent`, whose actual payload
(pagination fields plus full author objects with email/nickname
and nested comments) the spec's `Post` schema never declares;
the workshop list endpoints contribute the same pattern (the
spec declares no pagination envelope — `count`, `next_offset`,
`previous_offset` — and no `transaction_id` on order responses).
The single `sensitive_field` is `[*].pincode` on `GET
/identity/api/v2/vehicle/vehicles` — and it is *declared*: crAPI's
own spec requires the pincode in the vehicle representation, so
the vehicle pincode (a credential-like value) is returned by
design in a read response. Juice Shop — 0 findings over 10
exchanges (sensitive-name scan only; no spec on file). Two
exchanges were skipped as non-2xx and two as non-JSON, both
counted in the report, never silently dropped.

### `jwtclaims.py` — passive JWT claim inventory (extra, built 2026-12-04)

The in-lane piece of the 2026-12-03 extra-research candidate #8.
Active JWT forgery stays rejected (credential-attack territory,
a non-goal). This module only *reads* each identity's own token
— the token login already issued — and inventories which claims
it carries.

- `decode_jwt(token: str) -> tuple[dict, dict] | None` — (header,
  payload) without signature verification (passive inspection of
  our own token); None for anything that is not a three-segment
  JSON JWT.
- `inventory_for_identity(identity: Identity) -> JwtClaimInventory | None`
  Reads the bearer token from the identity's auth headers or its
  `token` cookie. Records claim *names* and JSON types only —
  never values — expanding object-valued claims to dotted paths
  (`data.role`, `data.email`) so authorisation weight hiding in
  a nested object is still inventoried. `authz_claims` are the
  claims carrying authorisation weight (`role`, `scope`,
  `permissions`, `tenant`, admin flags, matched on the leaf
  name); `id_claims` identify the subject (`sub`, `user_id`,
  `id`, `email`, …). Also records the header `alg` and whether
  the token carries an `exp`.
- `compare_inventories(inventories) -> dict` — `differing_claims`
  (present in some identities but not all, or with a different
  JSON type), `shared_authz_claims`, `no_expiry` (identities
  whose token carries no `exp`).

Live lab inventories (2026-12-04, via `b0la-hunt3r jwt-claims`):
crAPI tokens are RS256 with claims `exp`, `iat`, `role`, `sub` —
`role` is the shared authorisation-weight claim, no claim
differs between alice and bob, both tokens carry expiry. Juice
Shop tokens are RS256 with claims `bid`, `data.*`, `iat` and
**no `exp`** — neither identity's token expires. The `data`
object embeds the full user record as claims, including claim
names `data.password` and `data.totpSecret` — the token carries
the user's password hash and TOTP secret (names only are
recorded here; values are never read out). That is Juice Shop's
own design in this lab build, documented as a lab observation,
not a finding against a live target.

### `depgraph.py` — spec dependency graph (extra, built 2026-12-04)

The apiguard axis from the same research session: infer the
producer -> consumer graph from the OpenAPI spec so the replay
engine (Week 3) knows which operation creates the identifiers
another operation consumes.

- `producer_id_fields(spec: dict, operation: Operation) -> set[str]`
  The id-like field names an operation's 2xx response declares
  (leaf names; `posts[*].id` counts as `id`): a name that
  normalises to `id` or `uuid`, or ends in `id`.
- `build_dependency_graph(spec: dict) -> DependencyGraph`
  An edge (producer, consumer, via, id_field) exists when the
  producer's response declares an id-like field, the consumer's
  path has a `{param}`, the producer's path starts (segment-wise)
  with the consumer's path up to its first parameter (the shared
  collection prefix), and the parameter matches the id field
  (same normalised name, or a `*id` parameter against `id` /
  `uuid`). A `GET` list operation counts as a producer — its
  items are identifiers. `DependencyGraph.unresolved` lists the
  parameterised operations no producer feeds: identifiers for
  those must come from recorded traffic, not the spec.

Validation (2026-12-04, `labs/validate_depgraph.py`, crAPI spec):
**22 edges, 1 unresolved consumer**. The edges cover the
collections that matter — posts (`POST /community/posts` ->
`GET /community/posts/{postId}`, plus the recent-list and
comment routes feeding the same consumer), videos, vehicles
(the `GET /vehicle/vehicles` list feeding `GET
/vehicle/{vehicleId}/location` via `uuid`), and orders. The one
unresolved consumer is `DELETE
/identity/api/v2/admin/videos/{video_id}`: it lives under the
`admin` collection prefix while its identifiers come from the
`user` videos collection, so the spec gives no link — the
replay engine must learn those ids from traffic. Juice Shop
ships no spec for its main API (its `swagger.yml` covers only
the 1-operation B2B `/orders` endpoint), so there is no Juice
graph to validate.

### `idanalysis.py` — identifier-format analysis (extra, built 2026-12-04)

From the second extra-research round of 2026-12-04
(`~/workspace/research_notes/bola-extra-research-20261204/report.md`).
How guessable an object ID is decides how a BOLA is exploited:
dense sequential integers can be enumerated by counting, UUIDs
cannot — the ID must leak first. That is prioritisation signal
for the analyst, never a finding.

- `profile_families(ownership: OwnershipMap) -> list[IdFamilyProfile]`
  One profile per endpoint family in the map. Families the map
  keys by extraction route (`<family>#<field path>`) are merged
  back into their base family. `OwnershipMap.families()` (added
  with this module) exposes family -> sorted object IDs.
- `profile_family(family: str, ids: list[str]) -> IdFamilyProfile`
  The dominant shape (uuid / hex / token / short / numeric /
  other; a shape needs 60% of the family, else `mixed`). A
  numeric family is `sequential` — and `predictable` — only when
  at least 3 integers are observed and they fill at least half
  their span; sparse integers stay `numeric` with a note that
  enumeration is plausible, not proven. Non-sequential families
  get a rough entropy estimate (pooled per-character Shannon
  entropy x median length). Pure statistics over already-observed
  IDs: no traffic, no guessing.

Validation (2026-12-04, `ids` over the saved lab recordings):
Juice Shop's `api/Addresss` families profile as small integers
(2 observed, `numeric` — the tool declines to call 2 points
sequential); crAPI's community post IDs profile as `token`, and
the posts families show `mixed` where vehicle UUIDs referenced
inside author blocks are extracted into the same family — the
profile reports the mixture instead of hiding it.

### `specsecurity.py` — OpenAPI security-scheme inventory (extra, built 2026-12-04)

Same research round. SpecGuard's measurement over 272 public
specs found roughly half of endpoints in specs that leave
authentication undeclared; undeclared is not unprotected, it is
*unwritten* — the reviewer cannot tell a deliberate public
endpoint from a forgotten one. This module inventories the
paperwork only; it reads the spec, never the network.

- `security_schemes(spec: dict) -> dict[str, str]`
  The `components.securitySchemes` definitions as one-line
  descriptions (`http/bearer (JWT)`, `apiKey header X-Api-Key`).
- `spec_security_inventory(spec: dict) -> list[OperationSecurity]`
  Per operation: `secured` (own `security` requirement),
  `public` (explicit `security: []`), `global` (inherits the
  top-level requirement), or `undeclared` (neither writes
  anything down). Schemes come from the first requirement
  alternative.
- `dangling_scheme_references(spec: dict) -> list[str]`
  Scheme names some requirement references but the spec never
  defines.

Validation (2026-12-04, crAPI spec): 44 operations — **35
secured, 9 explicitly public, 0 undeclared**; the 9 public are
exactly the auth flows (login, signup, OTP checks,
forget-password, token logins, mechanic signup) plus
`GET /workshop/api/mechanic/receive_report`, the server-called
endpoint the coverage work already knew could not be recorded
as a user. The inventory matches the lab ground truth.

## CLI — `cli.py` (built 2026-12-03)

The front end wires the built modules into one-command flows. The
Week 1 surface is unchanged: no arguments prints the banner and a
status summary; a bare target argument is scope-checked through
`scope.Scope` and refused with exit 2 when out of scope.

- `b0la-hunt3r validate-config <file>`
  Loads the file through `identities.load_identities` and prints
  the identity labels plus the *names* of each identity's auth
  headers and cookies. Values are never printed. An invalid file
  prints the `IdentityConfigError` and exits 2.
- `b0la-hunt3r analyze <export.json> [more exports...]`
  The flagship flow: load every export with
  `recorder.load_exchanges`, observe all exchanges into an
  `OwnershipMap`, derive the matrix with
  `accessmatrix.build_access_matrix`, and classify every exchange
  with `accessmatrix.verdicts_for_exchange`. The report prints
  objects per owner, true conflicts (with both claimants), shared
  objects, ambiguous bare IDs, expectation counts
  (allowed/denied), verdict counts, and — in full — every
  `policy_violation` and `inconclusive` verdict with the exchange
  that produced it. An unreadable export exits 2.
- `b0la-hunt3r coverage --spec <openapi.json> <export.json> [...]`
  Loads the spec with `coverage.load_spec`, inventories it with
  `coverage.spec_operations`, and prints `coverage.coverage_report`
  as: operations in spec, covered/uncovered counts, operations
  covered per identity, and the uncovered operations by name.
- `b0la-hunt3r exposure --spec <openapi.json> <export.json> [...]`
  Runs `exposure.scan_exchanges` over the exports and prints the
  scan counts, the operations without a declared response schema,
  and every finding as (kind, operation, field path, declared
  status, identities, occurrences). Field paths only — values are
  never printed.
- `b0la-hunt3r jwt-claims <identities.yaml>`
  Loads the file through `identities.load_identities`, builds
  `jwtclaims.inventory_for_identity` per identity, and prints the
  algorithm, expiry presence, claim names, authorisation-weight
  claims and identifying claims, then the cross-identity
  comparison (differing claims, shared authorisation-weight
  claims, tokens without expiry). Claim names and types only —
  token values are never printed.
- `b0la-hunt3r depgraph --spec <openapi.json>`
  Runs `depgraph.build_dependency_graph` over the spec and prints
  every producer -> consumer edge (with the id field that links
  them) and the parameterised operations no producer feeds.
- `b0la-hunt3r import-har <file.har> --as <label> --out <export.json>`
  (Added 2026-12-04.) Converts a HAR capture into a Recorder
  export via `recorder.load_har` + `recorder.dump_exchanges`,
  stamped with the one identity label the caller asserts. The
  capture's headers and cookies are dropped, never stored; the
  resulting export feeds `analyze` / `coverage` / `exposure` /
  `ids` unchanged.
- `b0la-hunt3r ids <export.json> [...]`
  (Added 2026-12-04.) Builds the ownership map from the exports
  and prints `idanalysis.profile_families`: per family the ID
  count, dominant kind, predictability, integer range or rough
  entropy, samples, and the analyst note. A profile is context,
  never a finding.
- `b0la-hunt3r spec-security --spec <openapi.json>`
  (Added 2026-12-04.) Prints `specsecurity`'s inventory: scheme
  definitions, operation counts by declared-auth state, every
  `public` and `undeclared` operation by name, and any dangling
  scheme references.

The mass-assignment prober has **no** subcommand, deliberately:
`MassAssignProber.probe` consumes a *recorded* update `Exchange` —
the method, URL and original JSON body of an identity's own
update, which it re-sends with one planted property at a time. A
CLI shaped as `probe --update-url ... --read-url ...` would have
to invent that body (an empty `{}` is not the identity's update),
and the prober's verdicts are only meaningful against the real
recorded request. It stays library-only until a recorded-exchange
source (an export file plus an exchange selector) is the input —
that is a Week 3-adjacent design question, not a flag.

### `differ` — response differ + dynamic-content normalisation (extra, built 2026-12-06, Go only)

Component 7 of the pipeline, built ahead of its consumers
(extra-research round 3,
`goals/.../hidden_files/research/bola-extra-research-20261206.md`).
The Python reference has no differ yet — this module is Go-first;
the contract below is the one a Python port would mirror. Every
comparison the project makes (oracle vs owner fetch, the
existence-oracle body check, Week 5 FP control) dies without it:
two fetches of the same object differ in timestamps, rotated
session tokens and counters, and a naive byte diff reports
noise — Autorize's documented false-positive hole.

- `NormalizeBody(body string) string`
  Deterministic rendering of one response body: for JSON,
  canonical form (sorted keys, compact) after masking; for
  anything else, the raw text with the recognisable shapes
  masked in place. Two bodies differing only in masked content
  render identically.
- Masking rules. By NAME: values under volatile keys (the same
  rule as ownership's core projection — `*_at`, `*_count`,
  `timestamp`, `count`, `views`, `likes`, `downloads`, camelCase
  normalised) become `<volatile>`; values under session-field
  names (`sessionvalues.IsSessionField`) become `<session>`.
  By SHAPE, for string scalars: ISO-8601 timestamps
  (`<timestamp>`), JWTs (`<jwt>` — three base64url segments
  whose header decodes to JSON with an `alg` key, so dotted
  filenames are never masked), plausible epoch strings, 10 or
  13 digits naming 2001–2100 (`<epoch>`), and long hex tokens
  of 32+ chars (`<hex>`). Shape masking NEVER applies under an
  ID-shaped key (`id`, `*_id`, `uuid`, `*_uuid`), and UUIDs are
  not shape-masked in JSON at all — a UUID is the canonical
  object ID, and masking one into equality could hide a foreign
  object; a per-request UUID an API embeds surfaces as one named
  difference instead. In free text, UUIDs ARE masked (there
  they are overwhelmingly trace IDs in log/error lines).
- `Diff(a, b string) Result`
  Compares two bodies after normalisation. `Result.Equal` is
  exact equality of the normalised trees — there is no subset
  or similarity mode, deliberately: a response carrying less
  (a private field stripped for a non-owner) must not compare
  equal to the full one; the shared-marking work already paid
  for that lesson once. Otherwise `Result.Differences` lists
  each structural difference: dot/`[i]` paths (`items[2].owner_id`,
  `$` for the root), kind `changed` / `added` / `removed`, and
  the NORMALISED renderings of both sides (truncated) — a
  masked secret can never appear in a diff. Non-JSON bodies
  compare as masked text and report a single root difference.
- Benchmarks (this VM, 2026-12-06): `BenchmarkNormalizeBody`
  ~1.24 ms and `BenchmarkDiff` ~2.45 ms for a 50-object list
  body — the differ is not the pipeline's bottleneck; the
  crawl's network time is.

No subcommand, deliberately, on the same reasoning as the
mass-assignment prober: the differ has no honest standalone
input until the replay engine (Week 3) produces the pairs it
compares. It is groundwork, not a finding path — a difference
is evidence to weigh, never a verdict.

### `sarif` — SARIF 2.1.0 export of analysis results (extra, built 2026-12-06, Go only)

- `BuildLog(flagged []FlaggedVerdict, findings []models.ExposureFinding) *Log`
  Builds the SARIF log for `analyze`'s flagged verdicts and/or
  exposure findings. Level mapping: `policy_violation` →
  `error` (rule `BOLA_POLICY_VIOLATION`), `inconclusive` →
  `note` (`BOLA_INCONCLUSIVE`), exposure findings → `warning`
  (`API3_EXPOSURE_UNDECLARED_FIELD` / `API3_EXPOSURE_SENSITIVE_FIELD`).
  A policy_violation is still not a `Finding` — the rule text
  says so; the word belongs to the Week 4 oracle. Locations
  point at the producing request (URL as artifact, `METHOD
  path` as logical location); every result carries a stable
  `b0la/v1` partial fingerprint (sha256 over rule + identity +
  object + request) so re-runs deduplicate in Code Scanning.
  Results are sorted deterministically; empty inputs render an
  empty (never null) results array.
- `WriteLog(path, flagged, findings) error` — marshal + write
  (0644). Wired into the CLI as `analyze --sarif <path>`
  (verdicts only; the exposure subcommand's findings use the
  same builder at library level until a flag is asked for).

## Go migration (started 2026-12-04)

Language decision (user, 2026-12-04): the tool is being ported from
Python to Go. The Python implementation stays untouched as the
working reference; the Go port is built module by module in this
repo under `go/` (module
`github.com/juraijmughal378-png/b0la-hunt3r/go`), against the same
contracts as the Python modules, with the Python tests mirrored per
module. Only when the port reaches parity is retiring the Python
side discussed.

Layout: `go/cmd/b0la-hunt3r` (CLI) and `go/internal/<module>`
packages mirroring the Python module names. Standard library first;
the one external dependency so far is `gopkg.in/yaml.v3` for the
identities loader (Go's standard library has no YAML parser).
Toolchain: Go 1.23.4.

Go-specific mirrors of Python semantics:

- `models.py` dataclasses -> structs in `internal/models`. Optional
  (`None`-defaulted) fields become zero-value sentinels:
  `OwnedObject.CanaryMarker` / `ObjectRef.ContentHash` are empty
  strings when unset, `ObjectRef.CoreProjection` is a nil slice of
  (path, value) pairs, and `ExposureFinding.Declared` is a `*bool`
  (nil = Python `None` = "no schema to judge by").
- `scope.OutOfScopeError` -> `scope.OutOfScopeError`, a typed error
  carrying the refused host; the message text is identical.
- `identities.IdentityConfigError` ->
  `identities.IdentityConfigError`, a typed error; YAML is decoded
  through `yaml.Node` into PyYAML-shaped values (map[any]any /
  []any / scalars) so the strict validation sees the same shapes
  Python sees.
- The CLI's legacy front end is preserved: banner, no-args status,
  bare-target scope check, refusal on stderr with exit 2.
  Subcommands are wired as their modules land.

### Parity checklist

| Python module | Go package | Status |
|---|---|---|
| `models.py` | `internal/models` | **ported** (all dataclasses) |
| `scope.py` | `internal/scope` | **ported** (tests mirrored 4/4) |
| `identities.py` | `internal/identities` | **ported** (tests mirrored 5/5) |
| `cli.py` | `cmd/b0la-hunt3r` | **ported** — legacy front end + all 9 subcommands (`validate-config`, `analyze`, `coverage`, `exposure`, `jwt-claims`, `depgraph`, `import-har`, `ids`, `spec-security`) plus the Go-first `login` and `record` subcommands; messages and exit codes mirror Python; CLI tests 30/30 |
| `recorder.py` | `internal/recorder` | **ported** (tests mirrored 13/13) |
| `ownership.py` | `internal/ownership` | **ported** (tests mirrored 29/29) |
| `massassign.py` | `internal/massassign` | **ported** (tests mirrored 13/13) |
| `sessionvalues.py` | `internal/sessionvalues` | **ported** (tests mirrored 12/12) |
| `coverage.py` | `internal/coverage` | **ported** (tests mirrored 7/7) |
| `accessmatrix.py` | `internal/accessmatrix` | **ported** (tests mirrored 13/13) |
| `exposure.py` | `internal/exposure` | **ported** (tests mirrored 12/12) |
| `jwtclaims.py` | `internal/jwtclaims` | **ported** (tests mirrored 8/8) |
| `depgraph.py` | `internal/depgraph` | **ported** (tests mirrored 4/4) |
| `idanalysis.py` | `internal/idanalysis` | **ported** (tests mirrored 8/8) |
| `specsecurity.py` | `internal/specsecurity` | **ported** (tests mirrored 6/6) |
| — (no Python counterpart) | `internal/session` | **Go-first, Week 2** — login flows + session management (17/17); wired as the `login` subcommand (see below) |
| — (no Python counterpart) | `internal/crawl` | **Go-first, Week 2** — per-identity crawl driver (6/6, incl. 401-refresh + concurrency); wired as the `record` subcommand (see below) |

Go test suite at migration start: 18 tests, all passing
(`go test ./...`), `go vet ./...` clean.

2026-12-05 (continued): the remaining nine modules ported and the
full CLI wired — `internal/sessionvalues` (12/12),
`internal/massassign` (13/13), `internal/coverage` (7/7),
`internal/jwtclaims` (8/8), `internal/idanalysis` (8/8),
`internal/specsecurity` (6/6), `internal/exposure` (12/12),
`internal/depgraph` (4/4), `internal/accessmatrix` (13/13) — and all
nine Python subcommands wired into `cmd/b0la-hunt3r` with the Python
messages and exit codes (9 new CLI tests; 19 CLI tests in total).
The Go suite is now **164 tests, all passing**, `go vet ./...`
clean; the Python suite is untouched at 158 passing. Every Python
module now has a Go counterpart — the port has reached parity at
the module level. CLI-level parity was verified against the Python
CLI on the same inputs: `analyze` on `examples/sample-export.json`
and `depgraph` on `labs/specs/crapi-openapi-spec.json` produce
byte-identical output in Go and Python (depgraph: 22 edges, 1
unresolved consumer on the crAPI spec).

Go-specific mirrors of Python semantics, later modules:

- `sessionvalues` extracts CSRF/nonce values from JSON + HTML and
  substitutes them into URL query, JSON body and form body with a
  hand-rolled ordered query encoder (`url.Values.Encode` sorts keys,
  Python's `parse_qsl`/`urlencode` preserve order).
- `massassign` binds its prober to a `*recorder.Recorder`;
  `probeOne` returns `(result, error)` and request errors propagate,
  matching Python. `NewRunMarker` uses `crypto/rand`.
- `coverage` loads a spec as JSON-then-YAML (yaml.v3); `Methods` is
  exported so `specsecurity` can share the method list.
- `jwtclaims` fixes the base64url padding as `(4-len%4)%4` — Go's
  `%` can go negative and panicked `strings.Repeat` on the first run.
- `idanalysis` uses `math.Round` for entropy; Python's `round()` is
  banker's rounding, so exact-.05 boundaries may differ by one bit
  (accepted, documented divergence).
- `exposure` splits camelCase field names by hand (Go's regexp has
  no lookahead); `FieldPair` is exported so `depgraph` can read
  declared field names. `Declared` is a `*bool` (nil = no schema).
- `depgraph` sorts edges by (consumer path, consumer method,
  producer path), as Python does; `DependencyGraph` holds edges and
  unresolved consumers in build order.
- `accessmatrix` returns an error for a `PolicyOverride` whose
  `Expected` is not "allowed"/"denied" (Python raises `ValueError`);
  `Expected` returns `""` for no expectation or disagreeing cells
  (Python: `None`); `ExpectationFor` returns `nil` in the same
  cases. `VerdictsForExchange` picks the first candidate whose
  endpoint family matches the ref's family, else the first
  candidate, as in Python.
- The CLI parses flags by hand (no `flag` package) so `--spec`
  and `--as`/`--out` keep the Python usage errors and exit code 2;
  `loadExports` mirrors `_load_exports` (first unreadable file
  aborts with `ERROR: cannot read export`). The `ids` entropy line
  formats floats the way Python's repr does (`122.0`, not `122`)
  via `pythonFloat`, so `ids` output is byte-identical to Python's
  on the lab recordings.
- `internal/jsonx` has its own tests (7/7): key-order preservation,
  literal numbers, Canonical sorting, Dumps separators.

2026-12-05: `internal/recorder` and `internal/ownership` ported
(tests mirrored 13/13 and 29/29 from the Python suite) and the
`import-har` subcommand wired into the Go CLI. The Go suite is now
64 tests, all passing, `go vet ./...` clean. Parity was verified
against the saved lab recordings, not just the unit tests: the Go
ownership map replayed through `labs/rebuild_map.py`'s exact replay
(canaries first, then each identity's sub-300 exchanges in label
order) reproduces the Python numbers exactly — crAPI 102 objects /
28 true conflicts (27 on shared IDs) / 33 shared objects / 7
ambiguous bare IDs; Juice Shop 16 / 0 / 0 / 1 — including the full
conflict, ambiguous-ID and shared-object lists.

Go-specific mirrors of Python semantics, recorder + ownership:

- `recorder.Recorder` uses `net/http` with `Transport{Proxy: nil}`
  (Python: `httpx.Client(trust_env=False)`); tests use
  `httptest.Server` on 127.0.0.1 in place of httpx's MockTransport.
  Per-request headers merge over session headers; cookies travel
  via `AddCookie`. Export JSON keeps the Python field order and
  snake_case keys, written with `SetEscapeHTML(false)`; load
  validates the field set and returns the Python error texts.
- `ownership` parses JSON bodies through a small ordered decoder
  (object keys in document order, numbers as `json.Number`), because
  Python dicts keep insertion order and that order decides
  first-seen ID order. Canonical digests marshal with sorted keys
  and compact separators, matching Python's
  `json.dumps(sort_keys=True, separators=(",", ":"))`. Core
  projections compare numbers numerically (7 == 7.0, as in Python).
  `OwnerOf` returns `""` for unknown (Python: `None`); `Conflicts`
  and `AmbiguousIDs` return plain `[3]string` / `[2]string` pairs
  (Python: tuples) in first-seen order.

### `internal/session` — login flows + session management (Go-first, Week 2, built 2026-12-05)

Week 2's first step, and the first module with no Python
counterpart: there is nothing to port, because the Python side
never implemented login — `identities.py` only loads static auth
material, and the login calls live in the lab script
`labs/reprovision.py`. A run against a lab whose JWTs expired (or
whose database was reset) would silently record 401s and the
ownership map would learn nothing, so the tool now logs in itself.

- `LoginFlow` — one login endpoint: `Label`, `LoginURL`,
  `TokenJSONPath` (dotted path to the token in the JSON reply:
  `"token"` for crAPI, `"authentication.token"` for Juice Shop),
  `HeaderName` + `BearerPrefix` (e.g. `Authorization: Bearer`),
  `CookieNames` (e.g. `["token"]` for Juice Shop, whose `/rest`
  endpoints read the cookie, not the header). `Validate()` rejects
  an empty label/URL/token path, and a flow that plants the token
  nowhere.
- `Credentials` — `Email` + `Password` (both labs use this pair).
  Credentials are supplied at the call site, never read from the
  identities YAML, never written to disk by this package, and never
  appear in an error or a log line.
- `Login(client, flow, creds, scope) (models.Identity, error)` —
  scope-checks the login URL first (an out-of-scope URL returns
  `*scope.OutOfScopeError` before any traffic is sent), POSTs the
  credentials as JSON, extracts the token at
  `flow.TokenJSONPath`, and returns the Identity with the token
  planted per the flow. A non-200 status, an unparseable body, or
  a missing/non-string token is a `*LoginError` carrying the label,
  the status code and a fixed reason — never a token, a password,
  or any part of a response body.
- `SessionManager` — one live session per identity label.
  `Add(flow, creds)` registers a flow (duplicate labels rejected);
  `Login(label)` / `LoginAll()` log in and store the Identity;
  `Identity(label)` returns the current session;
  `Refresh(label)` re-logs in. `EnsureFresh(label, probe)` runs a
  probe request with the current Identity; on a 401 it refreshes
  exactly once and returns the fresh Identity with
  `refreshed=true`, so the caller can retry the probe itself. Any
  other status returns the current Identity unchanged. Sessions
  are never shared across labels: refreshing alice leaves bob
  untouched. The manager is safe for concurrent use: a mutex
  guards the maps only, never the network I/O, so parallel crawls
  do not serialise on each other.
- `LoadLoginFlows` / `ParseLoginFlows` and `LoadCredentials` /
  `ParseCredentials` — YAML loading for the `login` subcommand
  (flows file + credentials file; the credentials file holds live
  passwords and stays gitignored, like `labs/.seed-state.json`).
- CLI: `login --flows <flows.yaml> --creds <creds.yaml> --out
  <identities.yaml>` logs in every flow (at least two — the
  identities loader needs that many) and writes the identities
  file in the loader's format with 0600 permissions. Credentials
  for a label with no flow, and a flow with no credentials, are
  both refused (exit 2); a failed login exits 1 and writes
  nothing. Only labels and status codes are printed — tokens are
  never printed. The written file round-trips through
  `validate-config` (pinned by a CLI test).
- Out of scope, deliberately: signup/registration fallback and
  password storage stay in `labs/reprovision.py` (provisioning,
  not the tool's job).

Tests: 17 in `internal/session` (crAPI-style flat token,
Juice-style nested token + cookie, scope refusal with zero
traffic, bad credentials, missing token, invalid JSON, empty
credentials, flow validation, manager login/isolation/refresh,
401-triggered refresh exactly once, 200 passthrough, unknown
label; YAML parse/load for flows and credentials) and 5 new CLI
tests for `login` (happy path for both labs, missing credentials,
bad password, out-of-scope URL, usage). Go suite: **186 tests
passing**, `go vet ./...` clean; Python suite untouched at 158.

### `internal/crawl` — per-identity crawl driver (Go-first, Week 2, built 2026-12-05)

The recorder captures one identity's traffic and the session
manager holds every identity's live session; the crawl driver
joins them into the Week 2 "per-identity crawl/record" step.

- `Crawler` — `NewCrawler(client, scope, manager)`.
  `Record(label, urls)` visits every seed URL as that label's live
  session (plain GET, no body) through its own `recorder.Recorder`
  and returns the exchanges in visit order. `RecordAll(urls)`
  does every logged-in identity in label order; the first failure
  stops the run, and identities recorded before the failure stay
  in the returned map.
- An unknown label or a label with no live session is an error.
  Every request runs through the recorder's scope check, so an
  out-of-scope seed URL is refused before any traffic is sent and
  aborts that identity's crawl. A non-2xx status is recorded, not
  an error: a 401 from an expired session is data, and the session
  manager's `EnsureFresh` exists for callers that want to retry
  after a refresh. A transport error aborts that identity.
- Sessions are never mixed: each identity gets its own Recorder
  bound to its own live Identity, and every returned exchange
  carries that identity's label.
- CLI: `record --flows <flows.yaml> --creds <creds.yaml>
  --out-dir <dir> <url> [...]` logs in every identity, records
  each URL as each identity, and writes one Recorder export per
  identity (`<label>.json`) into the out directory. A failed login
  or a failed visit exits 1 and writes nothing, so a partial crawl
  is never mistaken for a complete recording. The exports feed
  straight into `analyze` (pinned by a CLI test).
- `loadManager` (in `cmd/b0la-hunt3r`) is now shared by `login`
  and `record`: one flows + credentials loading path, one set of
  refusals (fewer than two flows, missing or stray credentials).

Tests: 4 in `internal/crawl` (visits as each identity with the
response proving the caller's label, unknown label, out-of-scope
seed aborts, non-2xx is recorded) and 3 new CLI tests for
`record` (happy path for both identities incl. the
`record` → `analyze` round-trip, out-of-scope seed writes
nothing, usage). Go suite: **193 tests passing**, `go vet ./...`
clean; Python suite untouched at 158.

2026-12-05 (evening, last): `record` takes seed URLs from a
`--seeds-file` (one URL per line, `#` comments and blank lines
ignored) as well as from the command line, file URLs first —
benchmark runs should not need dozens of URLs on one command
line. 2 new CLI tests (file + argv combined, missing file).
Go suite: **197 tests passing**.

2026-12-05 (continued): the crawl hardens, and speed becomes a
requirement. `Crawler.Record` now refreshes the session exactly
once when a seed URL answers 401 mid-crawl and retries that URL
with the fresh session — both the 401 and the retry stay in the
recording, a second 401 is recorded as-is and the crawl moves on,
and a failed refresh aborts that identity. `SessionManager` is
now safe for concurrent use (a mutex guards the maps only, never
the network I/O), and `RecordAll` runs the identities
concurrently — one goroutine each, requests within one identity
still sequential so the recording order is preserved. The
concurrency is pinned by a timing test (2 identities x 2 URLs at
200ms each: ~400ms, bound 650ms) and the whole suite runs clean
under `go test -race`. Go suite: **195 tests passing**.

2026-12-06: the crawl parallelises within one identity as well.
`RecordParallel(label, urls, workers)` runs up to `workers`
requests concurrently per identity with a bounded worker pool and
reassembles the exchanges in seed order, so the ownership map sees
identical input either way. Each worker owns its own Recorder
bound to the same live identity (auth material is read-only once
loaded; the HTTP client is safe for concurrent use); a 401
refreshes once under a Crawler-level mutex, so two simultaneous
expiries cost one login and the retry uses the fresh session.
`workers <= 1` is exactly `Record`, and `RecordAllParallel` is
`RecordAll` with the per-identity crawl parallelised. `record`
takes `--workers N` (default 1, sequential — existing flows
unchanged). Pinned by tests: seed order preserved across 8 URLs
at 4 workers, a timing test (8 URLs at 100ms each: ~200ms,
bound 550ms), workers=1 identical to sequential, out-of-scope
aborts, plus a CLI test that `--workers 4` exports are identical
to the sequential run. Honest benchmark note: on loopback with
near-zero request latency the parallel path is *slower*
(`BenchmarkRecordParallel` ~1.55 ms vs `BenchmarkRecordAll`
~0.89 ms for 10 URLs x 2 identities — goroutine/channel
overhead dominates when a request costs ~0.08 ms). The win is on
targets with real latency, where the crawl is mostly network
wait: that is what the timing test measures. Live timing on Juice
Shop (8 seed URLs x 2 identities, two rounds each): sequential
~635 ms average, `--workers 4` ~477 ms average — about 25%
faster on loopback, with byte-identical export order. The gain is
modest because Juice answers fast and login dominates both runs;
the parallel path pays off more the slower the target is. Go
suite: **214 tests passing** (see below).

### `internal/authasym` — read-vs-write authorisation asymmetry (Go-first, extra, built 2026-12-06)

Research-first intake, 2026-12-06 (rule 6): the pattern is
confirmed in the wild. CVE-2026-71507 (Dolibarr, CVSS 6.5): the
read route on a supplier bank account enforced the object-level
check (403), but the create/update/delete routes on the same
object checked only the general "can edit companies" right — a
low-privilege API key could replace a supplier's IBAN and
redirect the next SEPA payment run. In 107 classified HackerOne
BOLA disclosures (Kaur, arXiv:2605.25865), Action-Level Object
BOLA is 41.7% of confirmed cases and state-changing operations
46.4% (deletions alone 15.5%); KushoAI's State of API Security
2026 (1.4M test executions) finds 38% of security failures are
auth/authz, BOLA 22%, and fewer than 30% of test suites verify
authenticated scoping. Research note:
`goals/crossaccount-verification-first-bola-agent/hidden_files/research/access-control-2026-12-06.md`.

- `FindAsymmetries(inventory)` groups the specsecurity inventory
  by resource — a path template with trailing `{param}` segments
  stripped, so GET on a collection and PUT/DELETE on one of its
  items are the same resource (the Dolibarr shape) — and flags
  every write (PUT, PATCH, DELETE, POST) whose declared auth is
  strictly weaker than the resource's strongest GET, on the
  ladder secured/global > undeclared > public. The read baseline
  is the strongest GET on the resource; a write stronger than
  its read is never flagged.
- A flag is a **signal, not a finding**: declared auth is
  paperwork and the spec may lie. It becomes a finding only when
  the Week 4 oracle confirms the write actually succeeds
  cross-identity. Its job is to tell the replay engine (Week 3,
  when it opens) which writes to try first, in the verb order
  the evidence supports: PUT, PATCH, DELETE, POST.
- CLI: `auth-asym --spec <spec.json>` prints the asymmetries
  with a one-sentence explanation each, or reports none.
  Checked live on the crAPI spec: **0 asymmetries** — every
  multi-verb path declares the same auth on read and write (an
  honest negative). The Dolibarr shape is pinned by unit tests
  (4 asymmetries across the collection + item templates) and a
  CLI test on a synthetic spec.
- No replay, no canary, no live write traffic: this is analysis
  over the spec alone. Week 3 stop lifted by the user 2026-12-14; canary/replay/oracle/evidence built and pushed the same day, write/delete state verification added in an extra session (library-level, CLI wiring pending).

### `internal/xloc` — identifier-conflict inventory (Go-first, extra, built 2026-12-07)

Research-first intake, 2026-12-07 (rule 6): the ranked next extra
from the 2026-12-06 extra research, now confirmed by fresh
sources. HTTP Parameter Pollution is a parser-discrepancy bug
(PHP last-wins, ASP.NET joins, Express arrays, Flask/Java
first-wins), and the access-control form needs no WAF: the same
identifier in two locations with two values — path vs query,
query vs JSON body, aliased body keys — creates the same
check-vs-use gap inside one app. Practitioner guides test
`?user_id=123&user_id=456` and array-wrapped IDs
(`{"user_id": [42, 99]}`) for exactly this reason, and the
FireCompass BOLA guide (updated 2026-12-02) tells testers to try
identifiers "in path, query, body, headers and nested objects,
including batch endpoints that accept arrays of IDs". Research
note: `goals/crossaccount-verification-first-bola-agent/hidden_files/research/access-control-2026-12-07.md`.

- `FindConflicts(exchanges)` inventories three shapes per
  exchange, offline over recordings: **cross-location** (one
  parameter, different values in path/query/body — names
  normalised, so `user_id`, `userId` and the path segment before
  an ID in `/users/7` are one parameter, and a bare `id` in the
  body matches the path ID); **duplicate-param** (one parameter
  repeated with different values in the query or a form body);
  **array-id** (an ID parameter carrying an array of more than
  one distinct ID — the batch shape). Non-ID parameters
  (pagination, plain fields) are ignored; session/auth names
  (token, session, csrf, auth, password, secret, api key) are
  never observations, so no auth material can land in a report.
  Headers are not in the Exchange model, so header-vs-query
  conflicts stay out of reach.
- A flag is a **signal, not a finding**: it proves ambiguity,
  never access. Only the Week 4 oracle can confirm a
  conflicting value actually reaches another user's object. Its
  job is to tell the replay engine (Week 3, when it opens)
  which exchanges to mutate first.
- CLI: `xloc <export.json> [...]` prints the conflicts with
  their values per location, or reports none. Checked on the
  bundled sample export: **0 conflicts**. Benchmark on this VM:
  ~3.76 ms per 400 exchanges (~9.4 µs each) — the inventory is
  effectively free next to a recording run.
- No replay, no canary, no live traffic: analysis over
  recordings alone. Week 3 stop lifted by the user 2026-12-14; canary/replay/oracle/evidence built and pushed the same day, write/delete state verification added in an extra session (library-level, CLI wiring pending).

### `internal/existoracle` — existence-oracle analysis over recordings (Go-first, extra, built 2026-12-07 evening)

The offline half of the existence-oracle check from the
2026-12-06 extra research (round 3, §1), refined in the
2026-12-07 round-4 note
(`goals/crossaccount-verification-first-bola-agent/hidden_files/research/bola-extra-research-20261207.md`).
Before an attacker reads a foreign object, they map which IDs
exist: 403 for a foreign object + 404 for a missing one is the
canonical leak (CWE-566), and the fix is one guard with one exit
(`if (!obj || obj.owner !== caller) return 404`, RFC 9110
§15.5.4; atomicvulns' DIFF.md shows the vulnerable and fixed
handlers differ in exactly that one place). The status is only
the coarsest channel — different error bodies for the same
status still split the two cases, which is why the comparison
runs through the differ's normalisation, not raw bytes.

- `EndpointTemplate(method, url) string` — method + path with
  ID-shaped segments collapsed (`/orders/1043` and
  `/orders/1044` are one template; same ID-shape rule as
  ownership: numeric, UUID, 24-hex), query dropped.
  Unparseable URLs are carried verbatim rather than dropped.
- `Analyze(exchanges) []TemplateAnalysis` — groups the 403/404
  responses per template (sorted), and reports per template:
  per-status counts, the distinct normalised error bodies per
  class (truncated to 200 chars), and three booleans:
  **StatusSplit** (both 403 and 404 seen), **BodySplit** (more
  than one distinct normalised body within a class), and
  **CrossClassSplit** (no normalised 403 body equals any
  normalised 404 body — the classes stay distinguishable even
  if the statuses were ever collapsed). Verdicts, in precedence
  order: `"status_split"`, `"body_split"`,
  `"no_split_observed"` (≥2 errors, one normalised body per
  class — evidence the channel is collapsed for the observed
  class, not proof for the unobserved one), `"inconclusive"`
  (fewer than 2 error exchanges — no comparison is possible).
- Only 403 and 404 are oracle classes: 401 is an
  authentication failure, not an existence signal, and other
  4xx codes are application errors outside the channel.
- A flag is a **signal, not a finding**: it proves a template
  distinguishes error cases, never that a foreign object is
  enumerable. The full check needs three request classes per
  family (own object, foreign object, nonexistent object);
  recordings hold the first plus incidental errors, so the live
  half stays a Week 4 neighbour — it needs cross-identity
  probes (Week 3 traffic, stopped by the user), and is
  documented here, not built.
- CLI: `existoracle <export.json> [...]` prints per-template
  verdicts with their evidence bodies, or reports none. Live
  verification (2026-12-07 evening, saved recordings): crAPI
  50 exchanges + Juice Shop 10 exchanges — **0 templates with
  403/404 errors on either lab** (own-object traffic that
  succeeded; honest negative). A crafted 4-exchange smoke
  export flags both channels end-to-end: status_split on
  `/api/orders/{id}` (403 forbidden vs 404 not_found, timestamp
  masked by the differ in the evidence) and body_split on
  `/api/users/{id}` (two distinct 404 bodies). Benchmark on
  this VM: ~2.45 ms per 400 exchanges.

### `internal/grants` — standing-grant inventory over recordings (Go-first, extra, built 2026-12-07 evening)

The second build from the round-4 note (§2–§3): the
implicit/standing-grant class. A follow/subscribe/watch/share/
notify feature converts a momentary read into a standing grant,
and almost nobody re-validates that grant on each delivery.
The Frappe/ERPNext Document Follow chain
(CVE-2026-66000/66058/66059) is the canonical case: the follow
endpoint never asked whether the caller could read the document,
change notifications rendered field values without re-applying
field permissions, and the subscription outlived the access
that justified it — access revoked, follow still active, emails
still flowing, because the digest job never called
`has_permission()` for the recipient.

- `Analyze(exchanges) []Grant` — inventories grant-creating
  requests in first-seen (chronological) order; the order is
  the lifetime, so it is kept, not sorted. A grant-creating
  request is a POST or PUT whose body action (`action`/`type`
  field) or path segment names a deferred-disclosure feature
  (follow, subscribe, watch, share, notify, alert, digest,
  webhook, schedule, reminder, saved-search). The body action
  is consulted first — it is the precise signal on generic
  endpoints — and a revocation (an `un-` word in the path or
  the body action) is never a grant. `export` counts only with
  schedule/scheduled/recurring (a one-off export download is a
  read); the collection nouns `notifications`/`alerts` count
  on the path only when the request also names an object
  (creating a notification is not a grant). A GET never
  creates a grant.
- The granted object is the first ID in the *request* —
  ID-shaped path segments first, then JSON request-body IDs
  under `id`/`*_id` keys (the ownership extraction rule).
  Response-body IDs are not used: the response names the new
  subscription record, not the granted object. No extractable
  ID → unscoped grant, still inventoried, verdict
  `"inconclusive"`. Only the grant kind is recorded for shares
  (beneficiary `other`) and webhooks (beneficiary `external`);
  recipient values and webhook URLs are never recorded.
- Per grant, the lifetime pass over the same identity's later
  exchanges asks: was it revoked (DELETE on the grant route's
  family, or the subscription-record form
  `DELETE /api/follows/{id}`, or an explicit un- action
  matching kind and object)? After revocation, was the object
  still delivered (a later 2xx exchange serving the object —
  path segment, or the ID in the response body as an `id`/`*_id`
  JSON value, or any substring for IDs of 8+ characters;
  short numeric IDs are never matched by bare substring, so a
  body like `{"count": 3}` cannot count as delivery of object
  `3`)? Was the grant ever re-validated (a later exchange
  touching the same object that returns 401/403/404)? Verdicts,
  in precedence order: `"outlives_revocation"` (revoked, then
  delivered — the signal), `"revoked_cleanly"`,
  `"revalidated"`, `"unvalidated"` (created, no revocation, no
  later re-check — the common case, inventory only),
  `"inconclusive"` (creation refused with a non-2xx, or the
  granted object is unattributable).
- A flag is a **signal, not a finding**: the module proves a
  grant was created and whether the recording shows revocation
  plus later delivery. It cannot prove the server keeps
  delivering on a schedule — digest emails and webhook
  callbacks are server-side, and recordings hold no scheduled
  job — so the live half (revoke, then watch the digest or
  webhook fire) stays a Week 4 neighbour needing Week 3-style
  traffic, stopped by the user.
- CLI: `grants <export.json> [...]` prints verdict counts
  and every grant with its detail line, or reports none. Live
  verification (2026-12-07 evening, saved recordings): crAPI
  50 exchanges + Juice Shop 10 exchanges — **0 grants on
  either lab** (neither lab's recorded traffic contains a
  follow/subscribe-style feature; honest negative). A crafted
  4-exchange smoke export flags the core path end-to-end:
  follow → unfollow → digest still delivering the document
  (`outlives_revocation`), beside an untouched subscribe
  (`unvalidated`). Benchmark on this VM: ~22 ms per 400
  exchanges (request object IDs extracted once per exchange,
  not once per grant × exchange).

### `internal/secondpath` — second-path inventory over recordings (Go-first, extra, built 2026-12-07 evening)

The third build from the round-4 note (§1): SoundsCode's
"second path to the same data". The reviewed `GET
/resource/:id` route is usually fine; the bugs live where the
same object is reachable another way — nested routes, bulk
endpoints that accept arrays of IDs, exports, search indexes,
webhook payloads, and admin panels that bypass the service
layer. "Every ticket that adds a new way to read existing
data needs its own ownership check."

- `Analyze(exchanges) []Family` — groups the recorded
  exchanges by object family and reports the families
  reachable through more than one endpoint template (METHOD +
  path with ID-shaped segments collapsed). A family is one
  object ID on one collection: the collection is the segment
  immediately before the ID in the path, so
  `/api/documents/123`, `/api/admin/documents/123` and
  `/api/documents/123/comments` all name the documents
  family, while numeric 7 as a product and as an order stays
  distinct. Object IDs are extracted from path segments,
  query-string `id`/`*_id` values, and JSON request/response
  bodies under `id`/`*_id` keys (the ownership extraction
  rule, plus `ids`/`*_ids` arrays, whose elements are objects
  too). Unlike grants, the response body IS consulted: the
  question is "was this object served here", not "what did
  the caller ask for" — a list response serving fifty objects
  is fifty second-path touches. A body/query ID is attributed
  to the single path-anchored family for that ID only with
  positive evidence: the ID is long (UUID / 24-hex, where
  collision is negligible), the field name hints at the
  family's collection (`document_id` → documents), the route's
  own collection segment matches it (a list response), or the
  route names the collection anywhere in its path
  (`/api/documents/annotate` acts on documents). A short
  numeric ID with none of those stays in its own template
  family: in the crAPI recordings the dashboard, the vehicles
  list and the contact-mechanic reply all carry a bare
  `"id": 6` that is NOT order 6, and attributing them would
  invent a second path. When the ID is anchored in two or
  more collections, or in none, the hit stays in its own
  template family instead of guessing. Families seen on a
  single template are not reported — one path is not a second
  path.
- The primary route is the detail shape: a GET with exactly
  one ID segment wins first, then any GET, then fewer ID
  segments, then shorter path, then first seen. Every other
  template is a second path, classified as `nested` (two or
  more ID segments, or a sub-resource segment after the
  object ID), `bulk` (any exchange on the template carried
  an array of IDs — an `ids`/`*_ids` array, or an array of
  objects each with an `id` field; a mixed array is a data
  payload, not a bulk call), `export` (export/download/
  report/pdf/csv), `search` (search/query path segment, or a
  `q`/`query`/`search` parameter), `webhook` (webhook/hook/
  callback), `admin` (admin/administrator/internal/manage/
  management — the panel shape that bypasses the service
  layer), or `other`. For bulk paths the module records the
  largest ID array in one request (MaxBatch) and whether a
  207 multi-status was ever observed (per-item outcomes
  visible). For every second path it records whether any
  exchange on it returned 401/403/404 — evidence that some
  authorisation check exists on that path at all.
- Verdicts per family: `"second_path_checked"` (every second
  path showed a refusal at least once) / `"second_path_unchecked"` (at
  least one second path never showed one — no evidence the
  primary route's ownership check is replicated there).
- A flag is a **signal, not a finding**: the module proves an
  object is reachable through more than one route and whether
  the recordings show any check on the alternate route. It
  cannot prove the alternate route enforces the same
  ownership rule as the primary one — that needs
  cross-identity probes (Week 3 traffic, stopped by the
  user) and the Week 4 oracle. The spec-side half — whether
  the alternate operation even declares the same auth as the
  primary — is Phase 2 intake, not built here. GraphQL
  resolvers are a named second path the module does not
  cover: neither lab exposes GraphQL in the recordings.
- CLI: `secondpath <export.json> [...]` prints verdict
  counts and every family with its second paths and detail
  lines, or reports none. Live verification (2026-12-07
  evening, saved recordings): see
  `labs/verification/secondpath-2026-12-07.md` — crAPI and
  Juice Shop exports run through the CLI, with the counts
  observed there. Benchmark on this VM: ~5.5 ms per 400
  exchanges.

### `internal/bulk` — bulk-endpoint inventory over spec + recordings (Go-first, extra, built 2026-12-07 evening)

The fourth build from the round-4 note (§1): bulk endpoints
that accept arrays of IDs are a second path to the same data,
and the batch route that takes fifty IDs in one request may
check once, or not at all, per item — while a single 200
hides fifty per-item decisions. Per bulk operation declared
in the spec, the module answers three questions from the spec
plus the recordings:

- `Analyze(spec, exchanges) []BulkOp` — a bulk operation is
  a POST/PUT/PATCH whose requestBody schema is a bare array
  of IDs (`array-body`) or an object with an `ids`/`*_ids`
  array property (`ids-property`); items are `id-scalars`
  (integers/strings) or `id-objects` (objects carrying an
  `id` field). `$ref` schemas under `#/components/schemas`
  are resolved with a depth guard; allOf/anyOf/oneOf
  compositions are not followed — a limitation, documented,
  not silently misread.
- Auth comparison: the single-item sibling is the GET detail
  operation on the same collection (the bulk route's last
  segment is dropped when it is a verb word — batch, bulk,
  ... — so POST /api/documents/batch pairs with GET
  /api/documents/{id}). Declared auth comes from
  specsecurity's inventory; states rank secured/global (3) >
  public (1) > undeclared (0). Verdicts:
  `"auth_matches_single"` / `"auth_weaker_than_single"`
  (lower rank, or the sibling's schemes not covered) /
  `"auth_stronger_than_single"` / `"no_single_sibling"`.
- Per-item visibility: is a 207 multi-status declared for
  the operation, was one observed in the recordings, or did
  the recordings show mixed statuses (some 2xx, some 4xx)
  on it? Verdicts: `"partial_success_visible"` /
  `"per_item_auth_unverifiable"` (no 207 anywhere and no
  mixed statuses — the server's per-item decisions are
  invisible from outside) / `"unexercised"` (no recording
  hit the operation; the spec half is still reported).
  Recordings also supply hits and MaxBatch (largest ID array
  in one request, mirroring secondpath's rule).
- A flag is a **signal, not a finding**: the module proves a
  bulk operation exists, what it declares, and whether
  per-item outcomes are visible. It cannot prove the server
  checks each item — that needs cross-identity probes (Week
  3 traffic, stopped by the user) and the Week 4 oracle:
  replay the same batch as a second identity and see which
  items come back.
- CLI: `bulk --spec <spec.json> <export.json> [...]` prints
  verdict counts and every bulk operation with its detail
  line, or reports none. Live verification (2026-12-07
  evening): see `labs/verification/bulk-2026-12-07.md` —
  neither lab spec declares a bulk operation (crAPI's 65
  operations, Juice Shop's 1), so the lab half is an honest
  zero and the module is proven on the bundled fixtures
  (`examples/bulk-sample-spec.json` +
  `examples/bulk-sample-export.json`). Benchmark on this VM:
  ~2.7 ms per 400 exchanges.

### `internal/actionlevel` — action-level BOLA inventory over recordings (Go-first, extra, built 2026-12-08)

The build from the 2026-12-08 research note (§1–2): Kaur
(2026) found Action-Level Object BOLA — unauthorised
state-changing actions on another user's object — is 41.7%
of confirmed HackerOne BOLA cases, and the vibe-eval CRUD
study weights the verbs PUT > PATCH > DELETE > POST. The
existing modules inventory reads, second paths and batch
routes; writes are the severe half and were
under-inventoried. Per object family in the recordings (the
path template up to the last ID-shaped segment, e.g.
`/api/documents/{id}`):

- `Analyze(exchanges) []Family` — object IDs are anchored
  in the URL path only (the firm attribution, as in
  secondpath); body/query IDs are not followed, and
  collection creates (POST with no object ID) are not
  action-level writes. A write is PUT/PATCH/DELETE, or a
  POST sub-action (`/documents/{id}/share`). A write is
  cross-identity when another identity also touched the
  same object anywhere in the recordings — the
  offline-measurable shadow of "someone else's object".
  Verb stats are reported in research priority order
  (PUT, PATCH, DELETE, POST) with attempts, successes,
  refusals (401/403/404) and the cross-identity split; a
  successful cross-identity write also records whether a
  later re-read by a different identity followed it
  (verify changes from the owner's account).
- Verdicts: `"write_cross_identity_succeeded"` (a
  cross-identity write returned 2xx) /
  `"write_cross_identity_inconclusive"` (cross-identity
  writes attempted, none succeeded, not every one refused)
  / `"write_cross_identity_refused"` (every cross-identity
  write refused — evidence a check exists) /
  `"write_own_identity_only"` (writes observed, never
  cross-identity — untested) / `"write_unexercised"`
  (reads only). Families sort by verdict severity, then
  template.
- A flag is a **signal, not a finding**: recordings cannot
  prove the object belonged to the other identity — it may
  be shared, public or transferred, and a 2xx write may
  have changed nothing. Confirmation needs canary objects,
  cross-identity replay (Week 3 traffic, stopped by the
  user) and the Week 4 oracle.
- CLI: `actionlevel <export.json> [...]` prints verdict
  counts and every family with per-verb stats and its
  detail line. Live verification (2026-12-08): see
  `labs/verification/actionlevel-2026-12-08.md` — crAPI
  recordings (50 exchanges) give 2 families (orders PUT
  own-identity only, vehicle read-only), Juice Shop (10
  exchanges) 2 read-only families; no cross-identity write
  exists in either lab recording, so the loud verdict is
  proven on the bundled fixture
  (`examples/actionlevel-sample-export.json`). Benchmark
  on this VM: ~0.9 ms per 400 exchanges.

### `internal/shadow` — spec↔runtime drift inventory over spec + recordings (Go-first, extra, built 2026-12-08)

The extra build from the same research note (§3, steering
item 4): shadow, zombie and orphan endpoints linger after
deprecation, and inventories built from specs alone are
incomplete. The coverage module answers one direction —
declared operations never exercised. This module reports
both directions as one drift inventory:

- `Analyze(spec, exchanges) Report` — matching reuses
  `coverage.OperationForURL`, so drift and coverage can
  never disagree about what matched. Shadow routes are
  recorded (method, template) pairs matching no declared
  operation, with ID-shaped segments collapsed to `{id}`;
  zombie operations are declared operations no recording
  exercised. The report carries the counts both came from
  (declared, exercised, exchanges, matched).
- Verdicts per shadow route: `"shadow_route_open"`
  (successes observed, no refusal 401/403/404 ever —
  undocumented and serving) / `"shadow_route_inconclusive"`
  (neither success nor refusal) / `"shadow_route_refused"`
  (at least one refusal — some check exists, or the route
  is dead). Zombie operations carry `"zombie_operation"`.
  Shadow routes sort by verdict severity, then template.
- A flag is a **signal, not a finding**: a shadow route
  may be a health check, a deliberately undocumented
  internal route, or spec lag; a zombie operation may be
  alive and merely unrecorded. Whether a shadow route
  enforces ownership needs cross-identity probes (Week 3
  traffic, stopped by the user) and the Week 4 oracle.
- CLI: `shadow --spec <spec.json> <export.json> [...]`
  prints the drift counts, every shadow route with its
  detail line, and every zombie operation. Live
  verification (2026-12-08): see
  `labs/verification/shadow-2026-12-08.md` — crAPI has 0
  shadow routes (all 50 exchanges matched) and 20 zombie
  operations of 44 declared, matching the recorded 24/44
  coverage figure; the Juice Shop spec declares 1
  operation and all 10 recorded exchanges are shadow
  traffic across 5 open templates. Benchmark on this VM:
  ~1.2 ms per 400 exchanges.

### `internal/versiondrift` — API-version drift inventory over recordings (Go-first, extra, built 2026-12-08)

The extra-session build from the afternoon research note
(§1): version drift is a classic authorisation bypass — a
low-privileged user refused on `/api/v2/images` is served
on the unversioned `/api/images`, because the check was
applied only on routes matching the version segment.
Per version-stripped family (ID-shaped segments collapsed,
first version segment removed):

- `Analyze(exchanges) []Family` — a version segment is
  `v<digits>` with optional `.<digits>` (v2, v2.7, v4.0)
  or the named legacy/beta; no version segment is the
  `unversioned` variant. Each variant records hits,
  identities, methods, successes and refusals
  (401/403/404). Single-variant families are omitted —
  one version is not drift.
- Verdicts: `"version_asymmetry"` (one variant refused
  while another served successes with no refusal ever —
  the version-stripping shape) / `"version_uniform"`
  (multiple variants, no such asymmetry). Families sort
  by verdict severity, then template; variants report
  oldest-first (legacy, beta, unversioned, numeric).
- A flag is a **signal, not a finding**: variants may
  serve different data and the open variant may check
  ownership perfectly. Confirmation needs cross-identity
  probes per variant (Week 3 traffic, stopped by the
  user) and the Week 4 oracle.
- CLI: `versiondrift <export.json> [...]` prints verdict
  counts and every multi-variant family with per-variant
  stats and its detail line. Live verification
  (2026-12-08): see
  `labs/verification/versiondrift-2026-12-08.md` — 0
  multi-variant families in either lab recording (crAPI's
  v2.7/v3/v4.0 auth variants exist in the spec, not the
  traffic), so the asymmetry verdict is proven on the
  bundled fixture
  (`examples/versiondrift-sample-export.json`).
  Benchmark on this VM: ~0.5 ms per 400 exchanges.

### `internal/adminpath` — privileged-route (BFLA) inventory over recordings (Go-first, extra, built 2026-12-08)

The second extra-block build from the afternoon research
note (§1): Broken Function Level Authorization (OWASP
API5:2023) is the vertical sibling of BOLA — the admin
button is hidden, the endpoint answers anyone with a valid
session. Kaur (2026): 11.9% of confirmed cases were
vertical privilege failures.

- `Analyze(exchanges) []Route` — every recorded route
  carrying a privileged segment (admin, internal, manage,
  management, support, ops, console, backoffice,
  superuser, root), ID-shaped segments collapsed, with
  identities, methods, successes, write successes,
  refusals (401/403/404) and validation failures
  (400/409/422 — the BFLA literature's suspicious class:
  passed authorisation, failed later; counted apart from
  refusals, never merged).
- Verdicts: `"privileged_route_open"` (successes, no
  refusal ever) / `"privileged_route_inconclusive"` /
  `"privileged_route_refused"` (some check exists).
- A flag is a **signal, not a finding**: recordings do not
  carry caller roles — the successful identities may all
  be administrators. Confirmation needs a low-privilege
  probe (Week 3 traffic, stopped by the user) and the
  Week 4 oracle.
- CLI: `adminpath <export.json> [...]`. Live verification
  (2026-12-08): see
  `labs/verification/adminpath-2026-12-08.md` — crAPI's
  `/workshop/api/management/users/all` flags open (served
  both identities, no refusal); Juice Shop recordings
  carry no privileged route. Benchmark: ~0.5 ms per 400
  exchanges.

### `internal/fieldvis` — response field-visibility inventory over recordings (Go-first, extra, built 2026-12-08)

The second extra-block build from the afternoon research
note (§2): excessive data exposure (OWASP API3:2023) is
the read-side mirror of mass assignment — the serializer
emits the whole model, the UI displays three fields of
thirty, and the surplus is already on the wire. The
exposure module is the spec-side half; this is the
recordings-side half.

- `Analyze(exchanges) []Template` — per (method,
  template) over 2xx JSON responses, the field paths each
  identity actually received: nested objects by dot path,
  arrays traversed into object elements, depth-capped.
  Sensitive-named fields match name fragments (password,
  token, secret, hash, role, admin, ssn, internal, ...)
  against the last path component.
- Verdicts: `"sensitive_fields_exposed"` /
  `"field_set_differs"` (server projects by caller; the
  differing fields are the role-gated ones) /
  `"field_set_uniform"`. The CLI prints flagged templates
  with per-identity field lists; uniform templates are
  counted only.
- A flag is a **signal, not a finding**: a `role` field
  may be the caller's own. Field names only are recorded,
  never values, so the inventory cannot leak what it
  inventories. Confirmation needs canary comparison
  across identities (Week 4 oracle).
- CLI: `fieldvis <export.json> [...]`. Live verification
  (2026-12-08): see
  `labs/verification/fieldvis-2026-12-08.md` — crAPI
  dashboard serves a `role` field to both identities (1 of
  23 templates sensitive); Juice Shop Cards serves
  `data.cardNum` (1 of 5). Benchmark: ~3.0 ms per 400
  exchanges.

### `internal/tenantid` — client-supplied tenant-ID inventory over recordings (Go-first, extra, built 2026-12-08)

The second extra-block build from the afternoon research
note (§2): tenant isolation is a separate control from
authentication, and one recurring break is deriving the
tenant from the client — a tenant/org/account ID in the
query string or body that the server trusts instead of
deriving tenant context from the session. If the browser
sends it, an attacker can change it.

- `Analyze(exchanges) []Entry` — tenant-shaped fields
  (tenant/org/organisation/organization/account/
  workspace/company/customer ID, snake_case and camelCase)
  in query parameters and JSON request bodies (nested
  objects walked). Per (template, field, location):
  identities, distinct-value count per identity,
  successes and refusals. Values are never recorded, only
  counts. Headers are not in the Recorder export, so
  header-carried tenant IDs are out of scope.
- Verdicts: `"tenant_id_varies_per_identity"` (one
  identity sent ≥2 distinct values — client-chosen tenant
  context, or a genuinely multi-tenant account) /
  `"tenant_id_client_supplied"` (single value per
  identity; still worth removing from the request).
- A flag is a **signal, not a finding**: the server may
  ignore the field and derive the tenant from the
  session, which is the correct design. Confirmation
  needs a probe changing only the tenant value (Week 3
  traffic, stopped by the user) plus the Week 4 oracle.
- CLI: `tenantid <export.json> [...]`. Live verification
  (2026-12-08): see
  `labs/verification/tenantid-2026-12-08.md` — 0 entries
  in either lab recording; both verdicts proven on the
  bundled fixture (`examples/tenantid-sample-export.json`).
  Benchmark: ~1.0 ms per 400 exchanges.

### `internal/redirect` — open-redirect parameter inventory over recordings (Go-first, extra, built 2026-12-08)

The third extra-block build from the afternoon research
note (§1): open redirect (CWE-601) launders trust — the
link starts on the legitimate domain and bounces the
victim to an attacker page, or chains into OAuth
redirect_uri validation. Naive startsWith("/") validators
fall to protocol-relative `//evil.com` and backslash
values.

- `Analyze(exchanges) []Entry` — redirect-shaped
  parameters (next, return_to, returnUrl, redirect,
  redirect_uri, url, goto, continue, destination, back,
  target, callback, forward, redir) in query string or
  JSON body; each value classified by shape (relative /
  absolute_external / protocol_relative / backslash /
  absolute_same_host / other) against the request's own
  host; 3xx outcomes recorded. Values are classified,
  never recorded verbatim; external hosts are named.
- Verdicts: `"redirect_external_observed"` (external
  value sent and a 3xx followed) /
  `"redirect_external_sent"` / `"redirect_relative_only"`.
- A flag is a **signal, not a finding**: the Recorder
  export carries no Location header, so the 3xx target is
  unproven; an allowlist may have rewritten it.
  Confirmation needs a live probe watching Location
  (Week 3 traffic, stopped by the user).
- CLI: `redirect <export.json> [...]`. Live verification
  (2026-12-08): see
  `labs/verification/redirect-enumeration-2026-12-08.md` —
  0 redirect parameters in either lab recording; verdicts
  proven on the bundled fixture. Benchmark: ~1.5 ms per
  400 exchanges.

### `internal/enumeration` — ID-enumeration pattern inventory over recordings (Go-first, extra, built 2026-12-08)

The third extra-block build from the afternoon research
note (§2): enumeration is BOLA's scale sibling —
sequential IDs with no rate limit turn one IDOR into a
full database walk. The log pattern is sequential
iteration through object IDs with clusters of
authorisation failures.

- `Analyze(exchanges) []Entry` — per identity and object
  family (template up to the last numeric ID segment):
  distinct numeric IDs touched, longest consecutive run,
  monotonic +1 steps in recording order, success/refusal
  split. Families below five distinct IDs for one identity
  are omitted — ordinary use and probing are
  indistinguishable below that.
- Verdicts: `"enumeration_walk"` (run ≥4 or ≥4 monotonic
  steps) / `"enumeration_spread"` (wide, not sequential).
- A flag is a **signal, not a finding**: a crawler, admin
  export or list-then-detail client walks identically;
  the IDs may all belong to the caller. Ownership and the
  Week 4 oracle decide. ID values are counted, never
  listed.
- CLI: `enumeration <export.json> [...]`. Live
  verification (2026-12-08): see
  `labs/verification/redirect-enumeration-2026-12-08.md` —
  0 entries in either lab recording; verdicts proven on
  the bundled fixture. Benchmark: ~0.7 ms per 400
  exchanges.

### `internal/errorleak` — verbose-error disclosure inventory over recordings (Go-first, extra, built 2026-12-08)

The fourth extra-block build from the afternoon research
note (§1): a stack trace, SQL query or file path in an
error response hands the attacker the stack, versions and
query shape (CWE-209).

- `Analyze(exchanges) []Entry` — per template over error
  responses (status ≥400), leak categories matched in
  bodies: stack_trace, sql_error, file_path,
  internal_host, framework_debug, version_banner.
  Patterns are specific; a generic "error" word never
  matches. Category names and counts only — body text is
  never copied into the inventory.
- Verdicts: `"error_leak_observed"` / `"error_generic"`.
  The CLI prints leaking templates; generic ones are
  counted only.
- A flag is a **signal, not a finding**: a human reads the
  original recording before anything is reported
  externally.
- CLI: `errorleak <export.json> [...]`. Live verification
  (2026-12-08): see
  `labs/verification/errorleak-methodmix-2026-12-08.md` —
  crAPI errors all generic, Juice Shop none recorded.
  Benchmark: ~10.7 ms per 400 exchanges (regex-heavy; the
  slowest inventory module, still offline-trivial).

### `internal/methodmix` — HTTP verb-mix inventory over recordings (Go-first, extra, built 2026-12-08)

The fourth extra-block build from the afternoon research
note (§2): verb tampering exploits authorisation scoped
to specific verbs — verbs not enumerated bypass entirely,
and HEAD is the classic case.

- `Analyze(exchanges) []Entry` — per template with an
  unusual method observed (anything outside GET/POST/PUT/
  PATCH/DELETE): per-method hits, successes and refusals.
  Standard-only templates are omitted.
- Verdicts: `"verb_asymmetry"` (unusual method succeeded
  while a standard method was refused on the same
  template) / `"unusual_method_open"` /
  `"unusual_method_refused"`.
- A flag is a **signal, not a finding**: HEAD succeeding
  where GET succeeds is correct HTTP; confirmation needs a
  live verb sweep and the Week 4 oracle checking the
  effect.
- CLI: `methodmix <export.json> [...]`. Live verification
  (2026-12-08): see
  `labs/verification/errorleak-methodmix-2026-12-08.md` —
  no unusual methods in either lab recording. Benchmark:
  ~0.4 ms per 400 exchanges.

### `internal/signals` — unified signal roll-up (Go-first, extra, built 2026-12-08)

The integration build chosen when the user delegated the
steering: an operator should not run fifteen inventory
commands and merge output by eye.

- `Collect(exchanges, spec) []Signal` — runs actionlevel,
  versiondrift, adminpath, fieldvis, tenantid, redirect,
  enumeration, errorleak, methodmix, existoracle, grants,
  secondpath and xloc over the same recordings; with a
  spec, shadow and bulk join. Non-quiet verdicts roll up
  as `Signal{Module, Verdict, Subject, Detail, Loud}`;
  quiet verdicts (refused, uniform, generic, checked) are
  omitted. Loud = the module's strongest shape. Order:
  loud first, then module, subject, verdict. Detail lines
  are each module's own, verbatim.
- Signals are **not findings**: the roll-up adds no
  evidence and confirms nothing; it orders the questions
  Week 3/4 will answer.
- CLI: `signals [--spec <spec.json>] <export.json> [...]`.
  Live verification (2026-12-08): see
  `labs/verification/signals-2026-12-08.md` — crAPI 13
  signals, 2 loud (adminpath management route, fieldvis
  role field); Juice Shop 3 signals, 1 loud (cardNum).

### `internal/chainleak` + `internal/workflow` — chained-disclosure & workflow-context inventories (Go-first, built 2026-12-09)

- Research steering (2026-12-09 note): the 84-report BOLA
  taxonomy's two families with no module yet were Chained
  Disclosure and Workflow-Context. Both built as offline
  inventories over recordings; Week 3 replay stays stopped.
- `chainleak`: identifier provenance in recording order. A
  value disclosed in an id-like field of one identity's 2xx
  response and later used (path/query/body) by an identity
  never disclosed it is a chain; verdicts served /
  inconclusive / refused. Only strong values tracked (UUID,
  ObjectId, >=8-char strings, >=4-digit numbers); values are
  never printed — opaque alphanumeric path segments collapse
  to `{id}` in templates.
- `workflow`: state-transition action routes (POST/PUT/
  PATCH/DELETE with a transition word in the path — cancel,
  approve, refund, ...), the shape verb-based actionlevel
  misses. Verdicts: same object served to >=2 identities /
  served / refused-only. Object IDs counted, never listed.
- CLI: `chainleak <export.json> [...]`,
  `workflow <export.json> [...]`; both joined the `signals`
  roll-up (served/cross = loud).
- Lab verification: `labs/verification/chainleak-workflow-2026-12-09.md`
  — crAPI 1 chained entry (public community post, documented
  artefact), Juice Shop 0; workflow 0 templates on both labs
  (honest negative). Signals: crAPI 14/3 loud, Juice 3/1.

### `internal/rebind` — object-rebinding inventory (Go-first, extra, built 2026-12-09)

- Research steering (2026-12-09 extra note): Object
  Rebinding was the remaining named family in the 84-report
  taxonomy after chainleak/workflow. A write can authorise
  the path object while accepting a body/query foreign key
  after checking only existence, attaching another account's
  object or moving the caller's object across a boundary.
- `rebind` inventories named reference fields in
  state-changing requests only. Strong values only; values
  counted, never printed. Provenance is disclosure in
  earlier 2xx responses: cross-identity (disclosed to
  another identity, never the caller), unknown provenance,
  or own/shared (omitted). Verdicts split served /
  inconclusive / refused within cross and unknown classes.
- CLI: `rebind <export.json> [...]`; joined `signals`
  (cross served = loud; cross inconclusive and unknown
  served = non-loud).
- Lab verification: `labs/verification/rebind-2026-12-09.md`
  — 0 entries on both labs, signals unchanged (crAPI 14/3
  loud, Juice 3/1). Honest negative; fixture proves shapes.

### `internal/graphql` — GraphQL access-control inventory (Go-first, built 2026-12-10)

- Research steering (2026-12-10): inconsistent authorisation
  across alternate routes to the same record — export, bulk,
  webhook replay, GraphQL resolver — is the dominant real
  BOLA shape in recent pentest data. REST alternate routes
  were covered; GraphQL was completely absent.
- `graphql` inventories recorded GraphQL operations (JSON
  body, batched arrays, GET `?query=`, persisted-query
  envelopes) per root field: operation type, identities,
  object-ID variables/inline arguments, sensitive selected
  fields, introspection. Verdicts: `cross_id_served` (same
  ID value served to 2+ identities — shared/public objects
  look identical, so a probe target, never a finding),
  `introspection_served`, `sensitive_field_served`,
  `mutation_multi_identity`, quiet served/refused/
  inconclusive. HTTP 200 with GraphQL `errors[]` and no
  data for the root field counts as refused, not served.
- CLI: `graphql <export.json> [...]` (32nd subcommand);
  joined `signals` (cross-ID and introspection = loud).
- Lab verification: `labs/verification/graphql-2026-12-10.md`
  — 0 GraphQL operations on both REST labs, signals
  unchanged (crAPI 14/3 loud, Juice 3/1). Honest negative;
  no GraphQL lab target exists yet.

### `internal/websocket` + `internal/recovery` — socket & recovery inventories (Go-first, extra session 2, 2026-12-10)

- `websocket` (35th subcommand) inventories recorded socket
  endpoints: plaintext `ws://` to non-loopback, credential
  parameters in socket URLs (names only), upgrades served to
  multiple identities. `recovery` (36th) inventories account
  recovery: reset tokens in URL/response (names only),
  enumeration splits (2xx vs 404 on one template),
  cross-identity served flows. Both joined `signals` with
  remediation text. Recordings carry no headers, so upgrade
  auth/Origin and cache/CORS header verdicts are unobservable
  and never claimed — that constraint pivoted the planned
  cache module to recovery.
- `signals --html` renders the roll-up as a self-contained
  client HTML report (inline CSS, no scripts/external
  resources, all signal text escaped, optional calibration
  section) beside `--md`/`--sarif`.
- Lab verification:
  `labs/verification/websocket-recovery-2026-12-10.md` — 0
  socket/recovery endpoints on crAPI (50 exchanges) and
  Juice Shop (10). Honest negative; fixtures prove shapes.
- Same session: `ssrf`, `upload`, `login-throttle`
  inventories (37th-39th subcommands) joined the roll-up;
  crAPI recordings carry 2 internal-host SSRF signals
  (`mechanic_api`, `image_url`), upload/login surfaces 0.

### `internal/proofcontract` — offline evidence-pack contract (Go-first, extra session 2026-12-10)

- The proof bar defined before the engine: a versioned,
  strict-JSON evidence-pack schema with a validator.
  Required: distinct owner/accessed-as identities, canary
  marker as SHA-256 only, owner-baseline + accessed +
  reproduction exchanges (method, URL, status, redacted
  request/response SHA-256 hashes), oracle verdict
  (confirmed/refused/inconclusive) with its deterministic
  rule, confirmed verdicts requiring >= 2 runs with the
  second independently confirming, safety attestation
  cross-checked against the exchanges (scope hosts,
  allowed methods, redirects not followed, writes
  excluded), redaction attestation with named fields,
  and mandatory remediation text.
- CLI: `proof-contract <pack.json>` (34th subcommand);
  exit 0 valid, 1 contract problems (all listed, sorted),
  2 usage/read/parse errors. Unknown JSON fields are
  errors.
- Contract only: this validates packs offline; it does
  not replay traffic, run an oracle, or confirm findings
  (Week 3/4 remain stopped by the user).

### `internal/safetypolicy` — offline replay-safety audit (Go-first, extra session 2026-12-10)

- Steering: the 2026-12-09 multi-AI synthesis put
  safety-policy tests ahead of more inventory. Before any
  Week 3 replay exists, recorded traffic is audited for
  what would make replay dangerous: the same secret value
  sent to multiple hosts (SHA-256 compared, never stored
  or printed), secrets in URL query/userinfo (CWE-598),
  3xx redirects on external-shaped targets, hosts outside
  the allowed set (explicit `--allow`, else modal-host
  baseline), recorded destructive/financial writes, and
  successful writes with no idempotency key observed.
- CLI: `safety-policy [--allow <host,host>] <export.json>
  [...]` (33rd subcommand); joined `signals`
  (cross-host credential, secret-in-URL, redirect and
  destructive write = loud; scope escape and unsafe
  write = non-loud) with remediation text.
- Honest limit: recordings carry no headers, so
  Authorization/Cookie forwarding cannot be observed; a
  clean audit means no hazard visible in the recording,
  not proof of safety.
- Lab verification: `labs/verification/safetypolicy-2026-12-10.md`
  — crAPI 13 unsafe-write signals (signals roll-up now
  27/3 loud), Juice Shop 0 (unchanged 3/1).

### `internal/calibrate` — signal calibration (Go-first, multi-AI extra, built 2026-12-09)

- Research steering (2026-12-09 multi-AI panel): Gemini and
  an OpenRouter free model independently identified signal
  calibration/proof readiness as the highest-value work
  before Week 3. Claude, OpenAI and DeepSeek were attempted
  but had insufficient credit/balance.
- `calibrate` scores observed signals against seeded lab
  ground truth from versioned strict JSON envelopes. Matching
  is exact on module+subject after trimming whitespace;
  case sensitivity is preserved. Identical duplicates are
  deduplicated and counted; conflicting truth or observed
  signals are hard errors.
- Output is overall and per-module TP/FP/FN/TN, precision,
  recall and F1. Undefined metrics are `n/a`, never zero.
  Verdict mismatches are reported separately while still
  counting as true positives in v1. Modules with FP > TP
  are flagged high noise. Observed signals without a truth
  case are unlabelled coverage gaps, excluded from the
  confusion matrix rather than silently counted as false
  positives. Input SHA-256 hashes make the report a
  reproducible calibration attestation.
- CLI: `calibrate <truth.json> <signals.json>`.
- Verification: `labs/verification/calibrate-2026-12-09.md`
  — bundled fixture TP/FP/FN/TN 1/1/1/1,
  precision/recall/F1 0.500, one unlabelled signal.

### Lab calibration scorecards (multi-AI extra, built 2026-12-09)

- `signals --json` emits the versioned calibrate envelope,
  deduplicated by module+subject+verdict+loud; zero signals
  emit an empty array. Human output is unchanged.
- `labs/calibration/` carries provenance-labelled crAPI and
  Juice Shop truth cases and generated signal JSON.
  `expected: signal` means suspicious shape requiring
  verification, not a proven vulnerability. Labels derived
  from documented lab artefacts measure development-lab
  consistency, not held-out generalisation or field
  precision.
- Scores: crAPI precision 0.714, recall 1.000, F1 0.833
  (TP 5, FP 2, FN 0, TN 0); Juice Shop 1.000 across all
  three on two labelled cases. Verification:
  `labs/verification/lab-calibration-2026-12-09.md`.

### `internal/apicost` / `internal/webhook` / `internal/signedurl` — API4, webhook-trust, presigned-URL lifetime (Go-first, built 2026-12-10 evening wave 2)

- `api-cost` (50th CLI) is the OWASP API4 inventory:
  client-chosen cost shapes with fixed exported
  thresholds (page ≥ 1000 or -1, unpaginated list ≥ 100,
  GraphQL depth ≥ 10 / aliases ≥ 20 where query text is
  observable, response ≥ 1 MB, repeated identical
  expensive ≥ 5 × ≥ 100 KB). Cost itself (CPU, timing,
  compression, caching) is not recorded and never
  claimed; details are names and numbers only.
- `webhook` (51st CLI) judges only observable data:
  callback destination category, cross-identity webhook
  writes, and unsigned-looking receivers. Signature
  headers are unobservable in headerless recordings, so
  the verdict name and detail state that a signature may
  have been present and valid; privilege is likewise
  never claimed for cross-identity registration.
- `signed-url` (52nd in the historical ordinal chain;
  `signals` was never numbered, so the dispatch table
  holds 53 named subcommands) is its own module, not folded
  into apicost or safetypolicy: presigned-URL lifetime
  is a server-minted capability's expiry axis, neither
  resource consumption nor a client-sent secret.
  Lifetime is proven only from the recording (duration
  expiry or paired issue/expiry timestamps); epoch-only
  expiry is `signed_url_expiry_unjudgeable`, never
  compared to the wall clock. Entries keep
  scheme://host only — no object path, no signature.
- All three joined `signals` + remediation, carry
  fixtures, 60s value-leak fuzz runs and benchmarks.
  Lab verification (read-only): 0 shapes on the crAPI
  (50 exchanges) and Juice Shop (10) recordings for all
  three — honest negative; the recordings contain none
  of these shapes, which is not evidence either lab is
  safe against them.

### Header capture + `internal/headerpolicy` — recorded header policy (Go-first, built 2026-12-10 evening wave 5)

- Recordings carried no headers, so cache-privacy and
  credentialed-CORS verdicts were unjudgeable and even
  "was this request authenticated?" was invisible. The
  fix is opt-in capture, never raw headers: per header,
  lower-cased name + presence flag, with values stored
  only for a conservative allowlist of policy headers
  (content-type, cache-control, access-control-allow-*,
  origin, accept, vary, pragma, expires, hardening
  directives). Authorization/Cookie/Set-Cookie/API-key
  and any unclassified header are presence-only —
  allowlist, not denylist, so a novel secret-bearing
  header is redacted by default. CSP (nonces), Location
  (reset tokens) and ETag (private-content hash) are
  deliberately excluded. `Exchange.RequestHeaders` /
  `ResponseHeaders` are nil unless capture was opted
  into (`Recorder.SetHeaderCapture`, `record --headers`,
  `import-har --headers`); nil means unjudgeable, never
  "absent". JSON is backward-compatible (omitempty
  `request_headers`/`response_headers`); default
  recordings are byte-for-byte the old format.
  Sanitisation re-runs at capture, export, load and HAR
  import, so a foreign export cannot smuggle a secret
  value in or re-export one; over-long values drop to
  presence-only. Planted-secret tests pin all of it.
  Limits: header names are stored; Go transport-added
  request headers may be missing; Host/Content-Length
  are not recorded.
- `internal/headerpolicy` is a new module rather than a
  safetypolicy extension: safetypolicy asks "is it safe
  to replay this recording?", headerpolicy asks "is the
  target's header policy exposing private data?" —
  different questions, different remediation.
  Verdicts: `private_response_public_cache`,
  `private_response_shared_cacheable` (s-maxage > 0),
  `cors_wildcard_with_credentials`,
  `cors_null_origin_with_credentials`,
  `cors_credentialed_external_origin` (non-loud; may be
  a legitimate trusted frontend). Each requires the
  recorded value; absent/uncaptured headers are counted
  unjudgeable (`CoverageOf`), never claimed. Cache
  verdicts require authentication presence evidence and
  a 2xx GET/HEAD. Joined `signals` + remediation;
  `header-policy` is the 54th named subcommand.
- `docs/security.md` records the tool's own threat model
  (recording handling, redaction, scope guard) and the
  dependency note: one direct dependency,
  `gopkg.in/yaml.v3 v3.0.1`.

### Hardening posture + cookie flags + credential presence (Go-first, built 2026-12-10 evening wave 6)

- `internal/headerpolicy` was extended rather than a new
  module started: hardening posture is the same question
  (the target's declared header policy) over the same
  opt-in records as cache/CORS, and one report keeps the
  posture together. Absent hardening headers are judged
  only when response-header capture was on (non-nil
  records) — absence is the posture, but nil capture stays
  unjudgeable and is counted, never claimed. Verdicts:
  HSTS missing/weak on https (max-age < 31536000;
  includeSubDomains/preload not required),
  X-Content-Type-Options missing/invalid, frame protection
  missing/weak, Referrer-Policy missing/weak (effective
  token unsafe-url or unrecognised), Permissions-Policy
  missing (legacy Feature-Policy counts). A header present
  with no recorded value (over-long, dropped at capture)
  is neither missing nor weak.
- Frame protection vs CSP is handled honestly: the CSP
  value is never recorded (nonces), so a present
  Content-Security-Policy suppresses both frame verdicts —
  frame-ancestors may be doing the job and cannot be
  verified — and `Coverage.FrameCSPOnly` counts those
  exchanges instead of claiming either way.
- Set-Cookie capture stores attribute flags only: Secure,
  HttpOnly, SameSite as a category ("", lax, strict, none,
  invalid), Path presence, and a `session_like` boolean
  computed from the cookie name at capture time. The name
  and value are discarded before the record exists — the
  boolean approach was chosen over storing the name
  (usually safe, but not needed) and over judging all
  cookies generically (preference cookies legitimately
  lack HttpOnly). Limits: an opaquely-named session cookie
  is missed, an "auth_*" preference cookie is flagged for
  review. The sanitiser keeps flags only on set-cookie
  records and coerces planted SameSite text to `invalid`
  at every boundary (capture/export/load/HAR), pinned by
  planted-secret tests. Session-cookie verdicts:
  missing Secure/HttpOnly/SameSite, invalid SameSite, and
  SameSite=None without Secure (which replaces, not
  duplicates, the generic missing-Secure verdict).
- `internal/safetypolicy` gains
  `credential_header_cross_host`: Authorization/Cookie
  presence for one identity appearing on a different host
  than the host it was first seen on (per identity, per
  header, recording order). This is the observable shape
  of credential forwarding under presence-only capture —
  it cannot prove the same value travelled, and the
  detail line says so. Without capture it is unjudgeable
  (`CoverageOf`, printed by the CLI), never clean.
- Verification: headerpolicy fuzz 120s (1,399,444 execs)
  and header-sanitiser fuzz 120s (706,069 execs), both
  PASS with value-leak invariants; a deterministic
  random-header property test pins that planted secrets
  never survive on non-allowlisted headers or in cookie
  fields. Fixture now yields 5 header-policy signals;
  tutorial output recaptured from the binary.

### API-key leakage, deserialization split, report a11y, E2E + stress (Go-first, built 2026-12-10 evening wave 7)

- `internal/apikeyleak` is a new module rather than a
  safetypolicy/errorleak extension: safetypolicy judges
  replay hazards by parameter name, errorleak judges
  verbose-error categories; this module judges the
  value's shape — provider prefix formats (AWS,
  GitHub, GitLab, Slack, Stripe live, Google,
  OpenAI-style, PEM private-key headers) and labelled
  secret fields — in request URLs, request/response
  bodies and error responses, and resolves ownership
  by SHA-256 value hash across the recording. Verdicts:
  `cross_identity_key_served` (sent by one identity,
  served 2xx to another), `public_endpoint_key_exposure`
  (anonymous identity, `public` path segment, or the
  same value served to ≥2 identities with no sender),
  `key_in_error_response`, `key_in_url_served` (loud);
  `key_in_response_body` (non-loud — legitimate
  issuance looks identical); `own_key_echo`,
  `key_in_request_body`, unserved shapes (quiet,
  omitted from the roll-up). Stripe test keys,
  placeholders and labelled JWTs are not inventoried;
  a bare `token` field is not labelled. Values are
  hashed at scan time and never stored or printed —
  pattern kind and location only. Shape is not
  validity. `api-key-leak` is the 55th named
  subcommand. An exact literal-hint prefilter keeps
  benign bodies out of the provider regexes.
- Deserialization split: `internal/xxe` conflated XML
  external-reference resolution with native object
  reconstruction. The Java/PHP/.NET/YAML/pickle markers
  moved unchanged to `internal/deserial` with their own
  verdict family (`deserialization_marker_served`),
  CLI command (`deserial`, 56th), signals module name
  and remediation; `xxe` keeps only the XML shapes.
  Tests were split with the code, and each module now
  pins that the other's markers are ignored.
- HTML report accessibility/print: semantic landmarks
  (header/main/footer, `aria-labelledby` sections,
  captioned tables with `scope="col"`), skip link to
  `#main`, contrast-safe palette (loud marker
  `#9c1c0e` on white; loudness also carried by the
  `[loud]` text), visible focus outline, and print
  CSS (`@page` margins, white/black, break-inside
  avoid). Golden HTML regenerated and the diff
  reviewed: structure/palette only, report content
  unchanged. Escaping tests extended, not weakened.
- End-to-end CLI integration test drives the synthetic
  calibration export through the dispatch table:
  signals text/JSON (byte-identical to the committed
  snapshot)/Markdown/HTML/SARIF, calibrate
  (TP 7 FP 0 FN 0 TN 5), bench, header-policy (fixture
  judged; synthetic unjudgeable) and proof-contract,
  asserting exit codes and key substrings.
- Large-input stress: 10,000 synthetic exchanges
  through `signals.Collect` in ≈1.4–1.7 s
  (≈0.14–0.17 ms/exchange, machine-local), asserted
  under a generous 30 s anti-quadratic bound and
  deterministic across runs; `BenchmarkCollect10k`
  added. See `docs/benchmarks.md`.
- Verification: fuzz apikeyleak 120s (1,061,210 execs)
  and deserial 60s (171,877 execs), both PASS with
  value-leak invariants, no corpus retained. Lab
  recordings (read-only): `api-key-leak`, `deserial`
  and `xxe` all 0 shapes on crAPI (50 exchanges) and
  Juice Shop (10) — honest negative. Synthetic
  calibration snapshot byte-identical after the wave.

### Timing side-channel — design only (2026-12-10 evening wave 8)

No module was built: `models.Exchange`, the recorder
export and HAR import carry no timing fields (HAR
`time`/`timings`/`startedDateTime` are dropped on
import), so every readable recording is timing-blind and
a verdict could only be fabricated from order/status/body
size. `docs/timing-side-channel.md` records the design
for when opt-in, duration-only capture exists:
operator-declared auth/enumeration cohorts (never inferred
from bodies), a minimum-samples floor per cohort below
which the cohort is unjudgeable, median ratio **and**
absolute median difference thresholds, an IQR-overlap
inconclusive rule, like-for-like interleaved collection,
and fixed deterministic thresholds to calibrate against
labelled synthetic/lab data before any verdict ships.
`docs/timing-synthetic-schema.json` is the schema
proposal; no command reads it. The same wave's
self-review of the day's modules (bench, apicost,
webhook, signedurl, headerpolicy, apikeyleak, deserial)
fixed two value-leak paths (headerpolicy raw-URL echo on
parse error; apikeyleak key-shaped path segment in the
endpoint template), two map-order nondeterminisms
(signedurl expiry choice; webhook signature field), an
apicost huge-float wrap, and a quadratic deserial
raw-pickle scan — each pinned by a regression test.

### Endpoint-template redaction (2026-12-10 evening wave 9)

Wave 8's residual — non-key-shaped token path segments
rendered verbatim in endpoint templates codebase-wide —
is closed by one shared rule in `internal/models`
(`template.go`): `FoldPathSegment` folds a token-shaped
segment to `{redacted}` and leaves route structure
unchanged; every template renderer applies it to the
segments it would otherwise keep, after its own `{id}`
fold. Token shape is deliberately conservative in the
slug direction: JWT-shaped, hex ≥32 with a letter,
base64url ≥24 with upper+lower+digit (≥32 relaxes to
digit+one letter class with distinct-character floor, or
upper+lower at ≥4.2 bits/byte entropy), percent-decoded
and `name=value` forms, and email-shaped segments
qualify; hyphenated slugs, camelCase route words,
filenames, numeric IDs, UUIDs and 24-hex ObjectIds do
not. Recovery keeps its semantic `{token}` placeholder
and jwtalg its `{jwt}`, both now also gated by the
shared detection. `RedactURL` (scheme/host kept, path
folded, query/fragment/userinfo dropped) covers the
verbatim-URL surfaces the planted-token regression test
exposed: xloc conflict URL, SARIF artifact URI and
logical location, and the `analyze` flagged-verdict
print; existoracle/chainleak/workflow template an
unparseable URL to `/` instead of echoing it. Internal
identity keys (ownership `SourceEndpoint`) are unchanged
— they are never printed, only folded into families.
Calibration snapshots and report goldens are unchanged.
Fuzz: models folding 120s (2,902,990 execs), signals
collect with a planted token segment 120s (154,400
execs), both PASS.

### Closing fuzz + coverage + docs audit (2026-12-10 evening wave 10, closing)

No new module or command. The least-fuzzed parsers gained
targets: bench argument parsing and calibrate
truth/signals parsing+scoring, both with planted-secret
error-echo invariants — which surfaced operator-text
echoes in bench and calibrate error messages, now removed
(module name at most). The proof-contract validator
target gained sorted/deterministic invariants. Coverage
final: 92.2% of statements over 66 packages, lowest
own-package crawl 85.0%; models 76.0% → 86.0% via header
lookup tests, nothing under 80%. Docs audit verified
dev-log/CHANGELOG waves 1–10, CLI catalogue parity
(56 named subcommands) and relative links. Go suite:
1056 tests passing, 56 CLI commands.

### True-closing fuzz + crawl coverage (2026-12-10 evening wave 11, true closing)

New fuzz targets for the three previously unfuzzed pure
packages chosen from the wave-10 lowest-coverage list
(crawl needs a network mock; the models/recorder header
sanitiser was already 120s-fuzzed in wave 6): jwtclaims
(planted claim values never reach the name/type-only
inventory or comparison), sarif (planted token segment
and query never reach the marshalled log; deterministic
valid JSON), bulk (arbitrary spec/bodies; closed verdict
sets; canary never in Detail; spec unmutated) — 120s
each, all PASS, no corpus, no production change. Crawl
gained genuine logic-path tests (header-capture
plumbing, second-401 recorded as-is, refresh-failure
aborts, parallel 401 retry in seed order,
unknown-label/empty/workers>seeds, RecordAll partial
map): crawl 85.0% → 97.0%, total 92.2% → 92.4% over 66
packages, lowest now models 86.0%. Go suite: 1078 tests
passing, 56 CLI commands.

### Zombie APIs + sensitive business flows (2026-12-11 daily build)

Research-first (OWASP API Top 10 2023 still current;
Langflow CVE-2026-55255 BOLA, Hoppscotch CVE-2026-50160
mass assignment CVSS 10.0) pointed at the two classes
the inventory had not covered. `zombie-api` (57th CLI)
is the API9 inventory over traffic alone, no spec:
deprecation evidence (Deprecation/Sunset header
presence, or `"deprecated": true` in a JSON body),
an old version still serving successes beside a newer
one, and the same family on a non-production host.
It is distinct from versiondrift (auth asymmetry
across variants) and shadow (needs a spec). `business-flow`
(58th CLI) is the API6 inventory: money/identity/
automation flows recognised from path tokens, with
client-priced keys on mutating requests only, negative
or zero quantities, repeated one-time flows (body-hash
note: identical retry-shaped vs varied), and skipped
multi-step steps proven against another identity's
trace. A Gemini panel review applied two fixes the same
day (mutating-method-only pricing; the retry-shape
note); OpenRouter's key is expired (401) and the other
three panel services remain credit-blocked. Lab
verification (read-only, saved recordings): zombie-api
0 families on both labs; business-flow 5 signals on
crAPI (2 loud client-priced coupon endpoints, one
honestly ambiguous coupon-creation case) and 0 on Juice
Shop. The same verification caught a real bug: `signals
--json` deduped on the printed fields alone and silently
dropped 7 of 11 secondpath signals; the dedupe key now
includes Detail (schema unchanged) with a regression
test pinning text == JSON at 34 signals / 7 loud on
crAPI. Synthetic snapshot gained one quiet bizflow
signal; score unchanged (TP 7, FP 0, FN 0, TN 5, 2
unlabelled). Go suite: 1178 tests passing, 58 CLI
commands, coverage 93.7% over 68 packages (new modules
96.8% / 97.2%), lowest webhook 88.3%. Closing fuzz 120s
each on both new modules, both PASS, no corpus
retained. Panel follow-up the same day added
`bizflow_distributed_use`, a `LowTraffic` canary note
on zombie families seen once in 50+ exchanges, and
hardened apicost (86.2% → 97.2%), tenantid
(86.3% → 94.1%), models (86.0% → 95.0%), grants
(87.4% → 95.5%), bulk (87.3% → 94.7%), session
(87.7% → 90.8%), jwtclaims (87.8% → 96.7%),
secondpath (87.8% → 91.0%), coverage (88.1% → 99.0%)
and graphql (88.4% → 93.6%). Scale check on a
synthetic 10,000-exchange export: zombie-api 0.13s,
business-flow 0.10s, full signals roll-up 1.03s.

### Extra session (2026-12-11 evening — completing the 3-hour floor)

The daily build did 66 minutes of active work, so an
extra session added ~114 minutes to complete the floor.
Research (API4 unbounded pagination, API3 excessive
data exposure with the Nov 2026 pre-auth PII leak and
Gravity SMTP CVE-2026-4020, API4 search-side costs)
steered three new inventory modules, all verification-
first signals: `pageable` (59th CLI — large pages,
deep offsets, unpaged lists, large unpaged bodies;
only served 2xx count), `pii-leak` (60th CLI — secret
fields loud, PII fields quiet, PII value shapes with
Luhn-checked cards; values never recorded) and
`search-filter` (61st CLI — deep filter nesting, sort
parameters, wildcard terms). Lab verification on the
saved recordings: pageable 1 signal on crAPI (an
18-item unpaged list) and 0 on Juice Shop; pii-leak 19
quiet on crAPI (the management users list returns
every user's email and phone to both identities,
corroborating its privileged_route_open signal) and 3
quiet on Juice Shop; search-filter 0 on both labs (no
search-shaped endpoint in the recordings). Roll-up on
crAPI 34 → 54 signals, loud unchanged at 7.
Synthetic calibration snapshot unchanged (TP 7, FP 0,
FN 0, TN 5). Coverage hardening the same session: new
modules 90.2% / 93.0% / 94.6%, webhook 88.3% →
95.3%; the hardening caught one real gap (the phone
shape missed a leading parenthesis) and two
test-expectation errors. Fuzz 120s each on all three
new modules, all PASS; two small corpus entries
retained (piileak 1, searchfilter 1), pageable none.
Scale check on a synthetic
10,000-exchange export: pageable 0.19s, pii-leak
0.16s, search-filter 0.10s, full signals roll-up
1.59s (~0.16 ms per exchange). Go suite: 1618 tests
passing, 61 CLI commands, coverage 99.6% over 71
packages (full-suite profile; lowest crawl 97.0%,
every package ≥ 97.0%).
Coverage hardening continued the same session across
22 packages (sarif 88.4% → 97.1%, existoracle 88.5% →
100%, differ 88.9% → 93.5%, sessionvalues 89.0% →
95.8%, calibrate 89.1% → 95.7%, jsonx 89.3% → 96.4%,
recorder 89.7% → 95.8%, chainleak 89.7% → 92.3%,
headerpolicy 89.8% → 99.5%, signals 89.8% → 100%,
identities 90.0% → 98.9%, pageable 90.2% → 98.3%,
workflow 90.2% → 97.6%, jwtalg 90.2% → 93.1%,
session 90.8% → 97.9%, recovery 90.8% → 97.7%,
exposure 90.9% → 98.9%, apikeyleak 91.0% → 98.9%,
secondpath 91.0% → 98.3%, rebind 91.0% → 98.7%,
shadow 91.0% → 100%, signedurl 91.5% → 100%,
protopollution 91.6% → 99.4%, ssrf 91.9% → 96.7%,
redirect 92.2% → 100%, chainleak 92.3% → 97.4%,
enumeration 92.3% → 100%, corspreflight 92.4% →
100%, massassign 92.9% → 98.4%, piileak 93.0% →
99.3%, searchfilter 94.6% → 99.2%, jwtalg 93.1% →
98.3%, xxe 93.1% → 100%, ownership 93.3% → 100%,
differ 93.5% → 98.1%, graphql 93.6% → 99.6%,
methodmix 93.8% → 100%, depgraph 93.8% → 100%,
tenantid 94.1% → 100%, fieldvis 94.2% → 100%,
xloc 94.3% → 97.9%, specsecurity 94.3% → 99.0%,
safetypolicy 94.4% → 100%, oauth 94.5% → 99.6%,
bulk 94.7% → 99.1%, scope 94.7% → 100%,
errorleak 94.9% → 100%, deserial 94.9% → 100%,
models 95.0% → 99.4%, actionlevel 95.1% → 100%,
adminpath 95.3% → 100%, webhook 95.3% → 98.6%,
idanalysis 95.5% → 100%, grants 95.5% → 99.5%,
accessmatrix 95.6% → 99.3%, calibrate 95.7% →
97.8%, hostinject 95.7% → 100%, recorder 95.8% →
98.8%, main CLI 95.8% → 97.8%, sessionvalues 95.8%
→ 99.0%, upload 96.1% → 100%, jsonx 96.4% →
97.6%, authasym 96.5% → 100%, versiondrift 96.6% →
100%, ssrf 96.7% → 100%, jwtclaims 96.7% → 99.2%,
zombieapi 96.8% → 100%, crawl 97.0% → 97.7%,
cachedeception 97.2% → 100%, sensitivefile 97.2% →
100%, apicost 97.2% → 99.6%, bizflow 97.3% → 100%,
chainleak 97.4% → 100%, workflow 97.6% → 98.8%,
recovery 97.7% → 98.9%, xloc 97.9% → 99.5%,
session 97.9% → 99.0%, differ 98.1% → 99.1%,
main CLI 97.8% → 98.2%, calibrate 97.8% → 100%,
secondpath 98.3% → 100%, jwtalg 98.3% → 99.4%,
loginthrottle 98.5% → 100%, webhook 98.6% →
100%, rebind 98.7% → 100%, workflow 98.8% →
100%, recorder 98.8% → 99.4%, exposure 98.9% →
100%, recovery 98.9% → 100%, main CLI 98.2% →
99.1%), pinning sort tiebreaks, Detail sentences
for every verdict, unparseable-URL guards,
token/placeholder shapes and config-loader
rejections. Local only — not pushed.

### Live verification (2026-12-05 evening, real labs)

The session + crawl work was verified against the live labs, not
just `httptest` servers. The native crAPI stack
(`labs/native/start-crapi.sh`) and Juice Shop
(`labs/juice-shop-runtime`) were started on this VM, accounts
re-provisioned (`labs/reprovision.py`), and the Go binary drove
the full flow:

- crAPI: `login` (flat `token`) succeeded for alice + bob,
  `validate-config` accepted the written identities file,
  `record` captured the dashboard + vehicles list as each
  identity, and `analyze` ran over the exports (2 files,
  4 exchanges).
- Juice Shop: `login` (nested `authentication.token` + `token`
  cookie) succeeded for alice + bob, `record` captured
  `/rest/products/search` + `/api/Products` as each identity.

Exports were checked for leaked auth material (no `Bearer` /
JWT-shaped strings present). Honest caveat, stated plainly: the
`analyze` runs over these tiny 2-URL samples flag raw conflicts
(crAPI: 1 `policy_violation` on object `0` in the dashboard;
Juice: 46 conflicts on the public product list) — those are
unfiltered ownership signals on shared/public data, NOT verified
findings. Deterministic confirmation (canary + oracle + second
clean run) is Week 3/4 work and was not claimed here.

### Eighteen inventories (2026-12-12)

The daily build plus extra session added eighteen
offline inventories (62nd–79th named subcommands), each
following the same contract: recorded traffic only,
signals never findings, loud verdicts into the unified
roll-up with remediation, quiet shapes in the module's
own command, values/secrets never recorded.

Morning: `raceguard` (duplicate one-time success,
unguarded race surface), `amplify` (GraphQL
batching/aliasing, REST array packs), `pathnorm`
(non-canonical spellings served, canonical refused),
`csrfguard` (cookie-auth writes with no defence
visible), `cachepoison` (unkeyed headers on
shared-cacheable responses), `hpp` (duplicated
parameters), `grpcguard` (reflection, sensitive
methods, plaintext), `soapguard` (WSDL, missing
WS-Security), `ratelimit` (many served hits, zero
throttle evidence).

Extra session: `sessionfix` (pre-auth cookie surviving
login — structural judgement only, cookie values are
never recorded; logout-no-clear loud only where a
session cookie was observed, panel guard), `injectmark`
(probe-correlated and soft error signatures, NoSQL
operators; uncorrelated >=400 detail stays with
errorleak), `methodoverride` (`_method` and override
headers, including legacy spellings), `paramtype`
(operator objects, multi-type parameters with the
additive scalar+array contract excluded from loud,
JSON-in-query as its own family), `sri` (cross-origin
scripts without integrity, mixed content), `loginform`
(password forms over http / via GET, action downgrade),
`frameguard` (unsandboxed cross-origin iframes, sandbox
escape combo, http framing), `referrerleak` (sensitive
URL parameters + cross-origin subresources),
`cookieprefix` (__Host-/__Secure- contract violations,
wrong-case prefixes, prefix over plaintext http; the
recorder stores prefix category + Domain-present +
Path-root flags computed at capture, cookie name and
value still discarded).

Verification: lab recordings — crAPI roll-up 54 → 56
(2 quiet raceguard coupon-surface), loud 7; Juice Shop
unchanged (6, loud 1); seventeen modules honest
negatives there. Synthetic calibration extended:
TP 15 / FP 0 / FN 0 / TN 11. Fuzz 120s × 18 PASS, race
clean. Go suite 2123 tests, 79 CLI, 99.5% coverage over
89 packages. Local only — not pushed.

### Thirteen inventories (2026-12-13)

The daily build added thirteen offline inventories
(80th–92nd named subcommands), same contract as the
2026-12-12 eighteen: recorded traffic only, signals
never findings, loud verdicts into the roll-up with
remediation, quiet shapes in the module's own command,
secret values never recorded or printed.

`smuggleguard` (CL+TE both served, obfuscated
Transfer-Encoding names, response framing; the recorder
does not capture Go-transport Content-Length, so this
judges HAR/imported/explicit headers — absence is not
proof), `cspguard` (missing/report-only CSP,
unsafe-inline without a superseding nonce/hash,
unsafe-eval, wildcard and data:/blob: script sources;
meta-delivered policies judged from the body),
`isolationguard` (COOP/COEP/CORP and Permissions-Policy
values — already allowlisted, previously unjudged),
`captchaguard` (sensitive flows with no anti-automation
marker, replayed captcha token values compared
internally and never printed), `jsonpguard` (callback
answered as JavaScript, reflected, as text/html, or on
a sensitive path), `domsink` (DOM source+sink
co-occurrence, eval family, javascript: URIs),
`postmessageguard` (listeners without origin-check
patterns, JSON.parse of unchecked data, wildcard
targetOrigin), `jslib` (versioned script URLs below
known-fixed/EOL thresholds, npm-CDN `@` forms included),
`dirlisting` (autoindex served; listing markers behind
a 403), `samlguard` (unsigned assertion shape by
element presence only, external RelayState, plaintext
SAML; assertion content never stored), `otpguard`
(codes in URLs, short codes accepted, attempt volume;
codes never printed), `csvguard` (formula-leading cells;
cell contents never printed), `passwordpolicy`
(signup/change/reset form minlength posture).

Recorder change: Content-Security-Policy yields a
boolean directive-category shape at capture
(`models.CSPShape`), following the Set-Cookie flags
precedent — policy text, nonces and host lists are
discarded. Duplicate policies merge by intersection.
A shape-less CSP header (pre-2026-12-13 recording)
beside a shaped one does not change the verdict with
header order.

Verification: lab recordings — all thirteen honest
negatives (headerless API traffic), roll-up unchanged
(crAPI 56 signals, 7 loud; Juice Shop 6, loud 1).
Synthetic calibration synthetic-20261213: TP 13 / FP 0 /
FN 0 / TN 13; older sets re-scored, labelled scores
unchanged, unlabelled 2 → 4 and 51 → 57. Panel review
(Gemini) added four verdicts; coverage review (all
thirteen packages to 98.8–100%) fixed case-variant
parameter nondeterminism (jsonpguard, samlguard),
same-host RelayState with explicit port, and the
passwordpolicy weak+strong dual verdict. Fuzz 120s × 13
PASS, race clean. Go suite 2511 tests, 92 CLI,
99.5% coverage over 102 packages. Local only — not
pushed.

## 2026-12-14 — HTML-surface inventories (39 modules, CLI 93–131)

Three waves of offline inventories over the recorded HTML
document and browser-API shapes: mixed content, form
transport, tabnabbing, iframe sandbox, meta refresh, base
tag, service worker, web manifest, autocomplete, download,
content-type, charset, anchor ping; worker, SVG, inline
handlers, CSS, import maps, speculation rules, link rel,
fonts, media, web storage, device APIs, clipboard, WebRTC;
CSP report endpoints, Trusted Types, document.domain,
window.open, location, credentialed fetch/XHR/beacon/
EventSource, history, notification, payment, credential
management. All loud-only into the signals roll-up with
remediation; shapes are categories only (no hosts, URLs,
values). Calibration: three synthetic sets, each
TP 13 / FP 0 / FN 0 / TN 13; the first caught a real
contenttypeguard fragment-sniffing gap, fixed. Labs:
all 39 honest negatives, roll-up unchanged (crAPI 56/7,
Juice 6/1). Panel review (Gemini) warns of noise-to-signal
inflation and strategic drift from the replay/oracle core
(Week 3, owner-stopped) — recorded, not dismissed.
Continuation waves 4–6 added 39 powerful-browser-API
inventories (132nd–170th CLI): device APIs (USB, serial,
HID, Bluetooth, MIDI, NFC), capture/share/location,
storage (IndexedDB, Cache Storage, OPFS), transport
(WebTransport, push, background sync) and platform
(WebGPU, WebNN, WebCodecs, WebAuthn create). Loud =
insecure-context use, plus protocol-handler built-in
scheme, presentation http receiver and MIDI sysex.
Calibration wave4/5/6 each TP 13 / FP 0 / FN 0 / TN 13;
labs unchanged. Go suite 4014 tests, 170 CLI, 99.1%
over 180 packages, race clean, fuzz PASS (45s × 39 new
packages; 90s signals/calibrate). Local only.

## 2026-12-15 — Write/delete CLI wiring + authorization matrix

Yesterday's state-verification library is now operator-
facing: `plant-canary` (172nd CLI: owner creates the
canary object, read-back verifies the marker, marker
file 0600 written only after verification, hash-only
output), `verify-write` (173rd: one cross-identity
write/delete judged by owner read-back; second clean
run required before reportable; delete without restore
is a candidate, exit 3; evidence pack on reportable),
and `authz-matrix` (174th: a plan file of checks run
into one authorization matrix table + JSON, so the
patched-read/forgotten-write partial fix is visible at
a glance). The `replay` command also gained the
cache-leak control in the CLI (fresh-conditions replay
must still confirm, else `cache_leak` INCONCLUSIVE).
Evidence packs are class-aware: titles say deleted /
modified / transitioned state of, remediation carries
the data-layer scoped-lookup + 404 + two-user-test fix,
and the replay script warns before re-running a
destructive write. Bug fixed: the replay engine never
captured response headers into the exchange, so the
oracle's ETag snapshot was always empty; allowlisted
ETag/Last-Modified/Content-Type are now captured,
Set-Cookie never. Live crAPI/Juice planting is still
open: the labs were not running in this environment
(no docker/podman), so no live-lab claim is made.

Hardening findings 2026-12-15 (fixed same day unless
noted): private-value oracle branch ignored negative/
unauthenticated controls (fixed); scope guard accepted
non-http schemes, userinfo, out-of-range ports and
case-sensitive allowlist entries (fixed); differ masked
canary hex tails in free text and ID-array elements
(fixed); identities label whitespace normalised;
Identity/Credentials gained redacted String(). Known
open gap: access-matrix collection/list-endpoint leak
for detail-learned objects classifies inconclusive
(family mismatch api/things#id vs api/things/{id}) —
conservative, never a false violation; fix needs a
family-bridging decision. Proof-contract marker hash
is form-checked only; a hex-preserving tamper is
undetectable without a reference hash.

Hardening wave 2, 2026-12-15 (all fixed same day):
recorder followed out-of-scope redirects with the
identity's auth (now scope-checked per hop); report
Markdown subjects/details were unescaped (hostile
target could forge headings/loud markers) and HTML
lacked dark mode; SARIF signal subjects passed through
unredacted; jsonx accepted trailing data, duplicated
keys and unbounded nesting (1000 cap); exposure missed
private_key/credit_card/card_number spellings;
idanalysis empty family had no kind; chainleak leaked
separator-ID values, treated valid/hybrid/android as ID
fields, sorted non-deterministically and missed
negative IDs; grants counted ID-prefix delivery,
refused revocations and missed uppercase ID keys;
shadow leaked opaque IDs and HasObjectID was
hit-order-dependent; workflow labelled 500-only
transitions refused-only (new transition_inconclusive
verdict); ratelimit printed secrets in sensitive
segments, split encoded spellings and shared slices;
bulk missed bare-array bodies, $ref ids properties and
was non-deterministic on map iteration; hpp/raceguard
leaked opaque IDs (raceguard also shared slices, hpp
method case and JSON type-differing duplicates);
GraphQL manufactured crosses (absent root served by
sibling data, IDs attributed to every root, valid/grid
variable names, float64 ID collision, batch drop,
sensitive-without-presence, fragment/multi-operation
and persisted-GET gaps); adminpath/secondpath opaque
IDs — fixed centrally in models.FoldPathSegment
(opaque/separator IDs fold to {id} everywhere) plus
secondpath camelCase keys, UUID-case families, sorted
query refs and bare-array bulk; specsecurity labelled
malformed/optional security as secured; piileak missed
non-string sensitive fields and prefixed names;
fieldvis missed x-api-key and empty-key differs was
map-order-dependent. Synthetic calibration snapshot
regenerated: 13 signals (secondpath now tracks opaque
IDs), 8 loud, unlabelled 6.

Hardening wave 3, 2026-12-15 (continued): `mutate-plan`
landed as the 180th CLI (offline ID-swap mutation plans
from recordings, deduplicated). Methodmix, csrfguard and
redirect hardening fixes: method whitespace/control
sanitising and empty-method skip; per-host grouping in
all three (a verdict/posture never leaks across hosts);
unparseable URLs skipped instead of collapsing to root;
dot-segment normalisation; matrix-parameter stripping;
short-ID template folding; csrfguard low-risk paths no
longer silence dangerous subpaths (/analytics/transfer
is loud), infrastructure x-forwarded-* headers are not a
CSRF defence, token-header spellings (xsrf-token,
x-csrftoken, x-xsrf), referrer/sec-fetch-site recognised,
SameSite case-insensitive; redirect classification now
applies WHATWG tab/newline/C0 stripping, own-host
protocol-relative/backslash values are same-host,
trailing-dot/default-port host spellings normalise,
304 is not a redirect, javascript:/data:/vbscript:
values are a script-scheme external shape, form-encoded
bodies and JSON string arrays are inventoried, and
nextUrl/redirectTo/callbackUrl/returnPath parameters are
recognised. `models.HasHeader` trims header names.

Hardening wave 4, 2026-12-15: signedurl (empty signature
is not signed, huge expiry clamps to long-lived,
&amp;/JSON-escaped body URLs inventoried, canonical
param grouping, host-spelling normalisation, method
sanitising), massassign (camelCase/owner/tenant/
superuser probe fields, legit-body field is
inconclusive, lookup restricted to wrapper keys + first
array element so audit echoes/siblings cannot confirm,
found values and re-read URL tokens never printed,
cross-origin re-read refused, ValuesEqual composite-safe
and exact for large integers, blank/duplicate probes
skipped, run marker 64-bit), oauth (identity/method
normalising, host-spelling and case/dot/percent endpoint
grouping, short/ObjectId/matrix template folding,
WHATWG redirect_uri spellings categorised, inet_aton
loopback recognised, post_logout_redirect_uri/
redirect_url read, falsy/echoed code_challenge does not
suppress PKCE signal, 304 not served, semicolon query
separator accepted).

Hardening wave 5, 2026-12-15: upload (executable
extension variants php5/phar/jspx/ashx/cfm/html/svgz…,
null-byte/ADS/semicolon/dot-segment filename tricks,
traversal variants ..;/, drive-relative, ~/, overlong
UTF-8 slash, JSON filename field variants incl. arrays),
websocket (identity normalising stops fabricated
cross-identity, https/wss endpoint grouping, credential
param variants + canonical names + empty values ignored,
semicolon query, inet_aton loopback, Sec-WebSocket-Key/
transport=websocket detection), ssrf (WHATWG/ideographic
-dot value spellings, IPv6 metadata fd00:ec2::254,
link-local zones, broadcast internal, external loose-IP
URLs inventoried, hostname/avatar/image + protocol-
relative under any name, semicolon separators, lenient
body-field fallback, unparseable endpoints skipped).
Synthetic calibration snapshot regenerated: 15 signals,
8 loud, 8 unlabelled (redirect callback_url ×2 quiet);
calibration still TP7 FP0 FN0 TN5.

Hardening wave 6, 2026-12-15: hostinject (forwarded-host
headers judged by presence, host-param variants,
canonical param grouping, backslash userinfo),
corspreflight (identity normalising stops fabricated
multi-identity, origin-param variants + semicolon
separators, trivial/substring origin values no longer
count as reflected, escaped reflection counts, origin
in path folded), jwtclaims (auth header/cookie spellings
with parseable-token fallback, alg allowlist/normalised
with no leak, HasExpiry only for positive NumericDate,
huge numbers inventory via UseNumber, claim-name
sanitising, authz/ID spelling variants, array/deep
nesting, dotted dedupe, duplicate-label comparison,
no panic on hand-built inventories, signature shape
checked).

Hardening wave 7, 2026-12-15: enumeration (identity
normalising, per-host grouping, path-spelling grouping,
short-ID/matrix folding, negative/.json/query ID walks),
loginthrottle (login path variants, lockout phrase
variants without unlocked/too-many-cooks false
positives, Retry-After header, 400 invalid-credentials
failures), recovery (segment spellings, token-param
variants, empty token values ignored, semicolon/fragment
tokens, array/form response tokens, short path values
folded). Central opaque-ID rule refined: dotted
qualified names (grpc.reflection.v1…) stay structure,
23-hex segments fold, secondpath object IDs print as
{redacted:hash} so distinct objects stay distinct
without leaking values. crAPI roll-up now 58 signals
(secondpath opaque tracking +2), 7 loud.

Hardening wave 8, 2026-12-15: sensitivefile (matrix/
ADS/null/backslash spellings, stacked backup suffixes,
shareable templates under stacked suffixes stay quiet,
id_ed25519/.envrc/.htpasswd/compose-override kinds,
token-in-filename redacted), debugpath (canonical
lower/dot/matrix/backslash segments, swagger-ui,
ObjectId/negative folding, WHATWG whitespace),
apikeyleak (identity normalising stops fabricated
cross-identity, anonymous/own-echo precedence,
error-response cross-identity, PEM hashed over body
not header only, Slack xapp/xoxe, Stripe whsec,
GitLab glrt, labelled-field variants and arrays,
encoded spellings, glued/host key redaction).

Daily build 2026-12-17 (Week 3, canary + replay; core
already ahead of plan): the 2026-12-15 known gap —
access-matrix collection/list-endpoint leak for
detail-learned objects classifying inconclusive — is
closed by conservative family bridging in
`accessmatrix.ResponseContainsObject`: an object learned
from a detail endpoint (family api/things/{id}) counts as
contained when its ID appears as an element identity
(id, or <envelope>.id for items/data/results/records/
entries/list/rows/content) in the parent collection
response, and vice versa for list-learned objects
returned by the detail endpoint. Sibling collections
reusing a bare ID, nested owner.id and foreign-key
fields never bridge. `VerdictsForExchange` prefers the
candidate whose family explains the ref (exact,
per-field, or bridged) over a bare-ID namesake. Fuzz
targets pin: contained implies the ID is in the body,
canary containment is exactly marker presence, and a
policy_violation never fires for the owner or without a
denied expectation.

Same day: `replay` with zero accessed-as baseline
bodies now warns loudly on stderr that shared-object
access cannot be ruled out (the 2026-12-16 crAPI
community-post shape: mechanically CONFIRMED,
analyst-downgraded because bob legitimately received
the marker via the authenticated feed). Verdicts are
unchanged; the missing control is no longer silent.
The verdict-benchmark corpus grew 27 -> 30 cases
(collection private-value leak, shared-feed post,
defended own-list): oracle TP8/FP0/FN2/TN10 +
10 indeterminate, F1 0.889; similarity baseline
TP6/FP11/FN4/TN9, F1 0.444 (offline corpus, not
Autorize, not field numbers; oracle row superseded
2026-12-22 — TP9/FN1, F1 0.947, see the wave 19D
note at the end of this file). The labplan crAPI
community recipe now points at the live-verified
/community/api/v2/community/posts path and carries the
shared-by-design warning.

Daily build 2026-12-18 (Week 3; live delete, GraphQL
and Autorize-benchmark gaps): delete judging hardened
in `oracle.JudgeWrite`/`stateverify` — ambiguous owner
post-states (401/408/429/3xx/empty-2xx/status-0,
GraphQL errors without explicit not-found null) are
INCONCLUSIVE because they repeat on the second clean
run; state change with the write answered 4xx/5xx is
unattributed INCONCLUSIVE; 202-unchanged and
version/etag-only moves are inconclusive; an
already-soft-deleted baseline refuses before any
write; GraphQL `data:{field:null}` is explicit-gone
(object_delete, verified-gone cleanup); soft-delete
recognised under data/result/object/item/record
envelopes with type-strict spellings; view/read
counters volatile; settle polling
(`PostReads`/`SettleDelay`, CLI `--post-reads/
--settle-ms`) with flapping = inconclusive; cleanup
verified only on pre-state-identical final read.
New `internal/gqlpaths` + CLI 186 `gql-paths`:
multi-path GraphQL probe plan from recordings
(direct/node/mutation/delete-like, safety class +
proof requirement per path, aliased read query,
coverage/partial-fix naming; planning only).
New `internal/benchmanifest` + CLI 187
`bench-manifest`: sealed Week 6 case manifest
validation (unlabelled/duplicate/one-sided refused),
seal hash, external-label scoring (Autorize
Bypassed!/enforced/enforced?? normalised,
indeterminate its own bucket, missing vulnerable =
FN); protocol frozen into
`docs/autorize-benchmark-protocol.md`. Preparation
only — real Autorize not run. Live: Juice Shop
restored, identities re-provisioned (`--juice-only`,
admin block preserved), address DELETE defended
again (NOT_CONFIRMED, settle polling included);
live delete/GraphQL/Autorize proofs still
outstanding, stated plainly.
Continuation waves same day: independent-review fixes
(target binding + scope pre-check before traffic,
DELETE access-loss whitelist, write-attribution
refusal shapes, ConfirmTwice identity/class/marker
binding, spelling-insensitive volatile keys,
impersonation-header refusal, gqlpaths
mutation-authoritative planning + segment type
filter, benchmanifest full-field seal + strata
completeness + strict parse), marker JSON-path
binding, partial-206 guards, replay 30s default
timeout, input size caps, `gql-paths --tested`
coverage output, and a profile-driven speed fix
(Collect10k 14.0s→9.0s: shadow-regexp cache +
name-presence early exit, semantics unchanged).
Live re-proofs after a Juice restart/reseed: write
BOLA and BFLA CONFIRMED again with hash-identical
cleanup, DELETE defended again; evidence pack and
client report verified marker-free.

Daily build 2026-12-19 (Week 3; GraphQL live judging +
Autorize import): research first (GraphQL global-ID
BOLA, action-level 41.7% of confirmed disclosures,
Autorize soft-200 false positives). New
`internal/gqllab` + CLI 188 `gql-live`: controlled
loopback GraphQL lab (vulnerable/defended/partial-fix)
proving direct/node/viewer read BOLA and
deleteDocument delete BOLA twice via oracle +
stateverify; defended soft-200 NOT_CONFIRMED. Honestly
labelled self-built — third-party delete/GraphQL still
open. `stateverify` snapshot gate now accepts a
GraphQL query over POST and refuses mutation/
subscription/batch, duplicate envelope keys,
CR-comment smuggling, and mutations riding GET URL
parameters, before traffic; `verify-write
--read-method/--read-body`, authz-matrix
`read_method/read_body`, planlint and draft-plan all
carry the same rule (mutation never a read leg). New
`internal/autorizeimport` + CLI 189 `autorize-import`:
Autorize verdict normalisation, indeterminate
preserved, ambiguous/duplicate/credential-carrying
exports refused. Hardening waves with failing-first
tests fixed real bugs in gqlpaths (delete-naming
rendered as read), benchmanifest (duplicate-key
ground-truth flip, secret echo, F1), oracle write
judging (GraphQL null/soft-error false CONFIRMED,
ConfirmTwice binding), clientreport/matrixreport
(bucketing, promotion, leakage, escaping), evidence
(private-value leakage, shell quoting, class mapping)
and bfla (unrun controls, recorded identity headers).

2026-12-19 continuation: inventory hardening waves
across ~55 packages (failing-first tests; secret/email
identity labels, lookalike identity/method splitting,
template credential pairs, vocabulary gaps; amplify
fragment-cycle hang capped). Signals roll-up on crAPI
59/8 -> 60/9 (piileak pinCode flags the real vehicles
pincode field; pin updated with dated comment).
Final: 6,330 test functions, 163 fuzz targets, CLI
189, 202 internal packages, full suite green after
the pin fix (203 packages), Python 158 passed.

Daily build 2026-12-20 (Week 3; GraphQL path matrix +
live re-proofs + reviewer hardening): research first
(OWASP APIT-02, GraphQL resolver-inheritance and
alias/batch research, Autorize soft-200 FPs; Gemini
panel review, OpenRouter key expired). Controlled
GraphQL lab extended to 9 read paths (nodes, alias,
batch, fragment, literal, Relay connection) + delete
+ second-identifier update mutation, directives,
variable defaults, introspection, gql-live --serve
demo mode, autorize-import --truth scoring reconciled
with benchmanifest. Live: Juice write/BFLA re-CONFIRMED,
delete defended; crAPI read re-CONFIRMED, community
downgraded. Live-found bugs fixed: replay pack
overwrite, client-report prose redaction.
Independent reviewer found manufactured-proof shapes
(variable fallback into delete, operation-type
confusion, selection-set marker return, directive
holes, ownerId omission) — all fixed failing-first.
Recording-dependent test pins converted to invariant
pins after crAPI re-seed broke them.
Second reviewer pass (delete lab/scoring/ML/CLI):
no high findings; synonym/negation/echo/null fixes
landed. Third pass (replay/matrix/scrub) and fourth
(gqllab re-review: selection fallback, mutation
atomicity, nested validation, defined variables,
envelope dup keys) fixed; root fragment spreads,
inline fragments without type, unicode escapes and
numeric-ID coercion then built. Final: 6,405 test functions, 164 fuzz
targets, CLI 189, 202 internal packages, full suite
203 packages PASS, Python 158 passed. Local only,
0 contributions, push pending his word (10 merged
pieces incl. 19 Dec evening extra).

Daily build 2026-12-21 (Week 3 tail; live delete +
QUERY/action/swap + DVGA probe + speed): research
first (OWASP WSTG APIT-02 every-method incl. QUERY,
GraphQL nested resolver inheritance, custom-action
and nested parent/child shapes, Autorize soft-200
FPs, DVGA paste shapes; Gemini panel hypotheses
noted). Live: Juice Shop feedback DELETE CONFIRMED
twice via verify-write (publicly-readable comments,
class object_delete not read leak), basket-item
DELETE confirmed by owner read-back then tool-proven
REPORTABLE via new markerless mode (composite object
token + surviving control, second fresh object);
card DELETE and crAPI video DELETE/PUT defended.
Built: QUERY safe-read-body gate in leaf
internal/readbody enforced by replay engine + matrix
pre-QUERY GET baseline fail-closed; custom-action
drafting in recorded-method direction bound to the
concrete canary object; draft-plan --peer parent/child
swap reads judged marker-only; DVGA-shaped probe
(gql-live --dvga-url, loopback, fake-server 5/5 both
ways, real DVGA operator-gated); signals speed
13.9s -> ~12.0s Collect10k (fast paths, hoisted
replacers, prefilters, bounded FoldPathSegment
memo). Three reviewer waves fixed carrier/escaped-key,
engine-gate, child-swap manufacture, drafted-URL
carrier and DVGA false-CONFIRMED holes. Gaps:
third-party GraphQL, real Autorize, first client.
Local only, 0 contributions, push pending his word
(merged with 20 Dec evening, 9 pieces).

Evening waves 2026-12-22 (wave 19D, docs only):
verdict-benchmark scorecard updated to the current
pinned run. Corpus unchanged (30 cases, 10 vulnerable
/ 20 not reportable, `internal/verdictbench/corpus.go`)
and the Autorize-equivalent similarity baseline
(reimplementation — not Autorize, not Burp) unchanged
at TP6/FP11/FN4/TN9 + 2 indeterminate, precision
0.353, recall 0.600, F1 0.444. The deterministic
oracle moved from TP8/FP0/FN2/TN10 + 10 indeterminate
(recall 0.800, F1 0.889 — the 2026-12-17 figures
above) to TP9/FP0/FN1/TN10 + 10 indeterminate,
precision 1.000, recall 0.900, F1 0.947, flags/TP
1.000. The cause is one case, `vuln-encoded-marker`:
since wave 14C the oracle also finds canary markers
and private values served whole-value/token-encoded —
base64 (std/url, padded or not) and hex — decoding
candidate tokens under bounded token-length and
total-decoded-byte caps (`encodedTokenMarkers` /
`encodedSpellings` in `internal/oracle`), so a field
served encoded still counts as served. Reflection,
public and accessed-as baseline controls match the
same spellings, so an encoded echo or an encoded
shared baseline downgrades rather than confirms, and
confirmation still needs the usual controls and second
clean run. The remaining FN is the vulnerable case
with no usable proof token planted/extracted, and 10
negative shapes (reflected, field-stripped, cache,
public-access, shared-baseline/feed, empty, redirect,
500) stay indeterminate instead of findings or clean
negatives. Pinned by `TestCorpusMetrics`; the same
numbers stand in `docs/benchmarks.md`,
`docs/tutorial.md` and README (wave 16D
re-verification). Offline adversarial corpus only —
real Autorize still not run (no Burp), not live-lab
numbers, not field precision. Local only, not pushed.

Evening waves 2026-12-22 (wave 21D, docs only):
final counts recount snapshot at 17:17 UTC —
7,985 Go test functions, 184 fuzz targets, 99
benchmarks, CLI 196 (197 catalogue usage lines
incl. `<target-url>`), 214 internal packages (215
with `cmd`), 158 Python test functions, 1,988 Go
files (1,601 test files), 25 docs pages, 179/179
example JSON parse, 151 sample-export fixtures,
153 signals `Analyze` calls. Supersedes the
wave-13D 16:36 UTC snapshot (7,838 / 183 / 98);
package, CLI, Python and example counts unchanged
across the evening. Grep-verifiable commands are
recorded in the CHANGELOG wave-21D entry; README
badge/Tests bullet, `docs/benchmarks.md` and
`docs/architecture.md` brought to these numbers.
No Go toolchain in the docs lane, so no evening
suite-passing claim — parent verifies (and
recounts if a later lane lands) before push.
Local only, not pushed.

Lane H docs/examples accuracy audit 2026-12-23
(docs only): counts recount snapshot at 16:05 UTC —
8,367 Go test functions, 186 fuzz targets, 99
benchmarks, CLI 197 (`round2-plan`; 198 catalogue
usage lines incl. `<target-url>`), 214 internal
packages (215 with `cmd`), 158 Python test functions,
2,098 Go files (1,701 test files), 25 docs pages,
180/180 example JSON parse, 152 sample-export
fixtures, 153 signals `Analyze` calls. Supersedes
the 2026-12-22 wave-21D snapshot above (7,985 / 184 /
99 / CLI 196); package, Python, docs-page and signals
counts unchanged. Grep-verifiable commands are
recorded in the CHANGELOG 2026-12-23 entry; README
badges/Tests bullet brought to these numbers,
`docs/architecture.md` already matched, `docs/pitch.md`
claims table audited with no stale numbers found.
Snapshot only — other lanes were still landing when
counted (test count moved 8,308 -> 8,362+ during the
audit), so the parent recounts before push. No Go
toolchain in the docs lane, so no suite-passing claim.
Local only, not pushed.

Final recount 2026-12-23 (docs only): counts
snapshot at 16:48 UTC — 8,423 Go test functions,
187 fuzz targets, 101 benchmarks, CLI 197
(`round2-plan`; 198 catalogue usage lines incl.
`<target-url>`, dispatch == catalogue == 197),
214 internal packages (215 with `cmd`), 158
Python test functions, 2,121 Go files (1,720
test files), 26 docs pages, 181/181 example
JSON parse, 152 sample-export fixtures, 153
signals `Analyze` calls. Supersedes the Lane H
16:05 UTC snapshot above (8,367 / 186 / 99 /
CLI 197); +56 tests, +1 fuzz target, +2
benchmarks, +1 docs page (DVGA operator
runbook) and +1 example JSON since, CLI /
package / Python / sample-export / signals
counts unchanged. Grep-verifiable commands are
recorded in the CHANGELOG 2026-12-23
final-recount entry; README badge/Tests bullet
brought to these numbers. No Go toolchain in
this lane, so no suite-passing claim — parent
verifies before push. Local only, not pushed.

Memo-cache hardening + recount 2026-12-23 (local
only): the process-lifetime memoisation caches
(models fold, signals word, fieldvis/secondpath
sensitive-name) no longer retain secret/ID-shaped
or oversize keys verbatim — safe vocabulary keys
(<=256 bytes, not token/email/UUID/ObjectId/
numeric) store via models.MemoStore (atomic slot
reservation = hard cap under concurrency, cloned
key), unsafe keys memoise only their verdict under
a truncated SHA-256 hash key (MemoHashStore, 16
fixed bytes); filepickerguard's shadow-regexp cache
caches only the fixed picker names. Counts snapshot
at 17:28 UTC — 8,453 Go test functions, 187 fuzz
targets, 101 benchmarks, CLI 197 (198 catalogue
usage lines incl. `<target-url>`), 214 internal
packages (215 with `cmd`), 158 Python test
functions, 2,130 Go files (1,729 test files), 26
docs pages, 181/181 example JSON parse, 152
sample-export fixtures, 153 signals `Analyze`
calls. Supersedes the 16:48 UTC snapshot above
(8,423 / 187 / 101 / CLI 197); +30 tests (14
memo-cache + 12 identities/methodmix review + 4
race-sweep), +9 Go test files, all other counts
unchanged. Grep-verifiable commands are recorded
in the CHANGELOG 2026-12-23 memo-cache recount
entry; README badge/Tests bullet brought to these
numbers. No Go toolchain in this lane, so no
suite-passing claim — parent verifies before push.
Local only, not pushed.

## 2026-12-26 — Permutation coverage accounting (CLI 200)

`permplan` (CLI 199) enumerates the role-pair
permutation surface; `perm-coverage` (CLI 200,
`go/internal/permcoverage`) diffs that plan against
the executed-results record so untested surface is
explicit — the gap replay-only tools leave invisible
(research 2026-12-26: Praetorian Hadrian write-up,
OWASP WSTG BOLA). Contract: offline, no traffic;
records match rows by `row_id` or
method/path/owner/accessed-as tuple, concrete paths
match plan templates segment-wise, ambiguous matches
are unknown never guessed; conflicting verdicts count
for neither side; CONFIRMED+reportable beside a known
non-confirming rule demotes (shared proofcontract rule
set); expected-access (higher-privilege) rows never
count as findings; hand-edited plans are refused.
The executed record is operator-supplied — authenticity
is not verified by the accounting, evidence packs
carry the proof, and plan coverage is not app
coverage. authz-matrix `--json-out` rows carry
owner/accessed_as/path so real runs feed it directly;
`client-report --coverage` renders the section with
the same labels. `--require-complete` exits 1 on any
untested/conflicting/unknown row (CI gate).

## 2026-12-27 — Coverage diff / regression gate (CLI 201)

`perm-diff` (CLI 201, `go/internal/permdiff`, menu [11])
diffs two `perm-coverage --json` snapshots (baseline vs
current) so change in the recorded tested surface is
accounted instead of eyeballed. Contract: offline, no
traffic, no finding created. Both snapshots are strictly
parsed and arithmetic-validated first
(`permcoverage.ParseReport`/`ValidateReport`: exact
honesty notice, summary recount against rows, untested
list equality, breakdown recomputation, canonical
class/relation/tier/expectation, state/verdict/
expectation consistency) — a hand-edited summary cannot
manufacture coverage or hide a confirmed row. Rows match
by method/path/owner/accessed-as tuple; same tuple with
changed class/relation/expectation/privilege/tier/
priority/refs/ID is plan drift, incomparable and never
scored. Transitions are never netted (one fixed + one
new confirmed still regresses); anything -> confirmed
and anything -> untested are regressions;
confirmed -> candidate/demoted/inconclusive is a
regression, never a resolution; removed confirmed rows
regress. Gates: `--fail-on-regression`,
`--fail-on-new-untested`, `--fail-on-new-confirmed`,
`--min-coverage`, `--max-change-percent` (volatility:
mass mutation signals snapshot corruption or policy
reset); exit 0 informational/pass, 1 tripped, 2 input
error. `--emit-worklist` emits an authz-matrix skeleton
for added-untested + coverage-lost rows only.
`client-report --coverage-diff` renders the section
(MD+HTML) from validated `perm-diff --json`. Honesty on
the face: both records operator-supplied, authenticity
not verified, plan coverage is not app coverage, a
removed row is not evidence of a fix, no regression is
not a clean bill of health; pin the baseline in trusted
storage.

## 2026-12-28 — Coverage trend / flapping rows (CLI 202)

`perm-trend` (CLI 202, `go/internal/permtrend`, menu
[12]) accounts 3-52 perm-coverage snapshots in the order
given. A two-snapshot diff nets away flapping
(confirmed -> not_confirmed -> confirmed) and coverage
sawtooth; the trend states per-row state histories,
confirmed/coverage flaps, never-netted step totals
(reusing `permdiff.Compare` per adjacent pair),
state-changing confirmed counts (research 2026-12-28,
arXiv:2605.25865: action-level BOLA 41.7% of confirmed),
and CI gates (`--fail-on-flap`,
`--fail-on-any-regression`, `--fail-on-coverage-drop`,
`--fail-on-final-confirmed`, `--min-final-coverage`).
`ParseTrend` strictly recounts steps/histories/gates;
`client-report --coverage-trend` renders MD+HTML.
Honesty: order/authenticity not verified, absent is not
fixed, a flap is recorded-verdict instability, not proof
a bug returned; offline, no traffic, no finding.

## 2026-12-30 — False-positive triage (CLI 204, Week 5 day 1)

`fp-triage` (`go/internal/fptriage`, menu [14]) triages
Autorize-style cross-identity flags from five recorded
responses: owner baseline, owner repeat (variance),
attacker replay, attacker-own (session-alias check) and
unauthenticated, plus private markers. Research
2026-12-30: Autorize status/length/content comparison
flags dynamic timestamps/CSRF/nonces; false-positive
classes are public data, empty/redacted 200s and
me/current aliases; confirmation needs ground truth.
Here `confirmed_leak` requires a private marker in the
attacker response absent unauthenticated — status or
similarity alone never confirms. Public, empty/redacted
and session-alias are explicit false-positive verdicts,
refusals are `enforced`, everything else is
`inconclusive` (never clean). State-changing confirmed
counted separately. CI gates `--fail-on-confirmed`,
`--fail-on-inconclusive`, `--max-confirmed`;
`client-report --fp-triage` renders MD+HTML after strict
ParseReport recount. Offline; records operator-supplied,
authenticity not verified, a label is not an evidence
pack.

## 2026-12-31 — Normalisation audit (CLI 205, Week 5 day 2)

`norm-audit` (`go/internal/normaudit`, menu [15]) audits
the normalisation itself. Research 2026-12-31:
normalising before diffing (CSRF, timestamps, request
IDs, nonces, ETags, identity echo) kills false
positives, but over-aggressive normalisation erases the
leaked field (false negatives), and manual ignore-field
rules are where that happens. The audit learns volatile
paths from owner repeats, classifies every
owner-vs-attacker differing JSON leaf (learned volatile,
known volatile name, identity echo, operator-ignored,
unexplained), and flags `dangerous_normalisation` when
a declared private path or marker-bearing path would be
stripped, `risky_normalisation` for uncorroborated
ignore/single-repeat stripping, `unexplained_difference`
for remaining diffs, `safe_normalisation` only when
every diff is explained and no private path is stripped,
and `inconclusive` for non-strict-JSON bodies.
Similarity before/after is triage only and never
confirms; marker proof stays with fp-triage/oracle.
CI gates `--fail-on-dangerous`, `--fail-on-risky`,
`--fail-on-unexplained`, `--max-dangerous`;
`client-report --norm-audit` renders MD+HTML after
strict ParseReport recount. Offline; records and rules
operator-supplied, authenticity not verified.

## 2027-01-01 — Mutation confirmation audit (CLI 206, Week 5 day 3)

`mutation-audit` (`go/internal/mutationaudit`, menu
[16]) audits recorded mutation round-2 attempts (verb
swap, method override, content-type swap, duplicate
field). Research 2027-01-01: HEAD mirroring GET and
OPTIONS Allow recon are spec behaviour, not findings;
verb tampering and content-type parser differentials
confirm only on guarded-data return or verified state
change. Verdicts: `confirmed` (marker receipt or
planted/delete read-back effect, baseline refused),
`enforced`, `spec_behaviour`, `accepted_no_effect`
(2xx alone never confirms), `already_accessible`,
`inconclusive` (never clean). Report rows bind
methods/content types so ParseReport refuses
no-mutation/HEAD-spec/DELETE-accepted forgeries.
CI gates `--fail-on-confirmed`,
`--fail-on-inconclusive`, `--max-confirmed`;
`client-report --mutation-audit` renders MD+HTML
after strict ParseReport recount. Offline; records
operator-supplied, authenticity not verified.
