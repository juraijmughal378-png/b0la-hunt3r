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
5. **Canary system** (`canary.py`) — creates objects containing unique random
   markers as one identity (profile fields, notes, orders where the app allows).
6. **Replay engine** (`replay.py`) — replays identity A's requests using
   identity B's session; mutates identifiers in path, query, JSON body and
   headers. Rate-limited, fully logged.
7. **Differ** (`differ.py`) — normalises dynamic content (timestamps, CSRF
   tokens, nonces, ads) before comparing responses, to kill false positives.
8. **Oracle** (`oracle.py`) — a finding exists IFF a cross-identity response
   contains another identity's canary marker or mapped private fields, AND the
   result reproduces on a second clean run. No LLM in this path.
9. **Evidence pack** (`evidence.py`) — per finding: original request, replayed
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
