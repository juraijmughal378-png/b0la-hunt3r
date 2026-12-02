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

### `recorder.py` — per-identity traffic capture (Week 2)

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

### `ownership.py` — object → owner mapping (Week 2)

- `extract_object_ids(exchange: Exchange) -> list[str]`
  Pure function. Extracts candidate object identifiers from one exchange:
  ID-shaped path segments and ID fields in JSON request/response bodies
  (e.g. `id`, `*_id`, UUIDs). Returns them deduplicated, in first-seen
  order. Makes no ownership claim by itself.
- `OwnershipMap.__init__(self) -> None` — an empty map.
- `OwnershipMap.observe(self, exchange: Exchange) -> list[OwnedObject]`
  Learns from one exchange recorded under the identity that made it: every
  object ID extracted from the exchange is recorded as owned by
  `exchange.identity_label`, with `source_endpoint` set to
  `"<METHOD> <url>"`. Returns only the `OwnedObject`s this call newly
  learned. An object ID already attributed to a different identity is a
  conflict: the first owner is kept and the conflict is left visible via
  `conflicts()` rather than silently overwritten.
- `OwnershipMap.register(self, obj: OwnedObject) -> None`
  Inserts a pre-built `OwnedObject` directly — used by the canary system
  (Week 3) to seed the map with planted objects whose `canary_marker` is
  set. Registering an ID already owned by another identity is a conflict,
  handled as in `observe`.
- `OwnershipMap.owner_of(self, object_id: str) -> str | None`
  Returns the owning identity's label, or `None` if the object is unknown.
- `OwnershipMap.objects_owned_by(self, owner_label: str) -> list[OwnedObject]`
  All objects attributed to one identity, in first-seen order.
- `OwnershipMap.all_objects(self) -> list[OwnedObject]`
  Every known object, in first-seen order.
- `OwnershipMap.conflicts(self) -> list[tuple[str, str, str]]`
  `(object_id, kept_owner_label, rejected_owner_label)` for every ownership
  conflict seen so far. The Oracle treats conflicted objects as unusable
  evidence.

Consumed by: the canary system and replay engine (Week 3 — they take target
objects from `objects_owned_by` / `all_objects`) and the Oracle (Week 4 —
ownership plus canary markers are its ground truth).
