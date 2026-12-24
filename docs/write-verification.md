# Write/delete BOLA verification — operator guide

Read BOLA proof is the owner's canary marker in another
identity's response. Write/delete BOLA has no marker in
the response — the object is simply changed or gone.
The proof is therefore the **owner's own view before vs
after** the other identity's write. A bare `200`/`204`
on a write is never proof.

## Safety contract

- Authorised lab/allowlisted targets only (localhost by
  default; `--allow host,host` adds hosts you are
  authorised to test).
- State-changing methods need the explicit
  `--allow-writes` opt-in: mandatory for `plant-canary`,
  `verify-write` and `authz-matrix`, and refused by the
  engine/`verify-action` without it. The gate is the
  method name (GET/HEAD/OPTIONS pass), so a mutating GET
  is not made safe by the flag's absence; read legs
  still send without it.
- `verify-write` and matrix write targets are **canary
  objects only**: the tool refuses unless the owner's
  pre-state read actually contains the registered canary
  marker (markerless delete instead binds composite
  object/control tokens on an owned object), and the
  write/restore URLs must address that same object.
  That binding does **not** cover `replay
  --allow-writes` (recorded writes replay against
  whatever they recorded), `verify-action` (operator-
  chosen privileged target) or the `plant-canary` create
  endpoint — treat those as unbound and confirm
  repetition/side effects are harmless first. Full
  model: [`security.md`](security.md).
- A finding is reportable only after a **second clean
  run**. For a delete with no restore, that means
  re-planting a fresh canary and re-running; the first
  confirmation is reported as a candidate (exit 3).
- Restore is attempted when supplied, and cleanup is
  verified by a final owner read. Cleanup failure is
  printed loudly — a leftover canary in a client
  environment is a finding we introduced.

## 1. Plant a canary

```sh
b0la-hunt3r plant-canary \
  --identities identities.yaml --owner alice \
  --allow-writes \
  --create-url http://127.0.0.1:8888/notes \
  --create-body '{"body":"{{marker}}"}' \
  --read-url 'http://127.0.0.1:8888/notes/{{id}}' \
  --marker-file ./alice-canary.txt
```

`{{marker}}` is replaced with a fresh 128-bit marker;
`{{id}}` in the read URL is filled from the create
response's JSON `id`. The marker file (mode 0600) is
written only after the owner read-back proves the
marker is stored. Only the marker's SHA-256 is printed
(the marker/export paths are not echoed). Optional
`--out-export <export.json>` also writes the owner
read-back as a recorder export for `replay --owner
<owner> --as <label>`; `--create-method` defaults to
POST (PUT is the other accepted value), `--allow
<host,host>` extends scope, and an existing marker
file refuses unless `--force`.

## 2. Verify one write/delete

```sh
b0la-hunt3r verify-write \
  --identities identities.yaml --owner alice --as bob \
  --allow-writes \
  --marker-file ./alice-canary.txt \
  --read-url http://127.0.0.1:8888/notes/42 \
  --write-method PUT --write-url http://127.0.0.1:8888/notes/42 \
  --write-body '{"body":"pwned by bob"}' \
  --restore-method PUT --restore-url http://127.0.0.1:8888/notes/42 \
  --restore-body '{"body":"{{marker}}"}' \
  --out-dir ./evidence
```

Restore must reproduce the canary object's original
fields, not just the marker field: cleanup is verified
hash-identical to the pre-state, so a partial restore
(marker back, other fields altered) fails cleanup and
blocks the second clean run. Found live 2026-12-20 on
Juice Shop: a streetAddress-only restore left the
object altered (cleanup FAILED, candidate only); the
full original address body restored hash-identical
and both runs confirmed with cleanup verified.

Exit codes: `0` not confirmed, `1` reportable finding
(confirmed twice, evidence pack in `--out-dir`), `2`
usage/safety refusal, `3` confirmed once (candidate) or
inconclusive.

GraphQL targets (2026-12-19): the snapshot read may be
a GraphQL query over POST — `--read-method POST
--read-body '{"query":"query($id: ID!) { node(id: $id)
{ id body } }","variables":{"id":"..."}}'` — with the
delete/update mutation as the `--write-body`. The
snapshot gate refuses mutation/subscription/batch
documents, duplicate envelope keys, and mutations
smuggled via GET URL parameters, before any traffic:
the owner is never made to execute a mutation during
the snapshot leg. See `docs/graphql-live-lab.md`.

## 3. Run the authorization matrix

One plan file, every method, one table — the partial
fix (read patched, write/delete forgotten) shows up at
a glance. See `examples/authz-matrix-plan.json`.
GraphQL checks set `read_method: "POST"` plus a
`read_body` query envelope (snapshot/read leg) and the
mutation as `write_body`; `plan-lint` refuses a
mutation in a read leg before any traffic.

```sh
b0la-hunt3r authz-matrix \
  --identities identities.yaml --owner alice --as bob \
  --allow-writes \
  --marker-file ./alice-canary.txt \
  --plan examples/authz-matrix-plan.json \
  --json-out ./matrix.json
```

## Verdicts

| Verdict | Meaning |
|---|---|
| `CONFIRMED` | Owner post-state shows the canary object deleted or its content/marker altered under the other identity's write (canonical hash, volatile fields stripped — a timestamp bump never confirms). |
| `NOT_CONFIRMED` | Owner post-state identical; the write was refused or a no-op. |
| `INCONCLUSIVE` | Pre-state missing/markerless, transport error, or unreadable post-state. Never reported as a finding. |

Finding classes stay separate: `object_read`,
`field_stripped_read`, `object_write`, `object_delete`,
`state_transition`, `cache_leak`.

## Fix guidance carried in evidence packs

Scope the object lookup itself by owner/tenant from the
verified session (data layer, not route), return 404 —
not 403 — for non-owned objects, apply the same scoped
lookup to read, update and delete handlers, and add a
two-user regression test per object endpoint.

## Operator notes

- Plant canary objects as **leaf resources** with no
  dependent records: a vulnerable DELETE may cascade,
  and the tool cannot roll back a target's database.
  Restore/cleanup verification covers the canary object
  itself, not cascaded dependents.
- If the object is mutated by background workers, the
  pre-state stability double-read makes the check
  INCONCLUSIVE and no write is sent. Re-run in a quiet
  window instead of forcing a verdict.
- Matrix plans may mix `"kind": "read"` checks with
  write checks; read checks run the reflection, public
  and cache controls before confirming. They may also
  mix `"kind": "function"` checks (below) — one table
  then shows object-level and function-level
  enforcement side by side, each row carrying its
  `kind` in the JSON output.
- `--workers N` (2–16) runs matrix checks concurrently
  for speed, but only across **separate** canary
  objects (per-check `marker_file`). Checks against one
  object must stay sequential (`--workers 1`, default),
  or parallel writes corrupt each other's pre/post
  state. The shared rate limiter still bounds traffic.
- Evidence packs include `report.md`, `report.html`,
  `report.sarif`, `evidence-pack.json`, `manifest.json`
  and a multi-leg `replay.sh` (baseline opt-in, both
  runs, unauthenticated control; a state-changing
  finding auto-replays exactly one leg). The replay
  script warns before re-running a destructive write.
- `mutate-plan --owner-id <id> --other-id <id> export.json`
  drafts deterministic ID-swap mutations (path, query,
  header and JSON-body occurrences, boundary-checked,
  capped, deduplicated) from a recording, offline. It is
  a planning aid: mutations are requests to review, not
  findings — proof still requires replay/verify-write
  with controls.
- `evidence-index <packs-dir>` indexes and validates a
  directory of evidence packs; exit 3 if any pack is
  invalid.

## Vertical (BFLA) function-level verification

`verify-action` is the function-level sibling of
`verify-write`: instead of another identity reaching
the owner's object, a **low-privilege identity reaches
a privileged function**. The recorded privileged
request runs as the admin (baseline — it must succeed
and exhibit the proof), then as the low-privilege
identity, then unauthenticated, then against a
reflection control, then low-privilege a second clean
time.

Read proof — a canary marker or declared private value
only the admin baseline serves:

```sh
b0la-hunt3r verify-action \
  --identities identities.yaml --admin admin --as bob \
  --url http://127.0.0.1:8888/admin/users \
  --marker-file ./admin-canary.txt \
  --out-dir ./evidence
```

State proof — the privileged effect, verified by an
admin read-back. Template `{{marker}}` so each leg
plants a fresh canary and the admin baseline cannot
contaminate attribution:

```sh
b0la-hunt3r verify-action \
  --identities identities.yaml --admin admin --as bob \
  --method POST --url http://127.0.0.1:8888/admin/widgets \
  --body '{"name":"{{marker}}"}' \
  --verify-url http://127.0.0.1:8888/admin/widgets-list \
  --restore-method DELETE \
  --restore-url 'http://127.0.0.1:8888/admin/widgets/{{marker}}' \
  --allow-writes --out-dir ./evidence
```

Rules that never bend:

- Status, body-size or timing similarity **never
  confirms**. With no marker, private value or state
  effect supplied, a served low-privilege response is
  INCONCLUSIVE at most; a refused one is
  NOT_CONFIRMED.
- Proof visible **unauthenticated** is public access /
  broken authentication — INCONCLUSIVE here, reported
  as its own bug, not BFLA.
- A proof object that **declares itself public or
  shared with the low-privilege identity** (in the
  admin baseline or the low-privilege response,
  ancestor of the proof value) downgrades read proof
  to INCONCLUSIVE (`function_public_access` /
  `shared_baseline`), parity with `replay`/`gql-live`
  reads (2026-12-24). Sharing an object does not grant
  the privileged function, so state proof is
  unaffected. No path accepts an operator
  shared-object declaration flag: `replay` relies on
  the response declaration plus the accessed-as
  baseline (and warns loudly when no baseline was
  supplied), `verify-write` on the owner pre-state
  declaration (write-capable share only — a viewer
  share does not legitimise a write/delete, and the
  write is not sent), `gql-live` on the same two
  judges. A share the responses never declare and no
  baseline shows can still confirm — that is the
  documented limit, not proof of enforcement.
- A fixed effect value (`--expect-contains` /
  `--expect-absent`) requires a `--restore-*` reset
  leg verified by read-back; without it the probe
  refuses before traffic, because the admin baseline
  would cause the effect first.
- State-changing methods require `--allow-writes`;
  scope is pre-checked for action, verify and restore
  URLs (localhost by default, `--allow host,host` to
  extend). Exit codes: 0 not confirmed, 1 reportable,
  2 refusal (no traffic), 3 inconclusive.
- Identity **role tags** (optional): an identities-file
  entry may declare `role: admin`, `role: user` or
  `role: anonymous`. Absent means `user` and is never
  enforced, so old files behave exactly as before; an
  unknown role is a load error. When roles are
  declared, `verify-action` refuses before traffic if
  `--admin` is not role `admin` or `--as` is role
  `admin` — the labels no longer have to be trusted
  blindly. The tag is operator metadata, never proof:
  the target's behaviour still decides the verdict,
  and `role: anonymous` still needs auth material in
  the file (the probe's synthetic unauthenticated leg
  is what sends no credentials).

## Function checks inside the authorization matrix

A matrix plan check with `"kind": "function"` runs
the same bfla probe as `verify-action` and lands as
one matrix row (`kind: "function"`, class
`function_level` when confirmed). The admin baseline
defaults to the matrix `--owner` and the
low-privilege identity to `--as`; a check may name
its own `admin`/`as` identities from the identities
file instead (useful when the object owner is a plain
user and the admin is a third account):

```json
{"checks": [
  {"name": "admin-users-as-bob", "kind": "function",
   "admin": "admin",
   "url": "http://127.0.0.1:8888/admin/users",
   "method": "GET",
   "expect_contains": "<private value only admin sees>"},
  {"name": "create-widget-as-bob", "kind": "function",
   "admin": "admin", "method": "POST",
   "url": "http://127.0.0.1:8888/admin/widgets",
   "body": "{\"name\":\"{{marker}}\"}",
   "verify_url": "http://127.0.0.1:8888/admin/widgets-list",
   "restore_method": "DELETE",
   "restore_url": "http://127.0.0.1:8888/admin/widgets/{{marker}}"}
]}
```

Proof shapes match `verify-action`: `expect_contains`
/ `expect_absent` (+ `verify_url` and a `restore_*`
reset for fixed effects), `{{marker}}` templating
with `verify_url`, or — with neither expect field nor
templating — the marker file (`--marker-file` or the
check's `marker_file`) as the canary only the admin
baseline serves. `plan-lint` validates function checks
offline against the same shapes the probe refuses
before traffic. Before the matrix sends anything,
every function check's admin/as labels, declared
roles and URL scope are pre-checked as a batch: a
mislabelled plan refuses whole (exit 2), never
halfway through.

## Delete-proof hardening (2026-12-18)

Live delete confirmation is still outstanding (Juice
Shop address DELETE defended again 2026-12-18; crAPI
community-post DELETE defended 2026-12-17), so the
judge was hardened against the false-CONFIRMED shapes
that would make a future live delete untrustworthy:

- **Ambiguous owner post-states never confirm**: 401
  (owner session expired), 408/429 (throttling), 3xx
  (login redirect), empty 2xx shell, status 0, and
  GraphQL `errors[]` without an explicit not-found
  null are all `INCONCLUSIVE`. These repeat identically
  on the second clean run, so reproduction cannot
  rescue them.
- **Attribution**: state changed but the write itself
  was answered 4xx/5xx is `INCONCLUSIVE`
  (unattributed — TTL/background/anti-enumeration
  cannot be excluded). A 202-accepted write with an
  unchanged immediate post-state is inconclusive
  pending settle, and a version/etag-only move after
  an accepted write is inconclusive, not "refused".
- **Already-deleted baselines refuse**: a canary that
  is soft-deleted in the owner pre-state stops the run
  before any write is sent; plant a fresh canary.
- **GraphQL delete shape**: HTTP 200 with
  `{"data":{"node":null}}` (or `data:null` + NOT_FOUND
  error) is an explicit-gone object — `object_delete`,
  not mere alteration — and counts as verified-gone
  cleanup. Generic GraphQL errors stay ambiguous.
- **Soft-delete envelopes**: `deleted_at`/`is_deleted`/
  `status:"soft_deleted"` are recognised under
  `data`/`result`/`object`/`item`/`record` wrappers and
  in string/number boolean spellings; epoch-0 and
  zero-time `deleted_at` are not deletions, and a
  nested child's `deleted_at` does not mark the
  canary object deleted.
- **Read side-effects**: view/read counters and
  last-accessed timestamps are volatile — the owner's
  own pre/post reads bump them, so they never confirm.
- **Settle polling**: `stateverify.Input.PostReads`
  (cap 5, `SettleDelay` between reads) re-reads the
  post-state for async deletes/replica lag; flapping
  state is inconclusive.
- **Strict cleanup**: restore counts as verified only
  when the final owner read is identical to pre-state
  (marker present, not soft-deleted, canonical hash
  equal). Marker-present-but-altered is a cleanup
  failure, reported loudly.

GraphQL multi-path planning is `b0la-hunt3r gql-paths
<export.json> [...]` (CLI 186): every recorded path to
an object (direct field, `node`/`nodes` refetch,
mutations, delete-like mutations) ordered by
forgettability, each with its safety class and proof
requirement, plus one aliased read query for the read
paths. Planning only — no traffic, mutations never
rendered into the read query.

Review pass (same day) tightened three more shapes:
write/restore URLs must address the canary object the
read URL proves (same host, equal or parent/child
path, or a GraphQL body naming the object ID) and
every leg is scope-checked before any traffic;
DELETE access-loss post-states (400/403/405/409) are
inconclusive — only 404/410, explicit GraphQL null
and soft-delete confirm a delete; and a write
answered 3xx or with GraphQL `errors[]` /
`{"success":false}` is a refusal shape, so a changed
state after it is unattributed, never a finding.

Adversarial review 2026-12-23 closed a false-CONFIRMED
shape: pre-state stability compared only the canonical
hash (volatile fields stripped), so a background
soft-delete landing between the two owner reads hashed
identical and a delete the other identity never made
confirmed. Stability, settle-flap and cleanup pairs now
require full-snapshot equality; pre-state echo shapes
(soft-error/object-null/GraphQL-errors envelopes, 206
partial reads, marker proving a different object ID)
refuse before any write is sent; restore and
markerless cleanup require two agreeing final reads;
markerless delete binds scheme+host and refuses
multi-ID tokens. Conservative cost: an API rotating
etag/version on every read now judges INCONCLUSIVE.

Cleanup note: hash-identical cleanup proves the
owner-visible content is restored. An ACL-only change
(sharing list altered, content identical) is not
visible in the owner read and is therefore not
claimed either way; check sharing state through its
own endpoint when the target has one.

## QUERY reads, custom actions, nested swaps, markerless delete (2026-12-21)

- **QUERY read legs** (WSTG APIT-02): `read_method:
  QUERY` is accepted by plan-lint, the matrix runner,
  `verify-write --read-method QUERY` and the replay
  engine. The body gate (`stateverify.IsSafeReadBody`)
  accepts an empty body, a single GraphQL query, or a
  mutation-free JSON filter (no `_method`/`method`/
  `mutation`/destructive action keys at any depth, no
  duplicate keys). QUERY is never a write/restore/
  function method. Because a server may still treat
  QUERY as a write, the matrix runner re-reads as owner
  after QUERY read checks and downgrades to
  INCONCLUSIVE if the canonical hash moved.
- **Custom actions in draft-plan**: a trailing segment
  after the last id is classified — read-like
  (export/download/preview/print) drafts a read check
  on the action URL; state-like (share/archive/publish/
  duplicate/clone/star/pin/approve/reject) drafts a POST
  write check with read/restore on the object URL;
  anything else (delete/remove/comments/…) drafts only
  the object set, never a write against the trailing
  URL. Format extensions and matrix parameters
  (`export.json`, `export;format=pdf`) classify as the
  bare action and draft as recorded, sanitised query
  included. plan-lint errors on any read leg (read
  check, write snapshot `read_url`, function
  `verify_url`) targeting a destructive action —
  however spelled (`delete.json`, `deleteNote`,
  `?action=delete`, `?_method=DELETE`) — and warns on
  POST/PUT/PATCH destructive actions without restore.
- **Nested parent/child swaps**: `draft-plan --peer
  <label>` adds parent-swap and child-swap read checks
  for nested templates seen for both identities.
  Write-kind parent-swap binds when the canary child id
  is identical and exactly one earlier id differs
  (`nestedSwapTarget`); restore must still address the
  owner URL.
- **Markerless delete judging** (`oracle.
  JudgeMarkerlessDelete`): for owned objects with no
  plantable marker text (live example: Juice Shop
  basket items, cross-user DELETE confirmed by owner
  read-back 2026-12-21), proof is a composite object
  token absent from the owner post-state while a
  control token survives and the write was cleanly
  accepted. Weak tokens, missing control and
  unattributed changes are INCONCLUSIVE.
  Wired as `verify-write --object-token <fragment>
  --control-token <fragment> [--second-write-url <url>
  --second-object-token <fragment>]` (DELETE only, no
  marker file; reportable only on two fresh objects).
  Tool-proven live 2026-12-21 on Juice Shop basket
  items (REPORTABLE, cleanup verified).

Matrix JSON rows carry the oracle `rule` that decided
(e.g. `state_deleted_by_other`, `shared_baseline`,
`public_access`) beside verdict/class, so a client
report can show why a check confirmed or was
downgraded without re-running anything.
