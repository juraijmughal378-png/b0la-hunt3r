# GraphQL live lab (`gql-live`, CLI 188)

Added 2026-12-19. A controlled, loopback-only GraphQL
service (`go/internal/gqllab`) plus a proof runner that
drives the real replay engine, deterministic oracle and
`stateverify` over HTTP against it. Extended 2026-12-20
(research-first: OWASP WSTG BOLA bulk access, GraphQL
alias/node resolver literature, and the confirmation-prep
checklist's unexercised paths) from 3 read paths + delete
to 9 read paths + delete + update.

## Why

The Phase 1 gaps were a live GraphQL proof and a live
delete confirmation. crAPI and Juice Shop defended the
delete attempts and expose no suitable GraphQL object
surface, so claiming either proof from those labs would
have been false. This lab closes the *engine* half: it
proves B0LA-HUNT3R judges GraphQL shapes correctly —
direct field, `node(id:)` Relay global-ID refetch,
nested `viewer.documents`, and a `deleteDocument`
mutation — each reproduced on a second clean run.

**Honesty limit:** results here are evidence about the
engine, not about crAPI, Juice Shop, or any third-party
product. Every output surface labels them "controlled
local lab".

## Paths judged (each reproduced twice)

| Path | Shape |
|---|---|
| `document` | direct field, variable ID |
| `node` | Relay `node(id:)` global-ID refetch |
| `viewer.documents` | nested collection |
| `nodes` | `nodes(ids:)` bulk list mixing own + victim + nonexistent IDs |
| `alias.node` | two aliases in one operation, own first, victim second |
| `batch.node` | JSON-array batch: benign own read + victim read |
| `document.fragment` | fragment spread + inline fragment on the direct field |
| `document.literal` | literal ID argument instead of a variable |
| `documents.connection` | Relay cursor pagination `edges { node }` over the collection |
| `deleteDocument` | delete mutation, judged by owner post-state |
| `updateDocument` | second-identifier write: `input {id, ownerId, body}` where the vulnerable form authorises against client-supplied `ownerId`, not the session (oracle class `state_transition` — POST transport shape, recorded honestly) |

Partial data is judged per field: a defended aliased
operation returns the caller's own object under its
alias, `null` + FORBIDDEN (error path naming the victim
alias) under the other. Duplicate response keys and
missing variables are validation refusals, never
defended-object shapes; a comment or string mentioning
`deleteDocument` can never route to delete (tokeniser
drops comments, strings are only argument values).
Batching is capped (`MaxBatch = 10`) and executes
sequentially per element. `@skip`/`@include` directives
suppress execution (response key absent, not counted —
neither defended nor leaking), variable defaults
execute when the envelope omits the variable (envelope
wins), and omitted optional variables mean the argument
was not provided, while omitted required variables are
a validation refusal.

## Modes

- `vulnerable` — no resolver checks ownership (the
  bolted-on-at-the-HTTP-layer failure). All nine read
  paths, delete and update confirm, reportable.
- `defended` — every resolver checks ownership against
  the session; cross-owner reads return HTTP 200 with
  the field `null` plus a `FORBIDDEN` error (the soft-200
  shape similarity tools flag). All paths
  `NOT_CONFIRMED`, state intact, cleanup verified.
- `partial` — direct `document`, `viewer`,
  `nodes(ids:)` and `documentsConnection` fixed; `node(id:)` (and therefore
  aliased/batch node reads), `deleteDocument` and
  `updateDocument` forgotten: the partial-fix shape
  `gql-paths` warns about. Fixed paths are
  `NOT_CONFIRMED`; forgotten ones still confirm. A fix
  on the paths the client SDK uses does not cover the
  generic refetch or write paths.

## Run

```sh
b0la-hunt3r gql-live --mode vulnerable
b0la-hunt3r gql-live --mode defended
b0la-hunt3r gql-live --mode partial --json
```

## Standalone demo server (`--serve`, 2026-12-20)

```sh
b0la-hunt3r gql-live --serve --mode partial --port 4000 \
  --marker-file /tmp/gql-marker.txt \
  --identities-out /tmp/gql-ids.yaml
# second terminal:
b0la-hunt3r authz-matrix --identities /tmp/gql-ids.yaml \
  --owner alice --as bob --allow-writes \
  --marker-file /tmp/gql-marker.txt \
  --plan examples/authz-matrix-graphql-plan.json
```

Binds `127.0.0.1` only (never `0.0.0.0` — a vulnerable
demo must not become a LAN service), writes the marker
and fixture identities to 0600 files refusing to
overwrite, prints only the marker hash. Verified
2026-12-20: partial mode matrix = document
NOT_CONFIRMED, node CONFIRMED reportable, delete
CONFIRMED candidate (no restore in plan), exit 1.
Ctrl-C stops it.

Typical local runtime is single-digit milliseconds for
the whole suite (timing is machine-local; the report
carries per-path and total elapsed ms).

## Safety

- Loopback scope is hard-coded (`127.0.0.1`/`localhost`);
  a non-loopback base URL is refused before traffic.
- Canary documents are planted in memory with fresh
  markers per lab instance; raw markers never appear in
  text or JSON output (hashes only).
- The delete proof runs through `stateverify`: owner
  pre-state must contain the canary, the cross-identity
  mutation is judged by owner post-state, and cleanup
  is verified. Between the two clean runs the lab
  replants, so run two is independent.
- GraphQL snapshot reads travel over POST, so
  `stateverify` now accepts a POST snapshot leg only
  when the body is provably a single query operation —
  mutation/subscription/batch documents are refused
  before any traffic (see
  `go/internal/stateverify/graphql_read.go`).

## Fix guidance the lab demonstrates

Check ownership inside every resolver that loads an
object, scoped by the session identity — direct field,
`node`/`nodes` refetch, aliases, batch elements, nested
collections and mutations alike. Never authorise against
an identity field the client supplied (`input.ownerId`,
`account_id`, tenant headers): the session is the only
identity source. A Relay global ID is base64 over
`Type:id`; it is an identifier, never an authorisation
decision.

## Drafting plans from GraphQL recordings

`draft-plan` (2026-12-19) drafts matrix checks from
recorded GraphQL traffic: a recorded query becomes a
read check (`read_method: POST` + query `read_body`),
a recorded mutation becomes a write check whose
snapshot leg is a recorded query to the same endpoint
(preferring the same object ID). A mutation is never
drafted as a read leg; subscriptions, batches,
multi-operation documents and sensitive-variable
operations draft nothing. Drafted plans still need
operator review before traffic.

## Validation and selection semantics (2026-12-20 review)

An independent review found shapes where the lab could
manufacture or misroute proof; all are now refused or
honoured exactly, with failing-first tests
(`review_20261220_test.go`):

- No variable fallback: an argument that is absent is
  absent — a stray `variables.id` never routes into
  `deleteDocument`, an empty `nodes(ids: [])` never
  falls back to a stray `ids` variable.
- Operation type is validated before execution:
  mutation fields run only inside `mutation`, read
  fields only inside `query`, subscriptions are
  refused, and an unknown field or argument anywhere
  refuses the whole document (a bogus sibling cannot
  let a delete execute).
- Selection sets are honoured: only requested fields
  are returned (aliases, nested `@skip`/`@include`,
  fragment spreads resolved). A query that does not
  request `body` never receives the canary marker —
  in `--serve` mode that distinction is the difference
  between proof and manufacture.
- Directive conditions must be present booleans;
  inline-fragment directives apply to inner fields;
  root inline-fragment type must match the operation.
- `updateDocument` requires the input object with a
  string `ownerId`: omission is refused (a missing
  check is a different bug than the labelled
  second-identifier identity-source bug), non-string
  `body` is a validation error, never an empty
  overwrite.
- Duplicate arguments and input-object keys are
  refused; `nodes(ids:)` is capped at 50 and
  non-string elements error instead of silently
  shifting positions; connection `endCursor` is set
  and `first` must be an integer.
- Introspection (`__schema`/`__type`) is served in
  every mode — the lab models an endpoint that left
  it on, so discovery tooling can be exercised end
  to end. Schema shape only, no document data.
- `--serve` writes marker/identities files before
  listening (a file failure leaves no live lab), sets
  HTTP read/write/idle timeouts, and writes responses
  outside the lab mutex.

Exit codes: `gql-live` proof mode exits 0 when the
proof ran and judged every path (CONFIRMED rows in
vulnerable/partial mode are the expected lab result,
not a tool failure) and 2 on usage/lab errors. The
`authz-matrix` run against `--serve` keeps matrix
semantics: exit 1 when reportable findings exist.

Matrix plan verified in all three modes
(2026-12-20, 6 checks): vulnerable 5 reportable +
delete candidate; partial node/alias/update
reportable, document/nodes NOT_CONFIRMED, delete
candidate; defended all NOT_CONFIRMED with no class
beside the verdict, exit 0.

Second re-review (same day) found the selection fix
incomplete; now closed: empty/nil selection never
renders the full object (object fields require a
selection set), viewer/connection/introspection/delete
payloads render through the selection (aliases,
directives, spreads), nested selections are validated
(fragment types, directive conditions, unknown fields,
scalar subselection, duplicate keys, cycles),
per-field argument shapes pre-validate before any
mutation executes, used variables must be defined,
duplicate variable/operation definitions and duplicate
envelope keys are refused, update input requires
id+ownerId+body strings with no unknown fields and no
enum coercion, root fields are capped at 100, and
`--serve` rolls back created files on failure.

Root fragment spreads (`query { ...Q } fragment Q on
Query {...}`) and inline fragments without a type
condition now execute like a real server; wrong-type
root fragments are refused. String `\uXXXX` escapes
decode, invalid escapes refuse, BOM is skipped, and
integer variable IDs coerce like literal ones.

Fifth reviewer pass: directive slice-aliasing (a
skipped field could execute when sibling directives
shared a backing array) fixed with fresh copies;
fragment-diamond complexity bounded by a 5000-node
budget; duplicate JSON keys refused anywhere in the
envelope including batch elements and variables;
cross-fragment duplicate response keys refused;
strict `Bearer ` scheme; update body size
pre-validated for mutation atomicity; nested field
arguments refused.
