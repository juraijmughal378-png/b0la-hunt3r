# GraphQL live lab (`gql-live`, CLI 188)

Added 2026-12-19. A controlled, loopback-only GraphQL
service (`go/internal/gqllab`) plus a proof runner that
drives the real replay engine, deterministic oracle and
`stateverify` over HTTP against it. Extended 2026-12-20
(research-first: OWASP WSTG BOLA bulk access, GraphQL
alias/node resolver literature, and the confirmation-prep
checklist's unexercised paths) from 3 read paths + delete
to 9 read paths + delete + update, then the same night
with DVGA-style classes (`go/internal/gqllab/dvga.go`:
search resolver, alias/directive/batch amplification
caps, richer introspection, verbose field suggestions)
to **14 read proof paths + delete + update** — 16 judged
paths in total, each reproduced twice. The count in
code is `len(rep.Paths) == 14` for the reads, with
delete and update reported separately.

## Why

The Phase 1 gaps were a live GraphQL proof and a live
delete confirmation. crAPI and Juice Shop defended the
delete attempts and expose no suitable GraphQL object
surface, so claiming either proof from those labs would
have been false. This lab closes the *engine* half: it
proves B0LA-HUNT3R judges GraphQL shapes correctly —
direct field, `node(id:)` Relay global-ID refetch,
nested `viewer.documents`, bulk/aliased/batched/
directive-gated refetch, a `searchDocuments` resolver,
and `deleteDocument`/`updateDocument` mutations — each
reproduced on a second clean run.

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
| `alias.document` | two aliases on the direct field, own first, victim second — aliasing a fixed resolver is not itself a bypass |
| `node.directive` | victim `node(id:)` gated by `@include(if: $show)` (default `true`) and `@skip(if: false)` — directives change execution, never authorisation |
| `batch.alias.node` | JSON-array batch: introspection element (schema only, no marker) + aliased own/victim `node` element — the DVGA "enumerate, then batch the IDOR" chain in one POST |
| `search.documents` | `searchDocuments(query: "private")` — plain term matching both private titles; judges the unscoped-search half |
| `search.wildcard` | `searchDocuments(query: "%")` — wildcard enumeration; judges the LIKE-injection half separately, so the two failures are never conflated |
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
Batching is capped (`MaxBatch = 10` elements,
`MaxBatchRootFields = 100` root fields across the whole
batch, checked before any element executes) and
executes sequentially per element; alias and directive
amplification are capped the same way in every mode
(see "DVGA-style classes" below). `@skip`/`@include` directives
suppress execution (response key absent, not counted —
neither defended nor leaking), variable defaults
execute when the envelope omits the variable (envelope
wins), and omitted optional variables mean the argument
was not provided, while omitted required variables are
a validation refusal.

## Modes

- `vulnerable` — no resolver checks ownership (the
  bolted-on-at-the-HTTP-layer failure). All 14 read
  paths, delete and update confirm, reportable.
- `defended` — every resolver checks ownership against
  the session; cross-owner reads return HTTP 200 with
  the field `null` plus a `FORBIDDEN` error (the soft-200
  shape similarity tools flag), and search is scoped
  and literal (below). All paths `NOT_CONFIRMED`,
  state intact, cleanup verified.
- `partial` — direct `document`, `viewer`,
  `nodes(ids:)` and `documentsConnection` fixed, so
  `document`, `viewer.documents`, `nodes`,
  `document.fragment`, `document.literal`,
  `documents.connection` and `alias.document` are
  `NOT_CONFIRMED`; `node(id:)` (and therefore
  `alias.node`, `batch.node`, `node.directive` and
  `batch.alias.node`), the later-added
  `searchDocuments` resolver (`search.documents`,
  `search.wildcard`), `deleteDocument` and
  `updateDocument` forgotten and still confirm: the
  partial-fix shape `gql-paths` warns about. A fix
  on the paths the client SDK uses does not cover the
  generic refetch, search or write paths added after
  it.

## DVGA-style classes (2026-12-20 night, `dvga.go`)

DVGA (Damn Vulnerable GraphQL Application, the
candidate named in `docs/graphql-confirmation-prep.md`)
groups its exercises roughly as information disclosure
(introspection left on, verbose "did you mean" field
suggestions), denial of service by amplification
(JSON-array batching, alias overloading, directive
overloading), broken access control / IDOR, and
injection through search-style arguments. The lab
models the subset that belongs in a BOLA lab, honestly
labelled controlled-local:

- **Search resolver** — `searchDocuments(query:)` was
  added after the partial fix, so partial mode forgets
  it like `node`/delete/update. In vulnerable and
  partial mode it is unscoped and treats the argument
  as a SQL `LIKE` pattern wrapped in `%...%`
  (`%` = any run, `_` = any single character,
  case-insensitive over title+body): `"%"` alone
  enumerates the collection and `"_rivate"` probes
  single characters — the injection shape. In defended
  mode it is a literal case-insensitive substring
  scoped to the caller plus shared documents, so
  `%`/`_` match nothing literal and shared documents
  stay searchable. The argument is pre-validated
  before any field executes: present, a strict string
  (a numeric variable is a validation error, not a
  search for `"42"`), non-empty/non-blank (an empty
  search dumping the collection would manufacture the
  leak), and at most `MaxSearchQueryLen = 128`
  bytes; unknown arguments, a missing argument,
  and search inside `mutation` are refused with
  nothing executed or counted. Selection filtering
  still applies (no `body` requested, no marker
  returned), `@skip` suppresses execution entirely,
  and unauthenticated search leaks nothing in any mode.
- **Amplification caps hold in every mode** — lab
  safety bounds, not part of the vulnerable/defended
  switch, so one POST cannot carry unbounded resolver
  work under a per-request rate limit:
  `MaxAliasesPerOperation = 20` aliased root fields
  (nested aliases are bounded by the selection-node
  budget), `MaxDirectivesPerOperation = 50` directives
  counted syntactically as written (operation plus
  fragment definitions once each, not their
  expansion), `MaxBatch = 10` batch elements, and
  `MaxBatchRootFields = 100` root fields summed across
  one batch (an element that does not parse
  contributes zero — it answers its own validation
  error and executes nothing). At the cap a request
  executes; over the cap the whole operation or batch
  is refused before anything runs — an over-cap
  aliased `deleteDocument` and a batch whose first
  element would delete both execute nothing. The
  pre-existing 100-root-fields-per-operation cap
  still applies alongside these.
- **Verbose field suggestions** — unknown fields
  answer `unknown field X; did you mean Y?` in every
  mode, the clairvoyance-style disclosure DVGA
  models, for the same reason introspection is on:
  the lab models an endpoint that left discovery on.
  The suggestion is the closest known field within
  edit distance 2 (or a prefix relationship), scanned
  deterministically, at root, nested-selection and
  mutation level; far-off names get no suggestion.
  The echoed name is a GraphQL name token truncated
  to 64 characters, so it cannot smuggle arbitrary
  reflected content, and names outside 3–64
  characters get no suggestion. The whole document
  is refused, so a typo beside a real
  `deleteDocument` executes nothing; every other
  parse failure stays a generic `validation failed`
  so parser internals never leak, and unauthenticated
  requests get `UNAUTHENTICATED` before any of this.
  Ownership judging is unaffected.
- **Richer introspection** — `__schema { types
  directives }` (directives with locations) and
  `__type` for every lab type with field arguments
  and return types, so discovery tooling that walks
  args, not just field names, can enumerate
  `document`/`node`/`nodes`/`searchDocuments`/
  `deleteDocument`/`updateDocument` and their
  arguments end to end. Scalars and input objects
  report `fields: null`, an unknown type reports
  `__type: null`, and `__type` without a `name` is a
  validation refusal, not a null type. Still schema
  shape only, still authenticated and query-only,
  still no document data — and still on in defended
  mode: defended means ownership is enforced, not
  that discovery is hardened.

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
- The amplification caps (20 aliases, 50 directives,
  10 batch elements, 100 batch root fields) hold in
  every mode including vulnerable, and an over-cap
  request executes nothing — the intentionally
  vulnerable surface stays bounded even in `--serve`
  mode. They bound resolver work per POST; they are
  not a rate limit and not evidence about any real
  server's denial-of-service posture.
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
collections, search and mutations alike; a resolver
added after the fix (the lab's `searchDocuments`) needs
the same check as the ones the fix touched. Scope
search to the caller (plus genuinely shared objects)
and treat the query as a literal or a parameterised
pattern, never as client-supplied `LIKE` syntax.
Never authorise against
an identity field the client supplied (`input.ownerId`,
`account_id`, tenant headers): the session is the only
identity source. A Relay global ID is base64 over
`Type:id`; it is an identifier, never an authorisation
decision. Bound amplification server-side (aliases,
directives, batch elements and total root fields per
request, refused atomically before execution), and
decide deliberately about discovery: the lab leaves
introspection and "did you mean" suggestions on in
every mode to model an endpoint that did — a real
endpoint that does not need them should turn both off.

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
- Introspection (`__schema`/`__type`, now with types,
  directives, field args and return types — see
  "DVGA-style classes" above) and verbose
  "did you mean" field suggestions are served in
  every mode — the lab models an endpoint that left
  discovery on, so discovery tooling can be exercised
  end to end. Schema shape only, no document data;
  unauthenticated requests get neither.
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

## DVGA-shaped probe (2026-12-21)

`gql-live --dvga-url <loopback-url> --identities <f>
--owner <label> --as <label> --allow-writes
--dvga-operator-ack --marker-file <path>` runs the
DVGA paste probe
(`internal/dvgaprobe`) against an operator-run DVGA
endpoint. The tool never starts DVGA — it has command
injection by design and must run loopback-only; the
probe refuses non-loopback hosts, introspects first and
refuses when the schema lacks the paste fields, plants
fresh private canary pastes as the owner, and judges
five paths, each reproduced: `paste(id:)` read,
`pastes(public:false)` listing, `pastes` default
listing, `editPaste` write and `deletePaste` delete
(owner read-back for the destructive legs). CONFIRMED
requires the canary marker in the attacker's response
or the owner state change; introspection is recon only.

Each path is judged on **two legs** — cross-account
(accessed-as identity) and anonymous (no auth headers)
— and the anonymous leg decides the label
(`classification` in the output, per-leg verdicts kept
beside it): anonymous CONFIRMED is
`unauthenticated_disclosure` (classes
`unauthenticated_read/write/delete`), never
cross-account BOLA, even when the cross-account leg
also confirms; cross-account CONFIRMED beside a
refused anonymous leg is `cross_account_bola`;
cross-account CONFIRMED beside an unjudgeable
anonymous leg is a candidate (`candidate_inconclusive`,
not reportable) because the control separating the two
labels never ran clean; both refused is `defended`.

Before any traffic the probe validates a preflight
checklist (`dvgaprobe.ValidatePreflight`): endpoint
well-formed and loopback (allowlist override flagged),
marker well-formed, distinct named identities with
distinct auth, the reserved `anonymous` label unused —
plus operator attestations carried by
`--dvga-operator-ack` + `--allow-writes` (authorised
lab, operator-started loopback DVGA, writes in scope,
disposable accounts, cleanup accepted). An incomplete
checklist refuses with the missing item IDs named.

Verified against a fake DVGA-shaped server (vulnerable
to everyone: 5/5 CONFIRMED `unauthenticated_disclosure`;
cross-account only: 5/5 `cross_account_bola`;
anonymous only: 5/5 unauthenticated; anonymous leg
500s: 5/5 candidate; defended: 5/5 NOT_CONFIRMED).
A real DVGA run still needs the operator to start DVGA
loopback and supply two provisioned accounts — no
third-party GraphQL claim is made until then.

### Operator runbook for the real DVGA run

The full operator page is
[`docs/dvga-operator-runbook.md`](dvga-operator-runbook.md)
(preflight checklist item-by-item, anonymous-leg
labelling table and worked examples, exit codes,
recording template). Summary:

1. Start DVGA bound to loopback only (its own docs;
   never expose it — command injection by design).
2. Provision two accounts in DVGA (owner + attacker);
   put their auth headers in an identities file
   (gitignored `labs/identities*.yaml`, mode 0600).
3. Run: `gql-live --dvga-url http://127.0.0.1:<port>/graphql
   --identities labs/identities.dvga.yaml --owner alice
   --as bob --allow-writes --dvga-operator-ack
   --marker-file <path> --json`. The ack is the
   preflight attestation: authorised lab, you started
   DVGA loopback-only, writes in scope, disposable
   accounts, cleanup accepted. Without it the probe
   refuses before traffic.
4. Expected vulnerable shape: all five paths CONFIRMED
   reportable, `cleanup_verified=true` — classified
   `unauthenticated_disclosure` if the anonymous leg
   also reaches the private pastes (the DVGA beginner
   shape), `cross_account_bola` only if anonymous is
   refused. Anything else is reported as observed —
   defended paths are NOT_CONFIRMED, never rounded up.
5. Record the run in `labs/verification/` with date,
   DVGA version and per-path verdicts before claiming
   third-party GraphQL proof anywhere.

## Global-ID dialect `gid://` (2026-12-25)

The `gid://service/Type/local-id` dialect (Shopify/
GitLab style) is now recognised alongside base64
`Type:local`: mutation swaps only the local segment,
keeping service and type; oracle binding and path
inventory treat service and type as part of the
identity. Dialects are never equated — `gid://svc/Document/1`,
base64 `Document:1` and raw `1` are three different
spellings until a target proves otherwise, and
`gid://a/Document/1` is not `gid://b/Document/1`.
Recognition is strict (exact lowercase scheme, no
percent-encoded segments, no extra/trailing segments,
query or fragment), and signed `sgid://` values are
never recognised — the signature is the authorisation.
Unit/lab-fixture proven only; the real DVGA run above
is still operator-gated and unclaimed.
