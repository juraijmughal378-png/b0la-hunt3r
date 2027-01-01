# Security — threat model for the tool itself

B0LA-HUNT3R handles other people's session material while
testing whether a target protects data. This note states what
the tool stores, what it refuses to store, and where the
remaining risk sits. It describes the tree as of
2026-12-24, with dated additions through 2026-12-27,
including the proof commands
(`plant-canary`, `replay`, `verify-write`, `verify-action`,
`authz-matrix`, `client-report`, `gql-live`, `delete-live`),
the offline deliverable commands (`verify-pack`,
`negtest`, `taxonomy`, `report-lint`, `soft200-judge`,
`profile-diff`), the cross-identity replay
engine, deterministic oracle, write/delete state
verification and evidence packs. The short version:
markers are printed as hashes only and marker files are
0600; state-changing traffic requires explicit opt-in;
`verify-write` writes only after the owner's pre-state
proves a canary object; and scope allowlists are checked
before traffic on each leg. The long version below states
where those properties stop — several proof paths are
*not* canary-target-bound, and no mechanical verdict knows
an object's intended audience.

## Assets and adversaries

- **Test-account credentials and session tokens** (identities
  YAML, login flows, cookies). Adversary: anyone who obtains a
  recording, report, or repo clone and replays the session.
- **Recorded response bodies**, which may contain the very
  private data the test is about. Adversary: same as above;
  recordings are evidence and must be handled like findings.
- **The target's integrity.** Adversary: the tool itself, if it
  ever sends traffic outside the authorised scope or replays a
  destructive recorded write.

## Recording handling and redaction

- A recording export carries only the exchange fields:
  identity label, method, URL, status, request/response
  bodies. Auth headers and cookies are never written.
- **Header capture is opt-in** (`record --headers`,
  `import-har --headers`, `Recorder.SetHeaderCapture`) and
  stores, per header, the lower-cased name and a presence
  flag. Values are stored **only** for a conservative
  allowlist of policy headers (content-type, cache-control,
  access-control-allow-origin/-credentials/-methods/-headers,
  access-control-expose-headers, origin, accept, vary,
  pragma, expires, and the cross-origin/referrer/HSTS/
  x-content-type-options/x-frame-options/permissions-policy
  directives). Set-Cookie additionally yields attribute
  flags only — Secure/HttpOnly/SameSite category/Path
  presence, Domain presence, Path-is-root, and a
  name-prefix category (`host`/`secure`, or the `-case`
  variants for wrong-case spellings) plus a `session_like`
  boolean, all computed from the cookie name/attributes at
  capture; the cookie name and value are discarded and
  never stored.
  Everything else — Authorization, Cookie, Set-Cookie,
  X-Api-Key, any token header, and any header nobody has
  classified — is presence-only. The allowlist, not a
  denylist, is the property: a novel secret-bearing header is
  redacted by default.
- Deliberately excluded although they look like policy:
  Content-Security-Policy (script nonces), Location
  (reset/presigned tokens), ETag (possible private-content
  hash), WWW-Authenticate, Server/X-Powered-By. CSP is the
  one partial exception since 2026-12-13: like Set-Cookie,
  it yields a category record computed at capture — a
  boolean directive shape (unsafe-inline/eval, wildcard,
  data:/blob:, nonce/hash presence, object-src/base-uri/
  frame-ancestors posture) — while the policy text, nonce
  values and host lists are discarded and never stored.
  The shape is booleans only, so a foreign export cannot
  smuggle text through it; planted nonce text inside a
  shape object is ignored on load and cannot re-export
  (pinned by `internal/recorder/csp_shape_test.go`).
- Sanitisation re-runs at every boundary — capture, export,
  load, HAR import — so a hand-edited or foreign export that
  smuggles a secret value for a non-allowlisted header loses
  it on load and cannot re-export it. Over-long allowlisted
  values (>1024 bytes) drop to presence-only rather than
  being truncated into a misleading policy. Tests pin this
  with planted secrets (`internal/recorder/headers_test.go`),
  including planted cookie name/value/SameSite text, which
  the sanitiser drops or coerces to the `invalid` category.
- Known limits: header *names* are stored (a target encoding
  secrets into header names would leak them — not a
  real-world pattern); URLs and bodies are stored verbatim,
  so a secret in a URL query or JSON body **is** in the
  recording — the `safety-policy` audit flags exactly those
  shapes, and recordings must still be treated as sensitive
  files. Recorder exports are written `0600`
  (`recorder.DumpExchanges` chmods even a pre-existing
  file down; the containing directory's mode is still
  the operator's), as is the identities file
  (live tokens), which must never be committed.
  Mode is not redaction: a `0600` export still carries
  bodies and URLs verbatim.
- Reports and signals name fields, templates, and verdicts —
  not secret values. Secret comparison (safety-policy
  cross-host check) is by SHA-256 hash; values are never
  printed. Evidence packs carry hashes and a redaction
  attestation, per the proof contract.

## Scope guard

- Every request is scope-checked **before** traffic is sent.
  The default allowlist is local labs only (`localhost`,
  `127.0.0.1`, `::1`); anything else must be added explicitly
  by the operator, who is responsible for authorisation.
  An out-of-scope URL errors and nothing is recorded.
- The recorder's HTTP client never uses an environment proxy,
  so lab traffic cannot be silently routed elsewhere.
- Sessions are never mixed: one Recorder per identity, every
  exchange labelled with the identity that produced it.
- The replay engine refuses before traffic: out-of-scope
  hosts, same-identity replay, and state-changing methods
  without the explicit `--allow-writes` opt-in.
  Write/delete verification additionally refuses unless the
  owner's pre-state proves the target is a canary object
  (markerless delete is the one exception: composite
  object/control tokens instead of a marker, rule 10
  below), and
  a pre-state stability double-read blocks judging objects
  mutated by background workers. The `safety-policy` audit
  remains the offline pre-flight gate for recordings.
- Canary markers are 128-bit secrets: stored in the marker
  file (mode 0600, written after read-back verification),
  printed only as SHA-256, and masked in traces, evidence
  packs, SARIF and HTML reports — with the exceptions
  itemised under "Redaction and hash-only proof" below
  (owner exports and control probes carry the raw value by
  design). Recorded idempotency/request-id/conditional
  headers are stripped before replay so a server cannot
  treat the other identity's replay as the owner's
  duplicate.

## Proof commands — threat model

The proof and deliverable commands below do not share
one safety shape.
Treating them as interchangeable is the main operator
error this section exists to prevent:

| Command | Traffic | Write gate | Target constraint | Cleanup |
|---|---|---|---|---|
| `plant-canary` | Owner create (POST/PUT) + owner read-back | `--allow-writes` mandatory | Operator-chosen create URL; `{{marker}}` required in body or URL | None — the object is left planted by design |
| `replay` | Recorded owner requests as the other identity, twice; reflection/unauthenticated/cache controls if reportable | Optional; required for non-GET/HEAD/OPTIONS recordings | **None beyond scope** — recorded writes replay against whatever they recorded | None |
| `verify-write` | Owner pre-state ×2, cross-identity write, owner post-state, optional owner restore + final read; twice if reportable | `--allow-writes` mandatory | Owner pre-state must contain the marker, be stable and not already soft-deleted; write/restore URLs must address the same object (or name its ID in a GraphQL body); every leg scope-checked before traffic | Restore verified by final owner read, or candidate-only |
| `verify-action` | Admin baseline, low-privilege, unauthenticated, reflection, low-privilege again; admin verify reads in state mode | Required if action/restore method is state-changing | **No canary-only constraint** — the privileged action target is operator-chosen | Restore read-back verified in state mode; response-proof mode has nothing to clean |
| `authz-matrix` | A plan of read / write / function / markerless-delete checks | `--allow-writes` mandatory, even for a read-only plan | Per check kind, as above | Per check kind; reported per row |
| `client-report` | **None — offline** aggregation of evidence packs + optional matrix JSON | n/a | n/a | n/a |
| `gql-paths` | **None — offline** GraphQL multi-path probe plan from recordings; mutations planned, never rendered into the read query | n/a | n/a | n/a |
| `bench-manifest` | **None — offline** benchmark manifest seal/score; stores nothing, verdict labels only | n/a | n/a | n/a |
| `autorize-import` | **None — offline** verdict normalisation and `--truth` scoring vs sealed labels; credential-named columns/keys refuse either file, errors never echo verdict/URL/secret text | n/a | n/a | n/a |
| `gql-live` | Loopback only, against its own in-process GraphQL lab (vulnerable/defended/partial; 14 read proof paths incl. nodes/alias/batch/directive/search + delete/update mutations, each reproduced twice); canary documents planted and replanted in memory; `--serve` exposes the same lab on `127.0.0.1` for matrix plans | Internal (lab fixture) | Hard-coded loopback scope; refuses non-loopback. `--dvga-url` mode instead probes an operator-started loopback DVGA: still loopback-refused otherwise, but the target is external code, so it additionally requires `--allow-writes`, `--dvga-operator-ack` and a complete preflight attestation before traffic, and plants a verified-private canary paste before judging; alias/directive/batch amplification caps in every lab mode (they bound the in-process lab, not an external DVGA) | In-memory only; cleanup verified per run; `--serve` marker/identities files 0600, refusing to overwrite |
| `delete-live` | Loopback only, in-process DELETE lab (18 controlled shapes, each reproduced twice); no `--serve` by design (lab identities are plain labels, serving would need real authentication first) | Internal (lab fixture) | Hard-coded loopback scope | In-memory only |
| `verify-pack` | **None — offline** pack seal/verify; opens pack files via `internal/safefile` (`O_NOFOLLOW\|O_NONBLOCK` on unix: symlink/FIFO swaps refused, never followed or blocked on), artefact allowlist refuses stray/incomplete packs | n/a | n/a | `--write-manifest` writes `manifest.json` at `0600`, refusing overwrite without `--force`; an unsigned manifest is integrity, not authenticity — `--keygen`/`--sign` add a detached Ed25519 signature over the chain hash (private key env-only, never argv; signature file outside the pack), authentic only under an out-of-band public key |
| `negtest` | **None — offline** generated negative-authorization tests (+ optional CI workflow) from findings JSON; tokens/canary values read from environment by the generated suite, never embedded | n/a | n/a | Artefacts written `0600` (out-dir created `0700`), refusing overwrite without `--force`; the workflow file belongs in a client repo only once its secrets point at a staging/lab target with dedicated test accounts |

The remaining 2026-12-22 deliverable commands —
`taxonomy`, `report-lint`, `soft200-judge`,
`profile-diff` — are likewise offline: they read a
findings/report/responses file and judge or label it,
sending no traffic and confirming nothing. Offline is
not harmless, though: their inputs are client data,
their outputs inherit that sensitivity, and
`report-lint`'s secret-shape check reports redacted
locations, never the matched text.

### `gql-live` lab: modelled disclosure, bounded amplification

The GraphQL lab (`go/internal/gqllab`, DVGA-style
classes in `dvga.go`) is deliberately vulnerable in
two of its three modes, so its own bounds are part of
the threat model — especially under `--serve`, where
it listens (loopback only) for matrix traffic:

- **What is modelled, not accidental.** In vulnerable
  and partial mode `searchDocuments` is unscoped and
  treats its argument as a SQL `LIKE` pattern
  (`"%"` enumerates the in-memory collection); in
  defended mode search is literal and scoped to the
  caller plus shared documents. Introspection
  (`__schema`/`__type` with types, directives, field
  args and return types) and verbose "did you mean"
  field suggestions are on in **every** mode,
  defended included — defended proves ownership
  enforcement, not discovery hardening. Both are
  schema shape only, authenticated and query-only,
  carry no document data, and unauthenticated
  requests get neither; the echoed unknown field
  name is a GraphQL name token truncated to 64
  characters, and a suggestion beside a real
  mutation still refuses the whole document. Do not
  cite a defended-mode run as evidence that a real
  endpoint's discovery surface is safe.
- **Amplification caps hold in every mode** —
  20 aliased root fields and 50 directives per
  operation, 10 JSON-array batch elements, 100 root
  fields across one batch (plus 100 root fields per
  operation and a 128-byte search query).
  Over-cap operations and batches are refused
  atomically before anything executes, so an
  over-cap aliased delete or a batch led by a delete
  cannot partially run; at-cap requests execute
  normally. The caps bound resolver work per POST
  against the in-memory fixture; they are not a
  rate limit, and they say nothing about a real
  server's denial-of-service posture.
- **The remaining boundary is loopback plus fixture
  tokens.** `--serve` binds `127.0.0.1` only, writes
  marker/identities files at 0600 refusing to
  overwrite, and prints only the marker hash — but
  anyone who can reach the loopback port and present
  a fixture identity can exercise the vulnerable
  resolvers against the planted canaries. That is
  the intended demo shape; it is why the bind is
  never `0.0.0.0` and why a served lab should be
  stopped (Ctrl-C) when the demo ends. Nothing in
  the lab touches real data: documents and markers
  are minted per instance, held in memory, and
  cleanup is verified per run.

### Scope allowlist: what it does and does not decide

- The guard (`internal/scope`) decides on the URL's
  hostname string only: exact, case-insensitive match
  against the allowlist (default `localhost`, `127.0.0.1`,
  `::1`; `--allow` *adds* hosts — the local defaults
  cannot be removed by flag). There are no wildcards or
  subdomain rules. Only `http`/`https` pass; embedded
  userinfo is refused; a present port must be 1–65535,
  but *any* port, path, query and method on an allowed
  host is in scope. Scope therefore authorises a host,
  not an endpoint: a destructive admin route on an
  allowlisted lab host is in scope by construction.
- The guard does not resolve or pin DNS: an allowlisted
  hostname that resolves somewhere unexpected is still
  contacted. Authorisation for the host — and for what
  it currently resolves to — is the operator's.
- Every leg goes through the replay engine, which checks
  scope before sending that leg, never follows redirects
  (a redirect out of scope is captured, not chased), uses
  no environment proxy in its default client, spaces
  sends by a 250 ms minimum interval, and caps captured
  response bodies at 4 MiB (`internal/replay`).
- Batch pre-checking is uneven, and the difference
  matters when a plan mixes hosts: `verify-action`
  pre-checks action/verify/restore URLs before any
  traffic (`internal/bfla` validation), and
  `authz-matrix` batch-refuses the whole run for
  function checks with unknown labels, declared-role
  mismatches or out-of-scope URLs. But matrix read/write
  checks and `replay` exchanges are scope-checked per
  leg/per exchange as they run — earlier checks can
  already have sent traffic before a later out-of-scope
  leg is refused (a `SKIP`/inconclusive row, not a
  whole-run refusal). Review the whole plan/export
  against scope before starting, not after.

### `--allow-writes`: an opt-in, not a safety proof

- Mandatory for `plant-canary`, `verify-write` and
  `authz-matrix`; optional for `replay` and
  `verify-action`, where the engine/`internal/bfla`
  refuse state-changing methods without it. The
  engine's non-destructive set is exactly GET/HEAD/
  OPTIONS (`replay.NonDestructive`) — a GET that mutates
  (action links, logout, job triggers) passes without
  the flag. Method name is not a safety property of the
  target.
- The flag is per-invocation and all-or-nothing: it does
  not bind writes to canary objects, a method subset, or
  a request count. Confirmation multiplies writes by
  design — `replay` sends each recorded request twice,
  plus unauthenticated and cache-busted legs when the
  first two runs report; `verify-action` runs the
  privileged action as admin, low-privilege,
  unauthenticated and low-privilege again; `verify-write`
  and matrix write checks run the whole cycle twice
  before a finding is reportable. A non-idempotent
  recorded write (create, charge, send) under
  `replay --allow-writes` executes repeatedly, as the
  other identity and once with no credentials. Prefer
  `verify-write` for write proof; use replay writes only
  on recordings whose repetition is known-harmless.
- Auth swap is total on every leg: recorded exchanges
  carry no usable auth, auth-shaped recorded headers are
  stripped by the engine (`verify-action` refuses them
  outright), and only the replaying identity's headers/
  cookies are presented. Declared identity roles are
  enforced for function checks (`--admin` must not be
  declared non-admin, `--as` must not be declared admin);
  undeclared roles are not enforced, so the operator's
  admin designation is trusted as-is — mislabelling an
  ordinary account as admin manufactures a meaningless
  baseline, and mislabelling an admin as low-privilege
  manufactures a false finding shape. The admin-baseline
  leg must actually prove the privileged function before
  any low-privilege traffic is sent; a failed baseline
  stops `verify-action` there.

### Canary-only write targets: where the property holds

- It holds for `verify-write` and matrix write checks
  (`internal/stateverify`): before the write is sent,
  the owner's pre-state read must succeed and contain
  the registered marker, and a second owner read must
  show the identical canonical state (volatile keys
  stripped) — an unstable object is judged INCONCLUSIVE
  with no write sent, so background mutation is not
  attributed to the other identity. Only then does the
  cross-identity write (PUT/PATCH/DELETE/POST) run.
- Limits of that proof, stated plainly: binding is
  checked before any traffic, but it is URL-shape
  binding, not object identity. Write and restore must
  address the object the read URL names — same
  scheme/host, equal path or a child path under an
  id-like final segment, a nested parent/child swap
  with the child id held identical, or (GraphQL) the
  read path's object ID as a delimited token in the
  write body with no query carrier on either leg;
  traversal/encoded-separator spellings never bind.
  What that cannot see: a server that routes the bound
  URL shape to a different object than the read served
  (rewrites, query-parameter object selection the
  binder refused to guess at, a collection read whose
  marker came from a sibling item). Keep
  read/write/restore URLs visibly the same object id
  in the plan, and prefer an item read over a
  collection read.
- It does **not** hold for `replay --allow-writes`
  (recorded writes, no marker check), for
  `verify-action` (the privileged target may be a real
  admin function; attribution comes from fresh
  per-leg `{{marker}}` templating or a fixed effect
  value with a verified restore, not from canary-only
  targeting), or for `plant-canary` (the create endpoint
  is operator-chosen and the new object is whatever
  that endpoint creates — including, if mis-aimed, an
  object in a shared or public collection; see the
  downgrade lesson below).

### Redaction and hash-only proof

- Markers are 128 bits of `crypto/rand`
  (`b0la-canary-<32 hex>`). The marker file is written
  atomically at 0600 (parent dir 0700 if created), never
  overwritten without `--force`, and only after owner
  read-back verifies the marker is stored; console
  output, oracle decisions, traces and packs carry the
  SHA-256, not the marker. A too-open marker file draws
  a warning on read in `verify-write`/`verify-action`,
  not a refusal — fix permissions, don't ignore it.
- Evidence packs are hash-only for bodies: request and
  response SHA-256, marker/proof-value SHA-256, pre/post
  canonical state hashes, and a multi-leg `replay.sh`
  (owner/admin baseline opt-in, both runs,
  unauthenticated control; one auto-leg for
  state-changing findings) that takes credentials from
  environment placeholders (`B0LA_ACCESSED_AS_AUTH` /
  `B0LA_LOW_PRIV_AUTH` and the baseline equivalent),
  never stored. The script is hardened against the
  reviewer's own environment (2026-12-24): `curl -q`
  ignores `~/.curlrc`, every leg carries
  `--noproxy '*'` so `http_proxy` and friends cannot
  steer a leg — Authorization header included — through
  a proxy, and `--max-time 30` bounds each leg. An auth
  env value containing CR/LF is refused with exit 2
  before any leg runs (curl would send it verbatim,
  injecting extra headers — the usual cause is a secret
  file's trailing newline, so trim it, do not work
  around the refusal). Transport failures are tallied:
  every leg still runs, and the script exits 1 if any
  auto-run leg never reached the target; HTTP error
  statuses are evidence, not script failure, and exit 0.
  A leg whose recorded method/body contains a NUL byte
  is comment-only, never auto-replayed altered.
  `client-report` is offline, refuses
  contract-invalid packs, counts only CONFIRMED packs
  as findings, scrubs operator-supplied strings
  (markers, bearer/JWT/labelled-secret shapes, emails)
  and renders URLs via `models.RedactURL` (query,
  fragment and userinfo dropped, token-shaped path
  segments folded).
- Marker masking covers encoded echoes, not only the
  raw spelling: `MaskMarkers` replaces the marker with
  its `canary-sha256:` hash form in plain, case-folded,
  percent/entity/unicode-escaped spellings and in
  base64 (standard/url, padded/raw, at every alignment
  and prefix variant — the alignment-2 prefix hole was
  closed 2026-12-24) and hex echoes, including
  percent/entity-wrapped echoes
  (`internal/canary/encoded_echo_20261224_test.go`,
  `mask_fuzz_20261224_test.go`). Non-marker base64 and
  the hash form itself pass through untouched. This is
  a known-spelling list, not a proof: a novel encoding
  (reversed, split across fields, encrypted) still
  carries the marker, so the read-before-sending rule
  below stands.
- Known gaps — do not over-claim "hash-only" to a
  client:
  - `plant-canary --out-export` writes the owner
    read-back as a recorder export (0600, symlink
    target refused), raw marker
    and body included. It is a secret file, like any
    recording, despite the hash-only console output.
  - The reflection negative control deliberately sends
    the marker — or the deciding private value — in a
    `/b0la-negative-control?test=…` URL query, and
    `plant-canary` accepts `{{marker}}` in the create
    URL. URLs land in server/proxy logs; prefer marker
    in body, and treat target logs from a proof run as
    containing the proof value.
  - `--expect-contains`/`--expect-absent` values and
    matrix-plan `expect_contains` are raw private/effect
    values on the command line / in the plan JSON
    (shell history, process list, plan file). Treat plan
    files as secrets and keep proof values out of shared
    repos.
  - Pack redaction masks canary markers (and, for
    function packs, the declared proof values) but does
    not scrub arbitrary secrets: a token in a URL query
    or a private value in a request body can survive
    into `evidence-pack.json`, `report.md` and
    `replay.sh` verbatim. `client-report`'s scrub is
    pattern-based, so an unlabelled phone number,
    coordinate or address in free text or a matrix
    detail can pass through. Read the pack/report
    before sending it; the attestation covers auth and
    marker fields, not everything a URL can carry.
  - Pack/report files are written 0644 (`replay.sh`
    0755). Hash-only is not access control.

### Cleanup verification: what "verified" means

- `verify-write`/matrix write: cleanup is verified when
  the final owner read shows the marker present again
  after restore, when the object was unchanged (nothing
  to clean), or when a delete left the object gone with
  no restore supplied (nothing left behind — but the
  canary must be re-planted before any second run, so
  that shape is candidate-only, never reportable, until
  reproduced). Altered-but-present with no restore, or a
  restore whose read-back lacks the marker, is a loud
  CLEANUP FAILED and blocks the second run. A reportable
  finding can still carry an unverified cleanup after
  run 2 — the pack and console warn; the warning is part
  of the finding, not a footnote to drop.
- `verify-action` state mode: each effected leg is
  restored as admin and the reset is read-back verified
  (proof absent, or present again for expect-absent);
  an effected leg with no restore supplied is cleanup
  unverified by construction. Fixed-effect probes
  without a restore are refused before traffic, because
  the admin baseline would cause the effect first.
- Verification is narrow: the final read proves marker
  presence/absence (or proof presence/absence) at the
  read/verify URL. It does not prove full state equality
  — ownership transfer, related records, notifications,
  audit entries and other side effects of the write are
  not checked and may persist after "cleanup verified".
  `plant-canary` leaves the object in place by design,
  and a create that succeeds while read-back fails exits
  with "clean up manually, marker NOT saved" — there is
  no automatic teardown in the proof flow. The operator
  owns teardown of every planted object and a manual
  check for side effects before closing an engagement.

### Bound second runs: reproduction means the same target

A reportable finding needs two clean runs, and since
2026-12-24 the pair is bound to the same target, not
only the same proof field: REST binds method, object
URL and exact request-body hash plus proof
(`ConfirmTwiceBound`), GraphQL binds endpoint,
operation and resolved object IDs in the body
(`ConfirmTwiceGraphQL`), and BFLA binds method and the
full function URL (`ConfirmTwiceFunction`). A swapped
second run — different object, method, body or
function — downgrades to INCONCLUSIVE
(`*_binding_mismatch` / `*_binding_unbound`), never
CONFIRMED; binding only ever downgrades, it cannot
upgrade a defended pair. Binding material is hash-only
in reasons and packs. Limits, stated plainly: body
binding is exact bytes (a re-serialised JSON body
downgrades — safe direction), headers are not bound
(identity headers differ per run by design), and
fresh-object delete paths stay deliberately unbound by
object because each run plants a new object — marker
hash, controls and cleanup gates bind there instead.
Binding proves the two runs touched the same target;
it says nothing about whether that target was private
(next section).

### Shared content: the intended-audience downgrade

Mechanical CONFIRMED means "the other identity received
the proof value, controls clean, twice". It does not
mean the object was private. Live lesson, 2026-12-16
(crAPI community, `labs/verification/live-proof-2026-12-16.md`):
a canary planted in a community forum post replayed as
the second identity returned tool verdict CONFIRMED —
and was analyst-downgraded to not-a-finding, because a
forum post is shared content by design: the same
marker-bearing post sits in the authenticated
`posts/recent` feed every user reads, while the
unauthenticated control correctly returned 401. That is
the authenticated-shared analogue of public access, and
none of the mechanical controls can see it: the
unauthenticated leg distinguishes public from
authenticated, not private from shared-with-all-
authenticated-users. The baseline downgrade
(`shared_baseline`) fires only when accessed-as baseline
bodies were actually supplied and contain the value —
`replay` takes them from as-labelled exchanges /
`--baseline-export` (capped at 1024 bodies, with a
warning when capped); matrix read checks have no
baseline bodies, and `verify-action` instead
downgrades a response proof whose proof object
declares itself shared/public in the response. Since
2026-12-17 a `replay` run with zero baseline bodies
warns loudly on stderr, and its evidence packs record
the baseline-body count with the same caveat in
Markdown when it is zero — the missing control is
visible in the deliverable, not only in the terminal.

Matrix plans can also declare sharing up front
(2026-12-24): a check with `"shared_with": ["bob"]`
naming the accessed-as identity downgrades to
INCONCLUSIVE/`shared_baseline` with **no traffic
sent** — sharee access is indistinguishable from
unauthorised access by response alone, and writing
shared state to "prove" it would mutate it for an
inconclusive verdict. Naming only other identities
changes nothing, and an unknown label refuses the
whole plan before traffic. This declaration is
operator attestation, with the attestation risk that
implies: a wrong `shared_with` silently suppresses a
real finding, and a declared-shared row produces no
enforcement evidence — it cannot distinguish "shared
with bob, correctly scoped" from "shared with bob and
open to everyone"; a separate check as a non-sharee
identity is the way to prove the latter. `draft-plan`
never invents the declaration from recorded metadata;
only the operator adds it, by hand, after review.

Operator duties that follow: plant canaries only in
objects whose intended audience is the owner alone;
before reporting, check the object's list/feed/search/
share surfaces as the other identity (if it is served
there by design, it is shared, whatever the direct-object
replay said); supply a baseline export for `replay`
whenever shared values are plausible; and downgrade
shared-content confirmations in the report instead of
letting a CONFIRMED verdict speak for itself. The oracle
cannot know the intended audience; the operator must.

### Private-value extraction: false-positive controls

When no canary decides, `replay` and matrix read checks
can confirm on an owner private value extracted from the
owner's recorded/baseline response
(`oracle.ExtractPrivateValues`). Extraction is
conservative by design — a miss is preferred to a false
positive:

- A string counts only in a sensitive-named field
  (email/phone/address/coordinate/VIN/SSN/IBAN/name/DOB
  shapes, including compound names like `contactPhone`)
  or as a whole-value email; generic names (`name`,
  `id`, `code`, `status`) are excluded, and metadata
  qualifiers veto (`email_domain`, `phone_verified`,
  `*_type`/`*_hash`/`*_masked` describe a value, they
  are not the value). Length 8–512; placeholder values
  (one repeated rune, sequential digit runs) and values
  containing a canary marker are rejected; values
  appearing in the request URL/body (raw, URL-decoded or
  case-insensitively) are dropped as reflection-shaped.
- Numeric values extract only for coordinate fields and
  only when distinctive (in range, non-zero, ≥5
  fractional digits); numeric phone/account/id values
  never extract. Caps (1 MiB body, 64 values, bounded
  depth/nodes) turn pathological bodies into misses, not
  verdicts.
- Judging adds the same controls as canary proof:
  second clean run, reflection probe carrying the
  *deciding* value, unauthenticated leg, cache-busted
  fresh leg, and baseline downgrade when baseline
  bodies were supplied. Status/size similarity never
  confirms; the value must appear verbatim in the
  cross-identity body, and the pack binds it by SHA-256
  with the field name, never the value.

Residual false-positive paths the operator must still
judge: extraction assumes the owner response is
owner-private — a list/directory/shared response puts
other people's or shared values (a public username, a
support email, a shared office address in a sensitive-
named field) into the proof set, and the match is a
substring anywhere in the replayed body, not the same
field. Control legs fail closed (wave 14C): in `replay`
and matrix read checks, a reflection/unauthenticated leg
that errors, gets no response or a 5xx, is refused
before it can echo, or has no probe value downgrades a
would-be confirmation to INCONCLUSIVE (`control_failed`),
and an unrun cache-busted fresh leg downgrades likewise;
`verify-action` has the same posture. Encoded spellings
(base64/hex/entity/quoted-printable/fullwidth/case-
normalised) in a control body downgrade a raw-spelling
leak — downgrade matching is broader than proof matching.
Private-value CONFIRMED on a value the other identity
could legitimately know is the shared-content downgrade
above, wearing a field name.

## Dependency / supply-chain note

- The Go module has exactly **one** direct dependency:
  `gopkg.in/yaml.v3 v3.0.1` (identities/login YAML parsing),
  pinned in `go.mod`/`go.sum`. `go list -m all` additionally
  shows `gopkg.in/check.v1`, yaml.v3's test-only dependency —
  it is not imported by any shipped package.
- `go mod verify` passed ("all modules verified",
  2026-12-10; `go.mod` still carries the single
  `yaml.v3` require as of 2026-12-30). Everything else
  is the Go standard library.
- The Python reference implementation remains in-tree; it is
  not part of the Go binary's supply chain.
- Policy: a new dependency needs a reason the standard
  library cannot serve, a pinned version, and a line in this
  note. Prefer deleting the yaml dependency over adding a
  second one if the config format ever simplifies.

## Operator rules that follow from the model

1. Treat recordings, HAR captures, and identities files as
   secrets; keep them out of git and out of shared reports.
2. Opt into `--headers` when cache/CORS/hardening/cookie verdicts matter; the
   default recording stays header-free.
3. Only allowlist hosts you own or hold written authorisation
   to test.
4. Treat marker files as secrets; a leaked marker lets
   anyone forge canary proof.
5. Rotate any credential that `safety-policy` shows in a URL
   or sent to multiple hosts — it has already been exposed
   to logs.
6. Prefer `verify-write` for write proof. Treat
   `replay --allow-writes` and `verify-action` targets as
   unbound: confirm repetition and side effects are
   harmless before opting in.
7. Plant canaries only in owner-private objects, check
   feed/list/share surfaces before reporting, and
   downgrade authenticated-shared confirmations yourself
   — the verdict cannot.
8. Keep marker files, owner exports, matrix plans and
   identities files as secrets; read every evidence pack
   and client report before sending it (URL/body secrets
   are not scrubbed for you).
9. Close the loop on cleanup: a CLEANUP FAILED or
   unverified-cleanup warning, and every planted canary
   object, needs manual teardown and a side-effect check
   before the engagement ends.
10. Markerless delete (2026-12-21) trusts composite
    object/control tokens instead of a canary marker:
    tokens must name an id plus a scope id, occur
    exactly once in a stable owner view, and the DELETE
    URL must address that id; shared credentials refuse.
    The read view must be owner-scoped — a public list
    fragment proves nothing about ownership.
11. Treat `gql-live --serve` as a live vulnerable demo:
    loopback only, stop it when done, and never present
    its controlled-local results — search wildcard,
    suggestions, introspection included — as evidence
    about a third-party product. The `--dvga-url` mode
    is the opposite shape — external code, operator-
    started and loopback-only, gated by `--allow-writes`,
    `--dvga-operator-ack` and preflight — and until a
    DVGA run actually happens under that gate, no
    third-party GraphQL confirmation exists to cite.
12. Treat offline deliverables as client data too:
    packs, client reports, generated tests and lint
    inputs/outputs carry the sensitivity of what they
    were built from, whatever their file mode. A sealed
    pack (`verify-pack`) proves byte-identity with what
    was sealed, not who sealed it.
13. Treat `shared_with` as a suppression switch you are
    attesting to: declare it only for objects you have
    verified are legitimately shared with that identity,
    and prove scoping with a non-sharee check — a
    declared-shared row sends no traffic and proves
    nothing about enforcement.
14. Coverage claims need the accounting, not the vibe
    (2026-12-26): `permplan` enumerates the role-pair
    permutation surface and `perm-coverage` diffs it
    against the executed record, so untested rows are
    explicit. The executed record is operator-supplied
    and its authenticity is not verified by the report;
    a 100% figure covers the plan, not the app
    (untestable-by-swap operations sit outside it).
    Never present plan coverage as proof the traffic
    happened — evidence packs carry that proof.
15. Coverage *change* claims need the diff, not two
    screenshots (2026-12-27): `perm-diff` compares two
    perm-coverage snapshots only after strictly parsing
    and arithmetic-validating both, so a hand-edited
    summary cannot manufacture coverage or hide a
    confirmed row. Transitions are never netted and
    plan drift is incomparable, never scored. The diff
    still authenticates nothing: both records are
    operator-supplied, a removed row is not evidence of
    a fix, and "no regression" must never be presented
    as proof the application is safe.
16. Destructive actions and credential carriers are
    gated at the sending engine (2026-12-27): a safe
    verb naming delete/approve/toggle/update in path or
    action query is a write and needs the write opt-in,
    in replay and crawl alike; recorded credential
    material in URL query/matrix or body is refused
    rather than replayed as the other identity.
17. Mutation confirmation needs proof, not acceptance
    (2027-01-01): `mutation-audit` confirms a verb /
    override / content-type / duplicate-field mutation
    only on private-marker receipt or verified state
    effect with the unmutated baseline refused.
    HEAD/OPTIONS spec behaviour, Allow-header recon
    and bare 2xx acceptance are never findings, and
    report rows bind methods so a hand-edited report
    cannot manufacture a confirmed row. Records are
    operator-supplied; authenticity is not verified.
