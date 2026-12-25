# GraphQL confirmation prep (third-party-style target)

**Status: preparation only. No third-party GraphQL
confirmation has been run or claimed.** The controlled
local lab (`docs/graphql-live-lab.md`, `gql-live`) proves
the engine judges GraphQL shapes correctly; it is not
evidence about crAPI, Juice Shop, or any other product.
This checklist is what must be true before a GraphQL
result on a third-party-style target (an authorised lab
or client API the operator does not control the code of)
may be reported as CONFIRMED. Until every box is ticked
with recorded evidence, the honest label is "prep" or
"candidate", never "confirmed".

## 0. Authorisation and scope (before any traffic)

- [ ] Written authorisation / lab terms cover this
      target, these identities, and state-changing
      mutations (delete) explicitly — read-only scope
      means no delete attempt, however safe it looks.
- [ ] Scope allowlist recorded (host, path, e.g.
      `/graphql`); redirects out of scope are not
      followed; introspection only if in scope.
- [ ] Rate/volume agreed and close to normal client use;
      stop conditions agreed (429/block = hard stop,
      unexpected real-user data = stop and report).
- [ ] Two (ideally three) provisioned test identities:
      owner, other (same role, different tenant/user),
      and unauthenticated. Admin identity too if a
      function-level (BFLA) claim is in scope.
- [ ] Disposable/canary objects only. Never test against
      real user objects, and never enumerate IDs beyond
      the operator's own planted objects.

## 1. Plant the proof

- [ ] Owner creates a fresh object carrying an
      unguessable canary marker (or an owner-only private
      value) in a field the owner can read back.
- [ ] Owner baseline captured: the exact query returns
      the marker under the owner identity.
- [ ] Marker stored hash-only in every artefact; the raw
      marker never appears in notes, packs, or reports.
- [ ] Object IDs recorded in all forms the API exposes:
      raw ID, Relay global ID (`base64("Type:id")`), slug,
      and any nested/parent IDs. A global ID is an
      identifier, never an authorisation decision.

## 2. Surface inventory (test every path, not one)

A fix on one resolver path does not cover the rest
(the `partial` lab mode). For the same planted object,
prepare one check per reachable path:

- [ ] Direct field: `document(id: ...)` / equivalent.
- [ ] Relay refetch: `node(id: <global-id>)`.
- [ ] Relay bulk refetch: `nodes(ids: [...])` — owner ID
      alone, and mixed with the other identity's own ID
      and a nonexistent ID in the same list.
- [ ] Aliases: the same field under two aliases in one
      operation (`a: document(id:...) b: document(id:...)`),
      and an alias pair mixing the owner's object with
      the other identity's own object — a resolver that
      authorises only the first alias must not pass.
- [ ] Batching: if the endpoint accepts a JSON array of
      operations, batch the cross-identity read with a
      benign own-object read; record whether batching is
      even enabled (disabled batching is a result, not a
      failure to force).
- [ ] Nested collection: `viewer { documents { ... } }`
      and parent-object traversal
      (`parent { child(id: ...) }`) reaching the planted
      object without naming it at the top level.
- [ ] Fragments / inline fragments on the object type,
      and variables vs literal arguments for the ID
      (authorisation must not depend on how the ID was
      supplied).
- [ ] Persisted queries / APQ if used: replay by hash
      with cross-identity variables, if in scope.

## 3. Controls (a dirty control downgrades, always)

For each path above, before any verdict:

- [ ] Unauthenticated replay: must not return the marker
      (if it does, that is public access / a different
      finding class — do not report it as cross-user BOLA).
- [ ] Nonexistent-ID control: a random ID of the same
      shape returns the same shape as a refused
      cross-identity read (ideally indistinguishable:
      `data: null` + error, or 404-equivalent). This is
      the baseline a defended result is compared against.
- [ ] Own-object control: the other identity reading its
      OWN object succeeds — proves the check is about
      ownership, not a broken query.
- [ ] Public/shared control: if the type has genuinely
      public or shared objects, one is read cross-identity
      and labelled shared/public, not confirmed.
- [ ] Reflection control: marker-shaped junk in a
      variable/argument is not echoed back — the marker
      in a response must come from stored state, not
      request reflection.
- [ ] Soft-200 awareness: GraphQL commonly returns
      HTTP 200 with `data: null` plus a `FORBIDDEN` /
      `NOT_FOUND` error. Status, size, or similarity
      never confirms; only the marker/private value (or
      verified state effect) does. Partial data
      (`data` present for some aliases, errors for
      others) is judged per field, not per response.

## 4. Read confirmation

- [ ] Cross-identity replay of each path with the other
      identity's own credentials (auth swap, same
      operation document).
- [ ] CONFIRMED (read) only if the owner's marker /
      owner-only private value is present in the other
      identity's response, all controls in §3 are clean,
      and §6's second clean run reproduces it.
- [ ] Defended paths recorded as NOT_CONFIRMED with the
      refusal shape noted — a defended `node` beside a
      confirmed direct field (or vice versa) is reported
      exactly that way, per path.

## 5. Delete mutation (only if writes are in scope)

- [ ] Separate disposable canary object planted for the
      delete attempt; the read-proof object is never the
      delete target.
- [ ] Owner pre-state snapshot (query, owner identity)
      proves the object exists with the marker before
      the attempt. Snapshot leg is a single query
      operation — never a mutation or batch.
- [ ] Cross-identity `deleteDocument(id: ...)` (and
      alias/batch variants from §2 if the endpoint
      supports them) sent once, exactly as scoped.
- [ ] Owner post-state snapshot judges the effect: the
      object is gone (or the marker field destroyed)
      under the OWNER's view. A mutation response saying
      "deleted" without owner-side state change is
      INCONCLUSIVE, not confirmed; a success-shaped
      response with state intact is NOT_CONFIRMED.
- [ ] Cleanup verified: replant/restore confirmed, or
      the object confirmed already-gone and a fresh one
      planted for run two. Unverified cleanup is flagged
      in the report, never silently assumed.
- [ ] Defended delete (refused, state intact) recorded
      as NOT_CONFIRMED — that is a good result for the
      target and is reported as such.

## 6. Second clean run

- [ ] Fresh canary object and fresh marker (run two must
      not depend on run one's state), fresh session for
      the other identity, cache-busted where a cache
      could serve run one's response.
- [ ] Same operation documents, same controls (§3)
      re-run, not assumed still clean.
- [ ] Confirmed-once = candidate. Only a reproduced
      second clean run makes any path reportable.
- [ ] Cache separation: if run one could be a cached
      owner response, a fresh-conditions replay
      distinguishes cache leak from missing
      authorisation before either is claimed.

## 7. Evidence and reporting language

- [ ] Proof-contract evidence pack per confirmed path:
      hash-only marker, comparison matrix (owner /
      accessed / unauthenticated / reproduction legs),
      request/response hashes, redacted traces, replay
      script with credential placeholder. No raw marker,
      token, or cookie in any artefact.
- [ ] Client report lists each GraphQL path separately
      (direct / `node` / `nodes` / alias / batch /
      nested / delete) with its own verdict; confirmed
      count includes only packs that pass the contract.
- [ ] Allowed wording before this checklist is complete:
      "GraphQL confirmation prepared / candidate /
      controlled-lab result". Not allowed: any wording
      implying a third-party product was confirmed
      vulnerable.
- [ ] Remediation stated per path: ownership check
      inside every resolver that loads the object
      (direct, `node`/`nodes`, nested, aliases, batch
      items, mutations), scoped by session identity;
      refused cross-identity reads indistinguishable
      from nonexistent IDs; two-identity regression test
      in CI covering each path.

## Verdict quick reference

| Observation | Verdict |
|---|---|
| Marker under other identity, controls clean, reproduced | CONFIRMED |
| Marker only on first run | Candidate (not a finding) |
| HTTP 200, `data: null`, FORBIDDEN/NOT_FOUND error | NOT_CONFIRMED (defended) |
| Marker also unauthenticated | Public access — different class, not cross-user BOLA |
| Marker echoed from request junk | INCONCLUSIVE (reflection control dirty) |
| Delete "success" response, owner state intact | NOT_CONFIRMED |
| Delete effect unverifiable from owner view | INCONCLUSIVE |
| Shared/public object readable by design | Shared/public, not confirmed |

## Candidate target note (2026-12-20)

DVGA (Damn Vulnerable GraphQL Application) is the
identified third-party-style candidate: pastes with
owners, authorization-bypass scenarios, introspection
on in beginner mode. It contains command injection
by design, so loopback-only binding is mandatory.
Not run yet: no Docker daemon in the build VM, and
running it from source needs the operator's explicit
go-ahead. Until then the third-party GraphQL proof
stays open and unclaimed.

Prep update (2026-12-22): the probe now enforces the
§3 unauthenticated control itself — every DVGA path is
judged cross-account AND anonymous, an anonymous
confirmation is labelled `unauthenticated_disclosure`
(never cross-account BOLA), a cross-account
confirmation beside an unjudgeable anonymous leg is
candidate-only, and a preflight checklist
(`ValidatePreflight`, CLI `--dvga-operator-ack`) gates
the run before traffic. Fake-server verified only; the
real DVGA run still needs the operator's go-ahead.
Operator page: `docs/dvga-operator-runbook.md`.

Prep update (2026-12-25): `gid://service/Type/local`
global IDs are recognised strictly across mutation,
oracle binding and path inventory (service/type are
part of the identity; never equated with base64 or raw
spellings; signed `sgid://` refused). When the real
run happens, record which ID dialect each path used —
a confirmation under one dialect says nothing about
the others. Real DVGA still needs the operator's
go-ahead; nothing here is a third-party result.
