# Lab ownership-map findings — 2026-12-03

What the OwnershipMap actually contains when it is rebuilt from the
saved lab recordings (`labs/rebuild_map.py`, offline; canaries from
the saved summaries, then each identity's 2xx exchanges in label
order — the same construction `seed_and_record.build_map` uses live).

## Why this note exists

The coverage session's crAPI map reported **22 conflicts**. Under the
old semantics, *any* second claim on a bare object ID — even in a
completely different endpoint family — was recorded as a conflict, so
the count mixed three different things. The map now separates them:

- **True conflict** — the same (endpoint family, ID) claimed by two
  identities. One attribution must be wrong; the Oracle treats these
  objects as unusable evidence.
- **Cross-collection ID reuse** — the same bare ID owned by different
  identities in *different* families. Each attribution is sound; the
  bare ID is ambiguous (`ambiguous_ids()`), resolvable per endpoint
  with `owner_of_at`.
- (Not a conflict at all: one identity owning the same bare ID in
  several families.)

## Before / after, from the saved recordings

| Lab | Objects | "Conflicts" before | True conflicts now | Ambiguous bare IDs now |
|---|---|---|---|---|
| crAPI | 78 | 22 | 19 | 6 |
| Juice Shop | 10 | 1 | 0 | 1 |

Details worth knowing:

- The old crAPI list of 22 also double-counted: one post ID appeared
  twice, once in each direction (`bob→alice` and `alice→bob`).
- Juice Shop's single "conflict" was pure reuse — alice's address 7
  vs bob's basket 7 — and is now 0 conflicts with ID `7` reported
  ambiguous, resolving correctly per endpoint.
- crAPI's 6 ambiguous IDs are the small integers `1`, `3`, `7`, `8`
  (recurring across identity/workshop tables, as expected) plus two
  post/vehicle IDs sighted in list responses under other families.

## What did *not* go away — stated plainly

19 true conflicts remain in crAPI. They are dominated by two causes:

1. **Public community posts.** Both identities legitimately fetched
   the same posts at the same route (`posts/{id}`), so the
   first-owner-wins rule flags them. That is the designed behaviour
   for shared objects — they are unusable as BOLA evidence — but it
   means "conflict" here mostly means "shared/public", not "map
   error".
2. **Nested `*_id` fields in list responses.** Extraction attributes
   every ID in a response body to the *source endpoint's* family, so
   small integers (`0`, `2`, `4`) collide inside a single list family
   (e.g. `vehicle/vehicles`) even though they name different kinds of
   sub-objects. Route-level families are still too coarse for
   body-extracted IDs; separating them would need per-field families,
   which is future work, not done here.

Endpoint-scoped canary checks passed before this change and still
pass; nothing in this note changes a canary verdict. The improvement
is that `conflicts()` now means one thing, and reuse is visible as
itself instead of inflating the conflict count.
