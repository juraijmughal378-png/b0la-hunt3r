# Lab ownership-map findings — 2026-12-03

What the OwnershipMap actually contains when it is rebuilt from the
saved lab recordings (`labs/rebuild_map.py`, offline; canaries from
the saved summaries, then each identity's 2xx exchanges in label
order — the same construction `seed_and_record.build_map` uses live).

## Why this note exists

The coverage session's crAPI map reported **22 conflicts**. Under the
old semantics, *any* second claim on a bare object ID — even in a
completely different endpoint family — was recorded as a conflict, so
the count mixed several different things. The map now separates them:

- **True conflict** — the same (family, ID) claimed by two
  identities. One attribution must be wrong; the Oracle treats these
  objects as unusable evidence.
- **Cross-collection ID reuse** — the same bare ID owned by different
  identities in *different* families. Each attribution is sound; the
  bare ID is ambiguous (`ambiguous_ids()`), resolvable per endpoint
  with `owner_of_at`.
- **Shared/public object** — the same (family, ID) fetched by two
  identities with identical content for that object (2xx GET; the
  response body for a path ID, the containing JSON object for a
  body-extracted ID). Both identities were supposed to read it.
  Queryable via `is_shared()` / `shared_objects()`; a conflict is
  still recorded for such objects, but the shared mark is what
  explains it.
- (Not a conflict at all: one identity owning the same bare ID in
  several families.)

Body-extracted IDs are also no longer attributed to the bare route
family: each carries a **per-field family** (route family + `#` +
the JSON field path it was found at, e.g.
`vehicle/vehicles#vehicles.owner_id`), so nested IDs naming
different kinds of sub-objects in one list response do not collide.

## Before / after, from the saved recordings

"Before" is the map as the previous version of this note left it
(route-level families for body IDs, no shared marking). "Now" is
per-field families + shared marking, same recordings.

| Lab | Objects | True conflicts | Ambiguous bare IDs |
|---|---|---|---|
| crAPI — before | 78 | 19 | 6 |
| crAPI — now | 95 | 18 (15 on shared-marked IDs) | 7 |
| Juice Shop — before | 10 | 0 | 1 |
| Juice Shop — now | 16 | 0 | 1 |

Shared objects now: **crAPI 17, Juice Shop 0.**

Details worth knowing:

- Object counts rose (78 → 95, 10 → 16) because body IDs that used
  to merge into one route-family entry now occupy their distinct
  per-field families. Nothing new was fetched; the same recordings
  are resolved more finely.
- The old crAPI list of 22 also double-counted: one post ID appeared
  twice, once in each direction (`bob→alice` and `alice→bob`).
- Juice Shop's single "conflict" was pure reuse — alice's address 7
  vs bob's basket 7 — and is now 0 conflicts with ID `7` reported
  ambiguous, resolving correctly per endpoint. No Juice Shop object
  is shared-marked: the two identities' recorded traffic there is
  disjoint per-user data, nothing was fetched identically by both.
- 15 of crAPI's 18 remaining conflicted bare IDs are marked shared
  in at least one family — overwhelmingly the public community
  posts, whose identical JSON objects appear in both identities'
  `posts/recent` lists (and the mechanic directory's reference
  IDs). These conflicts are the designed first-owner-wins behaviour
  for shared objects, now labelled as such instead of looking like
  map errors.

## What did *not* go away — stated plainly

18 true conflicts remain in crAPI. Per-field families removed the
cross-kind collisions (the old small-integer pile-up inside list
families is gone), but they cannot remove same-field double claims,
and most of what remains is exactly that:

1. **Public community posts.** Both identities legitimately fetched
   the same posts, so the first-owner-wins rule flags them. The
   shared marking now identifies 15 of the 18 conflicted IDs as
   public content; the conflicts themselves stay recorded by design.
2. **Three conflicted IDs have no shared mark:**
   - `0` — the `video_id` field of both identities' dashboard
     responses. It is 0 for both users (crAPI's "no video"
     sentinel), claimed in the same field family by each; the
     surrounding dashboard objects differ per user, so no identical
     content was ever observed. Extraction cannot know 0 is a
     sentinel here, not an object.
   - One vehicle UUID and one post token whose second claims arrived
     through responses whose object content was not identical
     between the identities (or not through a GET at all), so the
     conservative identical-content rule did not fire.
3. **Shared marking is deliberately conservative.** It requires
   byte-identical object content (modulo JSON key order). A public
   object whose representation changes between fetches — comment
   counts, timestamps — will not be marked shared even though it is
   public. That is the safe direction for evidence purposes: an
   unmarked object is treated as unusable, never as a finding.

Endpoint-scoped canary checks passed before these changes and still
pass; nothing in this note changes a canary verdict. The improvement
is that `conflicts()` now means one thing, reuse is visible as
itself, and public objects carry their own label instead of
inflating the conflict count unexplained.

## Re-measured 2026-12-04 (after the lab reset)

The same rebuild on the restored 50-exchange recordings
(`labs/rebuild_map.py`): crAPI **111 objects, 27 true conflicts
(25 on shared-marked IDs), 30 shared objects, 6 ambiguous bare
IDs**; Juice Shop unchanged at 16 objects, 0 conflicts, 1
ambiguous ID. The map grew because the fresh databases + re-seed
created second vehicles and new orders — the shape is the same:
the remaining conflicts are the public posts/recent feed and the
same sentinel/embedding artefacts documented above, now with
more of them shared-marked. Canary checks still all PASS.


## Update 2026-12-04 (afternoon) — representation-tolerant shared marking

Item 3 above is now partly addressed. Shared marking additionally
fires when two identities' fetches of the same (family, ID) carry
**exactly equal core projections** — the containing object
flattened to scalar leaves, volatile bookkeeping fields
(timestamps, counters) removed, lists not descended (see
DESIGN.md, ownership contract). The rule is equality, not subset:
a subset variant was built and rejected the same day, because a
server stripping a private field for a non-owner produces a
subset shape, and the sample export's genuine leak was
reclassified by it.

Re-measured on the same saved recordings
(`labs/validate_access_matrix.py`): crAPI shared objects
**32 -> 33**, `policy_violation` verdicts **3 -> 2**,
`as_expected` 106 -> 107, expectations unchanged at 172. The
resolved verdict is the `posts/recent` post token
(`LWqdNCx7kjfWsDSHoqx2TJ`) — alice's own public post, whose list
representation changed between the two identities' fetches (a
comment added; timestamps serialised at different precision).
The two remaining verdicts are the other documented artefact
classes — the dashboard `video_id` 0 sentinel and the workshop
product catalogue under the reused bare ID 3 — which the
per-family core rule does not (and should not) touch. Juice Shop
unchanged: 16 objects, 20 expectations, all `as_expected`.
