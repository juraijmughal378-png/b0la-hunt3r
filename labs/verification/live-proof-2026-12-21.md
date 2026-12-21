# Live proof 2026-12-21 — third-party live DELETE CONFIRMED (Juice Shop)

Target: OWASP Juice Shop 20.5.0, loopback 127.0.0.1:3000 only.
Accounts: two fresh owned lab accounts (alice owner, bob attacker).
Marker sha256 f8038da0ebe5c4f7… (raw marker never recorded here).

## CONFIRMED via B0LA-HUNT3R verify-write (tool proof, two clean runs)

- Run 1: alice plants feedback id 14 with canary marker in comment.
  `verify-write --owner alice --as bob --write-method DELETE
  /api/Feedbacks/14` → **CONFIRMED (object_delete)**: bob's DELETE
  removed alice's canary object; owner post-state 404, marker absent
  (pre-state hash 858c2ef9a721), cleanup verified (object gone,
  re-plant before second run), 1336 ms, exit 3 (candidate: no restore
  supplied, second run by re-plant).
- Run 2 (re-planted fresh object id 15, same marker): **CONFIRMED
  (object_delete)** again, owner post-state 404, marker absent
  (pre-state hash 9f932ddd5bf2), 1325 ms.
- Two independent clean runs, fresh object each time = reproduction
  rule satisfied by re-plant. This closes the "third-party live
  delete confirmation" gap open since 16 Dec: every delete surface
  tried before (Addresss) was defended; Feedbacks DELETE is a
  finale-generated route guarded only by isAuthorized, with no
  owner scoping.

## CONFIRMED via probe script (second surface, markerless object)

`live-2026-12-21/delete_surfaces_probe.py`, fresh owned accounts,
controls first: unauthenticated feedback DELETE 401 (object intact),
owner DELETE own feedback 200 (gone), attacker DELETE nonexistent
id 404.

- BasketItem DELETE: owner basket item present before, attacker
  DELETE 200, item absent from owner basket after — twice
  (items 12, 13). CONFIRMED by owner-state read-back. Note: basket
  items carry no plantable marker text, so verify-write's marker
  oracle cannot judge this surface yet — recorded as a tool gap
  (markerless delete confirmation), not claimed as tool proof.
- Feedback DELETE: CONFIRMED twice in probe too (ids 12, 13 in that
  account pair), matching the tool runs above.
- Card DELETE: attacker DELETE 400, card intact after — twice.
  Defended, honestly NOT_CONFIRMED. Tool check on card id 9 with
  marker in fullName: NOT_CONFIRMED, owner post-state identical
  (hash f80c2767b3f7, marker intact), 1268 ms, exit 0; owner
  cleanup delete afterwards.

## Honest scope notes

- Feedback comments are publicly readable in Juice Shop (carousel);
  the finding is the cross-user DELETE of an owned object, not a
  read leak. Class: object_delete.
- GraphQL third-party confirmation and real Autorize benchmark
  remain outstanding. First client remains outstanding.

## crAPI surfaces (same day, defended — honest NOT_CONFIRMED)

crAPI native stack loopback 127.0.0.1:8888, fresh owned accounts,
canary marker in video_name (marker sha256 c96896c631d77133…).

- `DELETE /identity/api/v2/user/videos/7` as bob via verify-write:
  NOT_CONFIRMED, owner post-state identical (hash 3801e1cd529b,
  marker intact), 1315 ms. The endpoint answers "This is an admin
  function" (404 with 403 status field) — defended.
- `PUT /identity/api/v2/user/videos/7` rename as bob via
  verify-write with restore: NOT_CONFIRMED, identical post-state,
  771 ms — defended.

## Markerless tool proof (same day, after wiring)

`verify-write` markerless mode (composite object token
+ surviving control token, DELETE only) against fresh
owned Juice Shop basket items 14 and 15 (basket 16,
control item 16): run 1 CONFIRMED object_delete,
run 2 CONFIRMED object_delete, REPORTABLE, cleanup
verified both runs, 1279 ms, exit 1. The basket-item
surface is now tool-proven, not only probe-proven.

Matrix kind proof: the same markerless shape as an
`authz-matrix` plan (`kind: markerless-delete`, no
marker file) against fresh basket items 17/18
(basket 18, control 19): CONFIRMED object_delete,
reportable true, cleanup true, 1785 ms, exit 1.
