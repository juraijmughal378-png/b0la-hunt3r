# Live-lab proof — 2026-12-16

Labs restored natively (no docker): crAPI identity :8080,
workshop :8000 (migrations + seed had to be re-run after DB
wipe — `product` relation missing), nginx :8888; Juice Shop
:3000 loopback. crAPI community :8087 died after seeding —
not used. Owned accounts alice/bob re-provisioned.

## CONFIRMED live BOLA (crAPI vehicle location)

Alice claimed an unclaimed seeded vehicle (VIN from
vehicle_details, pincode verified). Replay of
`GET /identity/api/v2/vehicle/{uuid}/location` as bob:

- alice: 200, own coordinates + email
- bob: 200, alice's coordinates + email
- unauthenticated: 401

Tool verdict after the private-value wiring fix below:
**CONFIRMED** (owner_private_value_match, field "email",
second clean run reproduced, reflection + public + cache
controls passed). Evidence pack written to
`labs/verification/live-2026-12-16/evidence/`
(json/md/html/sarif/replay.sh). Exit code 1 = findings.

## Bugs found live, fixed same day

1. Replay CLI never populated oracle PrivateValues — only
   canary markers could confirm, so this real BOLA first
   judged NOT_CONFIRMED. Fix: `oracle.ExtractPrivateValues`
   (sensitive-field / email-shaped values from the owner's
   recorded response, request-reflected values excluded)
   wired into replay; controls now also run for
   private-value confirmations.
2. Evidence pack refused private-value-only proof (no
   canary hash). Fix: oracle binds proof by
   SHA-256(private value) in MarkerHash; raw value never
   stored.

## Defended (honest NOT_CONFIRMED)

- Juice Shop address read: canary planted (owner read-back
  verified), bob replay refused 400, second run enforced.
- Juice Shop address DELETE (verify-write): owner
  post-state identical, marker intact, cleanup verified.

## Also observed (not tool-confirmed BOLA)

- crAPI `GET /workshop/api/shop/orders/{id}` returns the
  order (owner email + phone) to bob AND unauthenticated:
  broken authentication / public exposure class, not BOLA.
  The oracle's public-access control correctly refuses to
  call this BOLA.
- crAPI contact_mechanic 500s (mechanic callback), so no
  canary plant there today.

## Still not proven live

- Write/delete BOLA confirmation on a live lab (Juice
  defended; crAPI write target needs a canary-bearing
  object). Benchmark vs Autorize not run yet.

## CONFIRMED live write BOLA (Juice Shop address PUT)

Bob's `PUT /api/Addresss/7` returned 200, rewrote alice's
streetAddress and transferred ownership (UserId became
bob's; alice's list empty, owner read 400). verify-write
CONFIRMED on two clean runs with cleanup verified (owner
PUT restores). Initially mislabelled object_delete; class
now follows method (PUT/PATCH gone = object_write).
Authz-matrix reproduced the same finding. So live proof
now covers read BOLA (crAPI) and write BOLA (Juice);
live delete confirmation still outstanding (Juice DELETE
defended).

## crAPI community restored + canary (lab wave, later 2026-12-16)

Diagnosis: `logs/community.log` ended cleanly at
"Listening to port 8087" (05:09 UTC) with MongoDB and
Postgres both connected and data seeded — no crash, panic
or OOM evidence. MongoDB's log shows the community
service's connections ending at 05:15:19 UTC, i.e. the
process was terminated externally ~6 minutes after start.
Likely cause: `start-crapi.sh` launches community (and
workshop) in a backgrounded subshell without `nohup`,
unlike identity/mailhog, so it dies with its launching
session. Restarted detached (`setsid nohup`, same env as
the start script: `SERVER_PORT=8087 TLS_ENABLED=false`,
env from `crapi.env`); seeded, listening, and
`GET /community/home` returns 200. Note the upstream Go
binary binds `*:8087` (no bind-host env; same pattern as
identity on `0.0.0.0:8080`) — loopback is where it is
used, but the socket itself is not loopback-only.

Canary: `plant-canary` as alice created post
`HvYimGUeUTgx7Pb8TmDQwR` via
`POST /community/api/v2/community/posts` (200, owner
read-back verified, marker sha256
`d6801179…ae93`). `replay --owner alice --as bob`
returned tool verdict **CONFIRMED** (canary_marker_match
at `$.content`, reproduced on second clean run,
unauthenticated control 401, reflection control clean;
evidence in `live-2026-12-16/community-evidence/`).

Analyst downgrade — NOT a reportable BOLA: a community
forum post is shared content by design. Bob receives the
identical marker-bearing post in the authenticated
`GET /community/api/v2/community/posts/recent` feed
(same 9,448-byte response as alice; unauthenticated
401). The marker was voluntarily posted to a forum every
authenticated user reads, so cross-identity visibility
proves shared access, not an object-level authorization
failure — the authenticated-shared analogue of the
public-access downgrade. The mechanical oracle cannot
know the object's intended audience; the operator must.
No private crAPI community object was found to plant on.

## verify-action (BFLA) — refused, correctly

No admin identity exists in either lab identities file
(alice/bob only) and no Juice Shop admin credentials are
recorded in the repo lab docs, so no privileged baseline
can be established without inventing credentials or
mislabeling alice as admin (the tool trusts the
operator's designation). Attempted
`verify-action --admin admin --as bob` against Juice
`GET /api/Users`: refused before traffic, exit 2
(`identity "admin" not in labs/identities.juice.lab.yaml`).
That refusal is the correct outcome — without a real
admin baseline, any bob-only result would be
INCONCLUSIVE at best and must not be promoted to BFLA.
Unblock: provision/record a lab admin identity in the
gitignored identities file, then re-run.
