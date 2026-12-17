# Live-lab proof — 2026-12-17

Labs restored natively after another VM replacement wiped
system packages (nginx/PostgreSQL gone; all lab ports
refused in the morning). Restore detail:
`live-2026-12-17-notes.md`. Accounts were wiped with the
databases; `labs/reprovision.py` re-registered alice/bob
on both labs (signup+login 200/201, fresh JWTs in the
gitignored identities files). No credentials printed.

## CONFIRMED live BFLA (Juice Shop admin function) — first live BFLA proof

The blocker from 2026-12-16 (no lab admin identity) is
closed: Juice Shop's upstream-documented seeded admin
account exists in the fresh lab database; it was logged
in once with the documented seed credential and added as
the `admin` identity in the gitignored
`labs/identities.juice.lab.yaml` (token never printed).

`verify-action --admin admin --as bob GET /api/Users
--expect-contains admin@juice-sh.op`:

- admin baseline: 200, proof present
- bob (low-privilege) run 1: 200, proof present
- unauthenticated: 401, no proof
- reflection control: 200, no proof
- bob run 2 (cache-busted): 200, proof present

Verdict: **CONFIRMED** (`function_level`,
`function_privileged_proof`, proof sha256
`6f907313…f55`, reproduced on second clean run,
1027 ms). Evidence pack:
`live-2026-12-17/bfla-users-evidence/`. Exit code 1 =
findings. A regular user listing every account including
the admin is exactly API5:2023 broken function-level
authorization; the fix is a server-side role check on
the function, not an ownership scope.

## CONFIRMED live write BOLA re-proved on fresh DB (Juice Shop address PUT)

Alice canary address planted (id 7, marker sha256
`1f9c7302…fe`, owner read-back verified). Bob's `PUT
/api/Addresss/7` again removed alice's canary object
from the owner (post-state 400, marker absent):
verify-write **CONFIRMED** `object_write` on two clean
runs, cleanup verified both times, 2760 ms. Evidence:
`live-2026-12-17/write-address-evidence/`.

## Defended (honest NOT_CONFIRMED) — live delete still outstanding

- Juice Shop address DELETE as bob: owner post-state
  identical, marker intact, cleanup verified.
- crAPI community post (alice, id
  `dyDYBHjQJBWhZQXnCxHsCn`, marker sha256
  `e31bc3f0…26f`) DELETE as bob: post-state identical.
- Same post, PUT update as bob: post-state identical.
  Shared readability (the feed) does not imply shared
  writability — the write checks were still worth
  running, and both were refused/no-op.
- Juice Shop feedback canary plant failed: create
  returned 500, nothing planted (captcha-shaped
  requirement suspected, not investigated further).

Live delete confirmation remains outstanding: every
delete surface tried so far (Juice address, crAPI
community post) is defended. That is a lab-coverage
fact, not a tool gap — the same verify-write flow
confirms write BOLA live and would confirm a delete
the same way if a lab surface allowed one.

## Still not proven live

- Delete BOLA confirmation (above).
- GraphQL object-level proof (neither lab exposes a
  GraphQL surface with owned objects).
- Benchmark vs real Autorize (no Burp); the offline
  similarity-baseline corpus grew to 30 cases today
  (oracle F1 0.889 vs baseline 0.444, corpus only).

Addendum: a service restart later in the session killed
the detached lab processes again (both ports refused at
05:45 UTC). The proofs above were completed and recorded
before that; labs were not restarted a second time today.
