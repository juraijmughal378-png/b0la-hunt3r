# Live-lab check — 2026-12-20

Juice Shop restored natively (documented launcher,
loopback 127.0.0.1:3000, HTTP 200) and crAPI restored
via `labs/native/start-crapi.sh` (postgres/mongo/
mailhog/identity/community/workshop/nginx all up,
smoke test all OK). Alice/bob re-provisioned on both
(register/signup 201/200, login 200; Juice seeded
admin preserved). No credentials printed.

## Write BOLA CONFIRMED again (Juice Shop address PUT)

- Alice canary address planted (id 7, marker sha256
  `306b7424…276c`, owner read-back verified).
- First verify-write attempt used a streetAddress-only
  restore body: run 1 CONFIRMED `object_write` (owner
  post-state 400, marker absent) but cleanup FAILED
  hash-identical check (marker back, object altered),
  so it correctly stopped as CANDIDATE only (exit 3),
  no evidence pack. Manual full-field restore by the
  owner verified marker present.
- Re-run with the full original address body as the
  restore: **CONFIRMED `object_write` on two clean
  runs**, cleanup verified hash-identical both runs,
  settle polling on (`--post-reads 3 --settle-ms 250`),
  3782 ms, exit 1. Evidence:
  `live-2026-12-20/write-address-evidence/`.
- Doc fix from this: demo-script/tutorial restore
  bodies now carry the full original fields, and
  `docs/write-verification.md` states why a partial
  restore blocks the second clean run.

## BFLA CONFIRMED again

verify-action admin baseline 200 proof present, bob
200 proof present twice, unauthenticated 401,
reflection clean: CONFIRMED `function_level`
(`function_privileged_proof`, proof sha256
`6f907313…0f55`, same as 17/18 Dec), 1021 ms, exit 1.

## Defended (honest NOT_CONFIRMED) — live delete still outstanding

- Bob `DELETE /api/Addresss/7` via verify-write with
  settle polling: **NOT_CONFIRMED**, owner post-state
  identical (canonical hash `7b839521986a`), marker
  intact, cleanup verified, 1267 ms, exit 0.
- Print fix from this: verify-write no longer prints
  a finding class beside NOT_CONFIRMED (it printed
  `NOT_CONFIRMED (object_delete)`; now `(-)`, same
  rule gql-live already had).

## Read BOLA CONFIRMED again (crAPI vehicle location)

Seed/record (`labs/seed_and_record.py`): vehicles
claimed for alice/bob, ownership verification PASS.
Replay of alice's 4 recorded requests as bob, with
bob's own recording as baseline export:

- dashboard: NOT_CONFIRMED (enforced, second run)
- vehicle list: INCONCLUSIVE (latitude also in bob
  baseline — shared-baseline downgrade working)
- `GET /identity/api/v2/vehicle/{uuid}/location`:
  **CONFIRMED** private-value (field `email`),
  reproduced second clean run — the 2026-12-16 read
  BOLA, re-proved on the fresh stack
- community post: mechanically CONFIRMED (author
  email), analyst-downgraded again as shared forum
  content by design — not a reportable BOLA

Bug found live, fixed same day: with 2 reportable
findings, replay wrote both evidence packs into the
same `--out-dir` and the second silently overwrote
the first. Packs now land in per-finding
`finding-<n>-<slug>/` subdirectories; re-run verified
both packs survive (`crapi-evidence/finding-1-…`,
`finding-2-…`), exit 1.

Live delete confirmation remains outstanding: every
third-party-lab delete surface tried 16–20 Dec is
defended. GraphQL judging (incl. nodes/alias/batch/
fragment/literal/update paths added today) is proven
only in the self-built controlled lab — no third-party
GraphQL surface exists in crAPI/Juice Shop. Real
Autorize benchmark still not run (no Burp); scoring
CLI wiring landed today, preparation only.
