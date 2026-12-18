# Live-lab check — 2026-12-18

Juice Shop restored natively (documented launcher,
loopback 127.0.0.1:3000, HTTP 200 after ~25 s). crAPI
stack was not restored today (ports refused at start;
today's gap work was delete-judging hardening, GraphQL
multi-path planning and benchmark preparation).

Identities: stored Juice JWTs were stale (address
create 500, the documented foreign-key shape after a
DB reseed). `labs/reprovision.py --juice-only` (new
flag today; extra identity blocks such as the seeded
admin are now preserved instead of overwritten)
re-registered alice/bob (201) and refreshed tokens
(login 200). No credentials printed.

## Defended (honest NOT_CONFIRMED) — live delete still outstanding

- Alice canary address planted (id 7, marker sha256
  `1d8d7f26…33f1`, owner read-back verified).
- Bob `DELETE /api/Addresss/7` via verify-write:
  **NOT_CONFIRMED** `object_delete`, owner post-state
  identical, marker intact, cleanup verified, 755 ms.
- Same delete with the new settle polling
  (`--post-reads 3 --settle-ms 250`): **NOT_CONFIRMED**
  again, cleanup verified, 1266 ms.
- Card canary plant failed both shapes tried
  (`POST /api/Cards` 400, nothing planted) — a
  validation-shape problem, not investigated further
  today; no card delete was attempted.

Live delete confirmation remains outstanding: every
delete surface tried across 16–18 Dec (Juice address
×3 days, crAPI community post) is defended. That is a
lab-coverage fact, not a tool gap — today's hardening
makes the judge refuse the ambiguous shapes
(401/429/3xx/empty/GraphQL-errors post-states,
write-refused attribution, already-soft-deleted
baselines) that would otherwise manufacture a delete
finding, and recognises the GraphQL data-null delete
shape when a lab surface allows one.

## Still not proven live

- Delete BOLA confirmation (above).
- GraphQL object-level proof (neither lab exposes a
  GraphQL surface with owned objects; `gql-paths`
  planning shipped today, CLI 186).
- Benchmark vs real Autorize (no Burp;
  `bench-manifest` seal/score preparation shipped
  today, CLI 187, protocol frozen into
  `docs/autorize-benchmark-protocol.md`).

Addendum (same session): authz-matrix over the same
canary address — read row NOT_CONFIRMED (bob refused
400, enforced on second run), delete row
NOT_CONFIRMED with settle polling (post_reads=3),
cleanup verified both rows, 0 reportable / 0
candidates / 0 inconclusive. crAPI restore was
attempted via apt (nginx/postgresql-16) but the
package mirrors did not answer within ~7 minutes;
apt was stopped and crAPI was not restored today —
stated plainly, not retried in a loop.

Addendum 2: BFLA re-confirmed live today —
verify-action admin baseline 200 proof present, bob
200 proof present twice, unauthenticated 401,
reflection clean: CONFIRMED function_level
(function_privileged_proof, proof sha256
6f907313…f55, same as 2026-12-17), 1062 ms. The
preserved seeded-admin identity still authenticates
after the alice/bob re-provision.

Addendum 3: write BOLA re-confirmed live today —
bob PUT /api/Addresss/7 CONFIRMED object_write on
two clean runs (owner post-state 400, marker absent),
strict cleanup verified identical to pre-state both
runs (new hash-equality cleanup), settle polling on,
3255 ms. Delete remains the only defended write
surface on this lab.

Addendum 4: Juice Shop died and was restarted late
morning; the DB reseeded, so alice/bob were
re-provisioned (--juice-only, admin preserved) and a
fresh address canary planted (id 7, marker sha256
2ecee289…c88). Bob DELETE recheck with settle polling:
NOT_CONFIRMED again, owner post-state identical,
cleanup verified, 1266 ms. Delete remains defended.

Final verification: full Go suite -p 1 PASS (201
packages, 5,726 test functions, 4m01s), go vet clean,
gofmt clean, race clean on touched packages, extended
fuzz PASS (gqlpaths/benchmanifest/oracle/planlint/
graphql), Python reference 158 passed. Two earlier
parallel-load timing flakes (contenttypeguard,
signals Collect) passed isolated and are reported in
CHANGELOG/benchmarks, not hidden. Live state at close:
write BOLA CONFIRMED, BFLA CONFIRMED, DELETE defended
NOT_CONFIRMED; GraphQL live proof and real Autorize
benchmark still outstanding. Local only, not pushed;
contributions 0 until user says "push kar do".
Note: Juice Shop process died again late session
(service restart); live rechecks after that point
were not possible and are not claimed. Earlier live
results above stand as observed.
