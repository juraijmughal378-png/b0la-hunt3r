# Privileged-route (BFLA) inventory — live verification (2026-12-08, second extra block)

Module: `internal/adminpath` + `adminpath` subcommand.
Recorded exchanges only — no live traffic, no replay.
Commands run against the lab recordings and the bundled
fixture:

```
b0la-hunt3r adminpath labs/recordings/crapi-alice.har.json labs/recordings/crapi-bob.har.json
b0la-hunt3r adminpath labs/recordings/juice-alice.har.json labs/recordings/juice-bob.har.json
b0la-hunt3r adminpath examples/adminpath-sample-export.json
```

## crAPI — one privileged route, open to both identities

50 exchanges scanned, 1 privileged route:
`/workshop/api/management/users/all` flags
`privileged_route_open` — GET served 200 to both alice and
bob, no refusal ever observed. A management user-listing
route answering both recorded identities with no evidence
of a role check is exactly the BFLA shape. It stays a
signal: recordings do not carry caller roles, and whether
alice/bob are low-privilege accounts is a Week 3 probe
question, not something this inventory can settle.

## Juice Shop — no privileged routes recorded

10 exchanges, 0 privileged routes: no recorded template
carries an admin-ish segment.

## Bundled fixture — open and refused exercised

Export `examples/adminpath-sample-export.json`
(4 exchanges): `/api/admin/users` and `/api/admin/invites`
flag `privileged_route_open` (the invites POST is a write
success), `/api/internal/cache/{id}` flags
`privileged_route_refused` (403).
