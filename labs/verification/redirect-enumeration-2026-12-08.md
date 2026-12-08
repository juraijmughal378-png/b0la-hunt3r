# Open-redirect + ID-enumeration inventories — live verification (2026-12-08, third extra block)

Modules: `internal/redirect` + `redirect` subcommand and
`internal/enumeration` + `enumeration` subcommand.
Recorded exchanges only — no live traffic, no replay.
Commands run against the lab recordings and the bundled
fixtures:

```
b0la-hunt3r redirect labs/recordings/crapi-alice.har.json labs/recordings/crapi-bob.har.json
b0la-hunt3r redirect labs/recordings/juice-alice.har.json labs/recordings/juice-bob.har.json
b0la-hunt3r enumeration labs/recordings/crapi-alice.har.json labs/recordings/crapi-bob.har.json
b0la-hunt3r enumeration labs/recordings/juice-alice.har.json labs/recordings/juice-bob.har.json
```

## Lab recordings — honest negatives on both modules

- Redirect: 0 redirect-shaped parameters in either lab
  recording (crAPI 50 exchanges, Juice Shop 10). Neither
  lab flow carries a next/return_to/url-style parameter in
  the recorded traffic.
- Enumeration: 0 entries in either lab recording — no
  identity touched five or more distinct numeric IDs in
  any family. The recordings are crawler traffic over own
  objects, not walks.

Both verdict sets are proven on the bundled fixtures and
package tests instead.

## Bundled fixtures

- `examples/redirect-sample-export.json` (3 exchanges):
  `/login next (query)` flags
  `redirect_external_observed` (external value to
  evil.example with a 302, plus a relative value on the
  same parameter); `/go url (query)` flags
  `redirect_external_sent` (external value, no 3xx).
- `examples/enumeration-sample-export.json` (14
  exchanges): bob walking `/api/users/{id}` 100–107 flags
  `enumeration_walk` (run 8, 7 monotonic steps); alice
  across six spread document IDs flags
  `enumeration_spread`.
