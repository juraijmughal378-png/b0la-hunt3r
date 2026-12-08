# API-version drift inventory — live verification (2026-12-08, extra session)

Module: `internal/versiondrift` + `versiondrift` subcommand
(extra session ordered by the user). Recorded exchanges
only — no live traffic, no replay. Commands run against
the lab recordings and the bundled fixture:

```
b0la-hunt3r versiondrift labs/recordings/crapi-alice.har.json labs/recordings/crapi-bob.har.json
b0la-hunt3r versiondrift labs/recordings/juice-alice.har.json labs/recordings/juice-bob.har.json
b0la-hunt3r versiondrift examples/versiondrift-sample-export.json
```

## Lab recordings — 0 multi-variant families (honest negative)

- crAPI (50 exchanges): every family was observed under a
  single version variant. The crAPI spec declares several
  auth variants (`v2.7`, `v3`, `v4.0` login/OTP routes —
  visible in the shadow inventory's zombie list), but the
  recordings never exercised more than one variant of any
  family, so there is no drift to flag from traffic.
- Juice Shop (10 exchanges): no version segments at all;
  every family is unversioned-only.

This is a property of the recordings, not a gap in the
module: version drift can only be flagged where traffic
shows two variants of one family. The asymmetry verdict is
proven on the bundled fixture below and on the 11 package
tests, which cover version-stripping, old-version-open,
uniform cases, dotted versions, legacy/beta variants and
severity ordering.

## Bundled fixture — asymmetry and uniform exercised

Export `examples/versiondrift-sample-export.json`
(4 exchanges): `/api/images/{id}` flags
`version_asymmetry` (v2 returned 401, the unversioned
variant served 200 — the version-stripping shape), and
`/api/users/{id}` flags `version_uniform` (v1 and v2 both
served, no refusal anywhere).
