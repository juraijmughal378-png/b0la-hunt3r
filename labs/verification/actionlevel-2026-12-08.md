# Action-level BOLA inventory — live verification (2026-12-08)

Module: `internal/actionlevel` + `actionlevel` subcommand
(daily build, resumed after the user's go-ahead). Recorded
exchanges only — no live traffic, no replay. Commands run
against the lab recordings and the bundled fixture:

```
b0la-hunt3r actionlevel labs/recordings/crapi-alice.har.json labs/recordings/crapi-bob.har.json
b0la-hunt3r actionlevel labs/recordings/juice-alice.har.json labs/recordings/juice-bob.har.json
b0la-hunt3r actionlevel examples/actionlevel-sample-export.json
```

## Lab recordings — no cross-identity write exists (honest negative)

- crAPI (50 exchanges): 2 object families.
  `/workshop/api/shop/orders/{id}` is
  `write_own_identity_only` — alice and bob each PUT their
  own order (2 attempts, 2 successes), never the same
  object, so the write path is untested cross-identity.
  `/identity/api/v2/vehicle/{id}` is `write_unexercised` —
  2 reads, no state-changing verb ever recorded.
- Juice Shop (10 exchanges): 2 families, both
  `write_unexercised` — `/api/Addresss/{id}` and
  `/rest/basket/{id}`, 2 reads each, no writes recorded.

This is a property of the recordings, not a gap in the
module: the lab crawls recorded each identity acting on its
own objects, so no cross-identity write exists to flag. The
loud verdict is proven on the bundled fixture below and on
the 17 package tests, which cover all five verdicts, verb
priority order, sub-action POSTs, nested paths, UUID and
ObjectId IDs, and the re-read-after-write check.

## Bundled fixture — three verdicts exercised

Export `examples/actionlevel-sample-export.json`
(6 exchanges): `/api/documents/{id}` flags
`write_cross_identity_succeeded` (bob's PUT on the document
alice read returned 200, and alice re-read it afterwards),
`/api/orders/{id}` flags `write_cross_identity_refused`
(bob's DELETE on alice's order returned 403), and
`/api/invoices/{id}` flags `write_unexercised` (read only).
