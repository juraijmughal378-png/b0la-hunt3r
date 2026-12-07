# Second-path inventory — live verification (2026-12-07 evening)

Module: `internal/secondpath` + `secondpath` subcommand (third
extra session). Recorded exchanges only — no live traffic, no
replay. Commands run against the saved lab recordings
(`labs/recordings/`, which are Recorder exports despite the
`.har.json` names) and the bundled sample export:

```
b0la-hunt3r secondpath labs/recordings/crapi-alice.har.json labs/recordings/crapi-bob.har.json
b0la-hunt3r secondpath labs/recordings/juice-alice.har.json labs/recordings/juice-bob.har.json
b0la-hunt3r secondpath examples/sample-export.json
```

## crAPI — 50 exchanges, 11 families, all `second_path_unchecked`

Every second path is kind `other`, and no second path on
either lab ever returned a 401/403/404 — the recordings hold
own-object traffic that succeeded, so "unchecked" here means
"no evidence either way", not "vulnerable". The families:

- Order 6 and order 7 (alice's and bob's orders): primary the
  orders list, second paths POST /orders, PUT /orders/{id},
  POST /orders/return_order. The order is created, updated and
  returned through three write routes plus the list.
- Product 3 appears twice — once as a product (list + create)
  and once as a foreign key inside order payloads
  (`product_id` in the order request, `id` in the order
  responses). Product 4 appears only as a foreign key inside
  order payloads (plus a single create sighting that forms no
  family on its own). The module tracks references, not just
  resources, so a product referenced by order routes is a
  family of its own under the orders collection. That is by
  design, and the note says so.
- Vehicle UUIDs (one per identity): primary the vehicle
  location route, second paths the vehicles list and the
  community posts routes — the post payloads embed the
  author's vehicle UUID, so the community service is a second
  path to a vehicle object.
- Community post IDs (one per identity): primary the recent
  posts list, second path POST /posts (create).

What is NOT in the crAPI families, and why it matters: the
first version of the attribution rule merged the dashboard,
the vehicles list and the contact-mechanic reply into the
order families, because all three carry a bare `"id": 6`
that is NOT order 6. The strict rule (long ID, field-name
hint, route collection match, or the route naming the
collection) removed those merges — verified by the
`TestShortNumericNotMergedAcrossCollections` test, which
reproduces the exact case. No bulk, export, search, webhook
or admin route appears in the recorded crAPI traffic, so no
second path of those kinds was observed — the labs' recorded
traffic is plain CRUD.

## Juice Shop — 10 exchanges, 2 families, all `second_path_unchecked`

- Address 7 (alice) and address 8 (bob): primary the address
  detail route, second path the addresses list. The list is
  the second path to the same object.
- The first attribution rule also merged the Cards list into
  address 8's family (a card id 8 is not address 8); the
  strict rule removed it.

## Bundled sample export — 9 exchanges, 0 families

Every object in `examples/sample-export.json` is reached
through a single route, so the inventory is empty — the CLI
reports "every object observed was reached through a single
route". This is also covered by `TestSecondpathCommandOnSampleExport`.

## Crafted smoke export — 4 exchanges, 1 family

The CLI test `TestSecondpathCommandFlagsMultiRouteFamily`
runs a crafted export end to end: document 123 on the detail
route, a nested comments route, a bulk batch call (max batch
2), and an export route — flagged as one
`second_path_unchecked` family with all three kinds
classified. The bulk call is verified not to be a mixed
array: `TestMixedArrayIsNotBulk` (an array mixing objects
with and without an `id` field is a data payload, not a bulk
call).

## Honesty boundary

A flag is a signal, not a finding. The module proves an
object is reachable through more than one route and whether
the recordings show any check on the alternate route. It
cannot prove the alternate route enforces the same ownership
rule as the primary one — that needs cross-identity probes
(Week 3 traffic, stopped by the user) and the Week 4 oracle.
The spec-side half (whether the alternate operation even
declares the same auth as the primary) is Phase 2 intake.
GraphQL resolvers are a named second path the module does not
cover: neither lab exposes GraphQL in the recordings.
