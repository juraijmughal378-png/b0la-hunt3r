# GraphQL live lab (`gql-live`, CLI 188)

Added 2026-12-19. A controlled, loopback-only GraphQL
service (`go/internal/gqllab`) plus a proof runner that
drives the real replay engine, deterministic oracle and
`stateverify` over HTTP against it.

## Why

The Phase 1 gaps were a live GraphQL proof and a live
delete confirmation. crAPI and Juice Shop defended the
delete attempts and expose no suitable GraphQL object
surface, so claiming either proof from those labs would
have been false. This lab closes the *engine* half: it
proves B0LA-HUNT3R judges GraphQL shapes correctly —
direct field, `node(id:)` Relay global-ID refetch,
nested `viewer.documents`, and a `deleteDocument`
mutation — each reproduced on a second clean run.

**Honesty limit:** results here are evidence about the
engine, not about crAPI, Juice Shop, or any third-party
product. Every output surface labels them "controlled
local lab".

## Modes

- `vulnerable` — no resolver checks ownership (the
  bolted-on-at-the-HTTP-layer failure). All three read
  paths and the delete mutation confirm, reportable,
  class `object_read` / `object_delete`.
- `defended` — every resolver checks ownership;
  cross-owner reads return HTTP 200 with `data: null`
  plus a `FORBIDDEN` error (the soft-200 shape similarity
  tools flag). All paths `NOT_CONFIRMED`, state intact,
  cleanup verified.
- `partial` — direct `document` and `viewer` fixed,
  `node(id:)` and `deleteDocument` forgotten: the
  partial-fix shape `gql-paths` warns about. The fixed
  paths are `NOT_CONFIRMED`; the forgotten ones still
  confirm. A fix on one path does not cover the rest.

## Run

```sh
b0la-hunt3r gql-live --mode vulnerable
b0la-hunt3r gql-live --mode defended
b0la-hunt3r gql-live --mode partial --json
```

Typical local runtime is single-digit milliseconds for
the whole suite (timing is machine-local; the report
carries per-path and total elapsed ms).

## Safety

- Loopback scope is hard-coded (`127.0.0.1`/`localhost`);
  a non-loopback base URL is refused before traffic.
- Canary documents are planted in memory with fresh
  markers per lab instance; raw markers never appear in
  text or JSON output (hashes only).
- The delete proof runs through `stateverify`: owner
  pre-state must contain the canary, the cross-identity
  mutation is judged by owner post-state, and cleanup
  is verified. Between the two clean runs the lab
  replants, so run two is independent.
- GraphQL snapshot reads travel over POST, so
  `stateverify` now accepts a POST snapshot leg only
  when the body is provably a single query operation —
  mutation/subscription/batch documents are refused
  before any traffic (see
  `go/internal/stateverify/graphql_read.go`).

## Fix guidance the lab demonstrates

Check ownership inside every resolver that loads an
object, scoped by the session identity — direct field,
`node` refetch, nested collections and mutations alike.
A Relay global ID is base64 over `Type:id`; it is an
identifier, never an authorisation decision.

## Drafting plans from GraphQL recordings

`draft-plan` (2026-12-19) drafts matrix checks from
recorded GraphQL traffic: a recorded query becomes a
read check (`read_method: POST` + query `read_body`),
a recorded mutation becomes a write check whose
snapshot leg is a recorded query to the same endpoint
(preferring the same object ID). A mutation is never
drafted as a read leg; subscriptions, batches,
multi-operation documents and sensitive-variable
operations draft nothing. Drafted plans still need
operator review before traffic.
