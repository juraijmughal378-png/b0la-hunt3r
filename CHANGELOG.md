# Changelog

## 2026-12-03 — CLI wiring

The built modules are wired into the `b0la-hunt3r` command:

- `validate-config <file>` — identities check; prints labels and
  auth-material names only, never values; exit 2 on a bad file.
- `analyze <export.json> [...]` — the one-command flow: ownership
  map + access matrix + verdicts over Recorder exports, with every
  `policy_violation` / `inconclusive` verdict printed in full.
- `coverage --spec <spec> <export.json> [...]` — spec operation
  inventory vs the recordings, per identity, with uncovered count.
- The bare-target scope check and no-arg banner are unchanged
  (stale "skeleton / engine not wired" text removed).
- `examples/` ships a sanitised sample export (synthetic shop,
  9 exchanges: 7 as_expected, 1 inconclusive, 1 policy_violation),
  a sample spec and a placeholder identities config, so the flow
  runs on a fresh clone.
- The mass-assignment prober stays library-only: it consumes a
  recorded update exchange, whose body no CLI flag can supply
  honestly (see DESIGN.md, "CLI").
- Tests: 103 passing (12 new CLI tests).

## 2026-12-03 — off-plan extras (extra-research session)

Four modules/changes built outside the week-by-week plan, from the
extra-research session of 2026-12-03
(`~/workspace/research_notes/bola-extra-research-20261203/report.md`).
All follow the project rules: deterministic verdicts only, scope
checked before any traffic, lab targets and provisioned accounts only.

### `massassign.py` — property-level authorisation prober
- Tests the OWASP API3:2023 (BOPLA) write side: injects privileged
  properties (`role`, `is_admin`, `balance`, …) into a legitimate
  update of the identity's *own* object, then re-reads the object;
  verdicts are `stored` / `not_stored` / `rejected` / `inconclusive`.
- Live results, stated plainly: no `stored` verdict anywhere. crAPI's
  community-post route answers PUT with 405 (all probes `rejected`);
  Juice Shop's `PUT /api/Users/:id` is `denyAll` by design in the
  app's own source; against a genuine self-update surface
  (`PUT /api/Addresss/:id`) all 17 default probes and an owner-
  reassignment (`UserId`) probe came back `not_stored`.

### `sessionvalues.py` — session-value extraction & substitution
- Burp Auth Analyzer's core technique, which Autorize lacks:
  session-bound values (CSRF tokens, nonces, one-time form tokens)
  are harvested from an identity's own responses and substituted
  into its replayed requests, so replays stop failing for
  stale-token reasons. Pure and deterministic; one store serves one
  identity — values are never substituted across identities.
- Built ahead of its consumer: the Week 3 replay engine will refresh
  each recorded exchange through the replaying identity's store.

### `coverage.py` — OpenAPI-spec-driven coverage
- Diffs the app's own operation inventory against recorded traffic,
  so endpoint coverage is measured instead of assumed. crAPI exposes
  no spec endpoint, so the lab uses the canonical upstream spec
  (`labs/specs/crapi-openapi-spec.json`).
- `labs/record_coverage.py` expanded the crAPI recordings with it:
  of 44 spec operations, 24 are covered, all 24 by both identities;
  operations that cannot be exercised are listed with their reason.

### `ownership.py` — endpoint-aware conflict semantics
- `conflicts()` now reports only *true* conflicts: the same
  (endpoint family, ID) claimed by two identities. Cross-collection
  ID reuse — the same bare ID under different identities in
  different families — is stored per family, resolves via
  `owner_of_at`, and is reported separately by the new
  `ambiguous_ids()`. The bare-ID API (`owner_of`, `observe`,
  `register`, `objects_owned_by`, `all_objects`) is unchanged.
- Measured on the saved lab recordings (`labs/rebuild_map.py`,
  write-up in `docs/lab-ownership-findings.md`): crAPI's 22 recorded
  "conflicts" become 19 true conflicts + 6 ambiguous bare IDs;
  Juice Shop's 1 becomes 0 true conflicts + 1 ambiguous ID. The 19
  remaining crAPI conflicts are mostly shared public posts and
  nested `*_id` fields inside list responses — documented, not
  hidden.
- Tests: 66 → 70 (4 new ownership tests; 1 existing test updated to
  assert the new conflict semantics).

### `accessmatrix.py` — expected-access matrix with policy verdicts
- Research candidate #5 (the AuthMatrix axis): the expected-access
  matrix AuthMatrix makes the tester write by hand is instead
  *derived* from the OwnershipMap — owner → allowed, non-owner →
  denied, shared/public → allowed for all — with declarative
  `PolicyOverride`s (exact-object or identity-wide "*") for the
  expectations ownership cannot express. Verdicts are
  deterministic and content-based: `policy_violation` requires
  the object's content to actually be in the non-owner's response
  (canary marker, or the ID identified in the body in its family
  context) — a bare 2xx is `inconclusive`, never a violation.
- Validated offline on the saved recordings
  (`labs/validate_access_matrix.py`): crAPI — 158 expectations
  (79 owner / 62 non-owner / 17 shared), 99 verdicts over the 50
  saved exchanges: 93 `as_expected`, 2 `inconclusive`, 4
  `policy_violation`; Juice Shop — 20 expectations, all 10 saved
  exchanges `as_expected`. Each of the 4 crAPI flags was traced
  in the recordings and is a documented map artefact (the
  `video_id` 0 sentinel, public posts/recent identifiers whose
  shared-marking did not fire, the public product catalogue
  under bare ID 4) — no genuine private-object leak is present
  in the saved set. Full account in DESIGN.md.
- Tests: 78 → 91 (13 new access-matrix tests).
