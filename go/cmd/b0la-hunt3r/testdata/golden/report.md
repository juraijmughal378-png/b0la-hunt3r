# B0LA-HUNT3R access-control triage report

> Signals are not findings. Every item below is a deterministic shape
> observed in recorded traffic that deserves verification; it becomes
> a finding only when the oracle confirms it under the second-run
> reproduction rule. Fixes are written for the confirmed case.

## Summary

- Exchanges scanned: 4
- Signals: 4 (2 loud)

| Module | Signals |
|---|---:|
| adminpath | 2 |
| bizflow | 1 |
| safetypolicy | 1 |

## Signals (loudest first)

### `/api/admin/invites` — privileged_route_open **[loud]**

- Module: `adminpath`
- Observed: /api/admin/invites carries a privileged segment (admin) and served 1 success(es) to bob with no refusal ever observed — no evidence of a role check; recordings do not carry caller roles, so a low-privilege probe must confirm
- Fix if confirmed: deny by default at the router: privileged routes require an explicit role check in middleware before the handler, and a route with no policy fails CI

### `/api/admin/users` — privileged_route_open **[loud]**

- Module: `adminpath`
- Observed: /api/admin/users carries a privileged segment (admin) and served 1 success(es) to alice with no refusal ever observed — no evidence of a role check; recordings do not carry caller roles, so a low-privilege probe must confirm
- Fix if confirmed: deny by default at the router: privileged routes require an explicit role check in middleware before the handler, and a route with no policy fails CI

### `POST registration /api/admin/invites @127.0.0.1:3000` — bizflow_sensitive_flow

- Module: `bizflow`
- Observed: POST 127.0.0.1:3000/api/admin/invites is a registration flow (1 hit(s), identities bob, statuses 201) — inventoried quiet: a sensitive business flow the audit should cover with misuse cases (edited prices, concurrent redemption, direct step calls)
- Fix if confirmed: cover every sensitive business flow with misuse cases (edited prices, concurrent redemption, direct step calls) and per-account limits

### `POST /api/admin/invites` — unsafe_write_no_idempotency

- Module: `safetypolicy`
- Observed: POST /api/admin/invites succeeded with no idempotency key observed — a replay would look like a second real operation; require idempotency keys or exclude writes from replay
- Fix if confirmed: bind credentials to one origin (never forward Authorization/Cookie headers to a second host) and keep secrets out of URLs; exclude destructive and non-idempotent writes from replay and prove access control with canary objects instead

## Guardrails

- Authorised targets and owned test accounts only.
- Recorded traffic only; this report sent no requests.
- Secret values are never printed; credentials are compared by hash.
- Destructive and non-idempotent writes are excluded from any replay set.
