# WebSocket + recovery verification — 2026-12-10 (extra session 2)

Commands (new CLI subcommands 35 `websocket`, 36 `recovery`),
run offline over the saved lab recordings:

| Lab | Exchanges | WebSocket endpoints | Recovery endpoints |
|---|---:|---:|---:|
| crAPI (alice+bob) | 50 | 0 | 0 |
| Juice Shop (alice+bob) | 10 | 0 | 0 |

Honest negative: neither REST lab recording contains a socket
upgrade or an account-recovery flow, so both modules are
fixture-verified only (`examples/websocket-sample-export.json`,
`examples/recovery-sample-export.json`) until a lab target with
those surfaces is recorded. Signals roll-up therefore unchanged
on lab traffic. Recordings carry no headers: upgrade
auth/Origin and cache/CORS header verdicts are not observable
and are never claimed — the same constraint that pivoted the
planned cache module to recovery (see research note).

## Upload / login-throttle / SSRF (same session)

| Lab | Upload | Login-throttle | SSRF |
|---|---:|---:|---:|
| crAPI (50) | 0 | 0 | **2 internal_host_referenced** (`mechanic_api`, `image_url`, served 200 to alice+bob) |
| Juice Shop (10) | 0 | 0 | 0 |

The crAPI SSRF signals are the known lab shape (mechanic API
URL supplied by the client); values are not recorded in the
output. Signal only — live confirmation is Week 3+ work.

Debugpath / XXE / CORS-preflight: 0 endpoints on both labs
(crAPI 50, Juice Shop 10 exchanges). Fixture-verified only.
Sensitive-file / cache-deception / OAuth: 0 endpoints on
both labs. Fixture-verified only.
