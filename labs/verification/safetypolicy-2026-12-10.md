# Safety-policy lab verification — 2026-12-10

Offline audit (`safety-policy` subcommand, 33rd) over the
existing lab recordings. No live traffic, no replay.

## crAPI (alice + bob recordings, 50 exchanges)

- 13 safety signals, all `unsafe_write_no_idempotency`:
  recorded POST writes (community posts/comments, coupon
  create/validate, forget-password, add_vehicle,
  resend_email, and similar) succeeded with no idempotency
  key observed.
- No `secret_in_url`, no `credential_cross_host`, no
  `redirect_leaves_scope`, no `scope_escape`, no
  `destructive_write_recorded` in these recordings.
- Unified `signals` roll-up on the same recordings now
  reports 27 signals, 3 loud (the 13 safety-policy entries
  join as non-loud).

## Juice Shop (alice + bob recordings, 10 exchanges)

- 0 safety signals. The recorded exchanges are reads; no
  hazard was visible.
- Unified `signals` unchanged: 3 signals, 1 loud.

## Honest limits

- The Exchange model records no headers, so Authorization
  or Cookie forwarding across hosts is not observable and
  a clean result does not prove it absent.
- `unsafe_write_no_idempotency` on lab POSTs is expected:
  neither lab sends idempotency keys. The verdict exists
  so a future replay set excludes such writes by default,
  not as a claim that the labs are misconfigured.
