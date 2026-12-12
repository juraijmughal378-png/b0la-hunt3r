# Lab verification — 2026-12-12 nine inventory modules

Read-only, saved recordings only (`labs/recordings/`:
crAPI alice+bob = 50 exchanges, Juice Shop alice+bob = 10).
No live traffic was sent.

| Command | crAPI | Juice Shop |
|---|---|---|
| `race-guard` | 2 quiet `raceguard_unguarded_surface` (coupon new-coupon, validate-coupon; headers not captured, so guard unjudgeable) | 0 |
| `amplify` | 0 | 0 |
| `path-norm` | 0 | 0 |
| `csrf-guard` | 13 quiet `csrf_unjudgeable` (recordings carry no headers; excluded from the roll-up so headerless recordings do not flood triage) | 0 |
| `cache-poison` | 0 | 0 |
| `hpp` | 0 | 0 |
| `grpc-guard` | 0 | 0 |
| `soap-guard` | 0 | 0 |
| `rate-limit` | 0 | 0 |

Unified roll-up: crAPI 54 → **56 signals, loud unchanged at
7** (the 2 quiet raceguard coupon-surface entries); Juice
Shop unchanged at **6 signals, 1 loud**. Synthetic
calibration snapshot unchanged: TP 7 / FP 0 / FN 0 / TN 5,
precision/recall/F1 1.000, 2 unlabelled.

Honest negative where it is one: eight of the nine modules
find nothing in the lab recordings — the recordings contain
no GraphQL batching/aliasing, no non-canonical path
spellings, no duplicated parameters, no cache headers, and
no captured headers for CSRF judgement. The coupon surface
on crAPI is exactly the race-prone shape `race-guard` exists
to inventory; whether it is guarded needs a header-captured
recording or an authorised parallel probe, and the oracle
decides.

## Extra-session modules (71–73), same recordings

`session-fix`, `inject-mark` and `method-override` run
read-only over the same saved crAPI (50 exchanges) and
Juice Shop (10 exchanges) recordings: **0 signals on both
labs for all three** — honest negatives. The recordings
carry no login/logout exchanges at all (identities were
provisioned out of band), no session-ID URL parameters,
no injection-shaped input, no error signatures in 2xx
bodies, no NoSQL operator objects and no method-override
carriers. The modules' positive shapes are pinned by unit
tests, fuzzing and the synthetic calibration set instead.

`param-type` and `sri` (74th/75th, added later in the
extra session) over the same recordings: **0 signals on
both labs for both** — the recordings are API traffic
with no bracket-syntax parameters, no multi-type
parameters, and no HTML pages loading subresources.
Fixture- and calibration-verified instead.

`login-form` (76th) over the same recordings: **0
signals on both labs** — no HTML credential forms in
the API recordings. Fixture- and calibration-verified.

`frame-guard` (77th) over the same recordings: **0
signals on both labs** — no iframes in the API
recordings. Fixture- and calibration-verified.

`referrer-leak` (78th) over the same recordings: **0
signals on both labs** — no sensitive URL parameters
with cross-origin subresources in the API recordings.
Fixture- and calibration-verified.

`cookie-prefix` (79th) over the same recordings: **0
signals on both labs** — the saved recordings carry no
__Host-/__Secure- prefixed cookies (and no flag-less
Set-Cookie rows either, so not even unjudgeable entries).
Fixture- and calibration-verified; panel round 4 added
wrong-case prefix and insecure-transport shapes.
