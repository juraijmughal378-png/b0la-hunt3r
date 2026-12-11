# pageable + piileak + search-filter — lab verification (2026-12-11 extra session)

Run over the saved recordings (`labs/recordings/crapi-*.har.json`,
50 exchanges; `juice-*.har.json`, 10 exchanges) with the Go
binary built from this tree. Signals, not findings. All three
modules joined the `signals` roll-up in this session.

## Result

- crAPI `pageable`: 1 signal — `pageable_list_served_unpaged`
  on `GET /community/api/v2/community/posts/recent`, an
  18-item list served with no pagination parameter, seen by
  both identities. No large page (>= 1000), no deep offset
  and no 100 KB+ unpaged body in the recordings.
- Juice Shop `pageable`: 0 signals — honest negative.
- crAPI `pii-leak`: 19 signals, all quiet — email fields on
  11 endpoints (community posts, dashboard, vehicle
  location, management users list, mechanic, shop orders)
  and phone-shaped values on 5 of them (dashboard,
  management users list, shop orders). No secret field
  (password hash, API key, card number, SSN) and no
  Luhn-valid card shape in either recording. The loudest
  shape is the management list: `GET
  /workshop/api/management/users/all` returns every
  user's email and phone-shaped number to both identities
  — inventory only, and the same endpoint already carries
  the `privileged_route_open` signal, so the two signals
  corroborate rather than duplicate: one is about who may
  call it, the other about what it returns.
- Juice Shop `pii-leak`: 3 signals, all quiet — a
  `streetAddress` field on `/api/Addresss` and
  `/api/Addresss/{id}`, and an `email` field on
  `/rest/user/whoami`.
- crAPI `search-filter`: 0 signals — honest negative.
  Neither recording carries a search-shaped endpoint
  (no `search`/`q`/`filter`/`sort` shape in path or query).
- Juice Shop `search-filter`: 0 signals — honest negative.
- Unified roll-up on crAPI: 54 signals / 7 loud (was 34/7
  before this session; the 20 new ones are all quiet —
  1 pageable, 19 piileak). Loud count unchanged: no new
  loud signal from these three modules on the labs.
- Unified roll-up on Juice Shop: 6 signals / 1 loud
  (1 loud fieldvis + 3 quiet piileak + 2 quiet
  secondpath). No pageable or search-filter signal there.
