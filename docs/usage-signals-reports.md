# Usage guide — signals, reports, safety-policy, proof-contract

All commands below run **offline** over Recorder exports. They send
no requests. Every output is a *signal*, not a finding: a finding
exists only when the oracle confirms it under the second-run
reproduction rule (see `DESIGN.md`). Examples were verified against
the shipped fixtures on 2026-12-10.

Build once:

```sh
cd go && go build -o b0la-hunt3r ./cmd/b0la-hunt3r
```

## Unified signal roll-up

```sh
./b0la-hunt3r signals ../examples/safetypolicy-sample-export.json
# Unified signal roll-up
#   exchanges scanned: 6
#   9 signal(s), 5 loud
```

Options (combinable, any order):

| Flag | Effect |
|---|---|
| `--spec <spec.json>` | add spec-side shadow + bulk inventories |
| `--json` | machine-readable signals (calibrate schema) |
| `--sarif <report.sarif>` | SARIF 2.1.0 log for Code Scanning / CI |
| `--md <report.md>` | client-readable Markdown triage report |
| `--html <report.html>` | self-contained HTML triage report (inline CSS, no scripts, no external resources; all signal text escaped) |
| `--calibration <label=truth.json:signals.json>` | add a labelled calibration scorecard to the HTML report (repeatable) |

Multiple exports are merged: `signals alice.json bob.json`.
Exit code is 0 whether or not signals are found; 2 on usage or
read errors.

## Client reports

```sh
./b0la-hunt3r signals --md report.md --html report.html \
  --calibration crAPI=../labs/calibration/crapi-truth.json:../labs/calibration/crapi-signals.json \
  --sarif report.sarif alice.json bob.json
```

Both reports state on their face that signals are not findings,
list loud signals first with the fix to apply *if confirmed*, and
never print secret values (credentials are compared by hash).

## Safety-policy audit

Audits recordings for replay hazards before any verification
probe is planned: same credential across hosts (by hash), secrets
in URLs, redirects leaving scope, scope escapes, and destructive
or non-idempotent writes that must be excluded from a replay set.

```sh
./b0la-hunt3r safety-policy ../examples/safetypolicy-sample-export.json
# Safety-policy audit (offline, recorded traffic only)
#   exchanges scanned: 6
#   safety signals: 8
```

Limit: header values are never recorded (opt-in capture
stores auth-header presence only), so header credential
forwarding is not observable and is never claimed.

## Proof contract

Validates an evidence pack against the versioned offline contract
(identity/canary binding, exchange hashes, oracle verdict,
second-run reproduction, safety + redaction attestation).
Contract only — nothing is replayed and no finding is confirmed.

```sh
./b0la-hunt3r proof-contract ../examples/proof-contract-example.json
# Proof contract validation (offline, no replay)
#   schema_version: 1
#   oracle verdict: confirmed
#   valid: pack meets the evidence-pack contract
```

Exit codes: 0 valid, 1 contract broken (problems listed),
2 usage/read/parse error.

## Benchmark harness

Times the unified signal roll-up offline over recordings.
File loading is not timed; counts are deterministic and
timing is local to the machine and run — it reports a
measurement, not a speed claim.

```sh
./b0la-hunt3r bench --iterations 20 ../examples/sample-export.json
# Signals roll-up benchmark (offline, recorded traffic only)
#   iterations: 20
#   exchanges per iteration: 9
#   signals per iteration: 1 (1 loud)
#   total: <local> ms
#   per iteration: <local> ms
#   per exchange: <local> ms
```

`--iterations` defaults to 10 and is capped at 10000;
`--spec <spec.json>` adds the spec-side inventories, as in
`signals`. Exit code is 0 on success, 2 on usage or read
errors.

## API4, webhook-trust and presigned-URL inventories

Three offline inventories joined the roll-up on
2026-12-10 (50th-52nd in the historical ordinal chain;
`signals` was never numbered, 53 named subcommands in
total). All emit signals, not
findings, and keep values out of their output.

```sh
./b0la-hunt3r api-cost ../examples/apicost-sample-export.json
# API4 resource-consumption inventory
#   costly shapes: 2 (large_page_served, unpaginated_list_served)
./b0la-hunt3r webhook ../examples/webhook-sample-export.json
# Webhook-trust inventory
#   webhook shapes: 3 (metadata callback, cross-identity, unsigned-looking)
./b0la-hunt3r signed-url ../examples/signedurl-sample-export.json
# Presigned-URL lifetime inventory
#   presigned URLs: 1 (signed_url_long_lived)
```

Limits, stated plainly: `api-cost` thresholds are fixed
constants (page ≥ 1000, list ≥ 100, GraphQL depth ≥ 10 /
aliases ≥ 20, response ≥ 1 MB, repeats ≥ 5 × ≥ 100 KB)
and cost itself is never measured; `webhook` cannot see
signature headers (recordings carry none), so
"unsigned-looking" never claims a signature was absent;
`signed-url` proves lifetime only from the recording
(duration expiry or paired timestamps) and reports
epoch-only expiry as unjudgeable rather than guessing
against the wall clock.

## Header capture and header-policy

Header capture is opt-in: `record --headers` and
`import-har --headers` store header names + presence for
every header, values only for an allowlist of policy
headers (cache-control, CORS, content-type, hardening
directives, …). Authorization/Cookie and any unclassified
header are presence-only; Set-Cookie stores attribute flags
only (Secure/HttpOnly/SameSite category/Path presence plus
a `session_like` boolean computed from the cookie name at
capture — name and value discarded). Secret values are
never stored (see `security.md`). Default recordings carry
no header records and parse exactly as before.

```sh
./b0la-hunt3r header-policy ../examples/headerpolicy-sample-export.json
# Header-policy inventory (recorded header policy only)
#   exchanges scanned: 4
#   cache judged: 3, CORS judged: 1, hardening judged: 3, cookie judged: 1, frame CSP-only (unjudgeable): 0, unjudgeable (no header capture): 1
#   header-policy signals: 5 (private_response_public_cache,
#     cors_wildcard_with_credentials, session_cookie_missing_secure,
#     session_cookie_missing_httponly, hsts_missing)
```

Cache/CORS verdicts are judged only from recorded values.
Hardening absence (HSTS on https, X-Content-Type-Options,
frame protection, Referrer-Policy, Permissions-Policy) and
session-cookie flags are judged only when response-header
capture was on; uncaptured exchanges are counted
unjudgeable, never claimed as violations or as clean. A
recorded Content-Security-Policy suppresses the frame
verdict (frame-ancestors cannot be verified from
presence-only capture) and counts as frame CSP-only. The
module is separate from `safety-policy` on purpose —
target header posture is not replay safety; safety-policy
separately flags `credential_header_cross_host` when
Authorization/Cookie presence for one identity appears on
a different host than first seen. Full walkthrough:
`tutorial.md`.

## API-key leakage and deserialization split

Wave 7 (2026-12-10) added `api-key-leak` (55th named
subcommand) and split unsafe deserialization out of
`xxe` into `deserial` (56th): the combined module
conflated XML external-reference resolution with
native object reconstruction — different parsers,
different fixes — so each now has its own verdict
family, signals module name and remediation. Marker
detection is unchanged; `xxe` keeps
`external_entity_served`, `deserial` owns
`deserialization_marker_served` (Java/PHP/.NET
BinaryFormatter/YAML `!!python/object`/pickle shapes).

```sh
./b0la-hunt3r api-key-leak ../examples/apikeyleak-sample-export.json
# API-key leakage inventory
#   key shapes: 6 (cross_identity_key_served,
#     public_endpoint_key_exposure, key_in_error_response,
#     key_in_url_served, own_key_echo, key_in_request_body)
./b0la-hunt3r deserial ../examples/deserial-sample-export.json
# Deserialization marker inventory
#   marker endpoints: 2 (deserialization_marker_served,
#     marker_refused)
```

`api-key-leak` judges value shape (provider prefix
formats — AWS/GitHub/GitLab/Slack/Stripe-live/Google/
OpenAI-style/PEM — plus labelled secret fields), not
parameter name alone, and resolves ownership by value
hash across the recording: a value one identity sent
and another was served is `cross_identity_key_served`;
the same value echoed back to its sender is the quiet
`own_key_echo`. Values are never printed — pattern
kind and location only. Shape is not validity, a
shared team key looks cross-identity, and a
publishable key looks public-exposed; all are signals.
On the lab recordings both new commands observe 0
shapes (crAPI 50 exchanges, Juice Shop 10) — honest
negative, fixture-verified.

## Zombie APIs and sensitive business flows

2026-12-11 added `zombie-api` (57th named subcommand)
and `business-flow` (58th): the two OWASP API Top 10
classes the inventory had not covered — API9 improper
inventory management and API6 unrestricted access to
sensitive business flows.

```sh
./b0la-hunt3r zombie-api ../examples/zombieapi-sample-export.json
# Deprecated/zombie-API inventory
#   zombie families: 2 (zombie_deprecated_served,
#     zombie_nonprod_host_served)
./b0la-hunt3r business-flow ../examples/bizflow-sample-export.json
# Sensitive business-flow inventory
#   business-flow signals: 7 (bizflow_client_priced,
#     bizflow_negative_quantity, bizflow_step_skip,
#     bizflow_sensitive_flow)
```

`zombie-api` needs no spec: deprecation evidence
(`Deprecation`/`Sunset` header presence, or a JSON
`"deprecated": true` marker), an old version still
serving successes beside a newer one, and the same
family served from a non-production host. It does not
duplicate `versiondrift` (which flags authorisation
asymmetry across variants) or `shadow` (which needs a
declared spec): a still-served old version is inventory
even when every variant refuses alike. `business-flow`
recognises money, identity and automation flows from
path tokens and flags client-supplied price keys on
mutating requests only (a GET estimate endpoint
legitimately calculates with a price key), negative or
zero quantities, repetition of one-time flows (noting
by body hash whether the repeats were identical retry
shaped or varied), and skipped multi-step workflow
steps proven against another identity's trace. Values
are never recorded — field names, shapes and counts
only.

## Unbounded pagination and excessive data exposure

2026-12-11 extra session added `pageable` (59th named
subcommand) and `pii-leak` (60th): API4 unrestricted
resource consumption through unbounded pagination, and
API3 excessive data exposure — the two classes the
research that evening named as the remaining gaps
(unbounded `limit=100000` pages; whole backend objects
serialised into responses).

```sh
./b0la-hunt3r pageable ../examples/pageable-sample-export.json
# Unbounded-pagination inventory
#   pagination signals: 3 (pageable_large_page_served,
#     pageable_deep_offset, pageable_list_served_unpaged)
./b0la-hunt3r pii-leak ../examples/piileak-sample-export.json
# Excessive-data-exposure inventory
#   exposure signals: 5 (piileak_secret_field,
#     piileak_pii_field, piileak_pii_value_shape)
```

`pageable` flags a served 2xx page of 1000+ records, a
served offset of 10000+ or page 100+, an unpaged list
of 10+ items, and an unpaged response body of 100 KB+.
Only served successes count — a refused large page is
evidence the cap works. `pii-leak` walks served JSON
response bodies for secret-named fields (password hash,
API key, private key, CVV, card number, SSN — loud),
personal-data fields (email, phone, address, date of
birth, role, admin flag — quiet inventory), and
PII-shaped values under generic field names (email and
phone quiet; Luhn-valid card numbers, SSNs and IBANs
loud). Values are never recorded — field names, shape
names and counts only; a card number is Luhn-checked in
memory and dropped. Neither module duplicates `apicost`
(which prices request cost, not page shape) or
`apikeyleak` (which judges key-shaped values by
cross-identity exposure, not response-field inventory).

## Expensive search

2026-12-11 extra session added `search-filter` (61st
named subcommand): the API4 search side of unbounded
resource consumption — deep filter nesting and wide
filter sets are the expensive queries a missing
pagination cap lets through.

```sh
./b0la-hunt3r search-filter ../examples/searchfilter-sample-export.json
# Expensive-search inventory
#   search signals: 5 (searchfilter_deep_filter,
#     searchfilter_endpoint, searchfilter_sort_served,
#     searchfilter_wildcard)
```

`search-filter` inventories search-shaped endpoints,
then flags filter nesting 3+ levels deep or 5+ filter
keys (loud), a lone wildcard or empty search term
(loud), and a served sort parameter (quiet inventory —
sorting is normal, but a sort on an unbounded list is
the expensive combination). It does not duplicate
`pageable` (which judges page shape, not query
shape) or `apicost` (which prices request cost, not
filter depth).

## Expensive search and filter queries

The same extra session added `search-filter` (61st
named subcommand), the search side of API4: a search
endpoint is where an unbounded query hides behind a
legitimate feature. It inventories search-shaped
endpoints (path tokens `search`/`query`/`filter`/
`lookup`/`find`, or `q`/`search`/`filter`/`sort`
parameters), flags a filter nested 3+ levels deep or
5+ distinct filter keys in one request (loud — the
server accepted a query of that complexity, adjacent
to NoSQL operator injection), a sort parameter served
(quiet inventory — sorting may hit an unindexed
column), and a lone wildcard or empty search term
(loud — a full-table scan by another name). Only
served successes count. Parameter names are recorded;
values never are. On both lab recordings it observes
0 shapes — honest negative, fixture-verified.

```sh
./b0la-hunt3r search-filter ../examples/searchfilter-sample-export.json
# Expensive-search inventory
#   search signals: 5 (searchfilter_endpoint,
#     searchfilter_deep_filter, searchfilter_sort_served,
#     searchfilter_wildcard)
```

A zombie family seen exactly once in a recording of
50 or more exchanges carries a low-traffic note: it
could be a canary route or a rarely-hit endpoint rather
than a forgotten one, so the note says to confirm it is
not intentional before retiring. The verdict and its
loudness do not change — the signal is kept, the
judgement is left to the operator.

Scale, checked the same day on a synthetic 10,000-
exchange export: `zombie-api` 0.13s, `business-flow`
0.10s, and the full `signals` roll-up 1.03s — about
0.1 ms per exchange.

Lab verification (2026-12-11, read-only, saved
recordings): `zombie-api` observes 0 families on both
labs — honest negative. `business-flow` observes 5
signals on crAPI (2 loud: `bizflow_client_priced` on
`POST /community/api/v2/coupon/new-coupon` and `POST
/workshop/api/shop/apply_coupon`, both carrying an
`amount` key; 3 quiet inventory entries for the coupon
flows) and 0 on Juice Shop. The `new-coupon` case is
the honest ambiguity: a coupon *creation* endpoint
legitimately takes an amount from its caller, so the
signal means "check live whether the server
recomputes", not "this is a pricing flaw" — the
`apply_coupon` case is the true client-priced shape.
The unified roll-up on crAPI is now 34 signals / 7
loud (the Dec 8–10 notes recorded 13–14 / 2–3; the
growth is the modules that joined the roll-up since —
safetypolicy 13 quiet, ssrf 2 loud, chainleak 1 loud,
bizflow 5 — on top of the 11 secondpath families
already counted then). The same run exposed a real
bug — `signals --json` had been deduping on the
printed fields alone and silently dropping 7 of 11
secondpath signals — fixed the same day with a
regression test. The synthetic calibration snapshot
gained one quiet signal from the new roll-up (a
registration flow in the fixture); the score is
unchanged (TP 7, FP 0, FN 0, TN 5) with 2 unlabelled
signals.

The HTML report (`signals --html`) carries semantic
landmarks (header/main/footer, labelled sections,
captioned tables), a skip link, a contrast-safe
palette (loudness is text, never colour alone) and
print CSS (white/black, no break inside a signal).

## Race, amplification, path, CSRF, cache, pollution, gRPC, SOAP, rate limit

2026-12-12 added nine inventories (62nd–70th named
subcommands), all feeding the `signals` roll-up with
per-signal remediation:

```sh
./b0la-hunt3r race-guard ../examples/raceguard-sample-export.json
./b0la-hunt3r amplify ../examples/amplify-sample-export.json
./b0la-hunt3r path-norm ../examples/pathnorm-sample-export.json
./b0la-hunt3r csrf-guard ../examples/csrfguard-sample-export.json
./b0la-hunt3r cache-poison ../examples/cachepoison-sample-export.json
./b0la-hunt3r hpp ../examples/hpp-sample-export.json
./b0la-hunt3r grpc-guard ../examples/grpcguard-sample-export.json
./b0la-hunt3r soap-guard ../examples/soapguard-sample-export.json
./b0la-hunt3r rate-limit ../examples/ratelimit-sample-export.json
```

- `race-guard` — one-time/balance endpoints (redeem,
  coupon, transfer, withdraw…): identical request body
  succeeding twice (loud), captured headers with no
  idempotency/conditional guard (loud), surface
  inventory (quiet), refused-only guard evidence.
- `amplify` — operations packed into one HTTP request:
  GraphQL batches (loud at 10+ with a mutation or
  sensitive field; large pure-query batches quiet),
  10+ aliases (loud), a sensitive field aliased 3+
  times (loud), REST array packs (loud).
- `path-norm` — non-canonical path spellings served,
  loudest when the canonical spelling was refused
  401/403 for the same identity (middleware/framework
  disagreement); static-asset variants stay quiet.
- `csrf-guard` — cookie-auth state changes with no
  Origin/Referer, token/custom header or SameSite
  defence visible (loud); weak session cookies (loud);
  headerless recordings are unjudgeable and stay out of
  the roll-up.
- `cache-poison` — unkeyed headers (X-Forwarded-Host
  and friends) on shared-cacheable responses (loud,
  Vary-covered downgrades), foreign-host reflection in
  cacheable bodies (loud), cacheable private shapes.
- `hpp` — duplicated query/form/JSON parameters and
  query/body collisions served; security parameters
  with differing values are loud, same-value duplicates
  never flag, values never printed.
- `grpc-guard` — server reflection served (loud),
  sensitive methods (loud), plaintext http (loud),
  method inventory and grpc-message presence (quiet).
- `soap-guard` — WSDL served (loud), sensitive
  operations without WS-Security (loud), SOAPAction /
  content-type action mismatch (loud), fault-detail
  categories and operation inventory (quiet).
- `rate-limit` — sensitive/expensive endpoints with
  20+ served hits and zero throttle evidence (loud;
  recordings have no timestamps, so hits are not a
  rate), 429 guidance and RateLimit headers (quiet).

On the saved lab recordings: crAPI gains 2 quiet
raceguard coupon-surface signals (roll-up 56, loud 7);
Juice Shop unchanged (6, loud 1). The rest observe
nothing there — honest negatives, fixture-verified.

## Session fixation, injection markers, method override

The 2026-12-12 extra session added three more
inventories (71st–73rd named subcommands), same roll-up
and remediation discipline:

```sh
./b0la-hunt3r session-fix ../examples/sessionfix-sample-export.json
./b0la-hunt3r inject-mark ../examples/injectmark-sample-export.json
./b0la-hunt3r method-override ../examples/methodoverride-sample-export.json
```

- `session-fix` — pre-auth session cookie surviving
  login with no rotation (loud), session IDs in URLs
  (loud), logout clearing nothing (loud on cookie-session
  hosts, quiet on token hosts); rotation observed and
  token-login shapes inventoried quiet. Cookie values are
  never recorded, so the judgement is structural.
- `inject-mark` — injection-shaped input answered with a
  DB/NoSQL/LDAP/XPath/template error signature (loud),
  error signatures inside 2xx soft errors (loud), NoSQL
  operator objects (`$ne`, `$gt`, `$where`…) accepted in
  served bodies (loud); probes refused 4xx stay quiet.
  Uncorrelated >=400 error detail remains `errorleak`'s
  territory.
- `method-override` — mutating verbs tunnelled through
  `_method` on GET/POST (loud), override headers
  (including legacy `X-Original-HTTP-Method` /
  `X-Forwarded-Method`) on safe verbs (loud); POST
  tunnelling, safe tunnels and refused tunnels quiet.

On the saved lab recordings all three observe nothing —
no login/logout exchanges, probes, operator objects or
override carriers were recorded there (honest negatives,
fixture- and calibration-verified; the synthetic set now
scores TP 15 / FP 0 / FN 0 / TN 11).

## Parameter types and subresource integrity

Later in the same extra session: `param-type` (74th)
and `sri` (75th).

```sh
./b0la-hunt3r param-type ../examples/paramtype-sample-export.json
./b0la-hunt3r sri ../examples/sri-sample-export.json
```

- `param-type` — operator objects smuggled through
  bracket syntax (`id[$ne]=1`, loud when served), one
  parameter served in multiple type families (scalar /
  array / object, JSON string / number / bool / array /
  object — loud), single-family structure inventoried
  quiet, refused shapes quiet. Values never printed.
- `sri` — cross-origin scripts without integrity hashes
  (loud), http active subresources on https pages
  (loud), cross-origin stylesheets and passive mixed
  content quiet, integrity-pinned loads inventoried
  quiet. Hosts recorded, URLs not.

Both observe nothing on the saved lab recordings (API
traffic: no bracket parameters, no HTML pages).

`login-form` (76th) followed in the same session:
password forms over http, via GET, or downgrading from
an https page (loud); autocomplete-on and clean forms
quiet. Also 0 on both lab recordings. `frame-guard`
(77th) followed: cross-origin iframes without sandbox,
the allow-scripts + allow-same-origin escape combo and
http framing (loud); sandboxed/same-origin quiet. Also
0 on both labs. `referrer-leak` (78th) followed:
sensitive URL parameters on pages loading cross-origin
subresources (loud); sensitive URL alone and unsafe
referrer policy quiet. Also 0 on both labs.
`cookie-prefix` (79th) closed the session:
__Host-/__Secure- contract violations, wrong-case
prefixes and prefixes emitted over plaintext http
(loud); kept contracts and flag-less legacy Set-Cookie
quiet. The recorder stores prefix category +
Domain-present + Path-root flags only — cookie name
and value are still discarded at capture. Also 0 on
both lab recordings.

Thirteen more followed on 2026-12-13 (80th–92nd):
`smuggle-guard` (CL+TE framing served, obfuscated TE
names), `csp-guard` (CSP quality from the recorder's
boolean directive shape — policy text/nonces never
recorded), `isolation-guard` (COOP/COEP/CORP,
Permissions-Policy wildcards), `captcha-guard`
(sensitive flows without anti-automation markers,
replayed captcha tokens), `jsonp-guard` (callback as
JavaScript/reflected/HTML/sensitive-path), `dom-sink`
(source+sink, eval family, javascript: URIs),
`postmessage-guard` (unchecked listeners, wildcard
targetOrigin), `js-lib` (outdated/EOL library versions),
`dir-listing` (autoindex, listing behind a 403),
`saml-guard` (unsigned assertion shape, external
RelayState), `otp-guard` (codes in URLs, short codes,
unthrottled volume), `csv-guard` (formula-leading export
cells) and `password-policy` (new-password form
minlength posture). All loud-only into the roll-up; all
observe nothing on the saved lab recordings (headerless
API traffic) — honest negatives, calibration-verified
(synthetic-20261213: TP 13 / FP 0 / FN 0 / TN 13).

Thirty-nine more followed on 2026-12-14 (93rd–131st) in
three waves over the recorded HTML document and
browser-API shapes (mixed content through credential
management; see CHANGELOG). All loud-only into the
roll-up; all observe nothing on the saved lab recordings
— honest negatives, calibration-verified (three
synthetic sets, each TP 13 / FP 0 / FN 0 / TN 13).

Twenty-six more followed in the 2026-12-14 continuation
(132nd–157th) over powerful browser APIs: WebUSB, Web
Serial, file-system pickers, wake lock, Web Share,
battery, idle detection, contact picker, presentation,
picture-in-picture, fullscreen, pointer lock, protocol
handlers, Web MIDI, WebHID, Web NFC, generic sensors,
Web Speech, gamepad, Web Audio, vibration, keyboard
lock, Web Locks, BroadcastChannel, PushManager and
background sync. Loud shape is the insecure-context
(http) use; quiet shapes inventory the API category.
All loud-only into the roll-up; all observe nothing on
the saved lab recordings — honest negatives,
calibration-verified (synthetic-20261214-wave4 and
-wave5, each TP 13 / FP 0 / FN 0 / TN 13).

Thirteen more followed in the same continuation
(158th–170th): WebTransport, WebCodecs, WebGPU, WebNN,
Web Bluetooth, geolocation, device motion/orientation,
IndexedDB, Cache Storage, OPFS, MediaRecorder, screen
capture (getDisplayMedia) and WebAuthn create. All
loud-only into the roll-up; all observe nothing on the
saved lab recordings — honest negatives,
calibration-verified (synthetic-20261214-wave6,
TP 13 / FP 0 / FN 0 / TN 13).

## Proof-core workflow (2026-12-15)

Signals point; the proof core confirms. Operator flow:
`draft-plan` (recordings → matrix plan draft) →
`plan-lint` (offline plan check) → `plant-canary`
(owner canary, read-back verified) → `replay`
(read-side proof) and/or `authz-matrix` /
`verify-write` (write/delete proof by owner read-back)
→ evidence pack (`evidence-pack.json`, `report.md`,
`report.html`, `report.sarif`, `replay.sh`) →
`matrix-report` for the client summary. Reportable
only after a second clean run; candidates and
inconclusive results are labelled as such, never
promoted. See `docs/write-verification.md`.
