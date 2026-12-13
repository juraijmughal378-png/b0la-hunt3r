# Examples

Small, sanitised fixtures for trying the CLI on a fresh clone. The
scenario is synthetic: a tiny shop API on `http://127.0.0.1:3000`
where alice owns things 42 and 44, bob owns thing 43, product 7 is
public — and bob manages to read alice's thing 42 (the app strips
`owner_email` for non-owners but still returns the secret), probes
thing 44 and gets an empty 200 shell, and alice is cleanly refused
bob's thing 43.

- `sample-export.json` — a Recorder export (9 exchanges, alice + bob).
  Recorder exports contain only the exchange fields — no headers, no
  cookies, no auth material — and this file is no exception.
- `sample-spec.json` — the shop's OpenAPI spec (3 operations; the
  recordings never touch `GET /api/admin/users`).
- `identities.example.yaml` — the config shape, with placeholder
  tokens. Never commit a filled copy with real credentials.
- `bulk-sample-spec.json` + `bulk-sample-export.json` — the `bulk`
  subcommand: a public batch op with a 207 and a secured bulk-update
  op without one.
- `actionlevel-sample-export.json` — the `actionlevel` subcommand:
  a cross-identity PUT that succeeded, a refused DELETE, a read-only
  family.
- `shadow-sample-spec.json` + `shadow-sample-export.json` — the
  `shadow` subcommand: an undocumented admin route, a refused legacy
  route, a zombie operation.
- `versiondrift-sample-export.json` — the `versiondrift` subcommand:
  version-stripping asymmetry on images, uniform versions on users.
- `adminpath-sample-export.json` — the `adminpath` subcommand: two
  open privileged routes, one refused internal route.
- `fieldvis-sample-export.json` — the `fieldvis` subcommand:
  sensitive fields on users, differing field sets on profile.
- `tenantid-sample-export.json` — the `tenantid` subcommand: one
  identity sending two tenant values, a single-value body orgId.
- `redirect-sample-export.json` — the `redirect` subcommand: an
  external next with a 302, an external url without one.
- `enumeration-sample-export.json` — the `enumeration` subcommand:
  bob walking user IDs 100–107, alice spread across document IDs.
- `errorleak-sample-export.json` — the `errorleak` subcommand: a
  stack trace on users, a generic 404 on documents.
- `methodmix-sample-export.json` — the `methodmix` subcommand:
  HEAD succeeding where GET was refused, an open OPTIONS.

- `chainleak-sample-export.json` — the `chainleak` subcommand: bob
  using a vehicle UUID only alice was disclosed (served), and an
  order ID only alice was disclosed (refused).
- `workflow-sample-export.json` — the `workflow` subcommand: the
  same order cancelled by both identities, a single-identity
  approve, a refused refund.
- `rebind-sample-export.json` — the `rebind` subcommand: bob
  binds a project only alice was disclosed (served), sends an
  unknown parent reference (served), and is refused a
  workspace binding.
- `calibrate-truth.json` + `calibrate-signals.json` — the
  `calibrate` subcommand: seeded ground truth scored against
  observed signals (one TP, FP, FN and TN, plus one unlabelled
  coverage gap).

Try:

```bash
b0la-hunt3r analyze examples/sample-export.json
b0la-hunt3r coverage --spec examples/sample-spec.json examples/sample-export.json
b0la-hunt3r validate-config examples/identities.example.yaml
```

Expected `analyze` verdicts: 7 as_expected, 1 inconclusive (bob's
empty-shell read of thing 44), 1 policy_violation (bob received
alice's thing 42 content).
- `proof-contract-example.json` — the `proof-contract`
  subcommand: a labelled fixture evidence pack meeting
  the contract (not a real finding).
- `safetypolicy-sample-export.json` — the `safety-policy`
  subcommand: secret in URL, one credential sent to two
  hosts, external redirect, recorded DELETE, writes with
  no idempotency key.
- `graphql-sample-export.json` — the `graphql` subcommand:
  the same user ID served to alice and bob, answered
  introspection, one quiet mutation.
- `websocket-sample-export.json` — the `websocket`
  subcommand: token in a wss URL served to two identities,
  one plaintext ws endpoint.
- `recovery-sample-export.json` — the `recovery`
  subcommand: forgot-password enumeration split (200 vs
  404) and a reset token in the URL.
- `ssrf-sample-export.json` — the `ssrf` subcommand:
  metadata endpoint referenced in a fetch URL parameter.
- `upload-sample-export.json` — the `upload` subcommand:
  executable extension served, benign image served.
- `loginthrottle-sample-export.json` — the
  `login-throttle` subcommand: 9 failed logins, no 429.
- `debugpath-sample-export.json` — actuator health served,
  env refused. `xxe-sample-export.json` — external entity
  served. `corspreflight-sample-export.json` — preflight
  served to two identities.
- `oauth-sample-export.json`, `cachedeception-sample-export.json`,
  `sensitivefile-sample-export.json` — OAuth external
  redirect_uri, private page with .css suffix, .env served.
- `jwtalg-sample-export.json`, `protopollution-sample-export.json`,
  `hostinject-sample-export.json` — alg=none JWT served,
  __proto__ key served, host parameter served.
- `apicost-sample-export.json` — the `api-cost`
  subcommand: limit=100000 served, unpaginated
  150-element list. `webhook-sample-export.json` — the
  `webhook` subcommand: metadata callback, cross-identity
  registration, unsigned-looking receiver.
  `signedurl-sample-export.json` — the `signed-url`
  subcommand: 30-day presigned URL in a response.
- `headerpolicy-sample-export.json` — the `header-policy`
  subcommand: opt-in header records (names/presence,
  allowlisted policy values only, Set-Cookie attribute
  flags with no name/value) with a public-cache private
  response, wildcard credentialed CORS, one response
  missing HSTS and setting an unflagged session-like
  cookie, and one unjudgeable headerless exchange (5
  signals), e.g.
  `b0la-hunt3r header-policy examples/headerpolicy-sample-export.json`.
- `apikeyleak-sample-export.json` — the `api-key-leak`
  subcommand: fake shape-only keys cross-identity served,
  on a public endpoint, in an error response and in a
  served URL, plus an own-key echo (6 shapes, 4 loud in
  the roll-up).
- `deserial-sample-export.json` — the `deserial`
  subcommand (split from `xxe` in wave 7): a Java
  serialized marker served, a PHP object marker refused.
- `zombieapi-sample-export.json` — the `zombie-api`
  subcommand (2026-12-11): a deprecated v1 invoice
  endpoint still served beside v3, and a v2 widget
  family served from a staging host as well as the
  production host.
- `bizflow-sample-export.json` — the `business-flow`
  subcommand (2026-12-11): a client-priced checkout
  (total supplied by the client), a payment step served
  to an identity with no cart/checkout in its trace, a
  negative quantity, and a coupon redemption.
- `pageable-sample-export.json` — the `pageable`
  subcommand (2026-12-11 extra): a 5000-record page
  served, a 20000 offset served, an 11-item list served
  with no pagination parameter, and a 9000-record page
  refused (evidence the cap works there).
- `piileak-sample-export.json` — the `pii-leak`
  subcommand (2026-12-11 extra): a user record carrying
  an email field, a password hash and a role; an order
  carrying a Luhn-valid test card number and a contact
  email under generic field names; a clean widget record.
  All values are fake test data; the tool records shapes
  only, never values.
- `searchfilter-sample-export.json` — the
  `search-filter` subcommand (2026-12-11 extra): a
  search with a sort parameter, a 3-level deep filter,
  a wildcard search term, and a deep filter refused
  (evidence the validation works there).
- `raceguard-sample-export.json` — the `race-guard`
  subcommand (2026-12-12): an identical coupon redemption
  served twice, an unguarded wallet transfer with headers
  captured, and a reward claim refused 409 (guard
  evidence). Bodies are hashed, never printed.
- `amplify-sample-export.json` — the `amplify`
  subcommand (2026-12-12): a 12-operation GraphQL
  mutation batch and an OTP field aliased five times in
  one request, plus a small quiet query batch.
- `pathnorm-sample-export.json` — the `path-norm`
  subcommand (2026-12-12): admin path variants
  (`//`, `../`) served where the canonical spelling was
  refused 403 for the same identity, and a trailing-slash
  twin served.
- `csrfguard-sample-export.json` — the `csrf-guard`
  subcommand (2026-12-12): a cookie-auth email change
  with no CSRF defence and a SameSite=None session
  cookie, a defended order creation, and a headerless
  delete (unjudgeable).
- `cachepoison-sample-export.json` — the `cache-poison`
  subcommand (2026-12-12): an unkeyed X-Forwarded-Host
  on a shared-cacheable page reflecting a foreign host,
  a cacheable account-settings page, and an unkeyed
  header on a private/no-store page.
- `hpp-sample-export.json` — the `hpp` subcommand
  (2026-12-12): a duplicated `id` query parameter and a
  duplicated JSON `amount` key served, and a same-value
  duplicate that does not flag. Values never printed.
- `grpcguard-sample-export.json` — the `grpc-guard`
  subcommand (2026-12-12): server reflection served, a
  sensitive DeleteUser method over plaintext http, and a
  normal order method.
- `soapguard-sample-export.json` — the `soap-guard`
  subcommand (2026-12-12): WSDL served, a sensitive
  DeleteOrder without WS-Security, and a secured
  GetOrder.
- `ratelimit-sample-export.json` — the `rate-limit`
  subcommand (2026-12-12): 25 OTP verifications served
  with no throttle evidence, and an export endpoint
  answering 429 with Retry-After.
- `sessionfix-sample-export.json` — the `session-fix`
  subcommand (2026-12-12 extra): a pre-auth session cookie
  surviving login with no rotation, a rotating API login,
  a session ID in the URL, and a logout that clears
  nothing. Cookie values are never recorded.
- `injectmark-sample-export.json` — the `inject-mark`
  subcommand (2026-12-12 extra): a quote probe answered
  with a SQL error, a soft error inside a 200, a NoSQL
  `$ne` operator accepted at login, and a UNION probe
  refused. Signature text is never printed.
- `methodoverride-sample-export.json` — the
  `method-override` subcommand (2026-12-12 extra): a
  DELETE tunnelled through GET `_method`, an override
  header on GET, a PATCH tunnelled through POST, and a
  tunnel refused 403.
- `paramtype-sample-export.json` — the `param-type`
  subcommand (2026-12-12 extra): an operator object
  `id[$ne]=1` served, `id` scalar and array both served,
  a JSON amount as number and string, and an operator
  shape refused. Values are never printed.
- `sri-sample-export.json` — the `sri` subcommand
  (2026-12-12 extra): a cross-origin script and
  stylesheet without integrity hashes, an integrity-
  pinned script, a mixed-content image, and an http
  script on an https page.
- `loginform-sample-export.json` — the `login-form`
  subcommand (2026-12-12 extra): a clean https password
  form, an https page whose form action downgrades to
  http, and a password form submitted via GET.
- `frameguard-sample-export.json` — the `frame-guard`
  subcommand (2026-12-12 extra): a cross-origin iframe
  without sandbox, the allow-scripts + allow-same-origin
  escape combo, and a restrictively sandboxed frame.
- `referrerleak-sample-export.json` — the
  `referrer-leak` subcommand (2026-12-12 extra): a
  reset-token URL loading cross-origin subresources, a
  session-ID URL with same-origin assets only, and an
  unsafe-url referrer policy. Values are never printed.
- `cookieprefix-sample-export.json` — the
  `cookie-prefix` subcommand (2026-12-12 extra): a
  __Host- cookie missing Secure and Path=/, a __Secure-
  cookie missing Secure beside a __Host- cookie keeping
  its contract, a wrong-case __HOST- prefix, and a legacy
  Set-Cookie without attribute flags (unjudgeable).
  Names/values are never recorded.
- `smuggleguard-sample-export.json` — the `smuggle-guard`
  subcommand (2026-12-13): CL+TE served, obfuscated
  Transfer-Encoding name, response CL+TE, and a refused
  CL+TE (quiet).
- `cspguard-sample-export.json` — the `csp-guard`
  subcommand (2026-12-13): unsafe-inline/eval CSP shape,
  a strong nonce/strict-dynamic shape, and HTML with no
  CSP. Policy text/nonces are never recorded — shapes only.
- `isolationguard-sample-export.json` — the
  `isolation-guard` subcommand (2026-12-13): COOP
  unsafe-none/missing, COEP without COOP, CORP
  cross-origin on an authenticated response, Permissions-
  Policy wildcard, and an isolated page.
- `captchaguard-sample-export.json` — the `captcha-guard`
  subcommand (2026-12-13): sensitive flow without a
  captcha marker, a replayed captcha token shape (value
  never printed), and flows with captcha present.
- `jsonpguard-sample-export.json` — the `jsonp-guard`
  subcommand (2026-12-13): callback answered as
  JavaScript, reflected callback, sensitive-path callback,
  and a plain-JSON callback (quiet).
- `domsink-sample-export.json` — the `dom-sink`
  subcommand (2026-12-13): DOM source+sink, eval family,
  and sink-only inventory.
- `postmessageguard-sample-export.json` — the
  `postmessage-guard` subcommand (2026-12-13): listener
  without origin check, wildcard targetOrigin, explicit
  target, and a checked listener.
- `jslib-sample-export.json` — the `js-lib` subcommand
  (2026-12-13): EOL and outdated-vulnerable library
  versions, a deprecated library, and a current version.
- `dirlisting-sample-export.json` — the `dir-listing`
  subcommand (2026-12-13): served autoindex shapes and a
  normal page.
- `samlguard-sample-export.json` — the `saml-guard`
  subcommand (2026-12-13): unsigned assertion shape,
  external RelayState, metadata, and a signed shape.
  Assertion content is never printed.
- `otpguard-sample-export.json` — the `otp-guard`
  subcommand (2026-12-13): code in URL, short code
  accepted, 6-digit code accepted, throttled template.
  Codes are never printed.
- `csvguard-sample-export.json` — the `csv-guard`
  subcommand (2026-12-13): formula-leading cells and a
  clean export. Cell contents are never printed.
- `passwordpolicy-sample-export.json` — the
  `password-policy` subcommand (2026-12-13): no/weak
  minlength forms, a strong shape, and a missing
  new-password autocomplete.
- Any export above also feeds `bench` (offline signals
  roll-up timing), e.g.
  `b0la-hunt3r bench --iterations 20 examples/sample-export.json`.
