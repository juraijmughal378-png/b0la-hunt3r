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
- `collection-leak-sample-export.json` — alice's thing 42 learned
  from its detail endpoint leaks through bob's collection list
  (`GET /api/things`): `b0la-hunt3r analyze examples/collection-leak-sample-export.json`
  gives 4 as_expected, 1 policy_violation (bob -> object 42 via
  the list), 0 inconclusive.
- `identities.example.yaml` — the config shape, with placeholder
  tokens. Never commit a filled copy with real credentials.
- `login-flows.example.yaml` + `credentials.example.yaml` —
  the `login` subcommand's flow and credentials shapes
  (placeholder values only). Copy them, point them at your
  own lab, and keep the filled credentials file gitignored;
  never commit real passwords.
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
- `graphql-sample-export.json` — the `graphql` and
  `gql-paths` subcommands: the same user ID served to
  alice and bob, answered introspection, one quiet
  mutation; gql-paths renders the multi-path probe plan.
- `bench-manifest-sample.json` — the `bench-manifest`
  subcommand: sealed-shape Week 6 case manifest,
  11 sample cases mirroring the live-lab shapes
  (read/write/function-level/feedback+basket delete
  vulnerable; card/video delete, shared-data, dashboard
  and public list defended — sample labels only, no
  result claimed; manifest valid, seal recorded by the
  command before any run).
- `bench-verdicts-sample.json` — illustrative arm
  verdicts for `bench-manifest ... arm=<file>`
  scoring shape only; not a benchmark result.
- `authz-matrix-graphql-plan.json` — GraphQL matrix
  plan shape: document/node/nodes-bulk/alias read
  checks plus second-identifier update (with owner
  restore) and delete-mutation write checks
  (`read_method: POST` query snapshot; plan-lint
  refuses mutations/batch in read legs). IDs are the
  controlled lab's global IDs — run it against
  `gql-live --serve --mode partial --port 4000`
  (document/nodes NOT_CONFIRMED, node/alias CONFIRMED,
  delete candidate; verified 2026-12-20).
- `authz-matrix-query-action-plan.json` — QUERY /
  custom-action / nested-swap plan shapes (2026-12-21):
  QUERY read with mutation-free JSON filter body,
  export read action, parent-swap and child-swap nested
  reads, share POST write with owner restore.
  `plan-lint` clean; IDs are illustrative lab shapes.
- `authz-matrix-markerless-plan.json` — markerless
  delete matrix kind (2026-12-21): composite object +
  control tokens, second fresh object. `plan-lint`
  clean; shape matches the live Juice basket proof.
- `delete-graphql-verdicts-sample.json` — delete +
  GraphQL verdict shapes as `authz-matrix --json-out`
  rows (labelled fixtures, controlled-lab/defended
  shapes, not findings): document read NOT_CONFIRMED
  (no class beside it), node read CONFIRMED reportable,
  deleteDocument CONFIRMED candidate-only (no restore,
  `candidate: true`), second-identifier update
  CONFIRMED reportable (`state_transition`), defended
  REST DELETE NOT_CONFIRMED, unreadable-post-state
  delete INCONCLUSIVE. Also feeds
  `client-report --matrix` (rows are coverage, never
  added to the confirmed count); see
  `docs/benchmarks.md` and
  `docs/autorize-benchmark-protocol.md`.
- `dvga-anonymous-leg-labelling-sample.json` — DVGA
  probe rows in the exact `gql-live --dvga-url --json`
  shape, one per anonymous-leg labelling outcome
  (illustrative fixtures, not a run; real DVGA not yet
  run): both-legs CONFIRMED read and delete labelled
  `unauthenticated_disclosure` (never BOLA),
  cross-account-only listing `cross_account_bola`,
  anonymous-only write `unauthenticated_write`,
  defended default listing, and candidate delete with
  an unjudgeable anonymous leg (label withheld). See
  `docs/dvga-operator-runbook.md` §3.
- `autorize-verdicts-sample.csv` — the
  `autorize-import` subcommand: Autorize-style verdicts
  (Bypassed! / Is Enforced??? — export spelling variant,
  normalised to canonical `Is enforced??`) normalised to
  bench-manifest labels; indeterminate stays
  indeterminate. Sample only; Autorize not run.
- `autorize-ground-truth-sample.json` — sealed-label
  shape for `autorize-import --truth`: scores the sample
  verdicts as TP 1 / FP 1 (shared-data) / uncertain 1
  (delete) / missing 1 (soft-200). Sample labels only;
  scoring them proves nothing about any tool.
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
- `mixedcontent-sample-export.json` — the `mixed-content` subcommand (2026-12-14).
- `formtransport-sample-export.json` — the `form-transport` subcommand (2026-12-14).
- `targetblank-sample-export.json` — the `target-blank` subcommand (2026-12-14).
- `iframesandbox-sample-export.json` — the `iframe-sandbox` subcommand (2026-12-14).
- `metarefresh-sample-export.json` — the `meta-refresh` subcommand (2026-12-14).
- `basetag-sample-export.json` — the `base-tag` subcommand (2026-12-14).
- `serviceworker-sample-export.json` — the `service-worker` subcommand (2026-12-14).
- `webmanifest-sample-export.json` — the `web-manifest` subcommand (2026-12-14).
- `autocompleteguard-sample-export.json` — the `autocomplete-guard` subcommand (2026-12-14).
- `downloadguard-sample-export.json` — the `download-guard` subcommand (2026-12-14).
- `contenttypeguard-sample-export.json` — the `content-type-guard` subcommand (2026-12-14).
- `charsetguard-sample-export.json` — the `charset-guard` subcommand (2026-12-14).
- `pingguard-sample-export.json` — the `ping-guard` subcommand (2026-12-14).
- `workerguard-sample-export.json` — the `worker-guard` subcommand (2026-12-14 wave 2).
- `svgguard-sample-export.json` — the `svg-guard` subcommand (2026-12-14 wave 2).
- `eventhandler-sample-export.json` — the `event-handler` subcommand (2026-12-14 wave 2).
- `styleguard-sample-export.json` — the `style-guard` subcommand (2026-12-14 wave 2).
- `importmapguard-sample-export.json` — the `import-map` subcommand (2026-12-14 wave 2).
- `speculationguard-sample-export.json` — the `speculation-rules` subcommand (2026-12-14 wave 2).
- `relguard-sample-export.json` — the `rel-guard` subcommand (2026-12-14 wave 2).
- `fontguard-sample-export.json` — the `font-guard` subcommand (2026-12-14 wave 2).
- `mediaguard-sample-export.json` — the `media-guard` subcommand (2026-12-14 wave 2).
- `storageguard-sample-export.json` — the `storage-guard` subcommand (2026-12-14 wave 2).
- `deviceguard-sample-export.json` — the `device-guard` subcommand (2026-12-14 wave 2).
- `clipboardguard-sample-export.json` — the `clipboard-guard` subcommand (2026-12-14 wave 2).
- `webrtcguard-sample-export.json` — the `webrtc-guard` subcommand (2026-12-14 wave 2).
- `cspreportguard-sample-export.json` — the `csp-report` subcommand (2026-12-14 wave 3).
- `trusttypesguard-sample-export.json` — the `trusted-types` subcommand (2026-12-14 wave 3).
- `documentdomain-sample-export.json` — the `document-domain` subcommand (2026-12-14 wave 3).
- `windowopenguard-sample-export.json` — the `window-open` subcommand (2026-12-14 wave 3).
- `locationguard-sample-export.json` — the `location-guard` subcommand (2026-12-14 wave 3).
- `fetchguard-sample-export.json` — the `fetch-guard` subcommand (2026-12-14 wave 3).
- `xhrguard-sample-export.json` — the `xhr-guard` subcommand (2026-12-14 wave 3).
- `beaconguard-sample-export.json` — the `beacon-guard` subcommand (2026-12-14 wave 3).
- `eventsourceguard-sample-export.json` — the `eventsource-guard` subcommand (2026-12-14 wave 3).
- `historyguard-sample-export.json` — the `history-guard` subcommand (2026-12-14 wave 3).
- `notificationguard-sample-export.json` — the `notification-guard` subcommand (2026-12-14 wave 3).
- `paymentguard-sample-export.json` — the `payment-guard` subcommand (2026-12-14 wave 3).
- `credentialguard-sample-export.json` — the `credential-guard` subcommand (2026-12-14 wave 3).
- `usbguard-sample-export.json` — the `usb-guard` subcommand (2026-12-14 wave 4).
- `serialguard-sample-export.json` — the `serial-guard` subcommand (2026-12-14 wave 4).
- `filepickerguard-sample-export.json` — the `file-picker-guard` subcommand (2026-12-14 wave 4).
- `wakelockguard-sample-export.json` — the `wake-lock-guard` subcommand (2026-12-14 wave 4).
- `shareguard-sample-export.json` — the `share-guard` subcommand (2026-12-14 wave 4).
- `batteryguard-sample-export.json` — the `battery-guard` subcommand (2026-12-14 wave 4).
- `idleguard-sample-export.json` — the `idle-guard` subcommand (2026-12-14 wave 4).
- `contactsguard-sample-export.json` — the `contacts-guard` subcommand (2026-12-14 wave 4).
- `presentationguard-sample-export.json` — the `presentation-guard` subcommand (2026-12-14 wave 4).
- `pipguard-sample-export.json` — the `pip-guard` subcommand (2026-12-14 wave 4).
- `screenguard-sample-export.json` — the `fullscreen-guard` subcommand (2026-12-14 wave 4).
- `pointerlockguard-sample-export.json` — the `pointer-lock-guard` subcommand (2026-12-14 wave 4).
- `protocolhandlerguard-sample-export.json` — the `protocol-handler-guard` subcommand (2026-12-14 wave 4).
- `midiguard-sample-export.json` — the `midi-guard` subcommand (2026-12-14 wave 5).
- `hidguard-sample-export.json` — the `hid-guard` subcommand (2026-12-14 wave 5).
- `nfcguard-sample-export.json` — the `nfc-guard` subcommand (2026-12-14 wave 5).
- `sensorguard-sample-export.json` — the `sensor-guard` subcommand (2026-12-14 wave 5).
- `speechguard-sample-export.json` — the `speech-guard` subcommand (2026-12-14 wave 5).
- `gamepadguard-sample-export.json` — the `gamepad-guard` subcommand (2026-12-14 wave 5).
- `audioguard-sample-export.json` — the `audio-guard` subcommand (2026-12-14 wave 5).
- `vibrateguard-sample-export.json` — the `vibrate-guard` subcommand (2026-12-14 wave 5).
- `keyboardguard-sample-export.json` — the `keyboard-guard` subcommand (2026-12-14 wave 5).
- `locksguard-sample-export.json` — the `web-locks-guard` subcommand (2026-12-14 wave 5).
- `broadcastguard-sample-export.json` — the `broadcast-guard` subcommand (2026-12-14 wave 5).
- `pushguard-sample-export.json` — the `push-guard` subcommand (2026-12-14 wave 5).
- `syncguard-sample-export.json` — the `background-sync-guard` subcommand (2026-12-14 wave 5).
- `webtransportguard-sample-export.json` — the `webtransport-guard` subcommand (2026-12-14 wave 6).
- `webcodecsguard-sample-export.json` — the `webcodecs-guard` subcommand (2026-12-14 wave 6).
- `webgpuguard-sample-export.json` — the `webgpu-guard` subcommand (2026-12-14 wave 6).
- `webnnguard-sample-export.json` — the `webnn-guard` subcommand (2026-12-14 wave 6).
- `bluetoothguard-sample-export.json` — the `bluetooth-guard` subcommand (2026-12-14 wave 6).
- `geolocationguard-sample-export.json` — the `geolocation-guard` subcommand (2026-12-14 wave 6).
- `motionguard-sample-export.json` — the `motion-guard` subcommand (2026-12-14 wave 6).
- `indexeddbguard-sample-export.json` — the `indexeddb-guard` subcommand (2026-12-14 wave 6).
- `cachestorageguard-sample-export.json` — the `cache-storage-guard` subcommand (2026-12-14 wave 6).
- `opfsguard-sample-export.json` — the `opfs-guard` subcommand (2026-12-14 wave 6).
- `mediarecorderguard-sample-export.json` — the `media-recorder-guard` subcommand (2026-12-14 wave 6).
- `displaymediaguard-sample-export.json` — the `display-media-guard` subcommand (2026-12-14 wave 6).
- `webauthnguard-sample-export.json` — the `webauthn-guard` subcommand (2026-12-14 wave 6).
- Any export above also feeds `bench` (offline signals
  roll-up timing), e.g.
  `b0la-hunt3r bench --iterations 20 examples/sample-export.json`.
- `authz-matrix-plan.json` — example plan for
  `authz-matrix` (2026-12-15): PUT/PATCH with restore
  plus DELETE against one canary note. Replace the
  object id and plant a canary first
  (`docs/write-verification.md`). Note `plan-lint`
  on this plan exits 3 with one warning by design:
  the DELETE has no `restore_url`, so a confirmed
  delete would be candidate only (no second clean
  run possible) — supply a restore or re-plant to
  make it reportable.
- `mutations-sample.json` — output of
  `mutate-plan --owner-id 42 --other-id 43
  examples/sample-export.json` (2026-12-15): one
  deduplicated ID-swap mutation to replay as the other
  identity; the oracle decides, the plan is not a finding.
- `verify-action-plan.sh` +
  `verify-action-identities.example.yaml` — the
  `verify-action` BFLA probe (2026-12-16). The command
  is flag-driven (no plan file), so the script is the
  plan: read proof (`--marker-file` canary only the
  admin function serves) and state proof
  (`{{marker}}` create + admin read-back + restore
  DELETE), against `http://127.0.0.1:8888` by default
  (`BASE`/`IDENTITIES`/`MARKER_FILE`/`BIN` env vars).
  The identities example shows the `role: admin|user`
  tags with placeholder values only. Validated
  2026-12-16 against a throwaway local lab: both
  shapes CONFIRMED `function_level`, exit 1 each,
  cleanup verified (lab not shipped; adapt the routes
  to your own authorised target).
- `authz-matrix-function-plan.json` — function checks
  inside `authz-matrix` (2026-12-16): one
  `expect_contains` read check and one `{{marker}}`
  state check, both `"kind": "function"` with named
  `admin`/`as` identities.
  `b0la-hunt3r plan-lint examples/authz-matrix-function-plan.json`
  prints
  `plan: OK (2 checks, no problems)`; validated live
  against the same throwaway lab (2 CONFIRMED
  `function_level` rows, exit 1).
- `similarity-bench-sample-cases.json` — sample case
  shapes for `similarity-bench` (2026-12-16).
  **The command takes no input file** (`similarity-bench
  [--iterations N]`; its 30-case corpus is built in,
  extended 2026-12-17) —
  this file documents the shape of three corpus cases
  (vulnerable canary read, identical public body,
  defended 403) with the verdicts the command prints
  for them; bodies are synthetic examples, not corpus
  bodies. Run `b0la-hunt3r similarity-bench --iterations 20`
  to see the full table.
- `client-report-sample-pack.json` +
  `client-report-sample-matrix.json` — sample inputs
  for `client-report` (2026-12-16): a labelled
  fixture evidence pack (confirmed BFLA
  `function_level`, API5:2023/CWE-863, hash-only
  proof, localhost) and a two-row matrix JSON
  (one reportable function row, one not-confirmed
  delete row; matrix rows are coverage, never added
  to the confirmed count). Try:
  `b0la-hunt3r client-report --title Access-control-audit-example --client Example-local-lab-fixture --date 2026-12-16 --owner admin --as bob --matrix examples/client-report-sample-matrix.json --format md --out /tmp/client-report-sample.md examples/client-report-sample-pack.json`
  → `1 confirmed finding(s), 2 matrix check(s)`.
  The pack also passes `proof-contract` offline.
- `taxonomy-findings-sample.json` — the `taxonomy`
  subcommand (2026-12-22): five confirmed-finding
  descriptors (direct-object read, action-level delete,
  GraphQL global-id read, vertical-function read, and a
  shared-by-design community post that comes back
  unclassified/downgraded, never forced into a family).
  `b0la-hunt3r taxonomy examples/taxonomy-findings-sample.json`
  → `total=5 classified=4 unclassified=1
  shared_by_design=1`, exit 0.
- `negtest-findings-sample.json` — the `negtest`
  subcommand (2026-12-22): two confirmed findings
  (order read, feedback delete) turned into a negative
  authorization regression suite.
  `b0la-hunt3r negtest --out-dir /tmp/negtest-suite --force examples/negtest-findings-sample.json`
  writes `bola_negative_test.go`, `bola_negative.sh`
  and `bola_negative_manifest.json` (2 cases, exit 0);
  existing artefacts refuse without `--force` (exit 2).
  Tokens/canary values come from the environment at
  suite run time, never from this file. Add
  `--workflow` to also write `bola-negative.yml`
  (the GitHub Actions workflow; place it at
  `.github/workflows/bola-negative.yml` in the target
  repository). `--json` (still with `--out-dir`; the
  suite is still written) prints only the case count
  and file names as JSON (see `docs/tutorial.md` §25).
- `reportlint-sample.json` — the `report-lint`
  subcommand (2026-12-22): a minimal one-finding
  client report that passes the quality gate
  (CONFIRMED with canary proof, second clean run,
  unauthenticated control, evidence ref, fix text
  and `taxonomy_family` carried over from the
  taxonomy sample).
  `b0la-hunt3r report-lint examples/reportlint-sample.json`
  → `Report lint: PASS`,
  `findings=1 errors=0 warnings=0 total=0`, exit 0.
  `--sarif` prints a SARIF 2.1.0 log instead
  (empty rules/results on this passing sample);
  `--json` and `--sarif` together exit 2. Flipping
  `canary_proof` to `false` in a copy fails with
  `missing_canary_proof`, exit 1. Labelled fixture,
  not a real report.
- `soft200-responses-sample.json` — the `soft200-judge`
  subcommand (2026-12-22): owner 200 with a private
  body, cross-identity 200 with a JSON error body.
  `b0la-hunt3r soft200-judge examples/soft200-responses-sample.json`
  → `enforced`, rule `soft200_error_body`,
  `soft200=true`, exit 0 — a soft-200 refusal is
  enforced, never a bypass.
- `verify-pack-sample/` — the `verify-pack`
  subcommand (2026-12-22): a text-only sample pack
  (no binary artefacts) holding the labelled
  proof-contract fixture as `evidence-pack.json`, a
  `report.md` stating it is not a real finding, a
  `replay.sh` that sends no request, and the
  `manifest.json` hash chain sealing all three.
  `b0la-hunt3r verify-pack examples/verify-pack-sample`
  → `verified: 3 file(s) match manifest.json`,
  exit 0. The manifest is unsigned: this proves
  integrity against the sealed bytes, not
  authenticity against a full directory rewrite.
  Seal a pack of your own with
  `verify-pack --write-manifest <pack-dir>` before
  handoff, then verify it the same way.
- `profile-diff-a.json` + `profile-diff-b.json` —
  the `profile-diff` subcommand (2026-12-22): the
  same synthetic thing-42 JSON body recorded twice,
  differing only in key order and the rotating
  `request_id`.
  `b0la-hunt3r profile-diff --content-type application/json examples/profile-diff-a.json examples/profile-diff-b.json`
  → `verdict=equal profile=json
  content_type=application/json difference_count=0
  triage_only=true`, exit 0.
  Triage only: profile equality is never proof the
  two bodies carry identical private data (a real
  difference exits 1, a usage/input error exits 2).

- `round2-plan-sample-export.json` — the `round2-plan`
  subcommand (CLI 197, 2026-12-23): alice's recorded
  `PUT` note update (JSON body carrying `note_id`) and
  bob's `GET`, for the verb-swap + content-type-swap
  mutation plan.
  `b0la-hunt3r round2-plan examples/round2-plan-sample-export.json`
  → `exchanges=2 total_entries=17 safe=7
  destructive=10`, exit 0. Planning only, output
  redacted (no URLs, bodies or ID values).

- `permplan-sample-request.json` — the `permplan`
  subcommand (CLI 199, 2026-12-25): four operations
  (note read/update/delete + profile) and four
  identities (alice/bob user, admin, anonymous) for
  the spec-driven role-pair permutation plan.
  `b0la-hunt3r permplan examples/permplan-sample-request.json`
  → 36 planned rows with untestable/unknown/skipped
  accounting. Planning only: no traffic sent, a plan
  row is not a finding; identities are labels/roles
  only, credential fields are refused.

- `perm-coverage-plan.json` + `perm-coverage-executed.json`
  — the `perm-coverage` subcommand (CLI 200,
  2026-12-26): the 36-row plan generated from
  `permplan-sample-request.json`, plus a deliberately
  partial executed record (4 rows) so the untested
  accounting is visible.
  `b0la-hunt3r perm-coverage examples/perm-coverage-plan.json examples/perm-coverage-executed.json`
  → `planned rows: 36  executed rows: 4  untested: 32`,
  exit 0; `--require-complete` exits 1. Offline; the
  executed record is operator-supplied, authenticity
  not verified by the report.
  `perm-coverage-report.json` is the `--json` output for
  that pair, ready to feed a client report:
  `b0la-hunt3r client-report --coverage examples/perm-coverage-report.json examples/client-report-sample-pack.json`
- `perm-diff-baseline.json` + `perm-diff-current.json`
  — the `perm-diff` subcommand (CLI 201, 2026-12-27)
  baseline-vs-current coverage diff: baseline 36 planned
  / 4 executed / 1 confirmed, current 36 / 6 / still 1
  confirmed but a different row, so the diff reports
  `regressions: 1` with confirmed delta 0 (no netting).
  Offline accounting; no traffic, no finding.
  `b0la-hunt3r perm-diff examples/perm-diff-baseline.json examples/perm-diff-current.json`
- `perm-trend-1.json` + `perm-trend-2.json` +
  `perm-trend-3.json` — the `perm-trend` subcommand
  (CLI 202, 2026-12-28) multi-snapshot trend: coverage
  11.11% -> 16.67% -> 11.11% with one confirmed flap
  (confirmed -> not_confirmed -> confirmed). Offline
  accounting; no traffic, no finding.
  `b0la-hunt3r perm-trend examples/perm-trend-1.json examples/perm-trend-2.json examples/perm-trend-3.json`
- `telemetry-bola.json` — the `telemetry-bola`
  subcommand (CLI 203, 2026-12-29) passive join:
  access + auth + ownership records, 2 violation
  rows (1 read, 1 state-changing DELETE), shared and
  public guards, 1 refused. Run:
  `b0la-hunt3r telemetry-bola examples/telemetry-bola.json`
- `fp-triage.json` — the `fp-triage` subcommand
  (CLI 204, 2026-12-30) false-positive triage:
  6 cases, 1 confirmed leak (marker proof), public /
  empty-redacted / session-alias false positives,
  1 enforced, 1 inconclusive. Run:
  `b0la-hunt3r fp-triage examples/fp-triage.json`
- `norm-audit.json` — normalisation audit example (5 cases).
- `mutation-audit.json` — mutation confirmation audit
  example (6 cases: 1 confirmed, 1 enforced,
  2 spec_behaviour, 1 accepted_no_effect,
  1 inconclusive). Run:
  `b0la-hunt3r mutation-audit examples/mutation-audit.json`
