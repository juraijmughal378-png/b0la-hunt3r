# Tutorial — offline sample, then verification-first proof

Sections 1–14 run offline against the synthetic fixtures in
`examples/` — no target, no network, no credentials. Outputs
there were captured from the real binary on 2026-12-10, except
section 7 (captured 2026-12-11); counts and verdicts are
deterministic, bench timing is machine-local. Sections 15–23
are the worked verification-first walkthrough on the local
labs (plant-canary, replay, verify-write, authz-matrix,
verify-action, similarity-bench, client-report), with expected
verdicts from the 2026-12-16 live proof and an honest-limits
section (§24) — local labs only, never a real target.
Section 25 is the offline client-deliverable chain
(taxonomy, negtest incl. `--workflow`, report-lint incl.
`--sarif`, soft200-judge, verify-pack, profile-diff) on
the bundled samples, plus the calibration corpora behind
the judges; see `docs/client-deliverables.md`. Sections
26–29 are the offline `round2-plan`, `menu`,
`evidence-index` and `permplan` walkthroughs. Every offline
command in this tutorial (§§1–14, the offline parts of
§§15/18, §§21–23 and §§25–29) was re-smoked against a fresh
binary on 2026-12-25; the live-lab
commands (§§15–20) were not re-run that evening — their
expected verdicts are the recorded 2026-12-16/17/21
proofs, and a lab that is down yields INCONCLUSIVE /
refusal, never a verdict.

Build once (Go 1.23+):

```sh
export PATH=$HOME/workspace/tools/go/bin:$PATH
cd go && go build -o /tmp/b0la-hunt3r ./cmd/b0la-hunt3r && cd ..
```

The sample scenario: alice owns things 42 and 44, bob owns thing
43, product 7 is public, and bob manages to read alice's thing 42
(see `examples/README.md`).

## 1. Signals roll-up

```sh
/tmp/b0la-hunt3r signals examples/sample-export.json
```

```text
Unified signal roll-up
  exchanges scanned: 9
  3 signal(s), 2 loud
  ! [fieldvis] GET /api/things/{id} sensitive_fields_exposed
      GET /api/things/{id} served sensitive-named field(s) secret — field names only are recorded here; whether they describe the caller or someone else needs the oracle
      fix if confirmed: return per-role response shapes (DTOs/serialisers) instead of the full record, and strip sensitive fields before the response leaves the data layer
  ! [piileak] GET /api/things/{id} piileak_secret_field
      served responses carry a secret field "secret"; 5 hit(s), identities alice, bob, statuses 200
      fix if confirmed: strip secrets from responses at the serialiser (DTOs, never the full record), rotate any credential that was served, and add a response-shape test that fails if a secret field reappears
    [piileak] GET /api/things/{id} piileak_pii_field
      served responses carry a personal-data field "owner_email"; 4 hit(s), identities alice, bob, statuses 200
      fix if confirmed: return per-role response shapes (DTOs/serialisers) instead of the full record, and strip personal data before the response leaves the data layer
  note: signals are not findings — the oracle confirms them (see DESIGN.md)
```

Two loud signals and one quiet one, each with the fix to
apply **if** the oracle confirms it. Signals are triage
questions, never findings. (Before the 2026-12-11
`pii-leak` module this sample showed 1 signal, 1 loud —
the roll-up grows as new inventory modules are added.)

## 2. HTML report

```sh
/tmp/b0la-hunt3r signals --html /tmp/report.html examples/sample-export.json
```

Same console output as step 1, plus a self-contained report at
`/tmp/report.html` (6,494 bytes for this sample on
2026-12-22; title
"B0LA-HUNT3R access-control triage report"). `--md` and
`--sarif` write the Markdown and SARIF forms the same way;
`--json` prints the machine-readable roll-up instead.

## 3. Header policy (opt-in header capture)

Recordings carry no headers unless capture was opted into
(`record --headers` / `import-har --headers`; names + presence
for every header, values only for an allowlist of policy
headers, Set-Cookie as attribute flags only with no cookie
name or value — see `security.md`). The bundled fixture shows
cache/CORS verdicts, hardening/cookie posture, and one
unjudgeable exchange:

```sh
/tmp/b0la-hunt3r header-policy examples/headerpolicy-sample-export.json
```

```text
Header-policy inventory (recorded header policy only)
  exchanges scanned: 4
  cache judged: 3, CORS judged: 1, hardening judged: 3, cookie judged: 1, frame CSP-only (unjudgeable): 0, unjudgeable (no header capture): 1
  header-policy signals: 5
  GET /api/account/profile [private_response_public_cache] (identities: alice, hits: 1)
    GET /api/account/profile answered an authenticated request with Cache-Control: public — a shared cache may store one identity's response and serve it to another; use no-store (or private) on authenticated data
  GET /api/data [cors_wildcard_with_credentials] (identities: alice, hits: 1)
    GET /api/data sent Access-Control-Allow-Origin: * with credentials allowed — allowlist exact trusted origins for credentialed CORS, never a wildcard
  GET /api/account/settings [session_cookie_missing_secure] (identities: bob, hits: 1)
    GET /api/account/settings set a session-like cookie without Secure — it can travel over plain http; add Secure (and __Host- prefix where possible) to session cookies
  GET /api/account/settings [session_cookie_missing_httponly] (identities: bob, hits: 1)
    GET /api/account/settings set a session-like cookie without HttpOnly — script can read it, so any XSS becomes session theft; add HttpOnly
  GET /api/account/settings [hsts_missing] (identities: bob, hits: 1)
    GET /api/account/settings answered over https with no Strict-Transport-Security — a downgrade to http is not prevented; send Strict-Transport-Security: max-age=31536000; includeSubDomains
  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)
```

The first two exchanges carry a full strong hardening set, so
only their cache/CORS shapes flag. The third is missing HSTS
and sets a session-like cookie (the `session_like` boolean was
computed from the cookie name at capture; the name itself is
never stored) without Secure/HttpOnly. Absent hardening
headers are judged only when capture was on — run it on
`examples/sample-export.json` (recorded without header
capture) and all 9 exchanges report as unjudgeable with
0 signals: absence without capture is never claimed as a
violation or as clean. One honest limit: a recorded
Content-Security-Policy suppresses the frame-protection
verdict, because the CSP value (and thus frame-ancestors) is
never stored; those exchanges count as "frame CSP-only".

## 4. Calibration

Score signals against seeded ground truth (the bundled pair is
deliberately imperfect, to show every cell of the matrix):

```sh
/tmp/b0la-hunt3r calibrate examples/calibrate-truth.json examples/calibrate-signals.json
```

```text
Signal calibration
  truth sha256: 935780f822e343a92f04e2fe29536954c06e913b4330d5501c8f96ac9d129765
  signals sha256: c6ade7ac83109b3dfa15800eb5757427add91ba1fe9dae181a7f5b1097fae2ed
  duplicate cases ignored: 0
  duplicate signals ignored: 0
  overall: TP 1, FP 1, FN 1, TN 1, precision 0.500, recall 0.500, F1 0.500
  adminpath: TP 1, FP 0, FN 1, TN 0, precision 1.000, recall 0.500, F1 0.667
  fieldvis: TP 0, FP 1, FN 0, TN 1, precision 0.000, recall n/a, F1 n/a [high noise]
  rebind: TP 0, FP 0, FN 0, TN 0, precision n/a, recall n/a, F1 n/a
  false positives: 1
    [fieldvis] GET /dashboard sensitive_fields_exposed (case dashboard-public-role) — role field is intended for the signed-in user
  false negatives: 1
    [adminpath] /api/admin/reports (case admin-missed) — seeded privileged route
  verdict mismatches: 0
  unlabelled signals: 1
    [rebind] POST /orders owner_id rebind_cross_identity_served — no ground-truth case; excluded from confusion matrix (loud=true)
  note: calibration scores signals against seeded truth; signals are not findings
```

The hashes pin exactly which truth/signals files produced the
score. Unlabelled signals are listed but excluded from the
confusion matrix — never silently counted either way.

## 5. Bench

```sh
/tmp/b0la-hunt3r bench --iterations 20 examples/sample-export.json
```

```text
Signals roll-up benchmark (offline, recorded traffic only)
  iterations: 20
  exchanges per iteration: 9
  signals per iteration: 3 (2 loud)
  total: 29.210 ms
  per iteration: 1.460 ms
  per exchange: 0.162 ms
  note: timing is local to this machine and run; counts are deterministic. Signals are not findings.
```

Your timings will differ; the counts (9 exchanges, 3 signals,
2 loud) must not.

## 6. Proof contract

Validate an evidence pack against the offline proof contract
(no replay is performed by this command — use `replay` /
`verify-write` for live cross-identity proof):

```sh
/tmp/b0la-hunt3r proof-contract examples/proof-contract-example.json
```

```text
Proof contract validation (offline, no replay)
  schema_version: 1
  oracle verdict: confirmed
  valid: pack meets the evidence-pack contract
```

The example pack is a fixture, not a real finding: it shows the
shape a confirmed finding's evidence must take (hashed
exchanges, canary marker hash, redaction attestation,
remediation) before anyone may call it proven.

## 7. The new inventory modules (2026-12-11)

The three newest modules each have a sample export in
`examples/` — run them the same way, offline:

```sh
/tmp/b0la-hunt3r pageable examples/pageable-sample-export.json
/tmp/b0la-hunt3r pii-leak examples/piileak-sample-export.json
/tmp/b0la-hunt3r search-filter examples/searchfilter-sample-export.json
```

```text
Unbounded-pagination inventory
  exchanges scanned: 4
  pagination signals: 3
  GET /api/v1/orders [pageable_deep_offset] (identities: alice, hits: 1)
    deepest offset requested was 20000, served 2xx; 1 hit(s), identities alice, statuses 200
  GET /api/v1/orders [pageable_large_page_served] (identities: alice, hits: 1)
    largest limit requested was 5000 records, served 2xx; 1 hit(s), identities alice, statuses 200
  GET /api/v1/orders [pageable_list_served_unpaged] (identities: alice, hits: 1)
    served a list of up to 11 items with no pagination parameter; 1 hit(s), identities alice, statuses 200
  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)
```

```text
Excessive-data-exposure inventory
  exchanges scanned: 3
  exposure signals: 5
  GET /api/v1/orders/{id} [piileak_pii_value_shape] (identities: alice, hits: 1)
    served responses carry card-shaped values; 1 hit(s), identities alice, statuses 200
  GET /api/v1/orders/{id} [piileak_pii_value_shape] (identities: alice, hits: 1)
    served responses carry email-shaped values; 1 hit(s), identities alice, statuses 200
  GET /api/v1/users/{id} [piileak_pii_field] (identities: alice, hits: 1)
    served responses carry a personal-data field "email"; 1 hit(s), identities alice, statuses 200
  GET /api/v1/users/{id} [piileak_pii_field] (identities: alice, hits: 1)
    served responses carry a personal-data field "role"; 1 hit(s), identities alice, statuses 200
  GET /api/v1/users/{id} [piileak_secret_field] (identities: alice, hits: 1)
    served responses carry a secret field "passwordHash"; 1 hit(s), identities alice, statuses 200
  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)
```

Values are never printed — only field names and shapes.
A card-shaped value is Luhn-checked in memory and dropped;
a masked value (`•••• 1234`) matches no shape and does not
flag (see `internal/piileak`).

```text
Expensive-search inventory
  exchanges scanned: 4
  search signals: 5
  GET /api/v1/products [searchfilter_deep_filter] (identities: alice, hits: 1)
    filter nested 3 levels deep, served 2xx; 1 hit(s), identities alice, statuses 200
  GET /api/v1/products [searchfilter_endpoint] (identities: alice, hits: 1)
    search-shaped endpoint served; 1 hit(s), identities alice, statuses 200
  GET /api/v1/products/search [searchfilter_endpoint] (identities: alice, hits: 2)
    search-shaped endpoint served; 2 hit(s), identities alice, statuses 200
  GET /api/v1/products/search [searchfilter_sort_served] (identities: alice, hits: 1)
    sort parameter "sort" served; 1 hit(s), identities alice, statuses 200
  GET /api/v1/products/search [searchfilter_wildcard] (identities: alice, hits: 1)
    wildcard or empty search term served; 1 hit(s), identities alice, statuses 200
  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)
```

All three feed the `signals` roll-up the same way — the
crAPI recording grew from 34 to 54 signals when they were
added, with the loud count unchanged at 7.

## 8. Nine more inventories (2026-12-12)

Race conditions, request amplification, path
normalisation, CSRF defences, cache poisoning,
parameter pollution, gRPC and SOAP surface, and
rate-limit posture — same offline pattern, sample export
each:

```sh
/tmp/b0la-hunt3r race-guard examples/raceguard-sample-export.json
/tmp/b0la-hunt3r amplify examples/amplify-sample-export.json
/tmp/b0la-hunt3r path-norm examples/pathnorm-sample-export.json
/tmp/b0la-hunt3r csrf-guard examples/csrfguard-sample-export.json
/tmp/b0la-hunt3r cache-poison examples/cachepoison-sample-export.json
/tmp/b0la-hunt3r hpp examples/hpp-sample-export.json
/tmp/b0la-hunt3r grpc-guard examples/grpcguard-sample-export.json
/tmp/b0la-hunt3r soap-guard examples/soapguard-sample-export.json
/tmp/b0la-hunt3r rate-limit examples/ratelimit-sample-export.json
```

What to look for: a one-time operation succeeding twice
(`raceguard_duplicate_success`), many operations packed
into one HTTP request (`amplify_large_batch`,
`amplify_sensitive_alias`), a non-canonical path spelling
served where the canonical was refused
(`pathnorm_variant_served_canonical_refused`), a
cookie-auth state change with no CSRF defence
(`csrf_no_defence_observed`), an unkeyed header on a
shared-cacheable response
(`cachepoison_unkeyed_cacheable`), and a security
parameter arriving twice with different values
(`hpp_security_param_duplicated`). On the saved lab
recordings these add two quiet coupon-surface signals on
crAPI (56 total, loud still 7) and nothing on Juice Shop —
see `labs/verification/`.

## 9. Session, injection and override shapes (2026-12-12 extra)

Three more inventories from the extra session, same
offline pattern, sample export each:

```sh
/tmp/b0la-hunt3r session-fix examples/sessionfix-sample-export.json
/tmp/b0la-hunt3r inject-mark examples/injectmark-sample-export.json
/tmp/b0la-hunt3r method-override examples/methodoverride-sample-export.json
```

What to look for: a pre-auth session cookie surviving
login with no rotation (`sessionfix_no_rotation`), a
NoSQL operator accepted at login
(`injectmark_operator_accepted`), and a DELETE tunnelled
through a GET `_method` parameter
(`methodoverride_mutating_tunnel`). On the saved lab
recordings all three observe nothing — no login/logout
exchanges, probes or override carriers were recorded
there.

## 10. Parameter types and SRI (2026-12-12 extra, later)

```sh
/tmp/b0la-hunt3r param-type examples/paramtype-sample-export.json
/tmp/b0la-hunt3r sri examples/sri-sample-export.json
```

What to look for: an operator object served
(`paramtype_operator_object`), one parameter in two type
families (`paramtype_multi_type`), and a cross-origin
script with no integrity hash
(`sri_script_no_integrity`).

## 11. Login forms (2026-12-12 extra, later)

```sh
/tmp/b0la-hunt3r login-form examples/loginform-sample-export.json
```

What to look for: an https page whose form action
downgrades to http (`loginform_action_downgrade`) and a
password form submitted via GET
(`loginform_password_via_get`).

## 12. Iframe framing (2026-12-12 extra, later)

```sh
/tmp/b0la-hunt3r frame-guard examples/frameguard-sample-export.json
```

What to look for: a cross-origin iframe without a
sandbox (`frameguard_cross_origin_unsandboxed`) and the
allow-scripts + allow-same-origin escape combo
(`frameguard_sandbox_escape_combo`).

## 13. Referrer leakage (2026-12-12 extra, later)

```sh
/tmp/b0la-hunt3r referrer-leak examples/referrerleak-sample-export.json
```

What to look for: a reset-token URL loading
cross-origin subresources
(`referrerleak_sensitive_url_cross_origin`).

## 14. Cookie name prefixes (2026-12-12 extra, later)

```sh
/tmp/b0la-hunt3r cookie-prefix examples/cookieprefix-sample-export.json
```

What to look for: a __Host- cookie missing Secure and
Path=/ (`cookieprefix_host_violation`), a __Secure-
cookie missing Secure, and a wrong-case __HOST- prefix
(`cookieprefix_case_mismatch`) — browsers match
prefixes case-sensitively, so the last one earns no
protection at all. Cookie names and values are never
recorded; only the prefix category and attribute flags.

## 15. Verification-first walkthrough (2026-12-16)

Sections 1–14 are offline signal triage. This section is
the proof core: plant a canary as the owner, replay as a
second identity, and let a deterministic oracle — never
status, size or timing similarity — decide. Every command
below was checked against the built binary's usage output
on 2026-12-16, and every expected verdict is taken from
`labs/verification/live-proof-2026-12-16.md` (similarity
and client-report numbers were re-run the same day; see
§§21–22). If your run disagrees with the expected
verdict, report the disagreement — do not re-run until it
agrees.

Local labs only: Juice Shop on `127.0.0.1:3000`, crAPI
behind nginx on `127.0.0.1:8888` (community on `:8087`),
owned identities alice/bob in the gitignored
`labs/identities.lab.yaml` and
`labs/identities.juice.lab.yaml`. Never run these against
a real target. The labs must already be running and
alice/bob provisioned (see `labs/README.md`; a VM restart
wipes both lab databases and `labs/reprovision.py`
recovers them). Scope is localhost by default on every
proof command; `--allow host,host` adds only hosts you
are authorised to test, and every state-changing command
refuses without the explicit `--allow-writes` opt-in.

First confirm the identities files load — names only,
auth values are never printed:

```sh
/tmp/b0la-hunt3r validate-config labs/identities.juice.lab.yaml
/tmp/b0la-hunt3r validate-config labs/identities.lab.yaml
```

```text
Config OK
  identities: 3
  - alice: auth header names [Authorization], cookie names [(none)]
  - bob: auth header names [Authorization], cookie names [(none)]
  - admin: auth header names [Authorization], cookie names [(none)]
  (names only — auth values are never printed)
```

The crAPI file prints the same shape with 2 identities
(alice/bob, no admin). The Juice Shop `admin` identity
(the lab's seeded admin, added 2026-12-17) is the §19
baseline; on 2026-12-16 neither file had one, which is
why the first live proof has no BFLA row.

Exit codes, per command (they are not uniform, so do not
script against a single table without checking):

| Command | 0 | 1 | 2 | 3 |
|---|---|---|---|---|
| `plant-canary` | planted + read-back verified | create/export failure | usage/safety refusal | object may exist, marker not saved — clean up manually |
| `replay` | no reportable finding | reportable finding(s) | usage/safety refusal | — (inconclusive rows still exit 0; read the summary line) |
| `verify-write` | not confirmed | reportable (confirmed twice) | usage/safety refusal | candidate (confirmed once) or inconclusive |
| `verify-action` | not confirmed | reportable | refusal, no traffic | inconclusive |
| `authz-matrix` | nothing reportable/candidate/inconclusive | reportable finding(s) | refusal, no traffic | candidate(s) or inconclusive row(s) |
| `similarity-bench` | done | — | usage refusal | — |
| `client-report` | report written | write failure | usage/input refusal | — |

### 15.1 Plant a canary (Juice Shop address)

```sh
/tmp/b0la-hunt3r plant-canary \
  --identities labs/identities.juice.lab.yaml \
  --owner alice --allow-writes \
  --create-url http://127.0.0.1:3000/api/Addresss \
  --create-body '{"country":"Labland","fullName":"Alice {{marker}}","mobileNum":3001234567,"zipCode":"12345","streetAddress":"1 {{marker}} Street","city":"Lab City","state":"Lab State"}' \
  --read-url 'http://127.0.0.1:3000/api/Addresss/{{id}}' \
  --marker-file /tmp/tutorial-juice-marker.txt \
  --out-export /tmp/tutorial-juice-alice.json
```

`{{marker}}` is replaced with a fresh 128-bit marker and
`{{id}}` with the create response's JSON `id`
(`--create-method` defaults to POST; PUT is the other
accepted value). The marker file (mode 0600) is written
only after the owner read-back proves the marker is
stored; an existing marker file refuses unless `--force`.
Expected first line, then the object id and the marker
SHA-256 — the raw marker never prints:

```text
Canary planted and verified by owner read-back
  owner: alice  create: POST http://127.0.0.1:3000/api/Addresss -> <status>  read-back: GET <read-url> -> <status>
  object id: <id printed here>
  marker sha256: <hash> (raw marker in the marker file, mode 0600)
  owner export written (feed it to: replay --owner alice --as <label>)
```

Note the printed id as `ADDR_ID` for §§17–18; in the
2026-12-16 live run the planted address was id 7. The
output lines above deliberately do not echo the marker
or export paths (paths are operator-chosen and stay out
of logs); `--out-export <export.json>` is listed in the
binary usage and `docs/cli-catalogue.md` (wave 20D —
earlier usage lines omitted this real, accepted flag).
Remaining accepted-but-unlisted flags to know as an
operator: `authz-matrix --workers` / `--md-out` /
`--store` (§18) and `verify-write --json-out` (§17).
Report any further drift rather than guessing flags.

Plant canaries as leaf resources with no dependent
records: a vulnerable DELETE may cascade, restore covers
the canary object itself, and the tool cannot roll back
a target's database.

## 16. Read proof with `replay`

`replay` re-sends the owner's recorded requests as the
second identity, twice (second clean run), and judges
each pair. On a candidate confirmation it also runs a
reflection control, an unauthenticated public-access
control and a cache-leak fresh-conditions control before
anything is reportable. `--baseline-export <file>`
(repeatable) supplies the accessed-as identity's own
recorded responses so values bob already legitimately
sees are downgraded; a baseline file with no exchanges
labelled as that identity refuses the run. Non-destructive
methods only unless `--allow-writes` is given.

### 16.1 Private-value proof — CONFIRMED (crAPI vehicle)

No canary is needed when the owner's recorded response
carries a private value: sensitive-field / email-shaped
values are extracted from the owner's response
(request-reflected values excluded) and the proof is
bound into the evidence pack by SHA-256, never stored
raw.

```sh
/tmp/b0la-hunt3r replay \
  --identities labs/identities.lab.yaml \
  --owner alice --as bob \
  --out-dir /tmp/tutorial-evidence \
  labs/verification/live-2026-12-16/crapi-alice-export.json
echo "exit: $?"
```

Expected (2026-12-16 live proof): **CONFIRMED**
(`owner_private_value_match`, field `email`), reproduced
on the second clean run, reflection/public/cache controls
passed, unauthenticated control 401, exit 1. Bob
replaying alice's
`GET /identity/api/v2/vehicle/{uuid}/location` received
her coordinates and email; alice's own read was 200 with
the same data. The evidence pack in `--out-dir` holds
`evidence-pack.json`, `report.md`, `report.html`,
`report.sarif` and `replay.sh` (credential via an
environment placeholder, never stored).

### 16.2 Canary proof — CONFIRMED mechanically, downgraded by the analyst

The same command proves a planted marker. On crAPI
community, `plant-canary` as alice created a post via
`POST /community/api/v2/community/posts` (200, owner
read-back verified, post `HvYimGUeUTgx7Pb8TmDQwR`), and:

```sh
/tmp/b0la-hunt3r replay \
  --identities labs/identities.lab.yaml \
  --owner alice --as bob \
  --out-dir /tmp/tutorial-community-evidence \
  labs/verification/live-2026-12-16/crapi-community-alice-export.json
```

returned tool verdict **CONFIRMED**
(`canary_marker_match` at `$.content`, second clean run
reproduced, unauthenticated control 401, reflection
control clean). That is **not** a reportable BOLA, and
the tutorial would be lying if it stopped there: a
community forum post is shared content by design — bob
receives the identical marker-bearing post in the
authenticated `GET /community/api/v2/community/posts/recent`
feed. Cross-identity visibility of content the owner
voluntarily posted to a shared audience proves shared
access, not an authorization failure. The oracle cannot
know an object's intended audience; the operator must,
before planting and again before reporting. No private
crAPI community object was found to plant on.

### 16.3 Defended read — NOT_CONFIRMED (Juice Shop address)

Replay the export from §15.1 as bob:

```sh
/tmp/b0la-hunt3r replay \
  --identities labs/identities.juice.lab.yaml \
  --owner alice --as bob \
  /tmp/tutorial-juice-alice.json
```

Expected (live proof): bob refused (400),
**NOT_CONFIRMED**, second run enforced, exit 0. A refusal
is a result, not a failed run — record it as defended
for that endpoint/method, not as "the app is safe".

One more honest negative from the same day: crAPI
`GET /workshop/api/shop/orders/{id}` returned the order
(owner email + phone) to bob **and** unauthenticated.
That is broken authentication / public exposure, not
BOLA, and the public-access control correctly refuses to
call it BOLA. Report it as its own class or not at all.

## 17. Write proof with `verify-write`

A write has no marker in the response, so the proof is
the owner's view before vs after the other identity's
write (canonical hash, volatile fields stripped — a
timestamp bump never confirms). The tool refuses unless
the owner's pre-state actually contains the canary
marker: real user data is never a write target. A
pre-state stability double-read makes a
background-mutated object INCONCLUSIVE with no write
sent; re-run in a quiet window instead of forcing a
verdict.

```sh
ADDR_ID=<id printed by plant-canary in §15.1>
/tmp/b0la-hunt3r verify-write \
  --identities labs/identities.juice.lab.yaml \
  --owner alice --as bob --allow-writes \
  --marker-file /tmp/tutorial-juice-marker.txt \
  --read-url http://127.0.0.1:3000/api/Addresss/$ADDR_ID \
  --write-method PUT \
  --write-url http://127.0.0.1:3000/api/Addresss/$ADDR_ID \
  --write-body '{"streetAddress":"pwned by bob"}' \
  --restore-method PUT \
  --restore-url http://127.0.0.1:3000/api/Addresss/$ADDR_ID \
  --restore-body '{"country":"Labland","fullName":"Alice {{marker}}","mobileNum":3001234567,"zipCode":"12345","streetAddress":"1 {{marker}} Street","city":"Lab City","state":"Lab State"}' \
  --out-dir /tmp/tutorial-write-evidence
echo "exit: $?"
```

Expected (live proof, address 7): **CONFIRMED** on two
clean runs with cleanup verified, exit 1, and a
`REPORTABLE FINDING` line. Bob's PUT rewrote alice's
`streetAddress` and transferred ownership (`UserId`
became bob's; alice's list was empty and her read 400) —
the proof is that owner before/after view, never the
bare 200. `--json-out <file>` additionally writes the
one-row JSON summary (also accepted, also missing from
the usage line).

The DELETE variant is the defended contrast — drop
`--write-body` and the `--restore-*` flags and use
`--write-method DELETE` on the same URLs. Live result:
**NOT_CONFIRMED**, owner post-state identical, marker
intact, cleanup verified — that address DELETE stayed
defended on every live run. Live delete confirmation
itself landed later, on other objects (§17.1,
2026-12-21: feedback + basket-item DELETE CONFIRMED
twice; card and crAPI video DELETE defended), so claim
delete proof only for the objects that actually
confirmed. And know the
candidate rule before you need it: a confirmed delete
with no restore cannot get a second clean run, so it
exits 3 as a `CANDIDATE` until you re-plant a fresh
canary and reproduce it. Cleanup failure is printed
loudly for the same reason — a leftover canary in a
client environment is a finding we introduced.

### 17.1 Markerless delete (no plantable marker)

Some owned objects carry no text field for a canary —
a Juice Shop basket item is the live example. Proof
then is a composite object token plus a surviving
control token in the owner's list view, DELETE only,
second fresh object for a reportable verdict:

```sh
/tmp/b0la-hunt3r verify-write \
  --identities labs/identities.juice.lab.yaml \
  --owner alice --as bob --allow-writes \
  --read-url http://127.0.0.1:3000/rest/basket/<basket-id> \
  --write-method DELETE \
  --write-url http://127.0.0.1:3000/api/BasketItems/<item-1> \
  --object-token '"BasketItem":{"ProductId":1,"BasketId":<basket-id>,"id":<item-1>' \
  --control-token '"BasketItem":{"ProductId":3,"BasketId":<basket-id>,"id":<control-item>' \
  --second-write-url http://127.0.0.1:3000/api/BasketItems/<item-2> \
  --second-object-token '"BasketItem":{"ProductId":2,"BasketId":<basket-id>,"id":<item-2>'
```

Live 2026-12-21: CONFIRMED twice, REPORTABLE, cleanup
verified. The same shape is a matrix kind
(`"kind": "markerless-delete"`, see
`examples/authz-matrix-markerless-plan.json`).

## 18. Every method at once: `authz-matrix`

One plan file, one table — the partial fix (read patched,
write/delete forgotten) shows at a glance. The live Juice
plan (`labs/verification/live-2026-12-16/juice-matrix-plan.json`)
is two checks against address 7: `put-other-address`
(PUT with restore) and `delete-other-address` (DELETE,
no restore). Copy it and replace `7` with your `ADDR_ID`
if your plant got a different id, lint it offline, then:

```sh
/tmp/b0la-hunt3r plan-lint labs/verification/live-2026-12-16/juice-matrix-plan.json
/tmp/b0la-hunt3r authz-matrix \
  --identities labs/identities.juice.lab.yaml \
  --owner alice --as bob --allow-writes \
  --marker-file /tmp/tutorial-juice-marker.txt \
  --plan labs/verification/live-2026-12-16/juice-matrix-plan.json \
  --json-out /tmp/tutorial-matrix.json \
  --md-out /tmp/tutorial-matrix.md
echo "exit: $?"
```

`plan-lint` on this plan warns twice (exit 3): the DELETE
has no settle polling (`post_reads<2`, so an
eventually-consistent delete can read back present once
and judge NOT_CONFIRMED) and no `restore_url`, so a
confirmed delete would be candidate only — that second
warning is the §17 candidate rule arriving early,
offline. Expected matrix rows (live proof): the
PUT row CONFIRMED and reportable with cleanup verified,
the DELETE row NOT_CONFIRMED with cleanup verified,
exit 1. One stale artefact to recognise: the saved
`juice-matrix.json` labels the PUT row's class
`object_delete`, from before the same-day fix that made
the class follow the method (PUT/PATCH gone =
`object_write`). Quote the verdicts from that file, not
its class label. `examples/authz-matrix-plan.json` is
the generic three-check shape (PUT/PATCH/DELETE against
`http://127.0.0.1:8888/notes/42`) for adapting to a new
target; its ids and paths are placeholders, not a lab
that exists.

`--workers N` (1–16) runs checks concurrently, but only
across **separate** canary objects (per-check
`marker_file`); checks against one object stay
sequential (default 1) or parallel writes corrupt each
other's pre/post state. The shared rate limiter still
bounds traffic either way.

If the canary object (or function) is legitimately
shared with the accessed-as identity, declare it per
check with `"shared_with": ["bob"]`. When the list
names the accessed-as identity (function checks: the
low-privilege identity), the row downgrades to
INCONCLUSIVE/`shared_baseline`, never reportable, and
no traffic is sent for that check — a sharee's
legitimate access is indistinguishable from BOLA/BFLA
by response alone. Naming only other identities
changes nothing, and a label not in the identities
file refuses the whole plan before traffic (a typo
must not silently leave the false positive in place).

### 18.1 Function checks inside the matrix

A plan check with `"kind": "function"` runs the §19
function-level probe and lands as one matrix row
(`kind: "function"`, class `function_level` when
confirmed), so object-level and function-level
enforcement sit in one table. The admin baseline
defaults to the matrix `--owner` and the low-privilege
identity to `--as`; a check may name its own `admin`/`as`
labels from the identities file:

```json
{"checks": [
  {"name": "admin-users-as-bob", "kind": "function",
   "admin": "admin",
   "url": "http://127.0.0.1:8888/admin/users",
   "method": "GET",
   "expect_contains": "<private value only admin sees>"},
  {"name": "create-widget-as-bob", "kind": "function",
   "admin": "admin", "method": "POST",
   "url": "http://127.0.0.1:8888/admin/widgets",
   "body": "{\"name\":\"{{marker}}\"}",
   "verify_url": "http://127.0.0.1:8888/admin/widgets-list",
   "restore_method": "DELETE",
   "restore_url": "http://127.0.0.1:8888/admin/widgets/{{marker}}"}
]}
```

Lint it before any traffic (`plan-lint` on exactly this
plan prints `OK (2 checks, no problems)`), then run it
through `authz-matrix` like any other plan. Before the
matrix sends anything, every function check's admin/as
labels, declared roles and URL scope are pre-checked as
a batch: a mislabelled plan refuses whole (exit 2),
never halfway through. Proof shapes match `verify-action`:
`expect_contains`/`expect_absent` (with `verify_url` and
a `restore_*` reset for fixed effects), `{{marker}}`
templating with `verify_url`, or the marker file as the
canary only the admin baseline serves. This shape is
verified against test labs (vulnerable CONFIRMED/
reportable, defended NOT_CONFIRMED); the matrix shape
itself has **not** been run on the live labs — §19's
live BFLA proof used standalone `verify-action`, and
the crAPI identities file still has no admin.

## 19. Function-level proof with `verify-action` (BFLA)

`verify-action` is the vertical sibling: a low-privilege
identity reaches a privileged function. The request runs
as the admin baseline first (it must succeed and exhibit
the proof — a failed baseline stops the probe before any
low-privilege traffic), then as the low-privilege
identity, unauthenticated, against a reflection control,
and low-privilege a second clean time.

On 2026-12-16 this section was a refusal: neither lab
identities file had an admin, and mislabeling alice as
admin would have proved nothing. That blocker closed
2026-12-17 — Juice Shop's seeded admin was logged in
once and recorded as the `admin` identity in the
gitignored juice file (token never printed) — and the
live run confirmed BFLA
(`labs/verification/live-proof-2026-12-17.md`,
re-confirmed 2026-12-20):

```sh
/tmp/b0la-hunt3r verify-action \
  --identities labs/identities.juice.lab.yaml \
  --admin admin --as bob \
  --url http://127.0.0.1:3000/api/Users \
  --expect-contains admin@juice-sh.op
echo "exit: $?"
```

Expected (live proof): admin baseline 200 with proof
present, bob 200 with proof present on both clean runs,
unauthenticated 401, reflection control clean —
**CONFIRMED** `function_level`, exit 1. A regular user
listing every account including the admin is API5:2023
broken function-level authorization; the fix is a
server-side role check on the function, not an
ownership scope. If the lab is down, the admin baseline
fails first and the verdict is INCONCLUSIVE
(`admin_baseline_failed`, exit 3) with no low-privilege
traffic sent — a bob-only result must never be promoted
to BFLA. The crAPI file still has no admin identity.

The two proof shapes are
(templates from `docs/write-verification.md` — adapt the
URLs, do not expect these exact routes on the labs):

```sh
# Read proof: a canary/private value only the admin serves
/tmp/b0la-hunt3r verify-action \
  --identities identities.yaml --admin admin --as bob \
  --url http://127.0.0.1:8888/admin/users \
  --marker-file ./admin-canary.txt \
  --out-dir ./evidence

# State proof: privileged effect in an admin read-back.
# {{marker}} plants a fresh canary per leg, so the admin
# baseline cannot contaminate attribution.
/tmp/b0la-hunt3r verify-action \
  --identities identities.yaml --admin admin --as bob \
  --method POST --url http://127.0.0.1:8888/admin/widgets \
  --body '{"name":"{{marker}}"}' \
  --verify-url http://127.0.0.1:8888/admin/widgets-list \
  --restore-method DELETE \
  --restore-url 'http://127.0.0.1:8888/admin/widgets/{{marker}}' \
  --allow-writes --out-dir ./evidence
```

Rules that never bend: served-but-unproven is
INCONCLUSIVE, refused is NOT_CONFIRMED, proof visible
unauthenticated is public access (INCONCLUSIVE here, its
own bug), and a fixed effect value
(`--expect-contains`/`--expect-absent`) without a
`--restore-*` reset refuses before traffic. Optional
identity role tags (`role: admin|user|anonymous` in the
identities file; absent means `user`, unknown role is a
load error) make the tool refuse when `--admin` is not
declared admin or `--as` is — operator metadata, never
proof; the target's behaviour still decides.

## 20. Reading a verdict

| Verdict | Meaning | Operator action |
|---|---|---|
| `CONFIRMED`, reportable | Proof token/effect under the other identity, controls clean, reproduced on a second clean run | Report it, with the evidence pack; still apply the §16.2 intended-audience check |
| `CONFIRMED`, candidate | Confirmed once, no second clean run possible (e.g. delete without restore) | Re-plant, reproduce, then report — never report the candidate |
| `NOT_CONFIRMED` | Refused, or owner post-state identical | Record as defended for that endpoint/method only |
| `INCONCLUSIVE` | Public access, reflection, cache shape, unreadable/unstable state, or served-but-unproven | Name the reason; fix the setup or report the different bug it actually is |

Finding classes stay separate (`object_read`,
`field_stripped_read`, `object_write`, `object_delete`,
`state_transition`, `cache_leak`, `function_level`) —
a cache leak or a public endpoint is not a missing
ownership check, and merging them inflates the report.

## 21. Why not similarity? `similarity-bench`

Offline, no labs needed:

```sh
/tmp/b0la-hunt3r similarity-bench --iterations 20
```

Expected summary lines (deterministic counts; the timing
line is machine-local and will differ):

```text
Verdict benchmark: similarity baseline vs deterministic oracle (offline, synthetic + recorded-shape cases)
  cases: 30 (10 ground-truth vulnerable, 20 not reportable BOLA)
  similarity baseline: TP 6, FP 11, FN 4, TN 9, indeterminate 2, precision 0.353 [Wilson 95% CI 0.173-0.587], recall 0.600 [Wilson 95% CI 0.313-0.832], F1 0.444, flags/TP 2.833
  deterministic oracle: TP 9, FP 0, FN 1, TN 10, indeterminate 10, precision 1.000 [Wilson 95% CI 0.701-1.000], recall 0.900 [Wilson 95% CI 0.596-0.982], F1 0.947, flags/TP 1.000
```

Read the per-case rows, not just the totals: the
similarity baseline calls identical public/reflected/
cache bodies "Bypassed!" at similarity 1.000 (threshold
tuning cannot fix that shape — 0.75 and 0.95 score
identically) and misses a marker in a 403 error body,
while the oracle misses a vulnerable read with no proof
token (a base64-encoded marker now confirms), and stays
indeterminate on 10 negative shapes instead of calling
them findings or clean. The baseline is an
Autorize-equivalent reimplementation — **not** Autorize,
not Burp; live-lab Autorize itself was not run, the
corpus is adversarially weighted, and corpus precision
is not field precision. Full record:
`labs/verification/similarity-bench-2026-12-16.md`.

## 22. The client deliverable: `client-report`

Aggregate evidence packs (plus an optional
`authz-matrix --json-out` file) into one report —
Markdown by default, `--format html` for standalone HTML:

```sh
/tmp/b0la-hunt3r client-report \
  --title "Access-control audit — local lab demo" \
  --client "Local lab" --date 2026-12-16 \
  --owner alice --as bob \
  --matrix labs/verification/live-2026-12-16/juice-matrix.json \
  --format md --out /tmp/tutorial-client-report.md \
  labs/verification/live-2026-12-16/evidence/evidence-pack.json
```

```text
client report written (1 confirmed finding(s), 2 matrix check(s))
```

The output line above is current (re-run 2026-12-22,
wave 20D): it counts confirmed findings and matrix
checks and does not echo the `--out` path. Inside: an
executive summary counting **only** CONFIRMED,
contract-valid packs (here 1 high, class `object_read`
derived from the pack — the contract has no class field,
and the report labels it derived), highest confirmed
severity, a plain-language "what this means" (proven
capability against test objects, not evidence real user
data was accessed), fix-first order, still-open buckets
and a recommended decision; then the matrix as coverage
(2 checks: 1 reportable, 1 not confirmed — never added to
the confirmed count, since a row and a pack may be the
same issue), per-finding hash-only proof summary,
comparison matrix, remediation and retest instructions,
a priority-ordered fix-recommendations table with the
closure rule (retest passes twice under clean controls),
plus methodology, scope and limitations. Non-confirmed
packs are listed as triage, exact duplicates count once,
a contract-invalid pack refuses the whole report, and
operator-supplied strings are scrubbed before emission so
a hand-edited pack cannot smuggle a raw marker, token or
private value into the deliverable. If matrix rows are
reportable but no packs are supplied, that gap is flagged
on the face of the report instead of silently counting
rows as findings.

## 23. GraphQL paths + benchmark seal (2026-12-18)

One GraphQL object is reachable many ways — direct
field, `node(id:)` refetch, nested fields, mutation
payloads — and the ownership check often lives on one
path, not on the object. `gql-paths` turns a recording
into the probe plan (planning only, no traffic):

```sh
/tmp/b0la-hunt3r gql-paths examples/graphql-sample-export.json
```

Delete-like mutations and node refetch sort first,
every path carries its safety class (state-changing =
canary + `--allow-writes` only) and the deterministic
proof it needs, and the read paths render as one
aliased query to run as the other identity. A served
path is a signal; canary/oracle proof reproduced
twice decides. Delete judging itself refuses the
ambiguous shapes — owner 401/429/3xx/empty post-states,
write-refused-but-changed attribution, already
soft-deleted baselines — and recognises the GraphQL
`data: {node: null}` delete shape; see
`docs/write-verification.md`.

For the Week 6 Autorize benchmark, `bench-manifest`
validates and seals the case set before either tool
runs (unlabelled/duplicate/one-sided ground truth is
refused) and scores external labels (`Bypassed!` /
`Is enforced!` / `Is enforced??`) against it:

```sh
/tmp/b0la-hunt3r bench-manifest examples/bench-manifest-sample.json autorize-style=examples/bench-verdicts-sample.json
```

Preparation only: real Autorize/Burp has not been
run, and no number from the sample is a result.
Protocol: `docs/autorize-benchmark-protocol.md`.
`autorize-import` (CLI 189, 2026-12-19) normalises an
Autorize-style CSV/JSON export into the arm-label JSON
above, indeterminate preserved, ambiguous or
credential-carrying exports refused whole. With
`--truth examples/autorize-ground-truth-sample.json`
(2026-12-20) it also scores verdicts against sealed
labels — uncertain neither correct nor a false
positive, missing never-judged, extra excluded.
With `--truth-from-manifest
examples/bench-manifest-sample.json --emit-truth`
(2026-12-20 evening) it derives the labels from the
sealed bench manifest itself and prints the SHA-256
ground-truth seal to stderr — record the seal before
running either tool.

GraphQL live judging (2026-12-19, extended 2026-12-20
evening to 14 read paths + delete + update = 16 judged
paths) is proven in the controlled local lab —
`gql-live --mode partial` shows the direct resolver
and its alias defended while forgotten `node(id:)`,
directive/batch/search reads, `deleteDocument` and
the second-identifier `updateDocument` still confirm.
Delete judging likewise: `delete-live --all` (CLI 190)
runs 18 controlled DELETE shapes — vulnerable/
tombstone/async confirm, defended/lying-204 do not,
systematic refusals (401/429/5xx) are inconclusive,
never "enforced". Self-built labs: engine proof, not
a third-party result. Detail:
`docs/graphql-live-lab.md`.

## 24. Honest limits

What this walkthrough does **not** establish, stated
plainly so nobody over-claims from it:

- **Proven live:** read BOLA on crAPI (private-value,
  §16.1, 2026-12-16), write BOLA on Juice Shop (PUT,
  §17, 2026-12-16, re-confirmed 2026-12-17/18/20), and
  BFLA on Juice Shop (`GET /api/Users` as a regular
  user against the seeded-admin baseline, §19,
  2026-12-17, re-confirmed 2026-12-20), and delete on
  Juice Shop (feedback + basket-item DELETE, §17.1,
  2026-12-21; address/card DELETE and crAPI
  community-post/video PUT/DELETE stayed defended).
  GraphQL read/write/delete judging is proven in the
  controlled local lab only (2026-12-19/20). **Not
  proven on a third-party lab:** GraphQL confirmation
  and the live Autorize benchmark (§21 is an offline
  reimplementation baseline).
- **The oracle is mechanical.** It cannot know an
  object's intended audience (§16.2 shared forum post),
  so a CONFIRMED verdict still needs the operator's
  audience check before it is a finding. The same applies
  to private values: extraction covers sensitive-field /
  email-shaped values from the owner's recorded response,
  so a private value in another shape, no proof token at
  all can be a real leak the oracle honestly misses
  (§21) — absence of CONFIRMED is
  not proof of safety.
- **Controls downgrade, they do not erase.** Public
  access, reflection and cache shapes come back
  INCONCLUSIVE with their own class; the crAPI order
  endpoint (§16.3) is a real exposure that must be
  reported as broken authentication, not quietly dropped
  because it is not BOLA.
- **Coverage is what you planted and replayed.**
  alice/bob (plus the §19 admin baseline), the
  endpoints in your exports/plans, the methods in your
  matrix. A NOT_CONFIRMED row defends
  that check, not the application; signals (§§1–14) are
  triage questions that still need this proof core, and
  the signal roll-up growing is not findings growing.
- **Lab state is fragile and local.** Identities expire,
  a VM restart wipes the lab databases, crAPI community
  binds `*:8087` (used via loopback, but the socket is
  not loopback-only), and the saved 2026-12-16 artefacts
  carry one stale class label (§18). Re-provision, re-plant
  and re-verify rather than quoting old runs as current.
- **Cleanup is verified, cascades are not.** Restore
  covers the canary object; dependent records a
  vulnerable DELETE cascades into are outside the tool's
  rollback, which is why canaries go on leaf resources.
- **No severity/CVSS claim is made for you.**
  `client-report` carries the pack's severity and says
  so; judging impact in a real engagement is the
  operator's job, as is the licensing decision that
  still gates v1.0 (see `docs/release-checklist.md`).

## 25. Client deliverables: taxonomy → negtest → report-lint → verify-pack → profile-diff (2026-12-22)

Offline, on confirmed findings only — classification and
regression tests never create a finding. First label
each finding's operational family (the sample's fifth
descriptor is shared-by-design and comes back
unclassified/downgraded, never forced into a family):

```sh
/tmp/b0la-hunt3r taxonomy examples/taxonomy-findings-sample.json
echo "exit: $?"
```

Expected: `BOLA taxonomy (5 findings)` — direct-object
(medium), action-level (high), graphql-global-id
(medium), vertical-function (high), unclassified/info
with `downgraded: shared by design` — then
`Summary: total=5 classified=4 unclassified=1
shared_by_design=1`, exit 0. `--json` prints the same
classifications plus summary machine-readably; usage or
input errors exit 2.

Next, turn confirmed findings into the negative
authorization regression suite the client drops into CI
(unauthenticated refused, cross-identity refused with
the canary absent, owner still succeeds):

```sh
/tmp/b0la-hunt3r negtest --out-dir /tmp/negtest-suite \
  examples/negtest-findings-sample.json
echo "exit: $?"
```

Expected: `Negative authorization suite: 2 case(s)`
listing `bola_negative_test.go`, `bola_negative.sh`
and `bola_negative_manifest.json`, exit 0. Existing
artefacts are never overwritten without `--force`
(refusal, exit 2, nothing half-written); `--json`
prints only the case count and file names. Tokens and
canary values are read by the generated suite from the
environment at run time — they never enter the input
file or the generated code.

Add `--workflow` (usage:
`negtest --out-dir <dir> [--workflow] [--force] [--json] <findings.json>`)
to also generate the GitHub Actions workflow that runs
the suite in CI:

```sh
/tmp/b0la-hunt3r negtest --out-dir /tmp/negtest-suite-workflow \
  --workflow examples/negtest-findings-sample.json
echo "exit: $?"
```

Expected: the same 2 cases, with a fourth artefact
`bola-negative.yml` listed (all four files mode 0600),
exit 0. The command writes only the base name into
`--out-dir`; you place it at
`.github/workflows/bola-negative.yml` in the target
repository. Its header lists the repository secrets to
configure first (for this sample
`BOLA_NEGTEST_BASE_URL`, the per-case
`BOLA_NEGTEST_CANARY_*` names and
`BOLA_NEGTEST_TOKEN_ALICE` / `BOLA_NEGTEST_TOKEN_BOB`),
pointing at a staging/lab target with dedicated test
accounts. The workflow triggers on `pull_request`,
push to `main` and manual dispatch, with
`permissions: contents: read`, no persisted checkout
credentials, secrets referenced only as
`${{ secrets.NAME }}` in the test step's env block, and
`go test -count=1` so a cached pass cannot stand in for
a fresh check. Secrets are unavailable to fork pull
requests, so those runs fail loudly on the missing env
vars instead of passing vacuously — do not "fix" that
with a privileged pull-request trigger, which would run
untrusted fork code with the bearer tokens in scope.

Finally, gate the finished report before delivery.
The bundled sample is a minimal one-finding document
(note the `taxonomy_family` carried over from step
one); lint it:

```sh
/tmp/b0la-hunt3r report-lint examples/reportlint-sample.json
echo "exit: $?"
```

Expected: `Report lint: PASS` with
`findings=1 errors=0 warnings=0 total=0`, exit 0
(warnings alone still pass). A CONFIRMED finding
missing proof elements or a fix, counts that disagree
with the finding list, placeholder text, or a
secret-shaped string (reported by redacted location
only) fails with exit 1; usage/input errors exit 2.
`--json` prints pass/summary/issues machine-readably.

For CI / code scanning, `--sarif` (usage:
`report-lint [--json|--sarif] <report.json>`; the two
flags are mutually exclusive, together they exit 2)
prints a SARIF 2.1.0 log instead:

```sh
/tmp/b0la-hunt3r report-lint --sarif examples/reportlint-sample.json \
  > /tmp/report-lint.sarif
echo "exit: $?"
```

On the passing report above: exit 0 and a log with
`"version": "2.1.0"`, driver `B0LA-HUNT3R`, `"rules": []`
and `"results": []`. On a failing report (copy the
sample and flip `canary_proof` to `false` in the copy)
the exit code is still 1 and
each issue becomes one SARIF result — that variant
yields a single result with ruleId
`missing_canary_proof` at level `error`. Secret-shaped
matches stay redacted in SARIF exactly as in text mode.

One related judge: a cross-identity HTTP 200 carrying a
JSON error body is a refusal, not a bypass.

```sh
/tmp/b0la-hunt3r soft200-judge examples/soft200-responses-sample.json
echo "exit: $?"
```

Expected: `Soft-200 enforcement judge: enforced`,
`rule=soft200_error_body soft200=true`, exit 0.
Bypassed (canary marker or identical private body in
the cross-identity response) exits 1, inconclusive
exits 3, usage/input errors exit 2. Bodies and the
canary are never echoed.


Then seal the evidence pack before handoff.
`verify-pack` (CLI 195; usage:
`verify-pack [--json] <pack-dir> | --write-manifest [--force] [--json] <pack-dir>`)
binds the pack files together with a hash-chain
manifest (`manifest.json`: every file's size and
SHA-256 in sorted order, plus a `sha256-chain-v1`
chain hash), so editing, adding, removing or renaming
any covered file breaks verification. Work on a copy,
never seal the saved lab artefact in place:

```sh
mkdir -p /tmp/tutorial-pack
cp labs/verification/live-2026-12-16/evidence/* /tmp/tutorial-pack/
/tmp/b0la-hunt3r verify-pack --write-manifest /tmp/tutorial-pack
echo "exit: $?"
/tmp/b0la-hunt3r verify-pack /tmp/tutorial-pack
echo "exit: $?"
```

Expected (2026-12-22 run): `wrote manifest.json
covering 5 file(s) (mode 0600, chain sha256 9a6c…)`,
then `verified: 5 file(s) match manifest.json` with
the same chain hash, both exit 0. `--json` prints
`valid` / `files` / `chain_sha256` / `problems`
(always a list) instead. A pack missing a required
file (`evidence-pack.json`, `replay.sh`, `report.md`)
refuses to seal (exit 2); an existing manifest refuses
without `--force`; `--force` without
`--write-manifest` is a usage error. Tamper check:
append a line to `/tmp/tutorial-pack/report.md` and
re-run — exit 1, `FAILED: 2 problem(s)` naming the
sha256 and size mismatch. Verification also re-runs
the proof contract on `evidence-pack.json`, so a pack
must be internally consistent *and* byte-identical to
what was sealed. Honest limit, printed by the tool
itself for an unsigned pack: the manifest proves integrity
against the sealed bytes, not authenticity against
someone who can rewrite the whole directory and
re-seal it. Since 2026-12-24 the chain hash can be
signed (Ed25519, detached signature outside the pack):

```sh
/tmp/b0la-hunt3r verify-pack --keygen --key-out /tmp/pack-signing.key
B0LA_PACK_SIGNING_KEY=$(cat /tmp/pack-signing.key) \
  /tmp/b0la-hunt3r verify-pack --sign \
  --signature-out /tmp/tutorial-pack.sig.json /tmp/tutorial-pack
/tmp/b0la-hunt3r verify-pack --signature /tmp/tutorial-pack.sig.json \
  --pubkey <public-key-hex-from-keygen> /tmp/tutorial-pack
```

The private key is read from the environment only
(never argv, never printed); signing first verifies
the pack, so an invalid pack cannot be laundered by a
signature. Authenticity holds only if the public key
reached the reviewer out of band. `replay.sh` in a
fresh pack is multi-leg (owner/admin baseline opt-in,
both runs, unauthenticated control), runs legs with
`--noproxy '*' --max-time 30`, refuses CR/LF in auth env
values, and exits 1 if any auto-run leg fails transport.

One triage helper sits beside the chain:
`profile-diff` (CLI 196; usage:
`profile-diff [--profile <auto|json|html|xml|form|text>] [--content-type <type>] [--json] <a-file> <b-file>`)
compares two recorded bodies under a content-type
normalisation profile, masking what legitimately
rotates between fetches (request/trace IDs, ad slots,
tracking parameters, timings, relative times):

```sh
printf '{"id":42,"owner":"alice","request_id":"r1","note":"private"}' > /tmp/a.json
printf '{"note":"private","owner":"alice","id":42,"request_id":"r2"}' > /tmp/b.json
printf '{"id":43,"owner":"bob","request_id":"r2","note":"private"}' > /tmp/c.json
/tmp/b0la-hunt3r profile-diff --content-type application/json /tmp/a.json /tmp/b.json
echo "exit: $?"
/tmp/b0la-hunt3r profile-diff --profile json /tmp/a.json /tmp/c.json
echo "exit: $?"
```

Expected: the first pair is `verdict=equal
profile=json difference_count=0 triage_only=true`,
exit 0 (field order and the rotating `request_id` are
masked); the second is `verdict=different` with
difference paths `id (changed)` and `owner (changed)`,
exit 1 (diff-style codes; usage/input errors exit 2).
`--profile` overrides `--content-type` detection
(`auto` keeps detection; structured suffixes such as
`application/vnd.x+json` route to JSON, unknown types
fall back to auto — never to a stricter profile).
Text mode prints verdict, profile and difference
paths/kinds only, never body excerpts; `--json` adds
the normalised, truncated difference excerpts. Every
result carries the honesty note: profile equality is
**triage only**, never identical-private-body proof,
and must not be fed to a proof path as one — the
oracle (§§15–20) still decides.

### Calibration corpora behind the judges

Two labelled, synthetic, offline corpora pin the
judges above so a change that shifts labelled
behaviour fails as a named mismatch instead of
drifting silently. They are test fixtures
(`go test ./internal/differcorpus/ ./internal/soft200corpus/`),
not CLI commands and not field results:

- `internal/differcorpus` — 86 body pairs (JSON 20, HTML 24,
  XML 12, form 18, text 12), plus a 42-pair held-out
  set added 2026-12-24; of the 86, half
  dynamic-only (must compare equal; a miss is
  false-positive noise) and half private-difference
  (must compare different; a miss is the dangerous
  false equality). `Score` reports the two failure
  directions separately, overall and per profile.
- `internal/soft200corpus` — 80 owner/cross/canary
  cases across 11 rule families (soft-200 error,
  GraphQL error, empty result, identical private,
  generic identical, refusal-with-data, weak canary,
  canary proof, refused status, unproven, invalid
  baseline), each pinning verdict, exact rule and the
  soft-200 flag. Batch first-element authorisation is
  deliberately not here — that is `JudgeBatch`, a
  different input shape, calibrated separately.

Passing a corpus is calibration evidence only: it does
not make profile equality proof-grade, and corpus
accuracy is not field precision (same caveat as §21).

## 26. Mutation round 2 plan: `round2-plan` (2026-12-23)

Round 1 (`mutate-plan`) swaps the object ID inside the
recorded request shape. Round 2 asks the orthogonal
questions: does the same object URL answer under a
different verb (an endpoint that authorises `GET` but
forgets `PUT`/`DELETE` — or the `QUERY` read verb — is a
function-level hole), and does the same ID-bearing body
still bind when it arrives as form, XML or multipart
instead of JSON? `round2-plan` (CLI 197) prints that
plan over recorded exports. It is **planning only** —
no traffic is sent — and the output is redacted
(kind, methods, media type, safety class, oracle judge
and ID field names only; never URLs, bodies or ID
values), so it can be pasted into a report:

```sh
/tmp/b0la-hunt3r round2-plan examples/round2-plan-sample-export.json
```

Expected (verified 2026-12-23): `exchanges=2
total_entries=17 safe=7 destructive=10`, with
`verb_swap=14` and `content_type_swap=3`. Safe entries
(`GET`/`HEAD`/`OPTIONS`/`QUERY`) are judged by the read
oracle; every destructive entry carries
`requires_allow_writes=true` and is judged by the write
oracle — owner-side state change, never status alone.
Executing an entry is the replay engine's job under the
operator's write gate; a plan is not a finding.
`--json` emits the same redacted summary structured.

The same planner works from a bare request shape, before
any recording exists:

```sh
/tmp/b0la-hunt3r round2-plan --shape --method PUT --path /api/notes/42 \
  --content-type application/json --body-kind json --allowlisted
```

Shape entries carry three safety tiers (`read_only`,
`state_changing`, `destructive` — DELETE is always
operator-gated, requires cleanup, and confirms only on
owner-side absence) and a per-entry oracle binding.
Without `--allowlisted` the planner refuses and names
the refusal; the path itself is never echoed.

## 27. Interactive launcher: `menu` (2026-12-24)

`menu` (CLI 198) is a single-shot interactive launcher
for operators who do not remember subcommand names:

```sh
/tmp/b0la-hunt3r menu
```

It prints options `[1]`–`[14]` plus `[0]` Exit, reads
one choice from stdin, and routes it: `[1]` Analyze
recordings, `[2]` Validate config and `[9]`
Permutation plan (`permplan`, §29) prompt for a file
path and run that command; `[10]` Permutation coverage
(`perm-coverage`, §30, added 2026-12-26) prompts for
plan + executed-record files and `[11]` Permutation
diff (`perm-diff`, §31, added 2026-12-27) prompts for
baseline + current coverage reports; `[3]` Replay cross-identity,
`[4]` Report (`client-report`), `[5]` Coverage,
`[6]` Exposure and `[7]` Signals print that
subcommand's usage (there is no bare `report`
subcommand, so `[4]` shows the `client-report` usage);
`[8]` About prints the motto; `[0]` exits 0. It does
not loop — after the routed command finishes, the
process exits with that command's exit code. An
unrecognised choice prints `Invalid choice. Please
enter 1 to 14 (0 to exit).` and exits 1.
`menu` takes no arguments: any extra arg (including
`--help`) is a usage error, `usage: b0la-hunt3r menu`
on stderr, exit 2, and the menu does not start. EOF
on stdin does not hang or re-prompt: EOF at the choice
prompt is an empty (invalid) choice, exit 1; EOF at a
`[1]`/`[2]`/`[9]`/`[10]`/`[11]` file prompt hands an empty path to the
routed command, which exits 2; a choice typed without
a trailing newline still works. For scripts and CI,
call the subcommands directly — `menu` is a launcher,
not an interface.

## 28. Indexing a packs directory: `evidence-index`

`evidence-index [--out <index.md>] <packs-dir>` scans a
directory of evidence packs and renders one Markdown
table row per pack (dir, title, severity, OWASP, CWE,
owner, accessed-as, verdict, rule, marker SHA-256,
generated-at, reproduction runs, run-timestamp count,
Integrity, Signature, valid, problems). Try it on the
sealed pack from §25:

```sh
rm -rf /tmp/packs && mkdir -p /tmp/packs
cp -r /tmp/tutorial-pack /tmp/packs/pack1
/tmp/b0la-hunt3r evidence-index /tmp/packs
echo "exit: $?"
```

Expected: one row, Integrity `manifest integrity
verified`, Signature `no signature file present`,
Valid `yes`, exit 0 (`--out <index.md>` writes the
same table to a file and prints `evidence index
written (1 packs, 0 invalid)`). The Integrity
column (2026-12-25) separates a sealed pack whose
manifest verified (`manifest integrity verified`) from
a legacy manifest-less pack (`no manifest present
(integrity not verified)`) and a failed one, so the two no longer
render identically as Valid=yes; it is hash-chain
integrity against the sealed bytes, not authenticity. Each row also carries the pack's
`generated_at`, its reproduction run count, and how
many per-run timestamps (`run_timestamps`) it records
— a count only; the timestamps themselves stay in the
pack. The Signature column reports presence only:
`signature file present (not verified — verify-pack
--signature with out-of-band key)` when a regular
`manifest.sig.json` sits inside the pack dir or beside
it, otherwise `no signature file present`. The index
never opens or verifies a signature (it has no key),
and presence beside the pack (or inside a
manifest-less pack) does not affect the row's Valid
flag — authenticity is established only by `verify-pack
--signature` with a public key obtained out of band
(§25). One placement does bite: a `manifest.sig.json`
dropped inside an already-sealed pack is a file the
manifest does not cover, so that row's Integrity reads
`manifest present (integrity NOT verified)` and Valid
is `no` — keep the detached signature beside the pack,
as §25 writes it. A signature in a shared parent directory is
attributed to every pack under it, so presence says a
signature document is there, never that it covers that
pack.

## 29. Role-pair permutation plan: `permplan` (2026-12-25)

`permplan` (CLI 199) is the spec-driven role-pair
permutation planner: given operations (from a request
JSON file, or `--spec <spec.json>` plus repeated
`--identity <label>[=<role>]`) and identity labels/roles,
it prints the planned owner/accessed-as rows per
operation with untestable/unknown/skipped accounting:

```sh
/tmp/b0la-hunt3r permplan examples/permplan-sample-request.json
/tmp/b0la-hunt3r permplan --json examples/permplan-sample-request.json
```

Expected for the sample (verified 2026-12-25, both
forms exit 0): `operations: 4 (4 testable, 0
untestable, 0 duplicate routes, 0 invalid)`,
`identities: 4 (0 unknown privilege)`, `rows: 36
baselines: 16 skipped pairs: 12 orphan object refs: 0`,
`by class: delete=9 read=18 write=9`; `--json` prints
the same rows structured, starting with the
planning-only `notice`. **Planning only — no traffic
is sent, and a plan row is not a finding.** Identities
are labels/roles only; credential fields in the request
are refused (exit 2, naming the unknown field).
Executing
a row is the replay/matrix engine's job under the
operator's gates, and only a deterministic oracle
confirmation makes anything reportable.

## 30. Permutation coverage: `perm-coverage` (2026-12-26)

`perm-coverage` (CLI 200) closes the loop §29 opens:
it diffs a `permplan --json` plan against the
executed-results record and states which planned
cross-identity rows were actually executed and which
remain **untested** — the surface replay-only tools
leave invisible. Offline; no traffic is sent.

```sh
/tmp/b0la-hunt3r perm-coverage examples/perm-coverage-plan.json examples/perm-coverage-executed.json
/tmp/b0la-hunt3r perm-coverage --require-complete examples/perm-coverage-plan.json examples/perm-coverage-executed.json; echo $?
```

Expected for the bundled sample (verified 2026-12-26):
`planned rows: 36  executed rows: 4  untested: 32
coverage: 11.1%`, `confirmed: 1`, `UNTESTED ROWS
(32)` in priority order, `complete: NO`; the
`--require-complete` form exits 1 (CI gate), the plain
form exits 0. The executed record is operator-supplied
and its authenticity is not verified by this report —
evidence packs carry the proof — and plan coverage is
not app coverage (untestable-by-swap operations are
listed separately). `--emit-untested` prints an
authz-matrix plan skeleton for the untested rows
(labelled not runnable as-is), and
`client-report --coverage <perm-coverage.json>`
renders the tested-vs-untested section in the client
report. See `docs/perm-coverage.md`.

## 31. Coverage regression gate: `perm-diff` (2026-12-27)

`perm-diff` (CLI 201) compares two `perm-coverage
--json` snapshots — baseline vs current — so change in
the recorded tested surface is accounted instead of
eyeballed. Offline; no traffic is sent and no finding
is created.

```sh
/tmp/b0la-hunt3r perm-diff examples/perm-diff-baseline.json examples/perm-diff-current.json
/tmp/b0la-hunt3r perm-diff --fail-on-regression examples/perm-diff-baseline.json examples/perm-diff-current.json; echo $?
```

Expected for the bundled pair (verified 2026-12-27):
`planned rows: 36 -> 36 (+0)`, `executed rows: 4 -> 6
(+2)`, `coverage: 11.1% -> 16.7%`, `regressions: 1`,
`new confirmed: 1` — the confirmed count is unchanged
but a different row confirmed, and transitions are
never netted. The plain form exits 0; the
`--fail-on-regression` form exits 1 (CI gate); input
errors exit 2. Both records are operator-supplied and
their authenticity is not verified by the diff —
evidence packs carry the proof — a row leaving the
plan is not evidence it was fixed, and no regression
is not a clean bill of health. Hand-edited snapshot
arithmetic is refused before diffing. See
`docs/perm-diff.md`.

## 32. Coverage trend: `perm-trend` (2026-12-28)

Three or more snapshots in chronological order; flapping
rows (confirmed -> not_confirmed -> confirmed) and
coverage sawtooth that endpoints net away.

```text
/tmp/b0la-hunt3r perm-trend examples/perm-trend-1.json examples/perm-trend-2.json examples/perm-trend-3.json
/tmp/b0la-hunt3r perm-trend --fail-on-flap examples/perm-trend-1.json examples/perm-trend-2.json examples/perm-trend-3.json; echo $?
```

Expected for the bundled triple (verified 2026-12-28):
coverage 11.11% -> 16.67% -> 11.11%, `flapping rows: 1`
(confirmed flap), plain exit 0, `--fail-on-flap` exit 1,
input errors exit 2. Order/authenticity not verified;
absent is not fixed. See `docs/perm-trend.md`.

## 33. Passive telemetry join: `telemetry-bola` (2026-12-29)

Join access + authentication + ownership records; a
successful cross-principal access to a private object is
a violation label, shared/public/admin are guards,
unknown rows are inconclusive, state-changing violations
count separately, numeric-id sequentiality flags
enumeration.

```text
/tmp/b0la-hunt3r telemetry-bola examples/telemetry-bola.json
/tmp/b0la-hunt3r telemetry-bola --fail-on-violation examples/telemetry-bola.json; echo $?
```

Expected for the bundled sample (verified 2026-12-29):
6 access rows, `violations: 2` (1 read, 1 state-changing
DELETE), plain exit 0, `--fail-on-violation` exit 1,
input errors exit 2. Records are operator-supplied and
authenticity is not verified; a label is not an evidence
pack. See `docs/telemetry-bola.md`.

## 34. False-positive triage: `fp-triage` (2026-12-30)

Triage Autorize-style flags with owner baseline/repeat,
attacker, attacker-own and unauthenticated records;
only a private marker in the attacker response (absent
unauthenticated) confirms a leak. Public, empty/redacted
and session-alias shapes are explicit false positives;
inconclusive is never clean.

```text
/tmp/b0la-hunt3r fp-triage examples/fp-triage.json
/tmp/b0la-hunt3r fp-triage --fail-on-confirmed examples/fp-triage.json; echo $?
```

Expected for the bundled sample (verified 2026-12-30):
6 cases, `confirmed_leak=1`, one each public / empty-
redacted / session-alias / enforced / inconclusive,
plain exit 0, `--fail-on-confirmed` exit 1, input
errors exit 2. See `docs/fp-triage.md`.

## 35. Normalisation audit: `norm-audit` (2026-12-31)

Audit the normalisation rules before trusting a diff:
learned volatile paths come from owner repeats, and any
rule that would strip a declared private or
marker-bearing path is `dangerous_normalisation`.

```text
/tmp/b0la-hunt3r norm-audit examples/norm-audit.json
/tmp/b0la-hunt3r norm-audit --fail-on-dangerous examples/norm-audit.json; echo $?
```

Expected for the bundled sample (verified 2026-12-31):
5 cases, one each dangerous / risky / safe /
unexplained / inconclusive, plain exit 0,
`--fail-on-dangerous` exit 1, input errors exit 2.
See `docs/norm-audit.md`.

## 36. Mutation audit: `mutation-audit` (2027-01-01)

Confirm mutation round-2 attempts only on marker
receipt or verified state effect; HEAD/OPTIONS spec
behaviour and Allow-header recon are not findings.

```text
/tmp/b0la-hunt3r mutation-audit examples/mutation-audit.json
/tmp/b0la-hunt3r mutation-audit --fail-on-confirmed examples/mutation-audit.json; echo $?
```

Expected for the bundled sample (verified 2027-01-01):
6 cases, 1 confirmed, 1 enforced, 2 spec_behaviour,
1 accepted_no_effect, 1 inconclusive, plain exit 0,
`--fail-on-confirmed` exit 1, input errors exit 2.
See `docs/mutation-audit.md`.

## Where next

- `docs/cli-catalogue.md` — every subcommand.
- `docs/ml-ranking.md` — ML ranking layer (order only,
  oracle confirms), dataset v2 + Kaggle notebook.
- `docs/graphql-live-lab.md` — controlled local GraphQL
  proof (`gql-live`, three modes), honestly labelled.
- `docs/write-verification.md` — plant/verify/matrix/
  function-check operator guide in depth.
- `docs/demo-script.md` — the five-minute version of
  §§15–22, timed for recording.
- `labs/verification/live-proof-2026-12-16.md` — the
  live record every expected verdict above comes from.
- `docs/usage-signals-reports.md` — the report workflow in depth.
- `docs/client-deliverables.md` — taxonomy, negtest
  (incl. `--workflow`), report-lint (incl. `--sarif`),
  soft200-judge, verify-pack, profile-diff and the
  calibration corpora in depth (§25).
- `docs/security.md` — what the tool itself stores, and what it
  refuses to store.
- `examples/README.md` — a fixture per inventory module.
