# Tutorial — offline walkthrough on the bundled sample

Everything here runs offline against the synthetic fixtures in
`examples/` — no target, no network, no credentials. Outputs
below were captured from the real binary on 2026-12-10; counts
and verdicts are deterministic, bench timing is machine-local.

Build once (Go 1.23+):

```sh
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
  1 signal(s), 1 loud
  ! [fieldvis] GET /api/things/{id} sensitive_fields_exposed
      GET /api/things/{id} served sensitive-named field(s) secret — field names only are recorded here; whether they describe the caller or someone else needs the oracle
      fix if confirmed: return per-role response shapes (DTOs/serialisers) instead of the full record, and strip sensitive fields before the response leaves the data layer
  note: signals are not findings — the oracle confirms them (see DESIGN.md)
```

One loud signal, with the fix to apply **if** the oracle
confirms it. Signals are triage questions, never findings.

## 2. HTML report

```sh
/tmp/b0la-hunt3r signals --html /tmp/report.html examples/sample-export.json
```

Same console output as step 1, plus a self-contained report at
`/tmp/report.html` (3,235 bytes for this sample; title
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
    [rebind] POST /orders owner_id rebind_cross_identity_served — no ground-truth case; excluded from confusion matrix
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
  signals per iteration: 1 (1 loud)
  total: 18.034 ms
  per iteration: 0.902 ms
  per exchange: 0.100 ms
  note: timing is local to this machine and run; counts are deterministic. Signals are not findings.
```

Your timings will differ; the counts (9 exchanges, 1 signal,
1 loud) must not.

## 6. Proof contract

Validate an evidence pack against the offline proof contract
(no replay is performed — the cross-identity replay engine is
Week 3 work and deliberately not built yet):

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

## Where next

- `docs/cli-catalogue.md` — every subcommand.
- `docs/usage-signals-reports.md` — the report workflow in depth.
- `docs/security.md` — what the tool itself stores, and what it
  refuses to store.
- `examples/README.md` — a fixture per inventory module.
