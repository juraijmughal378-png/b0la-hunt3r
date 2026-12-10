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

Limit: recordings carry no headers, so header credential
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
