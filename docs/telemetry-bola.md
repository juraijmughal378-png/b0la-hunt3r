# Passive telemetry BOLA join (`telemetry-bola`, CLI 203)

Added 2026-12-29 (Week 4, Oracle day 7). Offline only:
no traffic is sent and no finding is created. Menu [13]
routes to telemetry-bola.

## Why

A BOLA request looks exactly like a legitimate one; only
the join of who asked, who owns the object and whether
the request succeeded separates violation from normal use.
Research 2026-12-29: passive BOLA detection by joining
access, authentication and ownership telemetry (SSRN,
Sep 2026 — the shared-owner guard removed 180 false
positives in ablation, sequentiality separates
enumeration from isolated access); action-level
state-changing BOLA is 41.7% of confirmed cases
(arXiv:2605.25865), so mutating violations are counted
separately. Autorize-style replay only tests what was
clicked and cannot prove a write succeeded (Praetorian
Hadrian); telemetry covers what actually happened.

## Usage

```text
b0la-hunt3r telemetry-bola telemetry.json
b0la-hunt3r telemetry-bola --fail-on-violation telemetry.json
b0la-hunt3r telemetry-bola --json telemetry.json > telemetry-report.json
```

Input is one JSON object with three records: `access`
(session label, object_id, method, path, status),
`auth` (session label -> principal, optional role) and
`ownership` (object_id -> owner, visibility
private/public/shared, shared_with). Session values are
labels only — credential fields are refused by strict
decoding, and paths are scrubbed of query/fragment.

Verdicts per row: `violation` (successful cross-principal
access to a private object, or a shared object outside
shared_with), `expected_own`, `expected_shared` (in
shared_with, or recorded admin role), `public`,
`refused` (401/403/404), `inconclusive` (unknown session
or object, or a non-success status that proves neither
access nor refusal). Numeric object ids in violation rows
feed enumeration sequentiality (longest consecutive run
per reader, flagged at 5+).

Bundled sample: `examples/telemetry-bola.json` (6 rows,
2 violations — 1 read, 1 state-changing DELETE — shared
and public guards, 1 refused).

## Gates and exit codes

Without a gate flag the report is informational (exit 0).
A tripped gate exits 1; usage/input errors exit 2.

| Flag | Trips exit 1 when |
|---|---|
| `--fail-on-violation` | any violation row |
| `--fail-on-state-changing` | any state-changing violation |
| `--fail-on-enumeration` | a reader's sequential run reaches 5 |
| `--max-violations <n>` | violations exceed n |
| `--json` | machine-readable report (`schema_version: 1`) |

Hand-edited report JSON is refused on re-parse
(`ParseReport` recounts rows, enumeration and gate).

## Honest limits

Records are operator-supplied; authenticity is not
verified and a violation label is not an evidence pack —
replay proof carries the finding. Absence of a violation
row is not proof of authorisation, only that these
records show no successful cross-principal access to a
known private object.
