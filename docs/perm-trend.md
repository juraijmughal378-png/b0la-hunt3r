# Permutation coverage trend (`perm-trend`, CLI 202)

Added 2026-12-28 (Week 4, Oracle). Offline accounting:
no traffic is sent and no finding is created. Menu [12]
routes to perm-trend.

## Why

`perm-diff` (CLI 201) compares two snapshots. It cannot
see flapping: a row confirmed, then not_confirmed, then
confirmed again nets to "no change" between endpoints,
yet the middle verdict was a false fix claim or an
unstable oracle. Coverage can likewise sawtooth while
endpoints look healthy. Research 2026-12-28
(arXiv:2605.25865: action-level state-changing BOLA is
41.7% of confirmed cases) also means mutating rows must
not be buried inside read counts, so state-changing
ever/final confirmed rows are counted separately.

## Usage

```text
b0la-hunt3r perm-trend coverage-1.json coverage-2.json coverage-3.json
b0la-hunt3r perm-trend --fail-on-flap coverage-*.json
b0la-hunt3r perm-trend --json coverage-1.json coverage-2.json coverage-3.json > perm-trend.json
```

Snapshots are taken in the order given (3 to 52);
chronological order and authenticity are not verified —
evidence packs carry the proof. Absent is not fixed,
not_confirmed is not proof of remediation, and a flap is
recorded-verdict instability, not proof a bug returned.

Bundled sample: `examples/perm-trend-1.json` +
`perm-trend-2.json` + `perm-trend-3.json` (36 planned;
coverage 11.11% -> 16.67% -> 11.11%, one confirmed flap:
confirmed -> not_confirmed -> confirmed).

## Gates and exit codes

Without a gate flag the trend is informational (exit 0).
A tripped gate exits 1; usage/input errors exit 2.

| Flag | Trips exit 1 when |
|---|---|
| `--fail-on-flap` | any confirmed or coverage flapping row |
| `--fail-on-any-regression` | any regression in any step (never netted) |
| `--fail-on-coverage-drop` | coverage drops in any step |
| `--fail-on-final-confirmed` | final snapshot has a confirmed row |
| `--min-final-coverage <pct>` | final coverage below the floor |
| `--json` | machine-readable trend (`schema_version: 1`) |

Hand-edited trend JSON is refused on re-parse
(`ParseTrend` recounts steps, histories and gates).
