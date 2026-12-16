# Similarity-baseline verdict benchmark — 2026-12-16

Offline calibration harness for the Week 6 benchmark
protocol (`2026-12-16-benchmark-protocol.md` §4–§5).
**Live-lab Autorize itself was not run — no Burp in
this environment.** The comparison baseline is the
Autorize-equivalent similarity baseline
(reimplementation — not Autorize, not Burp):
`internal/similarity`, status + normalised-body
token-Jaccard similarity (differ normaliser, so
rotating timestamps/tokens do not manufacture errors),
frozen thresholds 0.85 ("Bypassed!") / 0.50
("Not bypassed"), frozen enforcement-detector deny
patterns, "Is enforced??" between. The other side is
the deterministic oracle (`internal/oracle`) at its
reportable bar: CONFIRMED on two clean runs, cache
classification applied where a fresh replay exists.
Harness: `internal/verdictbench`, CLI
`similarity-bench` (182nd command).

## Corpus

27 cases, ground truth = reportable exploitable-private
BOLA: 9 vulnerable, 18 not reportable. Synthetic plus
recorded-shape cases modelled on today's live proof
(crAPI vehicle-location private value, Juice Shop 400
refusal, crAPI order served unauthenticated) with
synthetic values only — no recorded traffic, no real
account data. Shapes: vulnerable read (canary,
private-value, dynamic-noise, owner-201, list leak,
403 error-body leak, small private-value body, no proof
token, base64-encoded marker); defended (403/404/400,
own-data, soft-error, login page); public endpoint
(identical post/feedback/catalogue/empty-204);
reflected input (marker and private value);
field-stripped; cache-leak; public-access; shared
baseline; server error; redirect to login. The corpus
is adversarially weighted — public/reflected/cache
shapes over-represented per protocol §9 — so corpus
precision is not field precision, and neither row is a
live-lab result.

## Results (actual run, deterministic counts)

| Tool | TP | FP | FN | TN | Indeterminate | Precision | Recall | F1 | Flags/TP |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Similarity baseline (primary: "Is enforced??" counts as triage flag) | 6 | 10 | 3 | 8 | 2 | 0.375 | 0.667 | 0.480 | 2.667 |
| Deterministic oracle (reportable only) | 7 | 0 | 2 | 9 | 9 | 1.000 | 0.778 | 0.875 | 1.000 |

Sensitivity (similarity): indeterminate excluded
TP5/FP9/FN3/TN8, P 0.357 R 0.625; indeterminate as
negative TP5/FP9/FN4/TN9, P 0.357 R 0.556; bypass
threshold 0.75 and 0.95 both identical to primary —
the FP bodies are identical at similarity 1.000, so
threshold tuning cannot separate them from a bypass.

Judging time (200 iterations, this VM, machine-local
and noisy under concurrent load, network/rate-limiter
not measured): similarity ≈44–62 µs/case in quiet
runs, oracle ≈3.5–13 µs/case.

## Honest misses

- Baseline FP: identical public post/feedback/
  catalogue/empty bodies, reflected marker and private
  value, cache-leak plain replay, public-access order
  shape, shared-baseline document, own-data object
  ("Is enforced??"). Baseline FN: marker leaked in a
  403 error body, private value in a small body, list
  leak diluted by the attacker's own items.
- Oracle FN: vulnerable read with no proof token
  planted/extracted, and marker returned
  base64-encoded — similarity flags both; proof cannot.
  Oracle indeterminate (9 negatives): reflected ×2,
  field-stripped, cache-leak, public-access, shared
  baseline, empty 204, redirect, 500 — reported as
  indeterminate, never as findings or clean negatives.
- Second clean run re-judges the same recorded cross
  response (determinism model, not a live re-request).

## Still not done

Live crAPI/Juice Shop benchmark per protocol (sealed
ground truth, same-corpus + native modes, real Burp +
Autorize if available, otherwise this baseline labelled
as a reimplementation), triage-time measurement, and
write/delete verdict comparison (this corpus is
read-verdict only; write proof is `verify-write`).

Reproduce: `b0la-hunt3r similarity-bench`
(`--iterations N` for the timing loop).
