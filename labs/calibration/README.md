# Lab signal calibration

These files score the current crAPI and Juice Shop signal
roll-ups against labelled lab cases.

## Meaning of a label

`expected: signal` means **suspicious shape requiring
verification**. It does not mean a proven vulnerability.
`expected: quiet` means the recorded shape has an independent
explanation, such as a public object or the caller's own data.

This is a development-lab scorecard, not a held-out benchmark.
Some labels were authored after inspecting documented lab
artefacts, so the scores measure calibration consistency and
known false-positive shapes. They must not be presented as
field precision or generalisation performance.

## Regenerate signals

Recordings are gitignored and stay local:

```bash
b0la-hunt3r signals --json --spec labs/specs/crapi-openapi-spec.json \
  labs/recordings/crapi-alice.har.json labs/recordings/crapi-bob.har.json \
  > labs/calibration/crapi-signals.json

b0la-hunt3r signals --json \
  labs/recordings/juice-alice.har.json labs/recordings/juice-bob.har.json \
  > labs/calibration/juice-shop-signals.json
```

## Score

```bash
b0la-hunt3r calibrate labs/calibration/crapi-truth.json labs/calibration/crapi-signals.json
b0la-hunt3r calibrate labs/calibration/juice-shop-truth.json labs/calibration/juice-shop-signals.json
```

## Scorecards (regenerated 2026-12-10, wave 3)

Wave 3 re-ran `signals --json` over the local recordings
with the current roll-up (including bench-era modules:
api-cost, webhook, signed-url, graphql, safety-policy and
ssrf). The Juice Shop snapshot was byte-identical, so it
was left untouched. The crAPI snapshot changed: the ssrf
module now contributes 2 loud
`internal_host_referenced` signals
(`contact_mechanic mechanic_api`, `shop/products
image_url`), so only `crapi-signals.json` was
regenerated. api-cost, webhook, signed-url and graphql
each observed 0 shapes on both labs (50 crAPI / 10 Juice
Shop exchanges) — an honest negative, not a label.

The crAPI snapshot now carries 15 unlabelled signals
(13 safetypolicy `unsafe_write_no_idempotency` + 2 ssrf),
excluded from the confusion matrix and listed by
`calibrate`. The ssrf pair was deliberately **not**
labelled after the fact: adding `expected: signal` cases
for signals already seen would inflate recall by
construction. They stay unlabelled until a label can be
justified independently of the observed output.
Labelled scores are therefore unchanged.

True negatives were added only where a module evaluated
the subject and produced an explicit quiet verdict with an
independent justification: crAPI generic-500 error body
(errorleak) and catalogue-only product fields (fieldvis);
Juice Shop whoami returning each caller's own identity
data (fieldvis). Absence-only labels (modules that never
fired) were deliberately not used — they would be
guaranteed TNs by construction.

- crAPI: TP 5, FP 2, FN 0, TN 2 — precision 0.714,
  recall 1.000, F1 0.833 (9 labelled cases, 15 unlabelled).
- Juice Shop: TP 2, FP 0, FN 0, TN 1 — precision 1.000,
  recall 1.000, F1 1.000 (3 labelled cases, 0 unlabelled).

Development-lab consistency only, as above.

A separate synthetic set lives in
[`synthetic/`](synthetic/): hand-authored shapes labelled
from construction intent before running the roll-up
(TP 7, FP 0, FN 0, TN 5, 2 unlabelled since 2026-12-11).
Synthetic
consistency, not field performance — see its README.
