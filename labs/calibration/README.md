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
