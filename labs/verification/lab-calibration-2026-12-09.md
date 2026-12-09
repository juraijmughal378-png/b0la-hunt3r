# Lab calibration verification — 2026-12-09

Multi-AI extra work. Gemini and an OpenRouter free model
reviewed the labelling methodology. Both warned that labels
derived from known lab artefacts measure development-lab
consistency, not held-out generalisation. The scorecard is
published with that limit stated in `labs/calibration/README.md`.

New integration:

```bash
b0la-hunt3r signals --json --spec labs/specs/crapi-openapi-spec.json \
  labs/recordings/crapi-alice.har.json labs/recordings/crapi-bob.har.json \
  > labs/calibration/crapi-signals.json

b0la-hunt3r signals --json \
  labs/recordings/juice-alice.har.json labs/recordings/juice-bob.har.json \
  > labs/calibration/juice-shop-signals.json
```

`signals --json` emits the versioned calibrate schema,
deduplicated by module+subject+verdict+loud. The human
roll-up still shows all 14 crAPI signal instances; JSON
collapses repeated secondpath families to 7 unique signals.
Juice Shop collapses 3 instances to 2 unique signals.

Scores:

- crAPI: TP 5, FP 2, FN 0, TN 0; precision 0.714,
  recall 1.000, F1 0.833. False positives are the documented
  public community-post chainleak artefact and the caller's
  own dashboard role field.
- Juice Shop: TP 2, FP 0, FN 0, TN 0; precision 1.000,
  recall 1.000, F1 1.000 on only two labelled cases.

Checks:

- Go suite: 514 tests passing.
- `go vet ./...`: clean.
- Race tests clean for CLI, calibrate and signals.
- Python untouched at 158.

Honest limit: no true negatives are labelled yet, and the
Juice Shop score is based on two cases. These are
development-lab calibration scores, not field precision.
