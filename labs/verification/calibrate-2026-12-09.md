# Calibrate verification — 2026-12-09

Multi-AI extra work. Gemini and an OpenRouter free model
reviewed the design. Claude, OpenAI and DeepSeek were
attempted in the preceding panel but had insufficient
credit/balance, so they did not contribute to this build.

Command:

```bash
b0la-hunt3r calibrate examples/calibrate-truth.json examples/calibrate-signals.json
```

Observed output:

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
  false negatives: 1
  verdict mismatches: 0
  unlabelled signals: 1
```

Checks:

- Go suite: 512 tests passing.
- `go vet ./...`: clean.
- Race tests: clean for `internal/calibrate` and
  `cmd/b0la-hunt3r`.
- Python suite untouched at 158.

Honest limit: this verifies the calibration arithmetic and
fixture behaviour. It does not yet calibrate the real crAPI
or Juice Shop signal sets, because seeded ground-truth case
files for those labs still need to be authored.
