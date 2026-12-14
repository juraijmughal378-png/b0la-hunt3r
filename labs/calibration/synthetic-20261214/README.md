# Synthetic calibration set — 2026-12-14 modules

Hand-authored synthetic exchanges (26, identity `mara`,
invented pier API) for the thirteen HTML-surface
inventories added 2026-12-14 — one signal case and one
quiet case per module. Truth labels written from
construction intent.

```bash
b0la-hunt3r signals --json \
  labs/calibration/synthetic-20261214/export.json \
  > labs/calibration/synthetic-20261214/signals.json
b0la-hunt3r calibrate \
  labs/calibration/synthetic-20261214/truth.json \
  labs/calibration/synthetic-20261214/signals.json
```

Result 2026-12-14: **TP 13, FP 0, FN 0, TN 13 —
precision / recall / F1 1.000**, verdict mismatches 0.
The set caught a real contenttypeguard gap (HTML
fragment bodies sniffed as non-HTML under text/html);
fixed with HTML tag-prefix sniffing and re-scored.
Unlabelled cross-firing signals from other modules are
excluded from the matrix.
