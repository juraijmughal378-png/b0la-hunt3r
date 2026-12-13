# Synthetic calibration set — 2026-12-13 modules

Hand-authored synthetic exchanges (26, identities `mara` /
`jonas`, invented pier API) for the thirteen inventories
added 2026-12-13: `smuggleguard`, `cspguard`,
`isolationguard`, `captchaguard`, `jsonpguard`, `domsink`,
`postmessageguard`, `jslib`, `dirlisting`, `samlguard`,
`otpguard`, `csvguard`, `passwordpolicy` — one signal case
and one quiet case per module. Truth labels (26 cases: 13
signal, 13 quiet) were written from construction intent
before `signals` was run on the export.

```bash
b0la-hunt3r signals --json \
  labs/calibration/synthetic-20261213/export.json \
  > labs/calibration/synthetic-20261213/signals.json
b0la-hunt3r calibrate \
  labs/calibration/synthetic-20261213/truth.json \
  labs/calibration/synthetic-20261213/signals.json
```

Result 2026-12-13: **TP 13, FP 0, FN 0, TN 13 —
precision / recall / F1 1.000**, verdict mismatches 0,
68 unlabelled signals from other modules firing on the
same exchanges (headerpolicy hardening verdicts on the
header-captured pages, captchaguard/cspguard/isolationguard
cross-firing on each other's pages, bizflow, raceguard,
safetypolicy, searchfilter, workflow) — excluded from the
matrix, listed in full by the command.

The older sets were re-scored the same day after the new
modules joined the roll-up: synthetic TP 7 / FP 0 / FN 0 /
TN 5 (unlabelled 2 → 4: captchaguard on the recovery and
registration flows), synthetic-20261212 TP 15 / FP 0 /
FN 0 / TN 11 (unlabelled 51 → 57: captchaguard and
cspguard on the quay login/about/home pages). Labelled
scores unchanged; snapshots regenerated.

Honest limits: synthetic consistency, not field
performance — same author, known thresholds. See
`../synthetic/README.md`.
