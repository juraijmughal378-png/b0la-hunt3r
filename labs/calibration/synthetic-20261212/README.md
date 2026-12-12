# Synthetic calibration set — 2026-12-12 modules

Hand-authored synthetic exchanges (33, identities `mara` /
`jonas`, invented quay API) for the inventories added
2026-12-12: `raceguard`, `amplify`, `pathnorm`,
`csrfguard`, `cachepoison`, `hpp`, plus the extra-session
`sessionfix`, `injectmark`, `methodoverride`,
`paramtype`, `sri`, `loginform`, `frameguard`,
`referrerleak`, `cookieprefix`. Truth labels (26 cases: 15 signal,
11 quiet) were written from
construction intent before `signals` was run on the export.

```bash
b0la-hunt3r signals --json \
  labs/calibration/synthetic-20261212/export.json \
  > labs/calibration/synthetic-20261212/signals.json
b0la-hunt3r calibrate \
  labs/calibration/synthetic-20261212/truth.json \
  labs/calibration/synthetic-20261212/signals.json
```

Result 2026-12-12 (extended in the extra session):
**TP 15, FP 0, FN 0, TN 11 — precision / recall / F1 1.000**,
verdict mismatches 0, with unlabelled signals from
other modules firing on the same exchanges (bizflow,
headerpolicy, safetypolicy, tenantid, workflow, xloc,
plus quiet surface entries) — excluded from the matrix,
listed in full by the command.

Building this set found a real integration bug:
`calibrate` hard-errored on a subject carrying two
verdicts from one module (raceguard duplicate-success +
no-idempotency-guard on one endpoint). Multi-verdict
subjects are legitimate (headerpolicy does the same), so
`calibrate` now scores a verdict set per subject; the
older synthetic set still scores TP 7 / FP 0 / FN 0 / TN 5.

Honest limits: synthetic consistency, not field
performance — same author, known thresholds. See
`../synthetic/README.md`.
