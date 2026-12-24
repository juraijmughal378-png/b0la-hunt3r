# ML v7 adversarial — leakage / drift / evasion (`labs/ml` only)

> **All data synthetic** (`source=synthetic-v2`, v4 train/holdout
> subsamples 60k/25k, seed 7, LightGBM 200 trees, local CPU, hard
> budget 300s/script, progress + checkpoint JSON). Every number is an
> upper bound on learning the generator, **not** a field/client
> result. Model ranks only; deterministic oracle confirms; low score
> = test later, never discard. No push, no Kaggle.

Scripts: `v7_adv_leakage_audit.py`, `v7_adv_drift_robustness.py`,
`v7_adv_evasion.py` → `bola-rank-v7-adv-{leakage,drift,evasion}.json`
(all `status: complete`; 34.3s / 16.7s / 14.3s on final runs).

## 1. Leakage audit — the post-probe premium is the headline

Feature availability: 8 pre-probe (method/id/path/graphql), +3
owner-baseline, 10 post-probe cross-identity (other/anon status,
length/key similarity, private keys other/anon), + `signal_count`
audited separately (documented "pre-oracle" in `mlrank.go`, but drawn
label-conditionally in `generate.go`, 50% decorrelated in v2).

| Feature set | AUC | AP | p@1000 |
|---|---|---|---|
| pre-probe only (8) | 0.7018 | 0.4285 | 0.650 |
| pre+owner (11) | 0.7149 | 0.4393 | 0.655 |
| pre+owner+signal (12) | 0.7629 | 0.4994 | 0.713 |
| post-probe only, no signal (10) | 0.9640 | 0.9136 | 1.000 |
| similarity only (4) | 0.9361 | 0.8612 | 1.000 |
| full − similarity (18) | 0.8930 | 0.7189 | 0.945 |
| full (22) | 0.9757 | 0.9381 | 1.000 |

- **Post-probe premium: +0.274 AUC** (full − pre), +0.261 over
  pre+owner. That quality is bought only *after* spending the
  cross-identity replay — the BOLA test itself — on every candidate.
  Full/post models save inspection order, not probe cost. Only the
  pre(+owner) tier (AUC ~0.70–0.71 synthetic) can prioritise which
  candidates to probe. No external claim may omit "already-probed".
- `signal_count` alone: single-feature AUC 0.664, prevalence rises
  9.4%→39.2% over counts 0→4, and it lifts pre+owner by **+0.048
  AUC** — yet removing it from full costs only 0.0017 (redundant
  post-probe). Do not market it as pre-probe until its real
  extraction path is shown label-independent.
- No direct leakage found: 0 exact feature-vector duplicates
  train↔holdout (600k/100k all unique), no deterministic rule
  (best hand rule precision 0.53, `id_type=global`), label-shuffle
  sanity mean AUC **0.503** over 5 shuffles (sd 0.021; single draws
  are noisy — judge the mean).
- Joint block permutation of the full model: permuting post-probe
  block drops AUC by **0.443**; pre 0.013, owner-added 0.012,
  signal 0.004.
- Generator reverse causality: label is picked first, features drawn
  conditional on it (`generate.go`/`generate_v2.go`). The model
  inverts P(features|label); separability is a generator property.

## 2. Drift / robustness (frozen full model, clean AUC 0.9757)

- Same-generator PSI train↔holdout max **0.00017** — no drift by
  construction; says nothing about field drift.
- Prevalence shift: AUC ~flat (0.971–0.976) but AP/p@1000/ECE move
  hard — at 1% prevalence p@1000 = 0.167, ECE 0.058; at 0.2%
  p@1000 = 0.033. Synthetic 22% prevalence flatters top-k claims.
- Covariate reweighting (graphql/delete/global-id/read/write ×5):
  weighted AUC 0.9746–0.9774 — ranking stable across observable
  strata *within the generator*.
- Blind API-change drift (label never used): anon-view removed
  AUC 0.849/ECE 0.339; length padding ×1.5 → 0.873; key-overlap cap
  0.5 → 0.898; strip private keys → 0.925; signal zeroed → 0.973;
  403→404 normalisation → 0.976 (no-op). Calibration breaks before
  ranking (ECE 0.005 clean → 0.16–0.34 under similarity drift).
- Probe missingness (zero-fill): 10% rows → AUC 0.890, 30% → 0.759,
  50% → 0.655, 100% → 0.534. Cell corruption 30% → 0.821.
- Retraining recovery under compound blind drift: frozen 0.829 →
  retrained on 1k/5k/12.5k drifted rows 0.919/0.952/0.960 — but
  adaptation labels here are free synthetic truth; real labels cost
  oracle-confirmed probes.

## 3. Evasion / mimicry (blind vs oracle, kept separate)

Blind (observable-triggered, realistic): strip private keys AUC
0.925 (top-1000 overlap 0.447), pad length 0.931, rename keys 0.901,
existence-hiding 2xx→404 view 0.938, compound strip+pad+rename
**0.830** (p@1000 0.891, overlap 0.334). Pre+owner model is invariant
under compound evasion by construction (AUC 0.7149 unchanged) — the
defence-in-depth argument for keeping a pre-probe tier.

Oracle (label-conditional upper bound, never quote as robustness):
masking confirmed rows 10/30/50/100% → AUC 0.946/0.889/0.823/0.671,
top-1000 overlap 0.896→0.118. Dressing negatives confirmed-like even
at 100% leaves AUC 0.941 and p@1000 = 1.0 on synthetic data — the
saturated top-1000 (13k+ perfect prefix in v6) absorbs mimicry here;
that is a synthetic artefact, not a field guarantee.

## Bottom line

Ranking quality is real *on the generator* and mostly post-probe.
Honest external framing: "orders already-probed candidates for
inspection first (synthetic AUC 0.976); pre-probe prioritisation is
much weaker (0.70) and unproven on real targets; oracle confirms."
Next proof that matters is still live-lab time-to-first-CONFIRMED,
ranked vs unranked, with the pre-probe tier measured separately.
