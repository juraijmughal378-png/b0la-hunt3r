# RUNBOOK v7 — calibration & robustness pack (CPU, zero GPU quota)

Prepared 2026-12-23. **NOT run on Kaggle yet.** Standing rule: a Kaggle
run happens only on the owner's word, with this timing estimate and the
hard budget stated before launch. Nothing here authorises a run by
itself. Prep was local only — no browser/Kaggle login was attempted.

## Why CPU, not GPU/TPU
v4 timing cell: CPU 23.82s beat GPU 35.37s even at 600k rows. LightGBM
has no TPU backend. v7 = accelerator **None**, GPU quota used = 0.
Do not attach a GPU/TPU accelerator — it burns quota for no benefit.
v6 already ran this way privately as **Version 8** (AUC 0.97698), so
the next Save & Run All on the same notebook is expected to be
**Version 9** — verify that in the UI (step 2); if the current version
is not 8, stop and report the discrepancy instead of assuming.

## What v7 does (5 stages, synthetic data only, ONE fit)
Notebook: `labs/ml/bola-rank-kaggle-v7.ipynb` (8 cells: 1 markdown +
7 code; sha256 `9cc587eeda02c081ccc5a24dbdff6fae18c99e1adb0f013056da96ce684d3c19`),
builder `labs/ml/build_nb_v7.py` (edit the builder, not the notebook;
builder re-run verified byte-identical, 2026-12-23). Model: LightGBM
v4/v5 winner config (700 trees, lr 0.03, leaves 63, min_child 40,
feature_fraction 0.9, subsample 0.9), frozen 22-feature allowlist
(never "every column except label", so a future leakage column cannot
silently become a feature). Increment beyond v6 (ranked / seeds /
threshold / errors — not repeated):

1. Baseline fit on `bola-rank-v4-train.csv` (600k rows), judged on
   `bola-rank-v4-holdout.csv` (100k rows); train/holdout paired from
   the same dataset directory, both paths logged.
2. `calibration_deep` — 10-bin ECE/Brier/log-loss + Platt scaling
   fitted on a stratified tune half, judged on the disjoint test half.
3. `slice_audit` — AUC/flagged-rate per slice (graphql, write, delete,
   other-2xx, each `id_type`); AUC `None` for small/single-class
   slices, never imputed.
4. `bootstrap_ci` — 100 holdout bootstrap resamples, AUC 95% CI,
   progress + partial export every 20 resamples.
5. `permutation_importance` — one seeded shuffle per feature on a 20k
   stratified holdout subsample, progress + partial export per feature.
6. `prevalence_cost` — analytic precision / tests-per-confirmed at
   1% / 5% / observed prevalence from holdout TPR/FPR (no refit).

Honesty: all data is synthetic (`source=synthetic-v2`), post-probe
features; every number is an upper bound on learning the generator,
not a field result. Model ranks test order only; deterministic oracle
confirms; low score = test later, never discard.

## Guardrails in the notebook
- Progress line per stage (plus per-20 bootstrap / per-feature
  permutation lines); hard budget **1200s** checked at stage start and
  inside the bootstrap/permutation loops. A fit already running cannot
  be interrupted, so the single baseline fit is a guard, not a wall.
- Atomic partial export `bola-rank-v7-metrics.json` (tmp+replace)
  **before** the baseline fit (fixing the v6 gap), after the baseline,
  after every stage, and incrementally inside long stages
  (`partial.bootstrap_ci`, `partial.permutation`).
- Stage failure recorded (`stages_failed`), later stages still run;
  budget-skipped stages marked `skipped: budget`; partial
  bootstrap/permutation marked `partial: budget`. Final `status` is
  `done` or `done_with_gaps`, never silently clean.

## Local validation (2026-12-23, this VM, shared ~1.5 CPU)
Detail: `labs/ml/bola-rank-v7-local-validation.json`.
- Notebook JSON valid (nbformat 4, python3 kernel), all 7 code cells
  compile, outputs empty, builder re-run byte-identical (sha above).
- Unpatched end-to-end smoke on tiny locally generated synthetic CSVs
  (6k train / 3k holdout, incl. a `LEAK_COL` = label that must not
  become a feature): all 5 stages done, none skipped/failed,
  `LEAK_COL` excluded, 100/100 bootstrap, 22/22 permutation features.
  Tiny-synthetic AUC 0.99433 is a smoke number only, not comparable to
  the real 600k/100k synthetic set. Local elapsed 127.2s is shared-VM
  inflation, **not** a Kaggle timing estimate.
- Guard tests pass: pre-baseline export (`status: started`), stage
  failure recorded with later stage running, budget skip recorded.
- Harmless warning expected on new sklearn: `LogisticRegression` `C`
  deprecation FutureWarning (kept for older-sklearn compatibility).

## Files / data
- Data: existing private dataset `bola-rank` already has the v4
  train/holdout files — **no upload needed**, but confirm the attached
  version actually contains `bola-rank-v4-train.csv` +
  `bola-rank-v4-holdout.csv` in the same directory before running.
- Upload only the notebook file `bola-rank-kaggle-v7.ipynb` into the
  existing private notebook `notebook284f951b2d`.

## Measured estimate for the Kaggle run
- Unit anchor: v4/v5 LightGBM fit at 600k rows = 23.82s on Kaggle CPU;
  v6 Version 8 (5 fits) finished in 2m42s private CPU, zero GPU.
- v7 fits: **1** baseline only; all 5 stages are prediction/resampling
  on ≤100k rows. CSV load (600k + 100k) dominates after the fit.
- **Total expected wall ~3–6 min**, inside the 1200s budget with wide
  margin; worst case the budget guard stops with partials kept.
- GPU quota: **0** (accelerator None). If wall time exceeds ~12 min or
  there is >10 min of silence, stop and read the partial export instead
  of letting it run.

## Exact parent browser steps (owner's word required first)
Do these in order; stop conditions are hard stops, not judgement calls.

1. Open Kaggle signed in as account `juraijmughal`; open the existing
   **private** notebook `notebook284f951b2d`. If it shows as public,
   STOP — do not run, report it.
2. Confirm the notebook's current version is **Version 8** (the v6
   run). If it is anything else, STOP and report the actual version —
   Version 9 is an expectation to verify, not a fact to assume.
3. Import/replace the notebook contents with the local file
   `labs/ml/bola-rank-kaggle-v7.ipynb` (sha256 above; if the uploaded
   file's cells do not start with the v7 markdown title "BOLA rank v7
   — calibration & robustness pack", STOP — wrong file). Keep the
   notebook **private**; do not rename it to anything public-facing.
4. Confirm dataset `bola-rank` is attached and its file list contains
   both `bola-rank-v4-train.csv` and `bola-rank-v4-holdout.csv`. If
   either is missing, STOP — do not upload a new dataset version
   without the owner's word.
5. Set accelerator to **None (CPU)**. Internet off is fine; no secrets
   needed. If the settings only offer GPU/TPU or the save dialogue
   does not offer "Run without an accelerator", STOP — never burn GPU
   quota on this notebook.
6. State the estimate to the owner before launching if not already
   done: ~3–6 min wall, hard budget 1200s in-notebook, GPU quota 0.
   Launch only on his explicit word.
7. **Save & Run All** (commit run, not just interactive) so the output
   is preserved as **Version 9**. In the dialogue choose "Run without
   an accelerator". Watch for, in order: `budget 1200 accelerator
   none-cpu`, the logged train/holdout paths (same directory, v4
   pair), `rows 600000 100000 AUC ~0.976-0.977`, then the 5 `STAGE`
   lines with bootstrap/permutation progress lines. Report if >10 min
   silence; stop the run if wall exceeds ~12 min and read the partial
   `bola-rank-v7-metrics.json` instead.
8. When the run finishes, confirm it landed as **Version 9** and the
   notebook + dataset are still **private**. If the version number is
   not 9, report the actual number plainly — do not relabel it.
9. Verify output `bola-rank-v7-metrics.json`: `schema:
   bola-rank-v7-metrics/v1`, `synthetic: true`, `accelerator:
   none-cpu`, `gpu_quota_used: 0`, `status: done`, all 5 stages in
   `stages_done`, `stages_failed`/`stages_skipped` empty, logged paths
   are the v4 pair, feature list is exactly the 22 allowlisted
   features, `rows_train` 600000 / `rows_holdout` 100000. Sanity
   anchor: baseline AUC ~0.976–0.977 (v6 Version 8: 0.97698) —
   materially different means wrong dataset version/pairing, not a
   discovery; report it as such.
10. Download `bola-rank-v7-metrics.json` into `labs/ml/`; do not
    overwrite any local `bola-rank-v6-*.json` or
    `bola-rank-v7-local-validation.json`. Report: baseline AUC,
    ECE + Platt test ECE/Brier raw vs calibrated, weakest slices,
    bootstrap CI, top permutation drops, precision/tests-per-confirmed
    at 1%/5% prevalence (threshold 0.5), elapsed, version number, and
    GPU quota after (expect unchanged).
11. Keep notebook + dataset private; quote results as synthetic-data
    confirmation of the local numbers, nothing more. No push without
    the owner's separate "push kar do".
