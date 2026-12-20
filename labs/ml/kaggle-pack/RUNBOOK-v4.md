# Kaggle runbook — B0LA-HUNT3R ML notebook v4 GPU sweep (prepared 2026-12-19, NOT run)

Account: juraijmughal. Everything stays PRIVATE. User ordered GPU use 2026-12-19 19:09 PKT ("YES KARO").

## Why v4
v3.1 proved CPU faster at 260k rows and ran CPU-only (successful 19 Dec, AUC 0.97624,
zero GPU quota). v4 gives the GPU a workload where it can matter: **600k train /
100k holdout**, bigger trees (leaves to 255, est to 1200). Sweep is **sequential on
ONE GPU** — v3 hung ~3h with two multiprocessing OpenCL workers and no output;
that design is banned here.

## Files (labs/ml/)
- `bola-rank-v4-train.csv` — 600,000 rows, 55MB, seed 20261219, prevalence 0.220,
  sha256 8b72dc0e1ba53ae85b9baba2b555a929aece6c67507a9c98964d24a3de943455
- `bola-rank-v4-holdout.csv` — 100,000 rows, 9.2MB, seed 20261220, prevalence 0.219,
  sha256 ee9a4ff26e9f454780e73cd0b308dd0beef6c331026a58f0acc3384d81601bd6
- Generated with existing generator: `ml-export --v2 --rows N --seed S` (fresh build;
  the Dec-16 binary in go/ is stale and lacks --v2). Same 22 structural features,
  label mix defended/confirmed/public/shared ~38/22/20/20%.
- `bola-rank-kaggle-v4.ipynb` — 11 cells, sha256
  b4f5e319b2400994f9a8e606963491a0e20faaa8f6fa3026feb63d4493ca3657
  (builder: `build_nb_v4.py`)

## Notebook design / guardrails
- Timing cell first: one config (est 700, leaves 127) CPU vs GPU, both reported.
- Sweep: 36 configs = leaves [63,127,255] x lr [0.02,0.03,0.05] x est [700,1200]
  x mcs [20,40], ff 0.9, sequential single GPU (`cuda` then `gpu`, max_bin=63,
  gpu_use_dp=False), CPU fallback printed if GPU unavailable.
- Progress line after every config (elapsed, cfg, AUC, best-so-far).
- **Hard sweep budget 1800s**: stops, keeps partial results, export still runs.
- **Partial export**: `bola-rank-v4-metrics.json` rewritten after every config
  (partial=true), final export overwrites with partial=false + weights JSON.
- Final model on best config; metrics on v4 holdout + v2 holdout cross-check
  (if attached), ECE/Brier, p@/r@, conformal abstention.

## Measured unit timing + estimate (honest)
- Local (this VM, 1.5 shared cores): 40k rows est40 = 1.62s CPU; scaling to
  600k/est700 predicts ~425s locally — a full local run was killed by a service
  restart at 382s unfinished, consistent. Local numbers do NOT predict Kaggle.
- Kaggle anchors: v3 timing cell 260k rows est400 GPU 10.73s vs CPU 4.83s;
  v3.1 sweep 36 configs (est 400/700, 260k rows) = 404s CPU (~11s/config).
- v4 estimate: 2.3x rows, ~1.7x est, larger leaves. GPU per config est.
  **15–35s**; 36 configs = **~9–21 min sweep**, inside the 1800s budget in the
  expected case; worst case the budget stops it with partial results exported.
  Total commit run est. **12–25 min wall-clock = ~0.2–0.4 GPU-quota hours** of 30.
  This is an estimate from anchors, not a guarantee — the timing cell + first
  progress lines will show the real unit cost within ~1 minute.

## Local validation done
- All code cells compile. Small run (40k/20k subsample, est40, budget forced 1s):
  budget stop fired after 2 configs, partial metrics written, final export ran,
  AUC 0.969 on the small subsample (not comparable to full-data numbers).
  Found+fixed conformal split assuming 100k holdout (now len//2).

## Exact steps for main agent (browser, Muse's own browser per 18 Dec direction)
1. Upload v4 CSVs as new version of private dataset `bola-rank`
   (https://www.kaggle.com/datasets/juraijmughal/bola-rank) — keep v1/v2 files;
   notebook also uses v2 holdout cross-check if present. ~64MB upload.
2. Open https://www.kaggle.com/code/juraijmughal/notebook284f951b2d/edit,
   File → Import Notebook → `bola-rank-kaggle-v4.ipynb` (replace).
3. Settings → Accelerator: **GPU T4 x2**. Confirm dataset attached.
4. Save Version → Save & Run All (commit run). Do not leave interactive session.
5. Watch progress lines; if no new line for >10 min, report honestly — do not
   let it burn like v3. Budget caps sweep at 1800s regardless.
6. On success download `bola-rank-v4-weights.json` + `bola-rank-v4-metrics.json`
   to labs/ml/; report best config, AUC, p@1000, sweep_completed/36, cpu_s vs
   gpu_s, runtime, GPU quota after.

## Honesty notes
- Synthetic data; metrics are an upper bound, not field results.
- Model ranks test order only; deterministic oracle confirms. No TPU (no LightGBM backend).
- If GPU is still slower than CPU at 600k, say so plainly — that is a result, not a failure.
