# B0LA-HUNT3R ML v7 — local CPU report (`labs/ml` only)

> **Governing caveats.** All data is **synthetic** (`source=synthetic-v2`,
> v4 train/holdout files). Every number is an upper bound on learning the
> generator's structure, not a field/client result. **ML ranks only; the
> deterministic oracle confirms.** Low score = test later, never safe/discard.
> FULL features are **post-probe** (cross-identity replay = the BOLA test
> itself, v6 review C1); v7's new PRE/OWNER tiers are the first evaluation
> of ranking *before* that replay. Local CPU only, no GPU, no Kaggle run,
> no push. v6 reference: Kaggle CPU AUC 0.97698 (600k/700-tree class model);
> v7 local fits are deliberately smaller (50–80k rows, 200 trees), so v7
> AUCs below are **not** a regression vs v6 — comparisons are within-v7,
> same rows/config/seed.

## What v7 adds over v6

| Gap in v6 | v7 experiment | Script → JSON |
|---|---|---|
| Only post-probe features ranked | PRE (8) / OWNER (11) / FULL (22) / ENGINEERED (32) tiers + heuristic + seed-average, paired sessions with bootstrap CIs | `v7_ranked_benchmark.py` → `bola-rank-v7-ranked.json` |
| Calibration only at 21.9% prevalence | Prevalence-shift calibration at 5% / 1% / 0.2% + closed-form prior-shift correction + π′ mis-estimation sensitivity | `v7_calibration.py` → `bola-rank-v7-calibration.json` |
| Model-seed stability only, fixed rows | 5 data-seeds × 4 model-seeds factorial, variance decomposition, seed-averaging test | `v7_seed_stability.py` → `bola-rank-v7-seeds.json` |

Shared `v7_common.py`: feature tiers, engineered contrasts, metrics, and a
**hard budget in code** — checked between stages *and* every 50 trees via
LightGBM callback (raises inside `fit`). Verified by a 3s-cap smoke run:
aborted at tree 100, partial JSON checkpointed with
`status: budget_exceeded_partial` (smoke output to `/tmp`, production JSONs
untouched). Progress printed throughout; JSONs checkpointed atomically
(tmp + rename) after each policy/fit. Measured wall times (shared CPU,
`n_jobs=1`): ranked **103.6s**/600s cap, calibration **14.7s**/600s,
seeds **82.0s**/900s. Total ≈200s, GPU quota 0.

## 1. Ranked benchmark — pre-probe ranking is weak; engineered features help a hair

80k stratified train rows (seed 20261221), 200 trees / lr 0.06 / leaves 31,
full 100k holdout (21,887 confirmed, 21.887% prevalence).

| Policy | Features | AUC | AP | p@1000 | NDCG@1000 | Tests to 90% recall |
|---|---|---|---|---|---|---|
| pre | 8 (method/id/path/graphql) | 0.704646 | 0.42853 | 0.683 | 0.692751 | 76,202 |
| owner | 11 (+owner response) | 0.71742 | 0.442461 | 0.707 | 0.714835 | 75,559 |
| heuristic (v6 status-first, post-probe) | — | 0.71551 | 0.362081 | 0.49 | 0.494245 | 60,914 |
| full (v6 features) | 22 post-probe | 0.97558 | 0.937272 | 1.0 | 1.0 | 26,866 |
| **engineered** | 22 + 10 contrasts | **0.975754** | **0.937776** | 1.0 | 1.0 | **26,800** |
| full_seedavg (5 seeds) | 22 post-probe | 0.975701 | 0.937617 | 1.0 | 1.0 | 26,887 |

Paired sessions (500 candidates, 200 sessions/scenario, identical candidate
sets per policy; mean tests-to-first-confirmed):

| Scenario | pre | owner | full | engineered | seedavg | heuristic |
|---|---|---|---|---|---|---|
| 1/500 (0.2%) | 137.7 (med 88.5) | 136.3 | 15.84 (med 1) | **14.91** (med 1) | 15.64 | 136.2 |
| 5/500 (1%) | 26.26 (med 13) | 24.49 | 1.0 | 1.005 | 1.0 | 39.4 |

Paired bootstrap (1000 resamples) mean extra tests vs full at 1/500:
pre **+121.8** [102.6, 139.0], owner +120.4, heuristic +120.4,
engineered **−0.94 [−2.69, +0.37]** (CI includes 0 — not proven),
seedavg −0.21 [−0.56, +0.10] (includes 0).

**Honest reading.** (1) Before probing, ML ranking is only modestly useful
on synthetic data: PRE AUC 0.705 ≈ heuristic 0.716, though its AP (0.429 vs
0.362), p@1000 (0.683 vs 0.49) and 5/500 sessions (26.3 vs 39.4 tests,
recall@10 0.113 vs 0.062; random ≈83 tests / 0.02) beat the heuristic.
The signal is in the replay, as v6's post-probe caveat implied — v7 now
quantifies it: ~0.27 AUC and ~122 tests-to-first at 0.2% prevalence.
Operationally: PRE/OWNER ranking can order *which candidates to replay
first*, but expect heuristic-class gains, not FULL-class gains.
(2) Engineered contrasts give the best AUC/AP (+0.000174/+0.000504 over
full) and fewest tests-to-90%, but the session advantage is inside noise;
treat as "no harm, possible small gain", needs a larger/seed-averaged
confirmation before adopting. (3) p@1000 = 1.0 saturation persists
(synthetic artefact, as in v6 — never quote as field precision).
(4) Session means at 1/500 are tail-driven (median 1, max 220–242);
quote median/p90 alongside.

## 2. Calibration — raw scores are not probabilities at session prevalence; prior-shift fixes it (if π′ known)

60k train, tune/test 49,999/50,001 split (v6 protocol). Temperature
T = 0.916261 fit on tune. Weighted ECE/Brier/NLL on test, importance-
weighted to target prevalence π′:

| π′ | ECE raw | ECE temp | ECE Platt | ECE isotonic | ECE prior-shift | ECE temp+prior | Mean pred raw |
|---|---|---|---|---|---|---|---|
| 21.8876% (natural) | 0.005829 | 0.005237 | 0.014999 | 0.002012 | 0.00583 | 0.005236 | 0.2195 |
| 5% | 0.048156 | 0.042902 | 0.045801 | 0.045303 | 0.002637 | **0.002323** | 0.0975 |
| 1% | 0.058784 | 0.053435 | 0.056605 | 0.056065 | 0.001217 | **0.000966** | 0.0687 |
| 0.2% | 0.06091 | 0.055569 | 0.058766 | 0.058218 | 0.000519 | **0.000454** | 0.0629 |

At 1% prevalence the raw score averages 0.069 — reading it as a
probability overstates risk ~7×; no tune-fitted calibrator (temperature/
Platt/isotonic, all fit at 21.9%) fixes that, because they cannot know
the deployment prevalence. The Saerens prior-shift correction
(odds ×= odds(π′)/odds(π)) cuts ECE ~50–100× and NLL at 1% from
0.0783 → 0.0180 (temp+prior). **Oracle assumption, labelled in JSON:**
π′ is the true target prevalence. Sensitivity: mis-estimating π′ by 2×
or ½ still beats raw by a wide margin (ECE at 1%: 0.004055 / 0.003334
vs raw 0.058784), so a rough prevalence estimate suffices on synthetic
data. Prior-shift/temperature are monotonic — ranking unchanged; only
score meaning and fixed-threshold behaviour change. Selective prediction
(test, natural prevalence): top 1%/5%/10% by score are precision 1.0
(synthetic perfect-prefix artefact), top 25% precision 0.771 / recall
0.880, top 50% recall 0.998.

**Use:** before showing any score as a probability or applying a fixed
threshold in a real session, prior-shift it with an estimated session
prevalence; re-fit temperature on real lab labels. Synthetic ECEs are
lower bounds on field miscalibration.

## 3. Seed stability — data seed dominates; seed-averaging is a consistent small win

20 fits (5 data × 4 model seeds, 50k rows each): AUC mean **0.975048**,
std 0.000212, range 0.974739–0.975323; AP mean 0.936144, std 0.00046.
Two-way ANOVA variance decomposition: **data-seed 87.2%** of AUC variance
(86.0% AP), model-seed **3.8%** (3.9% AP), residual/interaction 9.0%.
v6's model-seed-only std (0.000065) therefore understated retrain
variance ~3× — which rows you train on matters far more than the model
seed. Pairwise across all 20: Spearman mean 0.993389 (min 0.991091),
top-1000 overlap mean **648.6/1000** (min 515) — list churn is larger
across data seeds than v6's 734.7 across model seeds; never hard-code a
top-k list.

**Seed-averaging** (mean score of 4 model seeds, per data seed) beat the
mean single seed on **all 5** data seeds: ΔAUC mean **+0.000182**
(range +0.000167…+0.000195), ΔAP +0.000411, and beat even the *best*
single seed every time (+0.000053…+0.000135). Averaged AUC mean 0.97523.
Cost: 4× fit/predict. This is the most reliable v7 improvement —
small, consistent, mechanism understood (variance reduction).

## Recommendations / next

1. **Adopt seed-averaging** (4–5 seeds) for any shipped ranker; report
   data-seed variance, not just model-seed, in future stability claims.
2. **Prior-shift scores** with estimated session prevalence before any
   probability/threshold use; validate π′ estimation on lab sessions.
3. **Two-stage ranking:** PRE/OWNER order for replay priority
   (heuristic-class gain), FULL order for inspection/confirmation —
   and label them as such externally; do not claim FULL gains pre-probe.
4. Engineered contrasts: confirm with seed-averaged engineered vs
   seed-averaged full at larger train size before adopting (+32% fit time
   here: 7.3s vs 4.4s).
5. Still missing (unchanged from v6): real lab labels, real Autorize
   benchmark, first client. Nothing here is field evidence.

## Files

- `v7_common.py`, `v7_ranked_benchmark.py`, `v7_calibration.py`,
  `v7_seed_stability.py` — run with `../../.venv/bin/python <script>`;
  hard cap via `V7_TIME_CAP_S`, output override via `V7_OUT`.
- `bola-rank-v7-ranked.json`, `bola-rank-v7-calibration.json`,
  `bola-rank-v7-seeds.json` — all `status: complete`, synthetic-labelled,
  with measured timing + cap + `gpu_quota_used: 0`.
- This report: `V7-REPORT.md`. Local only; nothing pushed.
