"""v7 seed stability: model-seed x data-seed factorial + seed averaging.

v6 varied only model seed on one fixed 50k subsample. v7 crosses
5 data-subsample seeds x 4 model seeds (20 fits, 50k rows, full tier),
decomposes AUC/AP variance into data vs model vs residual (two-way
ANOVA sums of squares), measures top-1000 churn, and tests whether
seed-averaging (mean of 4 model seeds per data seed) beats the average
single seed and reduces churn. Synthetic; ML ranks, oracle confirms.
Local CPU, hard budget in code, checkpoint after every fit.
Run: ../../.venv/bin/python v7_seed_stability.py
Out: bola-rank-v7-seeds.json
"""
import itertools, os, time
import lightgbm as lgb, numpy as np, pandas as pd
from scipy.stats import rankdata
from v7_common import (Budget, CFG, CAVEAT, HOLDOUT_CSV, TRAIN_CSV, matrix,
                       r6, ranking_metrics, stratified_idx, write_json)

CAP = float(os.environ.get("V7_TIME_CAP_S", "900"))
OUT = os.environ.get("V7_OUT", os.path.join(os.path.dirname(
    os.path.abspath(__file__)), "bola-rank-v7-seeds.json"))
DATA_SEEDS = [20261221, 1, 2, 3, 4]; MODEL_SEEDS = [0, 1, 2, 3]; N = 50_000
b = Budget(CAP, "v7-seeds")

def spread(v):
    v = np.asarray(v, float)
    return {"mean": r6(v.mean()), "std_sample": r6(v.std(ddof=1)),
            "min": r6(v.min()), "max": r6(v.max()), "range": r6(v.max()-v.min())}

def anova(grid):
    """Two-way ANOVA SS decomposition (rows=data, cols=model, 1 obs/cell)."""
    g = np.asarray(grid, float); grand = g.mean()
    ss_tot = float(((g-grand)**2).sum())
    ss_row = float(g.shape[1]*((g.mean(1)-grand)**2).sum())
    ss_col = float(g.shape[0]*((g.mean(0)-grand)**2).sum())
    ss_res = ss_tot - ss_row - ss_col
    f = lambda ss: r6(ss/ss_tot) if ss_tot > 0 else None
    return {"ss_total": ss_tot, "frac_data_seed": f(ss_row),
            "frac_model_seed": f(ss_col), "frac_residual_interaction": f(ss_res),
            "note": "1 obs/cell: residual = interaction+noise, not separable"}

def main():
    b.log(f"start cap={CAP:.0f}s {len(DATA_SEEDS)}x{len(MODEL_SEEDS)} fits (SYNTHETIC, CPU)")
    res = {"schema": "bola-rank-v7-seeds/v1", "status": "running",
           "synthetic": True, "caveat": CAVEAT,
           "improvement_over_v6": ("data-seed x model-seed factorial + "
             "variance decomposition + seed-averaging test; v6 was "
             "model-seed only on fixed rows"),
           "config": CFG, "train_rows_per_fit": N,
           "data_seeds": DATA_SEEDS, "model_seeds": MODEL_SEEDS, "fits": []}
    write_json(OUT, res)
    tr = pd.read_csv(TRAIN_CSV); ho = pd.read_csv(HOLDOUT_CSV)
    y_all, yh = tr.label_binary.values, ho.label_binary.values
    Xh, _ = matrix(ho, "full")
    scores = {}  # (d,m) -> score vector
    try:
        for d in DATA_SEEDS:
            idx = stratified_idx(y_all, N, d)
            X, _ = matrix(tr.iloc[idx], "full"); y = y_all[idx]
            for ms in MODEL_SEEDS:
                b.check(f"fit data{d} model{ms}"); t = time.time()
                m = lgb.LGBMClassifier(random_state=ms, bagging_seed=ms,
                    feature_fraction_seed=ms, data_random_seed=ms, **CFG)
                m.fit(X, y, callbacks=[b.callback(CFG["n_estimators"])])
                s = m.predict_proba(Xh)[:, 1]; scores[(d, ms)] = s
                met = ranking_metrics(yh, s)
                res["fits"].append({"data_seed": d, "model_seed": ms,
                    "fit_predict_seconds": r6(time.time()-t), **met})
                b.log(f"data={d} model={ms} AUC={met['auc']} AP={met['average_precision']} "
                      f"({len(res['fits'])}/20)")
                write_json(OUT, res)
        for metric in ("auc", "average_precision"):
            grid = [[next(f[metric] for f in res["fits"]
                          if f["data_seed"] == d and f["model_seed"] == ms)
                     for ms in MODEL_SEEDS] for d in DATA_SEEDS]
            res[f"{metric}_grid_data_x_model"] = grid
            res[f"{metric}_spread_all20"] = spread(np.ravel(grid))
            res[f"{metric}_variance_decomposition"] = anova(grid)
        # top-1000 churn + spearman across all 20
        keys = list(scores)
        tops = {k: set(np.argsort(-scores[k])[:1000].tolist()) for k in keys}
        ov = [len(tops[a] & tops[c]) for a, c in itertools.combinations(keys, 2)]
        ranks = np.vstack([rankdata(scores[k]) for k in keys])
        corr = np.corrcoef(ranks)
        sp = [corr[i, j] for i, j in itertools.combinations(range(len(keys)), 2)]
        res["pairwise_all20"] = {"top1000_overlap": spread(ov),
                                 "spearman": spread(sp), "n_pairs": len(ov)}
        # seed-averaging per data seed vs its single seeds
        avg_rows = []
        for d in DATA_SEEDS:
            s_avg = np.mean([scores[(d, ms)] for ms in MODEL_SEEDS], axis=0)
            met = ranking_metrics(yh, s_avg)
            singles = [f for f in res["fits"] if f["data_seed"] == d]
            avg_rows.append({"data_seed": d, **met,
                "delta_auc_vs_mean_single": r6(met["auc"] - np.mean([f["auc"] for f in singles])),
                "delta_ap_vs_mean_single": r6(met["average_precision"] - np.mean([f["average_precision"] for f in singles])),
                "delta_auc_vs_best_single": r6(met["auc"] - max(f["auc"] for f in singles))})
            b.log(f"seedavg data={d} AUC={met['auc']} d_vs_mean={avg_rows[-1]['delta_auc_vs_mean_single']}")
        res["seed_averaged_per_data_seed"] = avg_rows
        res["seed_averaged_summary"] = {
            "auc": spread([r["auc"] for r in avg_rows]),
            "mean_delta_auc_vs_mean_single": r6(np.mean([r["delta_auc_vs_mean_single"] for r in avg_rows])),
            "mean_delta_ap_vs_mean_single": r6(np.mean([r["delta_ap_vs_mean_single"] for r in avg_rows]))}
        res["status"] = "complete"
    except TimeoutError as e:
        res["status"] = "budget_exceeded_partial"; res["error"] = str(e); b.log(str(e))
    res["timing"] = {"total_seconds": r6(b.elapsed()), "hard_cap_seconds": CAP,
                     "device": "cpu", "gpu_quota_used": 0}
    write_json(OUT, res); b.log(f"wrote {OUT} status={res['status']}")

if __name__ == "__main__":
    main()
