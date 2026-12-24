"""v7 ranked benchmark: WHAT can ranking do before probing?

v6 ranked only post-probe FULL features (replay already spent). v7
compares, same rows/config/seed, four tiers + heuristic + seed-average:
  pre         method/id/path/graphql only (8) -- rank BEFORE any replay
  owner       pre + owner response (11) -- rank after owner fetch only
  full        v6 22 post-probe features
  engineered  full + 10 explicit cross-identity contrasts
  full_seedavg  mean score of 5 model seeds (full tier)
Session sim (500 cand., k=1/5 confirmed, 200 sessions, paired) +
paired bootstrap CI on tests-to-first differences. Synthetic only;
ML ranks, oracle confirms. Local CPU, hard budget in code.
Run: ../../.venv/bin/python v7_ranked_benchmark.py
Out: bola-rank-v7-ranked.json (checkpointed per policy)
"""
import os, time
import lightgbm as lgb, numpy as np, pandas as pd
from v7_common import (Budget, CFG, CAVEAT, HOLDOUT_CSV, TRAIN_CSV,
                       heuristic, matrix, r6, ranking_metrics,
                       stratified_idx, write_json)

CAP = float(os.environ.get("V7_TIME_CAP_S", "600"))
OUT = os.environ.get("V7_OUT", os.path.join(os.path.dirname(
    os.path.abspath(__file__)), "bola-rank-v7-ranked.json"))
TRAIN_N, SUB_SEED, SESSIONS, SIZE, KS = 80_000, 20261221, 200, 500, [1, 5]
b = Budget(CAP, "v7-ranked")

def fit_score(tier, tr, ho, idx, y, yh, seed=42):
    X, cols = matrix(tr.iloc[idx], tier); Xh, _ = matrix(ho, tier)
    b.check(f"fit {tier} seed{seed}")
    t = time.time()
    m = lgb.LGBMClassifier(random_state=seed, bagging_seed=seed,
                           feature_fraction_seed=seed,
                           data_random_seed=seed, **CFG)
    m.fit(X, y, callbacks=[b.callback(CFG["n_estimators"])])
    fit_s = time.time() - t; t = time.time()
    s = m.predict_proba(Xh)[:, 1]; pred_s = time.time() - t
    b.log(f"{tier} seed{seed}: fit {fit_s:.1f}s predict {pred_s:.1f}s "
          f"AUC {ranking_metrics(yh, s)['auc']}")
    return s, cols, fit_s, pred_s

def sessions(y, scores):
    """Paired sessions: identical candidate sets for every policy."""
    pos, neg = np.flatnonzero(y == 1), np.flatnonzero(y == 0)
    out = {}
    for k in KS:
        b.check(f"sessions k={k}")
        rng = np.random.default_rng(20_000 + k)
        firsts = {p: [] for p in scores}; rec10 = {p: [] for p in scores}
        for _ in range(SESSIONS):
            cand = np.concatenate([rng.choice(pos, k, replace=False),
                                   rng.choice(neg, SIZE-k, replace=False)])
            for p, s in scores.items():
                yo = y[cand[np.argsort(-s[cand], kind="stable")]]
                firsts[p].append(int(np.flatnonzero(yo)[0]) + 1)
                rec10[p].append(float(yo[:10].sum() / k))
        scen = {}
        for p in scores:
            f = np.asarray(firsts[p], float)
            scen[p] = {"tests_to_first_mean": r6(f.mean()),
                       "median": r6(np.median(f)),
                       "p90": r6(np.percentile(f, 90)), "max": int(f.max()),
                       "recall_at_10_mean": r6(np.mean(rec10[p]))}
        # paired bootstrap: policy minus full (positive = slower than full)
        rngb = np.random.default_rng(7); diffs = {}
        base = np.asarray(firsts["full"], float)
        for p in scores:
            if p == "full": continue
            d = np.asarray(firsts[p], float) - base
            boots = [d[rngb.integers(0, len(d), len(d))].mean()
                     for _ in range(1000)]
            diffs[p] = {"mean_extra_tests_vs_full": r6(d.mean()),
                        "ci95": [r6(np.percentile(boots, 2.5)),
                                 r6(np.percentile(boots, 97.5))]}
        out[f"k{k}_of_{SIZE}"] = {"confirmed_per_session": k,
            "prevalence": k/SIZE, "sessions": SESSIONS,
            "policies": scen, "paired_diff_vs_full": diffs}
        b.log(f"sessions k={k}: " + " ".join(
            f"{p}={scen[p]['tests_to_first_mean']}" for p in scen))
    return out

def main():
    b.log(f"start cap={CAP:.0f}s train_n={TRAIN_N} (SYNTHETIC, CPU)")
    res = {"schema": "bola-rank-v7-ranked/v1", "status": "running",
           "synthetic": True, "caveat": CAVEAT,
           "improvement_over_v6": ("pre/owner tiers rank before replay "
             "(v6 full-only, post-probe); engineered contrasts; "
             "seed-averaged policy; paired session CIs"),
           "config": CFG, "train_rows_used": TRAIN_N,
           "subsample_seed": SUB_SEED, "policies": {}}
    write_json(OUT, res)
    tr = pd.read_csv(TRAIN_CSV); ho = pd.read_csv(HOLDOUT_CSV)
    y_all, yh = tr.label_binary.values, ho.label_binary.values
    idx = stratified_idx(y_all, TRAIN_N, SUB_SEED); y = y_all[idx]
    res["data"] = {"train_rows_file": len(tr), "holdout_rows": len(ho),
                   "holdout_prevalence": r6(yh.mean()),
                   "holdout_confirmed": int(yh.sum())}
    scores = {}
    try:
        for tier in ("pre", "owner", "full", "engineered"):
            s, cols, fs, ps = fit_score(tier, tr, ho, idx, y, yh)
            scores[tier] = s
            res["policies"][tier] = {"features": cols, "n_features": len(cols),
                "fit_seconds": r6(fs), "predict_seconds": r6(ps),
                **ranking_metrics(yh, s)}
            write_json(OUT, res)
        # seed-averaged full (seeds 0..4; seed42 full above is separate)
        ss, fs_tot = [], 0.0
        for seed in range(5):
            s, _, fs, _ = fit_score("full", tr, ho, idx, y, yh, seed)
            ss.append(s); fs_tot += fs
        scores["full_seedavg"] = np.mean(ss, axis=0)
        res["policies"]["full_seedavg"] = {
            "features": res["policies"]["full"]["features"],
            "seeds": list(range(5)), "fit_seconds_total": r6(fs_tot),
            **ranking_metrics(yh, scores["full_seedavg"])}
        scores["heuristic"] = heuristic(ho)
        res["policies"]["heuristic"] = {"note": "v6 status-first, post-probe",
                                        **ranking_metrics(yh, scores["heuristic"])}
        write_json(OUT, res)
        res["session_simulation"] = sessions(yh, scores)
        res["status"] = "complete"
    except TimeoutError as e:
        res["status"] = "budget_exceeded_partial"; res["error"] = str(e)
        b.log(str(e))
    res["timing"] = {"total_seconds": r6(b.elapsed()), "hard_cap_seconds": CAP,
                     "device": "cpu", "gpu_quota_used": 0}
    write_json(OUT, res)
    b.log(f"wrote {OUT} status={res['status']}")
    for p, m in res["policies"].items():
        print(f"  {p:14s} AUC={m['auc']} AP={m['average_precision']} "
              f"p@1000={m['precision_at_1000']} NDCG@1000={m['ndcg_at_1000']}")

if __name__ == "__main__":
    main()
