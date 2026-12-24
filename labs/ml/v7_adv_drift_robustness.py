"""v7 adversarial: drift / robustness of the ranking layer.

Frozen full-feature model (synthetic-v2) scored under: same-generator
PSI baseline, prevalence shift, covariate reweighting (observable
strata), blind API-change transforms (applied to ALL rows / by
observable trigger, never by label), probe missingness, cell
corruption, and small-sample retraining recovery on drifted data.
Calibration (ECE/Brier) tracked alongside AUC/AP/p@k because drift
breaks calibration before ranking.

SYNTHETIC labelled data only; upper bound, not field result. Drift
magnitudes are invented stress scenarios, not measured field drift.
Post-probe caveat applies to the full model (see leakage audit).
Local CPU, hard budget V7_ADV_BUDGET_S (default 300s), progress,
checkpoint JSON. No push / no Kaggle.
Run: ../../.venv/bin/python v7_adv_drift_robustness.py
"""
import os, numpy as np, pandas as pd
import lightgbm as lgb
from sklearn.metrics import roc_auc_score
from v7_common import (Budget, CFG, CAVEAT, FULL22, HERE, HOLDOUT_CSV,
                       TRAIN_CSV, r6, ranking_metrics, stratified_idx,
                       write_json)

OUT = os.path.join(HERE, "bola-rank-v7-adv-drift.json")
B = Budget(float(os.environ.get("V7_ADV_BUDGET_S", "300")), "v7-drift")
R = {"experiment": "v7 adversarial drift/robustness", "caveat": CAVEAT,
     "note": "All transforms label-blind unless explicitly named; "
             "magnitudes invented stress tests on synthetic data."}

def calib(y, p):
    bins = np.clip((p * 10).astype(int), 0, 9); ece = 0.0
    for b in range(10):
        m = bins == b
        if m.sum(): ece += m.mean() * abs(p[m].mean() - y[m].mean())
    return {"ece10": r6(ece), "brier": r6(np.mean((p - y) ** 2))}

def score(model, df):
    p = model.predict_proba(df[FULL22].values)[:, 1]
    return {**ranking_metrics(df.label_binary.values, p),
            **calib(df.label_binary.values, p)}, p

def psi(a, b, bins=10):
    qs = np.unique(np.quantile(a, np.linspace(0, 1, bins + 1)))
    if len(qs) < 3:  # binary/low-cardinality: value proportions
        vals = np.unique(np.concatenate([a, b]))
        pa = np.array([(a == v).mean() for v in vals])
        pb = np.array([(b == v).mean() for v in vals])
    else:
        pa = np.histogram(a, qs)[0] / len(a)
        pb = np.histogram(b, qs)[0] / len(b)
    pa = np.clip(pa, 1e-4, None); pb = np.clip(pb, 1e-4, None)
    return float(np.sum((pb - pa) * np.log(pb / pa)))

def main():
    B.log("loading + frozen model fit (60k train / 25k holdout, synthetic)")
    trf = pd.read_csv(TRAIN_CSV); hof = pd.read_csv(HOLDOUT_CSV)
    tr = trf.iloc[stratified_idx(trf.label_binary.values, 60000, 7)]
    ho = hof.iloc[stratified_idx(hof.label_binary.values, 25000, 7)] \
            .reset_index(drop=True)
    model = lgb.LGBMClassifier(random_state=42, **CFG)
    model.fit(tr[FULL22].values, tr.label_binary.values,
              callbacks=[B.callback(CFG["n_estimators"])])
    clean, p_clean = score(model, ho)
    R["clean"] = clean; R["sample"] = {"train": len(tr), "holdout": len(ho)}
    write_json(OUT, {**R, "status": "running", "elapsed_s": r6(B.elapsed())})

    B.check("psi"); B.log("PSI train-vs-holdout (same generator baseline)")
    R["psi_train_vs_holdout"] = {f: r6(psi(trf[f].values, hof[f].values))
                                 for f in FULL22}
    R["psi_max"] = max(R["psi_train_vs_holdout"].items(), key=lambda kv: kv[1])

    B.check("prevalence"); B.log("prevalence shift (subsample positives)")
    rng = np.random.default_rng(3); R["prevalence_shift"] = {}
    pos = ho[ho.label_binary == 1]; neg = ho[ho.label_binary == 0]
    for prev in [0.002, 0.01, 0.05, 0.22, 0.50]:
        npos = int(prev / (1 - prev) * len(neg))
        sub = pd.concat([neg, pos.sample(npos, random_state=3,
                        replace=npos > len(pos))])
        m, _ = score(model, sub.reset_index(drop=True))
        m["actual_prevalence"] = r6(sub.label_binary.mean())
        R["prevalence_shift"][str(prev)] = m
    write_json(OUT, {**R, "status": "running", "elapsed_s": r6(B.elapsed())})

    B.check("covariate"); B.log("covariate reweighting (weighted AUC)")
    R["covariate_reweight"] = {}
    for name, w in [("graphql_x5", np.where(ho.graphql == 1, 5, 1)),
                    ("delete_x5", np.where(ho.method_delete == 1, 5, 1)),
                    ("global_id_x5", np.where(ho.id_type == 3, 5, 1)),
                    ("read_only", np.where(
                        (ho.method_write == 0) & (ho.method_delete == 0), 5, 1)),
                    ("write_delete_only", np.where(
                        (ho.method_write == 1) | (ho.method_delete == 1), 5, 1))]:
        R["covariate_reweight"][name] = {
            "weighted_auc": r6(roc_auc_score(ho.label_binary, p_clean,
                                             sample_weight=w)),
            "effective_prevalence": r6(np.average(ho.label_binary, weights=w))}

    # Blind API-change transforms: observable trigger, label never used.
    B.check("blind drift"); B.log("blind API-change drift transforms")
    def T(fn):
        d = ho.copy(); fn(d); return score(model, d)[0]
    R["blind_drift"] = {
     "strip_private_keys_all": T(lambda d: d.__setitem__(
         ["private_keys_other", "private_keys_anon"], 0)),
     "status_normalise_403_to_404": T(lambda d: (
         d.__setitem__("status_other_404",
                       np.maximum(d.status_other_404, d.status_other_401_403)),
         d.__setitem__("status_other_401_403", 0))),
     "length_padding_x1.5_other_anon": T(lambda d: d.__setitem__(
         ["length_ratio_other", "length_ratio_anon"],
         d[["length_ratio_other", "length_ratio_anon"]] * 1.5)),
     "key_overlap_capped_0.5": T(lambda d: d.__setitem__(
         ["key_overlap_other", "key_overlap_anon"],
         d[["key_overlap_other", "key_overlap_anon"]].clip(upper=0.5))),
     "anon_always_refused_view": T(lambda d: (
         d.__setitem__("status_anon_2xx", 0),
         d.__setitem__(["length_ratio_anon", "key_overlap_anon",
                        "private_keys_anon"], 0))),
     "signal_count_zeroed": T(lambda d: d.__setitem__("signal_count", 0)),
     "graphql_gateway_renames_keys(overlap_x0.6_if_graphql)": T(
         lambda d: d.__setitem__("key_overlap_other", np.where(
             d.graphql == 1, d.key_overlap_other * 0.6, d.key_overlap_other))),
    }
    write_json(OUT, {**R, "status": "running", "elapsed_s": r6(B.elapsed())})

    B.check("missing/corrupt"); B.log("probe missingness + cell corruption")
    POST = ["status_other_2xx","status_anon_2xx","status_other_401_403",
            "status_other_404","length_ratio_other","length_ratio_anon",
            "key_overlap_other","key_overlap_anon","private_keys_other",
            "private_keys_anon"]
    R["probe_missing_zero_fill"] = {}; R["cell_corruption"] = {}
    for frac in [0.1, 0.3, 0.5, 1.0]:
        aucs = []
        for rep in range(3):
            d = ho.copy(); m = rng.random(len(d)) < frac
            d.loc[m, POST] = 0; aucs.append(score(model, d)[0]["auc"])
        R["probe_missing_zero_fill"][str(frac)] = {
            "auc_mean": r6(np.mean(aucs)), "auc_std": r6(np.std(aucs))}
    for frac in [0.05, 0.1, 0.3]:
        aucs = []
        for rep in range(3):
            d = ho.copy(); X = d[FULL22].values.astype(float)
            mask = rng.random(X.shape) < frac
            X[mask] = rng.permutation(X, axis=0)[mask]  # marginal shuffle
            d[FULL22] = X; aucs.append(score(model, d)[0]["auc"])
        R["cell_corruption"][str(frac)] = {
            "auc_mean": r6(np.mean(aucs)), "auc_std": r6(np.std(aucs))}
    write_json(OUT, {**R, "status": "running", "elapsed_s": r6(B.elapsed())})

    # Retraining recovery under a compound blind drift.
    B.check("retrain recovery"); B.log("retrain-on-drifted recovery")
    def drift(d):
        d = d.copy()
        d[["private_keys_other", "private_keys_anon"]] = 0
        d["key_overlap_other"] = d.key_overlap_other.clip(upper=0.5)
        d["length_ratio_other"] *= 1.5
        return d
    ho_d = drift(ho); half = len(ho_d) // 2
    adapt, test = ho_d.iloc[:half], ho_d.iloc[half:]
    R["retrain_recovery"] = {"frozen_on_drifted_test": score(model, test)[0]}
    for n in [1000, 5000, 12500]:
        sub = adapt.iloc[stratified_idx(adapt.label_binary.values, n, 5)]
        m2 = lgb.LGBMClassifier(random_state=42, **CFG)
        m2.fit(sub[FULL22].values, sub.label_binary.values,
               callbacks=[B.callback(CFG["n_estimators"])])
        R["retrain_recovery"][f"retrained_on_{n}_drifted"] = score(m2, test)[0]
        B.log(f"  retrained n={n} auc={R['retrain_recovery'][f'retrained_on_{n}_drifted']['auc']}")
    R["retrain_recovery"]["note"] = ("Adaptation labels are synthetic "
      "ground truth revealed free; real recovery needs oracle-confirmed "
      "labels, which cost the probes ranking was meant to save.")
    write_json(OUT, {**R, "status": "complete", "elapsed_s": r6(B.elapsed())})
    B.log(f"DONE {OUT}")

if __name__ == "__main__":
    main()
