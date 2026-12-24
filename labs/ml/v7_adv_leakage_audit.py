"""v7 adversarial: leakage audit of labs/ml dataset/features.

Questions: (1) How much of the headline ranking quality is a
post-probe premium -- i.e. unavailable before the cross-identity
replay that IS the BOLA test? (2) Is there direct label leakage
(duplicate rows, deterministic rules, single-feature shortcuts,
signal_count)? (3) Generator reverse-causality: labels are picked
first and features drawn label-conditionally (go/internal/mlrank
generate.go/genRow, generate_v2.go), so the model inverts the
generator; quantify how separable that makes classes.

SYNTHETIC labelled data only (source=synthetic-v2). Upper bound, not
field result. Model ranks only; oracle confirms; low = test later.
Local CPU, hard budget V7_ADV_BUDGET_S (default 300s), progress,
checkpoint JSON after every stage. No push / no Kaggle.
Run: ../../.venv/bin/python v7_adv_leakage_audit.py
"""
import os, numpy as np, pandas as pd
import lightgbm as lgb
from sklearn.metrics import roc_auc_score
from v7_common import (Budget, CFG, CAVEAT, FULL22, HERE, HOLDOUT_CSV,
                       OWNER, POST_PROBE, PRE, TRAIN_CSV, r6,
                       ranking_metrics, stratified_idx, write_json)

OUT = os.path.join(HERE, "bola-rank-v7-adv-leakage.json")
B = Budget(float(os.environ.get("V7_ADV_BUDGET_S", "300")), "v7-leak")
SIGNAL = ["signal_count"]
POST_NOSIG = [f for f in POST_PROBE if f not in SIGNAL]
SIM = ["length_ratio_other","length_ratio_anon","key_overlap_other",
       "key_overlap_anon"]
SETS = {
 "pre_probe_only(8)": PRE,
 "pre+owner_baseline(11)": OWNER,
 "pre+owner+signal(12)": OWNER + SIGNAL,
 "post_probe_only_no_signal(10)": POST_NOSIG,
 "post_probe+signal(11)": POST_PROBE,
 "similarity_only(4)": SIM,
 "full_minus_signal(21)": [f for f in FULL22 if f not in SIGNAL],
 "full_minus_similarity(18)": [f for f in FULL22 if f not in SIM],
 "full(22)": FULL22,
}
R = {"experiment": "v7 adversarial leakage audit", "caveat": CAVEAT,
     "taxonomy": {"pre_probe": PRE,
       "owner_baseline_added": [f for f in OWNER if f not in PRE],
       "post_probe_cross_identity": POST_NOSIG,
       "signal_count_separate": SIGNAL,
       "signal_note": "mlrank.go calls signal_count 'heuristic signals "
         "fired pre-oracle', but generate.go draws it label-conditionally "
         "(confirmed 1-4, defended 0-1, public 0-2, shared 1-3) and "
         "generate_v2.go decorrelates it 50% (uniform 0-4). Treated as "
         "suspect, never as trusted pre-probe.",
       "generator_note": "Label-first generation: pickLabelV2 -> genRow "
         "draws every feature conditional on label -> v2 transforms. "
         "Model therefore inverts P(features|label); separability is a "
         "generator property, not evidence about real APIs."}}

def fit_pred(tr, ho, feats, ytr=None):
    m = lgb.LGBMClassifier(random_state=42, **CFG)
    m.fit(tr[feats].values, tr.label_binary.values if ytr is None else ytr,
          callbacks=[B.callback(CFG["n_estimators"])])
    return m, m.predict_proba(ho[feats].values)[:, 1]

def main():
    B.log("loading v4 train/holdout (synthetic-v2)")
    tr_full = pd.read_csv(TRAIN_CSV); ho_full = pd.read_csv(HOLDOUT_CSV)
    R["rows"] = {"train_full": len(tr_full), "holdout_full": len(ho_full),
      "train_prevalence": r6(tr_full.label_binary.mean()),
      "holdout_prevalence": r6(ho_full.label_binary.mean()),
      "label_mix_holdout": ho_full.label.value_counts(normalize=True)
                            .round(4).to_dict(),
      "sources": sorted(set(tr_full.source) | set(ho_full.source))}
    # --- direct leakage: exact duplicate feature vectors -------------
    B.check("duplicates"); B.log("exact-duplicate audit (full files)")
    htr = pd.util.hash_pandas_object(tr_full[FULL22], index=False)
    hho = pd.util.hash_pandas_object(ho_full[FULL22], index=False)
    inter = np.intersect1d(htr.values, hho.values)
    # conflicting-label duplicates inside holdout (hash -> >1 label)
    g = ho_full.assign(h=hho.values).groupby("h").label_binary.nunique()
    R["duplicate_audit"] = {
      "train_unique_feature_vectors": int(htr.nunique()),
      "holdout_unique_feature_vectors": int(hho.nunique()),
      "holdout_rows_whose_vector_appears_in_train":
        int(hho.isin(set(htr.values)).sum()),
      "shared_unique_vectors": int(len(inter)),
      "holdout_vectors_with_conflicting_labels": int((g > 1).sum()),
      "note": "Continuous ratios make exact collisions rare; absence "
              "rules out row memorisation, not distributional leakage."}
    write_json(OUT, {**R, "status": "running", "elapsed_s": r6(B.elapsed())})

    tr = tr_full.iloc[stratified_idx(tr_full.label_binary.values, 60000, 7)]
    ho = ho_full.iloc[stratified_idx(ho_full.label_binary.values, 25000, 7)]
    y = ho.label_binary.values
    R["sample"] = {"train": len(tr), "holdout": len(ho), "seed": 7}

    # --- single-feature AUCs -----------------------------------------
    B.check("single-feature"); B.log("single-feature AUCs (holdout sample)")
    sf = {}
    for f in FULL22:
        a = roc_auc_score(y, ho[f].values)
        sf[f] = {"auc_raw": r6(a), "auc_oriented": r6(max(a, 1 - a)),
                 "stage": ("pre" if f in PRE else "owner" if f in OWNER
                           else "signal" if f in SIGNAL else "post")}
    R["single_feature_auc"] = dict(sorted(
        sf.items(), key=lambda kv: -kv[1]["auc_oriented"]))
    write_json(OUT, {**R, "status": "running", "elapsed_s": r6(B.elapsed())})

    # --- deterministic-rule audit ------------------------------------
    B.check("rules"); B.log("hand-rule precision/recall audit")
    def rule(name, mask):
        mask = np.asarray(mask, bool)
        tp = int((mask & (y == 1)).sum()); fp = int((mask & (y == 0)).sum())
        return {"rule": name, "fires": int(mask.sum()),
                "precision": r6(tp / max(1, tp + fp)),
                "recall": r6(tp / max(1, y.sum()))}
    R["rule_audit"] = [
      rule("signal_count>=3", ho.signal_count >= 3),
      rule("signal_count>=1", ho.signal_count >= 1),
      rule("private_keys_other>0", ho.private_keys_other > 0),
      rule("status_other_2xx & private_keys_other>0",
           (ho.status_other_2xx == 1) & (ho.private_keys_other > 0)),
      rule("status_other_2xx & key_overlap_other>0.8 & anon refused",
           (ho.status_other_2xx == 1) & (ho.key_overlap_other > 0.8)
           & (ho.status_anon_2xx == 0)),
      rule("above & private_keys_other>0",
           (ho.status_other_2xx == 1) & (ho.key_overlap_other > 0.8)
           & (ho.status_anon_2xx == 0) & (ho.private_keys_other > 0)),
      rule("id_type=global(3)", ho.id_type == 3),
      rule("id_type=none/collection(0)", ho.id_type == 0),
    ]
    R["prevalence_by_signal_count"] = {
        str(int(k)): {"n": int(v), "prevalence": r6(
            ho.loc[ho.signal_count == k, "label_binary"].mean())}
        for k, v in ho.signal_count.value_counts().sort_index().items()}
    write_json(OUT, {**R, "status": "running", "elapsed_s": r6(B.elapsed())})

    # --- feature-set models: the post-probe premium ------------------
    R["feature_set_models"] = {}
    full_model = None
    for name, feats in SETS.items():
        B.check(name); B.log(f"fit {name}")
        m, p = fit_pred(tr, ho, feats)
        if name == "full(22)": full_model = m
        R["feature_set_models"][name] = ranking_metrics(y, p)
        write_json(OUT, {**R, "status": "running",
                         "elapsed_s": r6(B.elapsed())})
    fm = R["feature_set_models"]
    R["post_probe_premium"] = {
      "auc_full_minus_pre": r6(fm["full(22)"]["auc"]
                               - fm["pre_probe_only(8)"]["auc"]),
      "auc_full_minus_pre_owner": r6(fm["full(22)"]["auc"]
                                     - fm["pre+owner_baseline(11)"]["auc"]),
      "auc_post_only_minus_pre": r6(
          fm["post_probe_only_no_signal(10)"]["auc"]
          - fm["pre_probe_only(8)"]["auc"]),
      "interpretation": "Premium is ranking quality bought only AFTER "
        "spending the cross-identity replay on every candidate. Full/"
        "post models save inspection order, not probe cost. Pre(+owner) "
        "is the only tier that can prioritise which candidates to probe."}

    # --- block permutation at scoring (joint, preserves in-block corr)
    B.check("block permutation"); B.log("joint block permutation, full model")
    rng = np.random.default_rng(11); base = full_model.predict_proba(
        ho[FULL22].values)[:, 1]
    R["block_permutation"] = {"clean": ranking_metrics(y, base)}
    for name, cols in [("permute_pre", PRE),
                       ("permute_owner_added",
                        [f for f in OWNER if f not in PRE]),
                       ("permute_post_no_signal", POST_NOSIG),
                       ("permute_signal", SIGNAL)]:
        aucs = []
        for _ in range(3):
            X = ho[FULL22].copy()
            X[cols] = X[cols].values[rng.permutation(len(X))]
            aucs.append(roc_auc_score(
                y, full_model.predict_proba(X.values)[:, 1]))
        R["block_permutation"][name] = {
            "auc_mean": r6(np.mean(aucs)),
            "auc_drop": r6(R["block_permutation"]["clean"]["auc"]
                           - np.mean(aucs))}
    write_json(OUT, {**R, "status": "running", "elapsed_s": r6(B.elapsed())})

    # --- label-shuffle sanity (pipeline leak check) ------------------
    B.check("label shuffle"); B.log("label-shuffle sanity fit")
    # 5 shuffles: single-shuffle AUC is noisy (near-constant scores,
    # observed sd ~0.03), so judge the mean, not one draw.
    aucs = []
    for s in range(5):
        ysh = np.random.default_rng(100 + s).permutation(
            tr.label_binary.values)
        _, p = fit_pred(tr, ho, FULL22, ytr=ysh)
        aucs.append(roc_auc_score(y, p)); B.log(f"  shuffle {s} auc={aucs[-1]:.4f}")
    R["label_shuffle_sanity"] = {
        "aucs": [r6(a) for a in aucs], "auc_mean": r6(np.mean(aucs)),
        "auc_std": r6(np.std(aucs)),
        "expectation": "Mean AUC ~0.5 across shuffles; a mean materially "
        "above 0.55 would indicate pipeline/target leakage. Single "
        "draws vary widely (near-constant scores)."}
    R["verdict"] = [
      "No direct label column in features; label/source excluded.",
      "Exact-duplicate memorisation: see duplicate_audit counts.",
      "Availability (post-probe) leakage is the dominant issue: "
      "10/22 features (+ suspect signal_count) need the replay itself.",
      "Generator label-first reverse causality caps external validity "
      "regardless of AUC; synthetic separability != field separability.",
      "signal_count must not be marketed as pre-probe until its real "
      "extraction path is shown label-independent."]
    write_json(OUT, {**R, "status": "complete", "elapsed_s": r6(B.elapsed())})
    B.log(f"DONE {OUT}")

if __name__ == "__main__":
    main()
