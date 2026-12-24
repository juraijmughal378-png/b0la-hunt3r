"""v7 adversarial: evasion / mimicry against the ranking layer.

Two attacker models, kept strictly separate (v6 mixed them and two
curves moved 'the wrong way'):
 A) BLIND / realistic: transform triggered by observable features
    only (e.g. every response with private keys gets them stripped;
    every 2xx-other gets padded). Label never consulted.
 B) ORACLE / upper bound: transform applied only to confirmed rows
    (evasion) or only to negatives (mimicry). Attacker knows label.
    Label-conditional transforms can INCREASE AUC (transformed
    positives become a separable cluster on the other side), so
    oracle curves are reported with rank-displacement / top-k
    contamination, not AUC alone, and never quoted as robustness.

Also: defence-in-depth check -- does a pre-probe-only model retain
ranking when post-probe features are evaded? (It cannot see them.)

SYNTHETIC labelled data only; upper bound, not field result.
Local CPU, hard budget V7_ADV_BUDGET_S (default 300s), progress,
checkpoint JSON. No push / no Kaggle.
Run: ../../.venv/bin/python v7_adv_evasion.py
"""
import os, numpy as np, pandas as pd
import lightgbm as lgb
from v7_common import (Budget, CFG, CAVEAT, FULL22, HERE, HOLDOUT_CSV,
                       OWNER, PRE, TRAIN_CSV, r6, ranking_metrics,
                       stratified_idx, write_json)

OUT = os.path.join(HERE, "bola-rank-v7-adv-evasion.json")
B = Budget(float(os.environ.get("V7_ADV_BUDGET_S", "300")), "v7-evade")
R = {"experiment": "v7 adversarial evasion/mimicry", "caveat": CAVEAT,
     "attacker_models": {
       "blind": "observable-triggered, label never used (realistic)",
       "oracle": "label-conditional upper bound; AUC may rise artefactually"}}

def main():
    B.log("loading + fit full & pre-probe models (synthetic)")
    trf = pd.read_csv(TRAIN_CSV); hof = pd.read_csv(HOLDOUT_CSV)
    tr = trf.iloc[stratified_idx(trf.label_binary.values, 60000, 7)]
    ho = hof.iloc[stratified_idx(hof.label_binary.values, 25000, 7)] \
            .reset_index(drop=True)
    y = ho.label_binary.values
    models = {}
    for name, feats in [("full", FULL22), ("pre_owner", OWNER)]:
        m = lgb.LGBMClassifier(random_state=42, **CFG)
        m.fit(tr[feats].values, tr.label_binary.values,
              callbacks=[B.callback(CFG["n_estimators"])])
        models[name] = (m, feats)
    def pred(name, df):
        m, feats = models[name]
        return m.predict_proba(df[feats].values)[:, 1]
    p0 = pred("full", ho)
    R["clean"] = {n: ranking_metrics(y, pred(n, ho)) for n in models}
    top0 = set(np.argsort(-p0)[:1000].tolist())
    def report(df):
        p = pred("full", df)
        return {**ranking_metrics(y, p),
                "top1000_overlap_vs_clean": r6(
                    len(top0 & set(np.argsort(-p)[:1000].tolist())) / 1000),
                "mean_score_confirmed": r6(p[y == 1].mean()),
                "mean_score_negative": r6(p[y == 0].mean())}
    write_json(OUT, {**R, "status": "running", "elapsed_s": r6(B.elapsed())})

    # --- A) blind transforms (observable trigger) --------------------
    B.check("blind"); B.log("blind evasion transforms")
    def blind(fn):
        d = ho.copy(); fn(d); return report(d)
    R["blind_evasion"] = {
     "strip_private_keys_where_present": blind(lambda d: d.__setitem__(
         ["private_keys_other", "private_keys_anon"], 0)),
     "pad_length_where_other_2xx(x1.8)": blind(lambda d: d.__setitem__(
         "length_ratio_other", np.where(d.status_other_2xx == 1,
                                        d.length_ratio_other * 1.8,
                                        d.length_ratio_other))),
     "rename_keys_overlap_x0.5_where_other_2xx": blind(
         lambda d: d.__setitem__("key_overlap_other", np.where(
             d.status_other_2xx == 1, d.key_overlap_other * 0.5,
             d.key_overlap_other))),
     "existence_hiding_2xx_other_to_404_view": blind(lambda d: (
         d.__setitem__("status_other_404",
                       np.maximum(d.status_other_404, d.status_other_2xx)),
         d.__setitem__("status_other_2xx", 0))),
     "compound_strip+pad+rename": blind(lambda d: (
         d.__setitem__(["private_keys_other", "private_keys_anon"], 0),
         d.__setitem__("length_ratio_other", d.length_ratio_other * 1.8),
         d.__setitem__("key_overlap_other", d.key_overlap_other * 0.5))),
    }
    # pre-probe model under compound blind evasion (should be invariant)
    d = ho.copy()
    d[["private_keys_other", "private_keys_anon"]] = 0
    d["length_ratio_other"] *= 1.8; d["key_overlap_other"] *= 0.5
    R["blind_evasion"]["pre_owner_model_under_compound"] = \
        ranking_metrics(y, pred("pre_owner", d))
    write_json(OUT, {**R, "status": "running", "elapsed_s": r6(B.elapsed())})

    # --- B) oracle transforms, graded fraction -----------------------
    B.check("oracle"); B.log("oracle evasion/mimicry graded curves")
    rng = np.random.default_rng(9)
    pos_idx = np.flatnonzero(y == 1); neg_idx = np.flatnonzero(y == 0)
    R["oracle_evasion_confirmed_masked"] = {}
    R["oracle_mimicry_negatives_dressed"] = {}
    for frac in [0.1, 0.3, 0.5, 1.0]:
        d = ho.copy(); sel = rng.choice(pos_idx, int(frac * len(pos_idx)),
                                        replace=False)
        # mask confirmed to look defended: 403 view, low similarity
        d.loc[sel, ["status_other_2xx", "private_keys_other",
                    "private_keys_anon"]] = 0
        d.loc[sel, "status_other_401_403"] = 1
        d.loc[sel, "key_overlap_other"] = 0.12
        d.loc[sel, "length_ratio_other"] = 0.15
        R["oracle_evasion_confirmed_masked"][str(frac)] = report(d)
        d = ho.copy(); sel = rng.choice(neg_idx, int(frac * len(neg_idx)),
                                        replace=False)
        # dress negatives confirmed-like: 2xx, high similarity, priv keys
        d.loc[sel, ["status_other_401_403", "status_other_404",
                    "status_anon_2xx"]] = 0
        d.loc[sel, "status_other_2xx"] = 1
        d.loc[sel, "key_overlap_other"] = 0.92
        d.loc[sel, "length_ratio_other"] = 0.97
        d.loc[sel, "private_keys_other"] = np.maximum(
            d.loc[sel, "private_keys_owner"], 2)
        R["oracle_mimicry_negatives_dressed"][str(frac)] = report(d)
        B.log(f"  frac={frac} evade_auc="
              f"{R['oracle_evasion_confirmed_masked'][str(frac)]['auc']} "
              f"mimic_auc={R['oracle_mimicry_negatives_dressed'][str(frac)]['auc']}")
        write_json(OUT, {**R, "status": "running",
                         "elapsed_s": r6(B.elapsed())})
    R["reading_guide"] = [
      "Blind curves = plausible API/defender changes; quote these.",
      "Oracle curves = worst-case bounds; if AUC rises under oracle "
      "masking, transformed positives formed a separable low cluster "
      "-- check top1000_overlap and mean_score_confirmed instead.",
      "Mimicry cost is wasted inspection (precision@1000 collapse), "
      "not missed BOLA; evasion cost is recall/tests-to-recall.",
      "Pre-probe model is invariant to post-probe evasion by "
      "construction, at the lower clean AUC from the leakage audit."]
    write_json(OUT, {**R, "status": "complete", "elapsed_s": r6(B.elapsed())})
    B.log(f"DONE {OUT}")

if __name__ == "__main__":
    main()
