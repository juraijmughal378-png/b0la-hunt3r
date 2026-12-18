"""Heavy eval: field-session simulation, adversarial
perturbation, 10-fold CV, bootstrap CIs, permutation
importance. Synthetic only — upper bound, stated."""
import json, time
import lightgbm as lgb
import numpy as np, pandas as pd
from sklearn.metrics import roc_auc_score
from sklearn.model_selection import StratifiedKFold
from train_local import FEATURES, precision_at_k
from train_v2 import load, metrics, fit

rng = np.random.default_rng(20261217)
X2,y2 = load("bola-rank-v2-train.csv"); Xh,yh = load("bola-rank-v2-holdout.csv")
X1,y1 = load("bola-rank-train.csv")
best = dict(n_estimators=300, learning_rate=0.06, num_leaves=31,
            min_child_samples=20, subsample=0.9, colsample_bytree=0.9)
out = {}

# 1) Field-session simulation: sessions of 500 candidates
# with 1-5 confirmed (field prevalence), ranked vs
# unranked (random order) vs heuristic.
m = fit(np.vstack([X1,X2]), np.concatenate([y1,y2]), **best)
score = m.predict_proba(Xh)[:,1]
idx = {f:i for i,f in enumerate(FEATURES)}
heur = Xh[:,idx["status_other_2xx"]]*2 + Xh[:,idx["key_overlap_other"]] \
     + Xh[:,idx["private_keys_other"]]*0.1
pos_idx = np.where(yh==1)[0]; neg_idx = np.where(yh==0)[0]
res = {"ranked":[], "unranked":[], "heuristic":[]}
t0=time.time()
for s in range(3000):
    k = int(rng.integers(1,6))
    sel = np.concatenate([rng.choice(pos_idx,k,replace=False),
                          rng.choice(neg_idx,500-k,replace=False)])
    rng.shuffle(sel)
    y = yh[sel]
    for name, sc in [("ranked",score[sel]),("heuristic",heur[sel])]:
        order = np.argsort(-sc)
        res[name].append(int(np.argmax(y[order]==1)+1))
    res["unranked"].append(int(np.argmax(y==1)+1))
out["field_sessions_3000"] = {
  n: {"mean_tests_to_first": round(float(np.mean(v)),2),
      "median": float(np.median(v)),
      "p90": float(np.percentile(v,90))} for n,v in res.items()}
out["field_sessions_3000"]["ranked_time_saved_vs_unranked_pct"] = round(
  100*(1-np.mean(res["ranked"])/np.mean(res["unranked"])),1)
print("sessions", json.dumps(out["field_sessions_3000"]), f"{time.time()-t0:.0f}s")

# 2) Adversarial perturbation: attacker-shaped endpoints
# try to look defended/public. Flip each feature group.
groups = {
 "status_other_to_403": [("status_other_2xx",0),("status_other_401_403",1)],
 "key_overlap_low": [("key_overlap_other",0.2)],
 "private_keys_hidden": [("private_keys_other",0)],
 "anon_mimic_public": [("status_anon_2xx",1),("key_overlap_anon",0.95)],
 "signal_zero": [("signal_count",0)],
 "all_combined": [("status_other_2xx",0),("status_other_401_403",1),
   ("key_overlap_other",0.2),("private_keys_other",0),("signal_count",0)],
}
out["adversarial"] = {"clean_auc": round(float(roc_auc_score(yh,score)),4)}
for name, flips in groups.items():
    Xa = Xh.copy()
    for f,v in flips: Xa[:,idx[f]] = v
    sa = m.predict_proba(Xa)[:,1]
    out["adversarial"][name] = {
      "auc": round(float(roc_auc_score(yh,sa)),4),
      "precision@1000": round(precision_at_k(yh,sa,1000),4)}
    print("adv", name, out["adversarial"][name])

# 3) 10-fold CV on v2 train (subsample 100k for time honesty)
sel = rng.choice(len(y2), 100000, replace=False)
Xc, yc = X2[sel], y2[sel]
aucs, p1000 = [], []
t0=time.time()
for tr, te in StratifiedKFold(10, shuffle=True, random_state=1).split(Xc,yc):
    mm = fit(Xc[tr], yc[tr], **best)
    s = mm.predict_proba(Xc[te])[:,1]
    aucs.append(roc_auc_score(yc[te],s)); p1000.append(precision_at_k(yc[te],s,1000))
    print(f"fold auc {aucs[-1]:.4f} p@1000 {p1000[-1]:.4f}")
out["cv10_v2_100k"] = {"auc_mean":round(float(np.mean(aucs)),4),
  "auc_std":round(float(np.std(aucs)),4),
  "p1000_mean":round(float(np.mean(p1000)),4),
  "seconds":round(time.time()-t0,1)}
print("cv", out["cv10_v2_100k"])

# 4) Bootstrap CI for holdout AUC + precision@1000
boots=[]
for b in range(300):
    sel = rng.choice(len(yh), len(yh), replace=True)
    if yh[sel].sum() in (0,len(sel)): continue
    boots.append((roc_auc_score(yh[sel],score[sel]),
                  precision_at_k(yh[sel],score[sel],1000)))
boots=np.array(boots)
out["bootstrap300"] = {
 "auc_ci95":[round(float(np.percentile(boots[:,0],2.5)),4),
             round(float(np.percentile(boots[:,0],97.5)),4)],
 "p1000_ci95":[round(float(np.percentile(boots[:,1],2.5)),4),
               round(float(np.percentile(boots[:,1],97.5)),4)]}
print("bootstrap", out["bootstrap300"])

# 5) Permutation importance (AUC drop, 3 repeats/feature)
base_auc = roc_auc_score(yh,score); perm={}
for f in FEATURES:
    drops=[]
    for r in range(3):
        Xp=Xh.copy(); Xp[:,idx[f]]=rng.permutation(Xp[:,idx[f]])
        drops.append(base_auc-roc_auc_score(yh,m.predict_proba(Xp)[:,1]))
    perm[f]=round(float(np.mean(drops)),4)
out["permutation_importance"]=dict(sorted(perm.items(),key=lambda t:-t[1]))
print("perm", out["permutation_importance"])

json.dump(out, open("bola-rank-heavy-eval.json","w"), indent=2)
print("saved bola-rank-heavy-eval.json")
