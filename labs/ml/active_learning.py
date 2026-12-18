"""Active-learning + learning-curve + seed stability.
Oracle = deterministic labels revealed for top-k only,
mirroring B0LA-HUNT3R oracle feedback loop."""
import json, time
import numpy as np
from sklearn.metrics import roc_auc_score
from train_v2 import load, metrics, fit
from train_local import precision_at_k

rng=np.random.default_rng(3)
X2,y2=load("bola-rank-v2-train.csv"); Xh,yh=load("bola-rank-v2-holdout.csv")
best=dict(n_estimators=300,learning_rate=0.06,num_leaves=31,
          min_child_samples=20,subsample=0.9,colsample_bytree=0.9)
out={}

# Learning curve: train size vs AUC/p@1000
out["learning_curve"]=[]
for n in [1000,3000,10000,30000,100000,200000]:
    sel=rng.choice(len(y2),n,replace=False)
    m=fit(X2[sel],y2[sel],**best); s=m.predict_proba(Xh)[:,1]
    r={"n":n,"auc":round(float(roc_auc_score(yh,s)),4),
       "p@1000":round(precision_at_k(yh,s,1000),4)}
    out["learning_curve"].append(r); print("curve",r)

# Seed stability: 10 seeds full v2
aucs=[]
for seed in range(10):
    m=fit(X2,y2,**{**best})  # fit() fixes random_state; vary subsample via row bootstrap
    sel=rng.choice(len(y2),len(y2),replace=True)
    m=fit(X2[sel],y2[sel],**best)
    aucs.append(roc_auc_score(yh,m.predict_proba(Xh)[:,1]))
    print("seed",seed,round(float(aucs[-1]),4))
out["bootstrap_train_auc"]={"mean":round(float(np.mean(aucs)),4),
  "std":round(float(np.std(aucs)),4),"min":round(float(np.min(aucs)),4)}

# Active learning: start 500 labelled, oracle reveals
# top-200 uncertain (|score-.5| smallest) per round x20
# vs random reveal. Pool = v2 train, eval = holdout.
for strategy in ["uncertainty","random","top_score"]:
    labelled=list(rng.choice(len(y2),500,replace=False))
    pool=[i for i in range(len(y2)) if i not in set(labelled)]
    hist=[]
    for rnd in range(20):
        m=fit(X2[labelled],y2[labelled],
              **{**best,"n_estimators":150})
        s_pool=m.predict_proba(X2[pool])[:,1]
        if strategy=="uncertainty":
            pick=np.argsort(np.abs(s_pool-0.5))[:200]
        elif strategy=="top_score":
            pick=np.argsort(-s_pool)[:200]
        else:
            pick=rng.choice(len(pool),200,replace=False)
        chosen=[pool[i] for i in pick]
        labelled+=chosen
        pool=[i for i in pool if i not in set(chosen)]
        s=m.predict_proba(Xh)[:,1]
        hist.append({"round":rnd,"labelled":len(labelled),
          "auc":round(float(roc_auc_score(yh,s)),4),
          "p@1000":round(precision_at_k(yh,s,1000),4),
          "positives_found":int(y2[chosen].sum())})
        print(strategy,hist[-1])
    out[f"active_{strategy}"]=hist
json.dump(out,open("bola-rank-active-learning.json","w"),indent=2)
print("saved")
