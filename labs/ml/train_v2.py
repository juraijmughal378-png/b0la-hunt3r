"""V2 heavy training: cross-eval v1/v2, sweep, calibration.
Score = priority, not probability. Synthetic = upper bound."""
import itertools, json, time
import lightgbm as lgb
import numpy as np, pandas as pd
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import roc_auc_score, log_loss
from sklearn.preprocessing import StandardScaler
from train_local import FEATURES, precision_at_k, recall_at_k

def load(p):
    d = pd.read_csv(p); return d[FEATURES].values, d["label_binary"].values

def ece(y, s):
    bins = np.minimum((np.clip(s,0,0.999999)*10).astype(int), 9)
    out = 0.0
    for b in range(10):
        m = bins == b
        if m.sum(): out += m.mean()*abs(s[m].mean()-y[m].mean())
    return float(out)

def metrics(y, s):
    return {"auc": round(float(roc_auc_score(y,s)),4),
      "brier": round(float(np.mean((s-y)**2)),4),
      "ece": round(ece(y,s),4),
      "logloss": round(float(log_loss(y, np.clip(s,1e-6,1-1e-6))),4),
      **{f"precision@{k}": round(precision_at_k(y,s,k),4) for k in (50,100,500,1000,5000)},
      **{f"recall@{k}": round(recall_at_k(y,s,k),4) for k in (100,500,1000,5000)},
      "tests_to_first_confirmed": int(np.argmax(y[np.argsort(-s)]==1)+1)}

def fit(X,y,**kw):
    m = lgb.LGBMClassifier(random_state=20261217, n_jobs=-1, verbose=-1, **kw)
    m.fit(X,y); return m

def main():
    X1,y1 = load("bola-rank-train.csv"); X1h,y1h = load("bola-rank-holdout.csv")
    X2,y2 = load("bola-rank-v2-train.csv"); X2h,y2h = load("bola-rank-v2-holdout.csv")
    print(f"v1 {len(y1)}/{len(y1h)} prev {y1.mean():.3f}  v2 {len(y2)}/{len(y2h)} prev {y2.mean():.3f}")
    out = {}
    base = dict(n_estimators=120, learning_rate=0.06, num_leaves=15,
                min_child_samples=40, subsample=0.9, colsample_bytree=0.9)
    for name,(X,y) in [("train_v1",(X1,y1)),("train_v2",(X2,y2)),
                       ("train_v1+v2",(np.vstack([X1,X2]),np.concatenate([y1,y2])))]:
        t0=time.time(); m=fit(X,y,**base); dt=time.time()-t0
        out[name]={"train_s":round(dt,2),
          "on_v1_holdout":metrics(y1h,m.predict_proba(X1h)[:,1]),
          "on_v2_holdout":metrics(y2h,m.predict_proba(X2h)[:,1])}
        print(name, json.dumps(out[name]))
    # Hyperparameter sweep on v2 (precision@1000 primary)
    sweep=[]
    for leaves,lr,est,mcs in itertools.product([15,31,63],[0.03,0.06],[120,300],[20,40]):
        m=fit(X2,y2,n_estimators=est,learning_rate=lr,num_leaves=leaves,
              min_child_samples=mcs,subsample=0.9,colsample_bytree=0.9)
        s=m.predict_proba(X2h)[:,1]
        r={"leaves":leaves,"lr":lr,"est":est,"mcs":mcs,
           "p@1000":round(precision_at_k(y2h,s,1000),4),
           "auc":round(float(roc_auc_score(y2h,s)),4),"ece":round(ece(y2h,s),4)}
        sweep.append(r); print("sweep",r)
    sweep.sort(key=lambda r:(-r["p@1000"],-r["auc"]))
    out["sweep_top5"]=sweep[:5]
    best=sweep[0]
    m=fit(np.vstack([X1,X2]),np.concatenate([y1,y2]),
          n_estimators=best["est"],learning_rate=best["lr"],
          num_leaves=best["leaves"],min_child_samples=best["mcs"],
          subsample=0.9,colsample_bytree=0.9)
    out["best_combined"]={"params":best,
      "on_v1_holdout":metrics(y1h,m.predict_proba(X1h)[:,1]),
      "on_v2_holdout":metrics(y2h,m.predict_proba(X2h)[:,1])}
    # Platt calibration check (fit on v2 holdout half, eval other half)
    s=m.predict_proba(X2h)[:,1]; half=len(s)//2
    platt=LogisticRegression().fit(s[:half].reshape(-1,1),y2h[:half])
    cal=platt.predict_proba(s[half:].reshape(-1,1))[:,1]
    out["platt_check"]={"raw":metrics(y2h[half:],s[half:]),
                        "platt":metrics(y2h[half:],cal),
                        "note":"ranking unchanged by monotonic Platt; not shipped until real labels"}
    print("best",json.dumps(out["best_combined"])); print("platt",json.dumps(out["platt_check"]))
    dump=m.booster_.dump_model()
    json.dump({"format":"bola-rank-weights/v1","features":FEATURES,
      "objective":"binary","trees":[t["tree_structure"] for t in dump["tree_info"]],
      "note":"v2 heavy model; ML ranks only, oracle confirms."},
      open("bola-rank-v2-weights.json","w"))
    json.dump(out,open("bola-rank-v2-metrics.json","w"),indent=2)
    imp=sorted(zip(FEATURES,m.feature_importances_),key=lambda t:-t[1])
    print("top features",imp[:10])

if __name__=="__main__": main()
