"""Fine sweep 48 configs + 20-fold CV of best."""
import itertools, json
import numpy as np
from sklearn.metrics import roc_auc_score
from sklearn.model_selection import StratifiedKFold
from train_v2 import load, fit, metrics
from train_local import precision_at_k

X2,y2=load("bola-rank-v2-train.csv"); Xh,yh=load("bola-rank-v2-holdout.csv")
rows=[]
for leaves,lr,est,sub,col in itertools.product(
    [15,31,63,127],[0.02,0.04,0.06],[300,600],[0.8,0.9],[0.8]):
    m=fit(X2,y2,n_estimators=est,learning_rate=lr,num_leaves=leaves,
          min_child_samples=20,subsample=sub,colsample_bytree=col)
    s=m.predict_proba(Xh)[:,1]
    r={"leaves":leaves,"lr":lr,"est":est,"sub":sub,
       "auc":round(float(roc_auc_score(yh,s)),4),
       "p@1000":round(precision_at_k(yh,s,1000),4)}
    rows.append(r); print(r,flush=True)
rows.sort(key=lambda r:-r["auc"])
print("TOP5",rows[:5])
best=rows[0]
rng=np.random.default_rng(1)
sel=rng.choice(len(y2),100000,replace=False); Xc,yc=X2[sel],y2[sel]
aucs=[]
for tr,te in StratifiedKFold(20,shuffle=True,random_state=2).split(Xc,yc):
    m=fit(Xc[tr],yc[tr],n_estimators=best["est"],learning_rate=best["lr"],
          num_leaves=best["leaves"],min_child_samples=20,
          subsample=best["sub"],colsample_bytree=0.8)
    aucs.append(roc_auc_score(yc[te],m.predict_proba(Xc[te])[:,1]))
    print("fold",round(float(aucs[-1]),4),flush=True)
out={"top5":rows[:5],"cv20":{"auc_mean":round(float(np.mean(aucs)),4),
     "auc_std":round(float(np.std(aucs)),4),"min":round(float(np.min(aucs)),4)}}
print(json.dumps(out))
json.dump(out,open("bola-rank-sweep-fine.json","w"),indent=2)
