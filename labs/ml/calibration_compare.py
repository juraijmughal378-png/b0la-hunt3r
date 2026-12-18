"""Calibration methods on v2: raw vs Platt vs isotonic
vs beta vs temperature. Fit on half holdout, eval other.
Ranking unchanged for monotonic methods."""
import json
import numpy as np
from scipy.optimize import minimize
from sklearn.isotonic import IsotonicRegression
from sklearn.linear_model import LogisticRegression
from train_v2 import load, metrics, fit

X2,y2=load("bola-rank-v2-train.csv"); X1,y1=load("bola-rank-train.csv")
Xh,yh=load("bola-rank-v2-holdout.csv")
m=fit(np.vstack([X1,X2]),np.concatenate([y1,y2]),
      n_estimators=300,learning_rate=0.06,num_leaves=31,
      min_child_samples=20,subsample=0.9,colsample_bytree=0.9)
s=m.predict_proba(Xh)[:,1]; half=len(s)//2
sc,yc,se,ye=s[:half],yh[:half],s[half:],yh[half:]
out={"raw":metrics(ye,se)}
platt=LogisticRegression().fit(sc.reshape(-1,1),yc)
out["platt"]=metrics(ye,platt.predict_proba(se.reshape(-1,1))[:,1])
iso=IsotonicRegression(out_of_bounds="clip").fit(sc,yc)
out["isotonic"]=metrics(ye,iso.predict(se))
# Beta calibration: logit(p)=a*ln(s)-b*ln(1-s)+c
def beta_feats(x):
    x=np.clip(x,1e-6,1-1e-6); return np.column_stack([np.log(x),-np.log(1-x)])
beta=LogisticRegression().fit(beta_feats(sc),yc)
out["beta"]=metrics(ye,beta.predict_proba(beta_feats(se))[:,1])
# Temperature on logit
def logit(x): x=np.clip(x,1e-6,1-1e-6); return np.log(x/(1-x))
def nll(t):
    p=1/(1+np.exp(-logit(sc)/t[0]))
    return -np.mean(yc*np.log(np.clip(p,1e-9,1))+(1-yc)*np.log(np.clip(1-p,1e-9,1)))
t=minimize(nll,[1.0],bounds=[(0.1,10)]).x[0]
out["temperature"]={"T":round(float(t),3),
  **metrics(ye,1/(1+np.exp(-logit(se)/t)))}
for k,v in out.items(): print(k,json.dumps(v))
json.dump(out,open("bola-rank-calibration.json","w"),indent=2)
