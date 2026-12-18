"""Model comparison + prevalence stress + label-noise
robustness. Synthetic upper bound."""
import json, time
import numpy as np
from sklearn.ensemble import HistGradientBoostingClassifier, ExtraTreesClassifier, RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.neural_network import MLPClassifier
from sklearn.preprocessing import StandardScaler
from sklearn.pipeline import make_pipeline
from train_v2 import load, metrics, fit

rng=np.random.default_rng(7)
X2,y2=load("bola-rank-v2-train.csv"); Xh,yh=load("bola-rank-v2-holdout.csv")
X1,y1=load("bola-rank-train.csv")
X=np.vstack([X1,X2]); y=np.concatenate([y1,y2])
sel=rng.choice(len(y),100000,replace=False); X,y=X[sel],y[sel]  # OOM guard
out={}
models={
 "lightgbm_best": lambda: fit(X,y,n_estimators=300,learning_rate=0.06,num_leaves=31,min_child_samples=20,subsample=0.9,colsample_bytree=0.9),
 "histgb": lambda: HistGradientBoostingClassifier(max_iter=300,learning_rate=0.06,max_leaf_nodes=31,random_state=1).fit(X,y),
 "extra_trees": lambda: ExtraTreesClassifier(n_estimators=150,n_jobs=2,random_state=1).fit(X,y),
 "random_forest": lambda: RandomForestClassifier(n_estimators=150,n_jobs=2,random_state=1).fit(X,y),
 "mlp": lambda: make_pipeline(StandardScaler(),MLPClassifier(hidden_layer_sizes=(128,64),max_iter=60,random_state=1)).fit(X,y),
 "logreg": lambda: make_pipeline(StandardScaler(),LogisticRegression(max_iter=1000)).fit(X,y),
}
scores={}
for name,fn in models.items():
    t0=time.time(); m=fn(); s=m.predict_proba(Xh)[:,1]; scores[name]=s
    out[name]={"train_s":round(time.time()-t0,1),**metrics(yh,s)}
    print(name,json.dumps(out[name]))
# ensemble lightgbm+histgb+extra
ens=(scores["lightgbm_best"]+scores["histgb"]+scores["extra_trees"])/3
out["ensemble3"]=metrics(yh,ens); print("ensemble3",json.dumps(out["ensemble3"]))

# Prevalence stress: subsample holdout positives to 5%/1%
for prev in (0.05,0.01):
    pos=np.where(yh==1)[0]; neg=np.where(yh==0)[0]
    keep_pos=int(prev/(1-prev)*len(neg))
    sel=np.concatenate([rng.choice(pos,keep_pos,replace=False),neg]); rng.shuffle(sel)
    out[f"prevalence_{prev}"]={"rows":int(len(sel)),
      "lightgbm":metrics(yh[sel],scores["lightgbm_best"][sel])}
    print(prev,json.dumps(out[f"prevalence_{prev}"]))

# Label noise robustness: flip 5/10/20% train labels
for noise in (0.05,0.10,0.20):
    yn=y.copy(); flip=rng.random(len(y))<noise; yn[flip]=1-yn[flip]
    m=fit(X,yn,n_estimators=300,learning_rate=0.06,num_leaves=31,min_child_samples=20,subsample=0.9,colsample_bytree=0.9)
    out[f"label_noise_{noise}"]=metrics(yh,m.predict_proba(Xh)[:,1])
    print("noise",noise,json.dumps(out[f"label_noise_{noise}"]))

# Feature ablation: drop groups, retrain
from train_local import FEATURES
idx={f:i for i,f in enumerate(FEATURES)}
groups={"status":["status_owner_2xx","status_other_2xx","status_anon_2xx","status_other_401_403","status_other_404"],
 "overlap":["key_overlap_other","key_overlap_anon","length_ratio_other","length_ratio_anon"],
 "private":["private_keys_owner","private_keys_other","private_keys_anon"],
 "path":["id_type","path_depth","path_user_token","path_admin_token","path_collection","graphql"],
 "method":["method_write","method_delete"]}
out["ablation"]={}
for g,feats in groups.items():
    keep=[i for f,i in idx.items() if f not in feats]
    m=fit(X[:,keep],y,n_estimators=300,learning_rate=0.06,num_leaves=31,min_child_samples=20,subsample=0.9,colsample_bytree=0.9)
    out["ablation"][f"drop_{g}"]=metrics(yh,m.predict_proba(Xh[:,keep])[:,1])
    print("ablate",g,json.dumps(out["ablation"][f"drop_{g}"]))
json.dump(out,open("bola-rank-model-compare.json","w"),indent=2)
print("saved")
