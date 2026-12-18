"""Subgroup fairness/robustness: AUC per ID type, method,
graphql, collection; bootstrap 1000."""
import json
import numpy as np, pandas as pd
from sklearn.metrics import roc_auc_score
from train_v2 import load, fit
from train_local import FEATURES, precision_at_k

X2,y2=load("bola-rank-v2-train.csv"); X1,y1=load("bola-rank-train.csv")
hold=pd.read_csv("bola-rank-v2-holdout.csv")
Xh,yh=hold[FEATURES].values,hold["label_binary"].values
m=fit(np.vstack([X1,X2]),np.concatenate([y1,y2]),
      n_estimators=300,learning_rate=0.06,num_leaves=31,
      min_child_samples=20,subsample=0.9,colsample_bytree=0.9)
s=m.predict_proba(Xh)[:,1]
out={}
def sub(name,mask):
    if mask.sum()<100 or yh[mask].sum() in (0,mask.sum()):
        out[name]={"n":int(mask.sum()),"note":"too small/single class"}; return
    out[name]={"n":int(mask.sum()),"prev":round(float(yh[mask].mean()),3),
      "auc":round(float(roc_auc_score(yh[mask],s[mask])),4),
      "p@100":round(precision_at_k(yh[mask],s[mask],100),4)}
    print(name,out[name])
for v,n in [(0,"id_none"),(1,"id_int"),(2,"id_uuid"),(3,"id_global"),(4,"id_slug"),(5,"id_hash")]:
    sub(n,hold.id_type.values==v)
sub("write",hold.method_write.values==1); sub("delete",hold.method_delete.values==1)
sub("read",(hold.method_write.values==0)&(hold.method_delete.values==0))
sub("graphql",hold.graphql.values==1); sub("collection",hold.path_collection.values==1)
sub("admin_token",hold.path_admin_token.values==1)
sub("user_token",hold.path_user_token.values==1)
for lab in ["confirmed","defended","public","shared"]:
    mask=hold.label.values==lab
    out[f"score_{lab}"]={"mean":round(float(s[mask].mean()),4),
      "median":round(float(np.median(s[mask])),4),
      "p90":round(float(np.percentile(s[mask],90)),4)}
    print(lab,out[f"score_{lab}"])
rng=np.random.default_rng(5); boots=[]
for b in range(1000):
    sel=rng.choice(len(yh),len(yh),replace=True)
    boots.append(roc_auc_score(yh[sel],s[sel]))
out["bootstrap1000_auc_ci95"]=[round(float(np.percentile(boots,2.5)),4),
                               round(float(np.percentile(boots,97.5)),4)]
print(out["bootstrap1000_auc_ci95"])
json.dump(out,open("bola-rank-subgroup.json","w"),indent=2)
