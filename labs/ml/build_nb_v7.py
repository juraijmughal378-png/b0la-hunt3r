#!/usr/bin/env python3
"""Build bola-rank-kaggle-v7.ipynb: calibration/slices/bootstrap/permutation/cost.

Increment beyond the v6 policy pack (ranked, seeds, threshold, errors),
which already ran privately on Kaggle CPU as Version 8 (AUC 0.97698).
v7 does ONE baseline fit with the frozen v4/v5 LightGBM winner config
(est700/lr.03/leaves63/mcs40/ff0.9/subsample0.9) and then five
prediction-only stages, so Kaggle CPU cost stays near a single fit:
  1. calibration_deep   10-bin ECE/Brier/log-loss + Platt scaling fitted
                        on a tune half, judged on the disjoint test half
                        (fitting Platt on the judged rows would leak).
  2. slice_audit        AUC + flagged rate per structural slice
                        (graphql, write/delete, id_type, other-2xx);
                        AUC is None (never faked) for single-class or
                        too-small slices.
  3. bootstrap_ci       100 holdout bootstrap resamples -> AUC CI;
                        progress + partial export every 20 resamples.
  4. permutation        one seeded shuffle per allowlisted feature on a
                        20k stratified holdout subsample -> AUC drop;
                        progress + partial export per feature.
  5. prevalence_cost    analytic precision / tests-per-confirmed at
                        1%/5%/observed prevalence from holdout TPR/FPR
                        (no refit, no resampling noise).
Guardrails: accelerator None (CPU, zero GPU quota), hard budget 1200s
checked at stage start AND inside the bootstrap/permutation loops (a
fit already running cannot be interrupted, so the baseline fit itself
is a guard, not a hard wall), atomic partial export BEFORE the baseline
fit (fixing the v6 gap where a kill during fit 1 left no file), after
the baseline, after every stage, and incrementally inside long stages.
A stage failure is recorded and later stages still run; budget-skipped
stages are marked, never silently dropped. Features are the frozen
22-column allowlist (never "every column except label"), so a future
leakage column in the CSV cannot silently become a feature.
Honesty: synthetic post-probe data; model ranks test order only,
deterministic oracle confirms; low score = test later, never discard.
"""
import json, pathlib
HERE = pathlib.Path(__file__).parent
def code(src): return {"cell_type":"code","execution_count":None,"metadata":{},"outputs":[],"source":src.splitlines(True)}
def md(src): return {"cell_type":"markdown","metadata":{},"source":src.splitlines(True)}
cells=[
md("# BOLA rank v7 — calibration & robustness pack (synthetic)\nOne baseline fit, then calibration (Platt on tune half, judged on test half), slice audit, bootstrap AUC CI, permutation importance, prevalence/cost. LightGBM v4/v5 config, accelerator None (CPU, zero GPU quota). Model ranks, oracle confirms; low score = test later, never discard."),
code("""import time, json, glob, os
T0=time.time(); BUDGET=1200
OUT='/kaggle/working' if os.path.isdir('/kaggle/working') else '.'
results={'schema':'bola-rank-v7-metrics/v1','synthetic':True,'accelerator':'none-cpu',
         'gpu_quota_used':0,'budget_s':BUDGET,'status':'started',
         'stages':{},'stages_done':[],'stages_skipped':[],'stages_failed':[],'partial':{}}
def export():
    results['elapsed_s']=round(time.time()-T0,1)
    tmp=f'{OUT}/bola-rank-v7-metrics.json.tmp'
    with open(tmp,'w') as f: json.dump(results,f,indent=1)
    os.replace(tmp,f'{OUT}/bola-rank-v7-metrics.json')  # atomic: a kill mid-write keeps the last good export
def over_budget():
    return time.time()-T0>BUDGET
def stage(name, fn):
    if over_budget():
        results['stages'][name]={'skipped':'budget'}; results['stages_skipped'].append(name)
        print(name,'SKIPPED budget',flush=True)
    else:
        print('STAGE',name,'elapsed',round(time.time()-T0,1),'s',flush=True)
        try:
            results['stages'][name]=fn(); results['stages_done'].append(name)
        except Exception as e:
            results['stages'][name]={'failed':f'{type(e).__name__}: {e}'}
            results['stages_failed'].append(name); print(name,'FAILED',e,flush=True)
        print(name,'done',round(time.time()-T0,1),'s',flush=True)
    export()
export()  # before any fit: a kill during the baseline still leaves a metrics file
print('budget',BUDGET,'accelerator none-cpu',flush=True)
"""),
code("""import pandas as pd, numpy as np
import lightgbm as lgb
from sklearn.metrics import roc_auc_score, brier_score_loss, log_loss
# Pair train/holdout from the SAME dataset directory (sorted, logged):
# picking glob()[0] independently per file can silently mix versions.
tr_c=sorted(glob.glob('/kaggle/input/**/bola-rank-v4-train.csv',recursive=True)) or ['bola-rank-v4-train.csv']
ho_c=sorted(glob.glob('/kaggle/input/**/bola-rank-v4-holdout.csv',recursive=True)) or ['bola-rank-v4-holdout.csv']
pair=[(t,h) for t in tr_c for h in ho_c if os.path.dirname(t)==os.path.dirname(h)]
tr_path,ho_path=pair[0] if pair else (tr_c[0],ho_c[0])
print('train file',tr_path,'holdout file',ho_path,flush=True)
train=pd.read_csv(tr_path); hold=pd.read_csv(ho_path)
FEAT=["method_write","method_delete","id_type","path_depth","path_user_token",
      "path_admin_token","path_collection","graphql","status_owner_2xx",
      "status_other_2xx","status_anon_2xx","status_other_401_403",
      "status_other_404","length_ratio_other","length_ratio_anon",
      "key_overlap_other","key_overlap_anon","private_keys_owner",
      "private_keys_other","private_keys_anon","owner_key_count","signal_count"]
for df,name in ((train,'train'),(hold,'holdout')):
    missing=[c for c in FEAT+['label_binary'] if c not in df.columns]
    assert not missing, f'{name} missing columns {missing}'
    assert set(df.label_binary.unique())<={0,1}, f'{name} label_binary not in {{0,1}}'
    if 'source' in df.columns:
        assert set(df.source.unique())=={'synthetic-v2'}, f"{name} source {df.source.unique()}"
X,y=train[FEAT].values,train.label_binary.values; Xh,yh=hold[FEAT].values,hold.label_binary.values
assert np.isfinite(X).all() and np.isfinite(Xh).all(), 'non-finite feature values'
def fit(seed=0):
    m=lgb.LGBMClassifier(n_estimators=700,learning_rate=0.03,num_leaves=63,min_child_samples=40,
                         feature_fraction=0.9,subsample=0.9,subsample_freq=1,random_state=seed,
                         bagging_seed=seed,feature_fraction_seed=seed,data_random_seed=seed,
                         device='cpu',n_jobs=4,verbose=-1)
    m.fit(X,y)
    assert list(m.classes_)==[0,1], f'unexpected classes {m.classes_}'
    return m
try:
    _t=time.time(); model=fit(); base_fit_s=round(time.time()-_t,2)
    p=model.predict_proba(Xh)[:,1]
    results.update({'status':'baseline_done','rows_train':int(len(train)),'rows_holdout':int(len(hold)),
                    'features':FEAT,'train_file':tr_path,'holdout_file':ho_path,
                    'prevalence_holdout':float(yh.mean()),
                    'baseline_auc':float(roc_auc_score(yh,p)),'base_fit_s':base_fit_s})
except Exception as e:
    results['status']='baseline_failed'; results['baseline_failed']=f'{type(e).__name__}: {e}'
    export(); raise
export()
print('rows',len(train),len(hold),'AUC',results['baseline_auc'],'base_fit_s',base_fit_s,flush=True)
"""),
code("""def _ece(yy,pp,bins=10):
    edges=np.linspace(0,1,bins+1); out=[]; ece=0.0
    for i in range(bins):
        m=(pp>=edges[i])&(pp<edges[i+1] if i<bins-1 else pp<=edges[i+1])
        n=int(m.sum())
        row={'bin':[float(edges[i]),float(edges[i+1])],'n':n,
             'mean_pred':float(pp[m].mean()) if n else None,
             'frac_pos':float(yy[m].mean()) if n else None}
        if n: ece+=n/len(yy)*abs(row['mean_pred']-row['frac_pos'])
        out.append(row)
    return float(ece),out
def _split(seed):
    rng=np.random.default_rng(seed); tune=[]; test=[]
    for cls in (0,1):
        idx=np.flatnonzero(yh==cls); rng.shuffle(idx)
        tune.extend(idx[:len(idx)//2]); test.extend(idx[len(idx)//2:])
    return np.sort(tune),np.sort(test)
def calibration():
    from sklearn.linear_model import LogisticRegression
    ece,bins=_ece(yh,p)
    tune,test=_split(20261223)
    eps=1e-6; logit=lambda q: np.log(np.clip(q,eps,1-eps)/(1-np.clip(q,eps,1-eps)))
    platt=LogisticRegression(C=1.0,max_iter=1000).fit(logit(p[tune]).reshape(-1,1),yh[tune])
    p_test_raw,p_test_cal=p[test],platt.predict_proba(logit(p[test]).reshape(-1,1))[:,1]
    ece_raw,_=_ece(yh[test],p_test_raw); ece_cal,_=_ece(yh[test],p_test_cal)
    return {'ece_10bin_full_holdout':ece,'bins':bins,
            'brier_full_holdout':float(brier_score_loss(yh,p)),
            'logloss_full_holdout':float(log_loss(yh,np.clip(p,eps,1-eps))),
            'platt':{'split':'stratified 50/50 tune/test of holdout, seed 20261223',
                     'n_tune':int(len(tune)),'n_test':int(len(test)),
                     'coef':float(platt.coef_[0][0]),'intercept':float(platt.intercept_[0]),
                     'test_ece_raw':ece_raw,'test_ece_platt':ece_cal,
                     'test_brier_raw':float(brier_score_loss(yh[test],p_test_raw)),
                     'test_brier_platt':float(brier_score_loss(yh[test],p_test_cal)),
                     'test_auc_raw':float(roc_auc_score(yh[test],p_test_raw)),
                     'test_auc_platt':float(roc_auc_score(yh[test],p_test_cal))},
            'note':'Platt fitted on tune half only, judged on disjoint test half; AUC is rank-invariant to monotone Platt, ECE/Brier are the point'}
stage('calibration_deep',calibration)
"""),
code("""def slices():
    def one(mask):
        mask=np.asarray(mask,dtype=bool); n=int(mask.sum()); yy=yh[mask]
        auc=None
        if n>=200 and len(np.unique(yy))==2: auc=float(roc_auc_score(yy,p[mask]))
        return {'n':n,'prevalence':float(yy.mean()) if n else None,'auc':auc,
                'flagged_rate_at_0.5':float((p[mask]>=0.5).mean()) if n else None,
                'mean_score':float(p[mask].mean()) if n else None}
    out={'graphql_1':one(hold.graphql.values==1),'graphql_0':one(hold.graphql.values==0),
         'method_write_1':one(hold.method_write.values==1),
         'method_delete_1':one(hold.method_delete.values==1),
         'status_other_2xx_1':one(hold.status_other_2xx.values==1),
         'status_other_2xx_0':one(hold.status_other_2xx.values==0)}
    for v in sorted(hold.id_type.unique().tolist()):
        out[f'id_type_{v}']=one(hold.id_type.values==v)
    out['note']='auc=None means slice too small (<200) or single-class; never imputed'
    return out
stage('slice_audit',slices)
"""),
code("""def bootstrap():
    rng=np.random.default_rng(20261223); aucs=[]; n=len(yh); skipped=0
    for i in range(100):
        if over_budget():
            skipped=100-i; print('bootstrap budget stop at',i,flush=True); break
        idx=rng.integers(0,n,n)
        if len(np.unique(yh[idx]))<2: continue
        aucs.append(float(roc_auc_score(yh[idx],p[idx])))
        if (i+1)%20==0:
            lo,hi=np.percentile(aucs,[2.5,97.5])
            results['partial']['bootstrap_ci']={'resamples_done':len(aucs),
                'auc_mean':float(np.mean(aucs)),'ci95':[float(lo),float(hi)]}
            export()  # incremental metrics: a kill here keeps the CI so far
            print('bootstrap',i+1,'/100 mean',round(float(np.mean(aucs)),5),
                  'ci95',[round(float(lo),5),round(float(hi),5)],flush=True)
    if not aucs: return {'resamples_done':0,'partial':'budget'}
    lo,hi=np.percentile(aucs,[2.5,97.5])
    out={'resamples_done':len(aucs),'seed':20261223,'auc_mean':float(np.mean(aucs)),
         'auc_std_sample':float(np.std(aucs,ddof=1)) if len(aucs)>1 else None,
         'ci95_percentile':[float(lo),float(hi)],
         'note':'holdout resampling only; synthetic rows, CI is about this generator, not the field'}
    if skipped: out['partial']='budget'; out['resamples_skipped_budget']=skipped
    return out
stage('bootstrap_ci',bootstrap)
"""),
code("""def permutation():
    rng=np.random.default_rng(20261223); idx=[]
    for cls in (0,1):  # stratified 20k subsample (or all rows if smaller)
        pool=np.flatnonzero(yh==cls); rng.shuffle(pool)
        idx.extend(pool[:min(len(pool),10000)])
    idx=np.sort(idx); Xs,ys=Xh[idx],yh[idx]
    base=float(roc_auc_score(ys,model.predict_proba(Xs)[:,1]))
    drops={}
    for j,name in enumerate(FEAT):
        if over_budget():
            print('permutation budget stop at',name,flush=True); break
        Xp=Xs.copy(); Xp[:,j]=rng.permutation(Xp[:,j])
        drops[name]=base-float(roc_auc_score(ys,model.predict_proba(Xp)[:,1]))
        results['partial']['permutation']={'features_done':len(drops),'base_auc_subsample':base,
                                           'auc_drop':dict(drops)}
        export()  # incremental metrics per feature
        print('perm',name,round(drops[name],5),flush=True)
    ranked=sorted(drops.items(),key=lambda kv:-kv[1])
    out={'n_subsample':int(len(idx)),'seed':20261223,'base_auc_subsample':base,
         'auc_drop_ranked':[[k,float(v)] for k,v in ranked],
         'features_done':len(drops),
         'note':'one shuffle per feature; correlated features share credit, drop is not causal importance'}
    if len(drops)<len(FEAT): out['partial']='budget'
    return out
stage('permutation_importance',permutation)
"""),
code("""def prevalence_cost():
    out={'observed_prevalence':float(yh.mean()),'thresholds':{}}
    for t in (0.1,0.3,0.5,0.7,0.9):
        pred=p>=t
        tpr=float((pred&(yh==1)).sum()/max((yh==1).sum(),1))
        fpr=float((pred&(yh==0)).sum()/max((yh==0).sum(),1))
        row={'tpr':tpr,'fpr':fpr,'by_prevalence':{}}
        for pi in (0.01,0.05,float(yh.mean())):
            prec=pi*tpr/(pi*tpr+(1-pi)*fpr) if pi*tpr+(1-pi)*fpr>0 else None
            row['by_prevalence'][f'{pi:.4f}']={
                'precision':prec,
                'flagged_rate':float(pi*tpr+(1-pi)*fpr),
                'tests_per_confirmed_flagged':(1.0/prec if prec else None)}
        out['thresholds'][str(t)]=row
    out['note']='analytic reweighting of holdout TPR/FPR; assumes TPR/FPR transport, which synthetic data cannot prove. Skip = test last, never discard'
    return out
stage('prevalence_cost',prevalence_cost)
results['status']='done' if not results['stages_failed'] and not results['stages_skipped'] else 'done_with_gaps'
export()
print('STATUS',results['status'],'done',results['stages_done'],
      'skipped',results['stages_skipped'],'failed',results['stages_failed'],flush=True)
print(json.dumps(results,indent=1)[:2000])
"""),
]
nb={"cells":cells,"metadata":{"kernelspec":{"display_name":"Python 3","language":"python","name":"python3"},"language_info":{"name":"python"}},"nbformat":4,"nbformat_minor":5}
out=HERE/"bola-rank-kaggle-v7.ipynb"; out.write_text(json.dumps(nb,indent=1)); print(out, len(cells))
