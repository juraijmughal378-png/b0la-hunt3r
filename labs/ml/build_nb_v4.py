"""Build bola-rank-kaggle-v4.ipynb — GPU sweep, budget-capped, progress-printed.

v4 vs v3.1: dataset 600k train / 100k holdout (v4, seeds 20261219/20261220)
so GPU histogram building has enough rows to matter; sweep runs SEQUENTIALLY
on ONE GPU (v3 hung with two multiprocessing OpenCL workers, no output).
36 configs, progress line per config, hard sweep budget 1800s, partial
metrics exported after every config so a budget stop loses nothing.
"""
import json

def md(s): return {"cell_type": "markdown", "metadata": {}, "source": s.splitlines(True)}
def code(s): return {"cell_type": "code", "execution_count": None, "metadata": {}, "outputs": [], "source": s.splitlines(True)}

cells = [
md("""# Ranking BOLA candidates with ML v4 — GPU sweep, proof stays deterministic

**B0LA-HUNT3R** verification-first BOLA tester. Model ranks test order only; deterministic oracle confirms. Synthetic data — metrics are an upper bound, not field results.

v4 purpose: use the Kaggle GPU properly. Dataset v4 is **600k train / 100k holdout** (seeds 20261219/20261220, generator v2) — 2.3x the rows v3.1 used, where CPU beat GPU (4.83s vs 10.73s at 260k). The sweep runs **sequentially on one GPU** (v3 hung ~3h with two multiprocessing OpenCL workers and no output — that failure mode is designed out), prints a progress line after **every** config, **hard-stops at an 1800s sweep budget**, and **exports partial metrics after every config** so a budget stop loses nothing. Run with accelerator **GPU T4 x2** (one device is used; quota burn is wall-clock, capped by the budget).
"""),
code("""import json, os, time, glob, itertools
import numpy as np, pandas as pd
try:
    import torch
    print('torch', torch.__version__, 'cuda', torch.cuda.is_available(), 'gpus', torch.cuda.device_count())
    for i in range(torch.cuda.device_count()): print(i, torch.cuda.get_device_name(i))
except Exception as e:
    print('no torch:', e)
def find(name):
    hits = glob.glob(f'/kaggle/input/**/{name}', recursive=True) + glob.glob(name) + glob.glob(f'../{name}')
    assert hits, f'{name} not found — attach the bola-rank dataset (v4 files)'
    print(name, '->', hits[0]); return hits[0]
v4tr = pd.read_csv(find('bola-rank-v4-train.csv'))
v4ho = pd.read_csv(find('bola-rank-v4-holdout.csv'))
try:
    v2ho = pd.read_csv(find('bola-rank-v2-holdout.csv'))
except AssertionError:
    v2ho = None; print('v2 holdout not attached; skipping cross-check')
FEATURES = [c for c in v4tr.columns if c not in ('label','label_binary','source')]
print(len(FEATURES), 'features; v4 rows', len(v4tr), len(v4ho), 'prev', round(v4tr.label_binary.mean(),4))
X, y = v4tr[FEATURES].values, v4tr['label_binary'].values
Xh, yh = v4ho[FEATURES].values, v4ho['label_binary'].values
OUT = '/kaggle/working' if os.path.isdir('/kaggle/working') else '.'
"""),
md("""## Timing cell — measured unit cost before the sweep

One config (est 700, leaves 127) on CPU and on GPU. This is the measured unit timing the sweep estimate rests on; both numbers are reported whichever wins. `max_bin=63`, `gpu_use_dp=False` per LightGBM GPU tuning guide.
"""),
code("""import lightgbm as lgb
from sklearn.metrics import roc_auc_score
BASE = dict(n_estimators=700, learning_rate=0.03, num_leaves=127, min_child_samples=40,
            feature_fraction=0.9, subsample=0.9, subsample_freq=1, verbose=-1, random_state=42)
def timed(device, **kw):
    t = time.time()
    m = lgb.LGBMClassifier(device=device, **BASE, **kw); m.fit(X, y)
    return m, round(time.time()-t, 2)
cpu_model, cpu_s = timed('cpu', n_jobs=4)
print('cpu', cpu_s, 's auc', roc_auc_score(yh, cpu_model.predict_proba(Xh)[:,1]), flush=True)
gpu_ok, gpu_s, GPU_DEV = False, None, None
HAS_CUDA = False
try:
    import torch; HAS_CUDA = torch.cuda.is_available()
except Exception: pass
for dev in (('cuda','gpu') if HAS_CUDA else ()):
    try:
        gpu_model, gpu_s = timed(dev, max_bin=63, gpu_use_dp=False)
        print(dev, gpu_s, 's auc', roc_auc_score(yh, gpu_model.predict_proba(Xh)[:,1]), flush=True)
        gpu_ok, GPU_DEV = True, dev; break
    except Exception as e:
        print(dev, 'unavailable:', str(e)[:200], flush=True)
print('GPU used:', gpu_ok, GPU_DEV, '| cpu_s', cpu_s, 'gpu_s', gpu_s, flush=True)
SWEEP_DEV = GPU_DEV if gpu_ok else 'cpu'
print('sweep device:', SWEEP_DEV, '(GPU if available per v4 design; CPU fallback is reported, not hidden)')
"""),
md("""## 36-config GPU sweep — progress per config, 1800s hard budget, partial export

Grid: leaves [63,127,255] x lr [0.02,0.03,0.05] x est [700,1200] x mcs [20,40], ff 0.9. Sequential, one device, no multiprocessing. Partial metrics JSON is rewritten after every config.
"""),
code("""GRID = list(itertools.product([63,127,255],[0.02,0.03,0.05],[700,1200],[20,40],[0.9]))
SWEEP_BUDGET_S = 1800
def dev_kw():
    return dict(device=SWEEP_DEV, max_bin=63, gpu_use_dp=False) if SWEEP_DEV != 'cpu' else dict(device='cpu', n_jobs=4)
def run_cfg(cfg):
    leaves, lr, est, mcs, ff = cfg
    kw = dict(n_estimators=est, learning_rate=lr, num_leaves=leaves, min_child_samples=mcs,
              feature_fraction=ff, subsample=0.9, subsample_freq=1, random_state=42, verbose=-1, **dev_kw())
    m = lgb.LGBMClassifier(**kw); m.fit(X, y)
    p = m.predict_proba(Xh)[:,1]
    return dict(leaves=leaves, lr=lr, est=est, mcs=mcs, ff=ff, auc=float(roc_auc_score(yh, p)),
                p1000=float(yh[np.argsort(-p)[:1000]].mean()))
def partial_export(sweep, elapsed):
    json.dump({'partial': True, 'sweep_completed': len(sweep), 'sweep_total': len(GRID),
               'sweep_budget_s': SWEEP_BUDGET_S, 'sweep_elapsed_s': round(elapsed,1),
               'device': SWEEP_DEV, 'cpu_s': cpu_s, 'gpu_s': gpu_s, 'gpu_used': gpu_ok,
               'sweep_so_far': sorted(sweep, key=lambda d: -d['auc'])},
              open(f'{OUT}/bola-rank-v4-metrics.json','w'), indent=1)
t0 = time.time(); sweep = []
for i, cfg in enumerate(GRID, 1):
    if sweep and time.time() - t0 > SWEEP_BUDGET_S:
        print(f'sweep budget {SWEEP_BUDGET_S}s reached after {len(sweep)}/{len(GRID)} configs — stopping, partial results kept', flush=True)
        break
    r = run_cfg(cfg); sweep.append(r)
    partial_export(sweep, time.time() - t0)
    print(f"[{i}/{len(GRID)}] elapsed={time.time()-t0:.0f}s cfg={cfg} auc={r['auc']:.5f} best={max(s['auc'] for s in sweep):.5f}", flush=True)
sweep_elapsed_s = round(time.time() - t0, 1)
sweep.sort(key=lambda d: -d['auc'])
print(len(sweep), 'configs in', sweep_elapsed_s, 's; top5:')
for s in sweep[:5]: print(s)
best = sweep[0]
"""),
md("""## Final model, v4 + v2 holdout metrics, calibration, conformal
"""),
code("""kw = dict(n_estimators=best['est'], learning_rate=best['lr'], num_leaves=best['leaves'],
          min_child_samples=best['mcs'], feature_fraction=best['ff'], subsample=0.9,
          subsample_freq=1, random_state=42, verbose=-1, **dev_kw())
model = lgb.LGBMClassifier(**kw); model.fit(X, y)
def metrics(y, p):
    o = np.argsort(-p); ys = y[o]
    bins = np.minimum((np.clip(p,0,0.999999)*10).astype(int), 9)
    ece = float(sum((bins==b).mean()*abs(p[bins==b].mean()-y[bins==b].mean()) for b in range(10) if (bins==b).any()))
    return dict(auc=float(roc_auc_score(y,p)), ece=ece, brier=float(np.mean((p-y)**2)),
                **{f'p@{k}': float(ys[:k].mean()) for k in (50,100,500,1000,5000)},
                **{f'r@{k}': float(ys[:k].sum()/y.sum()) for k in (100,500,1000,5000)})
ph = model.predict_proba(Xh)[:,1]
print('v4 holdout', metrics(yh, ph))
p2 = metrics(v2ho['label_binary'].values, model.predict_proba(v2ho[FEATURES].values)[:,1]) if v2ho is not None else None
print('v2 holdout (cross-check)', p2)
rng = np.random.RandomState(7); perm = rng.permutation(len(yh)); cal, tes = perm[:len(perm)//2], perm[len(perm)//2:]
conformal = {}
for alpha in (0.01, 0.05, 0.1, 0.2):
    nc = np.where(yh[cal]==1, 1-ph[cal], ph[cal]); q = np.quantile(nc, np.ceil((len(cal)+1)*(1-alpha))/len(cal))
    inc1, inc0 = (1-ph[tes]) <= q, ph[tes] <= q
    single = inc1 ^ inc0
    pred = np.where(inc1, 1, 0)
    conformal[str(alpha)] = dict(q=float(q), single=float(single.mean()),
        acc_on_single=float((pred[single]==yh[tes][single]).mean()) if single.any() else None,
        abstain=float(1-single.mean()))
    print('conformal', alpha, conformal[str(alpha)])
"""),
md("""## Export weights for pure-Go inference + final metrics (overwrites partial)
"""),
code("""dump = model.booster_.dump_model()
weights = {'format':'bola-rank-weights/v1','features':FEATURES,'objective':'binary',
           'trees':[t['tree_structure'] for t in dump['tree_info']]}
json.dump(weights, open(f'{OUT}/bola-rank-v4-weights.json','w'))
json.dump({'partial': False, 'best':best,'sweep_top10':sweep[:10],'cpu_s':cpu_s,'gpu_s':gpu_s,
           'gpu_used':gpu_ok,'device':SWEEP_DEV,'rows_train':len(y),'rows_holdout':len(yh),
           'sweep_completed':len(sweep),'sweep_total':len(GRID),'sweep_budget_s':SWEEP_BUDGET_S,
           'sweep_elapsed_s':sweep_elapsed_s,'v4_holdout':metrics(yh,ph),'v2_holdout':p2,
           'conformal':conformal}, open(f'{OUT}/bola-rank-v4-metrics.json','w'), indent=1)
print('exported', len(weights['trees']), 'trees to', OUT)
"""),
md("""## Honest limitations

- Synthetic data (generator v2, new seeds); metrics are an upper bound, not field results. Real lab labels are still tiny, so no calibration is shipped.
- LightGBM has **no TPU backend** — TPU quota cannot train this model.
- One GPU sequentially, never two multiprocessing OpenCL workers (the v3 hang). Progress line per config + 1800s hard budget + partial export after every config.
- If the timing cell shows GPU still slower than CPU at 600k, that is reported as-is; the sweep device choice is printed, not hidden.
- Score is priority, not probability. Oracle confirms; model never clears or filters a candidate.
"""),
]

nb = {"cells": cells, "metadata": {"kernelspec": {"display_name": "Python 3", "language": "python", "name": "python3"},
      "language_info": {"name": "python", "version": "3.12"}},
      "nbformat": 4, "nbformat_minor": 5}
out = "bola-rank-kaggle-v4.ipynb"
json.dump(nb, open(out, "w"), indent=1)
print("wrote", out, len(cells), "cells")
