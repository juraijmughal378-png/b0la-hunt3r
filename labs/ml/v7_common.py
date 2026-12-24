"""Shared v7 helpers: budget, logging, features, metrics.

SYNTHETIC data only (source=synthetic-v2). ML ranks test/inspection
order only; the deterministic oracle confirms. Low score = test later,
never safe/discard. Post-probe caveat: FULL features need cross-identity
replay (the BOLA test itself); PRE features do not.
"""
import json, os, time
import numpy as np
from sklearn.metrics import average_precision_score, roc_auc_score

HERE = os.path.dirname(os.path.abspath(__file__))
TRAIN_CSV = os.path.join(HERE, "bola-rank-v4-train.csv")
HOLDOUT_CSV = os.path.join(HERE, "bola-rank-v4-holdout.csv")

PRE = ["method_write","method_delete","id_type","path_depth",
       "path_user_token","path_admin_token","path_collection","graphql"]
OWNER = PRE + ["status_owner_2xx","private_keys_owner","owner_key_count"]
FULL = OWNER + ["status_other_2xx","status_anon_2xx",
    "status_other_401_403","status_other_404","length_ratio_other",
    "length_ratio_anon","key_overlap_other","key_overlap_anon",
    "private_keys_other","private_keys_anon","signal_count"]
# canonical v6 order (22) for comparability
FULL22 = ["method_write","method_delete","id_type","path_depth",
 "path_user_token","path_admin_token","path_collection","graphql",
 "status_owner_2xx","status_other_2xx","status_anon_2xx",
 "status_other_401_403","status_other_404","length_ratio_other",
 "length_ratio_anon","key_overlap_other","key_overlap_anon",
 "private_keys_owner","private_keys_other","private_keys_anon",
 "owner_key_count","signal_count"]
POST_PROBE = [f for f in FULL22 if f not in OWNER]

CFG = dict(n_estimators=200, learning_rate=0.06, num_leaves=31,
           min_child_samples=20, feature_fraction=0.9, subsample=0.9,
           subsample_freq=1, n_jobs=1, verbose=-1, device="cpu")

CAVEAT = ("All rows synthetic (source=synthetic-v2); numbers are an upper "
 "bound on learning the generator, not a field/client result. ML ranks "
 "only; deterministic oracle confirms. FULL features are post-probe "
 "(need cross-identity replay = the test itself); PRE/OWNER are not.")

class Budget:
    """Hard wall budget: checked between stages AND every 50 trees via
    LightGBM callback (raises inside fit). Env override per script."""
    def __init__(self, cap_s, label):
        self.cap, self.label, self.t0 = float(cap_s), label, time.time()
    def elapsed(self): return time.time() - self.t0
    def check(self, stage):
        if self.elapsed() > self.cap:
            raise TimeoutError(f"{self.label} hard budget {self.cap:.0f}s "
                               f"exceeded before {stage} "
                               f"({self.elapsed():.1f}s elapsed)")
    def log(self, msg):
        print(f"[{self.label} {self.elapsed():7.1f}s/{self.cap:.0f}s] {msg}",
              flush=True)
    def callback(self, total):
        def cb(env):
            if (env.iteration + 1) % 50 == 0:
                self.log(f"  tree {env.iteration+1}/{total}")
                self.check(f"tree {env.iteration+1}")
        return cb

def r6(x): return None if x is None else round(float(x), 6)

def stratified_idx(y, n, seed):
    rng = np.random.default_rng(seed)
    pos, neg = np.flatnonzero(y == 1), np.flatnonzero(y == 0)
    npos = int(round(n * len(pos) / len(y)))
    idx = np.concatenate([rng.choice(pos, npos, replace=False),
                          rng.choice(neg, n - npos, replace=False)])
    rng.shuffle(idx); return idx

def engineered(df):
    """Explicit cross-identity contrasts trees must otherwise discover.
    All post-probe (derived from other/anon replay)."""
    e = {}
    e["eng_len_gap_other"] = np.abs(1 - df.length_ratio_other.values)
    e["eng_len_gap_anon"] = np.abs(1 - df.length_ratio_anon.values)
    e["eng_len_gap_diff"] = e["eng_len_gap_anon"] - e["eng_len_gap_other"]
    e["eng_key_overlap_diff"] = (df.key_overlap_other.values
                                 - df.key_overlap_anon.values)
    e["eng_key_overlap_min"] = np.minimum(df.key_overlap_other.values,
                                          df.key_overlap_anon.values)
    e["eng_pk_leak_ratio"] = (df.private_keys_other.values
                              / (1 + df.private_keys_owner.values))
    e["eng_pk_anon_ratio"] = (df.private_keys_anon.values
                              / (1 + df.private_keys_owner.values))
    e["eng_other_ok_anon_blocked"] = (df.status_other_2xx.values
                                      * (1 - df.status_anon_2xx.values))
    e["eng_similarity"] = (df.key_overlap_other.values
                           * (1 - e["eng_len_gap_other"].clip(0, 1)))
    e["eng_signal_x_other2xx"] = (df.signal_count.values
                                  * df.status_other_2xx.values)
    return e

def matrix(df, tier):
    if tier == "pre": cols = PRE
    elif tier == "owner": cols = OWNER
    elif tier == "full": cols = FULL22
    elif tier == "engineered":
        eng = engineered(df)
        return (np.column_stack([df[FULL22].values]
                                + [eng[k] for k in sorted(eng)]),
                FULL22 + sorted(eng))
    else: raise ValueError(tier)
    return df[cols].values.astype(float), list(cols)

def ranking_metrics(y, s):
    order = np.argsort(-s, kind="stable"); yo = y[order]
    cum = np.cumsum(yo); total = int(y.sum())
    # NDCG@1000 binary gains
    k = 1000
    dcg = float(np.sum(yo[:k] / np.log2(np.arange(2, k + 2))))
    idcg = float(np.sum(1.0 / np.log2(np.arange(2, min(k, total) + 2))))
    return {"auc": r6(roc_auc_score(y, s)),
            "average_precision": r6(average_precision_score(y, s)),
            "precision_at_100": r6(cum[99] / 100),
            "precision_at_1000": r6(cum[999] / 1000),
            "recall_at_1000": r6(cum[999] / total),
            "ndcg_at_1000": r6(dcg / idcg),
            "tests_to_50pct_recall": int(np.flatnonzero(yo)[int(np.ceil(.5*total))-1] + 1),
            "tests_to_90pct_recall": int(np.flatnonzero(yo)[int(np.ceil(.9*total))-1] + 1)}

def heuristic(df):
    gap = np.minimum(np.abs(1 - df.length_ratio_other.values), 1.0)
    return (10*df.status_other_2xx.values + 2*df.key_overlap_other.values
            + 0.2*np.minimum(df.private_keys_other.values, 5) - 0.5*gap)

def write_json(path, obj):
    tmp = path + ".tmp"
    with open(tmp, "w") as f: json.dump(obj, f, indent=1)
    os.replace(tmp, path)  # atomic checkpoint, no half-written JSON
