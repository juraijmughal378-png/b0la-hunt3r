"""Local validation of the Kaggle notebook logic.

Same code path as bola-rank-kaggle.ipynb, run on CPU
here to prove the notebook works before upload. On
Kaggle, LightGBM uses GPU (T4 x2) when available;
honestly, 60k x 22 structural features train in seconds
on CPU too — GPU quota is for later embedding models.
TPU is not used: LightGBM has no TPU backend.
"""
import json
import time

import lightgbm as lgb
import numpy as np
import pandas as pd
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import roc_auc_score
from sklearn.preprocessing import StandardScaler

FEATURES = [
    "method_write", "method_delete", "id_type", "path_depth",
    "path_user_token", "path_admin_token", "path_collection",
    "graphql", "status_owner_2xx", "status_other_2xx",
    "status_anon_2xx", "status_other_401_403", "status_other_404",
    "length_ratio_other", "length_ratio_anon", "key_overlap_other",
    "key_overlap_anon", "private_keys_owner", "private_keys_other",
    "private_keys_anon", "owner_key_count", "signal_count",
]


def precision_at_k(y, score, k):
    order = np.argsort(-score)[:k]
    return float(y[order].mean())


def recall_at_k(y, score, k):
    order = np.argsort(-score)[:k]
    return float(y[order].sum() / max(y.sum(), 1))


def main(train_path="bola-rank-train.csv",
         holdout_path="bola-rank-holdout.csv",
         weights_path="bola-rank-weights.json",
         metrics_path="bola-rank-metrics.json"):
    train = pd.read_csv(train_path)
    hold = pd.read_csv(holdout_path)
    X, y = train[FEATURES].values, train["label_binary"].values
    Xh, yh = hold[FEATURES].values, hold["label_binary"].values
    print(f"train {len(train)} ({y.mean():.1%} confirmed)  "
          f"holdout {len(hold)} ({yh.mean():.1%})")

    t0 = time.time()
    model = lgb.LGBMClassifier(
        n_estimators=120, learning_rate=0.06, num_leaves=15,
        min_child_samples=40, subsample=0.9, colsample_bytree=0.9,
        random_state=20261217, n_jobs=-1, verbose=-1)
    model.fit(X, y)
    train_s = time.time() - t0
    score = model.predict_proba(Xh)[:, 1]

    scaler = StandardScaler().fit(X)
    lr = LogisticRegression(max_iter=1000).fit(scaler.transform(X), y)
    lr_score = lr.predict_proba(scaler.transform(Xh))[:, 1]

    rng = np.random.default_rng(0)
    random_score = rng.random(len(yh))
    # Autorize-style proxy order: other-identity 2xx with
    # similar response shape first (status+similarity).
    idx = {f: i for i, f in enumerate(FEATURES)}
    heuristic = (Xh[:, idx["status_other_2xx"]] * 2
                 + Xh[:, idx["key_overlap_other"]]
                 + Xh[:, idx["private_keys_other"]] * 0.1)

    metrics = {"train_seconds_cpu": round(train_s, 2),
               "holdout_rows": int(len(yh)),
               "holdout_prevalence": round(float(yh.mean()), 4)}
    for name, s in [("lightgbm", score), ("logreg", lr_score),
                    ("heuristic_status_similarity", heuristic),
                    ("random", random_score)]:
        metrics[name] = {
            "auc": round(float(roc_auc_score(yh, s)), 4),
            **{f"precision@{k}": round(precision_at_k(yh, s, k), 4)
               for k in (50, 100, 500, 1000)},
            **{f"recall@{k}": round(recall_at_k(yh, s, k), 4)
               for k in (100, 500, 1000)},
        }
        print(name, metrics[name])

    imp = sorted(zip(FEATURES, model.feature_importances_),
                 key=lambda t: -t[1])
    metrics["feature_importance"] = {k: int(v) for k, v in imp}
    print("top features:", imp[:8])

    # Export trees as JSON for pure-Go inference (no cgo).
    dump = model.booster_.dump_model()
    weights = {
        "format": "bola-rank-weights/v1",
        "features": FEATURES,
        "objective": "binary",
        "trees": [t["tree_structure"] for t in dump["tree_info"]],
        "note": "ML ranks candidates only; deterministic "
                "oracle confirms every finding.",
    }
    with open(weights_path, "w") as f:
        json.dump(weights, f)
    with open(metrics_path, "w") as f:
        json.dump(metrics, f, indent=2)
    print(f"weights -> {weights_path}  metrics -> {metrics_path}")
    return metrics


if __name__ == "__main__":
    main()
