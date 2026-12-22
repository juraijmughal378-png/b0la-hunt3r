"""V6 distillation: compress an ensemble teacher into one small model.

Question: how small can a single LightGBM student get (trees x leaves,
exported Go-weights JSON bytes, predict latency) before its holdout AUC
falls materially below a diverse ensemble teacher -- and does training on
the teacher's soft labels (distillation) beat training the same small
architecture on hard labels alone?

Protocol (no holdout leakage):
  * Teacher ensemble = equal probability mean of 3 LightGBM configs
    (different leaves/lr/seed) + 1 ExtraTrees, fit on the same fixed
    stratified 50k subsample as the other v6 modules
    (subsample_seed=20261221).
  * Transfer set = a disjoint stratified 100k drawn from the remaining
    train pool (transfer_seed=20261222); the teacher pseudo-labels it.
    Students never see holdout rows or holdout labels.
  * Student = LightGBM regressor on logit(teacher_p) (clipped), scored
    through a sigmoid. Size grid: 5..160 trees x 7..31 leaves.
  * Controls: same architectures trained as classifiers on the transfer
    set's hard labels, plus a 50/50 soft+hard logit-mix target for two
    sizes, plus a temperature T=2 soft target for one size.
  * Evaluation: full 100k holdout (AUC/AP/p@k/log-loss/Brier), fidelity
    to the teacher on holdout (Spearman, mean |dp|, top-1000 overlap),
    exported size in the Go `bola-rank-weights/v1` JSON format (raw +
    gzip bytes, tree/leaf/node counts) and single-thread predict
    latency per 10k rows. Pareto frontier + smallest student within
    0.0005 / 0.001 AUC of the teacher; paired bootstrap CI on the AUC
    delta for the within-0.001 pick (optional stage, budget-gated).

HONESTY: all rows are synthetic (source=synthetic-v2). AUC / size
tradeoffs here are upper bounds on synthetic structure, NOT real-world
BOLA detection performance. The ML layer only ranks test order; the
deterministic oracle confirms. A distilled student inherits the
teacher's synthetic biases -- distillation compresses, it does not
validate. ExtraTrees size is pickle bytes (not loadable by the Go
mlrank inference, which reads LightGBM tree JSON) -- that deployability
gap is part of the motivation for a single small student.

Run:  ../../.venv/bin/python v6_distill.py
Out:  bola-rank-v6-distill.json (next to this script, partial export
      rewritten after every stage)
"""
import gzip
import json
import pickle
import time
from pathlib import Path

import lightgbm as lgb
import numpy as np
import pandas as pd
from scipy.stats import rankdata
from sklearn.ensemble import ExtraTreesClassifier
from sklearn.metrics import average_precision_score, log_loss, roc_auc_score

HERE = Path(__file__).resolve().parent
TRAIN_CSV = HERE / "bola-rank-v4-train.csv"
HOLDOUT_CSV = HERE / "bola-rank-v4-holdout.csv"
OUT_JSON = HERE / "bola-rank-v6-distill.json"

FEATURES = [
    "method_write", "method_delete", "id_type", "path_depth",
    "path_user_token", "path_admin_token", "path_collection",
    "graphql", "status_owner_2xx", "status_other_2xx",
    "status_anon_2xx", "status_other_401_403", "status_other_404",
    "length_ratio_other", "length_ratio_anon", "key_overlap_other",
    "key_overlap_anon", "private_keys_owner", "private_keys_other",
    "private_keys_anon", "owner_key_count", "signal_count",
]
TEACHER_ROWS = 50_000            # same rows as v6_seed_stability
SUBSAMPLE_SEED = 20261221
TRANSFER_ROWS = 100_000          # disjoint from teacher rows
TRANSFER_SEED = 20261222
TOP_KS = (100, 1000)
BUDGET_SECONDS = 1500
EPS = 1e-6

TEACHERS = {
    "lgb_a_200x31": ("lgb", dict(n_estimators=200, learning_rate=0.06,
                                 num_leaves=31, min_child_samples=20,
                                 subsample=0.9, subsample_freq=1,
                                 colsample_bytree=0.9, n_jobs=2,
                                 verbose=-1, random_state=42)),
    "lgb_b_400x63": ("lgb", dict(n_estimators=400, learning_rate=0.03,
                                 num_leaves=63, min_child_samples=30,
                                 subsample=0.85, subsample_freq=1,
                                 colsample_bytree=0.8, n_jobs=2,
                                 verbose=-1, random_state=7)),
    "lgb_c_300x15": ("lgb", dict(n_estimators=300, learning_rate=0.08,
                                 num_leaves=15, min_child_samples=20,
                                 subsample=0.9, subsample_freq=1,
                                 colsample_bytree=0.9, n_jobs=2,
                                 verbose=-1, random_state=123)),
    "extratrees_150d14": ("et", dict(n_estimators=150, max_depth=14,
                                     min_samples_leaf=4,
                                     n_jobs=2, random_state=42)),
}
# (n_estimators, num_leaves) student size grid, ascending
STUDENT_GRID = [(5, 7), (10, 7), (10, 15), (20, 15), (20, 31),
                (40, 15), (40, 31), (80, 31), (160, 31)]
CONTROL_GRID = [(10, 15), (20, 31), (40, 31), (80, 31)]
MIX_GRID = [(20, 31), (40, 31)]
STUDENT_LR = 0.08


def log(msg, t0):
    print(f"[{time.time() - t0:7.1f}s] {msg}", flush=True)


def sigmoid(z):
    return 1.0 / (1.0 + np.exp(-np.clip(z, -35, 35)))


def logit(p):
    p = np.clip(p, EPS, 1 - EPS)
    return np.log(p / (1 - p))


def precision_at_k(y, score, k):
    return float(y[np.argsort(-score)[:k]].mean())


def metrics(y, score):
    out = {
        "auc": float(roc_auc_score(y, score)),
        "average_precision": float(average_precision_score(y, score)),
        "log_loss": float(log_loss(y, np.clip(score, EPS, 1 - EPS))),
        "brier": float(np.mean((score - y) ** 2)),
    }
    for k in TOP_KS:
        out[f"p@{k}"] = precision_at_k(y, score, k)
    return out


def stratified_idx(y, n, seed, exclude=None):
    """Stratified row indices, optionally excluding a set of rows."""
    rng = np.random.default_rng(seed)
    pool = np.arange(len(y))
    if exclude is not None:
        keep = np.ones(len(y), dtype=bool)
        keep[exclude] = False
        pool = pool[keep]
    pos = pool[y[pool] == 1]
    neg = pool[y[pool] == 0]
    n_pos = int(round(n * len(pos) / len(pool)))
    idx = np.concatenate([
        rng.choice(pos, size=n_pos, replace=False),
        rng.choice(neg, size=n - n_pos, replace=False),
    ])
    rng.shuffle(idx)
    return idx


def count_nodes(tree):
    if "leaf_value" in tree:
        return 1, 1
    ln, ll = count_nodes(tree["left_child"])
    rn, rl = count_nodes(tree["right_child"])
    return 1 + ln + rn, ll + rl


def lgb_export_size(booster):
    """Size as the Go mlrank weights file (bola-rank-weights/v1)."""
    dump = booster.dump_model()
    trees = [t["tree_structure"] for t in dump["tree_info"]]
    payload = {"format": "bola-rank-weights/v1", "features": FEATURES,
               "objective": "binary", "trees": trees}
    raw = json.dumps(payload).encode()
    nodes = leaves = 0
    for t in trees:
        n, l = count_nodes(t)
        nodes += n
        leaves += l
    return {"export_json_bytes": len(raw),
            "export_gzip_bytes": len(gzip.compress(raw, compresslevel=6)),
            "n_trees": len(trees), "total_leaves": leaves,
            "total_nodes": nodes}


def latency_ms_per_10k(predict_fn, X10k, repeats=5):
    times = []
    for _ in range(repeats):
        t = time.time()
        predict_fn(X10k)
        times.append((time.time() - t) * 1000)
    return round(float(np.median(times)), 2)


def fidelity(teacher_p, student_p):
    tr = rankdata(teacher_p) / len(teacher_p)
    sr = rankdata(student_p) / len(student_p)
    top_t = set(np.argsort(-teacher_p)[:1000].tolist())
    top_s = set(np.argsort(-student_p)[:1000].tolist())
    overlap = len(top_t & top_s)
    return {
        "spearman_vs_teacher": float(np.corrcoef(tr, sr)[0, 1]),
        "mean_abs_p_diff": float(np.mean(np.abs(student_p - teacher_p))),
        "mean_abs_logit_diff": float(np.mean(np.abs(
            logit(student_p) - logit(teacher_p)))),
        "top1000_overlap_with_teacher": int(overlap),
        "top1000_jaccard_with_teacher": overlap / (2000 - overlap),
    }


def student_params(n_est, leaves):
    return dict(n_estimators=n_est, learning_rate=STUDENT_LR,
                num_leaves=leaves, min_child_samples=20,
                subsample=0.9, subsample_freq=1, colsample_bytree=0.9,
                n_jobs=2, verbose=-1, random_state=42)


def main():
    t0 = time.time()
    result = {
        "experiment": ("v6 distillation: ensemble teacher (3x LightGBM + "
                       "ExtraTrees) -> single small LightGBM student, "
                       "size/AUC tradeoff"),
        "synthetic_note": ("All rows synthetic (source=synthetic-v2); "
                           "AUC/p@k and the size tradeoff are upper bounds "
                           "on synthetic structure, not real-world "
                           "detection performance. ML ranks only; oracle "
                           "confirms. Distillation compresses the teacher, "
                           "it does not validate it."),
        "status": "running",
        "budget_seconds": BUDGET_SECONDS,
    }

    def export(stage):
        result["stage_completed"] = stage
        result["elapsed_seconds"] = round(time.time() - t0, 1)
        OUT_JSON.write_text(json.dumps(result, indent=2))
        log(f"partial export after stage: {stage}", t0)

    log("stage 1/7: load v4 train/holdout, draw teacher + transfer rows", t0)
    train = pd.read_csv(TRAIN_CSV)
    holdout = pd.read_csv(HOLDOUT_CSV)
    X_all, y_all = train[FEATURES].values, train["label_binary"].values
    X_ho, y_ho = holdout[FEATURES].values, holdout["label_binary"].values
    teacher_idx = stratified_idx(y_all, TEACHER_ROWS, SUBSAMPLE_SEED)
    transfer_idx = stratified_idx(y_all, TRANSFER_ROWS, TRANSFER_SEED,
                                  exclude=teacher_idx)
    assert len(set(teacher_idx.tolist()) & set(transfer_idx.tolist())) == 0
    X_te, y_te = X_all[teacher_idx], y_all[teacher_idx]
    X_tr, y_tr = X_all[transfer_idx], y_all[transfer_idx]
    result["data"] = {
        "train_csv": TRAIN_CSV.name, "holdout_csv": HOLDOUT_CSV.name,
        "train_rows_total": int(len(train)),
        "teacher_rows": int(len(y_te)),
        "teacher_subsample": (f"fixed stratified {TEACHER_ROWS} rows, "
                              f"subsample_seed={SUBSAMPLE_SEED}, same rows "
                              "as v6_seed_stability.py"),
        "teacher_prevalence": float(y_te.mean()),
        "transfer_rows": int(len(y_tr)),
        "transfer_set": (f"stratified {TRANSFER_ROWS} rows disjoint from "
                         f"teacher rows, transfer_seed={TRANSFER_SEED}; "
                         "teacher pseudo-labels only, students never see "
                         "holdout"),
        "transfer_prevalence": float(y_tr.mean()),
        "holdout_rows": int(len(y_ho)),
        "holdout_prevalence": float(y_ho.mean()),
        "features": FEATURES,
        "sources": sorted(set(train["source"]) | set(holdout["source"])),
    }
    result["params"] = {
        "teachers": {k: {"kind": kind, **p}
                     for k, (kind, p) in TEACHERS.items()},
        "teacher_blend": "equal probability mean, fixed before holdout",
        "student": {"model": "LGBMRegressor on logit(teacher_p), sigmoid out",
                    "learning_rate": STUDENT_LR, "min_child_samples": 20,
                    "subsample": 0.9, "colsample_bytree": 0.9,
                    "grid_trees_x_leaves": [list(g) for g in STUDENT_GRID]},
        "controls": ("hard-label LGBMClassifier on transfer labels; "
                     "50/50 soft+hard logit mix (hard smoothed 0.95/0.05); "
                     "temperature T=2 soft target at 40x31"),
    }
    log(f"teacher rows={len(y_te)} prev={y_te.mean():.4f} transfer="
        f"{len(y_tr)} prev={y_tr.mean():.4f} holdout={len(y_ho)} "
        f"prev={y_ho.mean():.4f}", t0)
    export("load")

    log("stage 2/7: fit teacher ensemble members", t0)
    members, member_ho, member_tr = {}, {}, {}
    for name, (kind, params) in TEACHERS.items():
        t = time.time()
        if kind == "lgb":
            model = lgb.LGBMClassifier(**params).fit(X_te, y_te)
            size = lgb_export_size(model.booster_)
            size["size_basis"] = "Go bola-rank-weights/v1 JSON"
        else:
            model = ExtraTreesClassifier(**params).fit(X_te, y_te)
            raw = pickle.dumps(model)
            size = {"export_json_bytes": len(raw),
                    "export_gzip_bytes": len(gzip.compress(raw, compresslevel=6)),
                    "n_trees": params["n_estimators"],
                    "total_leaves": int(sum(
                        e.tree_.n_leaves for e in model.estimators_)),
                    "total_nodes": int(sum(
                        e.tree_.node_count for e in model.estimators_)),
                    "size_basis": ("pickle bytes; NOT loadable by Go mlrank "
                                   "inference (LightGBM tree JSON only)")}
        member_ho[name] = model.predict_proba(X_ho)[:, 1]
        member_tr[name] = model.predict_proba(X_tr)[:, 1]
        members[name] = {"fit_seconds": round(time.time() - t, 2),
                         **size, **metrics(y_ho, member_ho[name])}
        log(f"  {name}: auc={members[name]['auc']:.6f} "
            f"bytes={size['export_json_bytes']} "
            f"fit={members[name]['fit_seconds']}s", t0)
        result["teacher_members"] = members
        export(f"teacher_{name}")

    teacher_ho = np.mean([member_ho[n] for n in TEACHERS], axis=0)
    teacher_tr = np.mean([member_tr[n] for n in TEACHERS], axis=0)
    teacher_size = sum(m["export_json_bytes"] for m in members.values())
    teacher_gzip = sum(m["export_gzip_bytes"] for m in members.values())
    result["teacher_ensemble"] = {
        **metrics(y_ho, teacher_ho),
        "export_json_bytes_total": int(teacher_size),
        "export_gzip_bytes_total": int(teacher_gzip),
        "n_trees_total": int(sum(m["n_trees"] for m in members.values())),
        "total_leaves": int(sum(m["total_leaves"]
                                for m in members.values())),
        "best_member_auc": max(m["auc"] for m in members.values()),
        "auc_delta_vs_best_member": float(
            roc_auc_score(y_ho, teacher_ho)
            - max(m["auc"] for m in members.values())),
    }
    lgb_names = [n for n, (k, _) in TEACHERS.items() if k == "lgb"]
    lgb_only_ho = np.mean([member_ho[n] for n in lgb_names], axis=0)
    result["teacher_lgb_only_reference"] = {
        **metrics(y_ho, lgb_only_ho),
        "export_json_bytes_total": int(sum(
            members[n]["export_json_bytes"] for n in lgb_names)),
        "note": ("reference only: students distill the full ensemble; "
                 "shows whether the ExtraTrees member helps or drags"),
    }
    log(f"teacher LGB-only ref: auc="
        f"{result['teacher_lgb_only_reference']['auc']:.6f}", t0)
    log(f"teacher ensemble: auc={result['teacher_ensemble']['auc']:.6f} "
        f"ap={result['teacher_ensemble']['average_precision']:.6f} "
        f"bytes={teacher_size} trees="
        f"{result['teacher_ensemble']['n_trees_total']}", t0)
    export("teacher_ensemble")

    X10k = X_ho[:10_000]

    def score_student(model, kind):
        if kind == "regressor":
            p = sigmoid(model.predict(X_ho))
            lat = latency_ms_per_10k(
                lambda X: model.booster_.predict(X, num_threads=1), X10k)
        else:
            p = model.predict_proba(X_ho)[:, 1]
            lat = latency_ms_per_10k(
                lambda X: model.booster_.predict(X, num_threads=1), X10k)
        return p, lat

    def student_record(name, model, kind, fit_s):
        p, lat = score_student(model, kind)
        size = lgb_export_size(model.booster_)
        rec = {"fit_seconds": round(fit_s, 2),
               **size,
               "latency_ms_per_10k_single_thread": lat,
               **metrics(y_ho, p),
               "auc_delta_vs_teacher": float(
                   roc_auc_score(y_ho, p) - result["teacher_ensemble"]["auc"]),
               "size_ratio_vs_teacher": float(
                   size["export_json_bytes"] / teacher_size),
               **fidelity(teacher_ho, p)}
        log(f"  {name}: auc={rec['auc']:.6f} "
            f"delta_vs_teacher={rec['auc_delta_vs_teacher']:+.6f} "
            f"bytes={rec['export_json_bytes']} "
            f"({rec['size_ratio_vs_teacher']:.4f}x teacher) "
            f"lat={lat}ms/10k spearman={rec['spearman_vs_teacher']:.4f}", t0)
        return rec

    log("stage 3/7: distilled students (soft logit target) size grid", t0)
    soft_target = logit(teacher_tr)
    students = {}
    for n_est, leaves in STUDENT_GRID:
        name = f"distilled_{n_est}x{leaves}"
        t = time.time()
        model = lgb.LGBMRegressor(**student_params(n_est, leaves)).fit(
            X_tr, soft_target)
        students[name] = {"n_estimators": n_est, "num_leaves": leaves,
                          **student_record(name, model, "regressor",
                                           time.time() - t)}
        result["distilled_students"] = students
        export(name)

    log("stage 4/7: hard-label controls (same architectures)", t0)
    controls = {}
    for n_est, leaves in CONTROL_GRID:
        name = f"hard_{n_est}x{leaves}"
        t = time.time()
        model = lgb.LGBMClassifier(**student_params(n_est, leaves)).fit(
            X_tr, y_tr)
        controls[name] = {"n_estimators": n_est, "num_leaves": leaves,
                          **student_record(name, model, "classifier",
                                           time.time() - t)}
        d = students[f"distilled_{n_est}x{leaves}"]
        controls[name]["distilled_auc_delta_vs_hard"] = (
            d["auc"] - controls[name]["auc"])
        result["hard_label_controls"] = controls
        export(name)

    log("stage 5/7: soft+hard mix and temperature variants", t0)
    variants = {}
    hard_logit = logit(np.where(y_tr == 1, 0.95, 0.05))
    for n_est, leaves in MIX_GRID:
        name = f"mix50_{n_est}x{leaves}"
        t = time.time()
        model = lgb.LGBMRegressor(**student_params(n_est, leaves)).fit(
            X_tr, 0.5 * soft_target + 0.5 * hard_logit)
        variants[name] = {"n_estimators": n_est, "num_leaves": leaves,
                          **student_record(name, model, "regressor",
                                           time.time() - t)}
        result["variants"] = variants
        export(name)
    # temperature T=2: softer target, rescale student logit at score time
    name = "distilled_T2_40x31"
    t = time.time()
    model = lgb.LGBMRegressor(**student_params(40, 31)).fit(
        X_tr, soft_target / 2.0)
    p = sigmoid(2.0 * model.predict(X_ho))
    size = lgb_export_size(model.booster_)
    variants[name] = {
        "n_estimators": 40, "num_leaves": 31,
        "fit_seconds": round(time.time() - t, 2), **size,
        "latency_ms_per_10k_single_thread": latency_ms_per_10k(
            lambda X: model.booster_.predict(X, num_threads=1), X10k),
        **metrics(y_ho, p),
        "auc_delta_vs_teacher": float(
            roc_auc_score(y_ho, p) - result["teacher_ensemble"]["auc"]),
        "size_ratio_vs_teacher": size["export_json_bytes"] / teacher_size,
        **fidelity(teacher_ho, p)}
    log(f"  {name}: auc={variants[name]['auc']:.6f} "
        f"delta={variants[name]['auc_delta_vs_teacher']:+.6f}", t0)
    result["variants"] = variants
    export(name)

    # Cross-entropy distillation: duplicate each transfer row with
    # labels 1/0 weighted teacher_p / 1-teacher_p. Tests whether the
    # L2-on-logit recipe, not distillation itself, is the weak link.
    X_dup = np.vstack([X_tr, X_tr])
    y_dup = np.concatenate([np.ones(len(y_tr)), np.zeros(len(y_tr))])
    w_dup = np.concatenate([teacher_tr, 1.0 - teacher_tr])
    for n_est, leaves in [(20, 31), (40, 31), (80, 31)]:
        name = f"ce_distilled_{n_est}x{leaves}"
        t = time.time()
        model = lgb.LGBMClassifier(**student_params(n_est, leaves)).fit(
            X_dup, y_dup, sample_weight=w_dup)
        variants[name] = {"n_estimators": n_est, "num_leaves": leaves,
                          **student_record(name, model, "classifier",
                                           time.time() - t)}
        variants[name]["auc_delta_vs_hard_same_size"] = (
            variants[name]["auc"] - controls[f"hard_{n_est}x{leaves}"]["auc"])
        variants[name]["auc_delta_vs_l2_distilled_same_size"] = (
            variants[name]["auc"]
            - students[f"distilled_{n_est}x{leaves}"]["auc"])
        result["variants"] = variants
        export(name)
    del X_dup, y_dup, w_dup

    log("stage 6/7: Pareto frontier + smallest-within-tolerance picks", t0)
    pts = sorted(students.items(),
                 key=lambda kv: kv[1]["export_json_bytes"])
    frontier, best_auc = [], -1.0
    for name, rec in pts:
        if rec["auc"] > best_auc:
            frontier.append({"student": name,
                             "export_json_bytes": rec["export_json_bytes"],
                             "auc": rec["auc"],
                             "auc_delta_vs_teacher":
                                 rec["auc_delta_vs_teacher"]})
            best_auc = rec["auc"]
    picks = {}
    for tol in (0.0005, 0.001, 0.002, 0.005):
        ok = [(n, r) for n, r in pts
              if r["auc"] >= result["teacher_ensemble"]["auc"] - tol]
        picks[f"within_{tol}"] = (
            {"student": ok[0][0],
             "export_json_bytes": ok[0][1]["export_json_bytes"],
             "auc": ok[0][1]["auc"],
             "auc_delta_vs_teacher": ok[0][1]["auc_delta_vs_teacher"],
             "compression_vs_teacher_x": float(
                 teacher_size / ok[0][1]["export_json_bytes"])}
            if ok else None)
    result["pareto_frontier_size_vs_auc"] = frontier
    result["smallest_student_within_tolerance"] = picks
    result["distillation_gain_vs_hard"] = {
        f"{n}x{l}": students[f"distilled_{n}x{l}"]["auc"]
        - controls[f"hard_{n}x{l}"]["auc"] for n, l in CONTROL_GRID}
    for tol, pick in picks.items():
        log(f"  {tol}: {pick}", t0)
    export("pareto")

    # Optional: paired bootstrap CI on AUC delta, pick vs teacher.
    pick = (picks.get("within_0.001") or picks.get("within_0.002")
            or picks.get("within_0.005"))
    if pick and time.time() - t0 < BUDGET_SECONDS - 240:
        log("stage 7/7: paired bootstrap AUC-delta CI (300 reps)", t0)
        n_est = students[pick["student"]]["n_estimators"]
        leaves = students[pick["student"]]["num_leaves"]
        model = lgb.LGBMRegressor(**student_params(n_est, leaves)).fit(
            X_tr, soft_target)
        student_ho = sigmoid(model.predict(X_ho))
        rng = np.random.default_rng(20261223)
        pos = np.flatnonzero(y_ho == 1)
        neg = np.flatnonzero(y_ho == 0)
        deltas = []
        for _ in range(300):
            idx = np.concatenate([rng.choice(pos, len(pos), replace=True),
                                  rng.choice(neg, len(neg), replace=True)])
            deltas.append(roc_auc_score(y_ho[idx], student_ho[idx])
                          - roc_auc_score(y_ho[idx], teacher_ho[idx]))
        deltas = np.array(deltas)
        result["bootstrap_auc_delta_pick_vs_teacher"] = {
            "student": pick["student"], "reps": 300,
            "mean_delta": float(deltas.mean()),
            "ci95": [float(np.percentile(deltas, 2.5)),
                     float(np.percentile(deltas, 97.5))],
            "frac_reps_student_ge_teacher": float(np.mean(deltas >= 0)),
            "note": ("resample noise on synthetic holdout only; does not "
                     "cover synthetic-to-real gap"),
        }
        log(f"  bootstrap delta mean={deltas.mean():+.6f} "
            f"CI95=[{np.percentile(deltas, 2.5):+.6f}, "
            f"{np.percentile(deltas, 97.5):+.6f}]", t0)
    else:
        result["bootstrap_auc_delta_pick_vs_teacher"] = {
            "skipped": "no pick within tolerance or budget gate"}
        log("stage 7/7: bootstrap skipped (pick/budget gate)", t0)

    result["caveats"] = [
        "Synthetic only: size/AUC frontier is an upper bound on synthetic "
        "structure; real candidate distributions may need a larger student.",
        "Hard-label controls train on true transfer labels (100k), more "
        "labelled data than the teacher's 50k -- they are a strong control, "
        "not a like-for-like label budget.",
        "Student lr fixed at 0.08 across sizes, so the grid confounds size "
        "with effective capacity per tree; frontier is for this recipe.",
        "Latency is single-thread booster predict on this loaded VM; "
        "relative ordering matters, absolute ms will differ elsewhere.",
        "ExtraTrees teacher member is not Go-deployable; teacher byte "
        "total mixes JSON (LightGBM) and pickle (ExtraTrees) bases.",
    ]
    result["status"] = "complete"
    result["within_budget"] = bool(time.time() - t0 <= BUDGET_SECONDS)
    export("complete")
    log(f"DONE in {time.time() - t0:.1f}s -> {OUT_JSON.name}", t0)


if __name__ == "__main__":
    main()
