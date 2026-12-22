"""v6 inference-latency benchmark: batch-size scaling of the ranker.

Question: what does scoring candidates actually cost at runtime, from
one candidate at a time (interactive / streaming) to a whole session
pool at once (batch ranking before an engagement)?  Where does the
per-call overhead stop mattering, and is latency ever the bottleneck
next to analyst time per tested candidate (~15 min, v6_cost_model)?

Method (honest by construction):
  * Architecture-identical model, subset-trained for speed of the lab:
    the v4 winner config (700 trees, 63 leaves, lr 0.03) trained on a
    capped slice of the v4 train file (default 60k of 600k rows).
    Inference cost depends on tree count/depth/features, not on how
    many rows trained it; actual trees/leaves are dumped and reported
    so the claim is checkable.  Holdout AUC is a sanity check only --
    this is a latency lab, not a quality claim (full-train AUC lives
    in the other v6 modules).  All data synthetic (generator v2).
  * Batch sizes 1..100,000 scored with booster.predict on float64
    numpy (the lean path), rotating row offsets per repeat so the
    same rows are not re-scored from cache every time.  Rounds are
    shuffled (seeded) so slow drift on this shared VM is spread
    across batch sizes instead of biasing whichever ran last.
    Warmup calls precede timing; perf_counter_ns throughout.
  * Reported per batch: median/p90/p95/p99/min/max latency, per-row
    microseconds, throughput, per-row speedup vs batch=1.  A linear
    overhead model latency ~= a + b*N is fit to the medians (a =
    fixed per-call overhead, b = marginal per-row cost) with R^2.
  * Side comparisons at selected batches: float32 input, pandas
    DataFrame + sklearn predict_proba (the convenient path), DataFrame
    construction cost alone, predict num_threads 1 vs 4, and
    num_iteration 100/200/700 (tree-count scaling / distill payoff).
  * Cold-ish costs: model-string load time and first predict after
    load.  Batch-invariance check: batch=1 scores must match the same
    rows scored inside a large batch (max |dp| reported).
  * Session translation: scoring a 500 / 5,000 / 50,000 candidate
    pool, set against analyst testing time at 15 min/candidate.

Hard rules / honest limits:
  * Shared VM (other tenants, load varies): absolute numbers are
    indicative, medians over many repeats; re-run on target hardware
    before quoting an SLA.  CPU model, core count and load average
    are recorded in the output.
  * Python LightGBM inference, NOT the shipped Go path; a Go tree
    walk will differ (likely faster per call, no Python overhead).
    Numbers here bound the Python-side cost of ranking.
  * Synthetic rows: feature values do not change tree-walk cost
    materially (fixed depth), so latency transfers better than AUC
    does -- but cache behaviour on real feature distributions may
    differ slightly.
  * The model only ranks/prioritises; CONFIRMED stays deterministic-
    oracle only.  Latency never justifies skipping candidates.

Progress per stage, partial JSON export after each stage, hard time
cap (default 1500s, V6_TIME_CAP_S).  CPU only, zero GPU quota.
Run:   ../../.venv/bin/python v6_latency.py
Smoke: BOLA_V6_MAX_ROWS=5000 ../../.venv/bin/python v6_latency.py
Output: bola-rank-v6-latency.json (beside this script)
"""
import json
import os
import platform
import random
import time

import lightgbm as lgb
import numpy as np
import pandas as pd
from sklearn.metrics import roc_auc_score

T0 = time.time()
HERE = os.path.dirname(os.path.abspath(__file__))
OUT_JSON = os.path.join(HERE, "bola-rank-v6-latency.json")
TIME_CAP_S = float(os.environ.get("V6_TIME_CAP_S", "1500"))
MAX_ROWS = int(os.environ.get("BOLA_V6_MAX_ROWS", "0"))  # smoke runs only
TRAIN_ROWS = int(os.environ.get("BOLA_V6_LATENCY_TRAIN_ROWS", "60000"))
SEED = 20261221
BEST = dict(n_estimators=700, learning_rate=0.03, num_leaves=63,
            min_child_samples=40, feature_fraction=0.9, subsample=0.9,
            subsample_freq=1, verbose=-1, random_state=42, device="cpu",
            n_jobs=1)  # n_jobs=1: shared VM, OpenMP thrash (see v6 labs)

# batch -> timed repeats (small batches are cheap and noisy: many
# repeats; large batches are stable and expensive: few repeats)
BATCH_REPEATS = {1: 200, 2: 200, 5: 200, 10: 150, 25: 100, 50: 100,
                 100: 80, 250: 60, 500: 50, 1000: 40, 2500: 25,
                 5000: 20, 10000: 12, 25000: 8, 50000: 5, 100000: 5}
SIDE_BATCHES = [1, 100, 500, 1000, 10000, 100000]
SESSION_POOLS = [500, 5000, 50000]
ANALYST_MIN_PER_TEST = 15.0  # v6_cost_model baseline assumption

RESULT = {
    "schema": "bola-rank-v6-latency/v1",
    "synthetic": True,
    "status": "partial",
    "caveat": ("Synthetic generator-v2 rows; architecture-identical "
               "model subset-trained for this latency lab (AUC is a "
               "sanity check, not a quality claim). Python LightGBM "
               "on a shared VM: absolute latencies are indicative "
               "medians, not an SLA and not the shipped Go path. "
               "Model ranks only; deterministic oracle confirms."),
}


def log(msg):
    print(f"[{time.time() - T0:7.1f}s] {msg}", flush=True)


def check_cap(stage):
    if time.time() - T0 > TIME_CAP_S:
        raise TimeoutError(f"time cap {TIME_CAP_S:.0f}s exceeded before {stage}")


def export(stage):
    RESULT["status"] = stage
    RESULT["elapsed_s"] = round(time.time() - T0, 2)
    with open(OUT_JSON, "w") as f:
        json.dump(RESULT, f, indent=1)
    log(f"partial export after {stage} -> {os.path.basename(OUT_JSON)}")


def r(x, n=4):
    return None if x is None else round(float(x), n)


def cpu_model():
    try:
        with open("/proc/cpuinfo") as f:
            for line in f:
                if line.startswith("model name"):
                    return line.split(":", 1)[1].strip()
    except OSError:
        pass
    return platform.processor() or "unknown"


def loadavg():
    try:
        return [round(v, 2) for v in os.getloadavg()]
    except OSError:
        return None


def summarise(samples_ns, batch):
    """Latency distribution for one batch size (samples in ns)."""
    a = np.asarray(samples_ns, dtype=np.float64) / 1e6  # ms
    med = float(np.median(a))
    return {
        "batch_size": batch,
        "repeats": int(len(a)),
        "latency_ms": {
            "median": r(med, 4), "mean": r(a.mean(), 4),
            "p90": r(np.percentile(a, 90), 4),
            "p95": r(np.percentile(a, 95), 4),
            "p99": r(np.percentile(a, 99), 4),
            "min": r(a.min(), 4), "max": r(a.max(), 4),
            "std": r(a.std(), 4),
            "cv_std_over_mean": r(a.std() / a.mean(), 4) if a.mean() else None,
        },
        "per_row_us_median": r(med * 1000 / batch, 3),
        "throughput_rows_per_s_median": r(batch / (med / 1000), 1),
    }


def timed_predict(booster, X, batch, offset, **kw):
    """One timed predict on a rotating window (wraps if needed)."""
    n = len(X)
    if offset + batch <= n:
        window = X[offset:offset + batch]
    else:  # wrap: materialise once, outside the timed region
        idx = (offset + np.arange(batch)) % n
        window = X[idx]
    t = time.perf_counter_ns()
    out = booster.predict(window, **kw)
    dt = time.perf_counter_ns() - t
    assert len(out) == batch
    return dt


def bench_batches(booster, X, batch_repeats, label, **kw):
    """Shuffled-round benchmark over {batch: repeats}."""
    rng = random.Random(SEED)
    samples = {b: [] for b in batch_repeats}
    # warmup: a few calls at a mid batch + one at each extreme
    for b in (1, 500, max(batch_repeats)):
        if b <= len(X):
            timed_predict(booster, X, b, 0, **kw)
    rounds = max(batch_repeats.values())
    for rnd in range(rounds):
        order = [b for b, reps in batch_repeats.items() if rnd < reps]
        rng.shuffle(order)
        for b in order:
            offset = (rnd * 7919 + b * 104729) % max(1, len(X) - b + 1) \
                if b < len(X) else 0
            samples[b].append(timed_predict(booster, X, b, offset, **kw))
        if rnd and rnd % 50 == 0:
            check_cap(f"{label} round {rnd}")
            log(f"{label}: round {rnd}/{rounds}")
    return {b: summarise(s, b) for b, s in sorted(samples.items())}


def main():
    log(f"v6 latency start (cap {TIME_CAP_S:.0f}s, CPU only, zero GPU)")
    RESULT["environment"] = {
        "cpu_model": cpu_model(),
        "cpu_count_os": os.cpu_count(),
        "platform": platform.platform(),
        "python": platform.python_version(),
        "lightgbm": lgb.__version__,
        "numpy": np.__version__,
        "pandas": pd.__version__,
        "loadavg_start_1_5_15m": loadavg(),
        "thread_env": {k: os.environ.get(k) for k in
                       ("OMP_NUM_THREADS", "OPENBLAS_NUM_THREADS",
                        "MKL_NUM_THREADS")},
        "note": "shared VM; load from other tenants is uncontrolled",
    }

    # ---- stage 1: load + subset-train architecture-identical model
    check_cap("load")
    train_cap = MAX_ROWS or TRAIN_ROWS
    tr = pd.read_csv(os.path.join(HERE, "bola-rank-v4-train.csv"),
                     nrows=train_cap)
    ho = pd.read_csv(os.path.join(HERE, "bola-rank-v4-holdout.csv"),
                     nrows=MAX_ROWS or None)
    features = [c for c in tr.columns
                if c not in ("label", "label_binary", "source")]
    X, y = tr[features].values.astype(np.float64), tr["label_binary"].values
    Xh, yh = ho[features].values.astype(np.float64), ho["label_binary"].values
    log(f"train slice {len(y)} rows (cap {train_cap}), holdout {len(yh)}, "
        f"{len(features)} features, prevalence {y.mean():.4f}/{yh.mean():.4f}"
        + (" SMOKE MODE" if MAX_ROWS else ""))

    check_cap("train")
    t = time.time()
    model = lgb.LGBMClassifier(**BEST).fit(X, y)
    fit_s = round(time.time() - t, 2)
    booster = model.booster_
    dump = booster.dump_model()
    leaves = [tree["num_leaves"] for tree in dump["tree_info"]]
    base_p = booster.predict(Xh)
    auc = float(roc_auc_score(yh, base_p))
    log(f"fit {fit_s}s: {len(leaves)} trees, leaves/tree "
        f"min {min(leaves)} median {int(np.median(leaves))} max {max(leaves)}, "
        f"holdout AUC sanity {auc:.5f} (subset-trained, not a quality claim)")
    RESULT["model"] = {
        "config": BEST, "fit_s_subset": fit_s, "device": "cpu",
        "gpu_quota_used": 0,
        "train_rows_used": int(len(y)),
        "train_rows_available": 600000,
        "subset_trained_for_latency_lab": True,
        "n_trees_actual": len(leaves),
        "leaves_per_tree": {"min": int(min(leaves)),
                            "median": int(np.median(leaves)),
                            "max": int(max(leaves)),
                            "total": int(sum(leaves))},
        "n_features": len(features), "features": features,
        "holdout_rows": int(len(yh)),
        "holdout_auc_sanity_only": r(auc, 6),
        "smoke_mode_max_rows": MAX_ROWS or None,
    }
    export("partial:model")

    # ---- stage 2: cold-ish load + first predict, batch invariance
    check_cap("cold load")
    model_str = booster.model_to_string()
    load_samples, first_samples = [], []
    for _ in range(10):
        t = time.perf_counter_ns()
        fresh = lgb.Booster(model_str=model_str)
        load_samples.append(time.perf_counter_ns() - t)
        t = time.perf_counter_ns()
        fresh.predict(Xh[:1])
        first_samples.append(time.perf_counter_ns() - t)
    single = np.array([booster.predict(Xh[i:i + 1])[0] for i in range(200)])
    invariance_dp = float(np.abs(single - base_p[:200]).max())
    RESULT["cold_costs"] = {
        "model_string_bytes": len(model_str),
        "booster_load_from_string_ms": summarise(load_samples, 1)["latency_ms"],
        "first_predict_batch1_after_load_ms":
            summarise(first_samples, 1)["latency_ms"],
        "note": "warm OS caches, fresh Booster object; not a cold process",
    }
    RESULT["batch_invariance"] = {
        "rows_checked": 200,
        "max_abs_dp_batch1_vs_inside_full_holdout_batch": invariance_dp,
        "note": "ranking must not depend on how candidates are batched",
    }
    log(f"cold: load median "
        f"{RESULT['cold_costs']['booster_load_from_string_ms']['median']}ms, "
        f"first predict median "
        f"{RESULT['cold_costs']['first_predict_batch1_after_load_ms']['median']}ms; "
        f"batch-invariance max|dp| {invariance_dp:.3g}")
    export("partial:cold")

    # ---- stage 3: main batch-size sweep (float64 numpy, 1 thread)
    check_cap("batch sweep")
    repeats = {b: (min(reps, 30) if MAX_ROWS else reps)
               for b, reps in BATCH_REPEATS.items() if b <= len(Xh)}
    sweep = bench_batches(booster, Xh, repeats, "batch sweep")
    per_row_1 = sweep[1]["per_row_us_median"]
    for b, entry in sweep.items():
        entry["per_row_speedup_vs_batch1"] = r(
            per_row_1 / entry["per_row_us_median"], 2)
        log(f"batch {b:>6}: median {entry['latency_ms']['median']:>9.3f}ms "
            f"p95 {entry['latency_ms']['p95']:>9.3f}ms "
            f"{entry['per_row_us_median']:>8.2f}us/row "
            f"{entry['throughput_rows_per_s_median']:>10.0f} rows/s "
            f"(x{entry['per_row_speedup_vs_batch1']} vs batch1)")

    # linear overhead model on medians: latency_ms ~= a + b * N
    ns = np.array(sorted(sweep), dtype=np.float64)
    meds = np.array([sweep[int(n)]["latency_ms"]["median"] for n in ns])
    slope, intercept = np.polyfit(ns, meds, 1)
    pred = intercept + slope * ns
    ss_res = float(np.sum((meds - pred) ** 2))
    ss_tot = float(np.sum((meds - meds.mean()) ** 2))
    # fit again on batch>=100 only (overhead region distorts the slope)
    m = ns >= 100
    slope_big, intercept_big = np.polyfit(ns[m], meds[m], 1)
    # knee: smallest batch whose per-row cost is within 2x of the
    # largest-batch per-row cost (overhead amortised)
    floor_per_row = sweep[int(ns.max())]["per_row_us_median"]
    knee = next((int(n) for n in ns
                 if sweep[int(n)]["per_row_us_median"] <= 2 * floor_per_row),
                None)
    RESULT["batch_sweep_float64_numpy_1thread"] = {
        str(b): e for b, e in sweep.items()}
    RESULT["overhead_model"] = {
        "fit_all_batches": {
            "fixed_overhead_ms_intercept": r(intercept, 4),
            "marginal_us_per_row_slope": r(slope * 1000, 3),
            "r_squared_on_medians": r(1 - ss_res / ss_tot, 6) if ss_tot else None},
        "fit_batches_ge_100": {
            "fixed_overhead_ms_intercept": r(intercept_big, 4),
            "marginal_us_per_row_slope": r(slope_big * 1000, 3)},
        "per_row_floor_us_at_largest_batch": floor_per_row,
        "knee_batch_within_2x_of_floor_per_row": knee,
        "note": "intercept is a regression extrapolation, NOT the "
                "measured per-call overhead (see batch=1 median; "
                "small-batch medians were load-contaminated on this "
                "shared VM); slope "
                "is the marginal tree-walk cost per candidate",
    }
    log(f"overhead model: fixed {intercept:.3f}ms + {slope * 1000:.2f}us/row "
        f"(R2 {RESULT['overhead_model']['fit_all_batches']['r_squared_on_medians']}); "
        f"knee batch {knee}")
    export("partial:batch_sweep")

    # ---- stage 4: side comparisons at selected batches
    check_cap("side comparisons")
    side = [b for b in SIDE_BATCHES if b <= len(Xh)]
    side_repeats = {b: max(3, min(50, 10000 // b)) for b in side}
    if MAX_ROWS:
        side_repeats = {b: min(v, 20) for b, v in side_repeats.items()}

    variants = {}
    variants["float32_numpy"] = bench_batches(
        booster, Xh.astype(np.float32), side_repeats, "float32")
    variants["num_threads_4"] = bench_batches(
        booster, Xh, side_repeats, "threads4", num_threads=4)
    for n_iter in (100, 200):
        variants[f"num_iteration_{n_iter}"] = bench_batches(
            booster, Xh, side_repeats, f"iter{n_iter}",
            num_iteration=n_iter)
    # pandas + sklearn path (prebuilt frame, sliced per repeat)
    df = pd.DataFrame(Xh, columns=features)
    rng = random.Random(SEED)
    pandas_samples = {b: [] for b in side}
    for rnd in range(max(side_repeats.values())):
        order = [b for b in side if rnd < side_repeats[b]]
        rng.shuffle(order)
        for b in order:
            off = (rnd * 7919) % max(1, len(df) - b + 1) if b < len(df) else 0
            window = df.iloc[off:off + b]
            t = time.perf_counter_ns()
            out = model.predict_proba(window)
            pandas_samples[b].append(time.perf_counter_ns() - t)
            assert len(out) == b
    variants["pandas_sklearn_predict_proba"] = {
        b: summarise(s, b) for b, s in sorted(pandas_samples.items())}
    # DataFrame construction alone (feature-frame assembly cost)
    construct = {}
    for b in side:
        samples = []
        for rnd in range(side_repeats[b]):
            off = (rnd * 7919) % max(1, len(Xh) - b + 1) if b < len(Xh) else 0
            t = time.perf_counter_ns()
            frame = pd.DataFrame(Xh[off:off + b], columns=features)
            samples.append(time.perf_counter_ns() - t)
            assert len(frame) == b
        construct[b] = summarise(samples, b)
    variants["pandas_dataframe_construction_only"] = construct

    RESULT["side_comparisons"] = {}
    for name, table in variants.items():
        rows = {}
        for b, entry in table.items():
            base = sweep[b]["latency_ms"]["median"] if b in sweep else None
            rows[str(b)] = {
                **entry,
                "median_ratio_vs_float64_numpy_1thread_700trees":
                    r(entry["latency_ms"]["median"] / base, 3) if base else None}
            log(f"{name} batch {b}: median "
                f"{entry['latency_ms']['median']:.3f}ms "
                f"(x{rows[str(b)]['median_ratio_vs_float64_numpy_1thread_700trees']} "
                f"vs main path)")
        RESULT["side_comparisons"][name] = rows
    export("partial:side_comparisons")

    # ---- stage 5: session translation + verdict
    check_cap("verdict")
    sessions = {}
    for pool in SESSION_POOLS:
        if pool in sweep:
            med_ms, source = sweep[pool]["latency_ms"]["median"], "measured"
        else:  # interpolate from overhead model (labelled)
            med_ms = float(intercept + slope * pool)
            source = "overhead-model estimate"
        analyst_h = pool * ANALYST_MIN_PER_TEST / 60
        sessions[str(pool)] = {
            "candidates": pool,
            "score_whole_pool_ms_median": r(med_ms, 3),
            "source": source,
            "score_one_by_one_ms_median": r(
                pool * sweep[1]["latency_ms"]["median"], 1),
            "batching_speedup_vs_one_by_one": r(
                pool * sweep[1]["latency_ms"]["median"] / med_ms, 1),
            "analyst_hours_to_test_all_at_15min_each": r(analyst_h, 2),
            "scoring_share_of_analyst_time_pct": r(
                100 * (med_ms / 3.6e6) / analyst_h, 6),
        }
        s = sessions[str(pool)]
        log(f"pool {pool}: score all {s['score_whole_pool_ms_median']}ms "
            f"({source}) vs one-by-one {s['score_one_by_one_ms_median']}ms; "
            f"analyst testing all = {s['analyst_hours_to_test_all_at_15min_each']}h")
    RESULT["session_translation"] = sessions

    b500 = sweep.get(500, {}).get("latency_ms", {}).get("median")
    RESULT["verdict"] = {
        "batch1_median_ms": sweep[1]["latency_ms"]["median"],
        "batch500_median_ms": b500,
        "largest_batch": int(ns.max()),
        "largest_batch_median_ms": sweep[int(ns.max())]["latency_ms"]["median"],
        "per_row_floor_us": floor_per_row,
        "knee_batch_within_2x_of_floor": knee,
        "recommendation": (
            f"Score candidates in batches of at least {knee} (per-row "
            f"cost within 2x of the {floor_per_row}us/row floor); a "
            f"500-candidate session pool scores in ~{b500}ms median, "
            "negligible next to ~15 analyst-minutes per tested "
            "candidate, so latency is never the engagement bottleneck "
            "and never a reason to skip ranking. Batch=1 "
            f"({sweep[1]['latency_ms']['median']}ms median) is fine "
            "interactively but wastes the fixed per-call overhead in "
            "bulk. Prefer the float64/float32 numpy booster path over "
            "pandas+sklearn in hot loops (see side comparisons); "
            "re-measure on target hardware / the Go path before "
            "quoting absolute numbers. Side variants ran sequentially "
            "after the main sweep, so their ratios also carry "
            "load-drift between stages (e.g. pandas batch=1) and are "
            "indicative, not head-to-head. Model ranks only; oracle "
            "confirms."),
    }
    RESULT["environment"]["loadavg_end_1_5_15m"] = loadavg()
    RESULT["timing"] = {"total_seconds": r(time.time() - T0, 2),
                        "time_cap_seconds": TIME_CAP_S,
                        "gpu_quota_used": 0}
    export("complete")
    log(f"DONE {time.time() - T0:.1f}s -> {OUT_JSON} "
        f"(synthetic; shared-VM indicative latencies)")


if __name__ == "__main__":
    main()
