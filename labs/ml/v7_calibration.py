"""v7 calibration: prevalence-shift (prior-shift) calibration.

v6 calibrated at synthetic 21.9% prevalence; real sessions are ~0.2-2%
confirmed, where a 22%-calibrated score is NOT a probability. v7 asks:
under target prevalence pi' in {natural, 5%, 1%, 0.2%}, how badly do
raw / temperature / Platt / isotonic scores miscalibrate, and does the
closed-form prior-shift correction (Saerens: odds *= odds(pi')/odds(pi),
pi' assumed known -- labelled oracle assumption) fix ECE/Brier/NLL?
Weighted metrics (importance weights to pi') on the disjoint test half;
all fitted calibrators fit on tune half only. Also selective prediction
(coverage vs precision on auto-test band). Synthetic; ML ranks only,
oracle confirms; prior correction never changes ranking (monotonic).
Local CPU, hard budget in code.
Run: ../../.venv/bin/python v7_calibration.py
Out: bola-rank-v7-calibration.json
"""
import os, time
import lightgbm as lgb, numpy as np, pandas as pd
from scipy.optimize import minimize_scalar
from scipy.special import expit, logit
from sklearn.isotonic import IsotonicRegression
from sklearn.linear_model import LogisticRegression
from v7_common import (Budget, CFG, CAVEAT, HOLDOUT_CSV, TRAIN_CSV, matrix,
                       r6, stratified_idx, write_json)

CAP = float(os.environ.get("V7_TIME_CAP_S", "600"))
OUT = os.environ.get("V7_OUT", os.path.join(os.path.dirname(
    os.path.abspath(__file__)), "bola-rank-v7-calibration.json"))
EPS = 1e-9
b = Budget(CAP, "v7-calib")

def weights(y, pi_target):
    pi = y.mean()
    return np.where(y == 1, pi_target/pi, (1-pi_target)/(1-pi))

def wmetrics(y, p, w):
    p = np.clip(p, EPS, 1-EPS); W = w.sum()
    # weighted ECE width-10
    idx = np.clip((p*10).astype(int), 0, 9); ece = 0.0
    for k in range(10):
        m = idx == k
        if w[m].sum() > 0:
            ece += w[m].sum()/W * abs(np.average(y[m], weights=w[m])
                                      - np.average(p[m], weights=w[m]))
    return {"ece_width10_weighted": r6(ece),
            "brier_weighted": r6(np.average((p-y)**2, weights=w)),
            "nll_weighted": r6(-np.average(
                y*np.log(p)+(1-y)*np.log(1-p), weights=w)),
            "mean_pred_weighted": r6(np.average(p, weights=w)),
            "prevalence_weighted": r6(np.average(y, weights=w))}

def prior_shift(p, pi_from, pi_to):
    return expit(logit(np.clip(p, EPS, 1-EPS))
                 + np.log(pi_to/(1-pi_to)) - np.log(pi_from/(1-pi_from)))

def temp(p, T): return expit(logit(np.clip(p, EPS, 1-EPS))/T)

def main():
    b.log(f"start cap={CAP:.0f}s (SYNTHETIC, CPU)")
    res = {"schema": "bola-rank-v7-calibration/v1", "status": "running",
           "synthetic": True, "caveat": CAVEAT,
           "improvement_over_v6": ("calibration under prevalence shift "
             "to session-like 5%/1%/0.2% + prior-shift correction; v6 "
             "was natural 21.9% prevalence only"),
           "oracle_assumption": ("prior-shift uses TRUE target prevalence "
             "pi' as if known; in field pi' must be estimated, error in "
             "pi' degrades correction -- sensitivity row included"),
           "config": CFG}
    write_json(OUT, res)
    try:
        tr = pd.read_csv(TRAIN_CSV); ho = pd.read_csv(HOLDOUT_CSV)
        y_all, yh = tr.label_binary.values, ho.label_binary.values
        idx = stratified_idx(y_all, 60_000, 42)
        X, cols = matrix(tr.iloc[idx], "full"); Xh, _ = matrix(ho, "full")
        b.check("fit"); t = time.time()
        m = lgb.LGBMClassifier(random_state=42, **CFG)
        m.fit(X, y_all[idx], callbacks=[b.callback(CFG["n_estimators"])])
        fit_s = time.time()-t; ph = m.predict_proba(Xh)[:, 1]
        b.log(f"fit {fit_s:.1f}s holdout prev {yh.mean():.4f}")
        # stratified tune/test split (v6 protocol, seed 20261221)
        rng = np.random.RandomState(20261221); tune, test = [], []
        for c in (0, 1):
            ci = np.where(yh == c)[0]; rng.shuffle(ci)
            tune += list(ci[:len(ci)//2]); test += list(ci[len(ci)//2:])
        tune, test = np.sort(tune), np.sort(test)
        y_tu, p_tu, y_te, p_te = yh[tune], ph[tune], yh[test], ph[test]
        pi_tune = float(y_tu.mean())
        # fit calibrators on tune only
        T = float(minimize_scalar(
            lambda t: -np.mean(y_tu*np.log(np.clip(temp(p_tu,t),EPS,1-EPS))
                + (1-y_tu)*np.log(1-np.clip(temp(p_tu,t),EPS,1-EPS))),
            bounds=(0.05, 5), method="bounded").x)
        platt = LogisticRegression().fit(p_tu.reshape(-1,1), y_tu)
        iso = IsotonicRegression(out_of_bounds="clip").fit(p_tu, y_tu)
        b.log(f"tune prev {pi_tune:.4f} T_nll={T:.4f} tune {len(tune)} test {len(test)}")
        res.update({"fit_seconds": r6(fit_s), "temperature_T_tune": r6(T),
                    "pi_tune": r6(pi_tune), "n_tune": len(tune),
                    "n_test": len(test), "by_target_prevalence": {}})
        for pi_to in (round(float(y_te.mean()), 6), 0.05, 0.01, 0.002):
            b.check(f"prevalence {pi_to}")
            w = weights(y_te, pi_to)
            variants = {
                "raw": p_te, "temperature": temp(p_te, T),
                "platt": platt.predict_proba(p_te.reshape(-1,1))[:,1],
                "isotonic": iso.predict(p_te),
                "prior_shift_raw": prior_shift(p_te, pi_tune, pi_to),
                "prior_shift_temperature": prior_shift(temp(p_te,T), pi_tune, pi_to),
                # pi' mis-estimated x2 / /2 sensitivity (oracle check)
                "prior_shift_pi_x2": prior_shift(p_te, pi_tune, min(pi_to*2, .9)),
                "prior_shift_pi_half": prior_shift(p_te, pi_tune, pi_to/2)}
            res["by_target_prevalence"][str(pi_to)] = {
                k: wmetrics(y_te, v, w) for k, v in variants.items()}
            r = res["by_target_prevalence"][str(pi_to)]
            b.log(f"pi'={pi_to}: ECE raw={r['raw']['ece_width10_weighted']} "
                  f"prior={r['prior_shift_raw']['ece_width10_weighted']} "
                  f"temp+prior={r['prior_shift_temperature']['ece_width10_weighted']} "
                  f"meanpred raw={r['raw']['mean_pred_weighted']}")
            write_json(OUT, res)
        # selective prediction on test (natural prevalence): auto-test
        # top-q by score, precision there; rest still tested later.
        order = np.argsort(-p_te); yo = y_te[order]
        res["selective_prediction_test"] = [
            {"coverage_top_fraction": q,
             "precision_in_band": r6(yo[:int(q*len(yo))].mean()),
             "recall_in_band": r6(yo[:int(q*len(yo))].sum()/yo.sum())}
            for q in (0.01, 0.05, 0.10, 0.25, 0.50)]
        res["ranking_note"] = ("temperature/prior-shift are strictly "
            "monotonic: ranking/test order unchanged; only score "
            "meaning + fixed-threshold behaviour change")
        res["status"] = "complete"
    except TimeoutError as e:
        res["status"] = "budget_exceeded_partial"; res["error"] = str(e); b.log(str(e))
    res["timing"] = {"total_seconds": r6(b.elapsed()), "hard_cap_seconds": CAP,
                     "device": "cpu", "gpu_quota_used": 0}
    write_json(OUT, res); b.log(f"wrote {OUT} status={res['status']}")

if __name__ == "__main__":
    main()
