# ML ranking layer (Ultra Pro Max)

B0LA-HUNT3R is verification-first: a finding is CONFIRMED
only by the deterministic oracle (canary + cross-identity
replay + second clean run). The ML layer never confirms,
clears or filters. It only **ranks** which candidate
endpoints to test first on a large API — order only,
everything is still tested. This mirrors current research
(FLINT, arXiv:2611.27270: separate the proposal from the
verdict) and avoids the false-positive trap of traffic-only
ML verdicts.

## Pipeline

1. **Generate / extract features** — CLI 184:
   `b0la-hunt3r ml-export --rows 60000 --out labs/ml/bola-rank-train.csv`
   or from a recording:
   `b0la-hunt3r ml-export --export export.json --owner alice --other bob`
2. **Train on Kaggle** — upload `labs/ml/` CSVs as a dataset,
   run `labs/ml/bola-rank-kaggle.ipynb` on GPU T4 x2 via
   *Save & Run All* (quota burns while a session idles).
   LightGBM + logistic baseline, precision@k/recall@k vs
   random and a status+similarity heuristic proxy.
3. **Rank in Go** — CLI 185:
   `b0la-hunt3r ml-rank --weights bola-rank-weights.json --owner alice --other bob export.json`
   Pure-Go tree inference, no cgo, single binary preserved.

## Features (structural only, frozen schema v1)

22 features: method class, ID type (int / UUID / Relay
global-ID / slug / hash / none), path depth and tokens,
owner/other/anon 2xx, other 401/403/404, body-length
ratios, JSON key-set Jaccard overlap, private-field
presence counts, owner key count, heuristic signal count.
No tokens, cookies, emails, URLs, canary values or response
values ever enter a row — datasets are safe to publish.

Labels: `confirmed` (oracle-proved), `defended`, `public`,
`shared`. Public/shared are hard negatives: they return 200
to everyone, exactly like true BOLA, and are where
status-only heuristics waste tester time.

## Honest state (2026-12-17)

- Real labelled lab data is tiny (2 live CONFIRMED +
  defended negatives), so training data is synthetic with
  taxonomy priors (state-changing BOLA = 41.7% of confirmed
  in the wild; GraphQL global-ID abuse systematic).
- Local CPU validation of the notebook logic: LightGBM
  holdout AUC 0.984, precision@1000 = 1.00 vs heuristic
  0.66, random 0.31. **Synthetic holdout is an upper bound,
  not a field result.**
- Hardware honesty: 60k×22 trains in seconds on CPU;
  LightGBM uses Kaggle GPU T4 x2 when enabled but does not
  need it at this scale, and has no TPU backend. GPU/TPU
  quota is reserved for a later embedding-model phase.
- Next proof: time-to-first-CONFIRMED on live crAPI +
  Juice Shop, ranked vs unranked. Under ~20% time saved,
  the layer ships as optional.

## Heavy session 2026-12-17 evening (v2)

- **Dataset v2** (`ml-export --v2`): 200k train / 50k holdout,
  prevalence 22% (v1: 30%), hard negatives (shared with
  private-looking keys, auth-required public, defended
  200-empty, cache/collection-leak shapes), stripped-field
  confirmed, anon-also-succeeds confirmed, decorrelated
  heuristic signal.
- **Drift proof:** v1-trained model on v2 holdout drops
  AUC 0.982 -> 0.789, ECE 0.007 -> 0.213. V2-trained model
  holds AUC 0.973 on v2 and 0.974 on v1. Train on the
  harder distribution; monitor with `mlrank.DriftPSI`
  (>0.25 = retrain).
- **Best config** (24-config sweep): LightGBM 300 trees,
  lr 0.06, leaves 31 — v2 holdout AUC 0.976, ECE 0.015 (post-leak-fix),
  precision@1000 1.00, 10-fold CV AUC 0.9805 ± 0.0009,
  bootstrap AUC CI95 [0.980, 0.982]. Synthetic upper bound.
- **Calibration:** Platt made Brier/ECE/log-loss worse
  (matches 2026 tabular research); beta best (ECE 0.011 ->
  0.005), isotonic/temperature close. None shipped until
  real labels exist. Score is a priority, not probability.
- **Active learning sim:** uncertainty sampling reaches
  AUC 0.972 with 4,500 oracle labels vs random 0.972 and
  top-score 0.916 (top-score collapses diversity — never
  retrain only on top-ranked). Learning curve: 1k rows
  AUC 0.953, 30k 0.980, 200k 0.982.
- **Bug fixed:** synthetic Jaccard overlap exceeded 1 in
  ~10% rows; clamped, datasets regenerated, numbers above
  are post-fix.
- **Field-session simulation** (500 candidates, 1-5
  confirmed, 3000 sessions): mean tests-to-first-CONFIRMED
  ranked 3.16 vs heuristic 78.3 vs unranked 147.5.
  Simulation, not live proof.
- **Adversarial perturbation:** all feature flips combined
  AUC 0.981 -> 0.881, precision@1000 still 1.00.
- **Model comparison:** LightGBM 0.980 ≈ HistGB 0.980 >
  RandomForest 0.977 > MLP 0.969 (117s train) > logreg
  0.883. Ensemble no gain. LightGBM stays.
- **Ablation:** overlap features matter most (drop -> AUC
  0.910); status/method/path drops are small — model is
  not a status-only shortcut.
- **Prevalence stress:** at 1% confirmed, precision@100
  still 1.00, recall@1000 0.80.
- **Go inference:** v2 weights 3.5MB/300 trees, rank 10k
  in ~170ms, score ~5-25µs (v1: 666KB, 53ms).
- **Real lab exports:** owner-only exports score ~0.0000
  for both crAPI vehicle-location (CONFIRMED) and community
  post (shared) — order between them is meaningless noise
  without other/anon views. Meaningful lab ranking needs
  cross-identity recordings; that is the next proof.
- Conformal abstention (`mlrank.ConformalThreshold`)
  added for deferred/ambiguous candidates; coverage
  guarantee needs exchangeability, drift breaks it.
- **Label leaks found by subgroup/leak scan and fixed:**
  Relay global-ID existed only on confirmed rows; private-
  key count 5 only on shared; 401/404 only on defended;
  exact-1.0 anon overlap only on public. All now occur on
  both sides; datasets regenerated and models retrained.
  Subgroup AUCs 0.970-0.995 across ID types/methods.
