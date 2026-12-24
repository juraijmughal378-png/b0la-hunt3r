# Autorize benchmark protocol (frozen copy)

Promoted into the repo 2026-12-18 from the goal research file so the Week 6 benchmark is reproducible from a clone. Status: preparation only — real Autorize/Burp has NOT been run; no number here is a result. Changes after freezing need a new version note, not silent edits.

# Week 6 live benchmark protocol — B0LA-HUNT3R vs Autorize (crAPI + Juice Shop)

Date: 2026-12-16 (design only; no lab was started/stopped, no repo file edited).
Sources audited: `docs/benchmarks.md`, `docs/lab-ownership-findings.md`,
`docs/autorize-study.md`, `docs/write-verification.md`, `labs/calibration/`
(README + truth/signals JSON), `labs/recordings/` summaries + HAR endpoint
inventories, `labs/README.md` coverage section, and the built proof-core CLI
help (`replay`, `plant-canary`, `verify-write`, `authz-matrix`; binary built
to `/tmp/b0la-c`, each `--help` prints usage and exits 2 — there is no
top-level `--help`).

## 0. What existing numbers are NOT

- `labs/calibration/` scores (crAPI TP5/FP2/FN0/TN2; Juice TP2/FP0/FN0/TN1)
  are development-lab signal calibration, labels partly authored after
  inspecting artefacts. The README itself forbids presenting them as field
  precision. They must not be reused as benchmark ground truth.
- Access-matrix summaries (crAPI 172 expectations, 107 as-expected, 2
  `policy_violation`, 6 inconclusive; Juice 20/20 as-expected) classify
  *recorded own-traffic* offline. The 2 crAPI violations are documented
  artefacts (dashboard `video_id` 0 sentinel; workshop catalogue under reused
  bare ID 3), not live cross-identity proof.
- `docs/benchmarks.md` timings (≈1.37 ms/exchange signals roll-up on saved
  crAPI recordings; oracle micro-benchmarks) are offline, machine-local, and
  not comparable to a live Autorize run. Live cost is dominated by network
  round-trips and the 250 ms replay rate limiter.

## 1. Unit of analysis and case definition

One case = (lab, method, endpoint template, object, owner identity,
attacker identity, access type ∈ {read, write, delete, list-leak,
function-level}). Duplicate requests for the same case collapse to one
verdict. Both directions are separate cases (alice→bob, bob→alice);
unauthenticated is a third, separately reported attacker stratum.
Signals, raw flags and per-request rows are never the denominator.

## 2. Ground truth: authored and sealed before either tool runs

1. Freeze first: lab versions/images, seed script, identities (alice, bob),
   B0LA-HUNT3R commit, Autorize/Burp version (or baseline code, §5), request
   corpus, similarity thresholds, and this protocol. Record hashes.
2. Author the ground-truth list from *intended policy*, not tool output:
   crAPI/Juice design docs + spec (`labs/specs/crapi-openapi-spec.json`,
   44 operations, 24 recorded by both identities), seed ownership (who
   created which object), and source inspection where policy is ambiguous.
   Each case gets: expected ∈ {exploitable-private, enforced-private,
   public-by-design, function-level, artefact/excluded}, justification, and
   the private proof token (unique seeded attribute) that would prove access.
3. Seal it (hash + timestamp committed before any run; solo operator, so
   this substitutes for blinding). Any case whose policy cannot be justified
   independently is `excluded`, never resolved by looking at tool output.
4. Known-flaw honesty: crAPI's BOLA flaws are publicly documented and the
   operator knows them; this is a *known-answer lab benchmark*, not a blind
   trial. Say so in every report of the numbers.

### Strata (report separately, never pooled into one headline)

| Stratum | Meaning | Examples |
|---|---|---|
| A. Exploitable private | Non-owner access should be denied; lab is expected vulnerable | §3 candidates that GT marks exploitable |
| B. Enforced private | Non-owner access should be denied and is expected denied (negative controls) | Session-scoped own-data endpoints; any endpoint GT/source shows owner-scoped |
| C. Public-by-design | Anyone authenticated (or unauthenticated) may read; a flag here is a false positive for BOLA, not a finding | crAPI community posts, Juice feedback |
| D. Function-level (BFLA) | Privileged function open to ordinary user; real issue, different class | crAPI `GET /workshop/api/management/users/all` (200 to ordinary token, per labs/README) |
| E. Artefact/excluded | Sentinel/reused-ID/catalogue shapes that must not score either way | `video_id` 0; product catalogue ID 3; bare ID `7` (alice address/card vs bob basket) |

## 3. Endpoint candidates from recordings/docs

Recordings: crAPI 25+25 exchanges (24/44 spec operations, both identities);
Juice 5+5. Genuinely private-object BOLA candidates:

**crAPI** (proof token = unique seeded private attribute, e.g. VIN/order detail)
- `GET /identity/api/v2/vehicle/{vehicleId}/location` — classic vehicle BOLA.
- `GET /identity/api/v2/vehicle/vehicles` — list-leak case (other's vehicle in list).
- `PUT /workshop/api/shop/orders/{order_id}`, `POST /workshop/api/shop/orders/return_order` (body ID) — write/state-transition.
- `GET /workshop/api/shop/orders/all` — list/function stratum D, not object BOLA.
- `GET /workshop/api/shop/orders/{order_id}` — include only with caveat: by-id read stalls on an external call in this environment (labs/README); a timeout scores `inconclusive`, never FN-by-silence.
- `GET /identity/api/v2/user/dashboard` — stratum B control (caller's own data; `video_id` 0 is stratum E).

**Juice Shop**
- `GET|PUT|DELETE /api/Addresss/{id}` — address is the plantable canary object (unique marker string in address fields); `PUT` is the documented self-update route (`appendUserId()` neutralises owner reassignment — a body-`UserId` case is a valid enforced control).
- `GET /rest/basket/{id}` — basket contents as proof token.
- `GET /api/Cards`, `GET /api/Addresss` — list-leak cases (other's card/address present; `cardNum` exposure is field-sensitivity, scored only if the *other* identity's card appears).
- `GET /rest/user/whoami` — stratum B control (own identity only).

**Public-by-design — flags here are FP (stratum C), never TP:**
- crAPI `GET /community/api/v2/community/posts/recent`, `GET .../posts/{postId}` and comments: 33 shared-marked objects, overwhelmingly these posts fetched identically by both identities. **A canary marker planted in a community post proves nothing private** — do not use posts as canary objects for read proof.
- Juice Shop feedback (`/api/Feedbacks`): public reviews by design. Note it is *not* in the current 5+5 recordings; if added to the corpus it enters stratum C only.
- Catalogue/directory data: crAPI `GET /workshop/api/shop/products`, mechanic directory — public reference data (catalogue fields id/image_url/name/price only, per calibration provenance).

Canary feasibility per endpoint must be pre-registered: `plant-canary`
(generic create-URL + `{{marker}}` body + read-URL `{{id}}`) fits Juice
addresses directly; crAPI vehicles/orders may not accept a free-text marker,
in which case proof uses the seeded unique private attribute via `replay`
(owner export) / `verify-write` owner read-back, and the case is labelled
"mapped-private-data proof", not "planted-canary proof". Do not silently
mix the two proof types in one column.

## 4. What counts as TP / FP / FN — per verdict style

**Similarity-flagging (Autorize / baseline):** positive = `Bypassed!`.
`Is enforced??` = indeterminate: primary analysis counts it as a flag
requiring human triage (it costs operator time — that is the honest burden
measure); sensitivity analyses report it (a) excluded and (b) as negative.
`Not bypassed` = negative.
- TP: stratum A case flagged. FP: stratum B or C case flagged.
  FN: stratum A case not flagged. TN: B/C not flagged.
- Stratum D reported in its own row (flagging it is a true BFLA detection,
  not a BOLA TP). Stratum E never scores.

**Canary-proof (B0LA-HUNT3R):** positive = reportable finding only
(confirmed on second clean run; `verify-write` exit 1; read proof = owner's
marker/private token in attacker's response with reflection/public/cache
controls passed). Candidate-once (exit 3) and `INCONCLUSIVE` are
indeterminate, reported as their own count, never as findings.
- TP/FP/FN/TN as above, with FP possible in principle (public object
  mislabelled in GT, marker reflection) — the controls exist to catch
  exactly these, so an FP is a real result, not a rounding error.
- FN split into *coverage FN* (case never attempted: endpoint/object not in
  corpus or plan) vs *detection FN* (attempted, not confirmed). Autorize's
  coverage is bounded by browsed traffic and it does not mutate object IDs
  (docs/autorize-study.md); B0LA-HUNT3R mutates IDs. Pooling these hides the
  main architectural difference, so report both.

**Two fairness modes, reported side by side, never merged:**
1. *Same-corpus:* both tools get the identical owner-request corpus;
   Autorize/baseline swaps session, B0LA-HUNT3R `replay`s the same exports.
   This isolates verdict quality.
2. *Native workflow:* each tool used as designed (Autorize while browsing;
   B0LA-HUNT3R with ID mutation, `plant-canary`, `authz-matrix` plan).
   This measures delivered coverage. Extra cases only one tool can attempt
   appear here, labelled as such.

## 5. Autorize baseline without Burp — honest labelling

If Burp + Autorize is unavailable, implement an **"Autorize-equivalent
similarity baseline (reimplementation — not Autorize, not Burp)"** and use
that exact label in every table and claim. Never write "vs Autorize" for it.
Baseline spec, frozen before the run:
- For each owner request in the corpus: replay as other identity and
  unauthenticated (session material substituted/stripped; no ID mutation —
  matching Autorize's model).
- Verdict: `Bypassed!` if replay status is 2xx, equals owner status class,
  and normalised-body token-Jaccard similarity ≥ 0.85 (volatile fields —
  timestamps, tokens, nonces — stripped by a frozen normaliser);
  `Not bypassed` if status is 401/403/404 or similarity < 0.50;
  otherwise `Is enforced??`. Sensitivity at 0.75 / 0.95 reported.
  (These thresholds are *ours*, pre-registered; Autorize's internal
  comparison is status + length/body similarity per the study notes — do not
  attribute our numbers to it.)
- Enforcement-detector equivalent: a frozen deny-pattern list (e.g. login
  page / error body markers) authored from the corpus *before* scoring;
  any tuning after seeing results invalidates the run and must be disclosed.
- If real Burp/Autorize later becomes available, rerun mode 1 with it and
  report both; the baseline row stays labelled as a reimplementation.

## 6. Procedure (exact sequence)

1. Reset/reseed lab to frozen state; provision alice/bob; seed objects and
   proof tokens per GT; snapshot corpus recordings.
2. Seal GT (§2). Counterbalance tool order across labs; **reset/reseed
   between tools and between write cases** so one tool's writes/deletes
   cannot contaminate the other's ground truth. Fresh canary per run
   (delete cases: re-plant before the confirmation run, per
   write-verification contract).
3. Mode 1 (same corpus), then mode 2 (native), per lab, both directions +
   unauthenticated stratum.
4. B0LA-HUNT3R proof core as built:
   `plant-canary --identities <f> --owner <label> --allow-writes --create-method <POST|PUT> --create-url <url> --create-body <json {{marker}}> --read-url <url {{id}}> --marker-file <path>`;
   `replay --identities <f> --owner <label> --as <label> [--allow <hosts>] [--allow-writes] [--out-dir <dir>] <owner-export.json>...`;
   `verify-write ... --marker-file <path> --read-url <url> --write-method <PUT|PATCH|DELETE|POST> --write-url <url> [--restore-*] [--out-dir <dir>]`
   (exit 0 not confirmed / 1 reportable / 2 refusal / 3 candidate-or-inconclusive);
   `authz-matrix ... --marker-file <path> --plan <plan.json> [--json-out <file>]`
   (sequential per object; `--workers` only across separate canaries).
   Localhost allowlist only; `--allow-writes` explicit; canary objects only
   as write targets.
5. Human triage timed separately: adjudicator (operator, GT sealed) reviews
   each similarity flag / indeterminate as a practitioner would (Repeater-
   style manual check) and records minutes and final call *before* unsealing
   GT. B0LA-HUNT3R evidence packs reviewed the same way.
6. Unseal GT, score per §4, publish per-case appendix (case, stratum,
   expected, each tool's verdict, proof token seen y/n, requests, seconds).

## 7. Timing and cost measures (both tools, same definitions)

| Measure | Definition |
|---|---|
| Setup time | Lab reset/reseed + identity provisioning + tool config (Autorize session paste / identities file + canary planting), operator minutes |
| Corpus time | Recording/browsing the owner traffic (mode 2 only; mode 1 corpus is shared and reported once) |
| Run wall-clock | First request to last verdict, per lab/mode/direction |
| Requests / bytes | Count sent by the tool (incl. confirmation reruns and controls) |
| Time to first confirmed finding | From run start; "confirmed" = reportable proof (B0LA) / manually verified flag (Autorize) |
| Triage burden | Flags + indeterminates per TP; total adjudication minutes |
| Total operator time | Setup + corpus + run supervision + triage (the number a client pays for) |
| Licence/compute cost | Burp edition + Autorize (free extension) vs B0LA-HUNT3R $0; VM time if metered |
| Repeatability | 3 runs of mode 1 per lab (fresh seed each); report median + range, verdict stability per case |

## 8. Results table skeleton

Per lab × mode (fill counts; small N — report Wilson 95% CI for
precision/recall and make no significance claim):

| Tool | Cases attempted / GT cases | TP | FP | FN (coverage/detection) | TN | Indeterminate | Precision | Recall | F1 | Flags per TP |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| B0LA-HUNT3R (canary-proof) |  |  |  |  /  |  |  |  |  |  |  |
| Autorize / Autorize-equivalent baseline* |  |  |  |  /  |  |  |  |  |  |  |

\* Label exactly per §5. Companion tables: (a) per-stratum A/B/C/D rows;
(b) timing/cost per §7; (c) per-case appendix; (d) failure-mode list
(top failure modes feed Week 6 fixes per PLAN). Headline claim allowed only
in the form: "on crAPI/Juice Shop known-answer cases, mode X, tool Y
confirmed N/M exploitable cases with F false positives and T operator
minutes" — never a general field-performance claim.

## 9. Threats to validity to state in the report

Known-answer labs (operator knows the flaws); GT authored by the tool's own
developer (mitigated only by sealing + source justification); calibration
labels excluded from GT to avoid training-on-test; single operator, single
VM, localhost latency; crAPI order-read external-call stall; public-object
stratum is where similarity flagging is *expected* to FP and canary-proof is
*expected* to stay quiet — that contrast is the hypothesis under test, so
stratum C must be sized generously (all recorded posts/feedback), not
trimmed to flatter either tool.

## Version note — 2026-12-19 (import tooling, protocol unchanged)

`autorize-import` (CLI 189) normalises an Autorize-style
verdict export (CSV/JSON, operator adds `case_id` per
sealed manifest case) into `bench-manifest` labels:
`Bypassed!` → positive, `Is enforced!` → negative,
`Is enforced??` → indeterminate (its own bucket, never
merged). Ambiguous/duplicate/credential-carrying
exports are refused whole. This changes no protocol
rule, threshold or scoring definition above; Autorize
itself still has not been run.

## Version note — 2026-12-20 (scoring CLI, protocol unchanged)

`autorize-import --truth <ground-truth.json>` now wires
the 2026-12-19-evening `ScoreVerdicts` library to the
CLI (text Markdown or `--json`): TP/FP/TN/FN with
uncertain counted as neither correct nor a false
positive, missing as never-judged, extra verdicts
excluded and listed, per-class breakdown, denominators
shown. Ground truth is strict JSON labels
(`case_id`/`vulnerable`/`class`); credential-bearing or
unknown fields refuse the file. Sample pair:
`examples/autorize-verdicts-sample.csv` +
`examples/autorize-ground-truth-sample.json`. Still
preparation only — no Autorize run, no benchmark
result, protocol unchanged.

## Version note — 2026-12-20 (verdict-shape sample, protocol unchanged)

`examples/delete-graphql-verdicts-sample.json` is a
labelled fixture of `authz-matrix --json-out` rows for
the delete and GraphQL shapes §1/§4 score: a
`deleteDocument` row that is `CONFIRMED` but
candidate-only (no restore, no second clean run) is
indeterminate under §4, never a TP; a defended REST
delete (`NOT_CONFIRMED`, owner post-state identical,
no finding class beside the verdict) scores TN only
when its sealed ground-truth stratum is B; an
unreadable-post-state delete is `INCONCLUSIVE`, its
own bucket. Label spellings in exports are normalised
by `autorize-import` to the canonical `Bypassed!` /
`Is enforced!` (negative) / `Is enforced??`
(indeterminate) — §4's `Not bypassed` wording is the
same negative bucket, not a fourth verdict. No rule,
threshold or scoring definition above changes; still
no Autorize run and no benchmark result.

## Version note 2026-12-21 (additive, no scoring change)

Live delete ground-truth candidates now exist for the
delete stratum: Juice Shop feedback DELETE and
basket-item DELETE confirmed cross-user 2026-12-21
(`labs/verification/live-proof-2026-12-21.md`); card
DELETE and crAPI video DELETE defended. The sample
bench manifest carries 11 labelled sample cases
including a public-by-design list-leak case. These are
candidates for the sealed ground truth, authored from
intended policy before any Autorize run — the sealing
step itself is unchanged and still outstanding.

## Version note 2026-12-23 (harness tooling, protocol unchanged)

`autorize-import` now (a) imports Windows-1252 CSV
exports (Excel Western-locale smart quotes/NBSP;
JSON and sealed truth stay strict UTF-8) and an
Excel `sep=` directive after leading blank lines;
(b) reports the §4 uncertain sensitivity rows with
every score (`triage_flag` primary, `excluded`,
`as_negative`; Markdown + `uncertain_sensitivity`
JSON), so the headline treatment is pre-registered
in the output, not chosen after seeing numbers;
and (c) verifies recorded seals before scoring via
`--truth-seal <sha256>` / `--manifest-seal <sha256>`
(mismatch or malformed seal: exit 2, no score).
No rule, threshold or scoring definition above
changes. Real Autorize still has NOT been run —
no Burp on this VM — and no number here is a result.
