# Week 5 (false-positive killers) — gap audit, 2026-12-22; updated 2026-12-26

## Update 2026-12-31 — norm-audit (CLI 205)

- `norm-audit` audits the normalisation itself: learned
  volatile paths from owner repeats, known volatile
  names, identity echo and operator ignore rules are
  checked against declared private paths and
  marker-bearing paths. Stripping private data is
  `dangerous_normalisation`; uncorroborated
  ignore/single-repeat stripping is
  `risky_normalisation`; similarity never confirms.
  Menu [15], client-report `--norm-audit`, bundled
  5-case sample. Offline, operator records.

## Update 2026-12-26 — held-out pairs + learned variance

- **Held-out hunt (~115 pairs, differ + soft200):**
  false-equals fixed in account-state counters
  (`unread*_count`, `credits_count`), security
  timestamps (`last_login_at`, `password_changed_at`),
  validity bounds and transaction-record timestamps;
  false-differents fixed for cache-busters, timing,
  viewer counts, relative-time labels, deploy IDs,
  rate-limit remaining, stringly-typed scalars, UUID/
  email-domain case, entities, NFC, CDATA, set-like
  array order. soft200 refusal shapes (login wall,
  WAF/captcha/maintenance, SPA shell, framework
  unauthenticated spellings) now judge enforced, with
  data-page and owner-data controls pinned. Ad copy is
  deliberately not masked in the proof-grade
  normaliser.
- **Learned-variance profile (new):**
  `differ.LearnVariance` learns volatile JSON leaf
  paths from >=3 same-identity baseline bodies
  (stability-check diffing); `profile-diff --baseline
  <file> ...` reports whether a pair differs only on
  learned-volatile paths. Private paths (owner/email/
  balance/permission/canary/email-shaped values) are
  refused as volatile even when they vary across
  samples — personalised content is identity proof,
  not noise. Triage only; the oracle decides. A
  poisoned baseline can still hide a difference, so
  baselines must be same-identity recordings.

## Update 2026-12-23 — status after today's lanes (honest)

Verified against the tree at 17:27 UTC (grep/code read; **no Go
toolchain in this lane, so no suite-pass claim** — parent verifies
before any push; local only, not pushed):

- **Normalisation profiles (§3) grew, still triage-only.**
  `profile.go` is now 921 lines plus
  `profile_residual_20261223.go` (852 lines): residual HTML noise
  (text-node whitespace, entity spellings canonicalised to entity
  form — never raw, so `&lt;` cannot become markup;
  `pre`/`textarea`/`script`/`style` protected), A/B-test /
  feature-flag bucket and server/pod hostname fields
  (whole-token classification), and the form `;` separator
  (splits only before a plain `key=value` segment). Line numbers
  quoted in §1/§3 below are the 2026-12-22 audit's and have
  drifted (e.g. soft200 `volatileKeys` is now at
  `soft200.go:1737`, 14 folded keys, unchanged in content).
- **Calibration corpus (§4.1) is 86 pairs, not 60.**
  `differcorpus.Corpus()` = 86 labelled pairs (JSON 20, HTML 24,
  XML 12, form 18, text 12; half dynamic-only/equal, half
  private-difference/different), including the 2026-12-23
  residual pairs with still-different controls. `soft200corpus`
  remains 80 cases. Both are synthetic/offline calibration —
  **not field precision/recall**, and a corpus the author wrote
  cannot certify the author's normaliser against real traffic.
  Stale "60 pairs" quotes remain in `README.md` and
  `docs/client-deliverables.md` (not edited in this lane).
- **Mutation round 2 (§4.2) is planning-complete, execution-open.**
  Exchange-level verb/content-type plans (incl. `QUERY`, refused
  without a usable recorded content type), method-override
  operators, shape-level `PlanShapeMutations` (safety tiers,
  per-entry oracle binding, refusals as data), and `round2-plan`
  (CLI 197, redacted plan; demo dry-run 2026-12-23: 17 entries
  on the bundled sample, exit 0). **No round-2 entry has been
  executed against a live lab** — verb/content-type swapping is
  proven as a plan, not as a confirmation path.
- **Wiring (§4.3) unchanged, verified:** `profile-diff`
  (CLI 196) is still the only profile consumer
  (`profilediff.go:357` `differ.DiffAs`); `similarity.Flag`
  (`similarity.go:191-192`) and existoracle
  (`existoracle.go:306`) still call legacy `NormalizeBody`.
  Deliberate for the frozen Autorize-baseline comparison, but it
  means the baseline still flags dynamic-content noise the
  profiles would absorb — that is the baseline's known FP shape,
  not a bug silently fixed.
- **Still open (unchanged, §4.4–4.6):** HTML inside JSON string
  values is not profile-normalised; analytics measurement IDs
  stay content (site identity — masking them could hide a
  cross-tenant leak); soft200 does not mask
  `duration_ms`-style timing keys — reviewed 2026-12-24
  and kept unmasked on evidence: `volatileKeys` is
  triple-use (canonical mask, distinctiveness walk,
  partial-leak scan), so masking would hide real proof,
  and duration/elapsed are commonly object attributes,
  not per-request noise; cost stays safe-direction
  INCONCLUSIVE (pinned in
  `soft200/timing_keys_20261224_test.go`); multipart
  bodies map to `ProfileAuto`
  (pinned in `profile_test.go`).
- **FP-killer honesty:** every killer above either (a) is
  triage-only and cannot confirm, or (b) downgrades toward
  INCONCLUSIVE. None of today's work was exercised against a
  live third-party target, and the live-proof set is unchanged
  (crAPI read; Juice Shop write/BFLA/delete). Real DVGA, a real
  Autorize run and held-out traffic remain the FP evidence that
  does not exist yet.

Week 5 in `PLAN.md` (30 Dec–5 Jan) asks for two things:

1. Dynamic content normalisation (timestamps, CSRF tokens, ads)
   before diffing.
2. Response-diff engine; mutation strategies round 2 (verbs,
   content types).

This audit checks `go/internal/differ`, `go/internal/calibrate`
and `go/internal/soft200` (plus their consumers) against that
line, ahead of the Week 5 window. Paths are relative to the repo
root. Every "missing" claim below was verified with a probe pair
run through `differ.Diff` before any new code was written:
19 pairs, of which only the CSRF-token and ISO-timestamp pairs
compared equal; the other 17 all reported differences.

## 1. What exists

### Timestamps — EXISTS (JSON and text), with edges

- `go/internal/differ/differ.go:268` `isVolatileSnake` masks
  `*_at`, `*_count`, `timestamp`, `count`, `views`, `likes`,
  `downloads` and separator-less compounds (`createdat`,
  `viewcount`, …) by field name.
- `go/internal/differ/differ.go:571` `maskStringCtx` masks by
  value shape: ISO-8601 and RFC 1123 timestamps (range-checked,
  so lookalikes stay content), plausible epoch strings
  (10/13/16/19 digits, 2001–2100), JWTs and 32+ hex — never under
  an ID-shaped key, never for null/bool/empty state values.
- `go/internal/differ/differ.go:760` `normalizeText` masks the
  same shapes inside non-JSON bodies, plus UUIDs (trace IDs in
  prose). Bare epoch digits in text are deliberately not masked
  (too ambiguous), and that choice is documented in the code.

### CSRF tokens — EXISTS, thoroughly

- `go/internal/sessionvalues/sessionvalues.go` `IsSessionField`
  (csrf/xsrf/nonce markers plus exact names such as
  `authenticitytoken`, `requestverificationtoken`, `viewstate`)
  is consumed by `differ.go:947` `normalizeField`; secret-shaped
  names (`csrf_token`, `access_token`, `session_id`, …) mask as
  `<secret>`, including inside prose, signed URLs, cookies and
  HTML meta/hidden-input values (`maskEmbeddedSegment`).
- `go/internal/soft200/soft200.go:1127` `volatileKeys` masks
  `csrf`, `csrftoken`, `xsrftoken`, `nonce` (folded names) for
  identical-private-body proof.

### Response-diff engine — EXISTS

- `go/internal/differ/differ.go:1088` `NormalizeBody` and
  `:1100` `Diff`: canonical JSON (sorted keys, numbers by exact
  value), structural differences with escaped paths, deterministic
  order, masked secrets never land in a diff excerpt, exact
  equality only (no subset/similarity mode — a stripped private
  field must not compare equal).
- Consumers: `go/internal/similarity/similarity.go:189` `Flag`
  (Autorize-equivalent baseline, token-Jaccard over
  `differ.NormalizeBody`) and `go/internal/existoracle`
  (`distinctBodiesFull` over `NormalizeBody`).

### Soft-200 / identical-body proof normalisation — EXISTS, narrower on purpose

- `go/internal/soft200/soft200.go:1144` `identicalPrivateBody`
  with `writeCanonical` (`:1459`): equality after masking only
  the 14 folded `volatileKeys` (request/trace/span/correlation
  IDs, `timestamp`, `servertime`, `generatedat`, `fetchedat`,
  `respondedat`, `nonce`, CSRF names, `etag`). Access/session
  tokens, `created_at` and `view_count` are deliberately NOT
  masked there — masking them manufactured equality between
  different identities' bodies (review 2026-12-22 R1).
- Non-JSON: `normaliseText` (`:1554`) masks UUIDs and ISO times
  and collapses whitespace; long hex is deliberately not masked.

### Calibration scoring — EXISTS, generic

- `go/internal/calibrate/calibrate.go:427` `Analyze` scores
  labelled cases (`Case`, `:63`) against observed signals
  (`Signal`, `:73`): TP/FP/FN/TN, precision/recall/F1 overall and
  per module, `HighNoise` when FP > TP, verdict mismatches and
  unlabelled signals reported separately. Sample inputs:
  `examples/calibrate-truth.json`, `examples/calibrate-signals.json`;
  CLI wiring in `go/cmd/b0la-hunt3r/main.go`.

### Mutation round 1 — EXISTS (ID-swap locations)

- `go/internal/mutation/mutation.go:130` `Mutate` /
  `MutateWithOptions`: one-at-a-time ID swaps in path, query,
  JSON body, form body and common ID headers, plus Relay global
  IDs (type confusion opt-in only).

## 2. What was missing (probe-verified, before this change)

| # | Gap | Probe result before |
|---|-----|---------------------|
| 1 | **Ads — the third PLAN word — had no normalisation at all.** No ad/banner/tracking handling anywhere in differ, calibrate or soft200. | JSON `ad.creative` rotation, HTML `<div class="ad-slot">` rotation and a DoubleClick iframe with rotating `cb=` all diffed. |
| 2 | **Request/trace/correlation IDs in differ.** `request_id` is ID-shaped, so the base normaliser preserves it on purpose (`differ.go:35` documents the trade-off); soft200 masks it, differ did not. Two normalisers, opposite answers, no opt-in. | JSON `request_id` UUID and short `trace_id` diffed in differ; the same pair is identical-body-equal in soft200. |
| 3 | **No content-type awareness.** `NormalizeBody` guesses JSON-or-text from the body; XML and form bodies fell into text regexes that miss element content and pair order. Nothing in differ accepted a Content-Type. | XML `<requestId>`/`<csrfToken>` leaves diffed; form `timestamp=` epoch and mere pair reordering diffed (form CSRF already masked by the secret-assignment regex). |
| 4 | **Server timing fields.** `server_time` (epoch number), `duration_ms`, `response_time` are not volatile-named and numbers get no shape mask. | All diffed. (soft200 masks the string `servertime` key but not `duration_ms` either.) |
| 5 | **Tracking parameters.** `utm_*`, `gclid`, `fbclid` etc. unmasked everywhere. | Diffed in JSON. |
| 6 | **HTML structure noise.** Attribute order, tag/attr name case, inter-tag whitespace, asset cache-busters (`/app.js?v=`), `data-ad-*` values. | All diffed. |
| 7 | **Relative times and durations.** "2 minutes ago", "generated in 0.123 seconds". | Both diffed in HTML/text. |
| 8 | **No calibration corpus for normalisation.** `calibrate` scores module signals; there is no labelled corpus of dynamic-content body pairs pinning differ/soft200 FP behaviour, and no differ/soft200 cases in the sample truth file. The two normalisers' divergence (gap 2, plus differ masking `created_at`/`view_count`/tokens that soft200 refuses) is pinned only by each package's own tests. | — (structural gap) |
| 9 | **Mutation round 2 (verbs, content types)** — no verb-swap (GET→POST/PUT/DELETE method variants) or content-type-swap mutations in `internal/mutation`; only ID-location swaps. | — (structural gap; not built here, see §4) |

Deliberate non-gaps (verified as designed, not missing):
recommendation/personalisation rotation and array reordering stay
differences (recommendations can be the private data); bare epoch
digits and long hex in text stay unmasked in soft200; a bare
`500ms` stays content (timeout config); `?v=` on a page URL stays
content (only asset URLs get the cache-buster mask).

## 3. Built in this change: content-type normalisation profiles

The biggest small missing piece was gaps 1–7 as one unit: they are
all "the caller knows the Content-Type, the normaliser doesn't".
New file `go/internal/differ/profile.go` (782 lines) plus
`go/internal/differ/profile_test.go` (310 lines, 7 test functions).
Opt-in only — `NormalizeBody`, `Diff`, soft200 and calibrate are
byte-for-byte unchanged, and `ProfileAuto` is pinned by test to be
exactly the legacy behaviour.

- `Profile` (`profile.go:68`), `ProfileForContentType` (`:93`):
  parameters ignored, `+json`/`+xml` suffixes honoured,
  `application/xhtml+xml` → HTML, unknown/empty → Auto (never a
  guessed stricter profile).
- `NormalizeBodyAs` (`:120`), `DiffAs` (`:151`), and
  `NormalizeBodyForContentType` / `DiffForContentType` wrappers.
  JSON profile diffs keep structural paths; other profiles report
  one root difference.
- Shared classification `profileMaskForKey` (`:198`) reusing
  `snakeKey`: request/trace/span/correlation IDs
  (`<request-id>`), ad-slot fields (`<ad>`), tracking parameters
  (`<tracking>`), server timing fields (`<elapsed>`). Bare `*_id`,
  `sponsored`/`promoted` booleans, `timeout_ms`, recommendations
  are content.
- JSON (`normalizeJSONProfile`, `:323`): profile fields masked
  (ad containers collapse whole; presence kept), then the full
  base normaliser. Null/bool/empty preserved; a canary anywhere
  inside an ad/tracking container is recursed into, never masked
  away. A non-JSON body under the JSON profile falls back to the
  text profile deterministically.
- HTML (`normalizeHTMLProfile`, `:476`): ad-slot elements
  (class/id markers), ad-network `src`/`href`/`action` URLs
  (DoubleClick, Google syndication/ads, Amazon ads, Criteo,
  Taboola, Outbrain, …), `data-ad-*` values, asset cache-busters,
  request-ID assignments, cache-buster parameters, relative
  times, keyword-bound durations, then base text masks, attribute
  sorting with tag/attr name lowercasing, inter-tag whitespace
  collapse. Nested same-tag ad markup can leave a residual tail —
  that stays a reported difference, never a false equality.
- XML (`normalizeXMLProfile`, `:655`): XML declaration, leaf
  elements and attributes named for request IDs / CSRF / nonce /
  timestamps / timings / ad slots (namespace prefixes handled,
  closing name checked), embedded secrets and ISO times in text.
  UUID/hex object IDs in element text are NOT shape-masked.
- Form (`normalizeFormProfile`, `:711`): decode, mask
  session/secret/volatile plus profile classes, sort pairs by
  (key, value); every other value preserved exactly, `+` vs `%20`
  unified, bare key distinct from `key=`, duplicate multiplicity
  kept.
- Text (`normalizeTextProfile`, `:434`): base text masks plus
  relative times, keyword-bound durations, request-ID assignments
  and cache-buster parameters.

Discipline: a profile equality is triage evidence only, never
identical-private-body proof — the file header says so, and no
proof path consumes it. soft200's narrower list remains the
proof-grade normaliser.

Tests pin, per profile: each probe pair from §2 now equal under
its profile (and still different under legacy `Diff` where that
was the point), object/owner IDs and private fields still signal,
absent-vs-present and null-vs-present still differ, canary inside
an ad container preserved, malformed bodies deterministic and
panic-free.

## 4. Still missing after this change

1. ~~**Calibration corpus for normalisation (gap 8).**~~ DONE
   2026-12-22: `go/internal/differcorpus` (86 synthetic body
   pairs since 2026-12-23; 60 at first landing) and `go/internal/soft200corpus`
   (80 synthetic owner/cross/canary cases, 11 rule families)
   pin the two judges with named mismatches; calibration
   evidence only, not field precision (see
   `docs/client-deliverables.md`).
2. ~~**Mutation round 2 (gap 9):** verb and content-type mutation
   strategies.~~ DONE 2026-12-22/23: exchange-level
   `VerbSwapPlan`/`ContentTypeSwapPlan`/`Round2Plan`
   (22 Dec, incl. method-override operators and plan
   guarding), `QUERY` verb added 2026-12-23 (safe,
   body-carrying, refused without a usable recorded
   content type; OWASP WSTG APIT-02), shape-level
   `PlanShapeMutations` (2026-12-23: three safety tiers,
   per-entry oracle binding, refusals as data, cap keeps
   safest), and `round2-plan` (CLI 197) printing the
   redacted exchange-level plan. Planning only — no
   round-2 entry has been executed against a live lab
   yet; that proof is still outstanding.
3. **Wiring (partly closed 2026-12-22):** `profile-diff`
   (CLI 196) now passes a Content-Type/profile into differ
   via `differ.DiffAs`, but `similarity.Flag` and existoracle
   still use `NormalizeBody`;
   recorded exchanges do carry response headers, so the data is
   available when a consumer wants the profile. Deliberate: the
   frozen Autorize-baseline comparison must not change silently.
4. **Residual HTML noise:** ~~whitespace inside text nodes,
   entity-spelling variants, A/B-test variant and
   feature-flag bucket fields, server/pod hostnames~~
   DONE 2026-12-23 (differ profile path only, corpus
   60→86 pairs (author-labelled; no suite-pass claim
   in this lane — parent verifies); structural entities canonicalise
   to entity spelling, never raw; pre/textarea/script/
   style protected; whole-token field classification).
   Still open: HTML inside JSON string values, analytics
   measurement IDs (site identity, left as content).
5. **soft200 timing keys:** `duration_ms`-style fields still break
   identical-body equality there (safe direction: inconclusive,
   never a false bypass). Widening a proof normaliser needs its
   own review, not a drive-by.
6. ~~**Form `;` separator**~~ DONE 2026-12-23 (splits only
   before a plain `key=value` segment); multipart bodies
   still map to Auto.

## Update 2026-12-24 — held-out corpus + timing-key verdict

- Held-out-style corpus added
  (`differcorpus/heldout_20261224_test.go`, 42 pairs,
  42/42; built-in still 86/86). Probing found 20
  failing pairs kept out of the corpus, listed in the
  lane report: pagination cursors (all formats), ETags,
  feature-flag bools, A/B + utm outside JSON, non-ISO
  display timestamps (false-different/FP noise), and
  two false-equal cases where ad containers collapse
  wholesale over differing private text (dangerous
  direction; triage-only, but a fix lane is on it).
- soft200 timing keys: reviewed, kept unmasked on
  evidence (see §4 update above;
  `soft200/timing_keys_20261224_test.go`).

## Update 2026-12-24 (later) — held-out gaps closed or kept on evidence

- **Ad containers (false-equal, dangerous): FIXED.** An ad
  label no longer collapses content wholesale: only known
  creative/metadata fields collapse, unrecognised fields
  (`note`, `owner`, `balance`) and private-shaped text
  (canary/email/private vocabulary/bare non-ad number) stay
  visible in JSON/form/XML/HTML
  (`differ/profile_ad_cursor_20261224.go`, 53 pairs).
  `banner_ad{}` and object-shaped `sponsored{}` join under
  the same guard; bool/string `sponsored` stays content.
  Residual, stated plainly: plain creative prose with no
  private marker inside a labelled ad container still
  collapses — no rule separates it from an unmarked note.
- **Pagination cursors: MASKED narrowly** — cursor-named
  key/param (whole token; `cursor_notes`/`private_cursor`
  refused) AND cursor-shaped value, all five formats.
  Relay `after`/`before` deliberately not cursor-named.
- **Cloud request IDs / utm / A-B attrs: MASKED narrowly**
  — exact `x-amzn-requestid`/`cf-ray` names; `utm_*` in
  query position in HTML/text; exact
  `data-ab-test-variant`/`data-feature-flag-bucket` attrs.
  `visitor_id` stays content.
- **Feature-flag bools: KEPT unmasked on evidence** — a
  flag true for one identity is entitlement/BFLA-shaped;
  bucket/variant assignments mask, bool/string state never
  will by name. Known FP source by design.
- **Display timestamps: KEPT unkeyed** (appointment-shaped);
  only keyword-bound (`generated`/`rendered`/`server time`/
  `current time`) shapes mask in text/HTML, calendar-validated.
- **Rotation/session containers: FIXED same day** —
  request-ID/tracking/timing containers preserve
  unrecognised/private-shaped content like ad containers;
  session/secret containers in the base normaliser keep
  identity/entitlement fields hashed-distinct (never echoed),
  credential fields masked (`profile_containers_20261224.go`).
- **ETags: MASKED narrowly in profiles, kept in
  ProfileAuto/base** — exact/`_etag` name + validator shape,
  weak-vs-strong preserved, numeric/plain-word/canary forms
  stay (`profile_etag_20261224_test.go`). Residual: an item
  whose only change is its ETag version compares equal
  under a profile; ProfileAuto keeps the version signal.
- **HTML inside JSON strings: MASKED narrowly same day**
  — demonstrably-HTML fragments (matched known element)
  get HTML markup masks in ProfileJSON, without UUID/ISO/
  hex shape masking; plain `<`/`>` strings, entity-escaped
  markup and ID/owner fields stay content
  (`profile_htmljson_20261224.go`).
- **Analytics measurement IDs: KEPT on evidence** — a
  G-/GTM-/UA- id is a site constant (no rotation to kill)
  and per-tenant properties make it tenant-context signal;
  pinned in `profile_analytics_20261224_test.go`. The one
  pre-existing exception (googletagmanager src/href URL
  under the ad-network mask) is pinned as-is.
- Week 5 FP list from the 2026-12-24 held-out probing is
  now closed item by item: masked narrowly or kept on
  evidence, each with private controls.

## Update 2026-12-25 — held-out probing round (differ + soft200)

New held-out shapes probed both judges; the dangerous
false-equal/false-bypass direction was fixed first:

- **differ**: volatile `*_at`/`*_count`, secret/session
  and profile labels no longer mask prose or content
  compounds (`meet_at` prose, `token_balance`,
  `secret_recipe`, `otp_attempts_remaining`,
  appointment/deadline times, epoch-shaped balances,
  `?ts=alice-diary`, "diagnosed 5 days ago" vs "500 days
  ago"). Narrow dynamic additions with private
  controls: vendor request IDs, numeric timing fields,
  captcha widget tokens, `Server-Timing` durations,
  cache-status enums, Azure SAS expiry params,
  cursor/utm/cache-buster params inside JSON-string
  URLs, numeric `data-timestamp` attributes. Profile
  equality stays triage only, never proof.
- **soft200**: the proof-grade identical-body normaliser
  masked a volatile-labelled value wholesale; a label
  (`timestamp`/`csrf`/`etag`/request-ID family) now
  masks only a value shaped like the rotation it names
  — containers recurse, bool/null/empty state and prose
  stay, and a schedule keyword before an ISO time
  refuses the text mask. Timing keys remain unmasked
  (2026-12-24 verdict unchanged).
- Calibration corpora remain synthetic/offline; this is
  not field precision. Real DVGA, a real Autorize run
  and held-out real traffic remain the FP evidence that
  does not exist yet.

## Update 2027-01-01 — mutation confirmation audit

- `mutation-audit` (CLI 206, menu [16]) closes the
  mutation round-2 confirmation gap: planning existed
  (round2-plan), confirmation now requires marker
  receipt or verified state effect with a refused
  baseline; HEAD/OPTIONS spec behaviour and Allow
  recon are explicitly not findings, and bare 2xx is
  `accepted_no_effect`. Still outstanding, honestly:
  no round-2 entry has been executed against a live
  lab yet; that proof remains open.
