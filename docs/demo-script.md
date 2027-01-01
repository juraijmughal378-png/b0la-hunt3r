# Demo script — 5 minutes, live-lab proof flow

A runnable five-minute demo that shows proof, not
signals, using the exact flow proven live on
2026-12-16 (`labs/verification/live-proof-2026-12-16.md`).
Local labs only: Juice Shop on `127.0.0.1:3000`, crAPI
behind nginx on `127.0.0.1:8888`, owned identities
alice/bob in the gitignored lab identities files. Never
record against a real target. Expected verdicts below
are the ones recorded in the live-proof file — if a run
disagrees, say so on camera; do not re-record until it
agrees. The core flow (0:00–5:00) is the five minutes;
every add-on below extends past it unless swapped for a
core segment — say which you are doing before starting.
One-page pitch and claim boundary: `docs/pitch.md`.

## Pitch open (30 seconds, before the clock)

Say, in this order — problem, proof standard, honest
scope. Do not open with feature counts or test totals;
a client buys a decision they can trust, not a number.

> "Most access-control scanners report signals: a 200
> here, a similar-looking response there. B0LA-HUNT3R
> reports only proof. It plants a canary object as one
> test identity, replays the request as a second
> identity, and calls it a finding only when the
> owner's private value or the verified state effect
> shows up under the wrong identity — twice, with
> unauthenticated and reflection controls clean.
> Everything else is labelled candidate or
> inconclusive, never silently upgraded. In the next
> five minutes you will see a read, a write and a
> function-level proof against local labs, the evidence
> pack a reviewer can re-check, and the client report
> that says what to fix first and what was not proven."

### Claims at a glance (the only claims this demo makes)

| Status | Claim | Evidence |
|---|---|---|
| Proven live, third-party labs | Read BOLA (crAPI vehicle location, 2026-12-16); write BOLA + BFLA (Juice Shop, 2026-12-16/17); delete BOLA on Juice Shop feedback + basket-item (2026-12-21) | `labs/verification/live-proof-2026-12-16.md`, `live-proof-2026-12-17.md`, `live-proof-2026-12-21.md`; defended surfaces (address/card DELETE, crAPI video DELETE) stayed NOT_CONFIRMED and are said out loud |
| Proven, controlled local lab only | GraphQL read/delete paths (16 judged paths) and 18 DELETE shapes in the self-built lab | `gql-live` / `delete-live`; **not** a third-party product result |
| Proven, local unit/lab hardening (2026-12-24/27) | Bound second runs: REST (method + object URL + exact body hash + proof), GraphQL (endpoint + operation + resolved object IDs) and BFLA (method + function URL) — a swapped second run downgrades to INCONCLUSIVE; matrix `shared_with` downgrades with no traffic; shared/public BFLA proof downgrades; honesty labels on report/SARIF/index/matrix/negtest/bench outputs; `menu` launcher (CLI 198, options [1]–[16]); `permplan` role-pair permutation planner (CLI 199, 2026-12-25, menu [9], planning only — no traffic, a plan row is not a finding) + `perm-coverage` execution-coverage accounting (CLI 200, 2026-12-26, menu [10]; untested rows explicit, executed record operator-supplied/authenticity not verified) + `perm-diff` baseline-vs-current coverage diff / regression gate (CLI 201, 2026-12-27, menu [11]; transitions never netted, offline accounting, no finding) + `perm-trend` multi-snapshot trend / flapping-row detection (CLI 202, 2026-12-28, menu [12]; confirmed/coverage flaps, sawtooth, state-changing counts, client-report `--coverage-trend`) + `telemetry-bola` passive access+auth+ownership join (CLI 203, 2026-12-29, menu [13]; violation labels, shared/public/admin guards, enumeration sequentiality, client-report `--telemetry`; a label is not an evidence pack) + `fp-triage` false-positive triage (CLI 204, 2026-12-30, menu [14]; marker proof only, public/empty/alias FP classes, client-report `--fp-triage`) + `norm-audit` normalisation audit (CLI 205, 2026-12-31, menu [15]; private paths never stripped, client-report `--norm-audit`) + `mutation-audit` mutation confirmation audit (CLI 206, 2027-01-01, menu [16]; marker/state effect only, client-report `--mutation-audit`) | `docs/week4-oracle-audit.md`; local-only evidence, **not** a new live third-party proof, and not a DVGA/Autorize result |
| Not proven yet — say so | Third-party GraphQL (DVGA run pending operator approval; the preflight attestation / `--dvga-operator-ack` gate is preparation only); head-to-head vs Autorize (Burp unavailable here; similarity baseline and `autorize-import` verdict parsing are not Autorize); any production/client deployment (no client engagement yet); licensing | `docs/release-checklist.md` |
| Synthetic only | ML ranking numbers (v5 AUC 0.97462, ECE 0.00201) | Test-order only; oracle still confirms; not a field result |

If a viewer asks for a claim not in this table, the
answer is "not proven yet" plus what would prove it —
never a roadmap date presented as a result.

### Accessible recording / presenting checklist

- Narrate every verdict and number out loud; never let
  colour, a highlighted line or "as you can see" carry
  the meaning. Say "CONFIRMED, exit code 1" — do not
  just point at green/red terminal text.
- Terminal/report zoomed so text is legible at 720p
  (roughly 150–200% / 18pt+), high-contrast theme, and
  pause ~2 seconds on each verdict line before moving.
- Captions on the recording and a plain-text transcript
  with the commands (this file is the transcript
  source); alt text on any screenshot that shows a
  verdict, stating the verdict in words.
- The HTML client report shown at the close is one
  standalone file: skip link, landmarks, captioned
  tables with column **and** row headers, AA contrast
  in light/dark/print, zoom allowed, no JavaScript
  (audit: `docs/report-accessibility.md`). Demo it with
  keyboard-only navigation for ten seconds if asked —
  do not claim a screen-reader test that was not run.

### If a lab is down (fallback, no faking)

Do not re-record, mock output or present old evidence
as live. Say the lab is down, then run only the offline
parts against the recorded 2026-12-16 artefacts
(evidence-pack tour, `client-report`, the 2026-12-22
add-on CLIs), labelling every screen "recorded
2026-12-16" / "offline sample". A labelled recording
keeps trust; a staged "live" run destroys the exact
thing being sold.

## Setup (before the clock)

```sh
cd ~/workspace/b0la-hunt3r
export PATH=$HOME/workspace/tools/go/bin:$PATH
(cd go && go build -o /tmp/b0la-hunt3r ./cmd/b0la-hunt3r)
alias b0la=/tmp/b0la-hunt3r
b0la validate-config labs/identities.juice.lab.yaml
b0la validate-config labs/identities.lab.yaml
```

Both print `Config OK` with header names only — auth
values are never printed. The Juice file lists 3
identities (alice/bob plus the seeded admin baseline
used at 3:15); the crAPI file lists alice/bob. Labs must already
be running and alice/bob provisioned (see
`labs/README.md`; a VM restart wipes both lab
databases, `labs/reprovision.py` recovers).

## 0:00–1:00 — Plant a canary (Juice Shop address)

```sh
b0la plant-canary \
  --identities labs/identities.juice.lab.yaml \
  --owner alice --allow-writes \
  --create-method POST \
  --create-url http://127.0.0.1:3000/api/Addresss \
  --create-body '{"country":"Labland","fullName":"Alice {{marker}}","mobileNum":3001234567,"zipCode":"12345","streetAddress":"1 {{marker}} Street","city":"Lab City","state":"Lab State"}' \
  --read-url 'http://127.0.0.1:3000/api/Addresss/{{id}}' \
  --marker-file /tmp/demo-juice-marker.txt \
  --out-export /tmp/demo-juice-alice.json
```

Say: the marker is minted fresh, planted in alice's own
address, and the marker file (mode 0600) is written
only after the owner read-back proves it is stored.
Only the marker SHA-256 and the object id print — note
the id as `ADDR_ID` for step 3. The raw marker never
appears on screen.

## 1:00–2:15 — Read proof CONFIRMED (crAPI vehicle location)

```sh
b0la replay \
  --identities labs/identities.lab.yaml \
  --owner alice --as bob \
  --out-dir /tmp/demo-evidence \
  labs/verification/live-2026-12-16/crapi-alice-export.json
echo "exit: $?"
```

Expected, per the 2026-12-16 live proof: **CONFIRMED**
(`owner_private_value_match`, field `email`), reproduced
on a second clean run bound to the same method, object
URL, request body and proof (a swapped-object second
run would downgrade to INCONCLUSIVE, not confirm),
reflection/public/cache controls
passed, unauthenticated control 401, evidence pack in
`/tmp/demo-evidence`, exit code 1 (= findings). Bob
replaying alice's
`GET /identity/api/v2/vehicle/{uuid}/location` received
her coordinates and email. Say the honesty line: this
is a private-value proof, not a status-code guess —
and the same oracle refused to call crAPI's
unauthenticated order endpoint BOLA, because the
public-access control fired.

Optional defended contrast if time allows: replay
`/tmp/demo-juice-alice.json` as bob with the Juice
identities file — live result was bob refused (400),
**NOT_CONFIRMED**, second run enforced.

## 2:15–3:15 — Write proof CONFIRMED (Juice Shop address PUT)

```sh
ADDR_ID=<id printed by plant-canary>
b0la verify-write \
  --identities labs/identities.juice.lab.yaml \
  --owner alice --as bob --allow-writes \
  --marker-file /tmp/demo-juice-marker.txt \
  --read-url http://127.0.0.1:3000/api/Addresss/$ADDR_ID \
  --write-method PUT \
  --write-url http://127.0.0.1:3000/api/Addresss/$ADDR_ID \
  --write-body '{"streetAddress":"pwned by bob"}' \
  --restore-method PUT \
  --restore-url http://127.0.0.1:3000/api/Addresss/$ADDR_ID \
  --restore-body '{"country":"Labland","fullName":"Alice {{marker}}","mobileNum":3001234567,"zipCode":"12345","streetAddress":"1 {{marker}} Street","city":"Lab City","state":"Lab State"}' \
  --out-dir /tmp/demo-write-evidence
echo "exit: $?"
```

Expected, per the live proof: **CONFIRMED** on two
clean runs bound to the same object/method/body, with
cleanup verified, exit 1. Bob's PUT
rewrote alice's `streetAddress` and transferred
ownership (`UserId` became bob's); the proof is the
owner's before/after view, never the bare 200. Say
the delete half too: Juice feedback DELETE and
basket-item DELETE (markerless mode) CONFIRMED live
2026-12-21, while address/card DELETE stayed defended
— claim exactly those surfaces, no more.

## 3:15–3:45 — BFLA, proven live (verify-action)

```sh
b0la verify-action \
  --identities labs/identities.juice.lab.yaml \
  --admin admin --as bob \
  --url http://127.0.0.1:3000/api/Users \
  --expect-contains admin@juice-sh.op
echo "exit: $?"
```

Expected, per the 2026-12-17 live proof: **CONFIRMED**
`function_level`, exit 1 — bob, a regular user, receives
the admin-only user list (proof value present on both
clean runs, bound to the same method + function URL;
unauthenticated 401; reflection control clean). Say the
shared-object boundary too: had the proof object been
declared `shared_with:["bob"]` or public, the response
proof would downgrade to INCONCLUSIVE instead of
confirming — legitimate sharing is not BFLA. Say the
history honestly: on 2026-12-16 this
exact command refused before traffic (exit 2, no admin
identity in the lab file) because the tool will not
invent credentials or mislabel alice as admin; the
proof landed only once Juice Shop's seeded admin was
provisioned as the baseline identity. A bob-only result
must never be promoted to BFLA.

## 3:45–4:30 — Evidence pack tour

```sh
ls /tmp/demo-evidence
b0la evidence-index /tmp/demo-evidence
```

Open `/tmp/demo-evidence/report.html`: verdict and
oracle rule, owner/accessed-as manifest (credentials
redacted), the A→A / B→A ×2 / negative-control /
unauthenticated comparison matrix, response SHA-256s,
and the fix (scoped lookup in the data layer, 404 for
non-owned, two-user regression test). Point at
`evidence-pack.json`, `report.md`, `report.sarif` and
`replay.sh` (multi-leg since 2026-12-24: owner/admin
baseline opt-in, both runs, unauthenticated control;
credentials via environment placeholders such as
`B0LA_ACCESSED_AS_AUTH` — never stored). Since
2026-12-22 every pack also carries `manifest.json`: a
SHA-256 hash-chain over all pack files, written last by
the pack writer, so post-hoc edits are detectable with
`verify-pack` (CLI 195, add-on below). Unsigned, the
manifest is integrity against the sealed bytes, not
authenticity; since 2026-12-24 it can be Ed25519-signed
(detached signature, env-only private key), authentic
only under an out-of-band public key. Hashes only:
the raw marker and private values are not in the pack.
Point at the honesty labels while you are here: the
pack report's Pack integrity section (unsigned by
default, authenticity not verified by the report
itself), the `evidence-index` Signature column
(presence only — "not verified", never opened), and
`report.sarif`'s not-authenticated labelling. No
surface claims a signature it did not check.

## 4:30–5:00 — Client report close

```sh
b0la client-report \
  --title "Access-control audit — local lab demo" \
  --client "Local lab" --date 2026-12-16 \
  --owner alice --as bob \
  --matrix labs/verification/live-2026-12-16/juice-matrix.json \
  --format md --out /tmp/demo-client-report.md \
  labs/verification/live-2026-12-16/evidence/evidence-pack.json
```

Expected: `client report written (1 confirmed
finding(s), 2 matrix check(s))` (the output path is
not echoed). Point at the per-finding pack-integrity
label (manifest verified/absent/FAILED; signature
present-but-NOT-verified or no signature file; every
label ends "pack authenticity is not verified by this
report" — there is no "signature verified" state,
because no key reaches the report). Walk the
executive summary top-down
(reading guide: `docs/client-report.md`): only
CONFIRMED, contract-valid packs count as findings;
matrix rows are coverage, never added to the count.
Point at the decision layer — highest confirmed
severity, what it means in plain English (a proven
capability against test objects, *not* evidence real
user data was accessed), the fix-first list, and the
*Fix recommendations (priority order)* table with its
closure rule (retest twice under clean controls; a code
change or an ML score never closes a finding). The same
report renders as one standalone HTML file with
`--format html` — same numbers, same honesty lines,
including the ML section when one is supplied.
Add `--taxonomy` to the same command (wired
2026-12-23) to insert the finding-taxonomy section
after Fix recommendations in both formats — and say
the honest result on this recorded pack out loud:
`0 of 1 classified (1 unclassified)`, because the pack
does not record identifier location and the report
never guesses it (the standalone `taxonomy` command
with complete descriptors classifies 4 of its 5 sample
findings; add-on below). Classification labels a
confirmed finding; it never creates or re-grades one.
Optional 30-second add-on (2026-12-18): `gql-paths`
on the GraphQL sample (multi-path probe plan, aliased
read query, planning only) and `bench-manifest` on the
sample manifest (seal hash + arm scoring; preparation
only, Autorize not run). Add-on (2026-12-19, extended
2026-12-20 evening): `gql-live --mode partial` — the
direct resolver and its alias are fixed; forgotten
`node(id:)`, directive/batch/search reads,
`deleteDocument` and second-identifier `updateDocument`
still CONFIRMED in the controlled local GraphQL lab
(14 read paths + 2 mutations = 16 judged paths, each
reproduced twice; in `--mode partial` that is 7 read
CONFIRMED / 7 read NOT_CONFIRMED / both mutations
CONFIRMED). Pair with `delete-live --all`
(CLI 190): 18 controlled DELETE shapes — 4 CONFIRMED
(vulnerable/tombstone/410/async-completed), 4
NOT_CONFIRMED (defended/404/soft-200/lying-204), 10
INCONCLUSIVE (shared/public/flaky/async-pending/
access-loss/partial/resurrected/delayed/systematic
refusals), exit 0.
Optional: `gql-live --serve --mode partial` plus
`authz-matrix` with
`examples/authz-matrix-graphql-plan.json` shows the
same partial-fix shape through the matrix (node+alias
reportable, delete candidate).

Optional 30-second ML add-on (swap it for the GraphQL
add-on to stay in five minutes): the ranker orders
candidates only — every candidate is still tested and
only the oracle confirms. Quote the v5 numbers exactly
as labelled: **synthetic** AUC 0.97462, temperature-
scaling calibration ECE 0.00201 on the synthetic
evaluation, conformal abstention deferring ambiguous
candidates (never auto-clearing them). Say what they do
not mean: not a field result, not evidence about this
target, and a calibrated synthetic score is not a
probability on a live API — drift breaks calibration
and conformal coverage. `client-report` has no ML flag
yet (library summary only), so show the section in a
pre-generated report; do not demo a flag that does not
exist.

Close with the honesty line: read BOLA (crAPI),
write/delete BOLA and BFLA (Juice Shop) are proven
live; GraphQL read+delete are proven in the self-built
local lab only (not a third-party product), and the
real Autorize benchmark and licensing decision are
still open — see `docs/release-checklist.md`.

## Optional add-on (2026-12-22) — client deliverables, offline

Six new CLIs (191–196) turn a confirmed finding into
client-side artefacts (`docs/client-deliverables.md`);
the five below are demoed here, `profile-diff`
(CLI 196, normalisation triage) is walked through in
`docs/tutorial.md` §25.
All steps below are offline and were run as written
against the bundled samples; none sends traffic, and
none creates a finding — they label, package and gate
findings the oracle already confirmed.

```sh
# CLI 191 — operational family + fix per finding
b0la taxonomy examples/taxonomy-findings-sample.json
# CLI 194 — soft-200 error body is enforced, not a bypass
b0la soft200-judge examples/soft200-responses-sample.json
echo "exit: $?"
# CLI 192 — negative-authorization CI suite (temp dir)
rm -rf /tmp/demo-negtest
b0la negtest --out-dir /tmp/demo-negtest --workflow \
  examples/negtest-findings-sample.json
ls /tmp/demo-negtest
```

Expected: taxonomy prints 5 findings — direct-object,
action-level (DELETE), graphql-global-id and
vertical-function classified with a fix each, the
shared-by-design post honestly `unclassified` /
downgraded; exit 0. `soft200-judge` prints
`Soft-200 enforcement judge: enforced`,
`rule=soft200_error_body soft200=true`,
exit 0 (1 = bypassed, 3 = inconclusive) — a 200 with a
JSON error body is a refusal, never scored as a bypass
the way status/length comparison does. `negtest
--workflow` writes `bola_negative_test.go`,
`bola_negative.sh`, `bola_negative_manifest.json` and
the GitHub Actions workflow `bola-negative.yml`
(2 cases, all four files mode 0600; existing files
are refused without `--force`); tokens are read from
the environment by the generated suite, never embedded.
The workflow file is placed at
`.github/workflows/bola-negative.yml` in the client
repository only after its listed secrets point at a
staging/lab target with dedicated test accounts.
Say the limit: generated tests prove the tested paths
stay enforced, not that untested endpoints are safe.

```sh
# CLI 193 — report quality gate (bundled sample)
b0la report-lint examples/reportlint-sample.json
echo "exit: $?"
b0la report-lint --sarif examples/reportlint-sample.json \
  > /tmp/demo-report-lint.sarif
echo "exit: $?"
```

Expected: `Report lint: PASS`,
`findings=1 errors=0 warnings=0 total=0`, exit 0
(1 = lint errors, 2 = usage/input); the `--sarif`
run also exits 0 and writes a SARIF 2.1.0 log with
empty `rules`/`results` for this passing report
(`--json` and `--sarif` together exit 2). Say what
it gates:
a CONFIRMED finding without canary proof, a second
clean run, an unauthenticated control, evidence refs or
a fix fails the gate, as do placeholder text and
secret-shaped strings (reported by redacted location,
never echoed) — the report cannot ship claiming more
than the proof supports.

```sh
# CLI 195 — evidence pack integrity (temp copy; the
# recorded 2026-12-16 pack predates manifest.json, so
# seal the copy first — packs built today already
# carry manifest.json and verify directly)
rm -rf /tmp/demo-pack-verify
cp -r labs/verification/live-2026-12-16/evidence \
  /tmp/demo-pack-verify
b0la verify-pack --write-manifest /tmp/demo-pack-verify
b0la verify-pack /tmp/demo-pack-verify
echo "exit: $?"
printf 'tampered\n' >> /tmp/demo-pack-verify/report.md
b0la verify-pack /tmp/demo-pack-verify
echo "exit: $?"
```

Expected: seal writes `manifest.json` covering 5 files
(mode 0600, chain SHA-256 printed), verify passes
exit 0, and after the one-line tamper verify **fails**
exit 1 (`FAILED: 2 problem(s)`) naming `report.md`
(hash and size mismatch). Pack opens refuse
symlink/FIFO swaps and sealing refuses stray or
incomplete packs (artefact allowlist).
Say the honest limit out loud: an unsigned manifest
proves the pack is byte-identical to what was sealed,
not authenticity against someone who rewrites the whole
directory and re-seals it with `--write-manifest
--force` — that is what the optional Ed25519 signature
(env-only private key, out-of-band public key) is for.

Optional add-on (2026-12-24, menu updated
2026-12-30) — `menu` launcher and
`shared_with`, offline: `printf '8\n' | b0la menu`
shows the single-shot launcher (CLI 198, options
[1]–[16] + [0] Exit; [8] About, exit 0; [9] routes to
`permplan` (CLI 199), the spec-driven role-pair
permutation planner — planning only, no traffic
sent, a plan row is not a finding; [10] routes to
`perm-coverage` (CLI 200) and [11] to `perm-diff`
(CLI 201), both offline accounting; extra args are
a usage error, EOF never hangs — scripts and CI call
subcommands directly). Then show, do not run against a
lab, a matrix plan check carrying
`"shared_with": ["bob"]`: when the list names the
accessed-as identity the row downgrades to
INCONCLUSIVE/`shared_baseline` and **no traffic is
sent** for that check, because a sharee's legitimate
access is indistinguishable from BOLA/BFLA by response
alone; naming only other identities changes nothing,
an unknown label refuses the whole plan before
traffic, and `draft-plan` never invents the
declaration — only the operator adds it, by hand,
after review. Say the risk with it: a wrong
declaration suppresses a real check, so it is
operator attestation, stated loudly on the row.

Optional add-on (2026-12-23) — round-2 planning,
offline: `b0la round2-plan
examples/round2-plan-sample-export.json` (CLI 197)
prints a mutation plan over the sample export
(2 exchanges, 17 entries: 7 safe / 10 destructive,
exit 0). Say the boundary in its own footer:
planning only, no traffic sent; destructive entries
still require the operator write gate and write-oracle
judging, never status alone. A plan is coverage
intent, not a result.

## Honest limits (say these, do not skip)

- Third-party GraphQL proof is still open: the DVGA
  real run is pending operator approval; until it
  runs, GraphQL claims stay "controlled local lab
  (self-built)" only.
- The real Autorize benchmark is pending Burp (not
  available in this environment); the similarity
  baseline and `bench-manifest`/`autorize-import`
  preparation do not substitute for it.
- An unsigned evidence-pack `manifest.json` is
  integrity, not authenticity (above); signing is
  optional and only authentic under an out-of-band
  public key. Report/SARIF/index/matrix/negtest/bench
  honesty labels say the same on their face — a label
  is a fixed honest statement, not a computed
  verification.
- Bound second runs bind the request that was sent
  (REST exact body bytes, so a re-serialised body
  downgrades safely; headers are not bound, since
  identity headers differ by design). Fresh-object
  delete proofs bind marker/controls/cleanup instead
  of object identity. Binding never upgrades a
  defended pair.
- Taxonomy families and severity hints are triage
  aids, not CVSS scores; classification never creates
  or upgrades a finding.
- No client engagement or production deployment yet:
  every live proof above is against local labs
  (crAPI/Juice Shop) with owned test identities. The
  honest offer is a scoped pilot — two provisioned
  test accounts, canary/disposable objects only,
  explicit write opt-in, evidence pack + client report
  + retest — not a guarantee of finding every
  access-control flaw.

## Q&A — honest answers to the predictable questions

- **"Does it find all BOLA?"** No tool can claim that.
  It confirms what it can prove on the surface it
  exercised; unexercised endpoints/roles/object types
  are listed as not tested, and the report says so on
  its face ("still open" / coverage note in the
  executive summary).
- **"Does it replace Burp/Autorize?"** Not claimed.
  The Autorize head-to-head has not run (no Burp in
  this environment); the built similarity baseline is
  a reimplementation for preparation, not Autorize.
  The differentiator shown here is the proof standard
  (canary/private-value oracle + controls + second
  run), not a benchmark win.
- **"Is it safe against production?"** Only under the
  guardrails demoed: authorised scope allowlist, owned
  test identities, canary/disposable objects, writes
  behind explicit opt-in, credentials via environment
  placeholder, never embedded by design (packs/reports
  read before sending — URL/body secrets are not
  scrubbed for you). It has not run against a client
  production system yet — that is what a pilot proves.
- **"How accurate is the ML?"** The quoted numbers are
  synthetic-evaluation only and order test candidates;
  every candidate is still tested and only the oracle
  confirms. A synthetic score is not a probability on
  a live API.
- **"Could run two be a different object?"** That is
  what bound second runs refuse: REST, GraphQL and
  BFLA confirmations require run two to bind the same
  object/operation/function as run one, and a swapped
  second run downgrades to INCONCLUSIVE with the
  binding rule named. Shared-by-design access is
  handled the same way — declared `shared_with`
  downgrades with no traffic, never a finding.
- **"What do we get / what does closure mean?"** An
  evidence pack per confirmed finding (hash-only
  proof, comparison matrix, replay script with a
  credential placeholder), a client report whose
  executive summary states severity, plain-English
  impact, fix-first order and what is still open, and
  per-finding retest instructions. A finding closes
  only after retest passes twice under clean controls
  — a code change or an ML score never closes it.
