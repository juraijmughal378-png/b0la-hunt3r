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
agrees.

## Setup (before the clock)

```sh
cd ~/workspace/b0la-hunt3r
export PATH=$HOME/workspace/tools/go/bin:$PATH
(cd go && go build -o /tmp/b0la-hunt3r ./cmd/b0la-hunt3r)
alias b0la=/tmp/b0la-hunt3r
b0la validate-config labs/identities.juice.lab.yaml
b0la validate-config labs/identities.lab.yaml
```

Both print `Config OK` with alice/bob and header names
only — auth values are never printed. Labs must already
be running and alice/bob provisioned (see
`labs/README.md`; a VM restart wipes both lab
databases, `labs/reprovision.py` recovers).

## 0:00–1:00 — Plant a canary (Juice Shop address)

```sh
b0la plant-canary \
  --identities labs/identities.juice.lab.yaml \
  --owner alice --allow-writes \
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
on a second clean run, reflection/public/cache controls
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
clean runs with cleanup verified, exit 1. Bob's PUT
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
clean runs; unauthenticated 401; reflection control
clean). Say the history honestly: on 2026-12-16 this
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
`replay.sh` (credential via the `B0LA_ACCESSED_AS_AUTH`
environment placeholder — never stored). Since
2026-12-22 every pack also carries `manifest.json`: a
SHA-256 hash-chain over all pack files, written last by
the pack writer, so post-hoc edits are detectable with
`verify-pack` (CLI 195, add-on below). The manifest is
**unsigned** — integrity against the sealed bytes, not
authenticity. Hashes only:
the raw marker and private values are not in the pack.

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

Expected: `client report written to
/tmp/demo-client-report.md (1 confirmed finding(s), 2
matrix check(s))`. Walk the executive summary top-down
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
reproduced twice). Pair with `delete-live --all`
(CLI 190): 18 controlled DELETE shapes — vulnerable/
tombstone/async CONFIRMED, defended/lying-204
NOT_CONFIRMED, systematic refusals INCONCLUSIVE.
Optional: `gql-live --serve --mode partial` plus
`authz-matrix` with
`examples/authz-matrix-graphql-plan.json` shows the
same partial-fix shape through the matrix (node+alias
reportable, delete candidate). Close with the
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
exist. Close with the
honesty line: read BOLA (crAPI), write/delete BOLA
and BFLA (Juice Shop) are proven live; GraphQL
read+delete are
proven in the self-built local lab only (not a
third-party product), and the real Autorize benchmark
and licensing decision are still open — see
`docs/release-checklist.md`.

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
b0la negtest --out-dir /tmp/demo-negtest \
  examples/negtest-findings-sample.json
ls /tmp/demo-negtest
```

Expected: taxonomy prints 5 findings — direct-object,
action-level (DELETE), graphql-global-id and
vertical-function classified with a fix each, the
shared-by-design post honestly `unclassified` /
downgraded; exit 0. `soft200-judge` prints
`enforced`, `rule=soft200_error_body soft200=true`,
exit 0 (1 = bypassed, 3 = inconclusive) — a 200 with a
JSON error body is a refusal, never scored as a bypass
the way status/length comparison does. `negtest` writes
`bola_negative_test.go`, `bola_negative.sh` and
`bola_negative_manifest.json` (2 cases; existing files
are refused without `--force`); tokens are read from
the environment by the generated suite, never embedded.
Say the limit: generated tests prove the tested paths
stay enforced, not that untested endpoints are safe.

```sh
# CLI 193 — report quality gate (temp dir)
mkdir -p /tmp/demo-report-lint
cat > /tmp/demo-report-lint/report.json <<'EOF'
{
  "title": "Access control assessment",
  "client": "Local lab",
  "executive_summary": "One confirmed object-level authorisation flaw.",
  "summary": {"total_findings": 1, "confirmed_findings": 1, "by_severity": {"high": 1}},
  "findings": [{
    "id": "F-1",
    "title": "Cross-account order read",
    "class": "object_read",
    "verdict": "CONFIRMED",
    "severity": "high",
    "endpoint": "/api/orders/{id}",
    "owner_identity": "alice",
    "attacker_identity": "bob",
    "canary_proof": true,
    "second_clean_run": true,
    "unauthenticated_control": true,
    "evidence_refs": ["evidence/f-1.json"],
    "fix_recommendation": "Check object ownership server-side on every order read.",
    "taxonomy_family": "direct-object"
  }]
}
EOF
b0la report-lint /tmp/demo-report-lint/report.json
echo "exit: $?"
```

Expected: `Report lint: PASS`,
`findings=1 errors=0 warnings=0 total=0`, exit 0
(1 = lint errors, 2 = usage/input). Say what it gates:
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
exit 1 naming `report.md` (hash and size mismatch).
Say the honest limit out loud: the manifest is
unsigned — it proves the pack is byte-identical to
what was sealed, not authenticity against someone who
rewrites the whole directory and re-seals it with
`--write-manifest --force`.

## Honest limits (say these, do not skip)

- Third-party GraphQL proof is still open: the DVGA
  real run is pending operator approval; until it
  runs, GraphQL claims stay "controlled local lab
  (self-built)" only.
- The real Autorize benchmark is pending Burp (not
  available in this environment); the similarity
  baseline and `bench-manifest`/`autorize-import`
  preparation do not substitute for it.
- The evidence-pack `manifest.json` is unsigned:
  integrity, not authenticity (above).
- Taxonomy families and severity hints are triage
  aids, not CVSS scores; classification never creates
  or upgrades a finding.
