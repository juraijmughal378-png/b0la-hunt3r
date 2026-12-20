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
what is *not* proven: Juice DELETE was defended
(NOT_CONFIRMED), so live delete confirmation is still
outstanding — do not claim it.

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
environment placeholder — never stored). Hashes only:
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
matrix check(s))`. Show the executive summary: only
CONFIRMED, contract-valid packs count as findings;
matrix rows are coverage, never added to the count.
Optional 30-second add-on (2026-12-18): `gql-paths`
on the GraphQL sample (multi-path probe plan, aliased
read query, planning only) and `bench-manifest` on the
sample manifest (seal hash + arm scoring; preparation
only, Autorize not run). Add-on (2026-12-19, extended
2026-12-20): `gql-live --mode partial` — document,
viewer, nodes, fragment, literal and connection paths
fixed; `node(id:)`, aliased/batch node reads,
`deleteDocument` and second-identifier `updateDocument`
still CONFIRMED in the controlled local GraphQL lab
(9 read paths + 2 mutations, each reproduced twice).
Optional: `gql-live --serve --mode partial` plus
`authz-matrix` with
`examples/authz-matrix-graphql-plan.json` shows the
same partial-fix shape through the matrix (node+alias
reportable, delete candidate). Close with the
honesty line: read BOLA (crAPI), write BOLA and BFLA
(Juice Shop) are proven live; GraphQL read+delete are
proven in the self-built local lab only (not a
third-party product), and the real Autorize benchmark
and licensing decision are still open — see
`docs/release-checklist.md`.
