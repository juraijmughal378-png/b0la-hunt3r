# Week 4 (Oracle) — gap audit, 2026-12-22; updated 2026-12-27

Week 4 in `PLAN.md` (23–29 Dec) asks for three things:

1. Deterministic confirmation: canary/private-data match in
   cross-identity responses.
2. Second clean-run reproduction before any finding is accepted.
3. Evidence pack format: request/response pairs + replay script
   per finding.

The oracle was built ahead of schedule (live CONFIRMED read,
write, delete and BFLA proofs already exist). This audit checks
what is actually in the tree against those three lines — what
exists, with file references, and what is still missing. Paths
are relative to the repo root; Go code lives under `go/`.

## Update 2026-12-24 — remaining gaps closed (local-only)

- **GraphQL second-run binding** (`go/internal/oracle/
  graphql_bound.go`, `ConfirmTwiceGraphQL`): both runs
  must bind the same endpoint + operation + object IDs
  resolved from variables/literals/input objects/batch
  (hash-only; typed IDs never equated; credential-shaped
  values placeholdered, never hashed). Wired into every
  `gqllab` judged path (14 reads + delete + update).
- **BFLA second-run binding** (`function_bound.go`,
  `ConfirmTwiceFunction`): method + full function URL
  must match across the two low-privilege legs
  (cache-buster tolerated, templated marker folded to
  its placeholder). Wired into `internal/bfla`.
- **Multi-leg `replay.sh`** (gap 2): owner/admin baseline
  (opt-in env credential), both cross-identity/
  low-privilege runs and the unauthenticated control,
  each labelled with its recorded status. A
  state-changing finding still auto-replays exactly
  one leg. Exchange hashes still attest rather than
  prove offline — that half of gap 2 is inherent to
  redacted packs and stays open, stated plainly.
- **Pack authenticity** (gap 5): `internal/packsign`
  Ed25519 detached signature over the manifest chain
  hash; `verify-pack --keygen/--sign/--signature
  --pubkey` (private key env-only, signature outside
  the pack, sign only after the pack verifies).
  Authenticity holds only under an out-of-band public
  key; `signed_at` is the signer's clock, no timestamp
  authority. Tool version is now ldflags-stampable
  (`evidence.ToolVersion`, `main.version`); unstamped
  builds still say the pre-release 0.1.0.
- **Per-run timestamps**: optional
  `reproduction.run_timestamps` (exact count, run
  order, never after `generated_at`; v1 label rejected).

Still open, honestly: exchange-hash attestation (above),
shared-declaration/refusal heuristic limits, real DVGA,
real Autorize benchmark, first client. No live
third-party target was touched today; unit/lab proof
only.

### Later 2026-12-24 — bound-path reviews, integrity labelling

Adversarial review lanes over the morning's wiring, plus
the reporting surfaces catching up with signing. Still
local-only; nothing pushed.

- **REST bound review found two holes, fixed same day:**
  the REST binder bound object URL + proof only, so a POST
  read confirming on body object 1 then body object 2 (or
  GET vs POST on one URL) reproduced as one finding; and
  same-object write paths (`verify-write`, authz-matrix
  write) used plain unbound `ConfirmTwice`. `BoundRun` now
  also binds method + exact request-body hash
  (`request_binding_mismatch`/`_unbound`), and both write
  paths go through the bound combine. Delete-lab and
  markerless delete stay deliberately unbound by object
  (fresh object per run; marker hash, two-removal, control
  and cleanup gates bind instead).

- **gqllab per-path bound review**
  (`go/internal/gqllab/bound_review_20261224_test.go`):
  all 16 judged paths (14 reads + delete + update)
  exercised through real `RunProofs` in vulnerable /
  defended / partial modes — vulnerable CONFIRMED with
  "GraphQL object binding matched", defended
  NOT_CONFIRMED, partial fixed paths NOT_CONFIRMED and
  forgotten paths CONFIRMED, no binding-downgrade rule
  anywhere. Every path's real body is bindable, and a
  swapped-object second body (ID 1→2, alias/list/batch
  reorder, search term or connection `first` changed,
  endpoint port changed, …) downgrades every path to
  INCONCLUSIVE (`graphql_binding_mismatch`); unbindable
  second bodies downgrade as `graphql_binding_unbound`;
  equivalent spellings (literal ≡ variable, JSON key
  order, directive default supplied) still bind, and
  defended pairs never upgrade. One conservative
  mismatch pinned as expected: a fragment-spread body
  does not bind to the flat expanded selection
  (`document{id title body owner}`) — unreachable in
  `RunProofs`, which sends the identical body twice, and
  it can only downgrade, never false-confirm.
- **bfla bound review**
  (`go/internal/bfla/bound_review_20261224_test.go`):
  per-mode verdicts pinned through real `Run` (binding
  attestation in the reason exactly when reportable);
  swapped method/route/object/query/port second legs
  downgrade to INCONCLUSIVE
  (`function_binding_mismatch`), swapped proof to
  `proof_value_mismatch`. One hole reproduced and
  fixed: the verify read-back and restore legs had no
  tunnel/override refusal, so `VerifyURL …?_method=DELETE`
  ran traffic — `validate()` now refuses a verify-URL
  tunnel naming ≠ GET, a restore URL/body tunnel naming
  ≠ the restore method, and a restore override header,
  all before traffic; same-verb tunnels stay valid,
  mirroring the action leg.
- **Integrity labelling in client-report +
  evidence-index**: both surfaces now distinguish
  signed-file presence from unsigned without claiming
  verification. `evidence-index` rows gained
  `generated_at`, reproduction runs, `run_timestamps`
  count and a Signature column whose cell is exactly
  "signature file present (not verified — verify-pack
  --signature with out-of-band key)" or "no signature
  file present" (Lstat-only, regular file inside or
  beside the pack dir, never opened; presence does not
  affect Valid). `client-report` labels each pack's
  manifest (verified hash-chain / FAILED / absent) and
  signature (present but NOT verified / no signature
  file); there is deliberately no "signature verified"
  state — no key reaches the report — and every label
  ends "pack authenticity is not verified by this
  report". `generated_at` / `run_timestamps` render as
  the generating tool's attestation inside the pack,
  not independently verified.
- **`menu` is CLI 198**: the interactive launcher
  ([1]–[8] + [0] Exit, added 2026-12-23 evening) was
  registered in usage, `docs/cli-catalogue.md` and the
  architecture command groups today, with tests
  (banner/options, invalid choice exit 1, EOF never
  hangs, extra args a usage error exit 2; [4] Report
  now routes to `client-report`, there being no bare
  `report` command).
- **Shared-object handling closed on three paths**:
  authz-matrix plans gained an optional per-check
  `shared_with` declaration — naming the accessed-as
  identity downgrades the row to INCONCLUSIVE /
  `shared_baseline` with **no traffic sent** (sharee
  access is indistinguishable from BOLA/BFLA by
  response), unknown labels refuse the plan pre-traffic,
  and naming only other identities changes nothing.
  `verify-action` was the inconsistent path (a proof
  object declared `shared_with:["bob"]` or
  `visibility:"public"` still CONFIRMED); response proof
  now downgrades to `shared_baseline` /
  `function_public_access`, state proof untouched.
  `draft-plan` never invents `shared_with` from recorded
  metadata — only the operator may add it by hand, since
  inferring it would silently suppress drafted checks.
- **`replay.sh` execution hardening**: legs run with
  `--noproxy '*'` (a reviewer-environment proxy no longer
  receives the Authorization header) and `--max-time 30`;
  auth env values containing CR/LF are refused with exit
  2 before any leg (header injection via secret files);
  transport failures are tallied and the script exits 1
  if any auto-run leg failed (HTTP error statuses remain
  data); NUL-bearing recorded legs are comment-only
  rather than silently altered; body-less HEAD legs use
  `--head` instead of hanging.
- **Rule-interpreting surfaces demote relabelled rows**:
  a hand-edited `CONFIRMED + reportable` beside a known
  non-confirming rule (`graphql_binding_mismatch`,
  `shared_baseline`, …) no longer renders or counts as a
  finding in proofcontract pack validation, packnegtest
  conversion or matrix-report. The confirming /
  non-confirming rule sets are now one shared set in
  proofcontract (the duplicated copies had already
  drifted: `systematic_refusal` was missing from
  packnegtest); unknown free-text rules still bind
  nothing, by design.
- **Honesty labels on the remaining outputs**: SARIF
  (evidence-pack, signals and analyze) carries
  machine-readable not-authenticated labelling
  (`packAuthenticity` / `isFinding:false` /
  `authenticatedFinding:false`, forced at marshal so a
  hand-built log cannot claim otherwise); generated
  negtest artefacts state source-pack authenticity is
  not verified, shared/public exclusions and re-seed
  cleanup ownership; bench-manifest / autorize-import
  state the seal is a recomputable hash, not a
  signature, with ground-truth provenance and
  labels-only scoring (`autorize_run_by_this_tool:false`
  forced in score JSON).
- **Staticcheck dead-code sweep**: 80 unused
  declarations removed across 53 files / 47 packages
  (~868 lines, mostly copy-pasted guard helpers), no
  behaviour change, all 47 packages green; remaining
  findings are style or intentional test fixtures.

Still open, honestly: exchange hashes still attest
rather than prove offline; the shared-declaration /
systematic-refusal recognisers remain spelling
heuristics with the limits in section 1; real DVGA,
a real Autorize benchmark and a first client remain
open. And the binding reviews carry their own limit:
in the labs, binding attests the constructed legs —
`gqllab` sends the same body string for both runs and
`bfla` binds its constructed leg URLs (templated
marker folded, fresh cache-buster tolerated) — so a
swapped pair cannot occur inside `RunProofs`/`Run`;
the downgrade behaviour is proven by re-pairing real
decisions with swapped bodies/legs, not by a swapped
live run. Verify/restore URLs are refused for tunnels
but are not themselves bound into the confirmation,
and non-override identity headers / body semantics
remain unbound.

## Update 2026-12-23 — fixes

Morning build (closing audit items below):

- **Proof-contract schema v2** (`go/internal/proofcontract`):
  optional `generated_at` (UTC RFC 3339), `proof
  {kind, field, value_sha256}` and `write` (method, owner
  pre/post canonical state hashes + statuses,
  `cleanup_verified` serialised even when false,
  `cleanup_detail`) sections. A pack carrying v2 fields must
  declare `schema_version: 2`; v2 fields under a v1 label are
  rejected, and legacy v1 packs still parse and validate.
- **Private-value-only proof now binds a pack**
  (`go/internal/evidence`): the proof value is bound by
  SHA-256 (equal to the legacy canary slot, so v1 consumers
  read the same binding) and labelled honestly via the v2
  `proof` section. The raw value appears in no artefact.
- **Real reproduction count + `generated_at`**: `Build`
  records the actual confirmed run count (understating the
  decision's count is refused) and stamps generation time
  from an injectable clock, instead of hardcoding
  `Reproduction{Runs: 2}` with no timestamp.
- **Object-URL binding for the second clean run**
  (`go/internal/oracle/bound.go`, `ConfirmTwiceBound` +
  `BindObjectURL`): on top of `ConfirmTwice`, both read runs
  must bind the same object identity (conservatively
  normalised URL, hash only in outputs) and, for
  private-value proof, the same proof-value hash — field-name
  alone no longer reproduces a finding. Ambiguity resolves
  to INCONCLUSIVE, never CONFIRMED. Wired into the read
  paths via `go/cmd/b0la-hunt3r/bound_confirm.go` (replay
  and matrix read checks). Write/delete paths deliberately
  keep plain `ConfirmTwice`: their proof binds through
  owner-side pre/post state hashes and cleanup, and a
  re-planted object may legitimately carry a new ID.
- The stale `proofcontract` package comment (Week 3/4 engine
  described as not built) was refreshed.

Evening adversarial lanes (false-CONFIRMED / false-enforced
and pack-integrity hardening, each hole reproduced before
the fix per the test-file headers):

- **Shared-by-design declarations** (`go/internal/oracle/
  shared.go`): an object declaring itself shared with the
  accessed-as identity or public (`shared_with`,
  `visibility`, `collaborators`, `allowed_users`,
  `can_view`/`can_edit`, `public_read`, numeric IDs,
  comma lists, GraphQL edges/node wrappers) downgrades
  read/write/markerless proof instead of confirming
  legitimate access as BOLA. Bounds are honoured: a
  viewer/read-only share legitimises a read, not a delete;
  none/revoked/pending/deny entries grant nothing and veto
  a plain share; denied/blocked lists veto both. Only
  declarations on an ancestor of the proof needle count.
  `go/internal/stateverify` now refuses to send the write
  at all against a shared/public canary object, markerless
  path included.
- **Systematic-refusal shapes**: a soft-200 session/token
  refusal (`{"success":false,...}`, `{"message":"Please
  log in"}`, login page, meta-wrapped expiry, …) with no
  marker is INCONCLUSIVE (`systematic_refusal`), not
  NOT_CONFIRMED — two such runs no longer "confirm
  enforcement" of an endpoint that never judged
  authorization. Read-side 401 and unchanged-beside-413
  are systematic too, matching the write path. On the
  write path, refusal spellings (`message`/`detail`/plain
  text/XML/array/payload-wrapped) beside a changed state
  are unattributed INCONCLUSIVE, and a post-state
  soft-error shell carrying the marker no longer confirms
  alteration on hash change alone.
- **Stateverify cleanup honesty** (lane K): pre-state
  shapes that merely echo the marker, volatile-only
  stability moves, version-only settle flaps, and
  single/flapping/partial (206) cleanup reads no longer
  support a write or a verified-cleanup claim;
  markerless cross-host and multi-ID tokens are refused.
- **Pack sealing/verification hardening** (lanes D/H +
  hardlink review): `verify-pack --write-manifest` now
  seals through `evidence.SealManifest` — anchored
  directory descriptor, artefact allowlist (stray files
  refuse instead of being sealed then verified), 0600,
  exclusive create without `--force`, symlinked pack
  directory refused for writing. Hardlinked artefacts and
  a hardlinked `manifest.json` are refused at seal and
  verify time (an outside inode no longer verifies as the
  sealed file), and a `link/..` pack path no longer seals
  the lexical working directory. `packverify` caps
  directory listing and `VerifyFiles` file/problem counts,
  refuses Windows reserved device names, never echoes a
  planted non-hash `chain_sha256` or secret/marker-shaped
  entry names into results/errors, and reads through one
  resolved directory so a mid-verify swap cannot redirect
  reads. SARIF export no longer echoes a hand-mutated
  pack's verdict into its error.
- Minor: oracle `valueMatcher` caches email-shape verdicts
  (perf sweep); boundary semantics pinned by test.

Verification note: this update was written from the code
and test files in the tree. No Go toolchain was available
in the lane that wrote it, so no suite-pass claim is made
here — the parent session verifies before any push.

## 1. Deterministic confirmation — EXISTS, ahead of plan

- `go/internal/oracle/oracle.go` — `Judge` is the read judge.
  CONFIRMED only on a canary marker registered to the owner
  appearing in the other identity's response, or an owner-only
  private value (seen in owner traffic, never in the accessed-as
  baseline). Status/body similarity never confirms; the
  Autorize "Bypassed!" shape (similar 2xx, no proof) is
  INCONCLUSIVE (`unproven_2xx`). Shared-object, reflected-input
  and public-access downgrades are separate rules, and a
  downgraded proof does not mask a second clean proof in the
  same body. Same-identity self-replay is refused up front.
- `go/internal/oracle/private.go` — `ExtractPrivateValues`
  mines distinctive owner-only values (minimum length 8) for
  the private-value rule.
- `go/internal/oracle/write.go` — `JudgeWrite`: write/delete
  proof is the owner's own pre/post view (canonical hash,
  volatile fields stripped), never a bare 200/204. Ambiguous
  post-states (401/408/429/3xx/empty shell/GraphQL errors),
  unattributed changes and already-deleted baselines are
  INCONCLUSIVE. See `docs/write-verification.md`.
- `go/internal/oracle/markerless_delete.go` —
  `JudgeMarkerlessDelete` for owned objects with no plantable
  marker (composite object token + surviving control token).
- `go/internal/oracle/shared.go` — shared-by-design
  declaration downgrade (2026-12-23, above).
- Finding classes stay separate (`object_read`,
  `field_stripped_read`, `object_write`, `object_delete`,
  `state_transition`, `cache_leak`, `function_level`), each
  decision carrying the deterministic `rule` that decided it.

Gap: none against the PLAN line. This is the strongest part of
the tree and the live proofs back it. Residual honesty: the
shared-declaration and systematic-refusal recognisers are
spelling heuristics over response bodies. A sharing spelling
or refusal shape they do not recognise can still produce a
false CONFIRMED or a false "enforced" respectively; the
controls (baseline, unauthenticated, reflection) remain the
primary defence, these recognisers are the second line.

## 2. Second clean-run reproduction — EXISTS, wired

- `go/internal/oracle/oracle.go` — `ConfirmTwice`: reportable
  only when both runs CONFIRM **the same finding** — same
  owner, accessed-as, class, rule and marker hash (or bound
  private-value field). One confirmation is a candidate; any
  disagreement is INCONCLUSIVE. `CombineMarkerless` mirrors it
  for markerless delete.
- `go/internal/oracle/bound.go` — `ConfirmTwiceBound`
  (2026-12-23) adds same-object URL binding and
  same-proof-value binding for the read paths (replay,
  matrix read). See the update section.
- Wired into the real paths, not just tests:
  `go/cmd/b0la-hunt3r/replay_cmd.go`, `matrix_cmd.go`,
  `write_cmd.go`, `go/internal/bfla`, `go/internal/gqllab`,
  `go/internal/stateverify` (delete lab).
- The bar is enforced twice more downstream:
  `go/internal/evidence` `Build` refuses a pack when
  `Reproductions < 2`, and `go/internal/proofcontract`
  `Validate` rejects a confirmed pack with
  `reproduction.runs < 2` or `second_run_confirmed` false.

Gaps (minor, updated 2026-12-23):

- ~~`evidence.Build` hardcodes `Reproduction{Runs: 2}` and
  there is no generated-at timestamp.~~ FIXED 2026-12-23
  (actual count, understating refused; `generated_at` UTC
  RFC 3339, injectable clock). Residual: the count and
  timestamp are still attestations by the generating tool —
  no per-run timestamps are recorded, and `generated_at`
  is only as honest as the local clock (packs are unsigned,
  gap 5 below).
- ~~`ConfirmTwice` binds identity/class/rule/marker but not
  the object URL.~~ FIXED for read paths 2026-12-23
  (`ConfirmTwiceBound`). Residual: write/delete, BFLA,
  `gqllab` and `dvgaprobe` still combine with plain
  `ConfirmTwice` (write/delete by design, above; BFLA and
  the GraphQL paths have no equivalent binding yet — for
  GraphQL the object ID usually rides in the request body,
  not the URL, so URL binding alone would not distinguish
  objects there).

## 3. Evidence pack + replay script — EXISTS, gaps closing

What exists:

- `go/internal/evidence/evidence.go` — `Build` emits a
  proofcontract pack (validated before return; a pack that
  fails the contract is an error, never shipped), Markdown,
  standalone HTML, SARIF (`evidence_sarif.go`) and `replay.sh`.
  It refuses anything that is not a reportable CONFIRMED
  decision. Raw markers/auth never appear: markers are SHA-256
  hashes, the replay script reads the accessed-as credential
  from `B0LA_ACCESSED_AS_AUTH` at run time, shell-quotes every
  recorded value, and warns before replaying a state-changing
  write. The writer is `go/cmd/b0la-hunt3r/replay_cmd.go`
  (`evidence-pack.json`, `report.md`, `report.html`,
  `report.sarif`, `replay.sh`, sealed by `manifest.json`).
- `go/internal/proofcontract/proofcontract.go` — strict
  offline contract (schema v2 since 2026-12-23, v1 still
  accepted): identity binding, marker/proof hash only,
  owner-baseline/accessed/reproduction exchanges with
  request/response SHA-256, oracle verdict + rule,
  reproduction bar, scope/methods/redaction attestations,
  remediation always. Unknown fields, duplicate keys and
  case-variant keys are parse errors.
- `go/internal/evidenceindex` — indexes/validates a directory
  of packs (`evidence-index` CLI), with aggressive redaction
  of anything it renders.
- `go/internal/packverify` — manifest integrity (below),
  hardened 2026-12-23 (anchored reads, hardlink refusal,
  bounded listing/problems, no secret echo).

Gaps found by this audit, biggest first (status updated):

1. **No integrity binding between pack files — FIXED.**
   `packverify` manifest (below) plus the pack writer
   emitting `manifest.json` last and `verify-pack`
   (CLI 195) verifying a pack directory, exiting non-zero
   on any problem (see `docs/client-deliverables.md`).
   2026-12-23 sealing/verify hardening above.
2. **Exchange hashes are unverifiable offline.** The pack
   carries SHA-256 of the redacted request/response, but the
   bodies themselves are (deliberately) not in the pack, so a
   reviewer cannot recompute them; they attest, they do not
   prove. The only independent check is `replay.sh` —
   multi-leg since 2026-12-24 (owner/admin baseline, both
   cross-identity runs, unauthenticated control;
   state-changing findings still auto-replay one leg).
   The exchange-hash attestation half stays open.
3. ~~**Private-value-only proof cannot become a pack.**~~
   FIXED 2026-12-23 (schema v2 `proof` section, hash-bound;
   raw value never in any artefact). Residual: a
   low-entropy private value (e.g. an email address) is
   dictionary-guessable from its SHA-256 by anyone holding
   the pack — the hash hides the value from casual reading,
   not from a targeted guess. Canary markers (128-bit) do
   not have this problem.
4. ~~**Write/delete proof is not in the machine-readable
   pack.**~~ FIXED 2026-12-23 (schema v2 `write` section;
   cleanup verified/unverified is explicit in JSON).
   Residual: the contract exchanges are still read-shaped
   (baseline/accessed/reproduction) even for a delete; the
   write section supplements them, it does not replace
   them with write-shaped legs.
5. **Authenticity — PARTLY CLOSED 2026-12-24/25.**
   (At audit time nothing was signed; that sentence is
   superseded.) The chain hash can now be Ed25519-signed
   (`verify-pack --sign`, detached, env-only private
   key) and verified against an out-of-band public key;
   degenerate keys — small-order, off-subgroup and, since
   2026-12-25, small-scalar (`A = [a]B`, forgeable by
   anyone who tries small `a`) — are refused. Limits
   stay: unsigned packs are integrity, not authenticity;
   a key inside the pack proves nothing; `signed_at` is
   the signer's clock claim, not a timestamp authority;
   the tool version in packs is still the constant
   `0.1.0` (`evidence.ToolVersion`).
6. ~~Stale `proofcontract` package comment.~~ FIXED
   2026-12-23.

Further honest limits, 2026-12-23:

- Legacy v1 packs still validate. That is deliberate
  back-compat, but it means a v1 pack carries none of the
  v2 bindings (no proof kind, no write record, no
  `generated_at`) and a consumer must check
  `schema_version` before assuming them.
- Hardlink refusal is a trade-off: a pack copied with
  hardlinks (`cp -al`, some backup tools) will refuse to
  seal/verify until copied as real files. That is the safe
  direction, but it will surprise an operator once.
- None of today's fixes was exercised against a live
  third-party target; they are unit/lab-proven only. The
  live-proof set is unchanged (crAPI read, Juice Shop
  write/BFLA/delete). Real DVGA, a real Autorize run and a
  first client remain open, as elsewhere.

## Built in this wave: `go/internal/packverify`

Gap 1 was the single biggest missing piece that fits in one
small package, so it is now built (new files only; nothing
existing was modified):

- `BuildManifest` / `BuildFromDir` — `manifest.json` listing
  every pack file (flat names only) with size + SHA-256 in
  canonical sorted order, plus a chain hash folded over the
  entries in order (`sha256-chain-v1`), so editing, adding,
  removing, renaming or reordering any covered file breaks
  verification.
- `VerifyFiles` — pure core: exact set equality, per-file
  size/hash, canonical order, duplicate entries, chain hash.
- `VerifyDir` — CLI-ready end-to-end check: manifest must
  exist and cover exactly the files present, the Week 4
  artefacts (`evidence-pack.json`, `replay.sh`, `report.md`)
  must be covered, symlinks/subdirectories/oversized files
  are refused, and `evidence-pack.json` must still pass
  `proofcontract.Parse` + `Validate`. A pack with no manifest
  fails plainly as unverified — old packs are never silently
  reported as verified.
- Tests cover round-trip determinism, tampered replay script,
  same-size edit, missing/extra file, edited/reordered/
  duplicated manifest entries, bad names, strict manifest
  parsing, contract-invalid-but-intact packs, symlinks and
  missing artefacts. 2026-12-23 added hardlink, anchored-
  directory, cap/bound, reserved-name and no-echo cases.

**Honest limit (at audit time):** this wave was new-files-only,
so the pack writer did not emit `manifest.json` yet and there
was no `verify-pack` CLI command yet. **Update, same day
(2026-12-22): that wiring has landed** — the pack writer emits
`manifest.json` last and `verify-pack` (CLI 195) verifies a
pack directory, exiting non-zero on any problem (see
`docs/client-deliverables.md`). The manifest is also unsigned
(gap 5): it catches corruption and edits that do not rebuild
the manifest, not an adversary who rewrites the whole
directory. Publishing the chain hash out of band (report,
commit, client email) closes most of that without key
management.

## Suggested Week 4 order

1. ~~Wire `packverify` into the pack writer + a `verify-pack`
   CLI (gap 1, finishing the job).~~ DONE 2026-12-22
   (writer emits `manifest.json`; `verify-pack` is CLI 195).
2. ~~Let private-value proof bind a pack (gap 3) — hash the
   proof value like BFLA already does.~~ DONE 2026-12-23
   (schema v2 `proof {kind, field, value_sha256}`, hash
   bound to the legacy canary slot; raw value never in
   any artefact).
3. ~~Add write/cleanup fields to the proof contract (gap 4),
   schema-versioned.~~ DONE 2026-12-23 (schema v2 `write`
   section; v1 packs still parse/validate, v2 fields
   under a v1 label rejected).
4. ~~Record real reproduction count + generated-at (section 2).~~
   DONE 2026-12-23 (actual count, understating refused;
   `generated_at` UTC RFC 3339, injectable clock).
5. ~~Refresh the stale `proofcontract` package comment (gap 6).~~
   DONE 2026-12-23.
6. ~~`ConfirmTwice` object-URL binding (section 2).~~ DONE
   for read paths 2026-12-23 (`ConfirmTwiceBound`, wired in
   replay + matrix read); BFLA/GraphQL binding still open.

Remaining from this audit after 2026-12-24: exchange
hashes still attest rather than prove offline (gap 2,
inherent to redaction), and the heuristic limits of the
shared-declaration / systematic-refusal recognisers.
`replay.sh` multi-leg, pack signing, BFLA/GraphQL
second-run binding and per-run timestamps landed
2026-12-24 (update section at top).

## Update 2026-12-27 — coverage diff / regression gate

Research steering: OWASP WSTG/API1 BOLA testing spans
methods, GraphQL paths and bulk access, and current
tool comparisons note no verified BOLA detection-rate
benchmark exists — so recorded tested surface must be
accountable over time, not just in one snapshot.
`perm-coverage` (CLI 200) accounts one snapshot; today
adds the comparison:

- **`perm-diff` (CLI 201, `internal/permdiff`, menu
  [11])**: baseline-vs-current diff of two perm-coverage
  reports. Both snapshots strictly parsed and
  arithmetic-validated (`ParseReport`/`ValidateReport`)
  before diffing; tuple identity with plan-drift
  incomparability; transitions never netted;
  confirmed->untested and confirmed weakening are
  regressions, never fixes; removed rows and drift trip
  the regression gate; unknown-reason and untestable
  movement stated, not netted. Gates:
  `--fail-on-regression`, `--fail-on-new-untested`,
  `--fail-on-new-confirmed`, `--min-coverage`,
  `--max-change-percent` volatility ceiling;
  `--emit-worklist` skeleton for added-untested +
  coverage-lost rows; `client-report --coverage-diff`
  section (MD+HTML) from validated diff JSON.
- **Adversarial review lane** found and closed gate
  bypasses before close: drift hiding a new confirmed,
  matched-row coverage loss passing new-untested,
  confirmed weakening passing every gate, unknown/
  untestable identity swaps netting to zero, conflicting
  CONFIRMED legs, verdict-set changes, sort
  nondeterminism under scrub ties, gate-line log
  spoofing, token-as-key echo, unbounded input read.
- **Further adversarial waves same day**: oracle
  private-value substring proof, refusal beside a failed
  owner baseline, snowflake-ID canonical-hash collapse,
  org-visibility downgrade, markerless-delete key
  reorder; stateverify equal-path GraphQL/collection
  binding and credential carriers in query/body; bfla
  substring proof and 206/soft-error verify read-backs;
  evidence stray-file allowlist at verify time, empty
  report/replay refusal, credential shapes in proof
  free text; permplan/planlint mutating GET actions;
  client-report gate/percent cross-checks. A
  pre-existing importmapguard zero-verdict test failure
  was found by the full suite and fixed. Later waves:
  replay/crawl destructive-GET and credential-carrier
  gates, mutation post-swap reclassification, recorder
  identity-auth override refusal, ownership refused-
  touch claim gate, tenantid outcome-gated verdict,
  accessmatrix canary-echo control, signals panic
  isolation, full-label identity keys in enumeration/
  graphql, and verb-list parity across permplan/
  gqlpaths.
- Honesty unchanged: both records operator-supplied,
  authenticity not verified, plan coverage is not app
  coverage, removed != fixed, no regression != safe.
  Still open, unchanged: real DVGA, real Autorize
  benchmark, first client. No live third-party target
  was touched today; unit/lab proof only.

## Update 2026-12-26 — coverage accounting + adversarial lanes

Research steering: replay-only tools (Autorize family)
test only traffic the operator generated; the untested
remainder is invisible, so "authorization was tested"
is unverifiable (Praetorian Hadrian write-up, OWASP
WSTG BOLA). `permplan` (CLI 199, 25 Dec) enumerates
the permutation surface; today closes the loop:

- **`perm-coverage` (CLI 200, `internal/permcoverage`)**:
  diffs a permplan plan against the executed-results
  record — planned/executed/untested with breakdowns by
  class/relation/tier, untested rows in priority order,
  unknown executions with reasons, conflicting verdicts
  never resolved to the scarier one, demotion of
  CONFIRMED+reportable beside a known non-confirming
  rule, expected-access rows (higher privilege) never
  counted as findings, class-mismatched records unknown,
  hand-edited plans (summary/row disagreement, duplicate
  IDs/tuples, self-pairs) refused. Concrete paths match
  plan templates segment-wise; ambiguous templates are
  unknown, never guessed. `--require-complete` is the
  CI gate (exit 1). Honesty on the face: executed
  record is operator-supplied, authenticity not
  verified; plan coverage is not app coverage.
- **Matrix bridge**: authz-matrix `--json-out` rows now
  carry `owner`/`accessed_as`/`path` (path only, no
  host/query) so a real matrix run feeds perm-coverage
  directly. Menu [10] routes to perm-coverage.
- **Client report coverage section**:
  `client-report --coverage <perm-coverage.json>`
  renders tested-vs-untested (MD+HTML) with the same
  honesty labels; invalid coverage arithmetic is
  refused at Build and omitted-with-note in a
  hand-built report.
- **Fuzz-found hang fixed**: the first duplicate-key
  scanner looped forever on malformed JSON; replaced
  with the iterative case-folding scanner permplan
  uses (case-variant duplicate keys also refused).
  Fuzz: FuzzParseExecuted 238k execs/30s PASS,
  FuzzParsePlan 43k/30s PASS.
- **Adversarial lanes** (each hole reproduced as a
  failing test before the fix): oracle (systematic-
  refusal spellings/statuses, write/markerless shells,
  shared/public spellings, reflected-input encodings,
  bodyless-status marker), packverify/evidenceindex
  (spoofing filenames, reserved names, secret/marker
  confusables, disguised verdicts, case-variant
  manifest, bounded listings; packsign pinned clean),
  differ/soft200 (~115 held-out pairs; false-equals in
  account-state counters and security timestamps
  fixed), clientreport/reportlint (single-run and
  same-identity findings demoted, downgrade classes,
  manifest-invalid packs, cleanup flags, prose-count
  mismatch, authenticity overclaim gate).

Still open, unchanged: real DVGA, real Autorize
benchmark, first client. No live third-party target
was touched today; unit/lab proof only.

## Update 2026-12-25 — binding and integrity hardening

- **`evidence-index` Integrity column**: sealed
  manifest-verified, legacy manifest-less and failed
  packs no longer render identically; the column states
  hash-chain integrity only, never authenticity.
  Disguised verdict/rule contradictions (zero-width /
  fullwidth / combining-mark spellings) and
  secret-shaped assignments no longer index as Valid.
- **`packsign` small-scalar refusal**: see gap 5 above.
- **BFLA request-body binding + verify pairs**: both low
  legs attest the hash of the placeholder-folded body
  they sent (hash only, never the raw body), so
  `POST /admin/delete {"id":1}` vs `{"id":2}` downgrades
  instead of confirming as one finding; state proof
  reads back in pre/post/cleanup verify pairs (two admin
  fetches each), mirroring stateverify's stability pairs.
- **`stateverify` method-tunnel gate**: identity
  method-override headers and recorded write/restore
  tunnels naming a different verb than recorded are
  refused before traffic (a tunnel naming the recorded
  verb stays allowed) — the effective verb must be the
  verb the verdict binds.
- **GraphQL `gid://service/Type/local` global IDs**
  recognised strictly (service and type are part of the
  identity; never equated with base64 `Type:local`, the
  raw local ID, another service or another type;
  signed `sgid://` never recognised) across mutation,
  oracle binding and path inventory.
- **`permplan` is CLI 199**: spec-driven role-pair
  permutation planner, planning only — no traffic, a
  plan row is not a finding.
- Still open, unchanged: real DVGA, real Autorize
  benchmark, first client. None of the above was
  exercised against a live third-party target.

- **`perm-trend` (CLI 202, `internal/permtrend`, menu
  [12], 2026-12-28)**: 3-52 snapshots in given order;
  confirmed/coverage flapping rows, coverage sawtooth,
  never-netted step totals, state-changing confirmed
  counts (arXiv:2605.25865 action-level 41.7%), CI gates,
  strict ParseTrend recount, client-report
  `--coverage-trend` MD+HTML. Offline accounting only;
  order/authenticity not verified, absent is not fixed.

- **`telemetry-bola` (CLI 203, `internal/telemetrybola`,
  menu [13], 2026-12-29)**: passive join of access +
  authentication + ownership records into reader/object/
  owner/status tuples; successful cross-principal access
  to a private object is a violation label, shared/public/
  admin guards, unknown rows inconclusive, state-changing
  violations counted separately, numeric-id sequentiality
  flags enumeration, CI gates, strict ParseReport recount,
  client-report `--telemetry` MD+HTML. Offline only;
  records operator-supplied, authenticity not verified, a
  label is not an evidence pack, absence is not proof of
  authorisation. Week 4 (Oracle) closes with this;
  Week 5 (false-positive killers) starts 2026-12-30.
