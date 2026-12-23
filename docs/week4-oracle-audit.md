# Week 4 (Oracle) — gap audit, 2026-12-22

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
- Finding classes stay separate (`object_read`,
  `field_stripped_read`, `object_write`, `object_delete`,
  `state_transition`, `cache_leak`, `function_level`), each
  decision carrying the deterministic `rule` that decided it.

Gap: none against the PLAN line. This is the strongest part of
the tree and the live proofs back it.

## 2. Second clean-run reproduction — EXISTS, wired

- `go/internal/oracle/oracle.go` — `ConfirmTwice`: reportable
  only when both runs CONFIRM **the same finding** — same
  owner, accessed-as, class, rule and marker hash (or bound
  private-value field). One confirmation is a candidate; any
  disagreement is INCONCLUSIVE. `CombineMarkerless` mirrors it
  for markerless delete.
- Wired into the real paths, not just tests:
  `go/cmd/b0la-hunt3r/replay_cmd.go`, `matrix_cmd.go`,
  `write_cmd.go`, `go/internal/bfla`, `go/internal/gqllab`,
  `go/internal/stateverify` (delete lab).
- The bar is enforced twice more downstream:
  `go/internal/evidence` `Build` refuses a pack when
  `Reproductions < 2`, and `go/internal/proofcontract`
  `Validate` rejects a confirmed pack with
  `reproduction.runs < 2` or `second_run_confirmed` false.

Gaps (minor):

- `evidence.Build` hardcodes `Reproduction{Runs: 2}` in the
  pack. A finding reproduced three or more times, and when the
  runs happened, is not recorded — the pack attests the
  minimum, not the actual run history. There is no
  generated-at timestamp anywhere in the pack either.
- `ConfirmTwice` binds identity/class/rule/marker but not the
  object URL. The unique canary marker makes this mostly moot
  for marker proofs; for private-value proofs the binding is
  only the field name, which is weaker.

## 3. Evidence pack + replay script — EXISTS, with real gaps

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
  `report.sarif`, `replay.sh`).
- `go/internal/proofcontract/proofcontract.go` — strict
  offline contract: identity binding, marker hash only,
  owner-baseline/accessed/reproduction exchanges with
  request/response SHA-256, oracle verdict + rule,
  reproduction bar, scope/methods/redaction attestations,
  remediation always. Unknown fields, duplicate keys and
  case-variant keys are parse errors.
- `go/internal/evidenceindex` — indexes/validates a directory
  of packs (`evidence-index` CLI), with aggressive redaction
  of anything it renders.

Gaps found by this audit, biggest first:

1. **No integrity binding between pack files (FIXED in part,
   see below).** proofcontract validated
   `evidence-pack.json` alone; nothing bound `report.md`,
   `report.html`, `report.sarif` and `replay.sh` to it or to
   each other. Any of them could be edited, swapped or
   truncated after generation — `replay.sh` could be pointed
   at a different request entirely — and every existing check
   still passed.
2. **Exchange hashes are unverifiable offline.** The pack
   carries SHA-256 of the redacted request/response, but the
   bodies themselves are (deliberately) not in the pack, so a
   reviewer cannot recompute them; they attest, they do not
   prove. The only independent check is `replay.sh`, and it
   replays only the accessed leg — not the owner baseline,
   reproduction or control legs.
3. **Private-value-only proof cannot become a pack.**
   `evidence.Build` errors when there is no canary marker hash
   ("private-value-only proof cannot bind a pack yet"). A read
   BOLA confirmed by the private-value rule alone is
   reportable by the oracle but cannot ship as an evidence
   pack. (BFLA works around this via `Function.ProofHash`.)
4. **Write/delete proof is not in the machine-readable
   pack.** Pre/post state hashes and cleanup verification
   (`WriteEvidence`) render into Markdown/HTML only;
   `proofcontract.Pack` has no write/cleanup fields, so a
   JSON consumer cannot see that cleanup was verified. The
   contract exchanges are also read-shaped
   (baseline/accessed/reproduction) even for a delete.
5. **No authenticity.** Nothing is signed and the tool
   version in packs is the constant `0.1.0`. Integrity (gap 1)
   is not authenticity: whoever can rewrite the whole pack
   directory can rebuild every hash.
6. Stale doc comment: `proofcontract`'s package comment still
   describes the Week 3/4 engine as stopped/not built. It is
   built and live-proven; the comment undersells reality.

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
  missing artefacts.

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

Remaining from this audit: exchange hashes still attest
rather than prove offline (gap 2), packs are unsigned
(gap 5 — integrity, not authenticity), and `ConfirmTwice`
object-URL binding (section 2) is being added additively
2026-12-23.
