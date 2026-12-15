# Demo script — proof core (local lab)

A five-minute demo that shows proof, not signals.
Run against a local lab only (crAPI/Juice Shop or the
test lab). Do not record against any real target.

1. **Plant** — `plant-canary` as alice. Show the
   read-back verification and the marker hash; the raw
   marker never appears on screen.
2. **Read proof** — `replay --owner alice --as bob`
   on the planted export: CONFIRMED twice, evidence
   pack written. Open `report.html`: comparison
   matrix, controls, fix guidance.
3. **Write proof** — `authz-matrix` with PUT/PATCH/
   DELETE checks: the matrix shows which methods
   enforce ownership and which do not. A delete
   without restore stays a CANDIDATE — say why
   (second clean run needs a re-plant).
4. **Defended target** — same matrix against the
   fixed endpoint: NOT_CONFIRMED across the board.
   Status codes alone never confirmed anything.
5. **Close** — `matrix-report` client summary +
   `evidence-index` over the packs. Fix guidance:
   scoped lookup in the data layer, 404 for non-owned,
   two-user regression test per endpoint.

Honesty line for the recording: live crAPI/Juice
benchmark numbers land in Week 6; today's demo is a
local lab, labelled as such.
