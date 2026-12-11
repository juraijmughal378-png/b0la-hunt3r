# Timing side-channel inventory — design (not built)

Status: **design only, 2026-12-10 (wave 8). No module, no CLI
command, no signals wiring.** This document records why, and
what would have to exist before one could be built honestly.

## Why there is no module today

The exchange model carries no timing data:

- `models.Exchange` is identity label, method, URL, status,
  request/response bodies, and the opt-in header records.
  There is no duration, start time, time-to-first-byte, or
  timestamp field.
- The recorder export (`exchangeRecord`) writes exactly
  those fields; a foreign export carrying a timing field
  has it ignored on load.
- HAR import reads method, URL, status and bodies (plus
  opt-in sanitised headers). HAR's `time`, `timings` and
  `startedDateTime` are dropped by construction, like its
  headers and cookies.

So every recording the tool can currently read is
timing-blind. A "timing" module built on today's data could
only infer timing from exchange order, status, or body
size — none of which is timing. That would be fabrication,
not a signal, so no module was written. (The `bench`
command times the tool's own roll-up; it says nothing about
the target.)

## What the signal would be, once data exists

Two classic splits, both comparing cohorts of repeated
requests to the same endpoint template:

- **Auth timing**: login/password-reset responses for a
  known account vs an unknown account (e.g. password
  hashing only runs for the known one).
- **Enumeration timing**: an existing object vs a
  non-existing object under the same route (e.g. the
  ownership check short-circuits before the expensive
  lookup, or vice versa).

Cohort membership must be **declared by the operator**, not
inferred from bodies: the recording does not know which
username was real, and guessing from response text is the
existence-oracle module's axis, not timing's. The schema
proposal therefore carries an operator-supplied cohort
label per exchange (see
[timing-synthetic-schema.json](timing-synthetic-schema.json)).

## Statistical honesty rules (proposed, unvalidated)

Timing is noisy; a verdict that ignores that is worse than
none. Any future module must, at minimum:

1. **Minimum samples**: no verdict below a floor per cohort
   (proposal: 30 samples per cohort, to be calibrated, not
   asserted). Below the floor the cohort is counted
   unjudgeable, never "no split found".
2. **Median, not mean**: report each cohort's median and
   interquartile range; a split needs both a median ratio
   (proposal: ≥ 1.5×) **and** an absolute median difference
   above clock/network noise (proposal: ≥ 20 ms), so a
   2 ms vs 1 ms "2× split" is not reported.
3. **Overlap check**: if the cohorts' IQRs overlap heavily,
   the verdict is inconclusive even when medians differ.
4. **Like-for-like only**: same method, endpoint template,
   status class, and response-size bucket; interleaved
   collection (cohorts alternated, not all of A then all of
   B) so drift, caching and warm-up do not masquerade as a
   split. Warm-up samples are excluded by declaration, not
   silently trimmed.
5. **Deterministic**: thresholds are fixed constants in
   code (like every other inventory), the same recording
   always yields the same verdict, and detail lines carry
   medians/counts only — never bodies or cohort values.
6. **Signal, never finding**: a timing split is a
   prioritisation hint for a live, authorised confirmation
   with proper interleaving; the oracle decides.

These numbers are proposals to calibrate against synthetic
and lab data with labels written before running — the same
discipline as `labs/calibration/` — not validated
thresholds.

## Capture design (proposed)

Mirroring header capture (opt-in, off by default, old
recordings parse unchanged):

- `Exchange` gains an optional timing record; nil means
  "not captured" and is unjudgeable, never zero.
- Store **durations only** (total ms, optionally
  time-to-first-byte ms from `httptrace`), measured on a
  monotonic clock. No wall-clock timestamps: they reveal
  when the operator worked and are not needed for cohort
  comparison.
- Recorder opt-in flag (e.g. `record --timing`); HAR import
  opt-in mapping from HAR `time`/`timings.wait`, with the
  caveat recorded that HAR timing includes browser-side
  queueing the recorder path does not.
- Sanitisation at capture/export/load like headers: only
  the known numeric fields survive, clamped to a sane
  range, so a foreign export cannot smuggle arbitrary data
  through the timing record.
- Cohort labels are operator-supplied at record time and
  stored as a short label only.

## Synthetic schema proposal

[timing-synthetic-schema.json](timing-synthetic-schema.json)
is a proposal document, not a fixture any command reads:
the proposed per-exchange `timing` object, the cohort
label, and two synthetic cohorts (one split, one not)
showing the shape the statistics above would consume. It
must not be cited as evidence the feature exists.

## Out of scope

- No live timing probes: this tool inventories recordings;
  generating interleaved probe traffic is a replay/probe
  decision, not an inventory module.
- Week 3 replay/oracle work is untouched by this design.
