# Signals shared-parse design (not built)

Status: **design only, 2026-12-24 (lane BQ). No code, no
cache, no CLI or signals wiring change.** This document
records how shared body parsing / per-exchange
precomputation across the signals roll-up could be built
safely, and what must be proven before it is.

## Why this exists

`signals.Collect` fans 153 pure, read-only `Analyze` scans
over the same `[]models.Exchange` on a bounded worker pool
(2026-12-23; small inputs stay sequential, slots joined in
registration order, output identical to the sequential
roll-up). Parallelism halved wall time; it did not reduce
total work. The measured cost is breadth: no single module
dominates (top cumulative ~4–7% each in profile), while
the same bodies are re-parsed, the same URLs re-parsed and
re-templated, and the same header lookups repeated by
module after module. `jsonx.Parse` alone was ~16% of
allocation objects in the 2026-12-24 `Collect10k` profile;
regexp backtracking was ~20% of CPU cumulative, spread
across guard modules; `Collect10k` allocated ~1.35 GB /
~36M objects per run before the 2026-12-24 models JWT-gate
fix (−3.2% allocs). Figures are machine-local snapshots
from `docs/benchmarks.md`, not performance claims.

The next real step is therefore not another per-module
micro-fix. It is computing each exchange's shared derived
facts **once per `Collect` call** and letting analyzers
read them. That is also exactly where the danger is: a
shared parse tree is shared mutable state over
recording-controlled, secret-bearing input, read
concurrently by 153 modules. This design exists so that
step is taken deliberately, with the failure modes named
first.

## Non-goals

- No output change. Signals, order, dedupe, loudness and
  detail text must be byte-identical for every existing
  fixture. A speed change that alters a verdict is a bug,
  not a trade-off.
- No cross-run or global body cache. Nothing derived from
  a recording outlives the `Collect` call that read it
  (see Secret retention).
- No new evidence. Precomputation is an implementation
  detail of triage; signals remain signals, not findings.
- No analyzer API break in one step. Modules keep their
  current `Analyze(exchanges)` entry points; shared facts
  arrive through an additive path (see Rollout).

## What is shared

Per exchange, computed lazily on first request and at
most once per `Collect` call:

1. **Parsed URL** — scheme/host/path segments/query pairs,
   plus the templated path (`models` template folding).
   URL parsing/templating is repeated across nearly every
   module today.
2. **Parsed JSON bodies** — request and response, via
   `jsonx.Parse` (strict, duplicate-aware, depth-capped),
   with the parse error retained as a fact ("not JSON" is
   an answer many modules currently re-derive).
3. **Header index** — case-folded name → presence/value
   view over the opt-in header records, honouring the
   existing redaction contract (present-but-redacted
   returns presence without value; sensitive names never
   yield values).
4. **Cheap body facts** — content-type class, length,
   first-non-space byte, lower-cased trigger scan results
   where a module family shares the same literal hints.

Explicitly **not** shared in phase 1: regex match results
(patterns differ per module; sharing invites semantic
drift), differ/normalisation output (proof-adjacent,
different strictness), and anything identity-crossing
(cross-exchange joins stay inside each module, where
their semantics are reviewed).

## Cache key and lifetime

The cache is a **per-`Collect` arena**, not a map keyed by
content:

- Key = `(exchange index, fact kind)`. The arena is built
  from the exact `exchanges` slice passed to `Collect`;
  index identity is exact, needs no hashing of secret
  bodies, and cannot collide.
- Content-hash keying (e.g. SHA-256 of body) is rejected
  for bodies: it pays a full hash of every body to save a
  parse, retains a fingerprint of secret material, and a
  collision — however infeasible — would serve one
  exchange's parse tree for another. The existing
  `models.MemoHashStore` pattern is for verdict booleans
  about short keys, never for retained content, and that
  boundary stays.
- Deduplication of identical bodies across exchanges is
  therefore **not** done in phase 1. If profiling later
  shows duplicate-body parse dominating (polling-heavy
  recordings), that is a separate design with its own
  retention argument.
- Lifetime = the `Collect` call. The arena is created in
  `Collect`, passed to tasks, and dropped when `Collect`
  returns. No package-level variable, no `sync.Map`, no
  finalizer games. A second `Collect` over the same
  exchanges re-derives everything; that is the price of
  not retaining recordings, and it is paid gladly.

## Secret retention

Recordings carry credentials, tokens and private bodies.
The arena must not widen their exposure:

- Derived facts live only in the arena's memory for the
  duration of one `Collect`. They are never written to
  disk, never logged, never included in a signal detail,
  and never reachable after `Collect` returns.
- Parse trees reference substrings of the original bodies
  (Go strings share backing arrays). That is acceptable
  inside the call — the caller already holds the bodies —
  but it means the arena must never be stored in a
  longer-lived structure "for reuse". Any future API that
  returns derived facts to a caller must copy or redact.
- Header facts obey the existing contract: the index
  records presence for every recorded header and values
  only where `models.HeaderValue` would return them.
  Building the index must not become a side channel that
  materialises redacted values.
- Error facts store the error kind, not excerpts of the
  body. Parse errors from `jsonx` do not echo input today;
  the arena must not start.
- Memory zeroing is not promised (Go cannot guarantee it);
  the guarantee is scope and lifetime, stated plainly.

## Mutation safety

153 concurrent readers, one shared tree: the tree must be
effectively immutable.

- Analyzers receive **read-only views**, not the raw
  `any` tree. Phase 1 exposes narrow accessors (walk with
  a visitor, lookup by key path, scalar getters) rather
  than handing out `*jsonx.Object` / `[]any` / maps that a
  module could sort, append to, or delete from. A module
  that needs a mutable copy makes one, explicitly, at its
  own cost.
- The same rule applies to URL facts (segment slices are
  copied on hand-out or exposed by index) and the header
  index (no map hand-out).
- Lazy computation is synchronised per fact
  (`sync.Once`-equivalent per slot, or compute-all-upfront
  in phase 1 — see Rollout). No analyzer may observe a
  half-built fact, and the race detector run over signals
  is a merge gate, not a courtesy.
- Inputs are never mutated: the arena reads `exchanges`;
  it does not sort, redact in place, or annotate the
  caller's slice. The existing "inputs never mutated"
  guardrail in the signals package doc is unchanged.
- A panicking analyzer must not poison the arena for
  others; facts are values, computed independently, with
  no cross-fact invariants to corrupt.

## Memory bounds

Sharing trades repeated allocation for retained memory.
Bounds keep that trade honest:

- **Per-body cap:** bodies above a fixed size (proposed
  1 MiB, matching existing parse caps elsewhere) are not
  parsed into the arena; modules fall back to their
  current per-module handling for those exchanges. One
  hostile 100 MB body must not pin a parse tree for the
  whole roll-up.
- **Arena byte budget:** total retained derived bytes are
  capped (proposed: a small multiple of total input body
  bytes, with an absolute ceiling). Past the budget, new
  facts are computed but not retained — correct, merely
  slower, the same degradation shape as the existing
  capped memo caches (`MemoStore` reservation semantics).
- **Exchange-count shape:** the arena is `O(exchanges)`
  slots of fixed size plus retained facts; 10,000
  exchanges must not imply 10,000 parse trees unless
  modules actually request them (lazy) and the budget
  allows.
- Retention is measured, not assumed: the benchmark plan
  below includes peak-heap reporting, and a regression in
  retained bytes beyond the budget is a test failure.

## Invalidation

There is almost nothing to invalidate, by construction:

- The arena is keyed by index into one immutable input
  slice for one call. If a caller mutates `exchanges`
  concurrently with `Collect`, that is already a data
  race today; the arena does not make it worse and does
  not promise to detect it.
- No TTL, no eviction policy, no cross-call coherence:
  the arena dies with the call. "Invalidation" reduces
  to "do not cache across calls", which is a reviewable
  structural property (no package-level arena state).
- Spec-side facts (shadow/bulk over the optional parsed
  spec) are out of scope for phase 1; the spec is already
  parsed once by the caller.

## Rollout phases

Each phase lands only with byte-identical output on the
full signals fixture set and the race detector clean.

1. **Arena skeleton + URL/header facts.** Compute URL and
   header facts eagerly per exchange (cheap, bounded),
   pass the arena to tasks, migrate a small set of
   high-fan-out modules. `Analyze(exchanges)` wrappers
   remain for standalone commands, building a one-module
   arena internally so behaviour cannot drift between
   the roll-up and the module's own command.
2. **Lazy JSON body facts.** Add request/response parse
   facts with per-slot once-semantics and the byte
   budget; migrate JSON-reading modules in family-sized
   batches, each batch with its own output-identity
   check.
3. **Trigger-scan facts.** Share lower-cased body views /
   literal-hint results for guard families that scan for
   the same triggers, only where the hint semantics are
   provably identical (exact literal, same folding).
4. **Re-profile before going further.** Regex batteries
   (~20% CPU) and any duplicate-body deduplication are
   separate designs after phases 1–3 are measured. If
   the win is already sufficient for the 30 s stress
   bound with headroom, stop.

At every phase, a module that cannot use the shared fact
without changing semantics keeps its private path. The
arena is an optimisation, never a forcing function.

## Benchmark plan

- **Correctness gate first:** full signals test suite,
  collect invariants, and a byte-identity diff of
  `Collect` output (text/JSON/SARIF renderings) over the
  stress fixture and saved lab recordings, before vs
  after each phase. Any diff stops the phase.
- **Benchmarks:** `BenchmarkCollect10k` and
  `BenchmarkCollectCrAPI` with `-benchmem`, same
  benchtime, reported as allocs/op and B/op (deterministic)
  with ns/op labelled machine-local and load-sensitive.
  Add a duplicate-body fixture (polling shape) and a
  large-body fixture (over the per-body cap) so the
  fallback paths are measured, not assumed.
- **Memory:** peak heap during `Collect10k` before/after;
  retained arena bytes asserted under budget in tests.
- **Stress bound:** `TestCollectLargeInputStress` (30 s)
  must pass isolated and under full-suite parallelism;
  the honest figure is the isolated rerun, per
  `docs/benchmarks.md`.
- **Race:** `go test -race ./internal/signals/` plus the
  existing race sweep, every phase.
- **No time claim from a loaded machine.** Allocation
  counts are the quotable figure; wall-clock is
  directional until reproduced on a quiet machine.

## Risks and open questions

- **Semantic drift per module.** Modules parse bodies
  with subtly different strictness today (some tolerate
  trailing data, some do not). A shared strict parse must
  not silently change a tolerant module's verdicts; the
  arena fact may need to carry both the strict result and
  the raw body for fallback, and each migration must
  prove equivalence on hostile fixtures.
- **Retention vs GC pressure.** Retaining parse trees for
  10k exchanges could hurt more than re-parsing if bodies
  are large and modules touch few of them; laziness and
  the byte budget are the mitigations, and phase 2 is
  gated on measured peak heap.
- **Accessor ergonomics.** Read-only views that are too
  narrow will tempt modules to copy whole trees,
  negating the win; too wide, and mutation safety is
  lost. Phase 1's URL/header facts are the cheap place
  to learn the right shape.
- **Standalone-command parity.** Every module also runs
  as its own CLI command. If the arena path and the
  standalone path can diverge, they eventually will; the
  wrapper-builds-arena rule in phase 1 exists to prevent
  a second implementation.

## Decision recorded

Build nothing yet. The design above is the agreed shape
if and when signals speed work resumes: per-call arena,
index-keyed, lazy, budgeted, read-only views, no
cross-call retention, output byte-identical or it does
not land. The immediate 2026-12-24 position remains the
worker pool plus per-module exact gates; the 30 s stress
bound is met isolated, and no shared-parse claim is made
anywhere in the tool's output or docs until phases land
with the measurements above.
