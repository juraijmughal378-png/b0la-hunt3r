# Pitch — proof before findings

The one-page pitch, with the claim boundary on its face.
Every statement below is labelled by the evidence behind
it; if a claim is not in the proven table, the honest
answer is "not proven yet" plus what would prove it.
Runnable version: [`demo-script.md`](demo-script.md).
Open items: [`release-checklist.md`](release-checklist.md).

## One line

B0LA-HUNT3R tests whether one account can reach another
account's objects — and reports a finding only when
deterministic proof shows it happened, twice, under
clean controls. Signals are triage, never findings.

## The problem

Access-control flaws (BOLA/IDOR, broken function-level
authorization) are usually hunted by swapping an ID and
eyeballing status codes. That produces two failure
modes a client cannot act on: a 200 that was actually
an error body, a shared/public object, or a reflection
of the tester's own input (false alarm); and a real
cross-account leak dismissed because the response
"looked similar" to a refusal (missed finding). A
scanner output that needs manual re-verification for
every line has not saved the verification work — it
has only moved it.

## The proof standard (the differentiator)

1. Plant a canary object as identity A (owned test
   account); the marker is stored only after A's own
   read-back proves it, and only its SHA-256 is printed.
2. Replay the request as identity B, plus an
   unauthenticated control and reflection/public/cache
   controls.
3. Call it CONFIRMED only when A's private value — or
   the verified state effect of B's write/delete, seen
   through A's before/after view — appears under B,
   reproduced on a second clean run.
4. Everything else stays labelled candidate,
   inconclusive, or NOT_CONFIRMED. Shared-by-design
   content is analyst-downgraded, never reported as
   BOLA. Defended surfaces are reported as defended.

The model proposes; deterministic code disposes. The
optional ML ranker only orders which candidates are
tested first — every candidate is still tested, and
only the oracle confirms.

## Proven so far (local labs, owned test identities)

| Claim | Evidence |
|---|---|
| Read BOLA CONFIRMED on crAPI (vehicle location: coordinates + email served to the second identity; unauthenticated 401; second clean run) | `labs/verification/live-proof-2026-12-16.md` |
| Write BOLA CONFIRMED on Juice Shop (address `PUT` rewrote the owner's canary address and transferred ownership; cleanup verified) | `labs/verification/live-proof-2026-12-16.md`, re-confirmed 2026-12-17/20 |
| BFLA CONFIRMED on Juice Shop (admin-only user list served to a regular user; unauthenticated 401) | `labs/verification/live-proof-2026-12-17.md` |
| Delete BOLA CONFIRMED on Juice Shop feedback + basket-item; card DELETE and crAPI video DELETE/rename defended (NOT_CONFIRMED) | `labs/verification/live-proof-2026-12-21.md` |
| GraphQL read/delete judging: 16 paths, and 18 DELETE shapes, judged correctly in a self-built controlled local lab | `docs/graphql-live-lab.md` — engine evidence, **not** a third-party product result |
| Client deliverables built: taxonomy + fix per finding, generated negative-authorization CI tests, report quality gate, soft-200 enforcement judge, sealed evidence packs, profile-diff triage | `docs/client-deliverables.md` — offline artefacts; none creates a finding |

## Not proven yet — said out loud, not buried

- **No client or production deployment yet.** Every
  live proof above is against local labs (crAPI, Juice
  Shop) with owned test identities.
- **No third-party GraphQL proof.** The DVGA run is
  prepared and pending operator approval.
- **No head-to-head against Autorize.** Burp is not
  available in this environment; the built similarity
  baseline is a reimplementation for preparation, not
  Autorize, and no benchmark win is claimed.
- **ML numbers are synthetic only** (v5 AUC 0.97462,
  calibration ECE 0.00201 on the synthetic evaluation):
  test-order only, not a field result, and a synthetic
  score is not a probability on a live API.
- **Licensing is undecided** (repository is MIT/public
  today); no commercial tier, exclusivity, or pricing
  is promised here.
- **No completeness claim.** It confirms what it can
  prove on the surface exercised; unexercised
  endpoints, roles, and object types are listed as not
  tested. "No confirmed findings" is never a clean
  bill of health.

## The honest offer: a scoped pilot

Not "buy the scanner" — a bounded audit whose output a
reviewer can re-check:

- **Scope:** an authorised target allowlist agreed in
  writing; two (or three) provisioned test accounts;
  canary/disposable objects only; writes and deletes
  behind explicit opt-in; no credential guessing, no
  third-party accounts, credentials supplied via
  environment placeholder and never embedded by design
  (packs/reports are read before sending — URL/body
  secrets are not scrubbed for you).
- **Deliverables:** an evidence pack per confirmed
  finding (hash-only proof, comparison matrix, replay
  script with a credential placeholder, unsigned
  integrity manifest — integrity, not authenticity); a
  client report whose executive summary states the
  confirmed count, plain-English impact, fix-first
  order, and what is still open; generated
  negative-authorization tests for CI; and per-finding
  retest instructions.
- **Closure rule:** a finding closes only after retest
  passes twice under clean controls. A code change, a
  single pass, or an ML score never closes it.
- **What the pilot proves:** whether the proof standard
  holds on a real target's surface — which is exactly
  the claim not yet made above.

## Predictable objections, short answers

- **"Does it find all BOLA?"** No tool can claim that.
  It proves what it exercised and names what it did not.
- **"Does it replace Burp/Autorize?"** Not claimed; the
  head-to-head has not run. The differentiator is the
  proof standard, not a benchmark result.
- **"Is it safe to run?"** Only under the guardrails
  above: allowlisted scope, owned identities, canary
  objects, explicit write opt-in. It has not run
  against a client production system yet.
- **"Why trust a CONFIRMED?"** Because it is replayable:
  canary/private-value proof, second clean run,
  unauthenticated and reflection controls clean, and a
  pack a reviewer can re-run and hash-verify.

## 30-second spoken version

> "Most access-control scanners report signals: a 200
> here, a similar-looking response there. B0LA-HUNT3R
> reports only proof. It plants a canary as one test
> identity, replays as a second, and calls it a finding
> only when the owner's private value or the verified
> state effect shows up under the wrong identity —
> twice, with controls clean. Read, write, delete, and
> function-level proofs are confirmed live against
> local labs; third-party GraphQL, the Autorize
> benchmark, and a first client engagement are still
> open, and we say so. The offer is a scoped pilot:
> your test accounts, canary objects, evidence packs
> you can re-check, and fixes verified by retest."
