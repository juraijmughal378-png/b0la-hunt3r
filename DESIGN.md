# B0LA-HUNT3R — Design

## Thesis
LLM proposes, deterministic execution disposes. The model may suggest where access
control looks weak; only the Oracle (pure code) may declare a finding.

## Pipeline
```
 scope check ──► identity engine ──► ownership map ──► canary planter
                                                              │
        evidence pack ◄── oracle ◄── differ ◄── replay engine ┘
```

## Components
1. **Scope guard** (`scope.py`) — parses the target, enforces the allowlist
   (default: localhost labs). Refuses before any network traffic.
2. **Identity engine** (`identities.py`) — owns sessions for 2–3 provisioned
   accounts (cookie/token auth), keeps them strictly separated, labels every
   artefact with the identity that produced it.
3. **Recorder/crawler** — drives each identity through the app, stores a
   HAR-like request/response log per identity.
4. **Ownership map** (`ownership.py`) — extracts object identifiers from URLs,
   bodies and responses; records object → owning identity. Seeded and
   cross-checked with canaries.
5. **Canary system** (`canary.py`) — creates objects containing unique random
   markers as one identity (profile fields, notes, orders where the app allows).
6. **Replay engine** (`replay.py`) — replays identity A's requests using
   identity B's session; mutates identifiers in path, query, JSON body and
   headers. Rate-limited, fully logged.
7. **Differ** (`differ.py`) — normalises dynamic content (timestamps, CSRF
   tokens, nonces, ads) before comparing responses, to kill false positives.
8. **Oracle** (`oracle.py`) — a finding exists IFF a cross-identity response
   contains another identity's canary marker or mapped private fields, AND the
   result reproduces on a second clean run. No LLM in this path.
9. **Evidence pack** (`evidence.py`) — per finding: original request, replayed
   request, both responses, the oracle verdict, and a standalone replay script.

## Data model (v1)
- `Identity`: label, auth material (kept in memory / local secrets file only).
- `OwnedObject`: id, owner identity, source endpoint, canary marker (optional).
- `Exchange`: one recorded request/response, tagged with its identity.
- `Candidate`: a cross-identity replay whose response differs suspiciously.
- `Finding`: a candidate the Oracle confirmed twice + its evidence pack.

## Non-goals (v1)
- No other vulnerability classes (no XSS/SQLi scanning) — depth over breadth.
- No credential attacks of any kind.
- No testing of targets outside the allowlist.

## Benchmark plan
OWASP crAPI (primary) and OWASP Juice Shop (secondary), head-to-head against
Autorize on identical accounts and time budget. Published metrics: verified
findings, false positives, wall-clock time. The numbers go in the README
whatever they are.
