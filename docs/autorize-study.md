# Autorize — study notes

Week 1 research for B0LA-HUNT3R: how the incumbent access-control testing
tool works, where it is weak, and what this design does differently.
Sources: the Autorize project itself (GitHub, `Quitten/Autorize`, also
distributed through PortSwigger's BApp Store) and practitioner write-ups of
real testing workflows. No benchmark numbers are claimed here — the Week 6
benchmark will produce our own, on crAPI, against this tool.

## What Autorize is

Autorize is a Burp Suite extension (written by Barak Tawily) that automates
the most tedious part of authorisation testing: checking whether a request
you made as one user also succeeds under a different, lower-privilege
session. It is a passive assistant inside Burp, not a standalone scanner —
it works on the traffic the tester generates while browsing.

## How it works

1. **Configure a second session.** The tester pastes the cookies/headers of
   a low-privilege account ("User B") into Autorize's configuration.
   Optionally, an unauthenticated check is enabled as well.
2. **Browse as User A.** The tester uses the application normally through
   the Burp proxy with the original (higher-privilege or object-owning)
   session.
3. **Automatic replay.** For every request that passes through the proxy,
   Autorize replays it in the background: once with User B's session
   substituted, and once with the authorisation material stripped entirely.
4. **Compare and flag.** Autorize compares each replayed response against
   the original — primarily status code and response length/body
   similarity — and marks the request:
   - **"Bypassed!"** — the low-privilege/unauthenticated response matches
     the original, so access control appears absent.
   - **"Not bypassed"** — the responses differ significantly; enforcement
     appears to be working.
   - **"Is enforced??"** — the extension cannot decide; a human has to
     review the pair manually.
5. **Manual confirmation.** Flagged requests are sent to Repeater and
   verified by the tester by hand. Autorize is the funnel; the human is
   the oracle. An "Enforcement Detector" can be configured with match rules
   to reduce noise, and filters exclude static assets and third-party
   requests.

## Known weaknesses

1. **Dynamic content breaks the comparison.** The verdict rests on
   response similarity, and real responses are full of per-request noise —
   timestamps, CSRF tokens, nonces, rotating content. Identical-looking
   responses can be a generic error page served to everyone (false
   positive), and genuinely leaked data can be wrapped in enough dynamic
   content to look "different" (false negative). Testers must hand-tune
   the Enforcement Detector and exclusion rules per application before the
   results are trustworthy.
2. **No ownership model.** Autorize does not know which objects belong to
   which user. It replays *the exact requests the tester already made*,
   swapping only the session. That catches "endpoint doesn't check the
   session's rights" but systematically misses classic BOLA where the
   attacker must change the object identifier to point at *another user's*
   object the tester never requested as the victim. Coverage is bounded by
   what the tester happened to browse.
3. **Session-bound tokens break replays.** If the application ties CSRF
   tokens (or other per-session values) to the session, the replayed
   request carries the wrong token and fails for reasons unrelated to
   authorisation — producing misleading "enforced" verdicts.
4. **No deterministic verdict, no evidence artifact.** The output is a
   heuristic flag ("Bypassed!", "Is enforced??") inside Burp's UI. There is
   no machine-checked proof that the second session actually received the
   first user's private data, no automatic reproduction, and no portable,
   replayable evidence pack a third party can verify — confirmation is a
   manual Repeater exercise, repeated per finding.

## How B0LA-HUNT3R answers each weakness

| Autorize weakness | B0LA-HUNT3R's answer |
|---|---|
| Dynamic-content false positives/negatives | The **differ** (`differ.py`) normalises dynamic content (timestamps, CSRF tokens, nonces) before any comparison — and comparison is only a *candidate generator*, never the verdict. |
| No ownership model | The **ownership map** (`ownership.py`) records object → owning identity from each identity's own recorded traffic, and the **canary system** (`canary.py`) plants objects with unique markers per identity, so the tool knows exactly whose data is whose before it tests anything. |
| Coverage bounded by what the tester browsed | The **replay engine** (`replay.py`) does not just swap sessions on recorded requests: it mutates object identifiers in path, query, body and headers to point at *other identities'* mapped objects — testing objects the attacking identity never legitimately saw. |
| Session-bound tokens breaking replays | Each identity has its own live session in the identity engine; replays are built from the *attacking identity's own* valid session material and tokens, not by transplanting a foreign token into the request. |
| Heuristic flag, human as oracle | The **Oracle** (`oracle.py`) is deterministic code, not similarity and not an LLM: a finding exists only if a cross-identity response actually contains another identity's canary marker or mapped private data, **and** the result reproduces on a second clean run. |
| No portable proof | Every finding ships as a **replayable evidence pack** (`evidence.py`): original request, replayed request, both responses, the oracle verdict, and a standalone replay script. |

The honest summary: Autorize is a good *detection aid* for a human already
browsing in Burp. B0LA-HUNT3R is built to be a *verification system* — it
trades Burp's convenience for a ground-truth ownership model and a verdict
that does not depend on a human eyeballing two similar responses.
