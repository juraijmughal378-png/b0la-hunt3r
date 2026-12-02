# Strix — study notes

Week 1 research for B0LA-HUNT3R: how the general-purpose AI pentesting
agent behaves on access control, where it is weak on BOLA specifically,
and what this design does differently. Companion to `autorize-study.md`
(Autorize = deterministic-but-dumb replay; Strix = smart-but-LLM-judged
agent). No benchmark numbers are claimed here — the Week 6 benchmark will
produce our own, on crAPI, against both tools.

Sources (checked 2026-12-02, saved in the goal's `hidden_files`):
- Strix repository: `usestrix/strix` on GitHub (README, fetched 2026-12-02)
- Strix `owasp-top-10-testing` skill description (PluginBench mirror of the
  repo's own skill)

## What Strix is

Strix is an open-source AI penetration testing tool (Apache-2.0, created
2025-08-05; ~78,600 stars and 1,051 commits at the time of writing). It is
a team of autonomous LLM agents that act like hackers: they run the target,
find vulnerabilities, and validate them through actual proofs-of-concept.
It ships as a CLI (`strix --target <app>`), needs Docker (agents run in a
sandbox container) and an LLM API key (OpenAI, Anthropic, Google, or via a
gateway), and writes every run to `strix_runs/<run>/`.

## How it works

1. **Agents with a real toolkit.** Each agent gets an HTTP interception
   proxy (Caido), an automated browser (XSS/CSRF/auth-bypass flows), a
   shell, a Python sandbox for writing PoC exploits, recon/OSINT tooling,
   and SAST+DAST capabilities. A "Graph of Agents" orchestrates
   specialised agents (recon, exploitation, post-exploitation) that share
   discoveries and chain findings.
2. **OWASP-mapped skills.** The `owasp-top-10-testing` skill drives agents
   through every OWASP Top 10:2025 category and the OWASP API Security
   Top 10 (2023) — including BOLA, broken object property-level
   authorisation, and broken function-level authorisation. For A01
   (broken access control) it explicitly requires credentials at two
   privilege levels (e.g. regular user and admin).
3. **Exploit, then report only what is proven.** The design claim is
   "report only what they could actually prove, mapped back to the
   category with a proof-of-concept": a finding lands in
   `strix_runs/<run>/vulnerabilities/` grouped by category only after the
   agent produced a working PoC. Findings carry CVSS scores and OWASP
   classification, plus remediation guidance and optional auto-fix patches.

## Known weaknesses (for BOLA, and for a benchmark)

1. **The verifier is the same agent that proposed the exploit.**
   Strix's "validated" label is an LLM judging its own PoC. That is the
   self-judged verification failure mode the B0LA-HUNT3R thesis is built
   on: in the study behind the design, a general agent reported 111 XSS
   findings of which only 10 were real. A PoC that "works" in the agent's
   own eyes is not the same as a deterministic check that one identity
   actually received another identity's private data. For BOLA this
   matters most: an agent can easily mistake "same-looking response" for
   "same data" (Autorize's failure) or mistake a 200 with a generic error
   body for a leak.
2. **No ownership model, no canaries.** Strix improvises ID swaps by
   guessing from observed traffic. It has no ground-truth map of which
   objects belong to which identity and plants no unique markers, so it
   cannot distinguish "I read my own object through a different ID" from
   "I read *your* object". Coverage depends on what the agent happened
   to notice while crawling — the same coverage hole Autorize has, just
   with a smarter driver.
3. **Non-deterministic, non-reproducible runs.** The same target and the
   same budget can produce different findings on different runs, because
   the decisions are LLM sampling, not code. A benchmark number from
   Strix is a sample, not a measurement; re-running to confirm a finding
   is not the same as re-running the same deterministic check.
4. **Cost and key dependency.** Every finding costs LLM tokens (deep scan
   mode runs on a `--max-budget`); there is no free, offline, zero
   marginal-cost run. It also needs an LLM API key and Docker, and the
   managed-cloud path needs an account. None of that exists in this lab
   yet — benchmarking Strix in Week 6 needs a key the user provides or
   approves.
5. **Breadth over depth.** BOLA is one category among ~ten, inside a
   generalist agent. It does not do systematic cross-identity replay
   (every object × every other identity × every verb), second clean-run
   reproduction, or dynamic-content normalisation as first-class
   features — those are things an agent may or may not do on a given run.
6. **Evidence is a PoC, not a replayable pack.** A Strix finding ships
   with a PoC script and a report. There is no standalone replay script
   plus both request/response pairs plus an independent oracle verdict
   that a third party can re-execute without the agent.

## How B0LA-HUNT3R answers each weakness

| Strix weakness | B0LA-HUNT3R's answer |
|---|---|
| LLM judges its own PoC | The **Oracle** (`oracle.py`) is deterministic code: a finding exists only if a cross-identity response actually contains another identity's canary marker or mapped private data — no LLM anywhere in the verdict path. |
| No ownership model / no canaries | The **ownership map** (`ownership.py`) + **canary system** (`canary.py`) give ground truth about whose object is whose before any test runs. |
| Non-deterministic runs | Same inputs → same verdict, every time. A finding must reproduce on a **second clean run** before it is accepted. |
| Cost + API key per run | Zero marginal cost per run; runs offline against local labs; no key, no cloud, no token budget. |
| Generalist breadth | One narrow job, done systematically: every mapped object × every other identity, path/query/body/header ID swaps, verb and content-type mutations. |
| PoC as evidence | Every finding ships as a **replayable evidence pack** (`evidence.py`): original + replayed request, both responses, oracle verdict, standalone replay script. |

## Benchmark implication (Week 6)

Strix is the right "general agent" comparator for the benchmark the PLAN
promises (crAPI, head-to-head numbers), alongside Autorize. Two open
dependencies, both user-side, neither blocking Week 1–5 work:

- **Strix needs an LLM API key** (and Docker, which this lab now has).
  No key has been provided; the Week 6 run cannot happen until the user
  supplies or approves one, and its token cost should be recorded as part
  of the benchmark (Strix cost vs B0LA-HUNT3R cost = a real comparison
  axis, since ours is zero).
- **Autorize needs Burp Suite** (Professional, via the BApp Store).
  Whether the user has Burp access is likewise unconfirmed.

The honest summary: Strix is the strongest current version of "LLM
proposes, LLM disposes". B0LA-HUNT3R's bet is the XBOW lesson the PLAN
records — "LLM proposes, *deterministic execution* disposes" — applied to
the one vulnerability class where a perfect oracle exists. The benchmark
in Week 6 is where that bet gets measured, not asserted.
