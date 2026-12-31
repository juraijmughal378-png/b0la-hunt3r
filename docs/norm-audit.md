# Normalisation audit (`norm-audit`, CLI 205)

Added 2026-12-31 (Week 5 day 2, false-positive killers).
Offline only: no traffic is sent. Menu [15] routes here;
`client-report --norm-audit <norm-audit.json>` renders the
same accounting in Markdown and HTML.

## Why

Normalising before diffing — stripping CSRF tokens,
timestamps, request IDs, nonces, per-request ETags and
identity echo — kills Autorize-style false positives.
But over-aggressive normalisation erases the leaked
field itself and creates false negatives, and manual
ignore-field rules are exactly where that happens.
Research 2026-12-31: normalisation is the whole game;
most false positives are volatile fields and most false
negatives are over-aggressive normalisation; a noisy
field can hide a leak; a 200 or a high similarity score
is not proof of BOLA.

## What it audits

Each case supplies owner baseline, optional owner
repeats, attacker replay, optional attacker-own and
unauthenticated records, declared `private_paths`,
optional `private_markers`, and the operator's
`ignore_paths` normalisation rules.

Every owner-vs-attacker differing JSON leaf path is
classified: learned volatile (differs across owner
repeats), known volatile name (whole-token match, so
`author`/`shipping` stay clean and private-sounding
names such as `accessToken` are never stripped by name
alone), identity echo (value echoes each identity, or
matches the attacker-own record), ignored by an
operator rule, or unexplained.

## Verdicts

- `dangerous_normalisation` — normalisation would strip
  a declared private path, a marker-bearing path, or a
  broad `$.*`-style rule would erase everything. A leak
  there would be normalised away.
- `risky_normalisation` — an ignore rule or a
  single-repeat variance strips a differing path with
  no corroborating evidence, or a declared private path
  was absent and unchecked.
- `unexplained_difference` — differences remain after
  safe normalisation; triage with `fp-triage` marker
  proof. Similarity alone confirms nothing.
- `safe_normalisation` — every differing path is
  explained and no private path is stripped in these
  records.
- `inconclusive` — a body is not strict JSON or has
  duplicate keys. Never clean.

Stale ignore rules (matching no leaf) are listed.
Similarity before/after normalisation is reported for
triage only.

Bundled sample: `examples/norm-audit.json` (5 cases:
1 dangerous, 1 risky, 1 safe, 1 unexplained,
1 inconclusive).

## Gates

`--fail-on-dangerous`, `--fail-on-risky`,
`--fail-on-unexplained` and `--max-dangerous <n>` exit
1 when tripped; input errors exit 2. Records and rules
are operator-supplied, authenticity is not verified,
and a safe verdict describes these records and rules,
not proof the endpoint enforces authorisation.
