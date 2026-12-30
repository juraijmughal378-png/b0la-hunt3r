# False-positive triage (`fp-triage`, CLI 204)

Added 2026-12-30 (Week 5 day 1, false-positive killers).
Offline only: no traffic is sent. Menu [14] routes here;
`client-report --fp-triage <fp-triage.json>` renders the
same accounting in Markdown and HTML.

## Why

Autorize-style comparison (status, length, content) flags
dynamic content — timestamps, CSRF tokens, nonces — and
cannot tell public data, empty/redacted 200s, or
`me`/`current` session aliases from a real leak.
Research 2026-12-30: Autorize comparison needs per-app
tuning because dynamic content causes false positives;
false-positive classes include 200-with-empty/redacted
data, public resources, identical-regardless-of-ID
(session-context) responses and `me` aliases; AuthProbe
confirms a leak against a ground-truth owner fetch.

## Verdicts

Each case supplies owner baseline, optional owner repeat,
attacker replay, optional attacker-own response, optional
unauthenticated response, and private markers only the
owner should see.

- `confirmed_leak` — private marker(s) in the attacker
  response, absent unauthenticated. Marker proof only;
  a status code alone never confirms.
- `false_positive_public` — declared public/shared, or
  the unauthenticated response also carries the markers.
- `false_positive_empty_redacted` — success status,
  empty/redacted body, no marker (silent enforcement).
- `false_positive_session_alias` — attacker response
  equals the attacker's own-object response after
  dynamic-content normalisation, no owner marker.
- `enforced` — attacker refused (401/403/404/405/410).
- `inconclusive` — no owner baseline ground truth,
  dynamic-only differences, or no class fits. Never clean.

Bundled sample: `examples/fp-triage.json` (6 cases:
1 confirmed, 1 each public/empty/alias/enforced/
inconclusive).

## Gates

`--fail-on-confirmed`, `--fail-on-inconclusive` and
`--max-confirmed <n>` exit 1 when tripped; input errors
exit 2. Records are operator-supplied, authenticity is
not verified, and a triage label is not an evidence pack.

Recorded responses may carry optional `headers`
(name -> list of values). Markers are searched in
header names and values as well as the body, so a
marker in `Location`/`ETag`/`Set-Cookie` confirms;
data-bearing headers beside an empty body make the
case inconclusive rather than empty/redacted, and
session-alias equality compares headers strictly.
Headers are never rendered in the report.
