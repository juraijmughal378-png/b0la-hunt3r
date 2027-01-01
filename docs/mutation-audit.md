# Mutation audit (`mutation-audit`, CLI 206)

Added 2027-01-01 (Week 5 day 3, false-positive killers).
Offline only: no traffic is sent. Menu [16] routes here;
`client-report --mutation-audit <mutation-audit.json>`
renders the same accounting in Markdown and HTML.

## Why

Mutation round 2 (verb swaps, method override,
content-type swaps, duplicate fields) produces flags
that are mostly noise: HEAD mirroring GET is spec
behaviour, an OPTIONS `Allow` header listing a verb
that later 405s is reconnaissance, and a 2xx with no
guarded data proves nothing. Research 2027-01-01:
verb tampering is confirmed by guarded-data return or
observable state change on an owned throwaway object,
never status alone; a content-type parser differential
is confirmed when the handler acts on a field the auth
check never saw.

## What it audits

Each case supplies the mutation kind, baseline
(unmutated, attacker) and mutated records, declared
`private_markers`, and optionally a `planted_value`
with `readback_before`/`readback_after` records.

## Verdicts

- `confirmed` — private marker in the mutated response
  (body or headers) or a verified state effect
  (planted value appears in read-back, or a
  marker-bearing object is gone after), with the
  unmutated baseline refused.
- `enforced` — mutated request refused
  (400/401/403/404/405/406/409/410/415/422/501).
- `spec_behaviour` — HEAD/OPTIONS spec behaviour or
  Allow-header recon only. Not a finding.
- `accepted_no_effect` — mutated request accepted
  (2xx) with no marker and no verified effect.
  Accepted is not confirmed.
- `already_accessible` — the unmutated baseline already
  received the marker; the mutation is not the cause.
- `inconclusive` — missing baseline/proof material, a
  marker only in a refusal body (error echo), or HEAD
  2xx while GET was refused with no marker. Never clean.

Bundled sample: `examples/mutation-audit.json` (6 cases:
1 confirmed, 1 enforced, 2 spec_behaviour,
1 accepted_no_effect, 1 inconclusive).

## Gates

`--fail-on-confirmed`, `--fail-on-inconclusive` and
`--max-confirmed <n>` exit 1 when tripped; input errors
exit 2. Records are operator-supplied, authenticity is
not verified, and enforced/spec_behaviour describe
these records, not proof the endpoint is safe.

Report rows carry baseline/mutated/override methods
and content types, so a hand-edited report cannot
claim a no-mutation, HEAD-spec or DELETE-accepted
verdict the records do not support.
