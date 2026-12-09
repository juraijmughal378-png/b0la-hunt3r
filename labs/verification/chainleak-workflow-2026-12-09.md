# chainleak + workflow — lab verification (2026-12-09)

Run over the saved recordings (`labs/recordings/crapi-*.har.json`,
50 exchanges; `juice-*.har.json`, 10 exchanges) with the Go binary
built from this tree. Signals, not findings.

## chainleak

- crAPI: 1 chained entry, `chained_disclosure_served` —
  `/community/api/v2/community/posts/{id}`, alice → bob, field
  `id`, 1 use, served. Traced: the value is a public community
  post ID disclosed in alice's recording; bob's own recording
  never received it before using it, so the provenance rule
  fires. This is the documented public-object artefact, not a
  private-object leak.
- Juice Shop: 0 chained entries.
- A first run printed the opaque post ID inside the template;
  fixed the same session (opaque alphanumeric segments now
  collapse to `{id}`) with a regression test, because these
  inventories never list identifier values.

## workflow

- crAPI: 0 transition templates. Juice Shop: 0. Honest
  negative — neither recording contains a state-transition
  action route (approve/cancel/refund/…); verdicts are proven
  on `examples/workflow-sample-export.json` instead.

## signals roll-up after integration

- crAPI: 14 signals, 3 loud (was 13 / 2 — the chainleak entry
  joined as loud; it is the public-post artefact above).
- Juice Shop: 3 signals, 1 loud (unchanged).
