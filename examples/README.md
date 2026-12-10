# Examples

Small, sanitised fixtures for trying the CLI on a fresh clone. The
scenario is synthetic: a tiny shop API on `http://127.0.0.1:3000`
where alice owns things 42 and 44, bob owns thing 43, product 7 is
public — and bob manages to read alice's thing 42 (the app strips
`owner_email` for non-owners but still returns the secret), probes
thing 44 and gets an empty 200 shell, and alice is cleanly refused
bob's thing 43.

- `sample-export.json` — a Recorder export (9 exchanges, alice + bob).
  Recorder exports contain only the exchange fields — no headers, no
  cookies, no auth material — and this file is no exception.
- `sample-spec.json` — the shop's OpenAPI spec (3 operations; the
  recordings never touch `GET /api/admin/users`).
- `identities.example.yaml` — the config shape, with placeholder
  tokens. Never commit a filled copy with real credentials.
- `bulk-sample-spec.json` + `bulk-sample-export.json` — the `bulk`
  subcommand: a public batch op with a 207 and a secured bulk-update
  op without one.
- `actionlevel-sample-export.json` — the `actionlevel` subcommand:
  a cross-identity PUT that succeeded, a refused DELETE, a read-only
  family.
- `shadow-sample-spec.json` + `shadow-sample-export.json` — the
  `shadow` subcommand: an undocumented admin route, a refused legacy
  route, a zombie operation.
- `versiondrift-sample-export.json` — the `versiondrift` subcommand:
  version-stripping asymmetry on images, uniform versions on users.
- `adminpath-sample-export.json` — the `adminpath` subcommand: two
  open privileged routes, one refused internal route.
- `fieldvis-sample-export.json` — the `fieldvis` subcommand:
  sensitive fields on users, differing field sets on profile.
- `tenantid-sample-export.json` — the `tenantid` subcommand: one
  identity sending two tenant values, a single-value body orgId.
- `redirect-sample-export.json` — the `redirect` subcommand: an
  external next with a 302, an external url without one.
- `enumeration-sample-export.json` — the `enumeration` subcommand:
  bob walking user IDs 100–107, alice spread across document IDs.
- `errorleak-sample-export.json` — the `errorleak` subcommand: a
  stack trace on users, a generic 404 on documents.
- `methodmix-sample-export.json` — the `methodmix` subcommand:
  HEAD succeeding where GET was refused, an open OPTIONS.

- `chainleak-sample-export.json` — the `chainleak` subcommand: bob
  using a vehicle UUID only alice was disclosed (served), and an
  order ID only alice was disclosed (refused).
- `workflow-sample-export.json` — the `workflow` subcommand: the
  same order cancelled by both identities, a single-identity
  approve, a refused refund.
- `rebind-sample-export.json` — the `rebind` subcommand: bob
  binds a project only alice was disclosed (served), sends an
  unknown parent reference (served), and is refused a
  workspace binding.
- `calibrate-truth.json` + `calibrate-signals.json` — the
  `calibrate` subcommand: seeded ground truth scored against
  observed signals (one TP, FP, FN and TN, plus one unlabelled
  coverage gap).

Try:

```bash
b0la-hunt3r analyze examples/sample-export.json
b0la-hunt3r coverage --spec examples/sample-spec.json examples/sample-export.json
b0la-hunt3r validate-config examples/identities.example.yaml
```

Expected `analyze` verdicts: 7 as_expected, 1 inconclusive (bob's
empty-shell read of thing 44), 1 policy_violation (bob received
alice's thing 42 content).
- `proof-contract-example.json` — the `proof-contract`
  subcommand: a labelled fixture evidence pack meeting
  the contract (not a real finding).
- `safetypolicy-sample-export.json` — the `safety-policy`
  subcommand: secret in URL, one credential sent to two
  hosts, external redirect, recorded DELETE, writes with
  no idempotency key.
- `graphql-sample-export.json` — the `graphql` subcommand:
  the same user ID served to alice and bob, answered
  introspection, one quiet mutation.
- `websocket-sample-export.json` — the `websocket`
  subcommand: token in a wss URL served to two identities,
  one plaintext ws endpoint.
- `recovery-sample-export.json` — the `recovery`
  subcommand: forgot-password enumeration split (200 vs
  404) and a reset token in the URL.
- `ssrf-sample-export.json` — the `ssrf` subcommand:
  metadata endpoint referenced in a fetch URL parameter.
- `upload-sample-export.json` — the `upload` subcommand:
  executable extension served, benign image served.
- `loginthrottle-sample-export.json` — the
  `login-throttle` subcommand: 9 failed logins, no 429.
- `debugpath-sample-export.json` — actuator health served,
  env refused. `xxe-sample-export.json` — external entity
  served. `corspreflight-sample-export.json` — preflight
  served to two identities.
- `oauth-sample-export.json`, `cachedeception-sample-export.json`,
  `sensitivefile-sample-export.json` — OAuth external
  redirect_uri, private page with .css suffix, .env served.
