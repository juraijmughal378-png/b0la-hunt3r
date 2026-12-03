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

Try:

```bash
b0la-hunt3r analyze examples/sample-export.json
b0la-hunt3r coverage --spec examples/sample-spec.json examples/sample-export.json
b0la-hunt3r validate-config examples/identities.example.yaml
```

Expected `analyze` verdicts: 7 as_expected, 1 inconclusive (bob's
empty-shell read of thing 44), 1 policy_violation (bob received
alice's thing 42 content).
