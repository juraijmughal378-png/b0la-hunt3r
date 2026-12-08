# Verbose-error + verb-mix inventories — live verification (2026-12-08, fourth extra block)

Modules: `internal/errorleak` + `errorleak` subcommand and
`internal/methodmix` + `methodmix` subcommand. Recorded
exchanges only — no live traffic, no replay. Commands run
against the lab recordings and the bundled fixtures:

```
b0la-hunt3r errorleak labs/recordings/crapi-alice.har.json labs/recordings/crapi-bob.har.json
b0la-hunt3r errorleak labs/recordings/juice-alice.har.json labs/recordings/juice-bob.har.json
b0la-hunt3r methodmix labs/recordings/crapi-alice.har.json labs/recordings/crapi-bob.har.json
b0la-hunt3r methodmix labs/recordings/juice-alice.har.json labs/recordings/juice-bob.har.json
```

## Lab recordings — honest negatives

- Errorleak: crAPI has 1 template with error responses,
  all generic — no leak category matched. Juice Shop
  recordings carry no error responses at all.
- Methodmix: no unusual method (HEAD/OPTIONS/TRACE/other)
  on any template in either lab recording; crawler traffic
  uses standard verbs only.

Both verdict sets are proven on the bundled fixtures and
package tests instead.

## Bundled fixtures

- `examples/errorleak-sample-export.json` (2 exchanges):
  `/api/users/{id}` flags `error_leak_observed`
  (stack_trace category); `/api/documents/{id}` is
  `error_generic`.
- `examples/methodmix-sample-export.json` (3 exchanges):
  `/admin/users/{id}` flags `verb_asymmetry` (GET 401,
  HEAD 200); `/api/documents/{id}` flags
  `unusual_method_open` (OPTIONS 200).
