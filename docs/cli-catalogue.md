# CLI catalogue

Generated from the binary usage output on 2026-12-12. Inventory commands are offline over Recorder exports and emit signals, not findings. See `usage-signals-reports.md` for the report workflow.

```text
Usage:
  b0la-hunt3r <target-url>                  scope-check a target
  b0la-hunt3r validate-config <file>        check an identities file
  b0la-hunt3r login --flows <f> --creds <c> --out <identities.yaml>
  b0la-hunt3r record --flows <f> --creds <c> --out-dir <dir> [--seeds-file <file>] [--workers N] [--headers] <url> [...]
  b0la-hunt3r analyze <export.json> [...]   map + matrix + verdicts
  b0la-hunt3r coverage --spec <spec.json> <export.json> [...]
  b0la-hunt3r exposure --spec <spec.json> <export.json> [...]
  b0la-hunt3r jwt-claims <identities.yaml>
  b0la-hunt3r depgraph --spec <spec.json>
  b0la-hunt3r import-har <file.har> --as <label> --out <export.json> [--headers]
  b0la-hunt3r ids <export.json> [...]
  b0la-hunt3r spec-security --spec <spec.json>
  b0la-hunt3r auth-asym --spec <spec.json>
  b0la-hunt3r xloc <export.json> [...]
  b0la-hunt3r existoracle <export.json> [...]
  b0la-hunt3r grants <export.json> [...]
  b0la-hunt3r secondpath <export.json> [...]
  b0la-hunt3r bulk --spec <spec.json> <export.json> [...]
  b0la-hunt3r actionlevel <export.json> [...]
  b0la-hunt3r shadow --spec <spec.json> <export.json> [...]
  b0la-hunt3r versiondrift <export.json> [...]
  b0la-hunt3r adminpath <export.json> [...]
  b0la-hunt3r fieldvis <export.json> [...]
  b0la-hunt3r tenantid <export.json> [...]
  b0la-hunt3r redirect <export.json> [...]
  b0la-hunt3r enumeration <export.json> [...]
  b0la-hunt3r errorleak <export.json> [...]
  b0la-hunt3r methodmix <export.json> [...]
  b0la-hunt3r chainleak <export.json> [...]
  b0la-hunt3r workflow <export.json> [...]
  b0la-hunt3r rebind <export.json> [...]
  b0la-hunt3r graphql <export.json> [...]
  b0la-hunt3r websocket <export.json> [...]
  b0la-hunt3r recovery <export.json> [...]
  b0la-hunt3r upload <export.json> [...]
  b0la-hunt3r login-throttle <export.json> [...]
  b0la-hunt3r ssrf <export.json> [...]
  b0la-hunt3r debugpath <export.json> [...]
  b0la-hunt3r xxe <export.json> [...]
  b0la-hunt3r cors-preflight <export.json> [...]
  b0la-hunt3r sensitive-file <export.json> [...]
  b0la-hunt3r cache-deception <export.json> [...]
  b0la-hunt3r oauth <export.json> [...]
  b0la-hunt3r jwt-alg <export.json> [...]
  b0la-hunt3r host-inject <export.json> [...]
  b0la-hunt3r proto-pollution <export.json> [...]
  b0la-hunt3r safety-policy [--allow <host,host>] <export.json> [...]
  b0la-hunt3r signals [--spec <spec.json>] [--json] [--sarif <report.sarif>] [--md <report.md>] [--html <report.html>] [--calibration <label=truth.json:signals.json>] <export.json> [...]
  b0la-hunt3r proof-contract <pack.json>
  b0la-hunt3r calibrate <truth.json> <signals.json>
  b0la-hunt3r api-cost <export.json> [...]
  b0la-hunt3r webhook <export.json> [...]
  b0la-hunt3r signed-url <export.json> [...]
  b0la-hunt3r header-policy <export.json> [...]
  b0la-hunt3r api-key-leak <export.json> [...]
  b0la-hunt3r deserial <export.json> [...]
  b0la-hunt3r zombie-api <export.json> [...]
  b0la-hunt3r business-flow <export.json> [...]
  b0la-hunt3r pageable <export.json> [...]
  b0la-hunt3r pii-leak <export.json> [...]
  b0la-hunt3r search-filter <export.json> [...]
  b0la-hunt3r race-guard <export.json> [...]
  b0la-hunt3r amplify <export.json> [...]
  b0la-hunt3r path-norm <export.json> [...]
  b0la-hunt3r csrf-guard <export.json> [...]
  b0la-hunt3r cache-poison <export.json> [...]
  b0la-hunt3r hpp <export.json> [...]
  b0la-hunt3r grpc-guard <export.json> [...]
  b0la-hunt3r soap-guard <export.json> [...]
  b0la-hunt3r rate-limit <export.json> [...]
  b0la-hunt3r session-fix <export.json> [...]
  b0la-hunt3r inject-mark <export.json> [...]
  b0la-hunt3r method-override <export.json> [...]
  b0la-hunt3r param-type <export.json> [...]
  b0la-hunt3r sri <export.json> [...]
  b0la-hunt3r login-form <export.json> [...]
  b0la-hunt3r frame-guard <export.json> [...]
  b0la-hunt3r referrer-leak <export.json> [...]
  b0la-hunt3r cookie-prefix <export.json> [...]
  b0la-hunt3r bench [--iterations N] [--spec <spec.json>] <export.json> [...]

Try the bundled sample:  b0la-hunt3r analyze examples/sample-export.json
```
