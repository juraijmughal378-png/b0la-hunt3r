# Security — threat model for the tool itself

B0LA-HUNT3R handles other people's session material while
testing whether a target protects data. This note states what
the tool stores, what it refuses to store, and where the
remaining risk sits. It describes the current tree
(2026-12-15), including the cross-identity replay engine,
deterministic oracle, write/delete state verification and
evidence packs: markers and tokens are never printed (hashes
only), marker files are 0600, writes require explicit
opt-in plus a proven canary target, and scope allowlists are
checked before any traffic.

## Assets and adversaries

- **Test-account credentials and session tokens** (identities
  YAML, login flows, cookies). Adversary: anyone who obtains a
  recording, report, or repo clone and replays the session.
- **Recorded response bodies**, which may contain the very
  private data the test is about. Adversary: same as above;
  recordings are evidence and must be handled like findings.
- **The target's integrity.** Adversary: the tool itself, if it
  ever sends traffic outside the authorised scope or replays a
  destructive recorded write.

## Recording handling and redaction

- A recording export carries only the exchange fields:
  identity label, method, URL, status, request/response
  bodies. Auth headers and cookies are never written.
- **Header capture is opt-in** (`record --headers`,
  `import-har --headers`, `Recorder.SetHeaderCapture`) and
  stores, per header, the lower-cased name and a presence
  flag. Values are stored **only** for a conservative
  allowlist of policy headers (content-type, cache-control,
  access-control-allow-origin/-credentials/-methods/-headers,
  access-control-expose-headers, origin, accept, vary,
  pragma, expires, and the cross-origin/referrer/HSTS/
  x-content-type-options/x-frame-options/permissions-policy
  directives). Set-Cookie additionally yields attribute
  flags only — Secure/HttpOnly/SameSite category/Path
  presence, Domain presence, Path-is-root, and a
  name-prefix category (`host`/`secure`, or the `-case`
  variants for wrong-case spellings) plus a `session_like`
  boolean, all computed from the cookie name/attributes at
  capture; the cookie name and value are discarded and
  never stored.
  Everything else — Authorization, Cookie, Set-Cookie,
  X-Api-Key, any token header, and any header nobody has
  classified — is presence-only. The allowlist, not a
  denylist, is the property: a novel secret-bearing header is
  redacted by default.
- Deliberately excluded although they look like policy:
  Content-Security-Policy (script nonces), Location
  (reset/presigned tokens), ETag (possible private-content
  hash), WWW-Authenticate, Server/X-Powered-By. CSP is the
  one partial exception since 2026-12-13: like Set-Cookie,
  it yields a category record computed at capture — a
  boolean directive shape (unsafe-inline/eval, wildcard,
  data:/blob:, nonce/hash presence, object-src/base-uri/
  frame-ancestors posture) — while the policy text, nonce
  values and host lists are discarded and never stored.
  The shape is booleans only, so a foreign export cannot
  smuggle text through it; planted nonce text inside a
  shape object is ignored on load and cannot re-export
  (pinned by `internal/recorder/csp_shape_test.go`).
- Sanitisation re-runs at every boundary — capture, export,
  load, HAR import — so a hand-edited or foreign export that
  smuggles a secret value for a non-allowlisted header loses
  it on load and cannot re-export it. Over-long allowlisted
  values (>1024 bytes) drop to presence-only rather than
  being truncated into a misleading policy. Tests pin this
  with planted secrets (`internal/recorder/headers_test.go`),
  including planted cookie name/value/SameSite text, which
  the sanitiser drops or coerces to the `invalid` category.
- Known limits: header *names* are stored (a target encoding
  secrets into header names would leak them — not a
  real-world pattern); URLs and bodies are stored verbatim,
  so a secret in a URL query or JSON body **is** in the
  recording — the `safety-policy` audit flags exactly those
  shapes, and recordings must still be treated as sensitive
  files. Exports are written `0644`; the identities file
  (live tokens) is written `0600` and must never be
  committed.
- Reports and signals name fields, templates, and verdicts —
  not secret values. Secret comparison (safety-policy
  cross-host check) is by SHA-256 hash; values are never
  printed. Evidence packs carry hashes and a redaction
  attestation, per the proof contract.

## Scope guard

- Every request is scope-checked **before** traffic is sent.
  The default allowlist is local labs only (`localhost`,
  `127.0.0.1`, `::1`); anything else must be added explicitly
  by the operator, who is responsible for authorisation.
  An out-of-scope URL errors and nothing is recorded.
- The recorder's HTTP client never uses an environment proxy,
  so lab traffic cannot be silently routed elsewhere.
- Sessions are never mixed: one Recorder per identity, every
  exchange labelled with the identity that produced it.
- The replay engine (Week 3, live) refuses before traffic:
  out-of-scope hosts, same-identity replay, and state-changing
  methods without the explicit `--allow-writes` opt-in.
  Write/delete verification additionally refuses unless the
  owner's pre-state proves the target is a canary object, and
  a pre-state stability double-read blocks judging objects
  mutated by background workers. The `safety-policy` audit
  remains the offline pre-flight gate for recordings.
- Canary markers are 128-bit secrets: stored only in the
  marker file (mode 0600, written after read-back
  verification), printed only as SHA-256, masked in traces,
  evidence packs, SARIF and HTML reports. Recorded
  idempotency/request-id/conditional headers are stripped
  before replay so a server cannot treat the other
  identity's replay as the owner's duplicate.

## Dependency / supply-chain note

- The Go module has exactly **one** direct dependency:
  `gopkg.in/yaml.v3 v3.0.1` (identities/login YAML parsing),
  pinned in `go.mod`/`go.sum`. `go list -m all` additionally
  shows `gopkg.in/check.v1`, yaml.v3's test-only dependency —
  it is not imported by any shipped package.
- `go mod verify` passes ("all modules verified",
  2026-12-10). Everything else is the Go standard library.
- The Python reference implementation remains in-tree; it is
  not part of the Go binary's supply chain.
- Policy: a new dependency needs a reason the standard
  library cannot serve, a pinned version, and a line in this
  note. Prefer deleting the yaml dependency over adding a
  second one if the config format ever simplifies.

## Operator rules that follow from the model

1. Treat recordings, HAR captures, and identities files as
   secrets; keep them out of git and out of shared reports.
2. Opt into `--headers` when cache/CORS/hardening/cookie verdicts matter; the
   default recording stays header-free.
3. Only allowlist hosts you own or hold written authorisation
   to test.
4. Treat marker files as secrets; a leaked marker lets
   anyone forge canary proof.
5. Rotate any credential that `safety-policy` shows in a URL
   or sent to multiple hosts — it has already been exposed
   to logs.
