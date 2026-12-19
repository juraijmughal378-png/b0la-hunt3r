# GraphQL controlled-lab proof — 2026-12-19

Self-built loopback GraphQL lab (`go/internal/gqllab`,
CLI 188 `gql-live`). This record proves engine judging
of GraphQL shapes over HTTP. It is NOT a result about
crAPI, Juice Shop, or any third-party product; those
labs defended delete attempts and expose no suitable
GraphQL object surface.

## Observed (local run, 2026-12-19)

- vulnerable: document / node / viewer.documents
  CONFIRMED object_read, reportable, 2 reproductions;
  deleteDocument CONFIRMED object_delete, 2 runs,
  cleanup verified. Suite ~5 ms.
- defended: all paths NOT_CONFIRMED (soft-200
  data:null + FORBIDDEN not flagged), delete
  NOT_CONFIRMED, state intact, cleanup verified.
- partial: document + viewer NOT_CONFIRMED (fixed);
  node + deleteDocument CONFIRMED (forgotten paths).

Reproduce: `b0la-hunt3r gql-live --mode <mode> [--json]`.
Raw canary markers never appear in output (hash only).
