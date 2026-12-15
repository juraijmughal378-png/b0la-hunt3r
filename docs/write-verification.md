# Write/delete BOLA verification — operator guide

Read BOLA proof is the owner's canary marker in another
identity's response. Write/delete BOLA has no marker in
the response — the object is simply changed or gone.
The proof is therefore the **owner's own view before vs
after** the other identity's write. A bare `200`/`204`
on a write is never proof.

## Safety contract

- Authorised lab/allowlisted targets only (localhost by
  default; `--allow host,host` adds hosts you are
  authorised to test).
- Every state-changing command needs the explicit
  `--allow-writes` opt-in. Without it, nothing is sent.
- Write targets are **canary objects only**: the tool
  refuses unless the owner's pre-state read actually
  contains the registered canary marker. Real user data
  is never a write target.
- A finding is reportable only after a **second clean
  run**. For a delete with no restore, that means
  re-planting a fresh canary and re-running; the first
  confirmation is reported as a candidate (exit 3).
- Restore is attempted when supplied, and cleanup is
  verified by a final owner read. Cleanup failure is
  printed loudly — a leftover canary in a client
  environment is a finding we introduced.

## 1. Plant a canary

```sh
b0la-hunt3r plant-canary \
  --identities identities.yaml --owner alice \
  --allow-writes \
  --create-url http://127.0.0.1:8888/notes \
  --create-body '{"body":"{{marker}}"}' \
  --read-url 'http://127.0.0.1:8888/notes/{{id}}' \
  --marker-file ./alice-canary.txt
```

`{{marker}}` is replaced with a fresh 128-bit marker;
`{{id}}` in the read URL is filled from the create
response's JSON `id`. The marker file (mode 0600) is
written only after the owner read-back proves the
marker is stored. Only the marker's SHA-256 is printed.

## 2. Verify one write/delete

```sh
b0la-hunt3r verify-write \
  --identities identities.yaml --owner alice --as bob \
  --allow-writes \
  --marker-file ./alice-canary.txt \
  --read-url http://127.0.0.1:8888/notes/42 \
  --write-method PUT --write-url http://127.0.0.1:8888/notes/42 \
  --write-body '{"body":"pwned by bob"}' \
  --restore-method PUT --restore-url http://127.0.0.1:8888/notes/42 \
  --restore-body '{"body":"{{marker}}"}' \
  --out-dir ./evidence
```

Exit codes: `0` not confirmed, `1` reportable finding
(confirmed twice, evidence pack in `--out-dir`), `2`
usage/safety refusal, `3` confirmed once (candidate) or
inconclusive.

## 3. Run the authorization matrix

One plan file, every method, one table — the partial
fix (read patched, write/delete forgotten) shows up at
a glance. See `examples/authz-matrix-plan.json`.

```sh
b0la-hunt3r authz-matrix \
  --identities identities.yaml --owner alice --as bob \
  --allow-writes \
  --marker-file ./alice-canary.txt \
  --plan examples/authz-matrix-plan.json \
  --json-out ./matrix.json
```

## Verdicts

| Verdict | Meaning |
|---|---|
| `CONFIRMED` | Owner post-state shows the canary object deleted or its content/marker altered under the other identity's write (canonical hash, volatile fields stripped — a timestamp bump never confirms). |
| `NOT_CONFIRMED` | Owner post-state identical; the write was refused or a no-op. |
| `INCONCLUSIVE` | Pre-state missing/markerless, transport error, or unreadable post-state. Never reported as a finding. |

Finding classes stay separate: `object_read`,
`field_stripped_read`, `object_write`, `object_delete`,
`state_transition`, `cache_leak`.

## Fix guidance carried in evidence packs

Scope the object lookup itself by owner/tenant from the
verified session (data layer, not route), return 404 —
not 403 — for non-owned objects, apply the same scoped
lookup to read, update and delete handlers, and add a
two-user regression test per object endpoint.

## Operator notes

- Plant canary objects as **leaf resources** with no
  dependent records: a vulnerable DELETE may cascade,
  and the tool cannot roll back a target's database.
  Restore/cleanup verification covers the canary object
  itself, not cascaded dependents.
- If the object is mutated by background workers, the
  pre-state stability double-read makes the check
  INCONCLUSIVE and no write is sent. Re-run in a quiet
  window instead of forcing a verdict.
- Matrix plans may mix `"kind": "read"` checks with
  write checks; read checks run the reflection, public
  and cache controls before confirming.
- `--workers N` (2–16) runs matrix checks concurrently
  for speed, but only across **separate** canary
  objects (per-check `marker_file`). Checks against one
  object must stay sequential (`--workers 1`, default),
  or parallel writes corrupt each other's pre/post
  state. The shared rate limiter still bounds traffic.
- Evidence packs include `report.md`, `report.html`,
  `report.sarif`, `evidence-pack.json` and `replay.sh`.
  The replay script warns before re-running a
  destructive write.
- `mutate-plan --owner-id <id> --other-id <id> export.json`
  drafts deterministic ID-swap mutations (path, query,
  header and JSON-body occurrences, boundary-checked,
  capped, deduplicated) from a recording, offline. It is
  a planning aid: mutations are requests to review, not
  findings — proof still requires replay/verify-write
  with controls.
- `evidence-index <packs-dir>` indexes and validates a
  directory of evidence packs; exit 3 if any pack is
  invalid.
