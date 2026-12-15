# Write/delete verification — local lab evidence (2026-12-15)

Scope: in-process httptest lab (notes API, /vuln without
ownership checks, /safe enforcing them). Live crAPI /
Juice Shop were NOT running in the build environment
(no docker/podman), so no live-lab claim is made here.

Verified end-to-end through the CLI:
- plant-canary creates + read-back verifies, marker file
  0600, raw marker never printed; failure paths (create
  500, read-back mismatch, missing id, existing marker
  file) save no marker file.
- verify-write PUT on /vuln: CONFIRMED twice with
  restore, REPORTABLE object_write, evidence pack
  (JSON/Markdown/HTML/SARIF/replay.sh) validates against
  proof-contract.
- verify-write PUT on /safe: NOT_CONFIRMED, exit 0.
- verify-write DELETE without restore: CONFIRMED once,
  CANDIDATE exit 3; DELETE with restore: reportable
  object_delete.
- GraphQL mutation delete: CONFIRMED candidate.
- authz-matrix: PUT reportable + DELETE candidate in
  one matrix; read check object_read reportable;
  --workers 3 across separate canaries keeps plan order;
  finding store dedupes across runs (NEW then known).
- Oracle controls: reflection/public/cache downgrades
  for canary AND private-value proof (private-value gap
  found by hardening tests and fixed same day);
  pre-state stability double-read blocks judging
  background-mutated objects; soft-delete classified
  object_delete; volatile-only changes never confirm.

Remaining: plant + confirm on live crAPI/Juice Shop
once labs are up (recipes: `lab-recipes` command).
