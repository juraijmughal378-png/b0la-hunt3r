#!/bin/sh
# verify-action plan example (2026-12-16): the two BFLA
# proof shapes for `b0la-hunt3r verify-action`.
#
# verify-action is flag-driven — there is no plan file to
# feed it (unlike authz-matrix) — so this script IS the
# plan. Adapt the routes to your own authorised lab;
# the defaults point at a local lab on 127.0.0.1:8888
# that does not exist until you run one.
#
# Prerequisites:
#   - an identities file with an `admin` identity
#     (role: admin) and a low-privilege `bob`
#     (role: user) — see
#     examples/verify-action-identities.example.yaml
#     for the shape, with your own local-lab auth values
#     in a copy kept OUT of version control;
#   - for the read shape, a marker file (0600) holding a
#     canary value only the privileged function serves
#     (e.g. planted with `plant-canary`).
#
# Usage:
#   BIN=./b0la-hunt3r IDENTITIES=./identities.yaml \
#   MARKER_FILE=./admin-canary.txt \
#     sh examples/verify-action-plan.sh [read|state|both]
#
# Exit codes per probe: 0 not confirmed (defended),
# 1 reportable finding (CONFIRMED twice), 2 usage/safety
# refusal (no traffic), 3 inconclusive. This script
# echoes each probe's exit code and itself exits 0 when
# both probes ran (0/1/3), 2 if a probe refused.
set -u

BIN=${BIN:-b0la-hunt3r}
BASE=${BASE:-http://127.0.0.1:8888}
IDENTITIES=${IDENTITIES:-./identities.yaml}
MARKER_FILE=${MARKER_FILE:-./admin-canary.txt}
OUT_DIR=${OUT_DIR:-./evidence}
SHAPE=${1:-both}

run_probe() {
  echo "+ $*"
  "$@"
  code=$?
  echo "exit: $code"
  if [ "$code" -eq 2 ]; then
    echo "probe refused before traffic (see ERROR above)" >&2
    exit 2
  fi
}

# Shape 1 — read proof: a canary marker only the admin
# baseline should serve. CONFIRMED requires the marker
# in bob's response, absent unauthenticated and in the
# reflection control, reproduced on a second clean run.
if [ "$SHAPE" = "read" ] || [ "$SHAPE" = "both" ]; then
  run_probe "$BIN" verify-action \
    --identities "$IDENTITIES" --admin admin --as bob \
    --url "$BASE/admin/users" \
    --marker-file "$MARKER_FILE" \
    --out-dir "$OUT_DIR"
fi

# Shape 2 — state proof: a privileged create whose
# effect is read back as admin. {{marker}} plants a
# fresh canary per leg, so the admin baseline cannot
# contaminate attribution of bob's leg; the restore
# DELETE cleans each leg up and is read-back verified.
# State-changing traffic needs the explicit opt-in.
if [ "$SHAPE" = "state" ] || [ "$SHAPE" = "both" ]; then
  run_probe "$BIN" verify-action \
    --identities "$IDENTITIES" --admin admin --as bob \
    --method POST --url "$BASE/admin/widgets" \
    --body '{"name":"{{marker}}"}' \
    --verify-url "$BASE/admin/widgets-list" \
    --restore-method DELETE \
    --restore-url "$BASE/admin/widgets/{{marker}}" \
    --allow-writes --out-dir "$OUT_DIR"
fi
