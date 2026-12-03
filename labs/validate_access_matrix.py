#!/usr/bin/env python3
"""Validate the expected-access matrix against the saved recordings.

Companion to rebuild_map.py: builds each lab's OwnershipMap from the
saved recordings exactly as rebuild_map does (canaries from the
saved summary, then each identity's 2xx exchanges in label order),
derives the AccessMatrix for the two lab identities, and classifies
every recorded exchange in the saved set with
`verdicts_for_exchange`. Offline — no live lab, no new traffic.

The recordings are overwhelmingly each identity touching its own
objects (plus the public community content both identities were
supposed to read), so the honest expectation is `as_expected`
almost everywhere. Whatever classifies otherwise is printed with
its exchange, exactly as found.

Usage: python3 labs/validate_access_matrix.py [crapi|juice ...]
Writes labs/recordings/<lab>-access-matrix-summary.json (recordings
dir is gitignored; the durable numbers live in DESIGN.md).
"""
from __future__ import annotations

import json
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from b0la_hunt3r.accessmatrix import build_access_matrix, verdicts_for_exchange
from b0la_hunt3r.models import OwnedObject
from b0la_hunt3r.ownership import OwnershipMap
from b0la_hunt3r.recorder import load_exchanges

RECORDINGS_DIR = Path(__file__).resolve().parent / "recordings"
LABELS = ("alice", "bob")


def build_map(lab: str) -> OwnershipMap:
    saved = json.loads(
        (RECORDINGS_DIR / f"{lab}-map-summary.json").read_text(encoding="utf-8")
    )
    ownership = OwnershipMap()
    for entry in saved["objects"]:
        if entry.get("canary_marker"):
            ownership.register(OwnedObject(
                object_id=entry["object_id"],
                owner_label=entry["owner"],
                source_endpoint=entry["source_endpoint"],
                canary_marker=entry["canary_marker"],
            ))
    for label in sorted(LABELS):
        path = RECORDINGS_DIR / f"{lab}-{label}.har.json"
        for exchange in load_exchanges(path):
            if exchange.status < 300:
                ownership.observe(exchange)
    return ownership


def validate(lab: str) -> dict:
    ownership = build_map(lab)
    matrix = build_access_matrix(ownership, identities=list(LABELS))
    expectations = matrix.expectations()
    per_identity = Counter(exp.identity_label for exp in expectations)
    by_basis = Counter(exp.basis for exp in expectations)
    by_expected = Counter(exp.expected for exp in expectations)

    verdict_counts: Counter = Counter()
    flagged: list[dict] = []
    exchanges_seen = 0
    for label in sorted(LABELS):
        path = RECORDINGS_DIR / f"{lab}-{label}.har.json"
        for exchange in load_exchanges(path):
            exchanges_seen += 1
            for verdict in verdicts_for_exchange(matrix, ownership, exchange):
                verdict_counts[verdict.verdict] += 1
                if verdict.verdict != "as_expected":
                    flagged.append({
                        "identity": verdict.identity_label,
                        "object_id": verdict.object_id,
                        "expected": verdict.expected,
                        "verdict": verdict.verdict,
                        "detail": verdict.detail,
                        "exchange": f"{exchange.method} {exchange.url}",
                        "status": exchange.status,
                    })
    result = {
        "lab": lab,
        "objects": len(ownership.all_objects()),
        "identities": list(LABELS),
        "expectations": len(expectations),
        "expectations_per_identity": dict(per_identity),
        "expectations_by_basis": dict(by_basis),
        "expectations_by_expected": dict(by_expected),
        "shared_objects": len(ownership.shared_objects()),
        "exchanges_classified_from": exchanges_seen,
        "verdicts": dict(verdict_counts),
        "flagged": flagged,
    }
    (RECORDINGS_DIR / f"{lab}-access-matrix-summary.json").write_text(
        json.dumps(result, indent=2) + "\n", encoding="utf-8"
    )
    return result


def main() -> int:
    labs = sys.argv[1:] or ["crapi", "juice"]
    for lab in labs:
        r = validate(lab)
        print(f"[{r['lab']}] objects: {r['objects']}, "
              f"expectations: {r['expectations']} "
              f"({r['expectations_per_identity']}), "
              f"by basis: {r['expectations_by_basis']}, "
              f"by expected: {r['expectations_by_expected']}, "
              f"shared objects: {r['shared_objects']}")
        print(f"[{r['lab']}] exchanges in saved set: "
              f"{r['exchanges_classified_from']}, verdicts: {r['verdicts']}")
        for item in r["flagged"]:
            print(f"[{r['lab']}]   {item['verdict']}: "
                  f"{item['identity']} -> object {item['object_id']} "
                  f"(expected {item['expected']}) via "
                  f"{item['exchange']} [{item['status']}]: {item['detail']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
