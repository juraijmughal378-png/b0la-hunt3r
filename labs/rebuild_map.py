#!/usr/bin/env python3
"""Rebuild the lab OwnershipMaps offline from the saved recordings.

Companion to seed_and_record.py / record_coverage.py: those drive the
live labs and save HAR-style recordings plus a map summary. This tool
needs no live lab — it replays the saved recordings through the
current OwnershipMap (canaries first, taken from the saved summary;
then each identity's 2xx exchanges in label order, exactly as
build_map does) and reports the conflict picture under the current
conflict semantics, next to the count the saved summary recorded.

Usage: python3 labs/rebuild_map.py [crapi|juice ...]   (default: both)
Writes labs/recordings/<lab>-map-summary-v2.json (recordings dir is
gitignored; the durable write-up lives in docs/lab-ownership-findings.md).
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from b0la_hunt3r.models import OwnedObject
from b0la_hunt3r.ownership import OwnershipMap
from b0la_hunt3r.recorder import load_exchanges

RECORDINGS_DIR = Path(__file__).resolve().parent / "recordings"
LABELS = ("alice", "bob")


def rebuild(lab: str) -> dict:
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
    ambiguous = ownership.ambiguous_ids()
    shared = ownership.shared_objects()
    conflicts = ownership.conflicts()
    result = {
        "lab": lab,
        "objects": len(ownership.all_objects()),
        "conflicts_before": len(saved.get("conflicts", [])),
        "true_conflicts_now": len(conflicts),
        "true_conflicts": [list(c) for c in conflicts],
        "conflicts_on_shared_ids": sum(
            1 for object_id, _, _ in conflicts if ownership.is_shared(object_id)
        ),
        "shared_objects_now": len(shared),
        "shared_objects": [
            {
                "object_id": obj.object_id,
                "owner": obj.owner_label,
                "source_endpoint": obj.source_endpoint,
            }
            for obj in shared
        ],
        "ambiguous_ids_now": len(ambiguous),
        "ambiguous_ids": {
            oid: [list(pair) for pair in pairs]
            for oid, pairs in ambiguous.items()
        },
    }
    (RECORDINGS_DIR / f"{lab}-map-summary-v2.json").write_text(
        json.dumps(result, indent=2) + "\n", encoding="utf-8"
    )
    return result


def main() -> int:
    labs = sys.argv[1:] or ["crapi", "juice"]
    for lab in labs:
        r = rebuild(lab)
        print(f"[{r['lab']}] objects: {r['objects']}, "
              f"conflicts before: {r['conflicts_before']}, "
              f"true conflicts now: {r['true_conflicts_now']} "
              f"({r['conflicts_on_shared_ids']} on shared/public IDs), "
              f"shared objects now: {r['shared_objects_now']}, "
              f"ambiguous bare IDs now: {r['ambiguous_ids_now']}")
        for conflict in r["true_conflicts"]:
            print(f"[{r['lab']}]   true conflict: {conflict}")
        for oid, pairs in r["ambiguous_ids"].items():
            print(f"[{r['lab']}]   ambiguous ID {oid}: {pairs}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
