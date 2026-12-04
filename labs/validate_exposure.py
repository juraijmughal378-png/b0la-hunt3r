#!/usr/bin/env python3
"""Validate the excessive data exposure detector on saved recordings.

Runs `exposure.scan_exchanges` over each lab's saved Recorder
exports. crAPI has a spec (`labs/specs/crapi-openapi-spec.json`),
so its scan reports both undeclared and sensitive fields; Juice
Shop has no spec on file, so its scan is sensitive-name only
(`declared=None` on every finding).

Offline — no live lab, no new traffic. Findings name field paths
only; no response value is ever printed.

Usage: python3 labs/validate_exposure.py [crapi|juice ...]
"""
from __future__ import annotations

import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from b0la_hunt3r.coverage import load_spec
from b0la_hunt3r.exposure import scan_exchanges
from b0la_hunt3r.recorder import load_exchanges

ROOT = Path(__file__).resolve().parent.parent
RECORDINGS_DIR = ROOT / "labs" / "recordings"
LABELS = ("alice", "bob")
SPECS = {"crapi": ROOT / "labs" / "specs" / "crapi-openapi-spec.json"}


def validate(lab: str) -> int:
    exchanges = []
    for label in LABELS:
        exchanges.extend(load_exchanges(RECORDINGS_DIR / f"{lab}-{label}.har.json"))
    spec = load_spec(SPECS[lab]) if lab in SPECS else None
    report = scan_exchanges(exchanges, spec)
    print(f"== {lab} ==")
    print(f"  exchanges: {len(exchanges)} (scanned {report.scanned}, "
          f"skipped non-2xx {report.skipped_non_2xx}, "
          f"skipped non-JSON {report.skipped_non_json})")
    print(f"  operations without a declared response schema: "
          f"{len(report.operations_without_schema)}")
    for operation in report.operations_without_schema:
        print(f"    {operation}")
    counts = Counter(finding.kind for finding in report.findings)
    print(f"  findings: {len(report.findings)} "
          f"(undeclared_field {counts.get('undeclared_field', 0)}, "
          f"sensitive_field {counts.get('sensitive_field', 0)})")
    for finding in report.findings:
        declared = {True: "declared", False: "UNDECLARED", None: "unknown"}[
            finding.declared
        ]
        print(f"    [{finding.kind}] {finding.operation} "
              f"{finding.field_path} ({declared}; "
              f"seen by {', '.join(finding.identities)}, "
              f"x{finding.occurrences})")
    return len(report.findings)


def main(argv: list[str]) -> int:
    labs = argv[1:] or ["crapi", "juice"]
    total = 0
    for lab in labs:
        total += validate(lab)
    print(f"TOTAL FINDINGS: {total}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
