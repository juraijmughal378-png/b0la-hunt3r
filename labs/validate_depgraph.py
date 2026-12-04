#!/usr/bin/env python3
"""Validate the spec dependency graph against the crAPI spec.

Runs `depgraph.build_dependency_graph` over
`labs/specs/crapi-openapi-spec.json` and prints the edges and the
unresolved consumers. Offline — no live lab, no new traffic.

Juice Shop ships no spec for its main API (its `swagger.yml`
covers only the 1-operation B2B `/orders` endpoint), so there is
no Juice graph to validate.

Usage: python3 labs/validate_depgraph.py
"""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from b0la_hunt3r.coverage import load_spec
from b0la_hunt3r.depgraph import build_dependency_graph

ROOT = Path(__file__).resolve().parent.parent


def main() -> int:
    spec = load_spec(ROOT / "labs" / "specs" / "crapi-openapi-spec.json")
    graph = build_dependency_graph(spec)
    print(f"edges: {len(graph.edges)}")
    for edge in graph.edges:
        print(
            f"  {edge.producer.method} {edge.producer.path} "
            f"--({edge.id_field})--> "
            f"{edge.consumer.method} {edge.consumer.path}"
        )
    print(f"unresolved consumers: {len(graph.unresolved)}")
    for operation in graph.unresolved:
        print(f"  {operation.method} {operation.path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
