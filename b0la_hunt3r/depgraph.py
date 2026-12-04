"""Resource dependency graph from an OpenAPI spec (apiguard axis).

Off-plan extra, started 2026-12-04 from the second extra-research
session (see the goal's hidden research notes,
`bola-extra-research-20261204.md`). apiguard-cli builds a directed
acyclic graph of producers -> consumers from the spec (`POST
/projects` creates `{id}` -> `GET /projects/{id}/export` consumes
it) and propagates ownership along the edges, reaching nested
routes where isolated scanners score 0%. Our `coverage.py` knows
the operation inventory but not the edges — so this module infers
them, deterministically and offline, from the spec alone.

Rules (both must hold for an edge):

1. **Producer**: an operation whose 2xx response schema declares
   at least one id-like field — a field whose normalised name is
   `id` or `uuid`, or ends in `id` (`order_id`, `postId`,
   `vehicleId`). A `GET` list operation counts too: its items are
   identifiers the caller can then consume (`GET /vehicles` ->
   `GET /vehicle/{vehicleId}/location`).
2. **Consumer**: an operation whose path template has a `{param}`
   segment, and the producer's path starts (segment-wise) with
   the consumer's path up to its first parameter — the shared
   collection prefix (`POST /community/posts` and `GET
   /community/posts/{postId}` share `/community/posts`).
   The parameter must match the producer's id field: same
   normalised name, or a `*id` parameter against an `id`/`uuid`
   field.

`unresolved_consumers` are the parameterised operations no
producer feeds — the places the replay engine (Week 3) cannot
drive identifiers from the spec alone and must learn them from
recorded traffic instead. Nothing here does network I/O.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

from .coverage import spec_operations
from .exposure import declared_field_pairs, response_schema
from .models import DependencyEdge, Operation

_PARAM_RE = re.compile(r"^\{[^/{}]+\}$")
_WRITE_METHODS = ("POST", "PUT", "PATCH")


def _normalise(name: str) -> str:
    """Lowercase, drop `_`/`-`: `vehicleId` -> `vehicleid`,
    `order_id` -> `orderid`, `uuid` -> `uuid`."""
    return re.sub(r"[_-]", "", name).lower()


def _is_id_like(field_name: str) -> bool:
    normalised = _normalise(field_name)
    return normalised in ("id", "uuid") or normalised.endswith("id")


def _segments(path: str) -> list[str]:
    return [segment for segment in path.split("/") if segment != ""]


def _consumer_prefix(operation: Operation) -> list[str] | None:
    """The path segments before the first `{param}` of a
    parameterised operation, or None when it has no parameter."""
    segments = _segments(operation.path)
    for index, segment in enumerate(segments):
        if _PARAM_RE.match(segment):
            return segments[:index]
    return None


def _param_matches(param: str, id_field: str) -> bool:
    """Whether a path parameter is fed by an id field: same
    normalised name, or a `*id` parameter against `id`/`uuid`."""
    param_norm = _normalise(param)
    field_norm = _normalise(id_field)
    if param_norm == field_norm:
        return True
    return param_norm.endswith("id") and field_norm in ("id", "uuid")


def producer_id_fields(spec: dict, operation: Operation) -> set[str]:
    """The id-like field names an operation's 2xx response
    declares (leaf names only — `posts[*].id` counts as `id`)."""
    components = spec.get("components", {}).get("schemas", {})
    schema = response_schema(spec, operation, 200)
    if schema is None:
        return set()
    pairs = declared_field_pairs(schema, components)
    return {name for _, name in pairs if _is_id_like(name)}


def build_dependency_graph(spec: dict) -> "DependencyGraph":
    """The producer -> consumer edges of a spec, plus the
    parameterised operations no producer feeds."""
    operations = spec_operations(spec)
    producers: list[tuple[Operation, set[str]]] = []
    for operation in operations:
        fields = producer_id_fields(spec, operation)
        if fields:
            producers.append((operation, fields))

    edges: list[DependencyEdge] = []
    unresolved: list[Operation] = []
    for consumer in operations:
        prefix = _consumer_prefix(consumer)
        if prefix is None:
            continue
        params = [
            segment[1:-1]
            for segment in _segments(consumer.path)
            if _PARAM_RE.match(segment)
        ]
        found: list[DependencyEdge] = []
        for producer, fields in producers:
            if producer == consumer:
                continue
            producer_segments = _segments(producer.path)
            if producer_segments[: len(prefix)] != prefix:
                continue
            for param in params:
                matches = [f for f in fields if _param_matches(param, f)]
                if matches:
                    found.append(
                        DependencyEdge(
                            producer=producer,
                            consumer=consumer,
                            via="/".join(prefix),
                            id_field=sorted(matches)[0],
                        )
                    )
                    break
        if found:
            edges.extend(found)
        else:
            unresolved.append(consumer)
    edges.sort(key=lambda e: (e.consumer.path, e.consumer.method, e.producer.path))
    return DependencyGraph(edges=edges, unresolved=unresolved)


@dataclass
class DependencyGraph:
    """The inferred producer -> consumer edges of a spec, and the
    parameterised operations no producer feeds."""
    edges: list[DependencyEdge] = field(default_factory=list)
    unresolved: list[Operation] = field(default_factory=list)
