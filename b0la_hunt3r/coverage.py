"""OpenAPI-spec-driven coverage (AuthProbe axis).

Off-plan extra, started 2026-12-03 from the extra-research session
(see ~/workspace/research_notes/bola-extra-research-20261203/report.md,
candidate #4). A crawler only ever sees the endpoints the UI happens
to touch — that crawl-bounded coverage is one of Autorize's holes.
An OpenAPI specification is the app's own inventory of operations:
diffing it against what each identity actually recorded turns "we
tested what we found" into "we know exactly which operations no
identity, or only one identity, ever exercised" — and the
single-identity rows are precisely where cross-identity replay
(Week 3) has ground truth to work with.

This module is the inventory half of that axis, and it is pure:
it parses a spec (JSON, or YAML via the project's existing PyYAML
dependency) into `Operation`s, matches recorded `Exchange`s onto
path templates, and reports per-operation coverage by identity.
Fetching specs and driving traffic stay with the labs and the
Recorder; nothing here does network I/O.

Matching rules (deterministic): an exchange matches an operation
when the method is equal (case-insensitive) and the URL's path
matches the template segment-for-segment, a `{param}` segment
accepting any single non-empty segment. When several templates
match, the winner is the one with the fewest parameters, then the
longest path — literal routes beat parameterised ones.
"""
from __future__ import annotations

import json
import re
from pathlib import Path
from urllib.parse import urlparse

from .models import Exchange, Operation, OperationCoverage

_METHODS = ("get", "post", "put", "patch", "delete", "head", "options")
_PARAM_RE = re.compile(r"^\{[^/{}]+\}$")


def load_spec(path: str | Path) -> dict:
    """Read an OpenAPI specification file (JSON or YAML).

    Raises ValueError when the file does not parse to a mapping
    with a `paths` object — the only part of a spec this module
    consumes.
    """
    text = Path(path).read_text(encoding="utf-8")
    try:
        spec = json.loads(text)
    except ValueError:
        import yaml

        try:
            spec = yaml.safe_load(text)
        except yaml.YAMLError as exc:
            # PyYAML's error embeds a snippet of the offending line
            # (a spec can carry example credentials). Report the
            # position only, as a ValueError the CLI already
            # handles, raised after the except block so the
            # snippet-bearing exception is not chained as context.
            mark = getattr(exc, "problem_mark", None)
            position = (
                f" (line {mark.line + 1}, column {mark.column + 1})"
                if mark is not None
                else ""
            )
            error = ValueError(
                f"{path} is not valid YAML{position}."
            )
        else:
            error = None
        if error is not None:
            raise error
    if not isinstance(spec, dict) or not isinstance(spec.get("paths"), dict):
        raise ValueError(f"{path} is not an OpenAPI spec with a paths object.")
    return spec


def spec_operations(spec: dict) -> list[Operation]:
    """Every operation declared in a parsed spec, sorted by
    (path, method) so inventories are stable and diffable."""
    operations: list[Operation] = []
    for path, item in spec.get("paths", {}).items():
        if not isinstance(item, dict):
            continue
        for method in _METHODS:
            details = item.get(method)
            if isinstance(details, dict):
                operations.append(
                    Operation(
                        method=method.upper(),
                        path=path,
                        operation_id=str(details.get("operationId", "")),
                    )
                )
    return sorted(operations, key=lambda op: (op.path, op.method))


def _segments(path: str) -> list[str]:
    return [segment for segment in path.split("/") if segment != ""]


def _match_rank(operation: Operation, url_path: str) -> tuple[int, int] | None:
    """Rank how well a template matches a concrete path, or None
    when it does not match. Lower is better: fewer parameters
    first, then longer (more specific) paths."""
    template = _segments(operation.path)
    concrete = _segments(url_path)
    if len(template) != len(concrete):
        return None
    params = 0
    for want, got in zip(template, concrete):
        if _PARAM_RE.match(want):
            params += 1
        elif want != got:
            return None
    return (params, -len(operation.path))


def operation_for_url(
    operations: list[Operation], method: str, url: str
) -> Operation | None:
    """The spec operation a concrete request belongs to, or None
    when no template matches — traffic the spec does not declare
    (or a spec that has drifted from the app)."""
    url_path = urlparse(url).path
    best: Operation | None = None
    best_rank: tuple[int, int] | None = None
    for operation in operations:
        if operation.method != method.upper():
            continue
        rank = _match_rank(operation, url_path)
        if rank is not None and (best_rank is None or rank < best_rank):
            best, best_rank = operation, rank
    return best


def coverage_report(
    operations: list[Operation], exchanges: list[Exchange]
) -> list[OperationCoverage]:
    """Per-operation coverage for a set of recordings: which
    identities exercised each operation and how many exchanges
    matched it, in spec (path, method) order. Operations nobody
    hit appear with empty `covered_by` and zero hits."""
    hits: dict[int, int] = {}
    covered_by: dict[int, set[str]] = {}
    for exchange in exchanges:
        operation = operation_for_url(operations, exchange.method, exchange.url)
        if operation is None:
            continue
        key = id(operation)
        hits[key] = hits.get(key, 0) + 1
        covered_by.setdefault(key, set()).add(exchange.identity_label)
    return [
        OperationCoverage(
            operation=operation,
            covered_by=tuple(sorted(covered_by.get(id(operation), ()))),
            hits=hits.get(id(operation), 0),
        )
        for operation in operations
    ]


def uncovered_operations(
    operations: list[Operation], exchanges: list[Exchange]
) -> list[Operation]:
    """The operations no recorded exchange matched — the coverage
    gaps a spec-driven run should drive next."""
    return [
        entry.operation
        for entry in coverage_report(operations, exchanges)
        if entry.hits == 0
    ]
