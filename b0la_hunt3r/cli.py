"""B0LA-HUNT3R command-line entry point.

Front end for the built modules. The Week 1 behaviour is unchanged:
with no arguments the banner and a status summary print; a bare
target argument is scope-checked and refused with exit 2 when it is
out of scope. On top of that, subcommands wire the library modules
into one-command flows:

    validate-config <file>     check an identities YAML file
    analyze <export.json> [...]  ownership map + access matrix +
                               verdicts over recorded traffic
    coverage --spec <spec.json> <export.json> [...]
                               spec coverage of the recordings

The mass-assignment prober (`massassign.py`) deliberately has no
subcommand: it consumes a *recorded* update `Exchange` — method, URL
and the original JSON body of an identity's own update — and no set
of CLI flags can supply that body honestly (see DESIGN.md, "CLI").
"""
from __future__ import annotations

import argparse
import sys
from collections import Counter

from . import __version__
from .accessmatrix import build_access_matrix, verdicts_for_exchange
from .coverage import coverage_report, load_spec, spec_operations
from .identities import IdentityConfigError, load_identities
from .models import Exchange
from .ownership import OwnershipMap
from .recorder import load_exchanges
from .scope import OutOfScopeError, Scope

BANNER = r"""
 ____   ___  _        _       _   _ _   _ _   _ _____ _____ ____
| __ ) / _ \| |      / \     | | | | | | | \ | |_   _|___ /|  _ \
|  _ \| | | | |     / _ \    | |_| | | | |  \| | | |   |_ \| |_) |
| |_) | |_| | |___ / ___ \   |  _  | |_| | |\  | | |  ___) |  _ <
|____/ \___/|_____/_/   \_\  |_| |_|\___/|_| \_| |_| |____/|_| \_\
        verification-first BOLA hunter — no finding without proof
"""

_COMMANDS = ("validate-config", "analyze", "coverage")


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] in _COMMANDS:
        args = _command_parser().parse_args(argv)
        return args.func(args)
    return _legacy_main(argv)


def _legacy_main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        prog="b0la-hunt3r",
        description=__doc__,
        epilog=(
            "subcommands: validate-config, analyze, coverage "
            "(run `b0la-hunt3r <subcommand> --help` for details)"
        ),
    )
    parser.add_argument(
        "--version", action="version", version=f"B0LA-HUNT3R {__version__}"
    )
    parser.add_argument("target", nargs="?", help="Target base URL (must be in scope)")
    args = parser.parse_args(argv)

    print(BANNER)
    if not args.target:
        print("Status: recorder, ownership map, session values, mass-assignment")
        print("prober, spec coverage and the access matrix are built and wired")
        print("into the subcommands below. The cross-identity replay engine")
        print("lands in Week 3; the Oracle in Week 4 (see DESIGN.md).")
        print()
        print("Usage:")
        print("  b0la-hunt3r <target-url>                  scope-check a target")
        print("  b0la-hunt3r validate-config <file>        check an identities file")
        print("  b0la-hunt3r analyze <export.json> [...]   map + matrix + verdicts")
        print("  b0la-hunt3r coverage --spec <spec.json> <export.json> [...]")
        print()
        print("Try the bundled sample:  b0la-hunt3r analyze examples/sample-export.json")
        return 0

    try:
        Scope().check(args.target)
    except OutOfScopeError as exc:
        print(f"REFUSED: {exc}", file=sys.stderr)
        return 2
    print(f"Target in scope: {args.target}")
    print("Scope check only — record traffic with the Recorder (see labs/),")
    print("then run `b0la-hunt3r analyze <export.json>` over the export.")
    return 0


def _command_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="b0la-hunt3r", description=__doc__)
    parser.add_argument(
        "--version", action="version", version=f"B0LA-HUNT3R {__version__}"
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    validate = subparsers.add_parser(
        "validate-config",
        help="Check an identities YAML file (labels and auth-material "
        "names only; values are never printed).",
    )
    validate.add_argument("file", help="Path to the identities YAML file")
    validate.set_defaults(func=_cmd_validate_config)

    analyze = subparsers.add_parser(
        "analyze",
        help="Build the ownership map and access matrix from recorded "
        "exports and classify every exchange.",
    )
    analyze.add_argument(
        "exports", nargs="+", help="Recorder export JSON file(s)"
    )
    analyze.set_defaults(func=_cmd_analyze)

    coverage = subparsers.add_parser(
        "coverage",
        help="Diff an OpenAPI spec's operations against recorded exports.",
    )
    coverage.add_argument(
        "--spec", required=True, help="OpenAPI spec file (JSON or YAML)"
    )
    coverage.add_argument(
        "exports", nargs="+", help="Recorder export JSON file(s)"
    )
    coverage.set_defaults(func=_cmd_coverage)
    return parser


def _load_exports(paths: list[str]) -> list[Exchange] | None:
    """Load every export file; print the error and return None on the
    first file that cannot be read as a Recorder export."""
    exchanges: list[Exchange] = []
    for path in paths:
        try:
            exchanges.extend(load_exchanges(path))
        except (OSError, ValueError) as exc:
            print(f"ERROR: cannot read export {path}: {exc}", file=sys.stderr)
            return None
    return exchanges


def _cmd_validate_config(args: argparse.Namespace) -> int:
    try:
        identities = load_identities(args.file)
    except IdentityConfigError as exc:
        print(f"INVALID CONFIG: {exc}", file=sys.stderr)
        return 2
    print(f"Config OK: {args.file}")
    print(f"  identities: {len(identities)}")
    for identity in identities:
        headers = ", ".join(sorted(identity.auth_headers)) or "(none)"
        cookies = ", ".join(sorted(identity.cookies)) or "(none)"
        print(
            f"  - {identity.label}: auth header names [{headers}], "
            f"cookie names [{cookies}]"
        )
    print("  (names only — auth values are never printed)")
    return 0


def _cmd_analyze(args: argparse.Namespace) -> int:
    exchanges = _load_exports(args.exports)
    if exchanges is None:
        return 2
    if not exchanges:
        print("ERROR: the exports contain no exchanges.", file=sys.stderr)
        return 2

    ownership = OwnershipMap()
    for exchange in exchanges:
        ownership.observe(exchange)
    matrix = build_access_matrix(ownership)
    verdicts = [
        (exchange, verdict)
        for exchange in exchanges
        for verdict in verdicts_for_exchange(matrix, ownership, exchange)
    ]

    labels: list[str] = []
    for exchange in exchanges:
        if exchange.identity_label not in labels:
            labels.append(exchange.identity_label)

    print("B0LA-HUNT3R analysis")
    print(f"  exports: {len(args.exports)} file(s), {len(exchanges)} exchanges")
    print(f"  identities seen: {', '.join(labels)}")
    print()
    print("Ownership map")
    objects = ownership.all_objects()
    print(f"  objects: {len(objects)}")
    for label in labels:
        owned = ownership.objects_owned_by(label)
        if owned:
            print(f"    {label}: {len(owned)} objects")
    conflicts = ownership.conflicts()
    print(f"  true conflicts: {len(conflicts)}")
    for object_id, kept_owner, rejected_owner in conflicts:
        print(
            f"    object {object_id}: owner {kept_owner} kept, "
            f"also claimed by {rejected_owner}"
        )
    print(f"  shared objects: {len(ownership.shared_objects())}")
    print(f"  ambiguous bare IDs: {len(ownership.ambiguous_ids())}")
    print()
    print("Access matrix")
    expectations = matrix.expectations()
    allowed = sum(1 for exp in expectations if exp.expected == "allowed")
    print(
        f"  expectations: {len(expectations)} "
        f"(allowed {allowed}, denied {len(expectations) - allowed})"
    )
    print()
    counts = Counter(verdict.verdict for _, verdict in verdicts)
    print("Verdicts")
    for name in ("as_expected", "inconclusive", "policy_violation"):
        print(f"  {name}: {counts.get(name, 0)}")
    flagged = [
        (exchange, verdict)
        for exchange, verdict in verdicts
        if verdict.verdict != "as_expected"
    ]
    if flagged:
        print()
        print("Flagged verdicts (policy_violation and inconclusive, in full)")
        for exchange, verdict in flagged:
            print(
                f"  [{verdict.verdict}] {verdict.identity_label} -> "
                f"object {verdict.object_id} (expected {verdict.expected})"
            )
            print(
                f"      {exchange.method} {exchange.url} "
                f"-> HTTP {exchange.status}"
            )
            print(f"      {verdict.detail}")
    return 0


def _cmd_coverage(args: argparse.Namespace) -> int:
    try:
        spec = load_spec(args.spec)
    except (OSError, ValueError) as exc:
        print(f"ERROR: cannot read spec {args.spec}: {exc}", file=sys.stderr)
        return 2
    exchanges = _load_exports(args.exports)
    if exchanges is None:
        return 2

    operations = spec_operations(spec)
    report = coverage_report(operations, exchanges)
    covered = [entry for entry in report if entry.hits > 0]
    uncovered = [entry for entry in report if entry.hits == 0]
    labels = sorted({exchange.identity_label for exchange in exchanges})

    print(f"Coverage against {args.spec}")
    print(f"  operations in spec: {len(operations)}")
    print(f"  covered: {len(covered)}   uncovered: {len(uncovered)}")
    print("  by identity:")
    for label in labels:
        hits = sum(1 for entry in report if label in entry.covered_by)
        print(f"    {label}: {hits} operations")
    if uncovered:
        print("  uncovered operations:")
        for entry in uncovered:
            operation = entry.operation
            suffix = f" ({operation.operation_id})" if operation.operation_id else ""
            print(f"    {operation.method} {operation.path}{suffix}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
