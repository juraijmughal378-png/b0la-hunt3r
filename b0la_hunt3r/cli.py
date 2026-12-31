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
    exposure --spec <spec.json> <export.json> [...]
                               excessive data exposure in responses
    jwt-claims <identities.yaml>
                               passive JWT claim inventory per identity
    depgraph --spec <spec.json>
                               producer -> consumer edges from the spec
    import-har <file.har> --as <label> --out <export.json>
                               convert a HAR capture (browser/proxy)
                               into a Recorder export for one identity
    ids <export.json> [...]    identifier-format profile per endpoint
                               family (sequential / uuid / token, …)
    spec-security --spec <spec.json>
                               declared-authentication inventory:
                               secured / public / global / undeclared
                               per operation, plus scheme definitions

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
from .depgraph import build_dependency_graph
from .exposure import scan_exchanges
from .identities import IdentityConfigError, load_identities
from .idanalysis import profile_families
from .jwtclaims import compare_inventories, inventory_for_identity
from .models import Exchange, redacted_url
from .ownership import OwnershipMap
from .recorder import dump_exchanges, load_exchanges, load_har
from .scope import OutOfScopeError, Scope
from .specsecurity import (
    dangling_scheme_references,
    security_schemes,
    spec_security_inventory,
)

BANNER = r"""
 ____   ___  _        _       _   _ _   _ _   _ _____ _____ ____
| __ ) / _ \| |      / \     | | | | | | | \ | |_   _|___ /|  _ \
|  _ \| | | | |     / _ \    | |_| | | | |  \| | | |   |_ \| |_) |
| |_) | |_| | |___ / ___ \   |  _  | |_| | |\  | | |  ___) |  _ <
|____/ \___/|_____/_/   \_\  |_| |_|\___/|_| \_| |_| |____/|_| \_\
        verification-first BOLA hunter — no finding without proof
"""

_COMMANDS = ("validate-config", "analyze", "coverage", "exposure", "jwt-claims", "depgraph", "import-har", "ids", "spec-security")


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
            "subcommands: validate-config, analyze, coverage, exposure, "
            "jwt-claims, depgraph, import-har, ids, spec-security "
            "(run `b0la-hunt3r "
            "<subcommand> --help` "
            "for details)"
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
        print("prober, spec coverage, the access matrix, the exposure")
        print("detector, the JWT claim inventory and the spec dependency")
        print("graph are built and wired into the subcommands below. The")
        print("cross-identity replay engine lands in Week 3; the Oracle in")
        print("Week 4 (see DESIGN.md).")
        print()
        print("Usage:")
        print("  b0la-hunt3r <target-url>                  scope-check a target")
        print("  b0la-hunt3r validate-config <file>        check an identities file")
        print("  b0la-hunt3r analyze <export.json> [...]   map + matrix + verdicts")
        print("  b0la-hunt3r coverage --spec <spec.json> <export.json> [...]")
        print("  b0la-hunt3r exposure --spec <spec.json> <export.json> [...]")
        print("  b0la-hunt3r jwt-claims <identities.yaml>")
        print("  b0la-hunt3r depgraph --spec <spec.json>")
        print("  b0la-hunt3r import-har <file.har> --as <label> --out <export.json>")
        print("  b0la-hunt3r ids <export.json> [...]")
        print("  b0la-hunt3r spec-security --spec <spec.json>")
        print()
        print("Try the bundled sample:  b0la-hunt3r analyze examples/sample-export.json")
        return 0

    try:
        Scope().check(args.target)
    except OutOfScopeError as exc:
        print(f"REFUSED: {exc}", file=sys.stderr)
        return 2
    # Echo the target redacted: userinfo/query credentials in a
    # pasted target URL must not land in terminal logs. A bare
    # host[:port] target keeps its exact shape.
    if "://" in args.target:
        display_target = redacted_url(args.target)
    else:
        display_target = redacted_url(f"http://{args.target}").removeprefix(
            "http://"
        )
    print(f"Target in scope: {display_target}")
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

    exposure = subparsers.add_parser(
        "exposure",
        help="Scan recorded exports for excessive data exposure: "
        "response fields the spec never declares, and sensitive-named "
        "fields. Field paths only — values are never printed.",
    )
    exposure.add_argument(
        "--spec", required=True, help="OpenAPI spec file (JSON or YAML)"
    )
    exposure.add_argument(
        "exports", nargs="+", help="Recorder export JSON file(s)"
    )
    exposure.set_defaults(func=_cmd_exposure)

    jwt_claims = subparsers.add_parser(
        "jwt-claims",
        help="Passive JWT claim inventory per identity: claim names and "
        "types only, never values. Compares claim sets across identities.",
    )
    jwt_claims.add_argument("file", help="Path to the identities YAML file")
    jwt_claims.set_defaults(func=_cmd_jwt_claims)

    depgraph = subparsers.add_parser(
        "depgraph",
        help="Infer the producer -> consumer dependency graph from an "
        "OpenAPI spec, and list the parameterised operations no "
        "producer feeds.",
    )
    depgraph.add_argument(
        "--spec", required=True, help="OpenAPI spec file (JSON or YAML)"
    )
    depgraph.set_defaults(func=_cmd_depgraph)

    import_har = subparsers.add_parser(
        "import-har",
        help="Convert a HAR capture (Chrome DevTools, Burp, mitmproxy) "
        "into a Recorder export for one identity. The capture's headers "
        "and cookies are dropped, never stored.",
    )
    import_har.add_argument("file", help="Path to the .har file")
    import_har.add_argument(
        "--as", dest="label", required=True,
        help="Identity label to stamp on every imported exchange — "
        "the account that produced the capture",
    )
    import_har.add_argument(
        "--out", required=True, help="Where to write the Recorder export"
    )
    import_har.set_defaults(func=_cmd_import_har)

    ids = subparsers.add_parser(
        "ids",
        help="Identifier-format profile per endpoint family from "
        "recorded exports: which families use enumerable sequential "
        "IDs, which use unguessable ones. Descriptive statistics "
        "only — a profile is context, never a finding.",
    )
    ids.add_argument(
        "exports", nargs="+", help="Recorder export JSON file(s)"
    )
    ids.set_defaults(func=_cmd_ids)

    spec_security = subparsers.add_parser(
        "spec-security",
        help="Declared-authentication inventory of an OpenAPI spec: "
        "scheme definitions, and each operation's state — secured, "
        "explicitly public, covered by the global requirement, or "
        "undeclared anywhere.",
    )
    spec_security.add_argument(
        "--spec", required=True, help="OpenAPI spec file (JSON or YAML)"
    )
    spec_security.set_defaults(func=_cmd_spec_security)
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
                f"      {exchange.method} {redacted_url(exchange.url)} "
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


def _cmd_exposure(args: argparse.Namespace) -> int:
    try:
        spec = load_spec(args.spec)
    except (OSError, ValueError) as exc:
        print(f"ERROR: cannot read spec {args.spec}: {exc}", file=sys.stderr)
        return 2
    exchanges = _load_exports(args.exports)
    if exchanges is None:
        return 2

    report = scan_exchanges(exchanges, spec)
    counts = Counter(finding.kind for finding in report.findings)
    print(f"Exposure scan against {args.spec}")
    print(
        f"  exchanges: {len(exchanges)} (scanned {report.scanned}, "
        f"skipped non-2xx {report.skipped_non_2xx}, "
        f"skipped non-JSON {report.skipped_non_json})"
    )
    print(
        "  operations without a declared response schema: "
        f"{len(report.operations_without_schema)}"
    )
    for operation in report.operations_without_schema:
        print(f"    {operation}")
    print(
        f"  findings: {len(report.findings)} "
        f"(undeclared_field {counts.get('undeclared_field', 0)}, "
        f"sensitive_field {counts.get('sensitive_field', 0)})"
    )
    for finding in report.findings:
        declared = {True: "declared", False: "UNDECLARED", None: "unknown"}[
            finding.declared
        ]
        print(
            f"  [{finding.kind}] {finding.operation} {finding.field_path} "
            f"({declared}; seen by {', '.join(finding.identities)}, "
            f"x{finding.occurrences})"
        )
    return 0


def _cmd_jwt_claims(args: argparse.Namespace) -> int:
    try:
        identities = load_identities(args.file)
    except IdentityConfigError as exc:
        print(f"INVALID CONFIG: {exc}", file=sys.stderr)
        return 2
    inventories = []
    for identity in identities:
        inventory = inventory_for_identity(identity)
        if inventory is None:
            print(f"  - {identity.label}: no parseable JWT carried")
            continue
        inventories.append(inventory)
        names = ", ".join(name for name, _ in inventory.claims)
        print(f"  - {identity.label}: alg {inventory.algorithm or '(none)'}, "
              f"expiry {'yes' if inventory.has_expiry else 'NO'}")
        print(f"      claims: {names}")
        if inventory.authz_claims:
            print(f"      authorisation-weight claims: {', '.join(inventory.authz_claims)}")
        if inventory.id_claims:
            print(f"      identifying claims: {', '.join(inventory.id_claims)}")
    if len(inventories) >= 2:
        compared = compare_inventories(inventories)
        print("  cross-identity comparison:")
        print(
            "    differing claims: "
            + (", ".join(compared["differing_claims"]) or "(none)")
        )
        print(
            "    shared authorisation-weight claims: "
            + (", ".join(compared["shared_authz_claims"]) or "(none)")
        )
        print(
            "    tokens without expiry: "
            + (", ".join(compared["no_expiry"]) or "(none)")
        )
    print("  (claim names and types only — token values are never printed)")
    return 0


def _cmd_depgraph(args: argparse.Namespace) -> int:
    try:
        spec = load_spec(args.spec)
    except (OSError, ValueError) as exc:
        print(f"ERROR: cannot read spec {args.spec}: {exc}", file=sys.stderr)
        return 2
    graph = build_dependency_graph(spec)
    print(f"Dependency graph for {args.spec}")
    print(f"  edges: {len(graph.edges)}")
    for edge in graph.edges:
        print(
            f"  {edge.producer.method} {edge.producer.path} "
            f"--({edge.id_field})--> "
            f"{edge.consumer.method} {edge.consumer.path}"
        )
    print(f"  unresolved consumers: {len(graph.unresolved)}")
    for operation in graph.unresolved:
        print(f"    {operation.method} {operation.path}")
    return 0


def _cmd_import_har(args: argparse.Namespace) -> int:
    try:
        exchanges = load_har(args.file, args.label)
    except (OSError, ValueError) as exc:
        print(f"ERROR: cannot import HAR {args.file}: {exc}", file=sys.stderr)
        return 2
    try:
        dump_exchanges(exchanges, args.out)
    except OSError as exc:
        print(f"ERROR: cannot write export {args.out}: {exc}", file=sys.stderr)
        return 2
    print(
        f"Imported {len(exchanges)} exchanges from {args.file} "
        f"as '{args.label}' -> {args.out}"
    )
    print("  (headers and cookies from the capture were dropped, not stored)")
    return 0


def _cmd_ids(args: argparse.Namespace) -> int:
    exchanges = _load_exports(args.exports)
    if exchanges is None:
        return 2
    if not exchanges:
        print("ERROR: the exports contain no exchanges.", file=sys.stderr)
        return 2
    ownership = OwnershipMap()
    for exchange in exchanges:
        ownership.observe(exchange)
    profiles = profile_families(ownership)
    print("Identifier-format profiles")
    if not profiles:
        print("  no family-scoped objects in the exports")
        return 0
    for profile in profiles:
        print(f"  {profile.family}")
        print(
            f"    ids: {profile.count}, kind: {profile.kind}, "
            f"predictable: {'yes' if profile.predictable else 'no'}"
        )
        if profile.min_id:
            print(f"    range: {profile.min_id} .. {profile.max_id}")
        if profile.entropy_bits:
            print(f"    entropy (rough): ~{profile.entropy_bits} bits")
        print(f"    samples: {', '.join(profile.sample)}")
        print(f"    {profile.note}")
    return 0


def _cmd_spec_security(args: argparse.Namespace) -> int:
    try:
        spec = load_spec(args.spec)
    except (OSError, ValueError) as exc:
        print(f"ERROR: cannot read spec {args.spec}: {exc}", file=sys.stderr)
        return 2
    schemes = security_schemes(spec)
    inventory = spec_security_inventory(spec)
    counts = Counter(item.state for item in inventory)
    print(f"Spec security inventory for {args.spec}")
    print(f"  schemes defined: {len(schemes)}")
    for name, description in sorted(schemes.items()):
        print(f"    {name}: {description}")
    print(f"  operations: {len(inventory)}")
    for state in ("secured", "global", "public", "undeclared"):
        print(f"    {state}: {counts.get(state, 0)}")
    for state in ("public", "undeclared"):
        for item in inventory:
            if item.state == state:
                print(f"  {state}: {item.method} {item.path}")
    dangling = dangling_scheme_references(spec)
    if dangling:
        print(f"  dangling scheme references: {', '.join(dangling)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
