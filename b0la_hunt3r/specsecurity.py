"""OpenAPI security-scheme inventory: what the spec *declares*
about authentication, operation by operation.

Off-plan extra, built 2026-12-04 from the second extra-research
round (see `~/workspace/research_notes/bola-extra-research-20261204/`).
SpecGuard's measurement over 272 public OpenAPI specifications
found roughly half of all endpoints sitting in specs that leave
their authentication undeclared — no `security` requirement on the
operation and none at the top level. Undeclared does not mean
unprotected; it means *the contract does not say*, so a reviewer
working from the spec alone cannot tell a deliberately public
endpoint from one whose author simply forgot to write the check
down. Declared-public (`security: []`) is a decision; undeclared
is a gap in the paperwork.

This module inventories that paperwork: the scheme definitions
under `components.securitySchemes`, each operation's state
(secured / public / global / undeclared — see
`models.OperationSecurity`), and any requirement that references
a scheme the spec never defines. It reads the spec only — no
traffic, no requests — and pairs with `coverage.py` (which
operations exist) and the access matrix (what the recorded
traffic actually did) without duplicating either.
"""
from __future__ import annotations

from .coverage import _METHODS
from .models import OperationSecurity


def security_schemes(spec: dict) -> dict[str, str]:
    """The spec's declared security schemes: name -> one-line
    description (`http/bearer (JWT)`, `apiKey header X-Api-Key`,
    `oauth2`, …). Empty when the spec defines none."""
    components = spec.get("components")
    schemes = components.get("securitySchemes") if isinstance(
        components, dict) else None
    if not isinstance(schemes, dict):
        return {}
    described: dict[str, str] = {}
    for name, definition in schemes.items():
        if not isinstance(definition, dict):
            described[name] = "undeclared type"
            continue
        kind = str(definition.get("type", "unknown"))
        if kind == "http":
            detail = str(definition.get("scheme", ""))
            bearer_format = definition.get("bearerFormat")
            if bearer_format:
                detail += f" ({bearer_format})"
            described[name] = f"http/{detail}".rstrip("/")
        elif kind == "apiKey":
            described[name] = (
                f"apiKey {definition.get('in', '?')} "
                f"{definition.get('name', '?')}"
            )
        else:
            described[name] = kind
    return described


def _requirement_schemes(requirement: object) -> tuple[str, ...]:
    """Scheme names from the first alternative of a `security`
    requirement list (`[{schemeA: []}, {schemeB: []}]` -> the
    first alternative's names)."""
    if isinstance(requirement, list) and requirement:
        first = requirement[0]
        if isinstance(first, dict):
            return tuple(sorted(first.keys()))
    return ()


def spec_security_inventory(spec: dict) -> list[OperationSecurity]:
    """Every operation's declared-authentication state, sorted by
    (path, method) like `coverage.spec_operations`."""
    global_requirement = spec.get("security")
    has_global = isinstance(global_requirement, list) and bool(
        global_requirement)
    inventory: list[OperationSecurity] = []
    for path, item in spec.get("paths", {}).items():
        if not isinstance(item, dict):
            continue
        for method in _METHODS:
            details = item.get(method)
            if not isinstance(details, dict):
                continue
            if "security" in details:
                requirement = details["security"]
                if isinstance(requirement, list) and not requirement:
                    state, schemes = "public", ()
                else:
                    state = "secured"
                    schemes = _requirement_schemes(requirement)
            elif has_global:
                state = "global"
                schemes = _requirement_schemes(global_requirement)
            else:
                state, schemes = "undeclared", ()
            inventory.append(OperationSecurity(
                method=method.upper(), path=path,
                state=state, schemes=schemes,
            ))
    return sorted(inventory, key=lambda op: (op.path, op.method))


def dangling_scheme_references(spec: dict) -> list[str]:
    """Scheme names referenced by some `security` requirement
    (operation-level or global) that `components.securitySchemes`
    never defines — a spec bug that leaves the declared protection
    meaningless. Sorted, de-duplicated."""
    defined = set(security_schemes(spec))
    referenced: set[str] = set()

    def collect(requirement: object) -> None:
        if isinstance(requirement, list):
            for alternative in requirement:
                if isinstance(alternative, dict):
                    referenced.update(alternative.keys())

    collect(spec.get("security"))
    for item in spec.get("paths", {}).values():
        if not isinstance(item, dict):
            continue
        for method in _METHODS:
            details = item.get(method)
            if isinstance(details, dict):
                collect(details.get("security"))
    return sorted(referenced - defined)
