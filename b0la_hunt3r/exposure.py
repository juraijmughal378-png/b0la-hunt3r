"""Excessive data exposure detector (OWASP API3:2023, read side).

Off-plan extra, started 2026-12-04 from the second extra-research
session (see the goal's hidden research notes,
`bola-extra-research-20261204.md`). The mass-assignment prober
(`massassign.py`) covers the API3 write side — privileged properties
stored on update. This module covers the read side: a response that
returns fields the API never declares, or fields whose names mark
them as credentials or secrets.

The check is deterministic and passive: it runs offline over
`Recorder` exports, diffing each 2xx JSON response against the
operation's declared response schema in the OpenAPI spec (the same
spec `coverage.py` inventories). No new requests are made, no value
is ever stored or printed — findings name the field path only, so a
leaked hash or token can never land in a report.

Two finding kinds:

- ``undeclared_field`` — the field is present in a response but
  absent from the operation's declared response schema. Only
  reported when the spec actually declares a schema for that
  operation and status; operations without a schema are reported
  as ``declared=None`` (unknown, not clean).
- ``sensitive_field`` — the field's name marks it as sensitive
  (``password``, ``token``, ``pincode``, … — see
  ``SENSITIVE_NAME_TOKENS``), whether or not the spec declares it.
  A declared sensitive field is "exposed by design"; an undeclared
  one is both kinds at once and is reported as two findings.

Field names are matched on whole tokens (snake_case parts and
camelCase humps), so ``author`` never trips the ``auth`` token and
``shipping`` never trips ``pin``.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field

from .coverage import operation_for_url, spec_operations
from .models import Exchange, ExposureFinding, Operation, redacted_url

# Field-name tokens that mark a value as sensitive. Matched against
# whole tokens of a field name (split on _/- and camelCase humps),
# never as substrings — so "author" and "shipping" stay clean.
SENSITIVE_NAME_TOKENS = frozenset(
    {
        "password",
        "passwd",
        "pwd",
        "secret",
        "token",
        "apikey",
        "ssn",
        "cvv",
        "cvc",
        "pincode",
        "pin",
        "otp",
        "hash",
        "salt",
        "privatekey",
        "creditcard",
        "cardnumber",
        "iban",
        # 2026-12-19 sync with Go SensitiveNameTokens.
        "authorization",
        "credential",
        "passphrase",
        "passcode",
        "sessionid",
        "accesskey",
        "totp",
        "seedphrase",
        "mnemonic",
    }
)

_SENSITIVE_PAIRS = (
    ("api", "key"),
    ("pass", "phrase"),
    ("pass", "code"),
    ("session", "id"),
    ("access", "key"),
    ("seed", "phrase"),
)

_TOKEN_SPLIT_RE = re.compile(r"[^A-Za-z0-9]+|(?<=[a-z0-9])(?=[A-Z])")


def field_name_tokens(name: str) -> list[str]:
    """Split a JSON field name into lowercase tokens.

    ``"apiKey"`` -> ``["api", "key"]``; ``"card_number"`` ->
    ``["card", "number"]``; ``"pincode"`` -> ``["pincode"]``.
    """
    return [tok.lower() for tok in _TOKEN_SPLIT_RE.split(name) if tok]


def is_sensitive_name(name: str) -> bool:
    """True when a field name's tokens mark it as sensitive.

    ``"api"`` + ``"key"`` together count (``api_key``), as does a
    bare ``token``; ``"author"`` and ``"shipping"`` do not match
    anything in the sensitive set.
    """
    tokens = field_name_tokens(name)
    if any(tok in SENSITIVE_NAME_TOKENS for tok in tokens):
        return True
    return any(a in tokens and b in tokens for a, b in _SENSITIVE_PAIRS)


def response_schema(
    spec: dict, operation: Operation, status: int
) -> dict | None:
    """The declared JSON response schema for one operation + status.

    Looks up the operation in the raw spec (``spec_operations`` drops
    the response bodies), trying the exact status, then ``"2xx"``,
    then ``"default"``. Returns None when the operation or the
    response declares no ``application/json`` schema — the caller
    then treats declared-ness as unknown, not clean.
    """
    item = spec.get("paths", {}).get(operation.path, {})
    details = item.get(operation.method.lower())
    if not isinstance(details, dict):
        return None
    responses = details.get("responses", {})
    for key in (str(status), "2xx", "default"):
        entry = responses.get(key)
        if not isinstance(entry, dict):
            continue
        content = entry.get("content", {})
        for media in ("application/json", "application/*+json"):
            schema = content.get(media, {}).get("schema")
            if isinstance(schema, dict):
                return schema
    return None


def _resolve(schema: dict, components: dict, seen: frozenset[str]) -> dict:
    """Follow local ``$ref``s (``#/components/schemas/<Name>``) with a
    cycle guard; anything else is returned as-is."""
    ref = schema.get("$ref")
    if isinstance(ref, str) and ref.startswith("#/components/schemas/"):
        name = ref.rsplit("/", 1)[-1]
        if name in seen:
            return {}
        target = components.get(name)
        if isinstance(target, dict):
            return _resolve(target, components, seen | {name})
        return {}
    return schema


def declared_field_pairs(schema: dict, components: dict) -> set[tuple[str, str]]:
    """Every (containing-path, field name) the schema declares.

    Paths mirror the response JSON: ``""`` for the root object,
    ``"user"`` for fields of a nested ``user`` object, ``"[*]"``
    for fields of array elements. ``allOf`` merges, ``oneOf`` /
    ``anyOf`` union — a field declared by any branch counts as
    declared, because the server may legitimately return it.
    """
    pairs: set[tuple[str, str]] = set()

    def walk(node: dict, path: str) -> None:
        node = _resolve(node, components, frozenset())
        if not isinstance(node, dict):
            return
        for key in ("allOf", "oneOf", "anyOf"):
            branches = node.get(key)
            if isinstance(branches, list):
                for branch in branches:
                    if isinstance(branch, dict):
                        walk(branch, path)
        if node.get("type") == "array":
            items = node.get("items")
            if isinstance(items, dict):
                walk(items, f"{path}[*]" if path else "[*]")
            return
        properties = node.get("properties")
        if not isinstance(properties, dict):
            return
        for name, subschema in properties.items():
            pairs.add((path, name))
            if isinstance(subschema, dict):
                child = f"{path}.{name}" if path else name
                walk(subschema, child)

    walk(schema, "")
    return pairs


def response_field_pairs(body: object) -> list[tuple[str, str]]:
    """Every (containing-path, field name) in a parsed JSON body,
    in document order. Paths mirror `declared_field_pairs`."""
    pairs: list[tuple[str, str]] = []

    def walk(node: object, path: str) -> None:
        if isinstance(node, dict):
            for name, value in node.items():
                pairs.append((path, name))
                child = f"{path}.{name}" if path else name
                walk(value, child)
        elif isinstance(node, list):
            child = f"{path}[*]" if path else "[*]"
            for item in node:
                walk(item, child)

    walk(body, "")
    return pairs


@dataclass
class ExposureReport:
    """The outcome of scanning a set of exchanges.

    `findings` are deduplicated by (operation, field path, kind);
    `identities` on a finding lists every identity whose traffic
    showed the field, and `occurrences` counts the exchanges.
    `scanned` counts 2xx JSON responses examined; `skipped_*`
    counts the exchanges the scan could not judge, and
    `operations_without_schema` names the (method, path) pairs
    whose responses the spec does not describe at all.
    """
    findings: list[ExposureFinding] = field(default_factory=list)
    scanned: int = 0
    skipped_non_json: int = 0
    skipped_non_2xx: int = 0
    operations_without_schema: list[str] = field(default_factory=list)


def scan_exchanges(
    exchanges: list[Exchange], spec: dict | None
) -> ExposureReport:
    """Scan recorded exchanges for excessive data exposure.

    With a spec, undeclared fields are flagged wherever the spec
    declares a response schema, and the sensitive-name scan runs
    everywhere. Without a spec (``spec=None``) only the
    sensitive-name scan runs and every finding has
    ``declared=None``.
    """
    operations = spec_operations(spec) if spec is not None else []
    components = spec.get("components", {}).get("schemas", {}) if spec else {}
    report = ExposureReport()
    dedup: dict[tuple[str, str, str], ExposureFinding] = {}
    no_schema: set[str] = set()

    for exchange in exchanges:
        if not 200 <= exchange.status < 300:
            report.skipped_non_2xx += 1
            continue
        try:
            body = json.loads(exchange.response_body)
        except (ValueError, TypeError):
            report.skipped_non_json += 1
            continue
        report.scanned += 1

        operation = (
            operation_for_url(operations, exchange.method, exchange.url)
            if operations
            else None
        )
        op_label = (
            f"{operation.method} {operation.path}" if operation else "unknown"
        )
        declared: set[tuple[str, str]] | None = None
        if spec is not None and operation is not None:
            schema = response_schema(spec, operation, exchange.status)
            if schema is None:
                no_schema.add(op_label)
            else:
                declared = declared_field_pairs(schema, components)

        for path, name in response_field_pairs(body):
            field_path = f"{path}.{name}" if path else name
            if declared is not None and (path, name) not in declared:
                _add_finding(
                    dedup, exchange, op_label, field_path,
                    "undeclared_field", declared=False,
                )
            if is_sensitive_name(name):
                _add_finding(
                    dedup, exchange, op_label, field_path,
                    "sensitive_field",
                    declared=(None if declared is None else (path, name) in declared),
                )

    report.findings = sorted(
        dedup.values(), key=lambda f: (f.operation, f.field_path, f.kind)
    )
    report.operations_without_schema = sorted(no_schema)
    return report


def _add_finding(
    dedup: dict[tuple[str, str, str], ExposureFinding],
    exchange: Exchange,
    operation: str,
    field_path: str,
    kind: str,
    declared: bool | None,
) -> None:
    key = (operation, field_path, kind)
    existing = dedup.get(key)
    if existing is None:
        dedup[key] = ExposureFinding(
            identity_label=exchange.identity_label,
            method=exchange.method,
            # Findings land in reports: never carry URL credentials.
            url=redacted_url(exchange.url),
            operation=operation,
            field_path=field_path,
            kind=kind,
            declared=declared,
            identities=(exchange.identity_label,),
            occurrences=1,
        )
        return
    existing.occurrences += 1
    if exchange.identity_label not in existing.identities:
        existing.identities = tuple(
            sorted(existing.identities + (exchange.identity_label,))
        )
