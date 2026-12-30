"""Identity engine, part 1: loading provisioned test accounts.

Identities come from a local YAML file the operator controls (never committed
with real credentials — see b0la-hunt3r.example.yaml). BOLA testing needs at
least two identities: one that owns objects and at least one other whose
session must NOT be able to reach them. The loader validates the file strictly
and returns `Identity` objects (see models.py); it performs no network I/O.

Config format:

    identities:
      - label: alice
        auth_headers:
          Authorization: "Bearer <token>"
      - label: bob
        cookies:
          session: "<session-cookie>"

Each identity must carry non-empty auth material in `auth_headers` and/or
`cookies`; an identity with neither could only ever produce anonymous
traffic, which would silently corrupt the ownership map.
"""
from __future__ import annotations

from pathlib import Path

import yaml

from .models import Identity

MIN_IDENTITIES = 2


class IdentityConfigError(Exception):
    """Raised when an identities file is missing, malformed or invalid."""


def load_identities(path: str | Path) -> list[Identity]:
    """Load and validate identities from a YAML file.

    Returns the identities in file order. Raises IdentityConfigError if the
    file cannot be read or parsed, defines fewer than MIN_IDENTITIES
    identities, reuses a label, or gives an identity no auth material.
    """
    try:
        raw = Path(path).read_text(encoding="utf-8")
    except OSError as exc:
        raise IdentityConfigError(f"Cannot read identities file {path}: {exc}") from exc
    try:
        data = yaml.safe_load(raw)
    except yaml.YAMLError as exc:
        # PyYAML's error embeds a snippet of the offending line —
        # in this file that line can hold a live token. Report the
        # position only, and raise after the except block so the
        # snippet-bearing exception is not chained as context.
        mark = getattr(exc, "problem_mark", None)
        position = (
            f" (line {mark.line + 1}, column {mark.column + 1})"
            if mark is not None
            else ""
        )
        error = IdentityConfigError(
            f"Identities file {path} is not valid YAML{position}."
        )
    else:
        return parse_identities(data)
    raise error


def parse_identities(data: object) -> list[Identity]:
    """Validate already-parsed YAML data and build Identity objects."""
    if not isinstance(data, dict) or not isinstance(data.get("identities"), list):
        raise IdentityConfigError(
            "Identities config must be a mapping with an 'identities' list."
        )
    entries = data["identities"]
    if len(entries) < MIN_IDENTITIES:
        raise IdentityConfigError(
            f"At least {MIN_IDENTITIES} identities are required for cross-identity "
            f"testing; got {len(entries)}."
        )
    identities: list[Identity] = []
    seen_labels: set[str] = set()
    for index, entry in enumerate(entries):
        identities.append(_parse_entry(entry, index, seen_labels))
    return identities


def _parse_entry(entry: object, index: int, seen_labels: set[str]) -> Identity:
    where = f"identities[{index}]"
    if not isinstance(entry, dict):
        raise IdentityConfigError(f"{where} must be a mapping with a 'label'.")
    label = entry.get("label")
    if not isinstance(label, str) or not label.strip():
        raise IdentityConfigError(f"{where} has a missing or empty 'label'.")
    if label in seen_labels:
        raise IdentityConfigError(f"Duplicate identity label '{label}' in {where}.")
    seen_labels.add(label)

    auth_headers = _parse_str_map(entry.get("auth_headers"), f"{where}.auth_headers")
    cookies = _parse_str_map(entry.get("cookies"), f"{where}.cookies")
    if not auth_headers and not cookies:
        raise IdentityConfigError(
            f"Identity '{label}' has no auth material: set non-empty "
            "'auth_headers' and/or 'cookies'."
        )
    return Identity(label=label, auth_headers=auth_headers, cookies=cookies)


def _parse_str_map(value: object, where: str) -> dict[str, str]:
    """Coerce a YAML mapping to dict[str, str]; absent means empty."""
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise IdentityConfigError(f"{where} must be a mapping of name to value.")
    result: dict[str, str] = {}
    for key, val in value.items():
        if not isinstance(key, str) or not key.strip():
            raise IdentityConfigError(f"{where} contains an empty or non-string name.")
        if not isinstance(val, str) or not val.strip():
            raise IdentityConfigError(f"{where}['{key}'] must be a non-empty string.")
        result[key] = val
    return result
