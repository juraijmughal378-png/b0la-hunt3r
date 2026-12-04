"""Passive JWT claim inventory (the in-lane piece of the 2026-12-03
extra-research candidate #8).

Active JWT forgery (alg=none, confusion, weak-secret cracking) is
rejected — it is credential attack territory and DESIGN.md lists it
as a non-goal. What stays in-lane is *passive*: decode each
identity's own token — the token login already issued to that
identity — and record which claims carry authorisation weight
(``role``, ``scope``, ``permissions``, ``tenant``, admin flags) and
which identify the subject. Those claims are exactly the fields a
mass-assignment or claim-trust bug would abuse, and comparing them
across identities shows which claims actually vary between two
accounts (a claim identical for alice and bob cannot be what
distinguishes them).

This module is pure and offline: no network I/O, no signature
verification (the token is our own, already trusted from login),
and no token value is ever stored or printed — inventories record
claim names and JSON types only.
"""
from __future__ import annotations

import base64
import binascii
import json

from .models import Identity, JwtClaimInventory

# Claims that carry authorisation weight: the fields a claim-trust
# bug would abuse. Compared across identities by `compare_inventories`.
AUTHZ_CLAIM_NAMES = frozenset(
    {
        "role",
        "roles",
        "scope",
        "scopes",
        "scp",
        "permissions",
        "perms",
        "groups",
        "tenant",
        "tenant_id",
        "tenantId",
        "is_admin",
        "admin",
        "isAdmin",
    }
)

# Claims that identify the subject of the token. "id" counts: inside
# a token payload a leaf claim named `id` is the subject's identifier
# (Juice Shop embeds its user id as `data.id`).
ID_CLAIM_NAMES = frozenset(
    {"sub", "user_id", "userId", "uid", "id", "email", "username"}
)


def _b64url_decode(segment: str) -> dict | None:
    """Decode one base64url JWT segment to a JSON object, or None
    when it is not one."""
    try:
        padded = segment + "=" * (-len(segment) % 4)
        return json.loads(base64.urlsafe_b64decode(padded))
    except (ValueError, binascii.Error, UnicodeDecodeError):
        return None


def decode_jwt(token: str) -> tuple[dict, dict] | None:
    """Split a JWT into (header, payload) without verifying the
    signature — passive inspection of our own token only.

    Returns None for anything that is not a three-segment JWT with
    JSON header and payload.
    """
    parts = token.strip().split(".")
    if len(parts) != 3:
        return None
    header = _b64url_decode(parts[0])
    payload = _b64url_decode(parts[1])
    if not isinstance(header, dict) or not isinstance(payload, dict):
        return None
    return header, payload


def _json_type(value: object) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "bool"
    if isinstance(value, (int, float)):
        return "number"
    if isinstance(value, str):
        return "string"
    if isinstance(value, list):
        return "array"
    if isinstance(value, dict):
        return "object"
    return "unknown"


def token_for_identity(identity: Identity) -> str | None:
    """The identity's own bearer token, from its auth headers or
    its ``token`` cookie — whichever it carries."""
    header = identity.auth_headers.get("Authorization", "")
    if header.startswith("Bearer "):
        return header[len("Bearer "):]
    return identity.cookies.get("token") or None


def _claim_entries(
    payload: dict, prefix: str = "", depth: int = 0
) -> list[tuple[str, str]]:
    """Claim (dotted-name, JSON type) pairs for a payload.

    Object-valued claims are expanded one dotted level at a time
    (``data`` -> ``data.role``, ``data.email`` …) so authorisation
    weight hiding inside a nested object — Juice Shop puts its
    ``role`` inside a ``data`` object — is still inventoried.
    Depth is capped so a pathological token cannot recurse
    forever; names only, values are never kept.
    """
    entries: list[tuple[str, str]] = []
    for name, value in payload.items():
        dotted = f"{prefix}{name}"
        entries.append((dotted, _json_type(value)))
        if isinstance(value, dict) and depth < 4:
            entries.extend(_claim_entries(value, f"{dotted}.", depth + 1))
    return entries


def inventory_for_identity(identity: Identity) -> JwtClaimInventory | None:
    """The passive claim inventory for one identity, or None when
    the identity carries no parseable JWT."""
    token = token_for_identity(identity)
    if not token:
        return None
    decoded = decode_jwt(token)
    if decoded is None:
        return None
    header, payload = decoded
    entries = _claim_entries(payload)
    claims = tuple(sorted(entries))
    return JwtClaimInventory(
        identity_label=identity.label,
        claims=claims,
        authz_claims=tuple(sorted(
            name for name, _ in entries
            if name.rsplit(".", 1)[-1] in AUTHZ_CLAIM_NAMES
        )),
        id_claims=tuple(sorted(
            name for name, _ in entries
            if name.rsplit(".", 1)[-1] in ID_CLAIM_NAMES
        )),
        algorithm=str(header.get("alg", "")),
        has_expiry="exp" in payload,
    )


def compare_inventories(
    inventories: list[JwtClaimInventory],
) -> dict[str, list[str]]:
    """Cross-identity claim comparison.

    - ``differing_claims``: claim names present in some identities
      but not all, or with a different JSON type somewhere — the
      claims that actually vary between accounts, hence the fields
      a claim-trust bug could abuse to tell accounts apart.
    - ``shared_authz_claims``: authorisation-weight claims present
      in every identity.
    - ``no_expiry``: identities whose token carries no ``exp``.
    """
    if not inventories:
        return {"differing_claims": [], "shared_authz_claims": [], "no_expiry": []}
    by_label: dict[str, dict[str, str]] = {
        inv.identity_label: dict(inv.claims) for inv in inventories
    }
    all_names: set[str] = set()
    for claims in by_label.values():
        all_names |= set(claims)
    differing: list[str] = []
    for name in sorted(all_names):
        seen = {claims.get(name) for claims in by_label.values()}
        if len(seen) > 1:
            differing.append(name)
    shared_authz = sorted(
        set.intersection(
            *(set(inv.authz_claims) for inv in inventories)
        )
        if inventories
        else set()
    )
    return {
        "differing_claims": differing,
        "shared_authz_claims": shared_authz,
        "no_expiry": sorted(
            inv.identity_label for inv in inventories if not inv.has_expiry
        ),
    }
