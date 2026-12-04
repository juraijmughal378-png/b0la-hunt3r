"""Tests for the passive JWT claim inventory (`jwtclaims.py`).

Tokens here are hand-built with base64url segments — no signing,
no network. The tests pin the two guardrails: inventories record
claim names and types only (never values), and anything that is not
a three-segment JSON JWT decodes to None.
"""
from __future__ import annotations

import base64
import json

from b0la_hunt3r.jwtclaims import (
    compare_inventories,
    decode_jwt,
    inventory_for_identity,
)
from b0la_hunt3r.models import Identity


def _b64(data: dict) -> str:
    raw = json.dumps(data, separators=(",", ":")).encode()
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def _token(payload: dict, header: dict | None = None) -> str:
    return f"{_b64(header or {'alg': 'RS256', 'typ': 'JWT'})}.{_b64(payload)}.sig"


def test_decode_jwt_round_trip():
    header, payload = decode_jwt(
        _token({"sub": "6", "role": "ROLE_USER", "exp": 9999999999})
    )
    assert header["alg"] == "RS256"
    assert payload["role"] == "ROLE_USER"


def test_decode_jwt_rejects_malformed():
    assert decode_jwt("not-a-jwt") is None
    assert decode_jwt("aaa.bbb") is None
    assert decode_jwt("!!!.@@@.###") is None
    assert decode_jwt("") is None


def test_inventory_records_names_and_types_not_values():
    identity = Identity(
        label="alice",
        auth_headers={
            "Authorization": "Bearer "
            + _token({"sub": "6", "role": "ROLE_USER", "exp": 9999999999})
        },
    )
    inventory = inventory_for_identity(identity)
    assert inventory is not None
    assert inventory.identity_label == "alice"
    assert inventory.algorithm == "RS256"
    assert inventory.has_expiry is True
    assert ("role", "string") in inventory.claims
    assert ("exp", "number") in inventory.claims
    assert "ROLE_USER" not in str(inventory)
    assert "6" not in [name for name, _ in inventory.claims]
    assert inventory.authz_claims == ("role",)
    assert inventory.id_claims == ("sub",)


def test_inventory_from_token_cookie():
    identity = Identity(
        label="bob",
        cookies={"token": _token({"sub": "7", "exp": 1})},
    )
    inventory = inventory_for_identity(identity)
    assert inventory is not None
    assert inventory.id_claims == ("sub",)


def test_inventory_expands_nested_object_claims():
    identity = Identity(
        label="juice-alice",
        auth_headers={
            "Authorization": "Bearer "
            + _token({"data": {"id": 26, "role": "customer"}, "iat": 1})
        },
    )
    inventory = inventory_for_identity(identity)
    assert inventory is not None
    assert ("data", "object") in inventory.claims
    assert ("data.role", "string") in inventory.claims
    assert ("data.id", "number") in inventory.claims
    # The nested role is still recognised as authorisation-weight,
    # and the nested id as an identifying claim — by leaf name.
    assert inventory.authz_claims == ("data.role",)
    assert inventory.id_claims == ("data.id",)
    # Values never leak into the inventory.
    assert "customer" not in str(inventory)


def test_inventory_none_without_token():
    assert inventory_for_identity(Identity(label="nobody")) is None
    assert inventory_for_identity(
        Identity(label="bad", auth_headers={"Authorization": "Bearer junk"})
    ) is None


def test_compare_flags_differing_claims():
    alice = inventory_for_identity(
        Identity(
            label="alice",
            auth_headers={"Authorization": "Bearer " + _token(
                {"sub": "6", "role": "ROLE_USER", "exp": 1}
            )},
        )
    )
    bob = inventory_for_identity(
        Identity(
            label="bob",
            auth_headers={"Authorization": "Bearer " + _token(
                {"sub": "7", "role": "ROLE_ADMIN", "scope": "all", "exp": 1}
            )},
        )
    )
    assert alice is not None and bob is not None
    compared = compare_inventories([alice, bob])
    # scope is present for bob only; sub/role are present in both
    # with the same type, so they do not differ by name or type.
    assert compared["differing_claims"] == ["scope"]
    assert compared["shared_authz_claims"] == ["role"]
    assert compared["no_expiry"] == []


def test_compare_flags_missing_expiry():
    no_exp = inventory_for_identity(
        Identity(
            label="alice",
            auth_headers={"Authorization": "Bearer " + _token({"sub": "6"})},
        )
    )
    assert no_exp is not None
    compared = compare_inventories([no_exp])
    assert compared["no_expiry"] == ["alice"]
    assert compared["differing_claims"] == []
