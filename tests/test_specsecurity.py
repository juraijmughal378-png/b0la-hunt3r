"""Spec security inventory: declared-authentication states."""
from __future__ import annotations

from b0la_hunt3r.specsecurity import (
    dangling_scheme_references,
    security_schemes,
    spec_security_inventory,
)

SPEC = {
    "openapi": "3.0.0",
    "paths": {
        "/things": {
            "get": {"security": [{"bearerAuth": []}]},
            "post": {},
        },
        "/things/{id}": {
            "get": {},
            "delete": {"security": []},
        },
        "/admin": {
            "get": {"security": [{"missingScheme": []}]},
        },
    },
    "components": {
        "securitySchemes": {
            "bearerAuth": {"type": "http", "scheme": "bearer",
                           "bearerFormat": "JWT"},
            "apiKey": {"type": "apiKey", "in": "header",
                       "name": "X-Api-Key"},
        },
    },
}

SPEC_WITH_GLOBAL = {
    "openapi": "3.0.0",
    "security": [{"bearerAuth": []}],
    "paths": {
        "/a": {"get": {}},
        "/b": {"get": {"security": []}},
    },
    "components": {
        "securitySchemes": {
            "bearerAuth": {"type": "http", "scheme": "bearer"},
        },
    },
}


def test_security_schemes_describes_definitions():
    schemes = security_schemes(SPEC)
    assert schemes["bearerAuth"] == "http/bearer (JWT)"
    assert schemes["apiKey"] == "apiKey header X-Api-Key"


def test_inventory_states_without_global():
    states = {
        (i.method, i.path): i.state for i in spec_security_inventory(SPEC)
    }
    assert states[("GET", "/things")] == "secured"
    assert states[("POST", "/things")] == "undeclared"
    assert states[("GET", "/things/{id}")] == "undeclared"
    assert states[("DELETE", "/things/{id}")] == "public"
    assert states[("GET", "/admin")] == "secured"


def test_inventory_schemes_come_from_first_alternative():
    by_op = {
        (i.method, i.path): i for i in spec_security_inventory(SPEC)
    }
    assert by_op[("GET", "/things")].schemes == ("bearerAuth",)


def test_inventory_states_with_global():
    states = {
        (i.method, i.path): i.state
        for i in spec_security_inventory(SPEC_WITH_GLOBAL)
    }
    assert states[("GET", "/a")] == "global"
    assert states[("GET", "/b")] == "public"


def test_dangling_scheme_references():
    assert dangling_scheme_references(SPEC) == ["missingScheme"]
    assert dangling_scheme_references(SPEC_WITH_GLOBAL) == []


def test_spec_without_any_security():
    bare = {"openapi": "3.0.0", "paths": {"/x": {"get": {}}}}
    assert security_schemes(bare) == {}
    (item,) = spec_security_inventory(bare)
    assert item.state == "undeclared"
