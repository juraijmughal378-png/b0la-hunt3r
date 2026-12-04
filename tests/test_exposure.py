"""Tests for the excessive data exposure detector (`exposure.py`).

Everything here is offline against synthetic specs and exchanges —
no lab, no network. The lookalike cases (`author`, `shipping`)
pin the token-based name matching so a future widening of the
sensitive list cannot start flagging ordinary words.
"""
from __future__ import annotations

import json

from b0la_hunt3r.exposure import (
    declared_field_pairs,
    field_name_tokens,
    is_sensitive_name,
    response_field_pairs,
    scan_exchanges,
)
from b0la_hunt3r.models import Exchange


def _exchange(
    label: str = "alice",
    method: str = "GET",
    url: str = "http://127.0.0.1:8888/identity/api/v2/user/dashboard",
    status: int = 200,
    body: str = "{}",
) -> Exchange:
    return Exchange(
        identity_label=label,
        method=method,
        url=url,
        status=status,
        response_body=body,
    )


SPEC = {
    "openapi": "3.0.1",
    "info": {"title": "mini", "version": "1"},
    "paths": {
        "/identity/api/v2/user/dashboard": {
            "get": {
                "operationId": "dashboard",
                "responses": {
                    "200": {
                        "content": {
                            "application/json": {
                                "schema": {"$ref": "#/components/schemas/User"}
                            }
                        }
                    }
                },
            }
        },
        "/api/things/{id}": {
            "get": {
                "operationId": "getThing",
                "responses": {
                    "200": {
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "properties": {
                                        "id": {"type": "integer"},
                                        "owner": {
                                            "type": "object",
                                            "properties": {
                                                "email": {"type": "string"}
                                            },
                                        },
                                    },
                                }
                            }
                        }
                    }
                },
            }
        },
        "/api/noschema": {
            "get": {
                "operationId": "noSchema",
                "responses": {"200": {"description": "no content declared"}},
            }
        },
    },
    "components": {
        "schemas": {
            "User": {
                "type": "object",
                "properties": {
                    "id": {"type": "integer"},
                    "name": {"type": "string"},
                    "email": {"type": "string"},
                },
            }
        }
    },
}


def test_field_name_tokens():
    assert field_name_tokens("apiKey") == ["api", "key"]
    assert field_name_tokens("card_number") == ["card", "number"]
    assert field_name_tokens("pincode") == ["pincode"]


def test_sensitive_name_matching():
    for name in ("password", "passwd", "api_key", "apiKey", "pincode",
                 "secret_token", "password_hash", "otp", "ssn"):
        assert is_sensitive_name(name), name
    # Lookalikes must stay clean: whole-token matching, not substrings.
    for name in ("author", "shipping", "tokenizer", "secretary",
                 "pinboard", "hashtag"):
        assert not is_sensitive_name(name), name


def test_declared_pairs_follow_refs_and_nesting():
    pairs = declared_field_pairs(
        {"$ref": "#/components/schemas/User"},
        SPEC["components"]["schemas"],
    )
    assert pairs == {("", "id"), ("", "name"), ("", "email")}


def test_response_pairs_nest_and_array():
    pairs = response_field_pairs(
        {"user": {"id": 1, "tags": ["a"]}, "items": [{"id": 2}]}
    )
    assert ("", "user") in pairs
    assert ("user", "id") in pairs
    assert ("user", "tags") in pairs
    assert ("items[*]", "id") in pairs


def test_declared_field_not_flagged():
    report = scan_exchanges(
        [_exchange(body='{"id": 6, "name": "alice", "email": "a@b.c"}')],
        SPEC,
    )
    assert report.findings == []
    assert report.scanned == 1


def test_undeclared_field_flagged_with_path():
    report = scan_exchanges(
        [_exchange(body='{"id": 6, "email": "a@b.c", "role": "admin"}')],
        SPEC,
    )
    assert len(report.findings) == 1
    finding = report.findings[0]
    assert finding.kind == "undeclared_field"
    assert finding.field_path == "role"
    assert finding.declared is False
    assert finding.operation == "GET /identity/api/v2/user/dashboard"
    # No response value is ever kept in a finding.
    assert "admin" not in str(finding)


def test_nested_undeclared_field_uses_json_path():
    report = scan_exchanges(
        [
            _exchange(
                url="http://127.0.0.1:3000/api/things/42",
                body='{"id": 42, "owner": {"email": "a@b.c", "ssn": "x"}}',
            )
        ],
        SPEC,
    )
    kinds = {(f.field_path, f.kind) for f in report.findings}
    # owner.ssn is undeclared AND sensitive: two findings, one path.
    assert ("owner.ssn", "undeclared_field") in kinds
    assert ("owner.ssn", "sensitive_field") in kinds


def test_declared_sensitive_field_flagged_but_marked_declared():
    spec = {
        "openapi": "3.0.1",
        "info": {"title": "mini", "version": "1"},
        "paths": {
            "/identity/api/v2/user/dashboard": {
                "get": {
                    "responses": {
                        "200": {
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "properties": {
                                            "token": {"type": "string"}
                                        },
                                    }
                                }
                            }
                        }
                    }
                }
            }
        },
    }
    report = scan_exchanges(
        [_exchange(body='{"token": "abc"}')], spec
    )
    assert len(report.findings) == 1
    assert report.findings[0].kind == "sensitive_field"
    assert report.findings[0].declared is True


def test_operation_without_schema_only_sensitive_scan():
    report = scan_exchanges(
        [
            _exchange(
                url="http://127.0.0.1:3000/api/noschema",
                body='{"id": 1, "pincode": "1234"}',
            )
        ],
        SPEC,
    )
    assert len(report.findings) == 1
    assert report.findings[0].kind == "sensitive_field"
    assert report.findings[0].declared is None
    assert "GET /api/noschema" in report.operations_without_schema


def test_non_2xx_and_non_json_skipped():
    report = scan_exchanges(
        [
            _exchange(status=404, body='{"password": "x"}'),
            _exchange(body="not json at all"),
        ],
        SPEC,
    )
    assert report.findings == []
    assert report.skipped_non_2xx == 1
    assert report.skipped_non_json == 1
    assert report.scanned == 0


def test_findings_deduplicated_across_identities():
    report = scan_exchanges(
        [
            _exchange(label="alice", body='{"id": 1, "role": "user"}'),
            _exchange(label="bob", body='{"id": 2, "role": "user"}'),
        ],
        SPEC,
    )
    assert len(report.findings) == 1
    finding = report.findings[0]
    assert finding.identities == ("alice", "bob")
    assert finding.occurrences == 2


def test_scan_without_spec_is_sensitive_only():
    report = scan_exchanges(
        [_exchange(body='{"id": 1, "password_hash": "abc"}')],
        None,
    )
    assert len(report.findings) == 1
    assert report.findings[0].kind == "sensitive_field"
    assert report.findings[0].declared is None
