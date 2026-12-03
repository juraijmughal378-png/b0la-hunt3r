import json

import pytest

from b0la_hunt3r.coverage import (
    coverage_report,
    load_spec,
    operation_for_url,
    spec_operations,
    uncovered_operations,
)
from b0la_hunt3r.models import Exchange

SPEC = {
    "openapi": "3.0.1",
    "info": {"title": "mini", "version": "1"},
    "paths": {
        "/identity/api/auth/login": {
            "post": {"operationId": "login"},
        },
        "/identity/api/v2/user/dashboard": {
            "get": {"operationId": "dashboard"},
        },
        "/workshop/api/shop/orders/{orderId}": {
            "get": {},
            "put": {},
        },
        "/workshop/api/shop/orders/all": {
            "get": {"operationId": "allOrders"},
        },
    },
}


def _exchange(label, method, url):
    return Exchange(identity_label=label, method=method, url=url, status=200)


def test_spec_operations_sorted_with_ids():
    ops = spec_operations(SPEC)
    assert [(op.method, op.path) for op in ops] == [
        ("POST", "/identity/api/auth/login"),
        ("GET", "/identity/api/v2/user/dashboard"),
        ("GET", "/workshop/api/shop/orders/all"),
        ("GET", "/workshop/api/shop/orders/{orderId}"),
        ("PUT", "/workshop/api/shop/orders/{orderId}"),
    ]
    assert ops[0].operation_id == "login"
    assert ops[3].operation_id == ""


def test_operation_for_url_matches_template_params():
    ops = spec_operations(SPEC)
    op = operation_for_url(
        ops, "get", "http://127.0.0.1:8888/workshop/api/shop/orders/42?x=1"
    )
    assert op is not None
    assert op.path == "/workshop/api/shop/orders/{orderId}"
    assert op.method == "GET"


def test_operation_for_url_prefers_literal_over_parameterised():
    ops = spec_operations(SPEC)
    op = operation_for_url(
        ops, "GET", "http://127.0.0.1:8888/workshop/api/shop/orders/all"
    )
    assert op is not None
    assert op.operation_id == "allOrders"


def test_operation_for_url_no_match():
    ops = spec_operations(SPEC)
    assert operation_for_url(ops, "GET", "http://127.0.0.1:8888/nope") is None
    assert operation_for_url(
        ops, "DELETE", "http://127.0.0.1:8888/workshop/api/shop/orders/42"
    ) is None
    assert operation_for_url(
        ops, "GET", "http://127.0.0.1:8888/workshop/api/shop/orders/42/extra"
    ) is None


def test_coverage_report_by_identity():
    ops = spec_operations(SPEC)
    exchanges = [
        _exchange("alice", "POST", "http://127.0.0.1:8888/identity/api/auth/login"),
        _exchange("bob", "POST", "http://127.0.0.1:8888/identity/api/auth/login"),
        _exchange("alice", "GET", "http://127.0.0.1:8888/workshop/api/shop/orders/7"),
        _exchange("alice", "GET", "http://127.0.0.1:8888/undeclared/path"),
    ]
    report = {(e.operation.method, e.operation.path): e
              for e in coverage_report(ops, exchanges)}
    login = report[("POST", "/identity/api/auth/login")]
    assert login.covered_by == ("alice", "bob")
    assert login.hits == 2
    order = report[("GET", "/workshop/api/shop/orders/{orderId}")]
    assert order.covered_by == ("alice",)
    assert order.hits == 1
    dash = report[("GET", "/identity/api/v2/user/dashboard")]
    assert dash.covered_by == ()
    assert dash.hits == 0


def test_uncovered_operations():
    ops = spec_operations(SPEC)
    exchanges = [
        _exchange("alice", "POST", "http://127.0.0.1:8888/identity/api/auth/login"),
    ]
    uncovered = {(op.method, op.path) for op in uncovered_operations(ops, exchanges)}
    assert ("POST", "/identity/api/auth/login") not in uncovered
    assert ("GET", "/identity/api/v2/user/dashboard") in uncovered
    assert len(uncovered) == 4


def test_load_spec_json_and_rejects_non_spec(tmp_path):
    good = tmp_path / "spec.json"
    good.write_text(json.dumps(SPEC), encoding="utf-8")
    assert load_spec(good)["info"]["title"] == "mini"
    bad = tmp_path / "bad.json"
    bad.write_text('{"hello": "world"}', encoding="utf-8")
    with pytest.raises(ValueError):
        load_spec(bad)
