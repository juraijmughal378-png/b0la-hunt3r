import json

import httpx
import pytest

from b0la_hunt3r.massassign import MassAssignProber, default_probes, new_run_marker
from b0la_hunt3r.models import Exchange, Identity, PropertyProbe
from b0la_hunt3r.recorder import Recorder
from b0la_hunt3r.scope import OutOfScopeError, Scope

ALICE = Identity(label="alice", auth_headers={"Authorization": "Bearer token-a"})
BOB = Identity(label="bob", auth_headers={"Authorization": "Bearer token-b"})

UPDATE_URL = "http://127.0.0.1:3000/api/users/7"
UPDATE = Exchange(
    identity_label="alice",
    method="PUT",
    url=UPDATE_URL,
    status=200,
    request_body='{"name": "Alice"}',
)


def _mock_client(monkeypatch, handler):
    """Swap httpx.Client for one backed by a MockTransport."""
    real_client = httpx.Client

    def factory(**kwargs):
        kwargs["transport"] = httpx.MockTransport(handler)
        return real_client(**kwargs)

    monkeypatch.setattr(httpx, "Client", factory)


def _api_handler(store, bindable=(), reject_put=False, coerce_bool_to_int=False):
    """A tiny in-memory API: GET returns the object wrapped in "data";
    PUT binds only `bindable` fields (plus fields already present)."""

    def handler(request):
        if request.method == "GET":
            return httpx.Response(200, json={"data": dict(store)})
        if request.method == "PUT":
            if reject_put:
                return httpx.Response(422, json={"error": "validation failed"})
            body = json.loads(request.content)
            for key, value in body.items():
                if key in bindable or key in store:
                    if coerce_bool_to_int and isinstance(value, bool):
                        value = int(value)
                    store[key] = value
            return httpx.Response(200, json=dict(store))
        return httpx.Response(404, json={})

    return handler


def _prober(monkeypatch, handler):
    _mock_client(monkeypatch, handler)
    recorder = Recorder(ALICE, Scope())
    return MassAssignProber(recorder), recorder


def test_stored_verdict_when_server_binds_the_field(monkeypatch):
    store = {"id": 7, "name": "Alice"}
    prober, recorder = _prober(monkeypatch, _api_handler(store, bindable={"role"}))
    results = prober.probe(UPDATE, UPDATE_URL, [PropertyProbe("role", "b0la-test")])
    assert [r.verdict for r in results] == ["stored"]
    assert results[0].update_status == 200
    # The probe traffic went through the recorder, under alice.
    methods = [e.method for e in recorder.exchanges()]
    assert methods == ["GET", "PUT", "GET"]
    assert all(e.identity_label == "alice" for e in recorder.exchanges())


def test_not_stored_when_server_ignores_the_field(monkeypatch):
    store = {"id": 7, "name": "Alice"}
    prober, _ = _prober(monkeypatch, _api_handler(store))
    results = prober.probe(UPDATE, UPDATE_URL, [PropertyProbe("role", "b0la-test")])
    assert [r.verdict for r in results] == ["not_stored"]


def test_rejected_when_the_update_is_refused(monkeypatch):
    store = {"id": 7, "name": "Alice"}
    prober, _ = _prober(monkeypatch, _api_handler(store, reject_put=True))
    results = prober.probe(UPDATE, UPDATE_URL, [PropertyProbe("role", "b0la-test")])
    assert [r.verdict for r in results] == ["rejected"]
    assert results[0].update_status == 422


def test_inconclusive_when_baseline_already_holds_the_value(monkeypatch):
    store = {"id": 7, "name": "Alice", "verified": True}
    prober, recorder = _prober(monkeypatch, _api_handler(store, bindable={"verified"}))
    results = prober.probe(UPDATE, UPDATE_URL, [PropertyProbe("verified", True)])
    assert [r.verdict for r in results] == ["inconclusive"]
    # No injection was sent for an unverifiable probe: baseline GET only.
    assert [e.method for e in recorder.exchanges()] == ["GET"]


def test_bool_planted_value_does_not_match_int_on_reread(monkeypatch):
    store = {"id": 7, "name": "Alice"}
    handler = _api_handler(store, bindable={"is_admin"}, coerce_bool_to_int=True)
    prober, _ = _prober(monkeypatch, handler)
    results = prober.probe(UPDATE, UPDATE_URL, [PropertyProbe("is_admin", True)])
    assert [r.verdict for r in results] == ["not_stored"]


def test_numeric_planted_value_matches_float_on_reread(monkeypatch):
    store = {"id": 7, "name": "Alice"}

    def handler(request):
        if request.method == "GET":
            return httpx.Response(200, json=dict(store))
        body = json.loads(request.content)
        if "balance" in body:
            store["balance"] = float(body["balance"])
        return httpx.Response(200, json=dict(store))

    prober, _ = _prober(monkeypatch, handler)
    results = prober.probe(UPDATE, UPDATE_URL, [PropertyProbe("balance", 700_042)])
    assert [r.verdict for r in results] == ["stored"]


def test_default_probes_cover_string_bool_and_number_fields():
    marker = new_run_marker()
    assert marker.startswith("b0la-")
    probes = default_probes(marker)
    fields = [p.field for p in probes]
    assert len(fields) == len(set(fields))
    assert "role" in fields and "is_admin" in fields and "balance" in fields
    by_field = {p.field: p.planted_value for p in probes}
    assert by_field["role"] == marker
    assert by_field["is_admin"] is True
    assert isinstance(by_field["balance"], int)


def test_probe_results_come_back_in_probe_order(monkeypatch):
    store = {"id": 7, "name": "Alice"}
    prober, _ = _prober(monkeypatch, _api_handler(store, bindable={"role"}))
    probes = [PropertyProbe("plan", "b0la-x"), PropertyProbe("role", "b0la-x")]
    results = prober.probe(UPDATE, UPDATE_URL, probes)
    assert [r.field for r in results] == ["plan", "role"]
    assert [r.verdict for r in results] == ["not_stored", "stored"]


def test_other_identitys_exchange_is_refused(monkeypatch):
    prober, _ = _prober(monkeypatch, _api_handler({"id": 7}))
    bobs_update = Exchange(
        identity_label="bob", method="PUT", url=UPDATE_URL, status=200,
        request_body='{"name": "Bob"}',
    )
    with pytest.raises(ValueError):
        prober.probe(bobs_update, UPDATE_URL, [PropertyProbe("role", "b0la-x")])


def test_non_update_method_is_refused(monkeypatch):
    prober, _ = _prober(monkeypatch, _api_handler({"id": 7}))
    get_exchange = Exchange(
        identity_label="alice", method="GET", url=UPDATE_URL, status=200,
    )
    with pytest.raises(ValueError):
        prober.probe(get_exchange, UPDATE_URL, [PropertyProbe("role", "b0la-x")])


def test_non_json_update_body_is_refused(monkeypatch):
    prober, _ = _prober(monkeypatch, _api_handler({"id": 7}))
    bad = Exchange(
        identity_label="alice", method="POST", url=UPDATE_URL, status=200,
        request_body="name=Alice",
    )
    with pytest.raises(ValueError):
        prober.probe(bad, UPDATE_URL, [PropertyProbe("role", "b0la-x")])


def test_failed_baseline_reread_is_refused(monkeypatch):
    def handler(request):
        return httpx.Response(404, json={})

    prober, _ = _prober(monkeypatch, handler)
    with pytest.raises(ValueError):
        prober.probe(UPDATE, UPDATE_URL, [PropertyProbe("role", "b0la-x")])


def test_out_of_scope_reread_raises_before_any_traffic(monkeypatch):
    seen = []

    def handler(request):
        seen.append(request)
        return httpx.Response(200, json={})

    prober, _ = _prober(monkeypatch, handler)
    with pytest.raises(OutOfScopeError):
        prober.probe(UPDATE, "https://example.com/api/users/7",
                     [PropertyProbe("role", "b0la-x")])
    assert seen == []
