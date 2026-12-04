import json

import httpx
import pytest

from b0la_hunt3r.models import Exchange, Identity
from b0la_hunt3r.recorder import Recorder, dump_exchanges, load_exchanges, load_har
from b0la_hunt3r.scope import OutOfScopeError, Scope

ALICE = Identity(
    label="alice",
    auth_headers={"Authorization": "Bearer token-a"},
    cookies={"session": "cookie-a"},
)
BOB = Identity(label="bob", auth_headers={"Authorization": "Bearer token-b"})


def _mock_client(monkeypatch, handler):
    """Swap httpx.Client for one backed by a MockTransport."""
    real_client = httpx.Client

    def factory(**kwargs):
        kwargs["transport"] = httpx.MockTransport(handler)
        return real_client(**kwargs)

    monkeypatch.setattr(httpx, "Client", factory)


def _ok_handler(seen):
    def handler(request):
        seen.append(request)
        return httpx.Response(200, text='{"ok": true}')

    return handler


def test_request_records_exchange_with_identity_label(monkeypatch):
    seen = []
    _mock_client(monkeypatch, _ok_handler(seen))
    recorder = Recorder(ALICE, Scope())
    exchange = recorder.request("GET", "http://127.0.0.1:3000/rest/products")
    assert exchange.identity_label == "alice"
    assert exchange.method == "GET"
    assert exchange.url == "http://127.0.0.1:3000/rest/products"
    assert exchange.status == 200
    assert exchange.request_body == ""
    assert exchange.response_body == '{"ok": true}'
    assert recorder.exchanges() == [exchange]


def test_request_sends_identity_auth_material(monkeypatch):
    seen = []
    _mock_client(monkeypatch, _ok_handler(seen))
    recorder = Recorder(ALICE, Scope())
    recorder.request("GET", "http://127.0.0.1:3000/api")
    assert seen[0].headers["Authorization"] == "Bearer token-a"
    assert "session=cookie-a" in seen[0].headers["Cookie"]


def test_per_request_headers_merge_over_session(monkeypatch):
    seen = []
    _mock_client(monkeypatch, _ok_handler(seen))
    recorder = Recorder(ALICE, Scope())
    recorder.request(
        "POST",
        "http://127.0.0.1:8888/identity/api",
        headers={"Authorization": "Bearer override", "X-Extra": "1"},
        body='{"a": 1}',
    )
    assert seen[0].headers["Authorization"] == "Bearer override"
    assert seen[0].headers["X-Extra"] == "1"
    assert recorder.exchanges()[0].request_body == '{"a": 1}'


def test_out_of_scope_raises_before_any_traffic(monkeypatch):
    seen = []
    _mock_client(monkeypatch, _ok_handler(seen))
    recorder = Recorder(ALICE, Scope())
    with pytest.raises(OutOfScopeError):
        recorder.request("GET", "https://example.com/api")
    assert seen == []
    assert recorder.exchanges() == []


def test_exchanges_returns_a_copy(monkeypatch):
    _mock_client(monkeypatch, _ok_handler([]))
    recorder = Recorder(ALICE, Scope())
    recorder.request("GET", "http://127.0.0.1:3000/a")
    snapshot = recorder.exchanges()
    snapshot.clear()
    assert len(recorder.exchanges()) == 1


def test_recorders_do_not_share_exchanges(monkeypatch):
    _mock_client(monkeypatch, _ok_handler([]))
    alice = Recorder(ALICE, Scope())
    bob = Recorder(BOB, Scope())
    alice.request("GET", "http://127.0.0.1:3000/a")
    assert [e.identity_label for e in alice.exchanges()] == ["alice"]
    assert bob.exchanges() == []


def test_export_excludes_auth_material_and_round_trips(monkeypatch, tmp_path):
    _mock_client(monkeypatch, _ok_handler([]))
    recorder = Recorder(ALICE, Scope())
    recorder.request("GET", "http://127.0.0.1:3000/a", body="ping")
    recorder.request("POST", "http://127.0.0.1:3000/b")
    path = tmp_path / "recording.json"
    recorder.export(path)

    raw = path.read_text(encoding="utf-8")
    assert "token-a" not in raw
    assert "cookie-a" not in raw
    assert "Authorization" not in raw
    records = json.loads(raw)
    assert [r["identity_label"] for r in records] == ["alice", "alice"]
    assert set(records[0]) == {
        "identity_label",
        "method",
        "url",
        "status",
        "request_body",
        "response_body",
    }

    loaded = load_exchanges(path)
    assert loaded == recorder.exchanges()
    assert all(isinstance(e, Exchange) for e in loaded)


def test_load_exchanges_rejects_malformed_file(tmp_path):
    path = tmp_path / "bad.json"
    path.write_text('{"not": "a list"}', encoding="utf-8")
    with pytest.raises(ValueError):
        load_exchanges(path)



def _har(entries):
    return {"log": {"version": "1.2", "creator": {"name": "test"},
                    "entries": entries}}


def _entry(method="GET", url="http://127.0.0.1:8888/api/things/1",
           status=200, post_text=None, resp_text='{"id": 1}',
           encoding=None, headers=None):
    entry = {
        "request": {"method": method, "url": url,
                    "headers": headers or []},
        "response": {"status": status,
                     "content": {"text": resp_text, "mimeType": "application/json"}},
    }
    if post_text is not None:
        entry["request"]["postData"] = {"mimeType": "application/json",
                                        "text": post_text}
    if encoding:
        entry["response"]["content"]["encoding"] = encoding
    return entry


def test_load_har_converts_entries_with_caller_label(tmp_path):
    har = _har([
        _entry(),
        _entry(method="POST", url="http://127.0.0.1:8888/api/things",
               status=201, post_text='{"name": "x"}', resp_text='{"id": 2}'),
    ])
    path = tmp_path / "cap.har"
    path.write_text(json.dumps(har), encoding="utf-8")
    exchanges = load_har(path, "alice")
    assert [e.identity_label for e in exchanges] == ["alice", "alice"]
    assert exchanges[0].method == "GET"
    assert exchanges[0].status == 200
    assert exchanges[0].response_body == '{"id": 1}'
    assert exchanges[1].request_body == '{"name": "x"}'
    assert exchanges[1].status == 201


def test_load_har_decodes_base64_response_bodies(tmp_path):
    import base64
    encoded = base64.b64encode('{"id": 7}'.encode()).decode()
    path = tmp_path / "cap.har"
    path.write_text(json.dumps(_har([
        _entry(resp_text=encoded, encoding="base64"),
    ])), encoding="utf-8")
    (exchange,) = load_har(path, "bob")
    assert exchange.response_body == '{"id": 7}'


def test_load_har_drops_capture_headers_and_cookies(tmp_path):
    """The HAR carries the capture's auth material in headers; the
    Exchange model has no place for it, and the export written from
    imported exchanges must contain none of it."""
    secret = "Bearer SECRET-TOKEN"
    har = _har([_entry(headers=[{"name": "Authorization", "value": secret}])])
    har["log"]["entries"][0]["request"]["cookies"] = [
        {"name": "session", "value": "SECRET-COOKIE"}]
    path = tmp_path / "cap.har"
    path.write_text(json.dumps(har), encoding="utf-8")
    exchanges = load_har(path, "alice")
    out = tmp_path / "export.json"
    dump_exchanges(exchanges, out)
    written = out.read_text(encoding="utf-8")
    assert "SECRET-TOKEN" not in written
    assert "SECRET-COOKIE" not in written
    # And the export round-trips through the normal loader.
    assert load_exchanges(out) == exchanges


def test_load_har_skips_malformed_entries(tmp_path):
    har = _har([
        {"request": {"method": "GET"}},  # no url, no response
        {"response": {"status": 200}},   # no request
        _entry(),
    ])
    path = tmp_path / "cap.har"
    path.write_text(json.dumps(har), encoding="utf-8")
    exchanges = load_har(path, "alice")
    assert len(exchanges) == 1


def test_load_har_rejects_non_har_files(tmp_path):
    path = tmp_path / "not.har"
    path.write_text('[{"identity_label": "alice"}]', encoding="utf-8")
    with pytest.raises(ValueError):
        load_har(path, "alice")
