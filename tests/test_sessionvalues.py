import json

from b0la_hunt3r.models import Exchange
from b0la_hunt3r.sessionvalues import (
    SessionValueStore,
    extract_session_values,
    is_session_field,
)


def _exchange(body="", url="http://127.0.0.1:3000/form", method="GET",
              request_body="", status=200):
    return Exchange(
        identity_label="alice",
        method=method,
        url=url,
        status=status,
        request_body=request_body,
        response_body=body,
    )


# --- field-name matching -------------------------------------------------

def test_session_field_matching_accepts_csrf_family():
    for name in ("csrf_token", "_csrf", "XSRF-TOKEN", "csrfToken",
                 "authenticity_token", "__RequestVerificationToken",
                 "nonce", "form_token", "session_token", "antiCsrf"):
        assert is_session_field(name), name


def test_session_field_matching_rejects_unrelated_names():
    for name in ("token", "access_token", "Authorization", "author",
                 "password", "username", "monkey", "csrfish"):
        # "csrfish" contains "csrf" and DOES match by design (substring
        # marker); keep it out of the reject list.
        if name == "csrfish":
            continue
        assert not is_session_field(name), name


# --- extraction ----------------------------------------------------------

def test_extracts_from_json_response_including_nested():
    store = SessionValueStore()
    learned = store.learn([_exchange(
        body=json.dumps({"data": {"csrf_token": "abc123", "name": "x"},
                         "meta": {"nonce": 42}})
    )])
    assert store.value_of("csrf_token") == "abc123"
    assert store.value_of("nonce") == "42"  # ints travel as strings
    assert {v.name for v in learned} == {"csrf_token", "nonce"}
    assert all(v.source_endpoint.startswith("GET ") for v in learned)


def test_extracts_from_html_hidden_input_and_meta_tag():
    html = (
        '<html><head><meta name="csrf-token" content="meta-value"></head>'
        '<body><form><input type="hidden" name="_csrf" value="form-value">'
        '<input type="text" name="title" value="hello"></form></body></html>'
    )
    values = extract_session_values([_exchange(body=html)])
    by_name = {v.name: v.value for v in values}
    assert by_name == {"csrf-token": "meta-value", "_csrf": "form-value"}


def test_latest_value_wins_and_observe_reports_only_changes():
    store = SessionValueStore()
    first = _exchange(body=json.dumps({"csrf_token": "one"}))
    rotated = _exchange(body=json.dumps({"csrf_token": "two"}))
    assert [v.value for v in store.observe(first)] == ["one"]
    assert store.observe(first) == []  # unchanged: not re-reported
    assert [v.value for v in store.observe(rotated)] == ["two"]
    assert store.value_of("csrf_token") == "two"


def test_extract_ignores_non_scalar_and_auth_fields():
    store = SessionValueStore()
    store.learn([_exchange(body=json.dumps({
        "csrf_token": {"nested": "object"},
        "access_token": "bearer-material",
        "nonce": None,
    }))])
    assert store.all() == []


# --- substitution --------------------------------------------------------

def _store_with_csrf(value="fresh-token"):
    store = SessionValueStore()
    store.learn([_exchange(body=json.dumps({"csrf_token": value}))])
    return store


def test_substitute_refreshes_json_body_by_name():
    store = _store_with_csrf()
    original = _exchange(
        method="POST",
        request_body=json.dumps({"csrf_token": "stale", "comment": "hi"}),
    )
    refreshed = store.substitute(original)
    assert json.loads(refreshed.request_body) == {
        "csrf_token": "fresh-token", "comment": "hi",
    }
    # the recorded original is never mutated
    assert json.loads(original.request_body)["csrf_token"] == "stale"


def test_substitute_refreshes_form_encoded_body_and_query():
    store = _store_with_csrf()
    original = _exchange(
        method="POST",
        url="http://127.0.0.1:3000/submit?csrf_token=stale&next=/home",
        request_body="csrf_token=stale&comment=hi",
    )
    refreshed = store.substitute(original)
    assert refreshed.url == (
        "http://127.0.0.1:3000/submit?csrf_token=fresh-token&next=%2Fhome"
    )
    assert refreshed.request_body == "csrf_token=fresh-token&comment=hi"


def test_substitute_matches_name_variants():
    store = _store_with_csrf()
    original = _exchange(
        method="POST",
        request_body=json.dumps({"CSRF-Token": "stale"}),
    )
    refreshed = store.substitute(original)
    assert json.loads(refreshed.request_body) == {"CSRF-Token": "fresh-token"}


def test_substitute_with_empty_store_changes_nothing():
    store = SessionValueStore()
    original = _exchange(
        method="POST",
        url="http://127.0.0.1:3000/x?csrf_token=stale",
        request_body=json.dumps({"csrf_token": "stale"}),
    )
    refreshed = store.substitute(original)
    assert refreshed.url == original.url
    assert refreshed.request_body == original.request_body


def test_substitute_leaves_unknown_fields_and_plain_bodies_alone():
    store = _store_with_csrf()
    original = _exchange(
        method="POST",
        request_body=json.dumps({"other_token": "keep-me"}),
    )
    assert store.substitute(original).request_body == original.request_body
    plain = _exchange(method="POST", request_body="not a form, just text")
    assert store.substitute(plain).request_body == "not a form, just text"


def test_substitute_preserves_exchange_metadata():
    store = _store_with_csrf()
    original = _exchange(method="PUT", status=403, request_body="{}")
    refreshed = store.substitute(original)
    assert refreshed.identity_label == "alice"
    assert refreshed.method == "PUT"
    assert refreshed.status == 403
