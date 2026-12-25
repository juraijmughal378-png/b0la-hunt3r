"""Python/Go parity honesty holes (Wave 5 lane AB, 2026-12-25).

Go refutes three Python claims: shell/request bodies do not make an
object shared (ownership lane M), a weak canary or a foreign-key ID
is not content proof (accessmatrix lane M), and secret-bearing
records do not render their secrets (models lane T). Each test here
reproduced against the Python reference before the fix.
"""
from __future__ import annotations

import pytest

from b0la_hunt3r.accessmatrix import build_access_matrix, response_contains_object
from b0la_hunt3r.exposure import scan_exchanges
from b0la_hunt3r.models import (
    Exchange,
    Finding,
    Identity,
    OwnedObject,
    SessionValue,
)
from b0la_hunt3r.ownership import OwnershipMap

BASE = "https://lab.example"


def _ex(label, url, body="", request_body="", method="GET", status=200):
    return Exchange(
        identity_label=label,
        method=method,
        url=url,
        status=status,
        request_body=request_body,
        response_body=body,
    )


@pytest.mark.parametrize(
    "body", ["", "{}", '{"id": 7}', '{"success": true}', "[]", "null", "true"]
)
def test_shell_bodies_do_not_mark_shared(body):
    """Identical shells prove both got a shell, not a public object."""
    omap = OwnershipMap()
    omap.observe(_ex("alice", f"{BASE}/api/things/7", body))
    omap.observe(_ex("bob", f"{BASE}/api/things/7", body))
    assert omap.is_shared("7") is False
    assert omap.shared_objects() == []


def test_id_only_list_slice_does_not_mark_shared():
    omap = OwnershipMap()
    for label in ("alice", "bob"):
        omap.observe(_ex(label, f"{BASE}/api/things", '[{"id": 7}]'))
    assert omap.is_shared("7") is False


def test_identical_request_body_does_not_mark_shared():
    """Shared is about content received; identical requests with
    different private responses must not mark the object public."""
    omap = OwnershipMap()
    request = '{"id": 7, "note": "same-request"}'
    omap.observe(_ex(
        "alice", f"{BASE}/api/search", '{"results": "alice-private"}',
        request_body=request,
    ))
    omap.observe(_ex(
        "bob", f"{BASE}/api/search", '{"results": "bob-private"}',
        request_body=request,
    ))
    assert omap.is_shared("7") is False


def test_real_identical_content_still_marks_shared():
    omap = OwnershipMap()
    body = '{"id": 7, "caption": "public post"}'
    omap.observe(_ex("alice", f"{BASE}/api/posts/7", body))
    omap.observe(_ex("bob", f"{BASE}/api/posts/7", body))
    assert omap.is_shared("7") is True


@pytest.mark.parametrize(
    "marker", ["a", "42", "aaaaaaaa", "abababab", "12345678", "abcdabcd"]
)
def test_weak_canary_is_not_content_proof(marker):
    obj = OwnedObject(
        "42", "alice", f"GET {BASE}/api/things/42", canary_marker=marker
    )
    unrelated = _ex(
        "bob", f"{BASE}/api/things/42",
        '{"error": "access denied 42", '
        '"pad": "aaaaaaaa abababab 12345678 abcdabcd"}',
    )
    assert response_contains_object(obj, unrelated) is False


def test_strong_canary_still_proves_and_padding_is_trimmed():
    obj = OwnedObject(
        "42", "alice", f"GET {BASE}/api/things/42",
        canary_marker="  CANARY-XYZ-99  ",
    )
    leaked = _ex(
        "bob", f"{BASE}/api/things/42", '{"note": "has CANARY-XYZ-99"}'
    )
    assert response_contains_object(obj, leaked) is True


@pytest.mark.parametrize(
    "body", ['{"owner": {"id": 42}}', '{"thing_id": 42}', '{"data": {"owner_id": 42}}']
)
def test_foreign_key_id_is_not_object_content(body):
    """A nested owner.id / thing_id naming the same number is a
    different object; it must not fabricate a policy_violation."""
    thing = OwnedObject("42", "alice", f"GET {BASE}/api/things/42")
    assert response_contains_object(
        thing, _ex("bob", f"{BASE}/api/things/42", body)
    ) is False


@pytest.mark.parametrize(
    "body",
    ['{"id": 42, "secret": "s"}', '{"items": [{"id": 42}]}', '{"data": {"id": 42}}'],
)
def test_element_identity_id_is_object_content(body):
    thing = OwnedObject("42", "alice", f"GET {BASE}/api/things/42")
    assert response_contains_object(
        thing, _ex("bob", f"{BASE}/api/things/42", body)
    ) is True


def test_shared_owner_slice_does_not_downgrade_matrix():
    """Both identities seeing the same public author slice of a
    private thing does not make the thing itself shared/allowed."""
    omap = OwnershipMap()
    for label in ("alice", "bob"):
        omap.observe(_ex(
            label, f"{BASE}/api/things/42",
            '{"owner": {"id": 42, "name": "public author"}, '
            f'"secret": "{label}-only"}}',
        ))
    matrix = build_access_matrix(omap)
    thing = next(o for o in omap.all_objects() if o.object_id == "42")
    cell = matrix.expectation_for("bob", thing)
    assert cell.expected == "denied"
    assert cell.basis == "non-owner"


def test_secret_records_do_not_render_secrets():
    identity = Identity(
        "alice",
        {"Authorization": "Bearer FAKE-TOKEN-1"},
        {"session": "FAKE-COOKIE-1"},
    )
    assert "FAKE-TOKEN-1" not in repr(identity)
    assert "FAKE-COOKIE-1" not in repr(identity)
    # Programmatic access is unchanged; only rendering is guarded.
    assert identity.auth_headers["Authorization"] == "Bearer FAKE-TOKEN-1"

    session = SessionValue("csrf", "FAKE-SESSION-1", f"GET {BASE}/form")
    assert "FAKE-SESSION-1" not in repr(session)
    assert session.value == "FAKE-SESSION-1"

    exchange = _ex(
        "alice",
        "https://user:FAKE-PW@lab.example/api?token=FAKE-Q#frag",
        '{"token": "FAKE-BODY"}',
        request_body='{"password": "FAKE-REQ"}',
    )
    rendered = repr(exchange)
    for secret in ("FAKE-PW", "FAKE-Q", "FAKE-BODY", "FAKE-REQ"):
        assert secret not in rendered

    obj = OwnedObject(
        "42", "alice", f"GET {BASE}/api/things/42",
        canary_marker="FAKE-CANARY-123",
    )
    assert "FAKE-CANARY-123" not in repr(obj)
    finding = Finding("t", "alice", "bob", f"GET {BASE}/api/things/42",
                      "FAKE-CANARY-123")
    assert "FAKE-CANARY-123" not in repr(finding)


def test_exposure_finding_url_is_redacted():
    report = scan_exchanges(
        [_ex(
            "alice",
            "https://user:FAKE-PW@lab.example/api/users/42"
            "?token=FAKE-Q#frag",
            '{"password_hash": "x"}',
        )],
        None,
    )
    assert report.findings
    for finding in report.findings:
        for secret in ("FAKE-PW", "FAKE-Q", "frag"):
            assert secret not in finding.url
