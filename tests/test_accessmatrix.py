import pytest

from b0la_hunt3r.accessmatrix import (
    build_access_matrix,
    classify_access,
    response_contains_object,
    verdicts_for_exchange,
)
from b0la_hunt3r.models import Exchange, OwnedObject, PolicyOverride
from b0la_hunt3r.ownership import OwnershipMap

BASE = "http://127.0.0.1:8888"


def _exchange(label, method, url, status=200, response_body="", request_body=""):
    return Exchange(
        identity_label=label,
        method=method,
        url=url,
        status=status,
        request_body=request_body,
        response_body=response_body,
    )


def _private_map():
    """alice owns thing 42, bob owns thing 43; nothing shared."""
    ownership = OwnershipMap()
    ownership.observe(_exchange(
        "alice", "GET", f"{BASE}/api/things/42",
        response_body='{"id": 42, "name": "alice-thing", "secret": "a-secret"}',
    ))
    ownership.observe(_exchange(
        "bob", "GET", f"{BASE}/api/things/43",
        response_body='{"id": 43, "name": "bob-thing", "secret": "b-secret"}',
    ))
    return ownership


def _object(ownership, object_id):
    return next(
        obj for obj in ownership.all_objects() if obj.object_id == object_id
    )


def test_matrix_derivation_owner_and_non_owner():
    ownership = _private_map()
    matrix = build_access_matrix(ownership)
    assert matrix.identities() == ["alice", "bob"]
    assert len(matrix.expectations()) == 4
    assert matrix.expected("alice", "42") == "allowed"
    assert matrix.expected("bob", "42") == "denied"
    assert matrix.expected("alice", "43") == "denied"
    assert matrix.expected("bob", "43") == "allowed"
    thing42 = _object(ownership, "42")
    assert matrix.expectation_for("alice", thing42).basis == "owner"
    assert matrix.expectation_for("bob", thing42).basis == "non-owner"


def test_matrix_shared_object_allowed_for_everyone():
    ownership = OwnershipMap()
    body = '{"id": 7, "caption": "public post"}'
    ownership.observe(_exchange(
        "alice", "GET", f"{BASE}/community/posts/7", response_body=body
    ))
    ownership.observe(_exchange(
        "bob", "GET", f"{BASE}/community/posts/7", response_body=body
    ))
    ownership.observe(_exchange(
        "alice", "GET", f"{BASE}/api/things/42",
        response_body='{"id": 42, "secret": "a-secret"}',
    ))
    assert ownership.is_shared("7")
    matrix = build_access_matrix(ownership)
    post7 = _object(ownership, "7")
    assert matrix.expectation_for("alice", post7).basis == "owner"
    shared_cell = matrix.expectation_for("bob", post7)
    assert shared_cell.expected == "allowed"
    assert shared_cell.basis == "shared"
    # The private object stays denied for the non-owner.
    assert matrix.expected("bob", "42") == "denied"


def test_matrix_override_wildcard_and_exact():
    ownership = _private_map()
    matrix = build_access_matrix(
        ownership,
        identities=["alice", "bob", "admin"],
        overrides=[
            PolicyOverride("admin", "*", "allowed"),
            PolicyOverride("admin", "42", "denied"),
            PolicyOverride("alice", "42", "denied"),
        ],
    )
    thing42 = _object(ownership, "42")
    thing43 = _object(ownership, "43")
    # Exact-object override beats the identity-wide wildcard.
    admin42 = matrix.expectation_for("admin", thing42)
    assert (admin42.expected, admin42.basis) == ("denied", "override")
    admin43 = matrix.expectation_for("admin", thing43)
    assert (admin43.expected, admin43.basis) == ("allowed", "override")
    # An override can also deny an owner their own object.
    alice42 = matrix.expectation_for("alice", thing42)
    assert (alice42.expected, alice42.basis) == ("denied", "override")
    # Untouched cells keep the derived defaults.
    assert matrix.expected("bob", "42") == "denied"
    assert matrix.expectation_for("bob", thing42).basis == "non-owner"


def test_matrix_override_rejects_bad_expected():
    ownership = _private_map()
    with pytest.raises(ValueError):
        build_access_matrix(
            ownership, overrides=[PolicyOverride("admin", "*", "maybe")]
        )


def test_matrix_expected_ambiguous_bare_id():
    ownership = OwnershipMap()
    ownership.observe(_exchange(
        "alice", "GET", f"{BASE}/api/things/9",
        response_body='{"id": 9, "secret": "a"}',
    ))
    ownership.observe(_exchange(
        "bob", "GET", f"{BASE}/api/widgets/9",
        response_body='{"id": 9, "secret": "b"}',
    ))
    matrix = build_access_matrix(ownership)
    # bob is denied alice's thing 9 but owns widget 9: the bare ID
    # has no single expectation, the endpoint-scoped lookup does.
    assert matrix.expected("bob", "9") is None
    assert matrix.expected(
        "bob", "9", endpoint=f"GET {BASE}/api/things/9"
    ) == "denied"
    assert matrix.expected(
        "bob", "9", endpoint=f"GET {BASE}/api/widgets/9"
    ) == "allowed"
    assert matrix.expected("mallory", "9") is None
    assert matrix.expected("alice", "12345") is None


def test_classify_violation_requires_real_content():
    ownership = _private_map()
    matrix = build_access_matrix(ownership)
    thing42 = _object(ownership, "42")
    verdict = classify_access(
        matrix, thing42, identity_label="bob", status=200,
        content_returned=True,
    )
    assert verdict.verdict == "policy_violation"
    assert verdict.expected == "denied"
    # A bare 2xx without the object's content is not a violation.
    verdict = classify_access(
        matrix, thing42, identity_label="bob", status=200,
        content_returned=False,
    )
    assert verdict.verdict == "inconclusive"


def test_classify_denied_as_expected_on_refusal():
    ownership = _private_map()
    matrix = build_access_matrix(ownership)
    thing42 = _object(ownership, "42")
    for status in (401, 403, 404):
        verdict = classify_access(
            matrix, thing42, identity_label="bob", status=status,
            content_returned=False,
        )
        assert verdict.verdict == "as_expected"
    for status in (302, 500):
        verdict = classify_access(
            matrix, thing42, identity_label="bob", status=status,
            content_returned=False,
        )
        assert verdict.verdict == "inconclusive"


def test_classify_allowed_side():
    ownership = _private_map()
    matrix = build_access_matrix(ownership)
    thing42 = _object(ownership, "42")
    verdict = classify_access(
        matrix, thing42, identity_label="alice", status=200,
        content_returned=True,
    )
    assert verdict.verdict == "as_expected"
    # The owner refused their own object decides nothing here.
    verdict = classify_access(
        matrix, thing42, identity_label="alice", status=403,
        content_returned=False,
    )
    assert verdict.verdict == "inconclusive"
    # Nor does a 2xx that did not actually return the object.
    verdict = classify_access(
        matrix, thing42, identity_label="alice", status=200,
        content_returned=False,
    )
    assert verdict.verdict == "inconclusive"


def test_classify_unknown_pair_is_inconclusive():
    ownership = _private_map()
    matrix = build_access_matrix(ownership)
    thing42 = _object(ownership, "42")
    verdict = classify_access(
        matrix, thing42, identity_label="mallory", status=200,
        content_returned=True,
    )
    assert verdict.verdict == "inconclusive"
    assert verdict.expected == "unknown"


def test_response_contains_object_canary():
    obj = OwnedObject(
        object_id="99",
        owner_label="alice",
        source_endpoint=f"GET {BASE}/api/notes/99",
        canary_marker="CANARY-XYZ-99",
    )
    leaked = _exchange(
        "bob", "GET", f"{BASE}/api/notes/99",
        response_body='{"note": "contains CANARY-XYZ-99 inside"}',
    )
    assert response_contains_object(obj, leaked)
    clean = _exchange(
        "bob", "GET", f"{BASE}/api/notes/99",
        response_body='{"note": "nothing here"}',
    )
    assert not response_contains_object(obj, clean)


def test_response_contains_object_body_identification():
    ownership = _private_map()
    thing42 = _object(ownership, "42")
    leaked = _exchange(
        "bob", "GET", f"{BASE}/api/things/42",
        response_body='{"id": 42, "name": "alice-thing", "secret": "a-secret"}',
    )
    assert response_contains_object(thing42, leaked)
    # A 2xx shell that never identifies the object is not content.
    shell = _exchange(
        "bob", "GET", f"{BASE}/api/things/42",
        response_body='{"status": "ok"}',
    )
    assert not response_contains_object(thing42, shell)
    empty = _exchange("bob", "GET", f"{BASE}/api/things/42", response_body="")
    assert not response_contains_object(thing42, empty)


def test_verdicts_for_exchange_flags_cross_identity_leak():
    ownership = _private_map()
    matrix = build_access_matrix(ownership)
    leak = _exchange(
        "bob", "GET", f"{BASE}/api/things/42",
        response_body='{"id": 42, "name": "alice-thing", "secret": "a-secret"}',
    )
    verdicts = verdicts_for_exchange(matrix, ownership, leak)
    assert len(verdicts) == 1
    assert verdicts[0].object_id == "42"
    assert verdicts[0].verdict == "policy_violation"
    own = _exchange(
        "alice", "GET", f"{BASE}/api/things/42",
        response_body='{"id": 42, "name": "alice-thing", "secret": "a-secret"}',
    )
    verdicts = verdicts_for_exchange(matrix, ownership, own)
    assert len(verdicts) == 1
    assert verdicts[0].verdict == "as_expected"


def test_verdicts_for_exchange_shared_object_is_expected():
    ownership = OwnershipMap()
    body = '{"id": 7, "caption": "public post"}'
    ownership.observe(_exchange(
        "alice", "GET", f"{BASE}/community/posts/7", response_body=body
    ))
    ownership.observe(_exchange(
        "bob", "GET", f"{BASE}/community/posts/7", response_body=body
    ))
    matrix = build_access_matrix(ownership)
    verdicts = verdicts_for_exchange(
        matrix,
        ownership,
        _exchange("bob", "GET", f"{BASE}/community/posts/7", response_body=body),
    )
    assert len(verdicts) == 1
    assert verdicts[0].verdict == "as_expected"
