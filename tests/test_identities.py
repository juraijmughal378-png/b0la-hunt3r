import pytest

from b0la_hunt3r.identities import IdentityConfigError, load_identities

VALID = """
identities:
  - label: alice
    auth_headers:
      Authorization: "Bearer token-a"
  - label: bob
    cookies:
      session: "cookie-b"
"""


def _write(tmp_path, text):
    path = tmp_path / "identities.yaml"
    path.write_text(text, encoding="utf-8")
    return path


def test_valid_load(tmp_path):
    identities = load_identities(_write(tmp_path, VALID))
    assert [i.label for i in identities] == ["alice", "bob"]
    assert identities[0].auth_headers == {"Authorization": "Bearer token-a"}
    assert identities[0].cookies == {}
    assert identities[1].auth_headers == {}
    assert identities[1].cookies == {"session": "cookie-b"}


def test_fewer_than_two_identities_rejected(tmp_path):
    text = """
identities:
  - label: alice
    auth_headers:
      Authorization: "Bearer token-a"
"""
    with pytest.raises(IdentityConfigError):
        load_identities(_write(tmp_path, text))


def test_duplicate_labels_rejected(tmp_path):
    text = """
identities:
  - label: alice
    auth_headers:
      Authorization: "Bearer token-a"
  - label: alice
    cookies:
      session: "cookie-b"
"""
    with pytest.raises(IdentityConfigError):
        load_identities(_write(tmp_path, text))


def test_missing_auth_rejected(tmp_path):
    text = """
identities:
  - label: alice
    auth_headers:
      Authorization: "Bearer token-a"
  - label: bob
"""
    with pytest.raises(IdentityConfigError):
        load_identities(_write(tmp_path, text))


def test_empty_auth_rejected(tmp_path):
    text = """
identities:
  - label: alice
    auth_headers:
      Authorization: "Bearer token-a"
  - label: bob
    auth_headers: {}
    cookies: {}
"""
    with pytest.raises(IdentityConfigError):
        load_identities(_write(tmp_path, text))
