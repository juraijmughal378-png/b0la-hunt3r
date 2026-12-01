import pytest

from b0la_hunt3r.scope import OutOfScopeError, Scope


def test_localhost_allowed():
    assert Scope().check("http://localhost:8888") == "http://localhost:8888"


def test_loopback_ip_allowed():
    assert Scope().check("http://127.0.0.1:3000") == "http://127.0.0.1:3000"


def test_external_target_refused():
    with pytest.raises(OutOfScopeError):
        Scope().check("https://example.com")


def test_explicit_allowlist_extension():
    scope = Scope(allowed_hosts={"lab.internal"})
    assert scope.check("https://lab.internal") == "https://lab.internal"
