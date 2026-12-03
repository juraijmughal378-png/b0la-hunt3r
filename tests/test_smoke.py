"""Tests for labs/smoke_test.py (lab tooling, loaded by path)."""
from __future__ import annotations

import importlib.util
import io
import urllib.error
from pathlib import Path
from unittest import mock

SPEC = importlib.util.spec_from_file_location(
    "smoke_test", Path(__file__).resolve().parent.parent / "labs" / "smoke_test.py"
)
assert SPEC is not None and SPEC.loader is not None
smoke_test = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(smoke_test)


class _FakeResponse:
    def __init__(self, status: int):
        self.status = status

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def test_service_up_on_200():
    with mock.patch.object(
        smoke_test.urllib.request, "urlopen", return_value=_FakeResponse(200)
    ):
        ok, detail = smoke_test.check_service("x", "http://127.0.0.1:1/")
    assert ok is True
    assert "200" in detail


def test_http_error_still_counts_as_up():
    error = urllib.error.HTTPError("http://127.0.0.1:1/", 404, "Not Found", {}, io.BytesIO(b""))
    with mock.patch.object(smoke_test.urllib.request, "urlopen", side_effect=error):
        ok, detail = smoke_test.check_service("x", "http://127.0.0.1:1/")
    assert ok is True
    assert "404" in detail


def test_connection_refused_counts_as_down():
    with mock.patch.object(
        smoke_test.urllib.request,
        "urlopen",
        side_effect=urllib.error.URLError("Connection refused"),
    ):
        ok, detail = smoke_test.check_service("x", "http://127.0.0.1:1/")
    assert ok is False
    assert "unreachable" in detail


def test_services_list_covers_both_labs():
    urls = [url for _, url in smoke_test.SERVICES]
    assert any("8888" in url for url in urls), "crAPI must be checked"
    assert any("3000" in url for url in urls), "Juice Shop must be checked"


def test_services_list_covers_each_crapi_service():
    urls = [url for _, url in smoke_test.SERVICES]
    assert any("8080" in url for url in urls), "identity service must be checked"
    assert any("8087" in url for url in urls), "community service must be checked"
    assert any("8000" in url for url in urls), "workshop service must be checked"
