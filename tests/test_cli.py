"""CLI tests: the front end wires the built modules into commands.

Everything here runs offline against fixtures and the bundled
examples — no lab, no network. The sample-export assertions pin the
flagship flow's summary so a wiring regression cannot silently turn
the demo's BOLA catch into a clean run.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from b0la_hunt3r import __version__
from b0la_hunt3r.cli import main

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"

GOOD_CONFIG = """\
identities:
  - label: alice
    auth_headers:
      Authorization: "Bearer test-token-alice"
  - label: bob
    cookies:
      session: "test-session-bob"
"""

BAD_CONFIG = """\
identities:
  - label: alice
    auth_headers:
      Authorization: "Bearer only-one-identity"
"""


def test_no_args_prints_banner_and_usage(capsys):
    assert main([]) == 0
    out = capsys.readouterr().out
    assert "verification-first BOLA hunter" in out
    assert "analyze" in out
    assert "skeleton" not in out.lower()


def test_version(capsys):
    with pytest.raises(SystemExit) as excinfo:
        main(["--version"])
    assert excinfo.value.code == 0
    assert __version__ in capsys.readouterr().out


def test_bare_target_out_of_scope_refused(capsys):
    assert main(["https://example.com"]) == 2
    assert "REFUSED" in capsys.readouterr().err


def test_bare_target_in_scope(capsys):
    assert main(["http://127.0.0.1:3000"]) == 0
    assert "Target in scope" in capsys.readouterr().out


def test_validate_config_good(tmp_path, capsys):
    config = tmp_path / "identities.yaml"
    config.write_text(GOOD_CONFIG, encoding="utf-8")
    assert main(["validate-config", str(config)]) == 0
    out = capsys.readouterr().out
    assert "Config OK" in out
    assert "alice" in out and "bob" in out
    assert "Authorization" in out and "session" in out
    # Names are printed; values never are.
    assert "test-token-alice" not in out
    assert "test-session-bob" not in out


def test_validate_config_bad(tmp_path, capsys):
    config = tmp_path / "identities.yaml"
    config.write_text(BAD_CONFIG, encoding="utf-8")
    assert main(["validate-config", str(config)]) == 2
    assert "INVALID CONFIG" in capsys.readouterr().err


def test_validate_config_missing_file(tmp_path, capsys):
    assert main(["validate-config", str(tmp_path / "nope.yaml")]) == 2
    assert "INVALID CONFIG" in capsys.readouterr().err


def test_validate_config_bundled_example(capsys):
    example = EXAMPLES / "identities.example.yaml"
    assert main(["validate-config", str(example)]) == 0
    assert "Config OK" in capsys.readouterr().out


def test_analyze_sample_export(capsys):
    assert main(["analyze", str(EXAMPLES / "sample-export.json")]) == 0
    out = capsys.readouterr().out
    assert "objects: 8" in out
    assert "alice: 6 objects" in out
    assert "bob: 2 objects" in out
    assert "true conflicts: 4" in out
    assert "shared objects: 2" in out
    assert "expectations: 8" in out
    assert "as_expected: 7" in out
    assert "inconclusive: 1" in out
    assert "policy_violation: 1" in out
    # The flagged BOLA catch is printed in full.
    assert "[policy_violation] bob -> object 42" in out
    assert "[inconclusive] bob -> object 44" in out


def test_analyze_missing_export(capsys):
    assert main(["analyze", "does-not-exist.json"]) == 2
    assert "ERROR" in capsys.readouterr().err


def test_coverage_fixture(tmp_path, capsys):
    spec = {
        "openapi": "3.0.1",
        "info": {"title": "mini", "version": "1"},
        "paths": {
            "/api/things/{id}": {"get": {"operationId": "getThing"}},
            "/api/admin/users": {"get": {"operationId": "listUsers"}},
        },
    }
    spec_path = tmp_path / "spec.json"
    spec_path.write_text(json.dumps(spec), encoding="utf-8")
    export = [
        {
            "identity_label": "alice",
            "method": "GET",
            "url": "http://127.0.0.1:3000/api/things/42",
            "status": 200,
            "request_body": "",
            "response_body": '{"id": 42}',
        }
    ]
    export_path = tmp_path / "export.json"
    export_path.write_text(json.dumps(export), encoding="utf-8")
    assert main(["coverage", "--spec", str(spec_path), str(export_path)]) == 0
    out = capsys.readouterr().out
    assert "operations in spec: 2" in out
    assert "covered: 1" in out
    assert "uncovered: 1" in out
    assert "alice: 1 operations" in out
    assert "GET /api/admin/users (listUsers)" in out


def test_coverage_bundled_example(capsys):
    assert main([
        "coverage",
        "--spec", str(EXAMPLES / "sample-spec.json"),
        str(EXAMPLES / "sample-export.json"),
    ]) == 0
    out = capsys.readouterr().out
    assert "operations in spec: 3" in out
    assert "uncovered: 1" in out
