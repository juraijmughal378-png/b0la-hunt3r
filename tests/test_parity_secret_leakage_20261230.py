"""Second-pass Python parity / secret-leakage checks (Wave 12 lane CN,
2026-12-30).

The first pass (test_parity_honesty_20261225) guarded the reprs of
Identity/Exchange/SessionValue/OwnedObject/Finding and the URL stored
on exposure findings. This pass covers the rendering surfaces that
still carried the same secrets verbatim: endpoint families derived
from a URL, the access-matrix cell repr, a manually built exposure
finding's repr, the CLI's target echo, and the identities-file YAML
parse error (PyYAML embeds a snippet of the offending line, and that
file is where the auth tokens live). Each test reproduced against the
Python reference before the fix; positive controls pin that ordinary
routes, programmatic field access and valid configs are unchanged.
"""
from __future__ import annotations

import contextlib
import io
import tempfile
from pathlib import Path

from b0la_hunt3r.accessmatrix import build_access_matrix
from b0la_hunt3r.cli import main
from b0la_hunt3r.coverage import load_spec
from b0la_hunt3r.identities import IdentityConfigError, load_identities
from b0la_hunt3r.models import Exchange, ExposureFinding
from b0la_hunt3r.ownership import OwnershipMap, endpoint_family

MARKER = "FAKELEAK1"
BASE = "https://lab.example"


def test_endpoint_family_folds_credential_segments():
    """redacted_url folds these segments; the family derived from the
    same URL must not keep them — families are printed (ids profile)
    and stored on ObjectRefs."""
    for segment in (
        f"password={MARKER}",
        f"alice:{MARKER}",
        f"sk-{MARKER}",
        f"app;sid={MARKER}",
        "alice@example.com",
    ):
        family = endpoint_family(
            f"GET {BASE}/reset/{segment}/things/42", "42"
        )
        assert MARKER not in family, family
        assert "alice@example.com" not in family, family
        assert family == "reset/{redacted}/things/{id}", family


def test_ownership_families_do_not_carry_url_secrets():
    omap = OwnershipMap()
    omap.observe(Exchange(
        identity_label="alice",
        method="GET",
        url=f"{BASE}/reset/password={MARKER}/things/42",
        status=200,
        response_body='{"id": 42, "name": "thing"}',
    ))
    rendered = repr(omap.families()) + repr(omap.ambiguous_ids())
    assert MARKER not in rendered, rendered


def test_access_expectation_repr_redacts_source_endpoint():
    omap = OwnershipMap()
    omap.observe(Exchange(
        identity_label="alice",
        method="GET",
        url=f"https://user:{MARKER}@lab.example/api/things/42?x={MARKER}",
        status=200,
        response_body='{"id": 42, "name": "thing"}',
    ))
    matrix = build_access_matrix(omap, identities=["alice", "bob"])
    for cell in matrix.expectations():
        assert MARKER not in repr(cell), repr(cell)
        # Programmatic access is unchanged; only rendering is guarded.
        assert MARKER in cell.source_endpoint


def test_exposure_finding_repr_redacts_url_and_operation():
    finding = ExposureFinding(
        identity_label="alice",
        method="GET",
        url=f"https://user:{MARKER}@lab.example/api?x={MARKER}",
        operation=f"GET /reset/password={MARKER}",
        field_path="password_hash",
        kind="sensitive_field",
    )
    assert MARKER not in repr(finding), repr(finding)
    assert MARKER in finding.url  # stored value untouched


def test_cli_target_echo_is_redacted():
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        rc = main([f"http://user:{MARKER}@127.0.0.1:3000/api?x={MARKER}"])
    assert rc == 0
    assert MARKER not in out.getvalue(), out.getvalue()
    assert "Target in scope: http://127.0.0.1:3000/api" in out.getvalue()


def test_identities_yaml_error_does_not_echo_file_content():
    """A malformed identities file: PyYAML's error embeds the
    offending line, which is exactly where a token sits. Neither the
    raised error nor its chained context may carry it."""
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "identities.yaml"
        path.write_text(
            "identities:\n"
            "  - label: alice\n"
            "    auth_headers:\n"
            f'      Authorization: "Bearer {MARKER}\n',
            encoding="utf-8",
        )
        try:
            load_identities(path)
        except IdentityConfigError as exc:
            assert MARKER not in str(exc), str(exc)
            context = exc.__context__
            assert context is None or MARKER not in str(context), context
        else:
            raise AssertionError("malformed YAML must raise")


def test_load_spec_yaml_error_does_not_echo_file_content():
    """Same PyYAML snippet hazard on the spec path (a spec can carry
    example credentials); the error must be a clean ValueError the
    CLI already handles, with no file content in it or its context."""
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "spec.yaml"
        path.write_text(
            "openapi: 3.0.0\n"
            "paths:\n"
            f'  /reset: {{description: "Bearer {MARKER}}}\n',
            encoding="utf-8",
        )
        try:
            load_spec(path)
        except ValueError as exc:
            assert MARKER not in str(exc), str(exc)
            context = exc.__context__
            assert context is None or MARKER not in str(context), context
        else:
            raise AssertionError("malformed YAML spec must raise")


def test_positive_controls_unchanged():
    # Ordinary routes and ID folding keep their exact family shape.
    assert endpoint_family(f"GET {BASE}/api/v2/things/42", "42") == \
        "api/v2/things/{id}"
    assert endpoint_family(f"GET {BASE}/api/things", None) == "api/things"
    # Bare in-scope target still echoes readably.
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        assert main(["127.0.0.1:3000"]) == 0
    assert "Target in scope: 127.0.0.1:3000" in out.getvalue()
    # A valid identities file still loads with values intact.
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "identities.yaml"
        path.write_text(
            "identities:\n"
            "  - label: alice\n"
            "    auth_headers:\n"
            f'      Authorization: "Bearer {MARKER}"\n'
            "  - label: bob\n"
            "    cookies:\n"
            '      session: "cookie-b"\n',
            encoding="utf-8",
        )
        identities = load_identities(path)
    assert [i.label for i in identities] == ["alice", "bob"]
    assert identities[0].auth_headers["Authorization"] == \
        f"Bearer {MARKER}"
