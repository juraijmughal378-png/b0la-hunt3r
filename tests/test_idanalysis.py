"""Identifier-format analysis: per-family ID shape profiling."""
from __future__ import annotations

import json

from b0la_hunt3r.idanalysis import profile_families, profile_family
from b0la_hunt3r.models import Exchange
from b0la_hunt3r.ownership import OwnershipMap


def _observe(omap: OwnershipMap, label: str, url: str, body: str) -> None:
    omap.observe(Exchange(
        identity_label=label, method="GET", url=url, status=200,
        request_body="", response_body=body,
    ))


def test_dense_integers_are_sequential_and_predictable():
    profile = profile_family(
        "GET /api/things/{id}", ["41", "42", "43", "44", "45"])
    assert profile.kind == "sequential"
    assert profile.predictable is True
    assert profile.min_id == "41"
    assert profile.max_id == "45"


def test_sparse_integers_are_numeric_not_sequential():
    profile = profile_family(
        "GET /api/things/{id}", ["3", "400", "9000"])
    assert profile.kind == "numeric"
    assert profile.predictable is False


def test_too_few_integers_are_not_called_sequential():
    profile = profile_family("GET /api/things/{id}", ["7", "8"])
    assert profile.kind == "numeric"
    assert profile.predictable is False


def test_uuid_family_profile():
    ids = [
        "209f5b8b-b06b-4434-8a64-2b7060612186",
        "3f6b2f90-1a2b-4c3d-9e8f-0123456789ab",
    ]
    profile = profile_family("GET /api/vehicles/{id}", ids)
    assert profile.kind == "uuid"
    assert profile.predictable is False
    assert profile.entropy_bits > 40


def test_long_hex_ids_profile_as_hex():
    profile = profile_family(
        "GET /api/docs/{id}", ["507f1f77bcf86cd799439011"])
    assert profile.kind == "hex"


def test_long_tokens_profile_as_token():
    profile = profile_family(
        "GET /api/posts/{id}", ["LWqdNCx7kjfWsDSHoqx2TJ"])
    assert profile.kind == "token"
    assert profile.predictable is False


def test_mixed_family_when_no_shape_dominates():
    profile = profile_family(
        "GET /api/x/{id}",
        ["12",
         "209f5b8b-b06b-4434-8a64-2b7060612186",
         "507f1f77bcf86cd799439011"])
    assert profile.kind == "mixed"


def test_profile_families_reads_the_ownership_map():
    omap = OwnershipMap()
    _observe(omap, "alice", "http://127.0.0.1:3000/api/things",
             json.dumps({"things": [{"id": 1}, {"id": 2}, {"id": 3}]}))
    _observe(omap, "alice", "http://127.0.0.1:3000/api/widgets",
             json.dumps({"widgets": [
                 {"id": "209f5b8b-b06b-4434-8a64-2b7060612186"}]}))
    profiles = {p.family: p for p in profile_families(omap)}
    assert profiles["api/things"].kind == "sequential"
    assert profiles["api/widgets"].kind == "uuid"
