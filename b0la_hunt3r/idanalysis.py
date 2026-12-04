"""Identifier-format analysis of the object IDs in a recording.

Off-plan extra, built 2026-12-04 from the second extra-research
round (see `~/workspace/research_notes/bola-extra-research-20261204/`).
Tools like IDORalyzer and the GitLab identifier-analysis write-ups
make the same point from the offensive side: *how guessable an
object ID is* decides how a BOLA is exploited in practice. A dense
sequential integer can be enumerated by counting — no leak needed.
A UUID cannot; the attacker needs the ID handed to them (a list
endpoint, a shared reference, another response). That difference is
prioritisation signal for the analyst: test the enumerable families
first, and read "unguessable" families as *leak-driven* — where the
list/reference surface matters more than the detail route.

This module profiles each endpoint family in an `OwnershipMap`:
the dominant ID shape, whether the integers are dense enough to be
enumerable, and a rough entropy estimate for the opaque shapes.
It is descriptive statistics over IDs the tool already observed —
no traffic, no guessing, no requests. A "predictable" profile is
context, never a finding: sequential IDs behind a working ownership
check are fine, and this module claims nothing about any check.
"""
from __future__ import annotations

import math
import re
from collections import Counter

from .models import IdFamilyProfile
from .ownership import OwnershipMap

_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
    r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
_HEX_RE = re.compile(r"^[0-9a-fA-F]{16,}$")
_TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{16,}$")
_SHORT_RE = re.compile(r"^[A-Za-z0-9_-]{1,15}$")

_NOTES = {
    "sequential": (
        "Dense integers: anyone who has seen a few IDs can enumerate "
        "the rest by counting. Prioritise this family — a missing "
        "ownership check here is exploitable with no other leak."
    ),
    "numeric": (
        "Integers, but the observed sample is sparse or small: gaps "
        "may be deleted rows, other tenants, or unobserved traffic. "
        "Treat enumeration as plausible, not proven."
    ),
    "uuid": (
        "UUIDs are unguessable in practice; reaching another user's "
        "object needs the ID leaked (list endpoints, references in "
        "other responses), not enumeration."
    ),
    "hex": (
        "Long hex identifiers (ObjectId-style): unguessable by "
        "counting; exploitation needs a leaked ID."
    ),
    "token": (
        "Long opaque tokens: unguessable by counting; exploitation "
        "needs a leaked ID."
    ),
    "short": (
        "Short alphanumeric IDs: the space is small enough that "
        "enumeration is cheap if the endpoint allows it — check "
        "rate limiting and ownership together."
    ),
    "mixed": (
        "No dominant ID shape in this family — it may aggregate "
        "several resources, or the sample is too varied to profile."
    ),
    "other": (
        "IDs do not match a known shape; profile by inspection of "
        "the samples."
    ),
}


def _shape(object_id: str) -> str:
    if object_id.isdigit():
        return "numeric"
    if _UUID_RE.match(object_id):
        return "uuid"
    if _HEX_RE.match(object_id):
        return "hex"
    if _TOKEN_RE.match(object_id):
        return "token"
    if _SHORT_RE.match(object_id):
        return "short"
    return "other"


def _entropy_bits(ids: list[str]) -> float:
    """Rough guesswork estimate: per-character Shannon entropy of
    the pooled characters times the median ID length."""
    pooled = "".join(ids)
    if not pooled:
        return 0.0
    counts = Counter(pooled)
    total = len(pooled)
    per_char = -sum(
        (n / total) * math.log2(n / total) for n in counts.values()
    )
    lengths = sorted(len(i) for i in ids)
    median = lengths[len(lengths) // 2]
    return round(per_char * median, 1)


def profile_family(family: str, ids: list[str]) -> IdFamilyProfile:
    """Profile one endpoint family's observed object IDs."""
    shapes = Counter(_shape(i) for i in ids)
    dominant, dominant_count = shapes.most_common(1)[0]
    kind = dominant if dominant_count / len(ids) >= 0.6 else "mixed"
    profile = IdFamilyProfile(
        family=family,
        count=len(ids),
        kind=kind,
        predictable=False,
        sample=tuple(sorted(ids)[:3]),
    )
    if kind == "numeric":
        values = sorted(int(i) for i in ids if i.isdigit())
        profile.min_id = str(values[0])
        profile.max_id = str(values[-1])
        span = values[-1] - values[0] + 1
        if len(values) >= 3 and len(values) / span >= 0.5:
            profile.kind = "sequential"
            profile.predictable = True
    if profile.kind not in ("sequential",):
        profile.entropy_bits = _entropy_bits(ids)
    profile.note = _NOTES[profile.kind]
    return profile


def profile_families(ownership: OwnershipMap) -> list[IdFamilyProfile]:
    """Profile every endpoint family in the ownership map, in
    family-name order. Families the map keys by extraction route
    (`<family>#<field path>` for body-extracted IDs) are merged
    back into their base family — the analyst thinks in resources,
    not in which JSON field an ID was read from."""
    merged: dict[str, list[str]] = {}
    for family, ids in ownership.families().items():
        base = family.split("#", 1)[0]
        merged.setdefault(base, []).extend(ids)
    return [
        profile_family(family, sorted(set(ids)))
        for family, ids in sorted(merged.items())
    ]
