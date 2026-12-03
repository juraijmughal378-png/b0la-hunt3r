"""Ownership map: which identity owns which object.

The map learns from recorded exchanges: every object ID an identity is
seen touching is attributed to that identity, first owner wins. An ID
later seen under a different identity is a *conflict* — the original
owner is kept and the conflict stays visible via `conflicts()`, because
the Oracle treats conflicted objects as unusable evidence (they are
often shared or public objects, not BOLA targets).

`extract_object_ids` is a pure function: it proposes candidate IDs from
one exchange and makes no ownership claim by itself.
"""
from __future__ import annotations

import json
import re
from urllib.parse import urlparse

from .models import Exchange, OwnedObject

_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}"
    r"-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
_OBJECT_ID_RE = re.compile(r"^[0-9a-fA-F]{24}$")
_NUMERIC_RE = re.compile(r"^\d+$")


def _is_id_shaped(segment: str) -> bool:
    return bool(
        _NUMERIC_RE.match(segment)
        or _UUID_RE.match(segment)
        or _OBJECT_ID_RE.match(segment)
    )


def _ids_from_json(value: object, out: list[str]) -> None:
    """Collect ID candidates from a parsed JSON value, in walk order."""
    if isinstance(value, dict):
        for key, item in value.items():
            lowered = key.lower()
            if lowered == "id" or lowered.endswith("_id"):
                if isinstance(item, (str, int)) and str(item):
                    out.append(str(item))
            _ids_from_json(item, out)
    elif isinstance(value, list):
        for item in value:
            _ids_from_json(item, out)
    elif isinstance(value, str) and _UUID_RE.match(value):
        out.append(value)


def _ids_from_body(body: str, out: list[str]) -> None:
    if not body:
        return
    try:
        parsed = json.loads(body)
    except ValueError:
        return
    _ids_from_json(parsed, out)


def extract_object_ids(exchange: Exchange) -> list[str]:
    """Candidate object IDs from one exchange, deduplicated, first-seen
    order: ID-shaped URL path segments, then JSON request-body IDs, then
    JSON response-body IDs."""
    candidates: list[str] = []
    for segment in urlparse(exchange.url).path.split("/"):
        if segment and _is_id_shaped(segment):
            candidates.append(segment)
    _ids_from_body(exchange.request_body, candidates)
    _ids_from_body(exchange.response_body, candidates)

    seen: set[str] = set()
    result: list[str] = []
    for candidate in candidates:
        if candidate not in seen:
            seen.add(candidate)
            result.append(candidate)
    return result


class OwnershipMap:
    """Object ID -> owning identity, learned from exchanges.

    First owner wins: an ID attributed to one identity is never silently
    re-attributed to another. Contested attributions are recorded as
    conflicts instead.
    """

    def __init__(self) -> None:
        self._objects: dict[str, OwnedObject] = {}
        self._conflicts: list[tuple[str, str, str]] = []

    def observe(self, exchange: Exchange) -> list[OwnedObject]:
        """Learn from one exchange; return only newly learned objects.

        Every extracted ID is attributed to `exchange.identity_label`
        unless it is already owned by someone else — that is a conflict
        and the first owner is kept.
        """
        endpoint = f"{exchange.method} {exchange.url}"
        learned: list[OwnedObject] = []
        for object_id in extract_object_ids(exchange):
            obj = self._claim(object_id, exchange.identity_label, endpoint)
            if obj is not None:
                learned.append(obj)
        return learned

    def register(self, obj: OwnedObject) -> None:
        """Insert a pre-built object (e.g. a planted canary object).

        Registering an ID already owned by another identity is a
        conflict, handled exactly as in `observe`.
        """
        self._claim(obj.object_id, obj.owner_label, obj.source_endpoint, obj)

    def _claim(
        self,
        object_id: str,
        owner_label: str,
        source_endpoint: str,
        prebuilt: OwnedObject | None = None,
    ) -> OwnedObject | None:
        """Attribute `object_id` to `owner_label`; return it if newly
        learned, None if already known. Records a conflict when the ID
        is owned by a different identity."""
        existing = self._objects.get(object_id)
        if existing is not None:
            if existing.owner_label != owner_label:
                conflict = (object_id, existing.owner_label, owner_label)
                if conflict not in self._conflicts:
                    self._conflicts.append(conflict)
            return None
        obj = prebuilt or OwnedObject(
            object_id=object_id,
            owner_label=owner_label,
            source_endpoint=source_endpoint,
        )
        self._objects[object_id] = obj
        return obj

    def owner_of(self, object_id: str) -> str | None:
        """The owning identity's label, or None if the object is unknown."""
        obj = self._objects.get(object_id)
        return obj.owner_label if obj is not None else None

    def objects_owned_by(self, owner_label: str) -> list[OwnedObject]:
        """All objects attributed to one identity, in first-seen order."""
        return [
            obj for obj in self._objects.values() if obj.owner_label == owner_label
        ]

    def all_objects(self) -> list[OwnedObject]:
        """Every known object, in first-seen order."""
        return list(self._objects.values())

    def conflicts(self) -> list[tuple[str, str, str]]:
        """(object_id, kept_owner_label, rejected_owner_label) for every
        ownership conflict seen so far."""
        return list(self._conflicts)
