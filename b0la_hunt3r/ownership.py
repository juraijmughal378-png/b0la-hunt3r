"""Ownership map: which identity owns which object.

The map learns from recorded exchanges: every object ID an identity is
seen touching is attributed to that identity, first owner wins. An ID
later seen under a different identity is a *conflict* — the original
owner is kept and the conflict stays visible via `conflicts()`, because
the Oracle treats conflicted objects as unusable evidence (they are
often shared or public objects, not BOLA targets).

Objects are keyed by (object ID, endpoint family), not by bare ID:
some apps (Juice Shop) reuse the same numeric ID in several tables —
alice's address 7, alice's card 7 and bob's basket 7 are three
different objects that a bare-ID map cannot tell apart (verified live,
2026-12-03). The endpoint family is the source endpoint with concrete
IDs normalised away, so the same route for different objects shares a
family. `owner_of` remains a bare-ID lookup and is only meaningful when
the ID is unambiguous; `owner_of_at` resolves an ID within one
endpoint's family.

A *conflict* is narrow: the same (family, ID) claimed by two
identities — one attribution must be wrong. The same bare ID claimed
by different identities in *different* families is cross-collection
ID reuse, not a conflict: each (family, ID) attribution is sound, but
the bare ID is ambiguous and `owner_of` cannot be trusted for it.
`conflicts()` reports only true conflicts; `ambiguous_ids()` reports
the reuse. (An earlier version recorded reuse as conflicts too, which
drowned the signal: 22 of 23 "conflicts" in the 2026-12-03 crAPI lab
map were reuse or cross-family sightings, not true conflicts.)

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


def endpoint_family(endpoint: str, object_id: str | None = None) -> str:
    """Normalise an endpoint ("<METHOD> <url>") to its route family:
    the URL path with every ID-shaped segment (and the segment equal to
    `object_id`, when given) replaced by "{id}". Two calls to the same
    route for different objects share a family."""
    path = urlparse(endpoint.split(" ", 1)[-1]).path
    parts = []
    for segment in path.split("/"):
        if not segment:
            continue
        if segment == object_id or _is_id_shaped(segment) or len(segment) >= 20:
            parts.append("{id}")
        else:
            parts.append(segment)
    return "/".join(parts)


class OwnershipMap:
    """(Object ID, endpoint family) -> owning identity, learned from
    exchanges.

    First owner wins within a family: an ID attributed to one identity
    in a family is never silently re-attributed to another. A second
    identity claiming the same (family, ID) is a *conflict* and is
    recorded as one. The same bare ID claimed by different identities
    in different families is cross-collection reuse — both
    attributions are kept, no conflict is recorded, and the reuse is
    visible via `ambiguous_ids()`.
    """

    def __init__(self) -> None:
        self._objects: dict[tuple[str, str], OwnedObject] = {}
        self._conflicts: list[tuple[str, str, str]] = []

    def observe(self, exchange: Exchange) -> list[OwnedObject]:
        """Learn from one exchange; return only newly learned objects.

        Every extracted ID is attributed to `exchange.identity_label`
        unless it is already owned by someone else in the same endpoint
        family — that is a conflict and the first owner is kept.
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

        Registering an ID already owned by another identity in the same
        endpoint family is a conflict, handled exactly as in `observe`.
        """
        self._claim(obj.object_id, obj.owner_label, obj.source_endpoint, obj)

    def _claim(
        self,
        object_id: str,
        owner_label: str,
        source_endpoint: str,
        prebuilt: OwnedObject | None = None,
    ) -> OwnedObject | None:
        """Attribute `object_id` to `owner_label` within the endpoint
        family of `source_endpoint`; return it if newly learned, None
        if already known in that family. Records a conflict only when
        the ID is owned by a different identity *in this family*; the
        same bare ID under another identity in a different family is
        cross-collection reuse and is stored without a conflict (see
        `ambiguous_ids`)."""
        family = endpoint_family(source_endpoint, object_id)
        existing = self._objects.get((object_id, family))
        if existing is not None:
            if existing.owner_label != owner_label:
                self._record_conflict(object_id, existing.owner_label, owner_label)
            return None
        obj = prebuilt or OwnedObject(
            object_id=object_id,
            owner_label=owner_label,
            source_endpoint=source_endpoint,
        )
        self._objects[(object_id, family)] = obj
        return obj

    def _record_conflict(
        self, object_id: str, kept_owner: str, rejected_owner: str
    ) -> None:
        conflict = (object_id, kept_owner, rejected_owner)
        if conflict not in self._conflicts:
            self._conflicts.append(conflict)

    def owner_of(self, object_id: str) -> str | None:
        """The first-seen owner of the bare ID, or None if unknown.

        Only meaningful for unambiguous IDs: when `ambiguous_ids()`
        names this ID, different endpoint families attribute it to
        different identities — use `owner_of_at` there.
        """
        for (known_id, _), known in self._objects.items():
            if known_id == object_id:
                return known.owner_label
        return None

    def owner_of_at(self, object_id: str, endpoint: str) -> str | None:
        """The owner of `object_id` within `endpoint`'s family, or None
        if the map has no such attribution."""
        obj = self._objects.get((object_id, endpoint_family(endpoint, object_id)))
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
        *true* ownership conflict seen so far: the same object ID
        claimed by two identities within one endpoint family.
        Cross-collection ID reuse is not a conflict — see
        `ambiguous_ids()`."""
        return list(self._conflicts)

    def ambiguous_ids(self) -> dict[str, list[tuple[str, str]]]:
        """Bare IDs attributed to *different* identities in different
        endpoint families: `{object_id: [(family, owner_label), ...]}`,
        pairs in first-seen order.

        This is cross-collection ID reuse, not a conflict: each
        (family, ID) attribution is sound, but the bare ID alone does
        not identify one object, so `owner_of` must not be trusted
        for these IDs — resolve them with `owner_of_at`. An ID owned
        by a single identity across several families is unambiguous
        and does not appear here.
        """
        pairs_by_id: dict[str, list[tuple[str, str]]] = {}
        owners_by_id: dict[str, set[str]] = {}
        for (object_id, family), obj in self._objects.items():
            pairs_by_id.setdefault(object_id, []).append(
                (family, obj.owner_label)
            )
            owners_by_id.setdefault(object_id, set()).add(obj.owner_label)
        return {
            object_id: pairs
            for object_id, pairs in pairs_by_id.items()
            if len(owners_by_id[object_id]) > 1
        }
