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

IDs extracted from a JSON *body* are keyed more finely than path IDs:
their family is the endpoint family plus the field path the ID was
found at (`extract_object_refs`), e.g. `vehicle/vehicles#vehicles.id`
vs `vehicle/vehicles#vehicles.owner_id`. Route-level families alone
were too coarse for body IDs — list responses nest many kinds of
sub-object IDs (`id`, `author_id`, `mechanic_id`, ...) whose small
integer values collided inside the single list family and produced
false conflicts (19 in the 2026-12-03 crAPI lab map; see
`docs/lab-ownership-findings.md`). Path-segment IDs keep the plain
endpoint family: the route itself names their kind.

The map also marks *shared* objects: when two different identities
fetch the same (family, ID) with a GET and receive identical content
for that object — the response body for a path ID, the containing
JSON object for a body-extracted ID — the object is public/shared
content — both identities were *supposed* to read it — not private
evidence. Since 2026-12-04 a second, representation-tolerant rule
runs alongside: when the containing objects are not identical but
their *core projections* agree — scalar fields only, volatile
bookkeeping fields (timestamps, counters) removed, at least two
non-ID scalar fields required — the object is also marked shared.
That is the list-view/detail-view case: one public object, two
shapes. The loosening is conservative in the direction that
matters — it can only reclassify objects *both* identities already
received in their own traffic; an object only one identity ever
fetched can never be marked. Such objects are queryable via
`is_shared` / `shared_objects` so evidence logic can exclude them.
(A conflict is still recorded for them: first-owner-wins is
unchanged. Shared marking is the separate signal that says "this
conflict is a public object, not a map error and not a BOLA
target".)
"""
from __future__ import annotations

import hashlib
import json
import re
from urllib.parse import urlparse

from .models import Exchange, ObjectRef, OwnedObject, segment_is_secret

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


def _content_digest(value: object) -> str:
    """Stable fingerprint of a parsed JSON value (key order aside)."""
    canonical = json.dumps(value, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _is_volatile_key(key: str) -> bool:
    """Bookkeeping fields whose values legitimately change between
    two fetches of the same object: timestamps (`*_at`, `timestamp`)
    and counters (`*_count`, `count`, `views`, `likes`, …). The key
    is normalised to snake_case first, so camelCase spellings
    (`CreatedAt`, `commentCount`) are caught as well."""
    snake = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", key).lower()
    return (
        snake.endswith("_at")
        or snake.endswith("_count")
        or snake in {"timestamp", "count", "views", "likes", "downloads"}
    )


def _core_projection(
    container: dict, depth: int = 0
) -> tuple[tuple[str, object], ...] | None:
    """Representation-tolerant core of a containing object: its
    scalar leaves flattened to (normalised path, value) pairs,
    sorted by path. Nested objects are walked (depth-limited) and
    their leaves keyed by path with `.` normalised to `_`, so a
    nested `author.id` and a flat `author_id` land on the same key;
    lists are not descended into (their contents vary most between
    representations); volatile bookkeeping leaves (timestamps,
    counters — see `_is_volatile_key`) are dropped.

    Returns None when fewer than two non-ID scalar leaves survive:
    an object that is only `{id: …, one field}` has no core worth
    matching, and an ID alone must never be the match."""
    leaves: dict[str, object] = {}
    id_paths: set[str] = set()

    def walk(value: object, path: str, key: str, level: int) -> None:
        if isinstance(value, dict) and level <= 4:
            for child_key, item in value.items():
                child = f"{path}_{child_key}" if path else child_key
                walk(item, child, child_key, level + 1)
        elif value is None or isinstance(value, (str, int, float, bool)):
            if not path or _is_volatile_key(key):
                return
            leaves[path] = value
            if key.lower() == "id" or key.lower().endswith("_id"):
                id_paths.add(path)

    walk(container, "", "", 0)
    non_id = {
        path: value
        for path, value in leaves.items()
        if path not in id_paths
    }
    if len(non_id) < 2:
        return None
    return tuple(sorted(leaves.items()))


def _ids_from_json(
    value: object,
    path: str,
    container: dict | None,
    out: list[tuple[str, str, dict | None]],
) -> None:
    """Collect (ID candidate, field path, containing object) triples
    from a parsed JSON value, in walk order. The field path is the
    dot-joined chain of object keys leading to the ID
    (`owner.user_id`, `items.order_id`); list items keep the path of
    the list itself, so every element of one list shares a field
    path. The containing object is the innermost dict holding the ID
    — the object the ID names — and fingerprints its content."""
    if isinstance(value, dict):
        for key, item in value.items():
            child_path = f"{path}.{key}" if path else key
            lowered = key.lower()
            if lowered == "id" or lowered.endswith("_id"):
                if isinstance(item, (str, int)) and str(item):
                    out.append((str(item), child_path, value))
            _ids_from_json(item, child_path, value, out)
    elif isinstance(value, list):
        for item in value:
            _ids_from_json(item, path, container, out)
    elif isinstance(value, str) and _UUID_RE.match(value):
        out.append((value, path, container))


def _ids_from_body(
    body: str, out: list[tuple[str, str, dict | None]]
) -> None:
    if not body:
        return
    try:
        parsed = json.loads(body)
    except ValueError:
        return
    _ids_from_json(parsed, "", None, out)


def _is_id_field(key: str) -> bool:
    lowered = key.lower()
    return lowered == "id" or lowered.endswith("_id")


# Envelope keys describe the response, not the object: a body
# carrying only these (and ID fields) is a shell (Go parity).
_ENVELOPE_ONLY_KEYS = frozenset(
    {"success", "ok", "error", "errors", "message", "code", "meta"}
)


def _has_content_scalar(value: object, key: str = "", *, envelope: bool) -> bool:
    if isinstance(value, dict):
        return any(
            _has_content_scalar(item, child, envelope=envelope)
            for child, item in value.items()
        )
    if isinstance(value, list):
        return any(
            _has_content_scalar(item, key, envelope=envelope) for item in value
        )
    if value is None:
        return False
    if _is_id_field(key):
        return False
    return not (envelope and key.lower() in _ENVELOPE_ONLY_KEYS)


def _body_carries_object_content(body: str) -> bool:
    """Whether a response body carries object content worth
    fingerprinting for shared marking. A JSON shell — empty,
    ``{}``, ``{"id": 7}``, ``{"success": true}``, ``[]``, ``null``,
    a bare bool/number — carries none: identical shells received
    by two identities prove both got a shell, not that the object
    is public (Go ownership lane M, 2026-12-23). Non-JSON text
    and a bare JSON string are content, as before."""
    if not body.strip():
        return False
    try:
        parsed = json.loads(body)
    except ValueError:
        return True
    if isinstance(parsed, str):
        return bool(parsed.strip())
    if not isinstance(parsed, (dict, list)):
        return False
    return _has_content_scalar(parsed, envelope=True)


def extract_object_refs(exchange: Exchange) -> list[ObjectRef]:
    """Candidate object IDs from one exchange, each with its family
    and a fingerprint of the object's content, deduplicated by
    (ID, family) in first-seen order: ID-shaped URL path segments
    (endpoint family; content = the response body), then JSON
    request-body IDs, then JSON response-body IDs (endpoint family +
    `#` + field path; content = the containing JSON object)."""
    endpoint = f"{exchange.method} {exchange.url}"
    base_family = endpoint_family(endpoint)
    # A shell body carries no object content, so a path ref into
    # one gets no content hash for shared marking (see
    # `_body_carries_object_content`).
    response_digest = (
        hashlib.sha256(exchange.response_body.encode("utf-8")).hexdigest()
        if _body_carries_object_content(exchange.response_body)
        else None
    )
    refs: list[ObjectRef] = []
    for segment in urlparse(exchange.url).path.split("/"):
        if segment and _is_id_shaped(segment):
            refs.append(ObjectRef(
                segment,
                endpoint_family(endpoint, segment),
                response_digest,
            ))
    for body in (exchange.request_body, exchange.response_body):
        triples: list[tuple[str, str, dict | None]] = []
        _ids_from_body(body, triples)
        for object_id, field_path, container in triples:
            family = f"{base_family}#{field_path}" if field_path else base_family
            # A slice holding only ID fields (or a bare ID string)
            # carries no object content: identical copies prove
            # both identities saw the ID, not that the object is
            # public, so it gets no hash/core for shared marking.
            if container is not None and _has_content_scalar(
                container, envelope=False
            ):
                digest: str | None = _content_digest(container)
                core = _core_projection(container)
            else:
                digest = None
                core = None
            refs.append(ObjectRef(object_id, family, digest, core))

    seen: set[tuple[str, str]] = set()
    result: list[ObjectRef] = []
    for ref in refs:
        key = (ref.object_id, ref.family)
        if key not in seen:
            seen.add(key)
            result.append(ref)
    return result


def extract_object_ids(exchange: Exchange) -> list[str]:
    """Candidate object IDs from one exchange, deduplicated, first-seen
    order: ID-shaped URL path segments, then JSON request-body IDs, then
    JSON response-body IDs."""
    seen: set[str] = set()
    result: list[str] = []
    for ref in extract_object_refs(exchange):
        if ref.object_id not in seen:
            seen.add(ref.object_id)
            result.append(ref.object_id)
    return result


def endpoint_family(endpoint: str, object_id: str | None = None) -> str:
    """Normalise an endpoint ("<METHOD> <url>") to its route family:
    the URL path with every ID-shaped segment (and the segment equal to
    `object_id`, when given) replaced by "{id}", and every
    credential-shaped segment replaced by "{redacted}" — the same
    judgement `models.redacted_url` makes, so a family (printed in
    profiles, stored on ObjectRefs) never keeps a secret the URL
    rendering would have hidden. Two calls to the same route for
    different objects share a family."""
    path = urlparse(endpoint.split(" ", 1)[-1]).path
    parts = []
    for segment in path.split("/"):
        if not segment:
            continue
        if segment == object_id:
            parts.append("{id}")
        elif segment_is_secret(segment):
            parts.append("{redacted}")
        elif _is_id_shaped(segment) or len(segment) >= 20:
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

    Body-extracted IDs live in per-field families (endpoint family +
    `#` + field path, see `extract_object_refs`), so nested IDs of
    different kinds in one response do not collide.

    Independently of ownership, the map tracks GET fetches: when two
    identities fetch the same (family, ID) and receive identical
    content for that object, the object is marked *shared* (public
    content) and can be queried with `is_shared` / `shared_objects`.
    """

    def __init__(self) -> None:
        self._objects: dict[tuple[str, str], OwnedObject] = {}
        self._conflicts: list[tuple[str, str, str]] = []
        # (object_id, family) -> {identity_label: content fingerprint
        # of the object as that identity received it in a 2xx GET}.
        self._fetch_hashes: dict[tuple[str, str], dict[str, str]] = {}
        # Same shape, for the representation-tolerant core
        # projections (see `ObjectRef.core_projection`).
        self._fetch_cores: dict[
            tuple[str, str], dict[str, tuple[tuple[str, object], ...]]
        ] = {}
        self._shared: set[tuple[str, str]] = set()

    def observe(self, exchange: Exchange) -> list[OwnedObject]:
        """Learn from one exchange; return only newly learned objects.

        Every extracted ID is attributed to `exchange.identity_label`
        unless it is already owned by someone else in the same family
        — that is a conflict and the first owner is kept. Path IDs are
        claimed in the endpoint family, body IDs in their per-field
        family.

        For a 2xx GET, the exchange also feeds shared-object
        detection: if another identity previously fetched the same
        (family, ID) and received identical content for that object,
        the object is marked shared (see `is_shared`).
        """
        endpoint = f"{exchange.method} {exchange.url}"
        refs = extract_object_refs(exchange)
        learned: list[OwnedObject] = []
        for ref in refs:
            obj = self._claim_in_family(
                ref.object_id, exchange.identity_label, ref.family, endpoint
            )
            if obj is not None:
                learned.append(obj)
        if (
            exchange.method.upper() == "GET"
            and 200 <= exchange.status < 300
            and exchange.response_body.strip()
        ):
            # Shared marking is about content RECEIVED: re-extract
            # without the request body so identical requests cannot
            # mark a private object shared, and a request slice
            # cannot shadow the response slice of the same family.
            received = Exchange(
                identity_label=exchange.identity_label,
                method=exchange.method,
                url=exchange.url,
                status=exchange.status,
                response_body=exchange.response_body,
            )
            for ref in extract_object_refs(received):
                if ref.content_hash is not None:
                    self._note_fetch(
                        ref.object_id,
                        ref.family,
                        exchange.identity_label,
                        ref.content_hash,
                    )
                if ref.core_projection is not None:
                    self._note_core_fetch(
                        ref.object_id,
                        ref.family,
                        exchange.identity_label,
                        ref.core_projection,
                    )
        return learned

    def _note_fetch(
        self, object_id: str, family: str, identity_label: str, digest: str
    ) -> None:
        """Record that `identity_label` fetched (family, object_id)
        and received content hashing to `digest`; mark the object
        shared when a *different* identity received identical content
        for the same (family, ID)."""
        key = (object_id, family)
        per_identity = self._fetch_hashes.setdefault(key, {})
        per_identity[identity_label] = digest
        for other_label, other_digest in per_identity.items():
            if other_label != identity_label and other_digest == digest:
                self._shared.add(key)
                return

    def _note_core_fetch(
        self,
        object_id: str,
        family: str,
        identity_label: str,
        core: tuple[tuple[str, object], ...],
    ) -> None:
        """Record the core projection of (family, object_id) as
        `identity_label` received it; mark the object shared when a
        *different* identity's core for the same (family, ID) is
        exactly equal — the two representations differ in nesting,
        list-valued fields, counters or timestamps, but their
        scalar cores are the same object. A core that merely
        carries *less* does not match: a server stripping a
        private field for a non-owner produces exactly that shape,
        and it must stay unmarked."""
        key = (object_id, family)
        per_identity = self._fetch_cores.setdefault(key, {})
        per_identity[identity_label] = core
        for other_label, other_core in per_identity.items():
            if other_label != identity_label and other_core == core:
                self._shared.add(key)
                return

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
        family of `source_endpoint` (see `_claim_in_family`)."""
        return self._claim_in_family(
            object_id,
            owner_label,
            endpoint_family(source_endpoint, object_id),
            source_endpoint,
            prebuilt,
        )

    def _claim_in_family(
        self,
        object_id: str,
        owner_label: str,
        family: str,
        source_endpoint: str,
        prebuilt: OwnedObject | None = None,
    ) -> OwnedObject | None:
        """Attribute `object_id` to `owner_label` within `family`;
        return it if newly learned, None if already known in that
        family. Records a conflict only when the ID is owned by a
        different identity *in this family*; the same bare ID under
        another identity in a different family is cross-collection
        reuse and is stored without a conflict (see
        `ambiguous_ids`)."""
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

    def families(self) -> dict[str, list[str]]:
        """Endpoint family -> the object IDs observed in it, sorted."""
        grouped: dict[str, list[str]] = {}
        for object_id, family in self._objects:
            grouped.setdefault(family, []).append(object_id)
        return {family: sorted(ids) for family, ids in grouped.items()}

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

    def is_shared(self, object_id: str, endpoint: str | None = None) -> bool:
        """True when the object was fetched by two different
        identities (2xx GET) with identical content for that object —
        the response body for a path ID, the containing JSON object
        for a body-extracted ID — or, for body-extracted IDs, with
        differing representations whose core projections are exactly
        equal (see `ObjectRef.core_projection`). Either
        way it is public/shared
        content, not one identity's private object.

        With `endpoint` given, only that endpoint's family counts
        (including its per-field body families); without it, any
        family in which the bare ID is shared counts.
        """
        if endpoint is not None:
            family = endpoint_family(endpoint, object_id)
            return any(
                oid == object_id
                and (fam == family or fam.startswith(f"{family}#"))
                for oid, fam in self._shared
            )
        return any(oid == object_id for oid, _ in self._shared)

    def shared_families(self, object_id: str) -> list[str]:
        """Every endpoint family in which `object_id` is marked
        shared, sorted. The family is the scope of the marking: a
        shared sighting as a nested `owner.id` (family
        ``…#owner.id``) says nothing about the object itself, and
        callers deciding a shared downgrade need the family to
        tell the two apart (Go lane M, 2026-12-23)."""
        return sorted(
            family for oid, family in self._shared if oid == object_id
        )

    def shared_objects(self) -> list[OwnedObject]:
        """Every object marked shared (see `is_shared`), in
        first-seen order. Evidence logic should exclude these: both
        identities were supposed to be able to read them."""
        return [
            obj
            for key, obj in self._objects.items()
            if key in self._shared
        ]
