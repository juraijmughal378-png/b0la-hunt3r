"""Expected-access matrix with policy verdicts (AuthMatrix axis).

Off-plan extra, built 2026-12-03 from the extra-research session
(see ~/workspace/research_notes/bola-extra-research-20261203/report.md,
candidate #5). Burp's AuthMatrix showed that an explicit
expected-access model turns "the two responses look similar" into
"the behaviour differs from policy" — a stronger signal — but its
matrix is written by hand and its oracle is a human-written regex.
Here the matrix is *derived* from the OwnershipMap instead: the map
is already the ground truth AuthMatrix makes the tester type in.
Owner -> allowed; non-owner -> denied; shared/public object ->
allowed for everyone. A small declarative override list covers the
expectations ownership cannot express (an admin identity allowed
everywhere, a suspended one denied everything).

The verdict half is the project's deterministic-oracle discipline
applied to that matrix. A `policy_violation` — the BOLA signal —
requires the object's content to actually be present in the
non-owner's response: a bare 2xx proves nothing (empty shells,
metadata-only bodies and lenient endpoints all return 2xx), so
content presence is checked against the object's canary marker when
it has one, and otherwise against the object's identifying content
as extracted by `ownership.extract_object_refs` in the same family
the owner’s ground truth came from. Everything that cannot decide —
2xx without the content, errors, redirects, expected access that
was refused — is `inconclusive`, never a finding.

Pure and deterministic: no network I/O, no status-only verdicts.
A `policy_violation` verdict is a confirmed classification of one
observed access, not yet a `Finding` — the Oracle (Week 4) decides,
under the same second-run reproduction rule as every other class.
"""
from __future__ import annotations

from urllib.parse import urlparse

from .models import (
    AccessExpectation,
    AccessVerdict,
    Exchange,
    OwnedObject,
    PolicyOverride,
)
from .ownership import OwnershipMap, endpoint_family, extract_object_refs

ALLOWED = "allowed"
DENIED = "denied"
WILDCARD = "*"

_REFUSAL_STATUSES = (401, 403, 404)

_ENVELOPE_KEYS = frozenset({
    "items", "item", "data", "results", "result", "records", "record",
    "entries", "entry", "list", "rows", "row", "content", "payload",
    "response", "node", "nodes", "edges", "edge",
})


def _is_element_identity_field(field: str) -> bool:
    """Whether a body field path names the identity of an element
    itself: a bare ``id``/``_id``, or ``id`` under recognised
    envelope keys (``items.id``, ``data.items.id``). Any other key
    in the chain — ``owner.id``, ``thing_id`` — names a different
    object and never counts as this object's content (Go parity)."""
    parts = field.split(".")
    if parts[-1].lower() not in ("id", "_id"):
        return False
    return all(part.lower() in _ENVELOPE_KEYS for part in parts[:-1])


def _usable_canary(marker: str | None) -> bool:
    """Whether a canary marker is strong enough to be content
    proof on its own. A whitespace, very short, periodic or
    sequential marker ("a", "42", "aaaaaaaa", "abababab",
    "12345678") appears in unrelated bodies, so substring presence
    would fabricate a policy_violation; such a marker is ignored
    and the ID-based content check decides instead (Go parity)."""
    if not marker:
        return False
    needle = marker.strip()
    if len(needle) < 8 or len(set(needle)) < 4:
        return False
    for period in range(1, len(needle) // 2 + 1):
        if all(
            needle[i] == needle[i - period]
            for i in range(period, len(needle))
        ):
            return False
    steps = {ord(b) - ord(a) for a, b in zip(needle, needle[1:])}
    return steps not in ({1}, {-1})


def _is_shared_object(ownership: OwnershipMap, obj: OwnedObject) -> bool:
    """Shared downgrade for the matrix: a shared family counts
    only when it names this object itself — its own family, the
    detail path of a list-learned object, or an element-identity
    field under its family. A nested ``owner.id`` shared sighting
    never downgrades the object (Go `isSharedObject` parity)."""
    family = endpoint_family(obj.source_endpoint, obj.object_id)
    for shared_family in ownership.shared_families(obj.object_id):
        if shared_family == family:
            return True
        if (
            shared_family == f"{family}/{{id}}"
            and family != "{id}"
            and not family.endswith("/{id}")
        ):
            return True
        if shared_family.startswith(f"{family}#") and (
            _is_element_identity_field(shared_family[len(family) + 1:])
        ):
            return True
    return False


class AccessMatrix:
    """The derived expected-access matrix: one `AccessExpectation`
    per (identity, object) pair. Built by `build_access_matrix`;
    queried with `expected` / `expectation_for`."""

    def __init__(self, expectations: list[AccessExpectation]) -> None:
        self._expectations = list(expectations)

    def identities(self) -> list[str]:
        """Every identity label that has at least one expectation,
        in first-seen order."""
        labels: list[str] = []
        for exp in self._expectations:
            if exp.identity_label not in labels:
                labels.append(exp.identity_label)
        return labels

    def expectations(self) -> list[AccessExpectation]:
        """Every cell of the matrix, in build order (object by
        object, identity by identity)."""
        return list(self._expectations)

    def expectation_for(
        self, identity_label: str, obj: OwnedObject
    ) -> AccessExpectation | None:
        """The expectation for one identity/object pair, or None
        when the matrix has no cell for the pair — or when cells
        disagree, which happens only for a bare ID the map holds
        under the same source endpoint with different owners in
        different families: genuinely ambiguous, so no expectation
        is invented for it."""
        matches = [
            exp
            for exp in self._expectations
            if exp.identity_label == identity_label
            and exp.object_id == obj.object_id
            and exp.source_endpoint == obj.source_endpoint
        ]
        if matches and all(
            exp.expected == matches[0].expected for exp in matches
        ):
            return matches[0]
        return None

    def expected(
        self,
        identity_label: str,
        object_id: str,
        endpoint: str | None = None,
    ) -> str | None:
        """"allowed" / "denied" for one identity and object, or
        None when no expectation covers the pair or the covering
        cells disagree. `endpoint`, when given, is an object's
        `source_endpoint` ("<METHOD> <url>") and restricts the
        lookup to cells for that exact object."""
        values = {
            exp.expected
            for exp in self._expectations
            if exp.identity_label == identity_label
            and exp.object_id == object_id
            and (endpoint is None or exp.source_endpoint == endpoint)
        }
        if len(values) == 1:
            return values.pop()
        return None


def build_access_matrix(
    ownership: OwnershipMap,
    identities: list[str] | None = None,
    overrides: list[PolicyOverride] | tuple[PolicyOverride, ...] = (),
) -> AccessMatrix:
    """Derive an `AccessMatrix` from an `OwnershipMap`.

    One cell per (identity, object): the owner is "allowed"
    (basis "owner"); a shared/public object is "allowed" for
    every other identity too (basis "shared"); any other identity
    is "denied" (basis "non-owner"). `identities` defaults to
    every identity the map has evidence about — object owners
    first, then the parties of recorded conflicts, in first-seen
    order; a caller that knows its full roster (the labs do)
    should pass it explicitly. An override
    replaces the derived cell for its (identity, object) pair —
    an exact-object override beats the identity-wide "*" one —
    with basis "override". Identical cells (a bare ID the map
    holds in several families of one endpoint) are stored once.

    Raises ValueError for an override whose `expected` is not
    "allowed" or "denied".
    """
    objects = ownership.all_objects()
    if identities is None:
        labels: list[str] = []
        for obj in objects:
            if obj.owner_label not in labels:
                labels.append(obj.owner_label)
        for _, kept_owner, rejected_owner in ownership.conflicts():
            for label in (kept_owner, rejected_owner):
                if label not in labels:
                    labels.append(label)
    else:
        labels = list(identities)
    declared: dict[tuple[str, str], str] = {}
    for override in overrides:
        if override.expected not in (ALLOWED, DENIED):
            raise ValueError(
                f"PolicyOverride expected must be {ALLOWED!r} or "
                f"{DENIED!r}, got {override.expected!r}."
            )
        if override.identity_label not in labels:
            labels.append(override.identity_label)
        declared[(override.identity_label, override.object_id)] = (
            override.expected
        )

    expectations: list[AccessExpectation] = []
    seen: set[tuple[str, str, str, str, str]] = set()
    for obj in objects:
        shared = _is_shared_object(ownership, obj)
        for label in labels:
            if label == obj.owner_label:
                expected, basis = ALLOWED, "owner"
            elif shared:
                expected, basis = ALLOWED, "shared"
            else:
                expected, basis = DENIED, "non-owner"
            override = declared.get(
                (label, obj.object_id), declared.get((label, WILDCARD))
            )
            if override is not None:
                expected, basis = override, "override"
            cell = AccessExpectation(
                identity_label=label,
                object_id=obj.object_id,
                source_endpoint=obj.source_endpoint,
                expected=expected,
                basis=basis,
            )
            key = (
                cell.identity_label,
                cell.object_id,
                cell.source_endpoint,
                cell.expected,
                cell.basis,
            )
            if key not in seen:
                seen.add(key)
                expectations.append(cell)
    return AccessMatrix(expectations)


def response_contains_object(obj: OwnedObject, exchange: Exchange) -> bool:
    """Whether `exchange`'s response actually carries the object's
    content — the check that keeps verdicts from resting on status
    alone. With a canary marker, the marker must appear in the
    response body. Otherwise the object's ID must be extracted
    from the response *body* in the object's own family context:
    a body-extracted ref in one of the family's per-field
    sub-families, or — when the ID is not already a segment of the
    request URL, where its appearance would prove nothing — a
    bare-family ref, which can then only have come from the body.
    A 2xx response whose body never identifies the object (empty
    shell, metadata-only, an error payload) does not count, which
    is exactly what makes "2xx but no content" inconclusive rather
    than a violation in `classify_access`."""
    if _usable_canary(obj.canary_marker):
        # Recording padding is not part of the marker.
        return obj.canary_marker.strip() in exchange.response_body
    if not exchange.response_body:
        return False
    family = endpoint_family(obj.source_endpoint, obj.object_id)
    probe = Exchange(
        identity_label=exchange.identity_label,
        method=exchange.method,
        url=exchange.url,
        status=exchange.status,
        response_body=exchange.response_body,
    )
    url_has_id = obj.object_id in urlparse(exchange.url).path.split("/")
    for ref in extract_object_refs(probe):
        if ref.object_id != obj.object_id:
            continue
        if ref.family.startswith(f"{family}#") and _is_element_identity_field(
            ref.family[len(family) + 1:]
        ):
            return True
        if ref.family == family and not url_has_id:
            return True
    return False


def classify_access(
    matrix: AccessMatrix,
    obj: OwnedObject,
    *,
    identity_label: str,
    status: int,
    content_returned: bool,
) -> AccessVerdict:
    """Classify one observed access against the matrix.

    `content_returned` is whether the object's content was actually
    in the response (see `response_contains_object`) — the caller
    supplies it so this function stays a pure policy check:

    - expected denied + 2xx + content present -> "policy_violation"
      (the BOLA signal: a non-owner received the object);
    - expected denied + clean refusal (401/403/404) -> "as_expected";
    - expected allowed + 2xx + content present -> "as_expected";
    - everything else — 2xx without the content, errors, redirects,
      expected access refused, or no expectation for the pair —
      is "inconclusive".
    """
    expectation = matrix.expectation_for(identity_label, obj)
    if expectation is None:
        return AccessVerdict(
            identity_label=identity_label,
            object_id=obj.object_id,
            expected="unknown",
            verdict="inconclusive",
            detail="the matrix has no expectation for this pair",
        )
    success = 200 <= status < 300
    if expectation.expected == DENIED:
        if success and content_returned:
            return AccessVerdict(
                identity_label=identity_label,
                object_id=obj.object_id,
                expected=DENIED,
                verdict="policy_violation",
                detail=(
                    f"{identity_label} does not own this object "
                    f"({obj.owner_label} does) but received its "
                    f"content (HTTP {status})"
                ),
            )
        if success:
            return AccessVerdict(
                identity_label=identity_label,
                object_id=obj.object_id,
                expected=DENIED,
                verdict="inconclusive",
                detail=(
                    f"HTTP {status} but the object's content was "
                    "not in the response"
                ),
            )
        if status in _REFUSAL_STATUSES:
            return AccessVerdict(
                identity_label=identity_label,
                object_id=obj.object_id,
                expected=DENIED,
                verdict="as_expected",
                detail=f"access refused with HTTP {status}, as required",
            )
        return AccessVerdict(
            identity_label=identity_label,
            object_id=obj.object_id,
            expected=DENIED,
            verdict="inconclusive",
            detail=f"HTTP {status} neither grants nor cleanly refuses access",
        )
    if success and content_returned:
        return AccessVerdict(
            identity_label=identity_label,
            object_id=obj.object_id,
            expected=ALLOWED,
            verdict="as_expected",
            detail="the object's content was returned, as expected",
        )
    if success:
        return AccessVerdict(
            identity_label=identity_label,
            object_id=obj.object_id,
            expected=ALLOWED,
            verdict="inconclusive",
            detail=(
                f"HTTP {status} but the object's content was "
                "not in the response"
            ),
        )
    return AccessVerdict(
        identity_label=identity_label,
        object_id=obj.object_id,
        expected=ALLOWED,
        verdict="inconclusive",
        detail=f"expected access was not observed (HTTP {status})",
    )


def verdicts_for_exchange(
    matrix: AccessMatrix, ownership: OwnershipMap, exchange: Exchange
) -> list[AccessVerdict]:
    """Classify every map-known object one recorded exchange
    touched, for the identity that made it: one verdict per
    distinct object ID extracted from the exchange, in first-seen
    order. Objects the map does not know are skipped (no ground
    truth, no verdict). Content presence is decided per object by
    `response_contains_object`."""
    by_id: dict[str, list[OwnedObject]] = {}
    for obj in ownership.all_objects():
        by_id.setdefault(obj.object_id, []).append(obj)
    verdicts: list[AccessVerdict] = []
    seen: set[str] = set()
    for ref in extract_object_refs(exchange):
        if ref.object_id in seen or ref.object_id not in by_id:
            continue
        seen.add(ref.object_id)
        candidates = by_id[ref.object_id]
        obj = next(
            (
                candidate
                for candidate in candidates
                if ref.family == endpoint_family(
                    candidate.source_endpoint, candidate.object_id
                )
                or ref.family.startswith(
                    f"{endpoint_family(candidate.source_endpoint, candidate.object_id)}#"
                )
            ),
            candidates[0],
        )
        verdicts.append(
            classify_access(
                matrix,
                obj,
                identity_label=exchange.identity_label,
                status=exchange.status,
                content_returned=response_contains_object(obj, exchange),
            )
        )
    return verdicts
