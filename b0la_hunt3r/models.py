"""Core data model for B0LA-HUNT3R (see DESIGN.md)."""
from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class Identity:
    """One provisioned test account. Auth material stays local, never logged."""
    label: str
    auth_headers: dict[str, str] = field(default_factory=dict)
    cookies: dict[str, str] = field(default_factory=dict)


@dataclass
class OwnedObject:
    object_id: str
    owner_label: str
    source_endpoint: str
    canary_marker: str | None = None


@dataclass
class ObjectRef:
    """One candidate object ID extracted from an exchange, together
    with the family it belongs to (see `ownership.extract_object_refs`).

    Path-segment IDs carry the endpoint family. IDs found in a JSON
    body carry the endpoint family plus the field path they were
    found at (e.g. `api/things#items.owner_id`), so nested IDs naming
    different kinds of sub-objects do not collide in one family.

    `content_hash` fingerprints the object's own content as seen in
    this exchange — the response body for a path ID, the containing
    JSON object for a body ID — and feeds shared-object detection.
    """
    object_id: str
    family: str
    content_hash: str | None = None


@dataclass
class Exchange:
    identity_label: str
    method: str
    url: str
    status: int
    request_body: str = ""
    response_body: str = ""


@dataclass
class Finding:
    """A candidate the Oracle confirmed. Nothing becomes a Finding any other way."""
    title: str
    owner_label: str
    accessed_as: str
    endpoint: str
    canary_marker: str | None
    reproductions: int = 0


@dataclass
class PropertyProbe:
    """One mass-assignment probe: inject `field` with `planted_value`
    into an update of the identity's own object, then verify by re-read."""
    field: str
    planted_value: object


@dataclass
class PropertyProbeResult:
    """The deterministic outcome of one `PropertyProbe`.

    `verdict` is one of:
    - "stored"       — the planted value was found on re-read: the server
                       accepted and persisted a property it should own.
    - "not_stored"   — the update was accepted but the planted value is
                       absent (or different) on re-read.
    - "rejected"     — the update request itself was refused (4xx).
    - "inconclusive" — verification was impossible (e.g. the field was
                       already equal to the planted value at baseline,
                       or the re-read failed).
    """
    field: str
    planted_value: object
    update_status: int
    verdict: str
    detail: str = ""


@dataclass
class SessionValue:
    """One session-bound value learned from an identity's own traffic:
    a CSRF token, nonce or similar field whose value belongs to the
    session that received it, not to the request that carries it.

    `name` is the field name as it appeared in the response it was
    learned from; `source_endpoint` is `"<METHOD> <url>"` of that
    exchange. Values are stored as strings — that is how they travel
    in form fields, query parameters and JSON bodies alike.
    """
    name: str
    value: str
    source_endpoint: str


@dataclass
class Operation:
    """One operation from an OpenAPI specification: an HTTP method on
    a path template (e.g. `GET /identity/api/v2/user/dashboard`).
    `operation_id` is the spec's operationId when it declares one."""
    method: str
    path: str
    operation_id: str = ""


@dataclass
class OperationCoverage:
    """How one spec `Operation` was exercised by recorded traffic:
    the labels of the identities that hit it and the total number of
    recorded exchanges that matched it."""
    operation: Operation
    covered_by: tuple[str, ...] = ()
    hits: int = 0
