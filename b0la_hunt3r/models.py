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
