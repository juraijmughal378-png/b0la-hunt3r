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
