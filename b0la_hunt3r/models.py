"""Core data model for B0LA-HUNT3R (see DESIGN.md)."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from urllib.parse import unquote, urlsplit, urlunsplit

_ID_SEGMENT_RE = re.compile(
    r"^(?:-?\d+|[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}"
    r"-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}|[0-9a-fA-F]{24})$"
)

# Secret-shaped prefixes (Go sessionvalues.containsSecretShape
# parity): a short segment/host label carrying one is a credential
# even below the long-token length rule.
_SECRET_PREFIX_RE = re.compile(
    r"(?:^|[^a-z0-9])(?:sk-|sk_|ghp_|gho_|ghu_|github_pat_|akia|asia|"
    r"xoxb-|xoxp-|xoxe-|aiza|glpat-|whsec_|npm_|hf_|rk_live_|sk_live|"
    r"pypi-|dop_v1_)"
)
_CREDENTIAL_NAMES = frozenset({
    "password", "passwd", "pwd", "secret", "token", "session",
    "auth", "credential", "apikey", "user", "username", "root",
    "admin", "jsessionid", "phpsessid",
})


def _segment_is_secret(segment: str, depth: int = 0) -> bool:
    """True when a path segment carries a credential in glued form
    (``alice:hunter2``, ``password=hunter2``, an email, a matrix
    parameter, a secret-prefixed token), judged percent-decoded
    too — Go displaySegment parity, subset."""
    if not segment or depth > 2:
        return depth > 2 and bool(segment)
    decoded = unquote(segment)
    if decoded != segment and _segment_is_secret(decoded, depth + 1):
        return True
    if _SECRET_PREFIX_RE.search(segment.lower()):
        return True
    if "@" in segment:
        return True
    # Matrix parameters ride after ";": app;jsessionid=… .
    if ";" in segment and "=" in segment.split(";", 1)[1]:
        return True
    for sep in (":", "="):
        name, found, value = segment.partition(sep)
        if found and name and value:
            normalised = re.sub(r"[^a-z0-9]", "", name.lower())
            if normalised in _CREDENTIAL_NAMES or len(value) >= 4:
                return True
    return False


# Public name for the same judgement: endpoint families
# (ownership.endpoint_family) fold exactly the segments
# redacted_url folds, so a family never keeps a credential the
# URL rendering would have hidden.
segment_is_secret = _segment_is_secret


def _redacted_host(host: str) -> str:
    """Fold secret-shaped host labels (a token subdomain); ordinary
    hosts and IP literals stay readable."""
    if ":" in host:  # IPv6 literal, brackets added by caller
        return host
    def _fold(label: str) -> bool:
        if _segment_is_secret(label):
            return True
        # Long opaque alphanumeric label: a token subdomain, not a
        # hyphenated word label.
        return (
            len(label) >= 20 and label.isalnum()
            and any(c.isdigit() for c in label)
            and any(c.isalpha() for c in label)
        )

    return ".".join(
        "{redacted}" if _fold(label) else label
        for label in host.split(".")
    )


def redacted_url(raw_url: str) -> str:
    """Render a URL safe to print/report (Go `models.RedactURL`
    parity): userinfo, query and fragment dropped — credentials
    ride in all three — ID-shaped or long token-shaped path
    segments folded to ``{id}``, and short credential-shaped
    segments/host labels folded to ``{redacted}``. Scheme and
    ordinary host/route structure are kept."""
    try:
        parts = urlsplit(raw_url)
        host = parts.hostname or ""
        port = parts.port
    except ValueError:
        return "/"
    segments = [
        "{redacted}" if _segment_is_secret(seg)
        else "{id}" if _ID_SEGMENT_RE.match(seg) or len(seg) >= 20
        else seg
        for seg in parts.path.split("/")
    ]
    path = "/".join(segments) or "/"
    if not host:
        return path
    host = _redacted_host(host)
    if ":" in host:  # IPv6 literal
        host = f"[{host}]"
    netloc = f"{host}:{port}" if port else host
    return urlunsplit((parts.scheme.lower(), netloc, path, "", ""))


def redacted_endpoint(source: str) -> str:
    """`redacted_url` for a ``"<METHOD> <url>"`` source endpoint."""
    method, sep, rest = source.partition(" ")
    if sep and ("://" in rest or rest.startswith("/")):
        return f"{method} {redacted_url(rest)}"
    if "://" in source or source.startswith("/"):
        return redacted_url(source)
    return source


@dataclass
class Identity:
    """One provisioned test account. Auth material stays local, never logged.

    `repr` excludes the auth material (Go lane T parity): a stray
    log/print of an Identity must not leak its credential. The
    fields themselves remain readable programmatically.
    """
    label: str
    auth_headers: dict[str, str] = field(default_factory=dict, repr=False)
    cookies: dict[str, str] = field(default_factory=dict, repr=False)


@dataclass
class OwnedObject:
    object_id: str
    owner_label: str
    source_endpoint: str
    canary_marker: str | None = field(default=None, repr=False)

    def __repr__(self) -> str:
        return (
            f"OwnedObject(object_id={self.object_id!r}, "
            f"owner_label={self.owner_label!r}, "
            f"source_endpoint={redacted_endpoint(self.source_endpoint)!r}, "
            f"canary_marker={'<redacted>' if self.canary_marker else None!r})"
        )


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

    `core_projection` is the representation-tolerant companion
    fingerprint (body IDs only): the containing object flattened
    to its scalar leaves, keyed by normalised field path, with
    volatile bookkeeping fields (timestamps, counters) removed.
    Two representations of one public object — a list view and a
    detail view — nest differently and carry different
    bookkeeping, but their scalar cores are *equal*. Equality is
    the whole rule: a representation that merely carries *less*
    (a server stripping a private field for a non-owner) must not
    match, or a genuine leak would be reclassified as public.
    It is None when the object carries fewer than two non-ID
    scalar leaves, so a bare `{id: …}` slice can never be matched
    on the ID alone. Stored as a sorted tuple of (path, value)
    pairs.
    """
    object_id: str
    family: str
    content_hash: str | None = None
    # Scalar values of the object itself: never rendered.
    core_projection: tuple[tuple[str, object], ...] | None = field(
        default=None, repr=False
    )


@dataclass
class Exchange:
    """One recorded exchange. `repr` is a summary only — redacted
    URL, body sizes instead of bodies (login passwords and session
    tokens live in bodies) — matching Go's Exchange rendering.
    The recorder's on-disk export keeps its own full-fidelity
    shape and is unaffected."""
    identity_label: str
    method: str
    url: str
    status: int
    request_body: str = field(default="", repr=False)
    response_body: str = field(default="", repr=False)

    def __repr__(self) -> str:
        return (
            f"Exchange(identity_label={self.identity_label!r}, "
            f"method={self.method!r}, url={redacted_url(self.url)!r}, "
            f"status={self.status!r}, "
            f"request_body_bytes={len(self.request_body)}, "
            f"response_body_bytes={len(self.response_body)})"
        )


@dataclass
class Finding:
    """A candidate the Oracle confirmed. Nothing becomes a Finding any other way."""
    title: str
    owner_label: str
    accessed_as: str
    endpoint: str
    canary_marker: str | None = field(repr=False)
    reproductions: int = 0

    def __repr__(self) -> str:
        return (
            f"Finding(title={self.title!r}, "
            f"owner_label={self.owner_label!r}, "
            f"accessed_as={self.accessed_as!r}, "
            f"endpoint={redacted_endpoint(self.endpoint)!r}, "
            f"canary_marker={'<redacted>' if self.canary_marker else None!r}, "
            f"reproductions={self.reproductions!r})"
        )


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
    # Session material: readable programmatically, never rendered.
    value: str = field(repr=False)
    source_endpoint: str

    def __repr__(self) -> str:
        return (
            f"SessionValue(name={self.name!r}, value='<redacted>', "
            f"source_endpoint={redacted_endpoint(self.source_endpoint)!r})"
        )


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


@dataclass
class PolicyOverride:
    """A declared expectation that replaces the ownership-derived
    default in the access matrix for one identity: `expected`
    ("allowed" / "denied") for one object, or for every object when
    `object_id` is "*" — e.g. an admin identity expected to read
    everything, or a suspended identity expected to read nothing."""
    identity_label: str
    object_id: str
    expected: str


@dataclass
class AccessExpectation:
    """One cell of the expected-access matrix: whether
    `identity_label` is expected to be able to access the object
    named by (`object_id`, `source_endpoint`), and the basis the
    expectation was derived from.

    `expected` is "allowed" or "denied". `basis` is one of:
    - "owner"     — the identity owns the object.
    - "non-owner" — another identity owns it and it is not shared.
    - "shared"    — the object is shared/public: every identity is
                    expected to be able to read it.
    - "override"  — a `PolicyOverride` replaced the derived default.
    """
    identity_label: str
    object_id: str
    source_endpoint: str
    expected: str
    basis: str

    def __repr__(self) -> str:
        # source_endpoint is the object's raw endpoint (userinfo /
        # query credentials included); render it redacted, exactly
        # as OwnedObject does. The field itself stays readable.
        return (
            f"AccessExpectation(identity_label={self.identity_label!r}, "
            f"object_id={self.object_id!r}, "
            f"source_endpoint={redacted_endpoint(self.source_endpoint)!r}, "
            f"expected={self.expected!r}, basis={self.basis!r})"
        )


@dataclass
class ExposureFinding:
    """One excessive-data-exposure flag from `exposure.scan_exchanges`.

    `kind` is "undeclared_field" (present in a response, absent
    from the operation's declared response schema) or
    "sensitive_field" (the field name marks it as a credential or
    secret). `declared` is True when the spec declares the field,
    False when it does not, and None when no schema exists to judge
    by. Findings name the field path only — never a value — so a
    leaked hash or token cannot land in a report. `identities`
    lists every identity whose traffic showed the field, and
    `occurrences` counts the exchanges.
    """
    identity_label: str
    method: str
    url: str
    operation: str
    field_path: str
    kind: str
    declared: bool | None = None
    identities: tuple[str, ...] = ()
    occurrences: int = 1

    def __repr__(self) -> str:
        # scan_exchanges already stores a redacted URL, but the
        # record must not render credentials however it was built.
        return (
            f"ExposureFinding(identity_label={self.identity_label!r}, "
            f"method={self.method!r}, url={redacted_url(self.url)!r}, "
            f"operation={redacted_endpoint(self.operation)!r}, "
            f"field_path={self.field_path!r}, kind={self.kind!r}, "
            f"declared={self.declared!r}, "
            f"identities={self.identities!r}, "
            f"occurrences={self.occurrences!r})"
        )


@dataclass
class DependencyEdge:
    """One producer -> consumer edge of the spec dependency graph
    (see `depgraph.build_dependency_graph`): `producer` is an
    operation whose 2xx response declares the `id_field`, and
    `consumer` is a parameterised operation under the same
    collection prefix (`via`) whose path parameter that field
    feeds."""
    producer: Operation
    consumer: Operation
    via: str
    id_field: str


@dataclass
class JwtClaimInventory:
    """The passive inventory of one identity's own JWT (see
    `jwtclaims.inventory_for_identity`).

    Only claim *names* and their JSON types are recorded — never
    values — so no token material can leak through this record.
    `authz_claims` are the claims that carry authorisation weight
    (role, scope, permissions, tenant, admin flags); `id_claims`
    identify the subject. `algorithm` is the header's `alg` value.
    """
    identity_label: str
    claims: tuple[tuple[str, str], ...] = ()
    authz_claims: tuple[str, ...] = ()
    id_claims: tuple[str, ...] = ()
    algorithm: str = ""
    has_expiry: bool = False


@dataclass
class AccessVerdict:
    """The deterministic classification of one observed access
    against the expected-access matrix (see
    `accessmatrix.classify_access`).

    `verdict` is one of:
    - "as_expected"      — the observed behaviour matches the matrix.
    - "policy_violation" — a non-owner actually received the object's
                           content: the BOLA signal.
    - "inconclusive"     — the observation cannot decide: a success
                           status without the object's content,
                           an error or redirect, expected access that
                           was refused, or no expectation exists for
                           the pair (`expected` is then "unknown").
    """
    identity_label: str
    object_id: str
    expected: str
    verdict: str
    detail: str = ""


@dataclass
class IdFamilyProfile:
    """The identifier-format profile of one endpoint family, built
    from the object IDs the ownership map observed there (see
    `idanalysis.profile_families`).

    `kind` is the family's dominant ID shape: "sequential" (pure
    integers whose observed span is dense — the next ID is
    guessable by counting), "uuid", "hex", "token" (long
    alphanumeric), "numeric" (integers, but too sparse or too few
    to call sequential), "short" (brief alphanumeric strings) or
    "mixed" (no shape covers a majority). `predictable` is True
    only for "sequential": the one class where an attacker who has
    seen a few IDs can enumerate the rest without any other leak —
    which is prioritisation context for the analyst, never a
    finding by itself (a sequential ID behind a working ownership
    check is fine; behind a broken one it is the whole attack).
    `entropy_bits` is a rough per-character Shannon estimate times
    the typical length, for the non-sequential kinds.
    """

    family: str
    count: int
    kind: str
    predictable: bool
    min_id: str = ""
    max_id: str = ""
    sample: tuple[str, ...] = ()
    entropy_bits: float = 0.0
    note: str = ""


@dataclass
class OperationSecurity:
    """One operation's declared-authentication state in an OpenAPI
    spec (see `specsecurity.spec_security_inventory`).

    `state` is one of:
    - "secured"    — the operation declares its own `security`
                     requirement; `schemes` names the schemes in
                     its first requirement alternative.
    - "public"     — the operation declares `security: []`, an
                     explicit opt-out: no authentication, on
                     purpose, in writing.
    - "global"     — the operation declares nothing and inherits
                     the spec's top-level `security` requirement.
    - "undeclared" — neither the operation nor the spec declares
                     anything: whether the endpoint checks auth is
                     simply not written down — the spec's blind
                     spot, and the first place to look with
                     recorded traffic.
    """

    method: str
    path: str
    state: str
    schemes: tuple[str, ...] = ()
