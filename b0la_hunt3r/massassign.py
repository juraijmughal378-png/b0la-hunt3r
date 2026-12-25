"""Mass-assignment prober: property-level authorisation (BOPLA).

Off-plan extra, added 2026-12-03 from the extra-research session (see
~/workspace/research_notes/bola-extra-research-20261203/report.md).
OWASP API3:2023 covers the *property* level of authorisation: an API can
enforce object-level checks correctly and still let a caller write
properties the server should own — `role`, `is_admin`, `balance` — when
it binds the whole request body onto the stored object (mass
assignment, CWE-915).

The prober tests exactly that, with the project's canary discipline
applied to properties instead of objects:

1. Take a recorded update (POST/PUT/PATCH with a JSON body) that an
   identity made against *its own* object.
2. For each candidate privileged property, resend the update with that
   property injected, carrying a unique planted value.
3. Re-read the object as the same identity and compare: the verdict is
   "stored" only if the planted value actually persisted.

The verdict is a deterministic re-read comparison — no similarity
scoring, no LLM. A lenient 2xx that stored nothing is "not_stored",
never a finding. Only the identity's own objects are ever written to:
the update exchange must belong to the recorder's identity, and every
request goes through the Recorder, so the scope guard runs before any
traffic. What this module returns are verified probe outcomes; whether
a "stored" outcome becomes a `Finding` is the Oracle's call (Week 4),
under the same reproduction rule as every other class.
"""
from __future__ import annotations

import copy
import json
import secrets

from .models import (
    Exchange,
    PropertyProbe,
    PropertyProbeResult,
    redacted_url,
)
from .recorder import Recorder

_UPDATE_METHODS = {"POST", "PUT", "PATCH"}
_MAX_LOOKUP_DEPTH = 4

# Candidate privileged properties, grouped by the type of value a
# binder would have to accept. String fields get the run's unique
# marker as their planted value; boolean fields get True; numeric
# fields get a distinctive number derived from the marker.
_STRING_FIELDS = ("role", "status", "plan", "tier", "account_type", "user_type")
_BOOL_FIELDS = ("is_admin", "isAdmin", "admin", "verified", "is_verified", "is_staff")
_NUMBER_FIELDS = ("balance", "credit", "discount", "discount_percentage", "price")


def new_run_marker() -> str:
    """A short unique marker identifying one prober run, e.g.
    'b0la-9f3ac21e'. Planted string values carry it, so a value found
    on re-read can only have come from this run's injection."""
    return f"b0la-{secrets.token_hex(4)}"


def default_probes(run_marker: str) -> list[PropertyProbe]:
    """The default candidate privileged properties for one run.

    String values are the run marker itself; the numeric value is a
    distinctive integer derived from the marker, so every planted
    value is unique to the run and recognisable on re-read.
    """
    probes = [PropertyProbe(field, run_marker) for field in _STRING_FIELDS]
    probes += [PropertyProbe(field, True) for field in _BOOL_FIELDS]
    number = 700_000 + (int(run_marker.rsplit("-", 1)[-1], 16) % 99_999)
    probes += [PropertyProbe(field, number) for field in _NUMBER_FIELDS]
    return probes


def _values_equal(planted: object, found: object) -> bool:
    """Strict comparison of a planted value against a re-read value.

    Booleans only equal booleans (in Python `True == 1`, and a JSON
    `1` must not confirm a planted `true`); ints and floats compare
    numerically (JSON may return either for the same stored number);
    everything else uses plain equality.
    """
    if isinstance(planted, bool) or isinstance(found, bool):
        return isinstance(planted, bool) and isinstance(found, bool) and planted == found
    if isinstance(planted, (int, float)) and isinstance(found, (int, float)):
        return float(planted) == float(found)
    return planted == found


def _lookup(value: object, field: str, depth: int = 0) -> tuple[bool, object]:
    """Find `field` in a parsed JSON value: the value itself if it is a
    dict holding the field, else a depth-limited walk through nested
    dicts and lists (responses commonly wrap the object, e.g.
    {"data": {...}} or {"user": {...}}). Returns (found, value)."""
    if isinstance(value, dict):
        if field in value:
            return True, value[field]
        if depth < _MAX_LOOKUP_DEPTH:
            for item in value.values():
                found, result = _lookup(item, field, depth + 1)
                if found:
                    return True, result
    elif isinstance(value, list) and depth < _MAX_LOOKUP_DEPTH:
        for item in value:
            found, result = _lookup(item, field, depth + 1)
            if found:
                return True, result
    return False, None


def _parse_json_object(body: str) -> dict | None:
    """Parse a body as a JSON object; None if it is not one."""
    try:
        parsed = json.loads(body)
    except ValueError:
        return None
    return parsed if isinstance(parsed, dict) else None


class MassAssignProber:
    """Probes one identity's own update endpoints for mass assignment.

    Bound to a single `Recorder`; every request (injected updates and
    verification re-reads alike) is sent through it, so each is
    scope-checked and recorded under that identity.
    """

    def __init__(self, recorder: Recorder) -> None:
        self._recorder = recorder

    def probe(
        self,
        update: Exchange,
        reread_url: str,
        probes: list[PropertyProbe] | None = None,
    ) -> list[PropertyProbeResult]:
        """Run the probes against `update`'s endpoint.

        `update` is a recorded POST/PUT/PATCH exchange with a JSON
        object body, made by this prober's identity against its own
        object. `reread_url` is a GET endpoint that returns that object
        as JSON — the verification channel. One `PropertyProbeResult`
        is returned per probe, in probe order.

        Raises ValueError when the inputs cannot support a verified
        verdict: the exchange belongs to a different identity, the
        method is not an update method, either body is not a JSON
        object, or the baseline re-read does not return the object
        with status 200. An out-of-scope URL raises OutOfScopeError
        via the Recorder before any traffic.
        """
        if update.identity_label != self._recorder.identity_label:
            raise ValueError(
                f"Exchange belongs to '{update.identity_label}', but this "
                f"prober is bound to '{self._recorder.identity_label}'. "
                "Mass-assignment probes only ever write to the identity's "
                "own objects."
            )
        if update.method.upper() not in _UPDATE_METHODS:
            raise ValueError(
                f"Mass-assignment probes need an update exchange "
                f"(POST/PUT/PATCH), got {update.method}."
            )
        base_body = _parse_json_object(update.request_body)
        if base_body is None:
            raise ValueError("Update exchange request body is not a JSON object.")

        if probes is None:
            probes = default_probes(new_run_marker())

        baseline = self._reread(reread_url)
        results: list[PropertyProbeResult] = []
        for probe in probes:
            results.append(self._probe_one(update, base_body, reread_url, baseline, probe))
        return results

    def _reread(self, reread_url: str) -> dict:
        """GET the object and return it parsed; ValueError if the
        response cannot serve as a verification channel."""
        exchange = self._recorder.request("GET", reread_url)
        if exchange.status != 200:
            raise ValueError(
                f"Re-read of {redacted_url(reread_url)} returned {exchange.status}, not 200; "
                "probe verdicts would be unverifiable."
            )
        parsed = _parse_json_object(exchange.response_body)
        if parsed is None:
            raise ValueError(f"Re-read of {redacted_url(reread_url)} did not return a JSON object.")
        return parsed

    def _probe_one(
        self,
        update: Exchange,
        base_body: dict,
        reread_url: str,
        baseline: dict,
        probe: PropertyProbe,
    ) -> PropertyProbeResult:
        found_at_baseline, baseline_value = _lookup(baseline, probe.field)
        if found_at_baseline and _values_equal(probe.planted_value, baseline_value):
            return PropertyProbeResult(
                field=probe.field,
                planted_value=probe.planted_value,
                update_status=0,
                verdict="inconclusive",
                detail="Field already held the planted value at baseline.",
            )

        body = copy.deepcopy(base_body)
        body[probe.field] = probe.planted_value
        sent = self._recorder.request(
            update.method,
            update.url,
            headers={"Content-Type": "application/json"},
            body=json.dumps(body),
        )
        if sent.status >= 400:
            return PropertyProbeResult(
                field=probe.field,
                planted_value=probe.planted_value,
                update_status=sent.status,
                verdict="rejected",
                detail=f"Update refused with status {sent.status}.",
            )

        try:
            after = self._reread(reread_url)
        except ValueError as exc:
            return PropertyProbeResult(
                field=probe.field,
                planted_value=probe.planted_value,
                update_status=sent.status,
                verdict="inconclusive",
                detail=str(exc),
            )
        found, value = _lookup(after, probe.field)
        if found and _values_equal(probe.planted_value, value):
            return PropertyProbeResult(
                field=probe.field,
                planted_value=probe.planted_value,
                update_status=sent.status,
                verdict="stored",
                detail="Planted value present on re-read.",
            )
        return PropertyProbeResult(
            field=probe.field,
            planted_value=probe.planted_value,
            update_status=sent.status,
            verdict="not_stored",
            detail=(
                "Planted value absent on re-read."
                if not found
                else f"Re-read shows {value!r}, not the planted value."
            ),
        )
