"""Session-value extraction & substitution (Auth Analyzer technique).

Off-plan extra, added 2026-12-03 from the extra-research session (see
~/workspace/research_notes/bola-extra-research-20261203/report.md,
candidate #2). Burp's Auth Analyzer survives session-bound tokens by
*parameter auto-extraction*: values that belong to a session — CSRF
tokens, nonces, one-time form tokens — are harvested from that
session's own responses and substituted into its replayed requests.
Autorize has no answer to such tokens; replays die with 403s that say
nothing about authorisation.

This module is that technique as a pure, deterministic component:

1. `SessionValueStore.observe` scans an identity's recorded exchanges
   (JSON bodies and HTML forms/meta tags) for session-bound fields
   and remembers the latest value of each, with its source endpoint.
2. `SessionValueStore.substitute` rewrites a recorded exchange —
   URL query, JSON body or form-encoded body — replacing every
   session-bound field's stale value with the store's current one,
   matched by field name. The result is an exchange whose only
   remaining reason to fail is authorisation, which is exactly the
   signal the replay engine (Week 3) needs.

Everything here is pure: no network I/O, no mutation of inputs, no
LLM. Field-name matching is deliberately conservative — names are
normalised (lowercased, non-alphanumerics stripped) and must contain
a known session marker (`csrf`, `xsrf`, `nonce`, …). A bare `token`
never matches: bearer/auth tokens are identity material owned by the
identity engine, not session parameters to be refreshed.
"""
from __future__ import annotations

import json
import re
from dataclasses import replace
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

from .models import Exchange, SessionValue, redacted_url

_MAX_LOOKUP_DEPTH = 4

# Normalised names (lowercase, non-alphanumerics removed) containing
# any of these markers are session-bound. "token" alone is absent on
# purpose — see the module docstring.
_SESSION_MARKERS = ("csrf", "xsrf", "nonce", "forgery")
_SESSION_EXACT_NAMES = {
    "authenticitytoken",
    "requestverificationtoken",
    "verificationtoken",
    "formtoken",
    "sessiontoken",
    "anticsrf",
    "onetimepasswordtoken",
    # Newer/framework names with no csrf/xsrf/nonce/forgery marker:
    # Magento form_key, Discuz form_hash, Drupal form_build_id,
    # Facebook fb_dtsg, generic security/synchronizer/one-time tokens.
    "securitytoken",
    "formkey",
    "formhash",
    "formbuildid",
    "fbdtsg",
    "synchronizertoken",
    "onetimetoken",
    "singleusetoken",
    # Laravel's CSRF field. Kept with its underscore (see
    # _normalise_name) so it never collides with a bare `token`.
    "_token",
}

_TAG_RE = re.compile(r"<(?:input|meta)\b[^>]*>", re.IGNORECASE)
_ATTR_RE = re.compile(r"""([\w-]+)\s*=\s*(?:"([^"]*)"|'([^']*)')""")


def _normalise_name(name: str) -> str:
    if name.strip().lower() == "_token":
        return "_token"
    return re.sub(r"[^a-z0-9]", "", name.lower())


def is_session_field(name: str) -> bool:
    """True when a field name marks a session-bound value (CSRF
    token, nonce, …) under the module's conservative matching rules."""
    normalised = _normalise_name(name)
    if not normalised:
        return False
    if any(marker in normalised for marker in _SESSION_MARKERS):
        return True
    return normalised in _SESSION_EXACT_NAMES


def _scalar_to_str(value: object) -> str | None:
    """Session values travel as strings; accept JSON strings and
    integers, reject everything else (bools, nulls, containers)."""
    if isinstance(value, bool):
        return None
    if isinstance(value, str):
        return value
    if isinstance(value, int):
        return str(value)
    return None


def _extract_from_json(value: object, found: dict[str, str], depth: int = 0) -> None:
    if isinstance(value, dict):
        for key, item in value.items():
            if is_session_field(key):
                text = _scalar_to_str(item)
                # An empty/whitespace value (logged-out page, cleared
                # field) must never overwrite a learned token.
                if text is not None and text.strip():
                    found[_normalise_name(key)] = (key, text)
            if depth < _MAX_LOOKUP_DEPTH:
                _extract_from_json(item, found, depth + 1)
    elif isinstance(value, list) and depth < _MAX_LOOKUP_DEPTH:
        for item in value:
            _extract_from_json(item, found, depth + 1)


def _extract_from_html(body: str, found: dict[str, str]) -> None:
    """Harvest `<input>` and `<meta>` tags whose name is a session
    field. Inputs contribute their `value`, meta tags their
    `content` (the `csrf-token` meta convention)."""
    for tag in _TAG_RE.findall(body):
        attrs = {
            m.group(1).lower(): (m.group(2) if m.group(2) is not None else m.group(3))
            for m in _ATTR_RE.finditer(tag)
        }
        name = attrs.get("name")
        if not name or not is_session_field(name):
            continue
        value = attrs.get("value", attrs.get("content"))
        if value is not None and value.strip():
            found[_normalise_name(name)] = (name, value)


def _extract_from_exchange(exchange: Exchange) -> dict[str, tuple[str, str]]:
    """All session values in one exchange's response body, keyed by
    normalised field name → (name as seen, value)."""
    found: dict[str, tuple[str, str]] = {}
    body = exchange.response_body
    if not body:
        return found
    try:
        parsed = json.loads(body)
    except ValueError:
        parsed = None
    if isinstance(parsed, (dict, list)):
        _extract_from_json(parsed, found)
    else:
        _extract_from_html(body, found)
    return found


class SessionValueStore:
    """The latest session-bound values of one identity.

    One store serves one identity's session: values are refreshed by
    observing that identity's newer exchanges and are only ever
    substituted into that same identity's replays. Mixing stores
    across identities would plant one session's tokens into another's
    requests — the exact confusion this module exists to remove.
    """

    def __init__(self) -> None:
        self._values: dict[str, SessionValue] = {}

    def observe(self, exchange: Exchange) -> list[SessionValue]:
        """Learn from one recorded exchange's response.

        Returns the `SessionValue`s this call newly learned or
        changed, in first-seen order; a value re-observed unchanged
        is not returned again. When a field's value rotates, the
        store keeps the newest and reports the change.
        """
        learned: list[SessionValue] = []
        # Redacted at storage time (Go sourceEndpoint parity): the
        # stored record itself must not carry userinfo/query/
        # fragment or credential-shaped segment secrets, not just
        # its repr. A method not shaped like one never prints.
        method = exchange.method.split()[0] if exchange.method.split() \
            else "GET"
        if not re.fullmatch(r"[A-Za-z][A-Za-z0-9-]{0,31}", method):
            method = "{redacted}"
        source = f"{method.upper()} {redacted_url(exchange.url)}"
        for key, (name, value) in _extract_from_exchange(exchange).items():
            current = self._values.get(key)
            if current is not None and current.value == value:
                continue
            session_value = SessionValue(
                name=name, value=value, source_endpoint=source
            )
            self._values[key] = session_value
            learned.append(session_value)
        return learned

    def learn(self, exchanges: list[Exchange]) -> list[SessionValue]:
        """Observe a whole recording, in order. Returns every value
        newly learned or changed across the batch."""
        learned: list[SessionValue] = []
        for exchange in exchanges:
            learned.extend(self.observe(exchange))
        return learned

    def value_of(self, name: str) -> str | None:
        """The current value for a field name (matched normalised,
        so `CSRF-Token` finds a value learned as `csrf_token`), or
        None if the store never saw the field."""
        session_value = self._values.get(_normalise_name(name))
        return session_value.value if session_value is not None else None

    def all(self) -> list[SessionValue]:
        """Every stored value, in first-seen order."""
        return list(self._values.values())

    def substitute(self, exchange: Exchange) -> Exchange:
        """Return a copy of `exchange` with session-bound fields in
        its URL query and request body refreshed from this store.

        Fields are matched by normalised name against the store;
        fields the store never saw, and everything that is not a
        session field, pass through untouched. The input exchange is
        never mutated. The copy keeps the input's identity label,
        method, status and response body — labelling and sending are
        the replay engine's job; this only refreshes the values.
        """
        if not self._values:
            return replace(exchange)
        url = self._substitute_url(exchange.url)
        body = self._substitute_body(exchange.request_body)
        return replace(exchange, url=url, request_body=body)

    def _substitute_url(self, url: str) -> str:
        parsed = urlparse(url)
        if not parsed.query:
            return url
        pairs = parse_qsl(parsed.query, keep_blank_values=True)
        refreshed = [
            (name, self._values[_normalise_name(name)].value
             if _normalise_name(name) in self._values else value)
            for name, value in pairs
        ]
        if refreshed == pairs:
            return url
        return urlunparse(parsed._replace(query=urlencode(refreshed)))

    def _substitute_body(self, body: str) -> str:
        if not body:
            return body
        try:
            parsed = json.loads(body)
        except ValueError:
            parsed = None
        if isinstance(parsed, (dict, list)):
            refreshed = self._refresh_json(parsed, 0)
            return body if refreshed is parsed else json.dumps(refreshed)
        pairs = parse_qsl(body, keep_blank_values=True)
        if pairs and all("=" in chunk for chunk in body.split("&")):
            refreshed_pairs = [
                (name, self._values[_normalise_name(name)].value
                 if _normalise_name(name) in self._values else value)
                for name, value in pairs
            ]
            if refreshed_pairs != pairs:
                return urlencode(refreshed_pairs)
        return body

    def _refresh_json(self, value: object, depth: int) -> object:
        """Rebuild a parsed JSON value with session fields refreshed.
        Returns the *same object* when nothing changed, so callers
        can tell a no-op from a rewrite."""
        if isinstance(value, dict):
            changed = False
            refreshed: dict = {}
            for key, item in value.items():
                key_norm = _normalise_name(key)
                if key_norm in self._values and _scalar_to_str(item) is not None:
                    refreshed[key] = self._values[key_norm].value
                    changed = changed or refreshed[key] != item
                elif depth < _MAX_LOOKUP_DEPTH and isinstance(item, (dict, list)):
                    new_item = self._refresh_json(item, depth + 1)
                    refreshed[key] = new_item
                    changed = changed or new_item is not item
                else:
                    refreshed[key] = item
            return refreshed if changed else value
        if isinstance(value, list) and depth < _MAX_LOOKUP_DEPTH:
            changed = False
            refreshed_list = []
            for item in value:
                new_item = self._refresh_json(item, depth + 1)
                refreshed_list.append(new_item)
                changed = changed or new_item is not item
            return refreshed_list if changed else value
        return value


def extract_session_values(exchanges: list[Exchange]) -> list[SessionValue]:
    """Offline convenience: learn a whole recording and return the
    final value of every session field it contained."""
    store = SessionValueStore()
    store.learn(exchanges)
    return store.all()
