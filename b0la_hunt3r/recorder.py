"""Recorder: per-identity traffic capture.

One `Recorder` is bound to one `Identity`. It owns an HTTP session
pre-loaded with that identity's auth headers and cookies; sessions of
different identities are never mixed, and every recorded `Exchange`
carries the label of the identity that produced it (see models.py).

Every request is scope-checked through `scope.Scope` *before* any traffic
is sent — an out-of-scope URL raises `OutOfScopeError` and nothing is
recorded. The recording can be exported as HAR-like JSON for offline
ownership building and benchmarking; auth headers and cookies
are never written to the export. URLs and bodies are verbatim,
though — a login body or a token in a query string rides along,
so an export file is sensitive and must be handled as such. Traffic captured elsewhere (a real
browser, Burp, mitmproxy) enters through `load_har`, which converts a
HAR 1.2 file into the same `Exchange` shape — headers and cookies from
the capture are dropped by construction, never imported.
"""
from __future__ import annotations

import json
from collections.abc import Mapping
from pathlib import Path

import httpx

from .models import Exchange, Identity
from .scope import Scope

_EXCHANGE_FIELDS = (
    "identity_label",
    "method",
    "url",
    "status",
    "request_body",
    "response_body",
)


class Recorder:
    """Records one identity's HTTP traffic as `Exchange` objects."""

    def __init__(self, identity: Identity, scope: Scope) -> None:
        self._identity = identity
        self._scope = scope
        self._exchanges: list[Exchange] = []
        # trust_env=False: lab traffic must go direct, never via a proxy
        # picked up from the environment.
        self._client = httpx.Client(
            headers=dict(identity.auth_headers),
            cookies=dict(identity.cookies),
            trust_env=False,
        )

    def request(
        self,
        method: str,
        url: str,
        *,
        headers: Mapping[str, str] | None = None,
        body: str = "",
    ) -> Exchange:
        """Send one request as this recorder's identity and record it.

        The scope check runs first: an out-of-scope URL raises
        OutOfScopeError before any traffic is sent and nothing is
        recorded. Per-request `headers` are merged over the session
        headers. Exactly one Exchange is appended to the recording and
        returned.
        """
        self._scope.check(url)
        response = self._client.request(
            method,
            url,
            headers=dict(headers) if headers is not None else None,
            content=body,
        )
        exchange = Exchange(
            identity_label=self._identity.label,
            method=method,
            url=url,
            status=response.status_code,
            request_body=body,
            response_body=response.text,
        )
        self._exchanges.append(exchange)
        return exchange

    def exchanges(self) -> list[Exchange]:
        """A copy of this identity's recorded exchanges, in order made."""
        return list(self._exchanges)

    @property
    def identity_label(self) -> str:
        """The label of the identity this recorder is bound to."""
        return self._identity.label

    def export(self, path: str | Path) -> None:
        """Write the recording as HAR-like JSON.

        The file is a list of objects with only the `Exchange` fields.
        Headers and cookies stay out; URLs and bodies are verbatim,
        so the export can still carry secrets that rode in them.
        """
        dump_exchanges(self._exchanges, path)

    def close(self) -> None:
        """Close the underlying HTTP session."""
        self._client.close()

    def __enter__(self) -> Recorder:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()


def dump_exchanges(exchanges: list[Exchange], path: str | Path) -> None:
    """Write exchanges in the `Recorder.export` format: a JSON list
    of objects with only the `Exchange` fields — no headers, no
    cookies. URLs and bodies are verbatim (see `Recorder.export`)."""
    records = [
        {field: getattr(exchange, field) for field in _EXCHANGE_FIELDS}
        for exchange in exchanges
    ]
    Path(path).write_text(
        json.dumps(records, indent=2) + "\n", encoding="utf-8"
    )


def load_exchanges(path: str | Path) -> list[Exchange]:
    """Read a file written by `Recorder.export` back into Exchanges.

    Raises ValueError if the file is not a list of exchange objects with
    the exported fields.
    """
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(data, list):
        raise ValueError(f"{path} does not contain an exchange list.")
    exchanges: list[Exchange] = []
    for index, item in enumerate(data):
        if not isinstance(item, dict) or not all(
            field in item for field in _EXCHANGE_FIELDS
        ):
            raise ValueError(f"{path}[{index}] is not an exported exchange.")
        exchanges.append(
            Exchange(
                identity_label=item["identity_label"],
                method=item["method"],
                url=item["url"],
                status=item["status"],
                request_body=item["request_body"],
                response_body=item["response_body"],
            )
        )
    return exchanges



def load_har(path: str | Path, identity_label: str) -> list[Exchange]:
    """Read a HAR 1.2 capture (Chrome DevTools, Burp, mitmproxy, …)
    into `Exchange` objects labelled `identity_label`.

    HAR has no identity concept: the caller asserts which identity
    produced the capture — in practice one browser profile per test
    account, exported separately per account. Only the fields the
    `Exchange` model carries are imported (method, URL, status,
    request/response bodies); the capture's headers and cookies —
    where its auth material lives — are dropped by construction,
    exactly as `Recorder.export` drops them.

    Entries that lack a request method/URL or a response status
    (websocket handshakes, malformed rows) are skipped. A response
    body declared `base64` in the HAR content encoding is decoded.
    Raises ValueError when the file is not a HAR document with a
    `log.entries` list, or when a base64 body cannot be decoded.
    """
    import base64

    data = json.loads(Path(path).read_text(encoding="utf-8"))
    log = data.get("log") if isinstance(data, dict) else None
    entries = log.get("entries") if isinstance(log, dict) else None
    if not isinstance(entries, list):
        raise ValueError(f"{path} is not a HAR file (no log.entries list).")
    exchanges: list[Exchange] = []
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        request = entry.get("request")
        response = entry.get("response")
        if not isinstance(request, dict) or not isinstance(response, dict):
            continue
        method = request.get("method")
        url = request.get("url")
        status = response.get("status")
        if not method or not url or not isinstance(status, int):
            continue
        request_body = ""
        post_data = request.get("postData")
        if isinstance(post_data, dict):
            text = post_data.get("text")
            if isinstance(text, str):
                request_body = text
        response_body = ""
        content = response.get("content")
        if isinstance(content, dict):
            text = content.get("text")
            if isinstance(text, str):
                if content.get("encoding") == "base64":
                    try:
                        response_body = base64.b64decode(text).decode(
                            "utf-8", errors="replace"
                        )
                    except ValueError as exc:
                        raise ValueError(
                            f"{path}: undecodable base64 response body "
                            f"for {method} {url}."
                        ) from exc
                else:
                    response_body = text
        exchanges.append(
            Exchange(
                identity_label=identity_label,
                method=method,
                url=url,
                status=status,
                request_body=request_body,
                response_body=response_body,
            )
        )
    return exchanges
