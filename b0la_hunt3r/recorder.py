"""Recorder: per-identity traffic capture.

One `Recorder` is bound to one `Identity`. It owns an HTTP session
pre-loaded with that identity's auth headers and cookies; sessions of
different identities are never mixed, and every recorded `Exchange`
carries the label of the identity that produced it (see models.py).

Every request is scope-checked through `scope.Scope` *before* any traffic
is sent — an out-of-scope URL raises `OutOfScopeError` and nothing is
recorded. The recording can be exported as HAR-like JSON for offline
ownership building and benchmarking; auth material (headers, cookies)
is never written to the export.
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
        Auth material is never exported: headers and cookies stay out.
        """
        records = [
            {field: getattr(exchange, field) for field in _EXCHANGE_FIELDS}
            for exchange in self._exchanges
        ]
        Path(path).write_text(
            json.dumps(records, indent=2) + "\n", encoding="utf-8"
        )

    def close(self) -> None:
        """Close the underlying HTTP session."""
        self._client.close()

    def __enter__(self) -> Recorder:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()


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
