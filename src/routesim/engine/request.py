# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Romatrix Labs
"""The incoming HTTP request, plus a small parser for the CLI's `-r` string.

The CLI accepts a curl-ish shorthand so incidents can be reproduced by pasting
roughly what you'd type at the shell::

    GET /api/v2/users -H "Host: api.example.com"
    /checkout --https -H Host:shop.example.com
"""

from __future__ import annotations

import shlex
from dataclasses import dataclass, field


@dataclass
class Request:
    method: str = "GET"
    uri: str = "/"          # path + query exactly as it arrives on the wire
    headers: dict[str, str] = field(default_factory=dict)
    scheme: str = "http"
    port: int = 80
    # Set once when constructed so the engine and header lookups stay in sync.
    _lower_headers: dict[str, str] = field(default_factory=dict, repr=False)

    def __post_init__(self) -> None:
        self._lower_headers = {k.lower(): v for k, v in self.headers.items()}

    @property
    def path(self) -> str:
        # A request target is origin-form (`/path?query`), NOT a URL: a leading
        # `//` is two path slashes, not an authority. Split only on ? and #.
        p = self.uri.split("#", 1)[0].split("?", 1)[0]
        return p or "/"

    @property
    def query(self) -> str:
        after = self.uri.split("#", 1)[0]
        return after.split("?", 1)[1] if "?" in after else ""

    @property
    def host(self) -> str:
        # Host header without an optional :port suffix, lowercased -- this is
        # what server_name is matched against.
        raw = self.header("host", "")
        host = raw.split(":", 1)[0].strip().lower()
        return host

    def header(self, name: str, default: str = "") -> str:
        return self._lower_headers.get(name.lower(), default)

    def with_uri(self, uri: str) -> "Request":
        return Request(
            method=self.method,
            uri=uri,
            headers=dict(self.headers),
            scheme=self.scheme,
            port=self.port,
        )


def parse_request(spec: str) -> Request:
    """Parse the CLI shorthand into a :class:`Request`."""
    tokens = shlex.split(spec)
    method = "GET"
    uri = "/"
    headers: dict[str, str] = {}
    scheme = "http"
    port: int | None = None

    positional: list[str] = []
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        if tok in ("-H", "--header"):
            i += 1
            if i < len(tokens):
                _add_header(headers, tokens[i])
        elif tok.startswith("-H") and len(tok) > 2:
            _add_header(headers, tok[2:])
        elif tok in ("--https",):
            scheme = "https"
        elif tok in ("--http",):
            scheme = "http"
        elif tok in ("-X", "--method"):
            i += 1
            if i < len(tokens):
                method = tokens[i].upper()
        elif tok in ("--port",):
            i += 1
            if i < len(tokens):
                port = int(tokens[i])
        else:
            positional.append(tok)
        i += 1

    if positional:
        if len(positional) >= 2 and positional[0].isalpha():
            method = positional[0].upper()
            uri = positional[1]
        else:
            uri = positional[0]

    if port is None:
        port = 443 if scheme == "https" else 80
    return Request(method=method, uri=uri, headers=headers, scheme=scheme, port=port)


def _add_header(headers: dict[str, str], raw: str) -> None:
    if ":" not in raw:
        return
    name, _, value = raw.partition(":")
    headers[name.strip()] = value.strip()
