# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Romatrix Labs
"""Variable resolution: built-ins, `set`, regex captures, and `map` blocks.

This is intentionally a *pragmatic* subset. It covers the variables that show up
in routing decisions (`$uri`, `$host`, `$http_*`, `$arg_*`, `$scheme`, numbered
and named captures) and evaluates `map` blocks -- enough to resolve the common
`proxy_pass http://$backend;` + `map` pattern that routes traffic dynamically.
"""

from __future__ import annotations

import re
from typing import Optional

from ..config.model import Config, MapBlock
from .request import Request

_VAR_RE = re.compile(r"\$(\{)?(?P<name>[A-Za-z0-9_]+)(?(1)\})")


class Variables:
    def __init__(self, config: Config, request: Request):
        self.config = config
        self.request = request
        self.assigned: dict[str, str] = {}      # from `set`
        self.captures: dict[str, str] = {}       # $1.. and named, from last regex
        self.server_name: str = ""
        # $uri is the *normalized* path; $request_uri is the *original* raw URI.
        # The engine sets this once it has both.
        self.request_uri_override: Optional[str] = None
        self._map_by_var = {m.variable.lstrip("$"): m for m in config.maps}
        self._resolving: set[str] = set()

    # ---- capture management ------------------------------------------------

    def set_captures(self, match: Optional[re.Match]) -> None:
        """Replace numbered/named captures from a regex match (nginx resets
        $1.. on each successful regex)."""
        if match is None:
            return
        self.captures = {}
        for i, grp in enumerate(match.groups(), start=1):
            self.captures[str(i)] = grp or ""
        for name, val in (match.groupdict() or {}).items():
            self.captures[name] = val or ""

    def set(self, name: str, value: str) -> None:
        self.assigned[name.lstrip("$")] = value

    # ---- resolution --------------------------------------------------------

    def expand(self, template: str) -> str:
        """Substitute $vars in a string (used for return bodies, proxy_pass, ...)."""
        return _VAR_RE.sub(lambda m: self.get(m.group("name")), template)

    def get(self, name: str) -> str:
        name = name.lstrip("$")
        if name in self._resolving:
            return ""  # break map/var cycles
        # `set` wins over built-ins in nginx's practical ordering for our subset.
        if name in self.assigned:
            return self.assigned[name]
        if name in self.captures:
            return self.captures[name]
        builtin = self._builtin(name)
        if builtin is not None:
            return builtin
        if name in self._map_by_var:
            return self._resolve_map(self._map_by_var[name])
        return ""

    def _builtin(self, name: str) -> Optional[str]:
        req = self.request
        if name == "uri" or name == "document_uri":
            return req.path
        if name == "request_uri":
            return self.request_uri_override if self.request_uri_override is not None else req.uri
        if name == "host":
            return req.host or self.server_name
        if name == "hostname":
            return "localhost"
        if name == "scheme":
            return req.scheme
        if name == "request_method":
            return req.method
        if name == "server_name":
            return self.server_name
        if name == "server_port":
            return str(req.port)
        if name in ("args", "query_string"):
            return req.query
        if name == "is_args":
            return "?" if req.query else ""
        if name == "request":
            return f"{req.method} {req.uri} HTTP/1.1"
        if name.startswith("http_"):
            header = name[len("http_"):].replace("_", "-")
            return req.header(header, "")
        if name.startswith("arg_"):
            key = name[len("arg_"):]
            return _query_arg(req.query, key)
        return None

    def _resolve_map(self, mp: MapBlock) -> str:
        self._resolving.add(mp.variable.lstrip("$"))
        try:
            source = self.expand(mp.source)
            return _map_lookup(mp, source)
        finally:
            self._resolving.discard(mp.variable.lstrip("$"))


def _query_arg(query: str, key: str) -> str:
    for pair in query.split("&"):
        if not pair:
            continue
        k, _, v = pair.partition("=")
        if k == key:
            return v
    return ""


def _map_lookup(mp: MapBlock, source: str) -> str:
    exact: dict[str, str] = {}
    regex_entries: list[tuple[re.Pattern, str]] = []
    for entry in mp.entries:
        pat = entry.pattern.strip('"')
        if pat.startswith("~*") or pat.startswith("~"):
            flags = re.IGNORECASE if pat.startswith("~*") else 0
            body = pat[2:] if pat.startswith("~*") else pat[1:]
            try:
                regex_entries.append((re.compile(body, flags), entry.value.strip('"')))
            except re.error:
                continue
        elif mp.hostnames and pat.startswith("*."):
            # hostnames mode: `*.example.com` matches sub.example.com
            suffix = pat[1:]
            regex_entries.append(
                (re.compile(re.escape(suffix) + "$"), entry.value.strip('"'))
            )
        else:
            exact[pat] = entry.value.strip('"')

    if source in exact:
        return exact[source]
    for pattern, value in regex_entries:
        if pattern.search(source):
            return value
    return (mp.default or "").strip('"')
