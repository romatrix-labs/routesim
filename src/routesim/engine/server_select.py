# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Romatrix Labs
"""Virtual-server selection: which `server {}` block handles this request.

nginx picks a server in two stages:

1. Narrow to servers whose `listen` matches the connection's port. (We model
   port only; address-specific binding is a rare source of routing incidents.)
2. Match the ``Host`` header against ``server_name`` using a fixed priority::

       exact name
       > longest leading-wildcard  (*.example.com)
       > longest trailing-wildcard (www.example.*)
       > first matching regex      (~^...$, in config order)
       > the default server for the port

The default server is the one flagged ``default_server`` on its listen, or --
failing that -- the first server declared on the port.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from enum import IntEnum
from typing import Optional

from ..config.model import Config, Server
from .request import Request


class NamePriority(IntEnum):
    # Higher wins. Mirrors nginx's documented ordering.
    NONE = 0
    DEFAULT = 1
    REGEX = 2
    TRAILING_WILDCARD = 3
    LEADING_WILDCARD = 4
    EXACT = 5


@dataclass
class ServerMatch:
    server: Optional[Server]
    reason: str
    matched_name: Optional[str] = None
    is_default: bool = False
    # Named captures produced by a regex server_name (available as $1.. / $name).
    captures: Optional[re.Match] = None


def select_server(config: Config, request: Request) -> ServerMatch:
    candidates = config.servers_on_port(request.port)
    if not candidates:
        return ServerMatch(server=None, reason=f"no server listens on :{request.port}")

    default = _default_server(candidates, request.port)
    host = request.host

    best_priority = NamePriority.NONE
    best_len = -1
    best: Optional[ServerMatch] = None

    for server in candidates:
        match = _match_names(server, host)
        if match is None:
            continue
        priority, matched_name, length, captures = match
        # Ties within a priority class go to the longer pattern, then to source
        # order (first wins) -- which is why we use strict `>`.
        if priority > best_priority or (priority == best_priority and length > best_len):
            best_priority = priority
            best_len = length
            best = ServerMatch(
                server=server,
                reason=_reason(priority, matched_name),
                matched_name=matched_name,
                captures=captures,
            )

    if best is not None:
        return best

    return ServerMatch(
        server=default,
        reason=f"no server_name matched {host!r}; using default server for :{request.port}",
        is_default=True,
    )


def _default_server(candidates: list[Server], port: int) -> Server:
    for server in candidates:
        if server.is_default_for(port):
            return server
    return candidates[0]


def _match_names(server: Server, host: str):
    """Best (priority, name, length, captures) for one server, or None."""
    best = None
    for name in server.server_names:
        result = _classify(name, host)
        if result is None:
            continue
        priority, length, captures = result
        if best is None or priority > best[0] or (priority == best[0] and length > best[2]):
            best = (priority, name, length, captures)
    return best


def _classify(name: str, host: str):
    """Return (priority, match_length, captures) if `name` matches `host`."""
    if name == "":
        # `server_name ""` matches requests with no Host header.
        return (NamePriority.EXACT, 0, None) if host == "" else None

    if name.startswith("~"):
        pattern = name[1:]
        flags = 0
        if pattern.startswith("*"):  # `~*` case-insensitive form
            flags = re.IGNORECASE
            pattern = pattern[1:]
        try:
            m = re.search(pattern, host)
        except re.error:
            return None
        return (NamePriority.REGEX, len(pattern), m) if m else None

    if name.startswith("*."):
        # `*.example.com` matches sub.example.com but NOT example.com itself.
        suffix = name[1:]  # ".example.com"
        if host.endswith(suffix) and len(host) > len(suffix):
            return (NamePriority.LEADING_WILDCARD, len(name), None)
        return None

    if name.startswith("."):
        # `.example.com` shorthand: matches example.com and *.example.com.
        bare = name[1:]
        if host == bare or host.endswith(name):
            return (NamePriority.LEADING_WILDCARD, len(name), None)
        return None

    if name.endswith(".*"):
        prefix = name[:-1]  # "www.example."
        if host.startswith(prefix):
            return (NamePriority.TRAILING_WILDCARD, len(name), None)
        return None

    if host == name.lower():
        return (NamePriority.EXACT, len(name), None)
    return None


def _reason(priority: NamePriority, name: str) -> str:
    kind = {
        NamePriority.EXACT: "exact server_name",
        NamePriority.LEADING_WILDCARD: "leading-wildcard server_name",
        NamePriority.TRAILING_WILDCARD: "trailing-wildcard server_name",
        NamePriority.REGEX: "regex server_name",
    }.get(priority, "server_name")
    return f"{kind} {name!r}"
