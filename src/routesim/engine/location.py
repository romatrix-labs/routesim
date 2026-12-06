# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Romatrix Labs
"""Location matching -- the precedence engine.

This is where most "shadowed route" incidents actually live, so the algorithm
is implemented to match nginx exactly:

1. If a ``location = /uri`` equals the path, take it and stop.
2. Find the *longest* matching prefix location (``^~`` and plain prefixes
   compete on length together). Remember it.
3. If that longest prefix used ``^~``, take it and skip regex entirely.
4. Otherwise try regex locations **in source order**; the first to match wins.
5. If no regex matched, fall back to the remembered longest prefix.

Nested locations are searched within the winning prefix location using the same
rules, which is how a nested regex can override a parent prefix.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Optional

from ..config.model import Location, LocationKind


class MatchRule:
    EXACT = "exact (=)"
    PREFIX_PRIORITY = "prefix ^~ (regex suppressed)"
    REGEX = "regex"
    PREFIX = "longest prefix"
    NONE = "no location matched"


@dataclass
class LocationMatch:
    location: Optional[Location]
    rule: str
    # Full chain from outermost to the winner (for nested locations).
    chain: list[Location] = field(default_factory=list)
    regex_captures: Optional[re.Match] = None
    # Prefix locations that also matched but lost on length -- fuel for `audit`.
    also_matched: list[Location] = field(default_factory=list)
    # Set when the path matched a proxy location's name minus its trailing slash
    # (`/api` for `location /api/`): nginx 301-redirects to add the slash.
    auto_redirect: bool = False

    @property
    def matched(self) -> bool:
        return self.location is not None


def match_location(locations: list[Location], path: str) -> LocationMatch:
    result = _match_level(locations, path)
    if result.location is None:
        return result

    # Recurse into nested locations of a winning prefix location.
    winner = result.location
    if winner.kind.is_prefix and winner.children:
        nested = match_location(winner.children, path)
        if nested.location is not None:
            return LocationMatch(
                location=nested.location,
                rule=nested.rule,
                chain=result.chain + nested.chain,
                regex_captures=nested.regex_captures,
                also_matched=result.also_matched,
            )
    return result


def find_named(locations: list[Location], name: str):
    """Look up `location @name`, including inside nested blocks.

    Named locations are reachable only by internal redirect, so this is the
    only way one is ever selected."""
    for loc in locations:
        if loc.kind.is_named and loc.pattern == name:
            return loc
        found = find_named(loc.children, name) if loc.children else None
        if found is not None:
            return found
    return None


def _match_level(locations: list[Location], path: str) -> LocationMatch:
    # Named locations are never candidates for a URI match -- nginx reaches
    # them only through error_page / try_files fallback.
    locations = [loc for loc in locations if not loc.kind.is_named]

    # 1. Exact match short-circuits everything.
    for loc in locations:
        if loc.kind is LocationKind.EXACT and loc.pattern == path:
            return LocationMatch(location=loc, rule=MatchRule.EXACT, chain=[loc])

    # 2. Longest matching prefix (^~ and plain prefixes compete together).
    #    A proxy location `X/` also matches the slashless `X` (auto_redirect),
    #    but only as a *fallback*: its effective length is len(X)-1 and it loses
    #    ties to a direct location that matches the same path (e.g. a real
    #    `location /v1` beats auto_redirecting to `location /v1/`).
    best_prefix: Optional[Location] = None
    best_len = -1
    best_autoredir_rank = 0   # 0 = direct match preferred, 1 = auto_redirect
    best_autoredir = False
    prefix_matches: list[Location] = []
    for loc in locations:
        if loc.kind not in (LocationKind.PREFIX, LocationKind.PREFIX_PRIORITY):
            continue
        if path.startswith(loc.pattern):
            cand_len, rank = len(loc.pattern), 0
            prefix_matches.append(loc)
        elif (loc.pattern.endswith("/") and loc.has_upstream_handler
              and path == loc.pattern[:-1]):
            cand_len, rank = len(loc.pattern) - 1, 1
        else:
            continue
        if cand_len > best_len or (cand_len == best_len and rank < best_autoredir_rank):
            best_len = cand_len
            best_prefix = loc
            best_autoredir_rank = rank
            best_autoredir = rank == 1

    also = [l for l in prefix_matches if l is not best_prefix]

    # 3. A ^~ winner suppresses regex evaluation.
    if best_prefix is not None and best_prefix.kind is LocationKind.PREFIX_PRIORITY:
        return LocationMatch(
            location=best_prefix,
            rule=MatchRule.PREFIX_PRIORITY,
            chain=[best_prefix],
            also_matched=also,
            auto_redirect=best_autoredir,
        )

    # 3b. An auto_redirect winner also short-circuits regex: nginx decides the
    #     trailing-slash 301 during the prefix search, before regex is tested.
    if best_prefix is not None and best_autoredir:
        return LocationMatch(
            location=best_prefix,
            rule=MatchRule.PREFIX,
            chain=[best_prefix],
            also_matched=also,
            auto_redirect=True,
        )

    # 4. Regex locations, in source order; first match wins.
    for loc in locations:
        if loc.kind.is_regex and loc.regex is not None:
            m = loc.regex.search(path)
            if m:
                return LocationMatch(
                    location=loc,
                    rule=MatchRule.REGEX,
                    chain=[loc],
                    regex_captures=m,
                    also_matched=[best_prefix] if best_prefix else [],
                )

    # 5. Fall back to the longest prefix.
    if best_prefix is not None:
        return LocationMatch(
            location=best_prefix,
            rule=MatchRule.PREFIX,
            chain=[best_prefix],
            also_matched=also,
            auto_redirect=best_autoredir,
        )

    return LocationMatch(location=None, rule=MatchRule.NONE)
