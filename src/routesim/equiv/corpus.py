# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Romatrix Labs
"""Request corpus for a two-config comparison, and the coverage it achieved.

Coverage is the credibility of the whole report. A comparison that fires ten
requests and reports "no divergences" has said almost nothing, so this module
never lets the answer be a bare verdict: it reports how much of the routing
surface the corpus actually touched, and that number goes in the output next to
the verdict.

The corpus is built from the **union** of both configurations. That is the part
a textual diff cannot do -- a location that exists only in the new config still
gets probed against the old one, which is how a *newly reachable* route (D8) is
detected at all. Three of the four strategies in the specification are
implemented here:

  1. structural enumeration -- every prefix, regex boundary and near-miss the
     configs themselves express
  2. boundary fuzzing -- the URI shapes that bite in production: trailing
     slashes, dot segments, doubled slashes, percent-encodings, mixed case
  4. adversarial targeting -- requests aimed at the five URI regimes, where
     `proxy_pass` prefix substitution is decided

Strategy 3 (traffic replay) needs customer data and is not part of the local
CLI.

A match edge is one (server, location) pair either config can select. Coverage
is the fraction of those edges some probe actually reached on some side.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from ..audit.sampler import synthesize
from ..audit.shadow import _ideal_paths, _leak_path
from ..config.model import Config, LocationKind, Location, Server
from .behaviour import _server_key, location_id

# Paths every config should agree about regardless of what it declares.
_GENERIC = ("/", "/index.html", "/health", "/favicon.ico", "/a/b/c")

# Shapes that separate nginx's normalization from a naive string match. Each is
# a real production failure that a config diff reads as "unchanged".
_BOUNDARY_SUFFIXES = (
    "",             # the prefix itself, slashless -- auto_redirect territory
    "/",
    "//probe",      # merged slashes
    "/./probe",     # single-dot segment
    "/../probe",    # traversal out of the prefix
    "/probe%2Ephp",  # percent-decoded extension
    "/probe?q=1",   # query string preserved through rewrites
    "x",            # the segment-vs-string-prefix footgun: /app vs /appx
    "/PROBE",       # case sensitivity
)


@dataclass(frozen=True)
class Probe:
    method: str
    path: str
    host: str
    port: int
    #: Derived from whether anything listens on this port with `ssl`. It does
    #: not change routing, but it does appear in every redirect target the
    #: report prints, and `http://` against a TLS-only site makes a report
    #: attached to a change record look wrong.
    scheme: str = "http"

    def to_spec(self) -> str:
        flag = " --https" if self.scheme == "https" else ""
        return f'{self.method} {self.path} -H "Host: {self.host}"{flag}'

    def as_dict(self) -> dict:
        return {"method": self.method, "path": self.path,
                "host": self.host, "port": self.port}


@dataclass
class Coverage:
    """Which match edges exist, and which the corpus actually reached.

    An edge is (server_key, location_id) -- keyed by what nginx selects on, so
    that adding `^~` to a prefix does not read as one edge disappearing and
    another arriving. `labels` maps each edge back to the text a human wrote,
    because "prefix:/static/" is an identity and not a thing to print.
    """

    edges: set
    reached: set
    labels: dict = field(default_factory=dict)

    def label(self, edge: tuple) -> str:
        return self.labels.get(edge) or edge[1] or "(server root)"

    @property
    def total(self) -> int:
        return len(self.edges)

    @property
    def hit(self) -> int:
        return len(self.edges & self.reached)

    @property
    def fraction(self) -> float:
        # No edges is no measurement, not full coverage. Reporting 100% for a
        # config with no routing surface would be the most reassuring possible
        # way to say nothing was checked.
        return (self.hit / self.total) if self.total else 0.0

    @property
    def measured(self) -> bool:
        return self.total > 0

    @property
    def percent(self) -> float:
        return round(self.fraction * 100, 1)

    @property
    def unreached(self) -> list:
        return sorted(self.edges - self.reached)


def build_corpus(configs, limit: int = 4000) -> list:
    """Probes covering the union of every config in `configs`.

    Ordering is deterministic and de-duplicated: the same pair of configs always
    produces the same corpus, so a report is reproducible and a CI gate does not
    flap.
    """
    seen: set = set()
    out: list = []

    def add(path: str, host: str, port: int) -> bool:
        if not path.startswith("/"):
            path = "/" + path
        probe = Probe("GET", path, host, port, scheme=schemes.get(port, "http"))
        if probe in seen:
            return True
        seen.add(probe)
        out.append(probe)
        return len(out) < limit

    # Hosts and ports are pooled across both configs: a virtual server that
    # exists only on one side must still be addressable on the other, or its
    # arrival looks like nothing happened.
    hosts = sorted({h for c in configs for s in c.servers for h in _hosts_for(s)})
    ports = sorted({p for c in configs for s in c.servers for p in _ports_for(s)}) or [80]
    schemes = _schemes(configs)
    paths = _union_paths(configs)

    for port in ports:
        for host in hosts or ["localhost"]:
            for path in paths:
                if not add(path, host, port):
                    return out
            for path in _GENERIC:
                if not add(path, host, port):
                    return out
        # a Host nothing declares, to exercise the default-server fallback
        if not add("/", "no-match.invalid", port):
            return out
    return out


def _union_paths(configs) -> list:
    """Structural enumeration + boundary fuzzing + adversarial targeting, over
    every location in every config."""
    paths: list = []
    for config in configs:
        for server in config.servers:
            for loc in server.locations:
                paths.extend(_ideal_paths(loc))
                paths.extend(_boundary_paths(loc))
                paths.extend(_regime_paths(loc))
                # a prefix location that leaks into a regex one elsewhere
                if loc.kind is LocationKind.PREFIX:
                    for other in server.locations:
                        if other.kind.is_regex and other.regex is not None:
                            leak = _leak_path(loc.pattern, other)
                            if leak:
                                paths.append(leak)
    seen: set = set()
    unique = []
    for p in paths:
        if p and p.startswith("/") and p not in seen:
            seen.add(p)
            unique.append(p)
    return unique


def _boundary_paths(loc: Location) -> list:
    if not loc.kind.is_prefix or not loc.pattern.startswith("/"):
        return []
    base = loc.pattern.rstrip("/") or ""
    return [base + suffix for suffix in _BOUNDARY_SUFFIXES if base + suffix]


def _regime_paths(loc: Location) -> list:
    """Probes aimed at the five URI regimes.

    Which regime a location is in depends on whether `proxy_pass` carries a URI,
    whether a rewrite fires, and whether the target holds a variable -- and the
    regimes differ precisely in how much of the matched prefix survives. The
    probes that separate them are: the bare prefix, one segment past it, and a
    deep path whose remainder is long enough that a substitution error shows.
    """
    if not loc.has_upstream_handler or not loc.kind.is_prefix:
        return []
    base = loc.pattern.rstrip("/")
    if not base:
        return []
    return [base + "/", base + "/one", base + "/one/two/three",
            base + "/one?k=v"]


def _hosts_for(server: Server) -> list:
    hosts = []
    for name in server.server_names:
        if name in ("", "_"):
            hosts.append("example.test")
        elif name.startswith("~"):
            hosts.append(synthesize(name[1:].lstrip("*")) or "regex.example.test")
        elif name.startswith("*."):
            hosts.append("sub" + name[1:])
        elif name.startswith("."):
            hosts.append("www" + name)
        elif name.endswith(".*"):
            hosts.append(name[:-1] + "com")
        else:
            hosts.append(name)
    return [h for h in hosts if h] or ["localhost"]


def _ports_for(server: Server) -> list:
    return [l.port for l in server.listens] or [80]


def _schemes(configs) -> dict:
    """port -> "https" when anything on either side terminates TLS there.

    Pooled across both configs on purpose: deriving it per side would make the
    scheme itself differ, and every redirect target would then diverge for a
    reason that has nothing to do with the change under review.
    """
    return {l.port: "https"
            for c in configs for s in c.servers for l in s.listens if l.ssl}


def match_edges(config: Config) -> set:
    """Every (server, location) pair this config can select.

    Named locations are excluded: they are reachable only by internal redirect,
    never by a request URI, so counting them as unreached edges would depress
    coverage for a config that is entirely exercised.
    """
    return set(edge_labels(config))


def edge_labels(config: Config) -> dict:
    """Match edges mapped to the label a human would recognise them by."""
    labels = {}
    for server in config.servers:
        key = _server_key(server, config)
        labels[(key, "")] = "(server root)"   # no location matched
        for loc in server.locations:
            if loc.kind.is_named:
                continue
            # First declaration wins the display name; if one config says
            # `/static/` and the other `^~ /static/`, either is recognisable
            # and the identity they share is the point.
            labels.setdefault((key, location_id(loc)), loc.label)
    return labels
