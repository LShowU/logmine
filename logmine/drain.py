"""Drain: online log template mining (He et al., 2017) in pure Python.

Lines are split on whitespace, variable tokens are masked (numbers, UUIDs, IPs,
hex literals -> ``<*>``) and then matched against a fixed-depth prefix tree
whose leaves hold clusters. A line joins the most similar cluster in its leaf
if their token-position similarity is at least ``sim_threshold``; otherwise it
starts a new cluster. Merging replaces differing positions with ``<*>``.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

WILDCARD = "<*>"

_UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_IP_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?$")
_HEX_RE = re.compile(r"^0[xX][0-9a-fA-F]+$")
_DIGITS_RE = re.compile(r"\d+")


def tokenize(line: str) -> list[str]:
    return line.split()


def mask_token(token: str) -> str:
    """Replace variable parts of one token with ``<*>``.

    UUIDs, IP addresses and hex literals become ``<*>`` as a whole; digit runs
    inside other tokens are replaced individually (``id=123`` -> ``id=<*>``).
    """
    if _UUID_RE.match(token) or _IP_RE.match(token) or _HEX_RE.match(token):
        return WILDCARD
    if _DIGITS_RE.search(token):
        return _DIGITS_RE.sub(WILDCARD, token)
    return token


def mask_line(line: str) -> list[str]:
    return [mask_token(token) for token in tokenize(line)]


@dataclass
class LogCluster:
    cluster_id: int
    template: list[str]
    count: int = 0
    first_line_no: int = 0
    sample: str = ""
    severities: dict[str, int] = field(default_factory=dict)

    @property
    def template_str(self) -> str:
        return " ".join(self.template)

    def add(self, tokens: list[str], severity: str | None, sample: str, line_no: int) -> None:
        self.template = [kept if kept == token else WILDCARD for kept, token in zip(self.template, tokens)]
        self.count += 1
        if severity:
            self.severities[severity] = self.severities.get(severity, 0) + 1

    @property
    def top_severity(self) -> str | None:
        if not self.severities:
            return None
        return max(self.severities.items(), key=lambda item: (item[1], item[0]))[0]


class _Node:
    __slots__ = ("children", "clusters")

    def __init__(self) -> None:
        self.children: dict[str, _Node] = {}
        self.clusters: list[LogCluster] = []


class DrainMiner:
    """Incremental template miner.

    ``depth`` leading tokens route a line through the prefix tree,
    ``sim_threshold`` is the minimum position-wise similarity to join an
    existing cluster, and ``max_children`` bounds branching per node (when a
    node is full, new tokens are routed to its ``<*>`` child if one exists).
    """

    def __init__(self, depth: int = 4, sim_threshold: float = 0.5, max_children: int = 100) -> None:
        if depth < 1:
            raise ValueError("depth must be >= 1")
        if not 0.0 < sim_threshold <= 1.0:
            raise ValueError("sim_threshold must be in (0, 1]")
        if max_children < 1:
            raise ValueError("max_children must be >= 1")
        self.depth = depth
        self.sim_threshold = sim_threshold
        self.max_children = max_children
        self._roots: dict[int, _Node] = {}
        self.clusters: list[LogCluster] = []

    def add(self, line: str, *, severity: str | None = None, line_no: int = 0) -> LogCluster:
        tokens = mask_line(line)
        if not tokens:
            raise ValueError("cannot add an empty line")
        length = len(tokens)
        node = self._roots.setdefault(length, _Node())
        for index in range(min(self.depth - 1, length)):
            token = tokens[index]
            if token in node.children:
                node = node.children[token]
                continue
            if len(node.children) >= self.max_children and WILDCARD in node.children:
                node = node.children[WILDCARD]
                continue
            child = _Node()
            node.children[token] = child
            node = child

        best: LogCluster | None = None
        best_similarity = -1.0
        for cluster in node.clusters:
            similarity = self.similarity(cluster.template, tokens)
            if similarity > best_similarity:
                best, best_similarity = cluster, similarity

        if best is not None and best_similarity >= self.sim_threshold:
            best.add(tokens, severity, line, line_no)
            return best

        cluster = LogCluster(
            cluster_id=len(self.clusters) + 1,
            template=list(tokens),
            count=1,
            first_line_no=line_no,
            sample=line,
        )
        if severity:
            cluster.severities[severity] = 1
        node.clusters.append(cluster)
        self.clusters.append(cluster)
        return cluster

    @staticmethod
    def similarity(template: list[str], tokens: list[str]) -> float:
        """Fraction of positions where the template matches or is a wildcard."""
        if not template:
            return 0.0
        matches = sum(1 for left, right in zip(template, tokens) if left == right or left == WILDCARD)
        return matches / len(template)

    def clusters_sorted(self) -> list[LogCluster]:
        return sorted(self.clusters, key=lambda cluster: (-cluster.count, cluster.cluster_id))

    def top_templates(self, n: int | None = None) -> list[LogCluster]:
        ordered = self.clusters_sorted()
        return ordered[:n] if n is not None else ordered
