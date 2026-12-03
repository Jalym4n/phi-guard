"""Domain-name normalisation and fast suffix / pattern matching.

A rule such as ``chatgpt.com`` matches the name itself and every name under
it (``ab.chatgpt.com``).  A leading ``*.`` is accepted and means the same
thing.  A rule may also contain ``*`` inside a label (``bedrock-runtime.*.amazonaws.com``
or ``*-aiplatform.googleapis.com``); those are "patterns" and are matched label
by label against the end of the name.

When several rules match, the most specific one wins: more labels first, then
more literal (non-``*``) characters.
"""

from __future__ import annotations

import fnmatch
import re
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Generic, TypeVar

__all__ = ["DomainError", "DomainSet", "Match", "is_valid_rule", "normalize_name", "normalize_rule"]

T = TypeVar("T")

_LABEL_RE = re.compile(r"^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$")
_PATTERN_LABEL_RE = re.compile(r"^[a-z0-9_*-]{1,63}$")


class DomainError(ValueError):
    """A rule that is not a usable domain name."""


def normalize_name(name: str) -> str:
    """Lower-case, strip the trailing dot, and convert Unicode names to their ASCII (IDNA) form."""
    name = name.strip().rstrip(".").lower()
    if not name.isascii():
        try:
            name = name.encode("idna").decode("ascii")
        except UnicodeError:
            return name
    return name


def normalize_rule(rule: str) -> str:
    """Normalise a rule typed by an admin.  Raises :class:`DomainError` if it is unusable."""
    raw = rule
    rule = rule.strip()
    for prefix in ("https://", "http://"):
        if rule.lower().startswith(prefix):
            rule = rule[len(prefix) :]
    rule = rule.split("/", 1)[0].split("?", 1)[0]
    if rule.startswith("*."):
        rule = rule[2:]
    rule = normalize_name(rule)
    if not is_valid_rule(rule):
        raise DomainError(f"{raw.strip()!r} is not a domain name (example: chatgpt.com)")
    return rule


def is_valid_rule(rule: str) -> bool:
    if not rule or len(rule) > 253 or (rule.startswith("*") and rule.count(".") == 0):
        return False
    labels = rule.split(".")
    if len(labels) < 2:
        return False
    if "*" in rule:
        # The last two labels must be literal so a pattern can never match "everything under .com".
        if any("*" in label for label in labels[-2:]):
            return False
        return all(_PATTERN_LABEL_RE.match(label) for label in labels)
    return all(_LABEL_RE.match(label) for label in labels)


@dataclass(frozen=True)
class Match(Generic[T]):
    rule: str
    value: T
    specificity: tuple[int, int]


class DomainSet(Generic[T]):
    """A set of rules, each carrying a value (for example a category id or an action)."""

    def __init__(self, items: Iterable[tuple[str, T]] = ()) -> None:
        self._suffixes: dict[str, T] = {}
        self._patterns: list[tuple[tuple[str, ...], str, T]] = []
        for rule, value in items:
            self.add(rule, value)

    def add(self, rule: str, value: T) -> None:
        rule = normalize_rule(rule)
        if "*" in rule:
            self._patterns.append((tuple(rule.split(".")), rule, value))
        else:
            self._suffixes[rule] = value

    def __len__(self) -> int:
        return len(self._suffixes) + len(self._patterns)

    def __contains__(self, rule: object) -> bool:
        return isinstance(rule, str) and (rule in self._suffixes or any(p[1] == rule for p in self._patterns))

    def rules(self) -> list[tuple[str, T]]:
        return [*self._suffixes.items(), *((p[1], p[2]) for p in self._patterns)]

    def match(self, name: str) -> Match[T] | None:
        """Return the most specific rule that matches ``name`` (already normalised), or ``None``."""
        labels = name.split(".")
        best: Match[T] | None = None
        for i in range(len(labels)):
            suffix = ".".join(labels[i:])
            if suffix in self._suffixes:
                best = Match(suffix, self._suffixes[suffix], (len(labels) - i, len(suffix)))
                break
        for pattern, rule, value in self._patterns:
            n = len(pattern)
            if n > len(labels):
                continue
            tail = labels[-n:]
            if all(fnmatch.fnmatchcase(lab, pat) for lab, pat in zip(tail, pattern, strict=False)):
                spec = (n, len(rule.replace("*", "")))
                if best is None or spec > best.specificity:
                    best = Match(rule, value, spec)
        return best
