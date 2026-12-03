"""The network policy: what to do with each AI service, for each part of the network.

Decision order for a lookup of ``name`` from device ``ip``:

1. Find the device's **group** (the most specific network range that contains
   it).  Devices in no group use the default policy.
2. If the group's mode is ``off``: not filtered and not logged.
3. The group's own allow/block lists, then the global allow/block lists, then
   the built-in categories.  Inside each layer the most specific rule wins.
   An explicit domain rule always beats a whole category.
4. In ``monitor`` mode a ``block`` becomes ``monitor``: the lookup is answered
   normally and recorded as "would have been blocked".

Only lookups that match an AI rule are ever logged.  Ordinary browsing is
forwarded and forgotten.
"""

from __future__ import annotations

import ipaddress
import json
import os
import tempfile
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from .catalog import CATEGORIES, SIGNAL_DOMAINS, category_by_id
from .domains import DomainError, DomainSet, normalize_rule

__all__ = [
    "ACTIONS",
    "BLOCK_RESPONSES",
    "CLIENT_ID_MODES",
    "MODES",
    "Decision",
    "Group",
    "Policy",
    "PolicyEngine",
    "PolicyError",
    "load_policy",
    "save_policy",
]

ACTIONS = ("allow", "monitor", "block")
MODES = ("enforce", "monitor", "off")
BLOCK_RESPONSES = ("null", "nxdomain", "blockpage")
CLIENT_ID_MODES = ("ip", "pseudonym", "none")

Network = ipaddress.IPv4Network | ipaddress.IPv6Network

DEFAULT_MESSAGE = (
    "Public AI tools are blocked on this network to protect patient information. "
    "If you need an AI tool for your work, use an approved one below or ask your privacy officer."
)


class PolicyError(ValueError):
    def __init__(self, problems: list[str]) -> None:
        super().__init__("; ".join(problems))
        self.problems = problems


@dataclass
class Group:
    name: str
    networks: list[str]
    mode: str | None = None
    categories: dict[str, str] = field(default_factory=dict)
    allow: list[str] = field(default_factory=list)
    block: list[str] = field(default_factory=list)
    note: str = ""


@dataclass
class Policy:
    mode: str = "enforce"
    block_response: str = "null"
    blockpage_ipv4: str | None = None
    blockpage_ipv6: str | None = None
    categories: dict[str, str] = field(default_factory=lambda: {c.id: c.default_action for c in CATEGORIES})
    allow: list[str] = field(default_factory=list)
    block: list[str] = field(default_factory=list)
    groups: list[Group] = field(default_factory=list)
    approved_tools: list[dict[str, str]] = field(default_factory=list)
    message: str = DEFAULT_MESSAGE
    client_ids: str = "pseudonym"
    organisation: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {"version": 1, **asdict(self)}

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Policy:
        """Build and validate a policy.  Raises :class:`PolicyError` listing every problem found."""
        problems: list[str] = []
        if not isinstance(data, dict):
            raise PolicyError(["The policy must be a JSON object."])
        known = {f for f in cls.__dataclass_fields__} | {"version"}
        for key in data:
            if key not in known:
                problems.append(f"Unknown setting {key!r}.")

        def choice(key: str, allowed: tuple[str, ...], default: str) -> str:
            value = data.get(key, default)
            if value not in allowed:
                problems.append(f"{key} must be one of {', '.join(allowed)} (got {value!r}).")
                return default
            return str(value)

        mode = choice("mode", MODES, "enforce")
        block_response = choice("block_response", BLOCK_RESPONSES, "null")
        client_ids = choice("client_ids", CLIENT_ID_MODES, "pseudonym")

        def ip_or_none(key: str, version: int) -> str | None:
            value = data.get(key)
            if value in (None, ""):
                return None
            try:
                addr = ipaddress.ip_address(str(value))
            except ValueError:
                problems.append(f"{key} is not an IP address: {value!r}.")
                return None
            if addr.version != version:
                problems.append(f"{key} must be an IPv{version} address.")
                return None
            return str(addr)

        bp4 = ip_or_none("blockpage_ipv4", 4)
        bp6 = ip_or_none("blockpage_ipv6", 6)
        if block_response == "blockpage" and not bp4 and not bp6:
            problems.append("block_response 'blockpage' needs blockpage_ipv4 or blockpage_ipv6 (the sentry's address).")

        def categories(raw: Any, where: str, fill_defaults: bool) -> dict[str, str]:
            out: dict[str, str] = {c.id: c.default_action for c in CATEGORIES} if fill_defaults else {}
            if raw is None:
                return out
            if not isinstance(raw, dict):
                problems.append(f"{where}categories must be an object.")
                return out
            for cid, action in raw.items():
                if category_by_id(cid) is None:
                    problems.append(f"{where}unknown category {cid!r}.")
                elif action not in ACTIONS:
                    problems.append(f"{where}category {cid!r} action must be one of {', '.join(ACTIONS)}.")
                else:
                    out[cid] = action
            return out

        def domains(raw: Any, where: str) -> list[str]:
            if raw is None:
                return []
            if not isinstance(raw, list):
                problems.append(f"{where} must be a list of domain names.")
                return []
            out: list[str] = []
            for item in raw:
                try:
                    rule = normalize_rule(str(item))
                except DomainError as exc:
                    problems.append(f"{where}: {exc}")
                    continue
                if rule not in out:
                    out.append(rule)
            return out

        def overlap(allow: list[str], block: list[str], where: str) -> None:
            both = sorted(set(allow) & set(block))
            if both:
                problems.append(f"{where}: {', '.join(both)} is in both the allow and block lists.")

        cats = categories(data.get("categories"), "", True)
        allow = domains(data.get("allow"), "allow")
        block = domains(data.get("block"), "block")
        overlap(allow, block, "Global lists")

        groups: list[Group] = []
        names: set[str] = set()
        raw_groups = data.get("groups") or []
        if not isinstance(raw_groups, list):
            problems.append("groups must be a list.")
            raw_groups = []
        for i, raw in enumerate(raw_groups, 1):
            if not isinstance(raw, dict):
                problems.append(f"Group {i} must be an object.")
                continue
            name = str(raw.get("name", "")).strip()
            label = f"Group {name or i}"
            if not name:
                problems.append(f"Group {i} needs a name.")
            elif name.lower() in names:
                problems.append(f"Two groups are called {name!r}.")
            names.add(name.lower())
            nets: list[str] = []
            for net in raw.get("networks") or []:
                try:
                    nets.append(str(ipaddress.ip_network(str(net).strip(), strict=False)))
                except ValueError:
                    problems.append(f"{label}: {net!r} is not a network range (example: 10.0.20.0/24).")
            if not nets:
                problems.append(f"{label} needs at least one network range.")
            gmode = raw.get("mode")
            if gmode in ("", "inherit"):
                gmode = None
            if gmode is not None and gmode not in MODES:
                problems.append(f"{label}: mode must be one of {', '.join(MODES)} or inherit.")
                gmode = None
            gallow = domains(raw.get("allow"), f"{label} allow")
            gblock = domains(raw.get("block"), f"{label} block")
            overlap(gallow, gblock, label)
            unknown = set(raw) - {"name", "networks", "mode", "categories", "allow", "block", "note"}
            if unknown:
                problems.append(f"{label}: unknown setting {sorted(unknown)[0]!r}.")
            groups.append(
                Group(
                    name=name,
                    networks=nets,
                    mode=gmode,
                    categories=categories(raw.get("categories"), f"{label}: ", False),
                    allow=gallow,
                    block=gblock,
                    note=str(raw.get("note", ""))[:500],
                )
            )

        tools: list[dict[str, str]] = []
        for tool in data.get("approved_tools") or []:
            if not isinstance(tool, dict) or not str(tool.get("name", "")).strip():
                problems.append("Each approved tool needs a name.")
                continue
            url = str(tool.get("url", "")).strip()
            if url and not url.lower().startswith(("http://", "https://")):
                problems.append(f"Approved tool {tool['name']!r}: the link must start with http:// or https://.")
                continue
            tools.append(
                {"name": str(tool["name"]).strip()[:100], "url": url[:500], "note": str(tool.get("note", ""))[:500]}
            )

        message = str(data.get("message", DEFAULT_MESSAGE))[:1000]
        organisation = str(data.get("organisation", ""))[:200]
        if problems:
            raise PolicyError(problems)
        return cls(
            mode=mode,
            block_response=block_response,
            blockpage_ipv4=bp4,
            blockpage_ipv6=bp6,
            categories=cats,
            allow=allow,
            block=block,
            groups=groups,
            approved_tools=tools,
            message=message,
            client_ids=client_ids,
            organisation=organisation,
        )


@dataclass(frozen=True)
class Decision:
    """What the sentry does with one lookup.  ``action`` is ``none`` for names that are not AI-related."""

    action: str
    category: str | None = None
    rule: str | None = None
    layer: str | None = None
    group: str | None = None
    mode: str = "enforce"
    signal: bool = False

    @property
    def matched(self) -> bool:
        return self.action != "none"

    @property
    def blocks(self) -> bool:
        return self.action == "block"

    def explain(self, name: str) -> str:
        where = f"the {self.group!r} group" if self.group else "the default policy"
        if self.mode == "off":
            return f"Filtering is turned off for {where}, so {name} is not checked."
        if not self.matched:
            return f"{name} is not on any AI list, so it is allowed and not logged."
        cat = category_by_id(self.category or "")
        if self.layer == "category" and cat:
            source = f"it is in the category {cat.name!r} (rule {self.rule})"
        elif self.layer == "group":
            source = f"{where} has a {'block' if self.action != 'allow' else 'allow'} rule for {self.rule}"
        else:
            source = f"the global {'block' if self.action != 'allow' else 'allow'} list has {self.rule}"
        verb = {
            "block": "blocked",
            "allow": "allowed (and the lookup is logged)",
            "monitor": "allowed but logged as 'would be blocked'" if self.mode == "monitor" else "allowed and logged",
        }[self.action]
        return f"{name} is {verb} for {where}: {source}."


@dataclass
class _CompiledGroup:
    group: Group
    networks: list[Network]
    rules: DomainSet[str]


class PolicyEngine:
    """A compiled, read-only view of a :class:`Policy` that answers lookups quickly."""

    def __init__(self, policy: Policy, extra_categories: dict[str, list[str]] | None = None) -> None:
        self.policy = policy
        self.catalog: DomainSet[str] = DomainSet()
        for cat in CATEGORIES:
            for rule in cat.domains:
                self.catalog.add(rule, cat.id)
        for cid, extra in (extra_categories or {}).items():
            for rule in extra:
                self.catalog.add(rule, cid)
        self.global_rules: DomainSet[str] = DomainSet(
            [*((d, "allow") for d in policy.allow), *((d, "block") for d in policy.block)]
        )
        self.groups: list[_CompiledGroup] = []
        for g in policy.groups:
            nets = [ipaddress.ip_network(n, strict=False) for n in g.networks]
            rules: DomainSet[str] = DomainSet([*((d, "allow") for d in g.allow), *((d, "block") for d in g.block)])
            self.groups.append(_CompiledGroup(g, nets, rules))

    def group_for(self, ip: str | None) -> Group | None:
        compiled = self._group_for(ip)
        return compiled.group if compiled else None

    def _group_for(self, ip: str | None) -> _CompiledGroup | None:
        if not ip:
            return None
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return None
        if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
            addr = addr.ipv4_mapped
        best: tuple[int, _CompiledGroup] | None = None
        for cg in self.groups:
            for net in cg.networks:
                if addr.version == net.version and addr in net and (best is None or net.prefixlen > best[0]):
                    best = (net.prefixlen, cg)
        return best[1] if best else None

    def decide(self, name: str, client_ip: str | None = None) -> Decision:
        cg = self._group_for(client_ip)
        group_name = cg.group.name if cg else None
        mode = (cg.group.mode if cg and cg.group.mode else None) or self.policy.mode
        if mode == "off":
            return Decision("none", group=group_name, mode="off")

        action: str | None = None
        category: str | None = None
        rule: str | None = None
        layer: str | None = None
        cat_match = self.catalog.match(name)
        if cat_match:
            category = cat_match.value
        if cg:
            m = cg.rules.match(name)
            if m:
                action, rule, layer = m.value, m.rule, "group"
        if action is None:
            m = self.global_rules.match(name)
            if m:
                action, rule, layer = m.value, m.rule, "global"
        if action is None and cat_match:
            cid = cat_match.value
            action = (cg.group.categories.get(cid) if cg else None) or self.policy.categories.get(cid, "allow")
            rule, layer = cat_match.rule, "category"
        if action is None:
            return Decision("none", group=group_name, mode=mode)
        if layer != "category" and category is None:
            category = "custom"
        if action == "block" and mode == "monitor":
            action = "monitor"
        signal = action == "block" and rule in SIGNAL_DOMAINS
        return Decision(action, category, rule, layer, group_name, mode, signal)

    def export_plan(self) -> tuple[list[tuple[str, str]], list[str]]:
        """What the default policy blocks, for the exports.

        Returns ``(blocked, exceptions)``.  ``blocked`` is ``(rule, category)``
        pairs.  ``exceptions`` are names that are *allowed* although a parent
        name is blocked (for example ``api.openai.com`` allowed while
        ``openai.com`` is blocked); exports that support it pass them through.
        """
        candidates = {rule for rule, _ in self.catalog.rules()} | {rule for rule, _ in self.global_rules.rules()}
        blocked: dict[str, str] = {}
        passes: list[str] = []
        for rule in candidates:
            d = self.decide(rule)
            if d.action == "block":
                blocked[rule] = d.category or "custom"
            else:
                passes.append(rule)
        exceptions = sorted(r for r in passes if any(r.endswith("." + b) for b in blocked))
        return sorted(blocked.items(), key=lambda kv: (kv[1], kv[0])), exceptions


def load_policy(path: str | os.PathLike[str]) -> Policy:
    p = Path(path)
    if not p.exists():
        return Policy()
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except ValueError as exc:
        raise PolicyError([f"{p.name} is not valid JSON: {exc}"]) from exc
    return Policy.from_dict(data)


def save_policy(policy: Policy, path: str | os.PathLike[str]) -> None:
    """Write atomically, so a crash or power cut never leaves a half-written policy."""
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".policy-", dir=p.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(policy.to_dict(), fh, indent=2)
            fh.write("\n")
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, p)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise
