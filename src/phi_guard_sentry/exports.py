"""Turn the policy into block lists for DNS servers and firewalls a site already runs.

A hospital will not replace its DNS with this box.  Instead it can load the
same policy into what it has:

======================  ==========================================================
Format                  Used by
======================  ==========================================================
``rpz``                 BIND, Infoblox, PowerDNS Recursor, Knot Resolver (Response Policy Zone)
``windows-dns``         Windows Server DNS (PowerShell query-resolution policies)
``unbound``             Unbound, pfSense / OPNsense DNS Resolver
``dnsmasq``             dnsmasq, many routers
``adblock``             AdGuard Home, Pi-hole v6, Technitium (``||name^`` rules)
``regex``               Pi-hole and others that accept regular expressions
``hosts``               any system that reads a hosts file (no subdomains, see notes)
``domains``             firewall feeds: Palo Alto EDL, Fortinet threat feed, Check Point, Sophos
======================  ==========================================================

Every export is built from the *default* policy (devices in no group).  Group
exceptions cannot be expressed in most of these formats; the header of each
file says so.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from datetime import datetime, timezone

from .catalog import CATALOG_REVIEWED, SIGNAL_DOMAINS
from .policy import PolicyEngine

__all__ = ["FORMATS", "export"]

FORMATS: dict[str, tuple[str, str]] = {
    "rpz": ("phi-guard-ai.rpz", "BIND, Infoblox, PowerDNS (Response Policy Zone)"),
    "windows-dns": ("phi-guard-ai-windows-dns.ps1", "Windows Server DNS (PowerShell)"),
    "unbound": ("phi-guard-ai-unbound.conf", "Unbound, pfSense / OPNsense"),
    "dnsmasq": ("phi-guard-ai-dnsmasq.conf", "dnsmasq and many routers"),
    "adblock": ("phi-guard-ai-adblock.txt", "AdGuard Home, Pi-hole v6, Technitium"),
    "regex": ("phi-guard-ai-regex.txt", "Pi-hole regex lists"),
    "hosts": ("phi-guard-ai.hosts", "hosts file"),
    "domains": ("phi-guard-ai-domains.txt", "Firewall feeds (Palo Alto EDL, Fortinet, Sophos)"),
}


def _header(engine: PolicyEngine, comment: str, title: str, notes: list[str]) -> list[str]:
    org = engine.policy.organisation or "this network"
    lines = [
        f"phi-guard Sentry: {title}",
        f"Policy for {org}. Generated {datetime.now(timezone.utc).isoformat(timespec='seconds')}.",
        f"AI service catalogue reviewed {CATALOG_REVIEWED}. Regenerate after policy changes.",
        "Built from the default policy. Group exceptions (per-network rules) are not included.",
        *notes,
    ]
    return [f"{comment} {line}".rstrip() for line in lines] + [""]


def _split(rules: list[tuple[str, str]]) -> tuple[list[tuple[str, str]], list[tuple[str, str]]]:
    plain = [(r, c) for r, c in rules if "*" not in r]
    patterns = [(r, c) for r, c in rules if "*" in r]
    return plain, patterns


def _pattern_note(patterns: list[tuple[str, str]], comment: str) -> list[str]:
    if not patterns:
        return []
    out = [f"{comment} These rules use a wildcard in the middle of the name, which this format cannot express."]
    out += [f"{comment} Block them on the firewall or use the 'regex' export:  {r}  ({c})" for r, c in patterns]
    return [*out, ""]


def _rpz(engine: PolicyEngine) -> str:
    blocked, exceptions = engine.export_plan()
    plain, patterns = _split(blocked)
    serial = datetime.now(timezone.utc).strftime("%Y%m%d%H")
    lines = _header(
        engine,
        ";",
        "Response Policy Zone",
        [
            'BIND:  zone "phi-guard-ai" { type primary; file "phi-guard-ai.rpz"; };',
            '       options { response-policy { zone "phi-guard-ai"; }; };',
            "'CNAME .' answers NXDOMAIN; 'CNAME rpz-passthru.' lets an allowed name through.",
        ],
    )
    lines += [
        "$TTL 300",
        f"@ IN SOA localhost. hostmaster.localhost. {serial} 3600 600 86400 300",
        "@ IN NS localhost.",
        "",
    ]
    for name in exceptions:
        lines += [f"{name} CNAME rpz-passthru.", f"*.{name} CNAME rpz-passthru."]
    if exceptions:
        lines.append("")
    current = None
    for rule, cat in plain:
        if cat != current:
            lines.append(f"; {cat}")
            current = cat
        lines += [f"{rule} CNAME .", f"*.{rule} CNAME ."]
    lines.append("")
    lines += _pattern_note(patterns, ";")
    return "\n".join(lines)


def _ps_quote(value: str) -> str:
    return "'" + value.replace("'", "''") + "'"


def _windows(engine: PolicyEngine) -> str:
    blocked, exceptions = engine.export_plan()
    plain, patterns = _split(blocked)
    lines = _header(
        engine,
        "#",
        "Windows Server DNS query resolution policies",
        [
            "Run in an elevated PowerShell on each DNS server (Windows Server 2016 or later).",
            "Review and test on a lab server first. Remove with: Get-DnsServerQueryResolutionPolicy |",
            "  Where-Object Name -like 'phiguard-*' | Remove-DnsServerQueryResolutionPolicy -Force",
            "DENY answers with a refusal; the lookup fails on the device.",
        ],
    )
    lines.append("$ErrorActionPreference = 'Stop'")
    if exceptions:
        lines.append("# Allowed names under a blocked name: processed first.")
        for i in range(0, len(exceptions), 40):
            chunk = exceptions[i : i + 40]
            fqdn = ",".join(f"{n},*.{n}" for n in chunk)
            lines.append(
                f"Add-DnsServerQueryResolutionPolicy -Name 'phiguard-allow-{i // 40 + 1}' -Action ALLOW "
                f"-Fqdn {_ps_quote('EQ,' + fqdn)} -ProcessingOrder 1"
            )
    by_cat: dict[str, list[str]] = {}
    for rule, cat in plain:
        by_cat.setdefault(cat, []).append(rule)
    for cat, rules in by_cat.items():
        for i in range(0, len(rules), 40):
            chunk = rules[i : i + 40]
            fqdn = ",".join(f"{n},*.{n}" for n in chunk)
            name = re.sub(r"[^a-z0-9-]", "-", f"phiguard-{cat}-{i // 40 + 1}")
            lines.append(
                f"Add-DnsServerQueryResolutionPolicy -Name '{name}' -Action DENY -Fqdn {_ps_quote('EQ,' + fqdn)}"
            )
    lines.append("")
    lines += _pattern_note(patterns, "#")
    return "\n".join(lines)


def _unbound(engine: PolicyEngine) -> str:
    blocked, exceptions = engine.export_plan()
    plain, patterns = _split(blocked)
    kind = "always_nxdomain" if engine.policy.block_response == "nxdomain" else "always_null"
    lines = _header(
        engine, "#", "Unbound local zones", ["Include from unbound.conf:  include: /etc/unbound/phi-guard-ai.conf"]
    )
    lines.append("server:")
    for name in exceptions:
        lines.append(f'    local-zone: "{name}." always_transparent')
    for rule, _ in plain:
        k = "always_nxdomain" if rule in SIGNAL_DOMAINS else kind
        lines.append(f'    local-zone: "{rule}." {k}')
    lines.append("")
    lines += _pattern_note(patterns, "#")
    return "\n".join(lines)


def _dnsmasq(engine: PolicyEngine) -> str:
    blocked, exceptions = engine.export_plan()
    plain, patterns = _split(blocked)
    nx = engine.policy.block_response == "nxdomain"
    lines = _header(engine, "#", "dnsmasq rules", ["Place in /etc/dnsmasq.d/ and restart dnsmasq."])
    for name in exceptions:
        lines.append(f"server=/{name}/#")
    for rule, _ in plain:
        if nx or rule in SIGNAL_DOMAINS:
            lines.append(f"address=/{rule}/")
        else:
            lines += [f"address=/{rule}/0.0.0.0", f"address=/{rule}/::"]
    lines.append("")
    lines += _pattern_note(patterns, "#")
    return "\n".join(lines)


def _adblock(engine: PolicyEngine) -> str:
    blocked, exceptions = engine.export_plan()
    plain, patterns = _split(blocked)
    lines = _header(engine, "!", "Adblock-style DNS rules", ["Add as a custom filter list or paste into custom rules."])
    lines += [f"@@||{n}^" for n in exceptions]
    lines += [f"||{r}^" for r, _ in plain]
    for r, _ in patterns:
        lines.append("/" + _regex(r) + "/")
    lines.append("")
    return "\n".join(lines)


def _regex(rule: str) -> str:
    # Domain labels only hold [a-z0-9_-], so only the dots need escaping.  Plain POSIX ERE syntax,
    # because Pi-hole and some firewalls do not accept Python-style escapes such as "\-".
    parts = [label.replace("*", "[a-z0-9-]*") for label in rule.split(".")]
    return r"(^|\.)" + r"\.".join(parts) + "$"


def _regex_list(engine: PolicyEngine) -> str:
    blocked, exceptions = engine.export_plan()
    lines = _header(
        engine,
        "#",
        "Regular-expression block list",
        ["Each line matches the name and everything under it."]
        + ([f"Allowed exceptions to add to your allow list: {', '.join(exceptions)}"] if exceptions else []),
    )
    lines += [_regex(r) for r, _ in blocked]
    lines.append("")
    return "\n".join(lines)


def _hosts(engine: PolicyEngine) -> str:
    blocked, _ = engine.export_plan()
    plain, patterns = _split(blocked)
    lines = _header(
        engine,
        "#",
        "hosts file",
        [
            "A hosts file cannot block subdomains. Common ones (www., api., chat.) are listed, but this is the",
            "weakest option: use another format if your system supports it.",
        ],
    )
    for rule, _ in plain:
        names = [rule] + [f"{p}.{rule}" for p in ("www", "api", "chat", "app") if not rule.startswith(p + ".")]
        lines += [f"0.0.0.0 {n}" for n in names]
    lines.append("")
    lines += _pattern_note(patterns, "#")
    return "\n".join(lines)


def _domains(engine: PolicyEngine) -> str:
    # Firewall feeds: plain lines, no comments (some firewalls reject them).  Both the name and
    # its subdomains are listed, because some products only match "*." entries as wildcards.
    blocked, _ = engine.export_plan()
    plain, _ = _split(blocked)
    lines: list[str] = []
    for rule, _ in plain:
        lines += [rule, f"*.{rule}"]
    return "\n".join(lines) + "\n"


_BUILDERS: dict[str, Callable[[PolicyEngine], str]] = {
    "rpz": _rpz,
    "windows-dns": _windows,
    "unbound": _unbound,
    "dnsmasq": _dnsmasq,
    "adblock": _adblock,
    "regex": _regex_list,
    "hosts": _hosts,
    "domains": _domains,
}


def export(engine: PolicyEngine, fmt: str) -> tuple[str, str]:
    """Return ``(filename, content)`` for one export format."""
    if fmt not in _BUILDERS:
        raise ValueError(f"Unknown format {fmt!r}. Choose from: {', '.join(FORMATS)}")
    return FORMATS[fmt][0], _BUILDERS[fmt](engine)
