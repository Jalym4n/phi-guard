"""Firewall rules that make the sentry hard to go around.

DNS filtering only works if devices actually use the sentry.  These rules
(generated, never applied automatically) do three things:

1. Only the sentry may send DNS (port 53) and DNS-over-TLS / DNS-over-QUIC
   (port 853) to the internet.  Everyone else must ask the sentry.
2. Devices may not reach the best-known public DNS-over-HTTPS servers on
   port 443 (TCP and UDP/QUIC), so a browser setting cannot tunnel around it.
3. The DHCP server hands out the sentry as the only DNS server.

Review every rule before applying it.  Firewalls differ, and a wrong rule can
take a site offline.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Callable
from dataclasses import dataclass

__all__ = ["DOH_IPV4", "DOH_IPV6", "FIREWALL_FORMATS", "FirewallInput", "firewall_rules"]

# Well-known public resolvers that also answer DNS-over-HTTPS on port 443.
DOH_IPV4 = (
    "8.8.8.8 8.8.4.4 1.1.1.1 1.0.0.1 1.1.1.2 1.0.0.2 1.1.1.3 1.0.0.3 9.9.9.9 149.112.112.112 9.9.9.10 "
    "149.112.112.10 9.9.9.11 149.112.112.11 208.67.222.222 208.67.220.220 94.140.14.14 94.140.15.15 "
    "76.76.2.0 76.76.10.0 185.228.168.9 185.228.169.9 194.242.2.2"
).split()
DOH_IPV6 = (
    "2001:4860:4860::8888 2001:4860:4860::8844 2606:4700:4700::1111 2606:4700:4700::1001 2620:fe::fe 2620:fe::9 "
    "2620:119:35::35 2620:119:53::53 2a10:50c0::ad1:ff 2a10:50c0::ad2:ff"
).split()

FIREWALL_FORMATS = {
    "nftables": "Linux nftables (most Linux routers and firewalls)",
    "iptables": "Linux iptables / ip6tables (older Linux routers)",
    "routeros": "MikroTik RouterOS",
    "opnsense": "OPNsense or pfSense (step-by-step in the web interface)",
    "unifi": "Ubiquiti UniFi (step-by-step in the Network app)",
}


@dataclass
class FirewallInput:
    sentry_ipv4: str
    lan: list[str]
    sentry_ipv6: str | None = None
    block_doh_ips: bool = True

    def __post_init__(self) -> None:
        if ipaddress.ip_address(self.sentry_ipv4).version != 4:
            raise ValueError("The sentry's IPv4 address is needed (example: 10.0.0.2).")
        if self.sentry_ipv6 and ipaddress.ip_address(self.sentry_ipv6).version != 6:
            raise ValueError("sentry_ipv6 must be an IPv6 address.")
        if not self.lan:
            raise ValueError("List at least one local network (example: 10.0.0.0/24).")
        self.lan = [str(ipaddress.ip_network(n.strip(), strict=False)) for n in self.lan]

    @property
    def lan4(self) -> list[str]:
        return [n for n in self.lan if ipaddress.ip_network(n).version == 4]

    @property
    def lan6(self) -> list[str]:
        return [n for n in self.lan if ipaddress.ip_network(n).version == 6]


def _common_notes(inp: FirewallInput, c: str) -> list[str]:
    dns = inp.sentry_ipv4 + (f" and {inp.sentry_ipv6}" if inp.sentry_ipv6 else "")
    return [
        f"{c} phi-guard Sentry firewall rules. REVIEW BEFORE APPLYING: a wrong rule can take the site offline.",
        f"{c} 1. DHCP: hand out {dns} as the ONLY DNS server. Never add a public DNS server as a 'backup';",
        f"{c}    devices use backups at random and would skip the policy. For redundancy run a second sentry.",
        f"{c} 2. If the router runs its own DNS service, set the sentry as its only upstream, or block port 53",
        f"{c}    to the router from the local networks.",
        f"{c} 3. Put these rules ABOVE any rule that allows all outbound traffic.",
        f"{c} 4. Test from a phone on Wi-Fi: a blocked AI site should fail, and http://{inp.sentry_ipv4}:8080 should",
        f"{c}    show the sentry's information page.",
        "",
    ]


def _nft(inp: FirewallInput) -> str:
    s4 = inp.sentry_ipv4
    lines = _common_notes(inp, "#")
    lines += ["table inet phi_guard_sentry {"]
    if inp.block_doh_ips:
        lines += [
            "  set doh_v4 { type ipv4_addr; elements = { " + ", ".join(DOH_IPV4) + " } }",
            "  set doh_v6 { type ipv6_addr; elements = { " + ", ".join(DOH_IPV6) + " } }",
        ]
    lines += [
        "  chain forward {",
        "    type filter hook forward priority filter - 10; policy accept;",
        f'    ip saddr {s4} meta l4proto {{ tcp, udp }} th dport {{ 53, 853 }} accept comment "sentry upstream"',
        f'    ip daddr {s4} meta l4proto {{ tcp, udp }} th dport 53 accept comment "devices to sentry"',
    ]
    if inp.sentry_ipv6:
        s6 = inp.sentry_ipv6
        lines += [
            f"    ip6 saddr {s6} meta l4proto {{ tcp, udp }} th dport {{ 53, 853 }} accept",
            f"    ip6 daddr {s6} meta l4proto {{ tcp, udp }} th dport 53 accept",
        ]
    for fam, nets, sets in (("ip", inp.lan4, "doh_v4"), ("ip6", inp.lan6, "doh_v6")):
        if not nets:
            continue
        src = "{ " + ", ".join(nets) + " }"
        lines += [
            f'    {fam} saddr {src} tcp dport {{ 53, 853 }} reject with tcp reset comment "DNS must use the sentry"',
            f'    {fam} saddr {src} udp dport {{ 53, 853 }} reject comment "DNS must use the sentry"',
        ]
        if inp.block_doh_ips:
            lines += [
                f'    {fam} saddr {src} {fam} daddr @{sets} tcp dport 443 reject with tcp reset comment "public DoH"',
                f'    {fam} saddr {src} {fam} daddr @{sets} udp dport 443 reject comment "public DoH over QUIC"',
            ]
    lines += ["  }", "}", ""]
    return "\n".join(lines)


def _ipt(inp: FirewallInput) -> str:
    lines = _common_notes(inp, "#")
    lines.append("# Insert in reverse order with -I so the rules end up at the top of FORWARD in this order.")
    rules4: list[str] = []
    rules6: list[str] = []
    s4 = inp.sentry_ipv4
    for proto in ("tcp", "udp"):
        rules4.append(f"-s {s4} -p {proto} -m multiport --dports 53,853 -j ACCEPT")
        rules4.append(f"-d {s4} -p {proto} --dport 53 -j ACCEPT")
    if inp.sentry_ipv6:
        for proto in ("tcp", "udp"):
            rules6.append(f"-s {inp.sentry_ipv6} -p {proto} -m multiport --dports 53,853 -j ACCEPT")
            rules6.append(f"-d {inp.sentry_ipv6} -p {proto} --dport 53 -j ACCEPT")
    for nets, rules, doh in ((inp.lan4, rules4, DOH_IPV4), (inp.lan6, rules6, DOH_IPV6)):
        if not nets:
            continue
        src = ",".join(nets)
        rules.append(f"-s {src} -p tcp -m multiport --dports 53,853 -j REJECT --reject-with tcp-reset")
        rules.append(f"-s {src} -p udp -m multiport --dports 53,853 -j REJECT")
        if inp.block_doh_ips:
            dst = ",".join(doh)
            rules.append(f"-s {src} -d {dst} -p tcp --dport 443 -j REJECT --reject-with tcp-reset")
            rules.append(f"-s {src} -d {dst} -p udp --dport 443 -j REJECT")
    for cmd, rules in (("iptables", rules4), ("ip6tables", rules6)):
        for rule in reversed(rules):
            lines.append(f"{cmd} -I FORWARD {rule}")
    lines.append("")
    return "\n".join(lines)


def _routeros(inp: FirewallInput) -> str:
    lines = _common_notes(inp, "#")
    lines.append("/ip firewall address-list")
    for net in inp.lan4:
        lines.append(f'add list=phiguard-lan address={net} comment="phi-guard Sentry"')
    if inp.block_doh_ips:
        for ip in DOH_IPV4:
            lines.append(f'add list=phiguard-doh address={ip} comment="public DoH"')
    s4 = inp.sentry_ipv4
    lines += [
        "/ip firewall filter",
        f"add chain=forward src-address={s4} protocol=udp dst-port=53,853 action=accept "
        'comment="sentry upstream" place-before=0',
        f"add chain=forward src-address={s4} protocol=tcp dst-port=53,853 action=accept "
        'comment="sentry upstream" place-before=1',
        "add chain=forward src-address-list=phiguard-lan dst-address=!" + s4 + " protocol=udp dst-port=53,853 "
        'action=reject reject-with=icmp-port-unreachable comment="DNS must use the sentry" place-before=2',
        "add chain=forward src-address-list=phiguard-lan dst-address=!" + s4 + " protocol=tcp dst-port=53,853 "
        'action=reject reject-with=tcp-reset comment="DNS must use the sentry" place-before=3',
    ]
    if inp.block_doh_ips:
        lines += [
            "add chain=forward src-address-list=phiguard-lan dst-address-list=phiguard-doh protocol=tcp dst-port=443 "
            'action=reject reject-with=tcp-reset comment="public DoH" place-before=4',
            "add chain=forward src-address-list=phiguard-lan dst-address-list=phiguard-doh protocol=udp dst-port=443 "
            'action=reject reject-with=icmp-port-unreachable comment="public DoH over QUIC" place-before=5',
        ]
    lines += [
        "# Hand out the sentry as the only DNS server:",
        f"/ip dhcp-server network set [find] dns-server={s4}",
        "# Stop the router answering DNS itself (or set the sentry as its only upstream):",
        "/ip dns set allow-remote-requests=no",
        "",
    ]
    if inp.lan6:
        lines.append("# IPv6 networks: repeat the same rules under /ipv6 firewall filter.")
    return "\n".join(lines)


def _steps(inp: FirewallInput, product: str) -> str:
    s4 = inp.sentry_ipv4
    lan = ", ".join(inp.lan)
    doh = ", ".join(DOH_IPV4 + DOH_IPV6)
    if product == "opnsense":
        alias = "Firewall > Aliases"
        rules = "Firewall > Rules > LAN (repeat for each internal interface, e.g. staff Wi-Fi, guest Wi-Fi)"
        dhcp = "Services > DHCPv4 > [LAN] > DNS servers"
        resolver = "Services > Unbound DNS: either disable it, or add the sentry as its only forwarder."
    else:
        alias = "Settings > Profiles > IP Groups (UniFi: Settings > Security > Firewall > Lists)"
        rules = "Settings > Security > Traffic & Firewall Rules (LAN In / Internal rules)"
        dhcp = "Settings > Networks > [each network] > DHCP Service Management > DNS Server"
        resolver = "UniFi gateways forward DNS for devices by default; setting the DHCP DNS server above avoids it."
    lines = [
        f"phi-guard Sentry: firewall setup for {'OPNsense / pfSense' if product == 'opnsense' else 'UniFi'}",
        "Review each step. A wrong rule can take the site offline. Do this outside clinic hours.",
        "",
        f"1. Create these lists in {alias}:",
        f"   - PhiGuardSentry (host): {s4}" + (f", {inp.sentry_ipv6}" if inp.sentry_ipv6 else ""),
        f"   - PhiGuardLAN (networks): {lan}",
    ]
    if inp.block_doh_ips:
        lines.append(f"   - PhiGuardDoH (hosts): {doh}")
    lines += [
        "",
        f"2. Add these rules in {rules}, in this order, above any 'allow all' rule:",
        "   a. Allow  source PhiGuardSentry  to any  TCP/UDP port 53 and 853   (the sentry's own lookups)",
        "   b. Allow  source PhiGuardLAN     to PhiGuardSentry  TCP/UDP port 53",
        "   c. Block  source PhiGuardLAN     to any  TCP/UDP port 53   (devices must use the sentry)",
        "   d. Block  source PhiGuardLAN     to any  TCP/UDP port 853  (DNS-over-TLS and DNS-over-QUIC)",
    ]
    if inp.block_doh_ips:
        lines.append("   e. Block  source PhiGuardLAN     to PhiGuardDoH  TCP/UDP port 443  (public DNS-over-HTTPS)")
    lines += [
        "",
        f"3. DHCP: in {dhcp}, set the DNS server to {s4} only. Remove any public DNS server.",
        f"4. {resolver}",
        f"5. Test from a phone on Wi-Fi: open http://{s4}:8080, then try a blocked AI site.",
        "",
    ]
    return "\n".join(lines)


_BUILDERS: dict[str, Callable[[FirewallInput], str]] = {
    "nftables": _nft,
    "iptables": _ipt,
    "routeros": _routeros,
    "opnsense": lambda i: _steps(i, "opnsense"),
    "unifi": lambda i: _steps(i, "unifi"),
}


def firewall_rules(fmt: str, inp: FirewallInput) -> str:
    if fmt not in _BUILDERS:
        raise ValueError(f"Unknown firewall format {fmt!r}. Choose from: {', '.join(FIREWALL_FORMATS)}")
    return _BUILDERS[fmt](inp)
