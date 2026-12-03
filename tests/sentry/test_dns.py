from __future__ import annotations

import asyncio
import json
import socket
import struct

import pytest
from dnslib import EDNS0, QTYPE, RCODE, DNSRecord

from phi_guard_sentry.cache import AnswerCache
from phi_guard_sentry.dns_server import DNSService, RateLimiter
from phi_guard_sentry.eventlog import EventLog
from phi_guard_sentry.policy import Policy, PolicyEngine
from phi_guard_sentry.upstream import Upstream, UpstreamError, UpstreamPool

LAN = "10.0.0.5"


def make_service(tmp_path, upstream_port, policy=None, **kw):
    engine = PolicyEngine(policy or Policy())
    pool = UpstreamPool([Upstream.parse(f"udp://127.0.0.1:{upstream_port}")], timeout=1.0)
    events = EventLog(tmp_path / "logs", key=b"k" * 32)
    return DNSService(engine=lambda: engine, upstreams=pool, events=events, **kw)


def ask(svc, name, qtype="A", ip=LAN, edns=False, transport="udp"):
    q = DNSRecord.question(name, qtype)
    if edns:
        q.add_ar(EDNS0(udp_len=1232))
    raw = asyncio.run(svc.handle(bytes(q.pack()), ip, transport))
    return None if raw is None else DNSRecord.parse(raw)


def test_blocked_names_get_null_answers(tmp_path, upstream):
    svc = make_service(tmp_path, upstream.port)
    r = ask(svc, "chatgpt.com")
    assert r.header.rcode == RCODE.NOERROR and str(r.rr[0].rdata) == "0.0.0.0"
    r = ask(svc, "www.chatgpt.com", "AAAA")
    assert str(r.rr[0].rdata) == "::"
    r = ask(svc, "chatgpt.com", "HTTPS")
    assert r.header.rcode == RCODE.NOERROR and not r.rr
    assert upstream.queries == []  # blocked names never leave the building
    assert svc.stats.blocked == 3 and svc.stats.by_category["ai_chat"] == 3


def test_extended_dns_error_explains_the_block(tmp_path, upstream):
    svc = make_service(tmp_path, upstream.port)
    r = ask(svc, "claude.ai", edns=True)
    opt = next(rr for rr in r.ar if rr.rtype == QTYPE.OPT)
    assert opt.rdata[0].code == 15
    assert b"AI policy" in opt.rdata[0].data


def test_signals_always_get_nxdomain(tmp_path, upstream):
    svc = make_service(tmp_path, upstream.port)
    for name in ("mask.icloud.com", "use-application-dns.net"):
        assert ask(svc, name).header.rcode == RCODE.NXDOMAIN


def test_nxdomain_and_blockpage_modes(tmp_path, upstream):
    svc = make_service(tmp_path, upstream.port, Policy(block_response="nxdomain"))
    assert ask(svc, "chatgpt.com").header.rcode == RCODE.NXDOMAIN
    pol = Policy.from_dict({"block_response": "blockpage", "blockpage_ipv4": "10.0.0.2", "blockpage_ipv6": "fd00::2"})
    svc = make_service(tmp_path, upstream.port, pol)
    assert str(ask(svc, "chatgpt.com").rr[0].rdata) == "10.0.0.2"
    assert str(ask(svc, "chatgpt.com", "AAAA").rr[0].rdata) == "fd00::2"


def test_ordinary_names_are_forwarded_and_cached(tmp_path, upstream):
    svc = make_service(tmp_path, upstream.port)
    r = ask(svc, "example.com")
    assert str(r.rr[0].rdata) == "93.184.216.34"
    r2 = ask(svc, "EXAMPLE.com")
    assert str(r2.rr[0].rdata) == "93.184.216.34"
    assert upstream.queries == ["example.com"]  # second answer came from the cache
    assert svc.cache.hits == 1
    svc.events.flush()
    assert list(svc.events.entries()) == []  # ordinary browsing is never logged


def test_monitor_and_allow_are_forwarded_and_logged(tmp_path, upstream):
    pol = Policy.from_dict(
        {"allow": ["api.openai.com"], "groups": [{"name": "Guest", "networks": ["10.0.99.0/24"], "mode": "monitor"}]}
    )
    svc = make_service(tmp_path, upstream.port, pol)
    assert str(ask(svc, "chatgpt.com", ip="10.0.99.4").rr[0].rdata) == "93.184.216.34"
    assert str(ask(svc, "api.openai.com").rr[0].rdata) == "93.184.216.34"
    assert str(ask(svc, "grammarly.com").rr[0].rdata) == "93.184.216.34"
    entries = list(svc.events.entries())
    assert sorted(e["action"] for e in entries) == ["allow", "monitor", "monitor"]
    assert all(e["client"].startswith("device-") for e in entries)  # pseudonyms by default
    assert svc.stats.monitored == 2 and svc.stats.allowed_ai == 1


def test_cname_to_an_ai_service_is_blocked(tmp_path, upstream):
    upstream.cnames["innocent-proxy.example"] = "api.openai.com."
    svc = make_service(tmp_path, upstream.port)
    r = ask(svc, "innocent-proxy.example")
    assert str(r.rr[0].rdata) == "0.0.0.0"
    entry = next(svc.events.entries())
    assert (
        entry["via"] == "cname"
        and entry["cname_of"] == "innocent-proxy.example"
        and entry["domain"] == "api.openai.com"
    )


def test_refuses_outsiders_and_rate_limits(tmp_path, upstream):
    svc = make_service(tmp_path, upstream.port, rate_limit=2.0)
    assert ask(svc, "example.com", ip="203.0.113.9").header.rcode == RCODE.REFUSED
    assert ask(svc, "example.com", ip="garbage").header.rcode == RCODE.REFUSED
    answers = [ask(svc, "example.com", ip="10.0.0.77") for _ in range(10)]
    assert answers.count(None) >= 3  # dropped silently over UDP
    assert svc.stats.rate_limited >= 3 and svc.stats.refused == 2
    assert ask(svc, "example.com", ip="10.0.0.77", transport="tcp").header.rcode == RCODE.REFUSED


def test_rejects_malformed_and_unusual_messages(tmp_path, upstream):
    svc = make_service(tmp_path, upstream.port)
    assert asyncio.run(svc.handle(b"\x00\x01garbage", LAN)) is None
    resp = DNSRecord.question("example.com").reply()
    assert asyncio.run(svc.handle(bytes(resp.pack()), LAN)) is None  # never reflect responses
    q = DNSRecord.question("example.com")
    q.header.opcode = 2
    assert DNSRecord.parse(asyncio.run(svc.handle(bytes(q.pack()), LAN))).header.rcode == RCODE.NOTIMP
    q = DNSRecord.question("example.com")
    q.add_question(DNSRecord.question("example.org").q)
    assert DNSRecord.parse(asyncio.run(svc.handle(bytes(q.pack()), LAN))).header.rcode == RCODE.FORMERR


def test_upstream_failure_gives_servfail(tmp_path):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("127.0.0.1", 0))
        dead = s.getsockname()[1]  # bound but never answers
        svc = make_service(tmp_path, dead)
        svc.upstreams.timeout = 0.2
        assert ask(svc, "example.com").header.rcode == RCODE.SERVFAIL
    assert svc.upstreams.failures == 1
    assert svc.upstreams.health()[0]["ok"] is False


def test_mode_off_group_skips_cname_check(tmp_path, upstream):
    upstream.cnames["proxy.example"] = "api.openai.com."
    pol = Policy.from_dict({"groups": [{"name": "Servers", "networks": ["10.0.50.0/24"], "mode": "off"}]})
    svc = make_service(tmp_path, upstream.port, pol)
    assert str(ask(svc, "proxy.example", ip="10.0.50.2").rr[-1].rdata) == "93.184.216.35"
    assert str(ask(svc, "chatgpt.com", ip="10.0.50.2").rr[0].rdata) == "93.184.216.34"


def test_real_sockets_udp_and_tcp(tmp_path, upstream):
    async def run():
        svc = make_service(tmp_path, upstream.port)
        await svc.start([("127.0.0.1", 0)])
        port = int(svc.listening[0].rsplit(":", 1)[1])
        loop = asyncio.get_running_loop()

        def udp(name):
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.settimeout(3)
                s.sendto(bytes(DNSRecord.question(name).pack()), ("127.0.0.1", port))
                return DNSRecord.parse(s.recv(4096))

        def tcp(name):
            with socket.create_connection(("127.0.0.1", port), timeout=3) as s:
                pkt = bytes(DNSRecord.question(name).pack())
                s.sendall(struct.pack("!H", len(pkt)) + pkt)
                n = struct.unpack("!H", s.recv(2))[0]
                data = b""
                while len(data) < n:
                    data += s.recv(n - len(data))
                return DNSRecord.parse(data)

        r1 = await loop.run_in_executor(None, udp, "chatgpt.com")
        r2 = await loop.run_in_executor(None, tcp, "example.com")
        await svc.stop()
        return r1, r2

    r1, r2 = asyncio.run(run())
    assert str(r1.rr[0].rdata) == "0.0.0.0"
    assert str(r2.rr[0].rdata) == "93.184.216.34"


def test_rate_limiter_refills():
    rl = RateLimiter(rate=1000, burst=1)
    assert rl.allow("a")
    assert RateLimiter(rate=0, burst=0).allow("x")


def test_cache_rules(tmp_path, upstream):
    cache = AnswerCache(max_entries=1)
    q = DNSRecord.question("a.example")
    r = q.reply()
    r.header.rcode = RCODE.SERVFAIL
    cache.put(q, bytes(r.pack()))
    assert len(cache) == 0  # failures are never cached
    cache.put(q, b"junk")
    assert len(cache) == 0
    nx = q.reply()
    nx.header.rcode = RCODE.NXDOMAIN
    cache.put(q, bytes(nx.pack()))
    assert len(cache) == 1 and cache.get(q) is not None
    cache.put(DNSRecord.question("b.example"), bytes(nx.pack()))
    assert len(cache) == 1  # oldest entry evicted
    assert AnswerCache(0).get(q) is None
    cache.clear()
    assert len(cache) == 0


def test_upstream_parsing():
    assert str(Upstream.parse("9.9.9.9")) == "udp://9.9.9.9:53"
    assert str(Upstream.parse("tls://9.9.9.9#dns.quad9.net")) == "tls://9.9.9.9:853#dns.quad9.net"
    assert str(Upstream.parse("tcp://[2620:fe::fe]:5353")) == "tcp://[2620:fe::fe]:5353"
    assert Upstream.parse("udp://192.168.1.1:5300").port == 5300
    for bad in ["dns.google", "https://1.1.1.1", "tls://1.1.1.1"]:
        with pytest.raises(ValueError):
            Upstream.parse(bad)
    with pytest.raises(ValueError):
        UpstreamPool([])


def test_upstream_tcp(tmp_path):
    async def run():
        async def handler(reader, writer):
            n = struct.unpack("!H", await reader.readexactly(2))[0]
            q = DNSRecord.parse(await reader.readexactly(n))
            reply = bytes(q.reply().pack())
            writer.write(struct.pack("!H", len(reply)) + reply)
            await writer.drain()
            writer.close()

        server = await asyncio.start_server(handler, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        pool = UpstreamPool([Upstream.parse(f"tcp://127.0.0.1:{port}")])
        raw = await pool.query(bytes(DNSRecord.question("x.example").pack()))
        server.close()
        return DNSRecord.parse(raw)

    assert asyncio.run(run()).header.rcode == RCODE.NOERROR


def test_upstream_error_raised(tmp_path):
    async def run():
        pool = UpstreamPool([Upstream.parse("tcp://127.0.0.1:1")], timeout=0.5)
        await pool.query(bytes(DNSRecord.question("x.example").pack()))

    with pytest.raises(UpstreamError):
        asyncio.run(run())


def test_log_lines_are_chained(tmp_path, upstream):
    svc = make_service(tmp_path, upstream.port)
    ask(svc, "chatgpt.com")
    ask(svc, "claude.ai")
    files = svc.events.files()
    lines = [json.loads(x) for x in files[0].read_text().splitlines()]
    assert [x["seq"] for x in lines] == [1, 2] and lines[1]["prev_hash"] == lines[0]["hash"]
    assert all(v["ok"] for v in svc.events.verify())


def test_missing_ipv6_is_skipped_but_nothing_at_all_fails(tmp_path, upstream, monkeypatch):
    import errno as _errno

    from phi_guard_sentry import dns_server

    real = dns_server._udp_socket

    def fake(host, port):
        if ":" in host:
            raise OSError(_errno.EAFNOSUPPORT, "Address family not supported by protocol")
        return real(host, port)

    monkeypatch.setattr(dns_server, "_udp_socket", fake)

    async def run(listen):
        svc = make_service(tmp_path, upstream.port)
        try:
            await svc.start(listen)
            return svc.listening
        finally:
            await svc.stop()

    listening = asyncio.run(run([("127.0.0.1", 0), ("::", 0)]))
    assert len(listening) == 1 and listening[0].startswith("127.0.0.1:")
    with pytest.raises(OSError, match="could not listen"):
        asyncio.run(run([("::", 0)]))


def _ipv6_available() -> bool:
    try:
        with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as s:
            s.bind(("::1", 0))
        return True
    except OSError:
        return False


@pytest.mark.skipif(not _ipv6_available(), reason="no IPv6 on this machine")
def test_ipv4_and_ipv6_wildcards_share_a_port(tmp_path, upstream):
    """The default listen list is 0.0.0.0:53 and [::]:53 on the same port.  Without
    IPV6_V6ONLY on the UDP socket, Linux refuses the second with "address in use"."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]

    async def run():
        svc = make_service(tmp_path, upstream.port)
        try:
            await svc.start([("0.0.0.0", port), ("::", port)])
            return list(svc.listening)
        finally:
            await svc.stop()

    assert asyncio.run(run()) == [f"0.0.0.0:{port}", f"[::]:{port}"]
