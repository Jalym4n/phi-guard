"""The DNS service every device on the network uses.

For each lookup:

1. Refuse devices outside the configured networks (so the sentry can never be
   abused as an open resolver from the internet), and rate-limit each device.
2. Ask the policy engine.  Blocked names are answered locally: a null address
   (``0.0.0.0`` / ``::``), NXDOMAIN, or the address of the information page.
3. Everything else is forwarded upstream (or served from the cache).
4. If the answer is an alias (CNAME) that points at a blocked AI service, the
   lookup is blocked too.  This catches look-alike domains that front an AI API.
"""

from __future__ import annotations

import asyncio
import errno
import ipaddress
import logging
import socket
import struct
import time
from collections.abc import Callable
from dataclasses import dataclass, field

from dnslib import AAAA, EDNS0, QTYPE, RCODE, RR, A, DNSRecord, EDNSOption

from .cache import AnswerCache
from .domains import normalize_name
from .eventlog import EventLog, Stats
from .policy import Decision, PolicyEngine
from .upstream import UpstreamError, UpstreamPool

__all__ = ["DEFAULT_ALLOWED_CLIENTS", "DNSService", "RateLimiter"]

log = logging.getLogger("phi_guard_sentry.dns")

DEFAULT_ALLOWED_CLIENTS = (
    "127.0.0.0/8",
    "::1/128",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "100.64.0.0/10",
    "169.254.0.0/16",
    "fc00::/7",
    "fe80::/10",
)

BLOCK_TTL = 60
EDE_BLOCKED = 15  # RFC 8914 Extended DNS Error "Blocked"
EDE_TEXT = b"Blocked by the network's AI policy (phi-guard Sentry)"


class RateLimiter:
    """A token bucket per device.  Stops one misbehaving device from starving the others."""

    def __init__(self, rate: float, burst: float) -> None:
        self.rate = rate
        self.burst = burst
        self._buckets: dict[str, tuple[float, float]] = {}

    def allow(self, key: str) -> bool:
        if self.rate <= 0:
            return True
        now = time.monotonic()
        tokens, last = self._buckets.get(key, (self.burst, now))
        tokens = min(self.burst, tokens + (now - last) * self.rate)
        if tokens < 1:
            self._buckets[key] = (tokens, now)
            return False
        self._buckets[key] = (tokens - 1, now)
        if len(self._buckets) > 50_000:
            cutoff = now - 60
            self._buckets = {k: v for k, v in self._buckets.items() if v[1] > cutoff}
        return True


@dataclass
class DNSService:
    engine: Callable[[], PolicyEngine]
    upstreams: UpstreamPool
    events: EventLog
    stats: Stats = field(default_factory=Stats)
    allowed_clients: tuple[str, ...] = DEFAULT_ALLOWED_CLIENTS
    rate_limit: float = 200.0
    cache: AnswerCache = field(default_factory=AnswerCache)

    def __post_init__(self) -> None:
        self._nets = [ipaddress.ip_network(n, strict=False) for n in self.allowed_clients]
        self._limiter = RateLimiter(self.rate_limit, self.rate_limit * 3)
        self._servers: list[asyncio.BaseTransport | asyncio.base_events.Server] = []
        self.listening: list[str] = []

    # -- access control ----------------------------------------------------
    def client_allowed(self, ip: str) -> bool:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return False
        if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
            addr = addr.ipv4_mapped
        return any(addr.version == n.version and addr in n for n in self._nets)

    # -- answering ---------------------------------------------------------
    def _block_reply(self, request: DNSRecord, decision: Decision) -> bytes:
        policy = self.engine().policy
        reply = request.reply()
        q = request.questions[0]
        mode = "nxdomain" if decision.signal else policy.block_response
        if mode == "nxdomain":
            reply.header.rcode = RCODE.NXDOMAIN
        elif q.qtype == QTYPE.A:
            ip4 = policy.blockpage_ipv4 if mode == "blockpage" and policy.blockpage_ipv4 else "0.0.0.0"
            reply.add_answer(RR(q.qname, QTYPE.A, rdata=A(ip4), ttl=BLOCK_TTL))
        elif q.qtype == QTYPE.AAAA:
            ip6 = policy.blockpage_ipv6 if mode == "blockpage" and policy.blockpage_ipv6 else "::"
            reply.add_answer(RR(q.qname, QTYPE.AAAA, rdata=AAAA(ip6), ttl=BLOCK_TTL))
        # Any other type (HTTPS, SVCB, TXT...) gets an empty answer, so no service details leak out.
        if any(rr.rtype == QTYPE.OPT for rr in request.ar):
            ede = EDNSOption(15, struct.pack("!H", EDE_BLOCKED) + EDE_TEXT)
            reply.add_ar(EDNS0(udp_len=1232, opts=[ede]))
        return bytes(reply.pack())

    @staticmethod
    def _error_reply(request: DNSRecord, rcode: int) -> bytes:
        reply = request.reply()
        reply.header.rcode = rcode
        return bytes(reply.pack())

    def _count(self, decision: Decision) -> None:
        self.stats.ai_lookups += 1
        self.stats.by_category[decision.category or "custom"] += 1
        if decision.action == "block":
            self.stats.blocked += 1
        elif decision.action == "monitor":
            self.stats.monitored += 1
        else:
            self.stats.allowed_ai += 1

    async def handle(self, data: bytes, client_ip: str, transport: str = "udp") -> bytes | None:
        """Answer one DNS message.  ``None`` means send nothing back."""
        self.stats.queries += 1
        try:
            request = DNSRecord.parse(data)
        except Exception:
            self.stats.errors += 1
            return None
        if request.header.qr:
            return None  # a response, not a question: never reflect it
        if not self.client_allowed(client_ip):
            self.stats.refused += 1
            return self._error_reply(request, RCODE.REFUSED)
        if not self._limiter.allow(client_ip):
            self.stats.rate_limited += 1
            return None if transport == "udp" else self._error_reply(request, RCODE.REFUSED)
        if request.header.opcode != 0:
            return self._error_reply(request, RCODE.NOTIMP)
        if len(request.questions) != 1:
            return self._error_reply(request, RCODE.FORMERR)

        q = request.questions[0]
        name = normalize_name(str(q.qname))
        qtype = QTYPE.get(q.qtype, str(q.qtype))
        engine = self.engine()
        client_mode = engine.policy.client_ids
        decision = engine.decide(name, client_ip)
        if decision.matched:
            self._count(decision)
            self.events.record(decision, name, str(qtype), client_ip, client_mode)
            if decision.blocks:
                return self._block_reply(request, decision)

        reply = self.cache.get(request)
        if reply is None:
            try:
                reply = await self.upstreams.query(data)
            except UpstreamError:
                self.stats.errors += 1
                return self._error_reply(request, RCODE.SERVFAIL)
            self.cache.put(request, reply)

        if not decision.matched and decision.mode != "off":
            blocked = self._cname_check(reply, name, client_ip, engine)
            if blocked is not None:
                target, cdec = blocked
                self._count(cdec)
                self.events.record(cdec, target, str(qtype), client_ip, client_mode, via="cname", cname_of=name)
                return self._block_reply(request, cdec)
        return reply

    @staticmethod
    def _cname_check(reply: bytes, name: str, client_ip: str, engine: PolicyEngine) -> tuple[str, Decision] | None:
        try:
            record = DNSRecord.parse(reply)
        except Exception:
            return None
        for rr in record.rr:
            if rr.rtype == QTYPE.CNAME:
                target = normalize_name(str(rr.rdata.label))
                dec = engine.decide(target, client_ip)
                if dec.blocks:
                    return target, dec
        return None

    # -- networking --------------------------------------------------------
    async def start(self, listen: list[tuple[str, int]]) -> None:
        loop = asyncio.get_running_loop()
        for host, port in listen:
            try:
                sock = _udp_socket(host, port)
                transport, _ = await loop.create_datagram_endpoint(lambda: _UDPServer(self), sock=sock)
            except OSError as exc:
                # A machine (or container) without IPv6 cannot open "[::]:53".  Carry on with the
                # other addresses, but never start with none.
                if ":" in host and exc.errno in (errno.EAFNOSUPPORT, errno.EADDRNOTAVAIL):
                    log.warning("IPv6 is not available here; not listening on [%s]:%d", host, port)
                    continue
                raise
            bound = transport.get_extra_info("sockname")
            tcp = await asyncio.start_server(self._tcp_client, host, bound[1])
            self._servers += [transport, tcp]
            shown = f"[{host}]" if ":" in host else host
            self.listening.append(f"{shown}:{bound[1]}")
        if not self.listening:
            raise OSError("The DNS service could not listen on any of the configured addresses.")
        log.info("DNS listening on %s", ", ".join(self.listening))

    async def stop(self) -> None:
        for s in self._servers:
            s.close()
            if isinstance(s, asyncio.base_events.Server):
                await s.wait_closed()
        self._servers.clear()

    async def _tcp_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        peer = writer.get_extra_info("peername")
        ip = peer[0] if peer else ""
        try:
            while True:
                header = await asyncio.wait_for(reader.readexactly(2), timeout=10)
                (length,) = struct.unpack("!H", header)
                data = await asyncio.wait_for(reader.readexactly(length), timeout=10)
                reply = await self.handle(data, ip, "tcp")
                if reply is None:
                    break
                writer.write(struct.pack("!H", len(reply)) + reply)
                await writer.drain()
        except (asyncio.IncompleteReadError, asyncio.TimeoutError, ConnectionError):
            pass
        finally:
            writer.close()


class _UDPServer(asyncio.DatagramProtocol):
    def __init__(self, service: DNSService) -> None:
        self.service = service
        self.transport: asyncio.DatagramTransport | None = None
        self._tasks: set[asyncio.Task[None]] = set()

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self.transport = transport  # type: ignore[assignment]

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        task = asyncio.get_running_loop().create_task(self._answer(data, addr))
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)

    async def _answer(self, data: bytes, addr: tuple[str, int]) -> None:
        try:
            reply = await self.service.handle(data, addr[0], "udp")
        except Exception:  # pragma: no cover - defensive: one bad packet must not stop the service
            log.exception("Error answering a DNS query")
            self.service.stats.errors += 1
            return
        if reply is not None and self.transport is not None:
            self.transport.sendto(reply, addr)


def _udp_socket(host: str, port: int) -> socket.socket:
    """Open a UDP socket bound to ``host:port``.

    An IPv6 socket is made IPv6-only.  Linux otherwise lets "[::]:53" accept IPv4
    too, which collides with the separate "0.0.0.0:53" listener ("address already
    in use").  asyncio does this for TCP servers but not for UDP endpoints.
    """
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_DGRAM)
    try:
        if family == socket.AF_INET6:
            sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        sock.bind((host, port))
        sock.setblocking(False)
    except OSError:
        sock.close()
        raise
    return sock
