"""Forwarding lookups to the real DNS servers ("upstreams").

Supported forms::

    9.9.9.9                      plain DNS over UDP (falls back to TCP for long answers)
    udp://192.168.1.1:53         the same, explicit
    tcp://192.168.1.1            plain DNS over TCP
    tls://9.9.9.9#dns.quad9.net  DNS-over-TLS on port 853; the name after # is checked against the certificate

DNS-over-TLS is the default in a new configuration, so the internet provider
cannot read which names the clinic looks up.
"""

from __future__ import annotations

import asyncio
import ipaddress
import ssl
import struct
import time
from dataclasses import dataclass

__all__ = ["Upstream", "UpstreamError", "UpstreamPool"]


class UpstreamError(Exception):
    pass


@dataclass(frozen=True)
class Upstream:
    kind: str
    host: str
    port: int
    tls_name: str | None = None

    @classmethod
    def parse(cls, spec: str) -> Upstream:
        raw = spec.strip()
        kind = "udp"
        if "://" in raw:
            kind, raw = raw.split("://", 1)
            kind = kind.lower()
        if kind not in ("udp", "tcp", "tls"):
            raise ValueError(f"Unknown upstream type {kind!r} in {spec!r} (use udp, tcp or tls).")
        tls_name = None
        if "#" in raw:
            raw, tls_name = raw.split("#", 1)
        port = 853 if kind == "tls" else 53
        host = raw
        if raw.startswith("["):
            host, _, rest = raw[1:].partition("]")
            if rest.startswith(":"):
                port = int(rest[1:])
        elif raw.count(":") == 1:
            host, p = raw.split(":")
            port = int(p)
        try:
            ipaddress.ip_address(host)
        except ValueError as exc:
            raise ValueError(
                f"Upstream {spec!r} must be an IP address, so the sentry never depends on DNS itself."
            ) from exc
        if kind == "tls" and not tls_name:
            raise ValueError(
                f"DNS-over-TLS upstream {spec!r} needs the server's name after '#', e.g. tls://9.9.9.9#dns.quad9.net"
            )
        return cls(kind, host, port, tls_name)

    def __str__(self) -> str:
        host = f"[{self.host}]" if ":" in self.host else self.host
        return f"{self.kind}://{host}:{self.port}" + (f"#{self.tls_name}" if self.tls_name else "")

    async def query(self, packet: bytes, timeout: float) -> bytes:
        if self.kind == "udp":
            reply = await _udp_query(self.host, self.port, packet, timeout)
            if len(reply) > 2 and reply[2] & 0x02:  # TC bit: the answer did not fit, ask again over TCP
                reply = await _stream_query(self.host, self.port, packet, timeout, None)
            return reply
        ctx = None
        if self.kind == "tls":
            ctx = ssl.create_default_context()
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        return await _stream_query(self.host, self.port, packet, timeout, ctx, self.tls_name)


class _UDPClient(asyncio.DatagramProtocol):
    def __init__(self, want_id: bytes) -> None:
        self.want_id = want_id
        self.future: asyncio.Future[bytes] = asyncio.get_running_loop().create_future()

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        if data[:2] == self.want_id and not self.future.done():
            self.future.set_result(data)

    def error_received(self, exc: Exception) -> None:
        if not self.future.done():
            self.future.set_exception(exc)


async def _udp_query(host: str, port: int, packet: bytes, timeout: float) -> bytes:
    loop = asyncio.get_running_loop()
    transport, protocol = await loop.create_datagram_endpoint(lambda: _UDPClient(packet[:2]), remote_addr=(host, port))
    try:
        transport.sendto(packet)
        return await asyncio.wait_for(protocol.future, timeout)
    finally:
        transport.close()


async def _stream_query(
    host: str, port: int, packet: bytes, timeout: float, ctx: ssl.SSLContext | None, server_hostname: str | None = None
) -> bytes:
    async def run() -> bytes:
        reader, writer = await asyncio.open_connection(host, port, ssl=ctx, server_hostname=server_hostname)
        try:
            writer.write(struct.pack("!H", len(packet)) + packet)
            await writer.drain()
            (length,) = struct.unpack("!H", await reader.readexactly(2))
            return await reader.readexactly(length)
        finally:
            writer.close()

    return await asyncio.wait_for(run(), timeout)


class UpstreamPool:
    """Tries upstreams in order, skipping any that failed in the last 30 seconds."""

    def __init__(self, upstreams: list[Upstream], timeout: float = 2.5, max_inflight: int = 512) -> None:
        if not upstreams:
            raise ValueError("At least one upstream DNS server is needed.")
        self.upstreams = upstreams
        self.timeout = timeout
        self._down_until: dict[Upstream, float] = {}
        self._sem = asyncio.Semaphore(max_inflight)
        self.failures = 0

    def health(self) -> list[dict[str, object]]:
        now = time.monotonic()
        return [{"server": str(u), "ok": self._down_until.get(u, 0) <= now} for u in self.upstreams]

    async def query(self, packet: bytes) -> bytes:
        now = time.monotonic()
        healthy = [u for u in self.upstreams if self._down_until.get(u, 0) <= now]
        order = healthy + [u for u in self.upstreams if u not in healthy]
        last: Exception | None = None
        async with self._sem:
            for upstream in order:
                try:
                    reply = await upstream.query(packet, self.timeout)
                    self._down_until.pop(upstream, None)
                    return reply
                except (OSError, asyncio.TimeoutError, asyncio.IncompleteReadError, ssl.SSLError) as exc:
                    self.failures += 1
                    self._down_until[upstream] = time.monotonic() + 30
                    last = exc
        raise UpstreamError(f"No upstream DNS server answered ({type(last).__name__}).")
