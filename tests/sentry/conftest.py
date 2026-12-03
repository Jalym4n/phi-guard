from __future__ import annotations

import asyncio
import threading
from collections.abc import Iterator
from typing import Any

import pytest
from dnslib import QTYPE, RR, A, DNSRecord

pytest.importorskip("dnslib")


class FakeUpstream:
    """A tiny DNS server on 127.0.0.1 that answers every A query with 93.184.216.34 (or a configured CNAME)."""

    def __init__(self) -> None:
        self.cnames: dict[str, str] = {}
        self.queries: list[str] = []
        self.port = 0
        self._loop = asyncio.new_event_loop()
        self._thread = threading.Thread(target=self._loop.run_forever, daemon=True)
        self._ready = threading.Event()

    def answer(self, data: bytes) -> bytes:
        req = DNSRecord.parse(data)
        q = req.questions[0]
        name = str(q.qname).rstrip(".").lower()
        self.queries.append(name)
        reply = req.reply()
        if name in self.cnames:
            from dnslib import CNAME

            target = self.cnames[name]
            reply.add_answer(RR(q.qname, QTYPE.CNAME, rdata=CNAME(target), ttl=300))
            reply.add_answer(RR(target, QTYPE.A, rdata=A("93.184.216.35"), ttl=300))
        elif q.qtype == QTYPE.A:
            reply.add_answer(RR(q.qname, QTYPE.A, rdata=A("93.184.216.34"), ttl=300))
        return bytes(reply.pack())

    def start(self) -> FakeUpstream:
        self._thread.start()

        async def setup() -> None:
            outer = self

            class P(asyncio.DatagramProtocol):
                def connection_made(self, transport: Any) -> None:
                    self.t = transport

                def datagram_received(self, data: bytes, addr: Any) -> None:
                    self.t.sendto(outer.answer(data), addr)

            transport, _ = await self._loop.create_datagram_endpoint(P, local_addr=("127.0.0.1", 0))
            self.port = transport.get_extra_info("sockname")[1]
            self._transport = transport

        asyncio.run_coroutine_threadsafe(setup(), self._loop).result(5)
        return self

    def stop(self) -> None:
        self._loop.call_soon_threadsafe(self._transport.close)
        self._loop.call_soon_threadsafe(self._loop.stop)


@pytest.fixture
def upstream() -> Iterator[FakeUpstream]:
    up = FakeUpstream().start()
    yield up
    up.stop()
