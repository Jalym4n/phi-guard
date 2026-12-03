"""A small answer cache, so repeated lookups do not wait on the internet."""

from __future__ import annotations

import time
from collections import OrderedDict

from dnslib import QTYPE, RCODE, DNSRecord

__all__ = ["AnswerCache"]

MAX_TTL = 3600
NEGATIVE_TTL = 60


def _min_ttl(record: DNSRecord) -> int | None:
    ttls = [rr.ttl for rr in (*record.rr, *record.auth, *record.ar) if rr.rtype != QTYPE.OPT]
    if record.header.rcode == RCODE.NXDOMAIN or not record.rr:
        soa = [rr for rr in record.auth if rr.rtype == QTYPE.SOA]
        if soa:
            return int(min(soa[0].ttl, soa[0].rdata.times[-1], NEGATIVE_TTL * 5))
        return NEGATIVE_TTL if not ttls else min(min(ttls), NEGATIVE_TTL)
    return min(ttls) if ttls else None


class AnswerCache:
    def __init__(self, max_entries: int = 10000) -> None:
        self.max_entries = max_entries
        self._data: OrderedDict[tuple[str, int, int, bool, bool], tuple[float, float, bytes]] = OrderedDict()
        self.hits = 0
        self.misses = 0

    def __len__(self) -> int:
        return len(self._data)

    @staticmethod
    def key(request: DNSRecord) -> tuple[str, int, int, bool, bool]:
        q = request.questions[0]
        opts = [rr for rr in request.ar if rr.rtype == QTYPE.OPT]
        do = any(rr.ttl & 0x8000 for rr in opts)
        # A client without EDNS can only take 512-byte UDP answers, so keep those apart.
        return (str(q.qname).lower(), int(q.qtype), int(q.qclass), bool(do), bool(opts))

    def get(self, request: DNSRecord) -> bytes | None:
        if self.max_entries <= 0:
            return None
        k = self.key(request)
        item = self._data.get(k)
        if item is None:
            self.misses += 1
            return None
        stored_at, ttl, packet = item
        age = time.monotonic() - stored_at
        if age >= ttl:
            del self._data[k]
            self.misses += 1
            return None
        self._data.move_to_end(k)
        self.hits += 1
        record = DNSRecord.parse(packet)
        record.header.id = request.header.id
        dec = int(age)
        for rr in (*record.rr, *record.auth, *record.ar):
            if rr.rtype != QTYPE.OPT:
                rr.ttl = max(0, rr.ttl - dec)
        return bytes(record.pack())

    def put(self, request: DNSRecord, packet: bytes) -> None:
        if self.max_entries <= 0:
            return
        try:
            record = DNSRecord.parse(packet)
        except Exception:
            return
        if record.header.tc or record.header.rcode not in (RCODE.NOERROR, RCODE.NXDOMAIN):
            return
        ttl = _min_ttl(record)
        if not ttl or ttl <= 0:
            return
        self._data[self.key(request)] = (time.monotonic(), float(min(ttl, MAX_TTL)), packet)
        self._data.move_to_end(self.key(request))
        while len(self._data) > self.max_entries:
            self._data.popitem(last=False)

    def clear(self) -> None:
        self._data.clear()
