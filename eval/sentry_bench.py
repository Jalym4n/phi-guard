"""Speed of phi-guard Sentry on one machine.

    python -m eval.sentry_bench [--seconds 5] [--out eval/RESULTS_SENTRY.md]

Measures, on loopback with a local stand-in for the internet DNS server:

1. policy decisions per second (the check every lookup goes through);
2. DNS answers per second over UDP for blocked names (answered locally);
3. DNS answers per second for allowed names served from the cache;
4. added delay (median and 99th percentile) per lookup.

Several client processes send queries at once, like many devices on a network.
The numbers are for comparison and sizing only; real networks add their own delay.
"""

from __future__ import annotations

import argparse
import asyncio
import multiprocessing
import platform
import socket
import statistics
import threading
import time
from pathlib import Path

from dnslib import QTYPE, RR, A, DNSRecord

from phi_guard_sentry.catalog import CATALOG_REVIEWED, CATEGORIES
from phi_guard_sentry.dns_server import DNSService
from phi_guard_sentry.eventlog import EventLog
from phi_guard_sentry.policy import Policy, PolicyEngine
from phi_guard_sentry.upstream import Upstream, UpstreamPool

ORDINARY = [f"site{i}.example" for i in range(200)]
AI = ["chatgpt.com", "claude.ai", "api.openai.com", "gemini.google.com", "perplexity.ai", "copilot.microsoft.com"]


def bench_decisions(seconds: float) -> float:
    engine = PolicyEngine(Policy.from_dict({"groups": [{"name": "G", "networks": ["10.0.20.0/24"]}]}))
    names = [*ORDINARY[:50], *AI, "a.b.c.d.example.org", "bedrock-runtime.ca-central-1.amazonaws.com"]
    n = 0
    end = time.perf_counter() + seconds
    while time.perf_counter() < end:
        for name in names:
            engine.decide(name, "10.0.20.15")
        n += len(names)
    return n / seconds


def start_upstream() -> tuple[int, asyncio.AbstractEventLoop]:
    loop = asyncio.new_event_loop()
    threading.Thread(target=loop.run_forever, daemon=True).start()

    class P(asyncio.DatagramProtocol):
        def connection_made(self, t):  # type: ignore[no-untyped-def]
            self.t = t

        def datagram_received(self, data, addr):  # type: ignore[no-untyped-def]
            q = DNSRecord.parse(data)
            r = q.reply()
            r.add_answer(RR(q.q.qname, QTYPE.A, rdata=A("192.0.2.1"), ttl=3600))
            self.t.sendto(bytes(r.pack()), addr)

    async def make() -> int:
        t, _ = await loop.create_datagram_endpoint(P, local_addr=("127.0.0.1", 0))
        return int(t.get_extra_info("sockname")[1])

    return asyncio.run_coroutine_threadsafe(make(), loop).result(), loop


def _client(idx: int, port: int, packets: list[bytes], stop: float) -> tuple[int, list[float]]:
    """One simulated device, in its own process so it does not compete with the sentry for Python's lock."""
    latencies: list[float] = []
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(2)
        i = idx
        while time.time() < stop:
            t0 = time.perf_counter()
            s.sendto(packets[i % len(packets)], ("127.0.0.1", port))
            s.recv(4096)
            latencies.append(time.perf_counter() - t0)
            i += 1
    return len(latencies), latencies


def run_dns_bench(seconds: float, names: list[str], tmp: Path, clients: int = 8) -> tuple[float, float, float]:
    up_port, _ = start_upstream()
    engine = PolicyEngine(Policy())
    svc = DNSService(
        engine=lambda: engine,
        upstreams=UpstreamPool([Upstream.parse(f"udp://127.0.0.1:{up_port}")]),
        events=EventLog(tmp, b"k" * 32),
        rate_limit=0,
    )
    loop = asyncio.new_event_loop()
    threading.Thread(target=loop.run_forever, daemon=True).start()
    svc.events.start()
    asyncio.run_coroutine_threadsafe(svc.start([("127.0.0.1", 0)]), loop).result()
    port = int(svc.listening[0].rsplit(":", 1)[1])
    packets = [bytes(DNSRecord.question(n).pack()) for n in names]
    for p in packets:  # warm the cache
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(2)
            s.sendto(p, ("127.0.0.1", port))
            s.recv(4096)
    stop = time.time() + seconds
    with multiprocessing.get_context("fork").Pool(clients) as pool:
        results = pool.starmap(_client, [(i, port, packets, stop) for i in range(clients)])
    total = sum(r[0] for r in results)
    latencies = [x for r in results for x in r[1]]
    asyncio.run_coroutine_threadsafe(svc.stop(), loop).result()
    svc.events.stop()
    lat = sorted(latencies)
    return total / seconds, statistics.median(lat) * 1000, lat[int(len(lat) * 0.99)] * 1000


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--seconds", type=float, default=5)
    ap.add_argument("--out", default="eval/RESULTS_SENTRY.md")
    args = ap.parse_args()
    import tempfile

    with tempfile.TemporaryDirectory() as tmp:
        decisions = bench_decisions(args.seconds)
        blocked = run_dns_bench(args.seconds, AI, Path(tmp) / "a")
        cached = run_dns_bench(args.seconds, ORDINARY, Path(tmp) / "b")
    cats = "\n".join(f"| {c.name} | `{c.id}` | {c.default_action} | {len(c.domains)} |" for c in CATEGORIES)
    total = sum(len(c.domains) for c in CATEGORIES)
    text = f"""# phi-guard Sentry: speed and coverage

Generated by `python -m eval.sentry_bench --seconds {args.seconds:g}` on {platform.machine()} / Python
{platform.python_version()} / {platform.system()}, {args.seconds:g} seconds per test, 8 client processes on loopback.
A local stand-in replaced the internet DNS server, so these numbers show the sentry's own cost, not internet delay.

| Test | Result |
|---|---:|
| Policy decisions per second (one CPU core) | {decisions:,.0f} |
| Blocked lookups answered per second (UDP) | {blocked[0]:,.0f} |
| Allowed lookups from the cache per second (UDP) | {cached[0]:,.0f} |
| Delay per blocked lookup, median / 99th percentile | {blocked[1]:.2f} ms / {blocked[2]:.2f} ms |
| Delay per cached lookup, median / 99th percentile | {cached[1]:.2f} ms / {cached[2]:.2f} ms |

**Sizing.** A busy clinic device makes roughly 1 to 5 DNS lookups per second at peak; 100 devices is a few
hundred per second, well inside these numbers on one core. The sentry is a single Python process: for a
hospital, load the policy into the existing DNS servers instead (Deploy > B in the console).

## AI service catalogue (reviewed {CATALOG_REVIEWED})

| Category | id | Default | Entries |
|---|---|---|---:|
{cats}
| **Total** | | | **{total}** |

Each entry also covers every name under it (for example `chatgpt.com` covers `ab.chatgpt.com`), and
wildcard entries cover cloud regions (for example `bedrock-runtime.*.amazonaws.com`).
The test suite checks every entry, plus 73 everyday clinic and business names that must never be caught
(Microsoft 365, Google Workspace, Apple updates, EMR vendors, Ontario government sites and more).
"""
    Path(args.out).write_text(text, encoding="utf-8")
    print(text)


if __name__ == "__main__":
    main()
