"""Runs everything together: the DNS service, the admin console and the staff information page."""

from __future__ import annotations

import asyncio
import contextlib
import logging
import signal
import threading
from collections.abc import Generator
from pathlib import Path
from typing import Any

from .cache import AnswerCache
from .config import ServerConfig, parse_hostport
from .dns_server import DNSService
from .eventlog import EventLog
from .policy import Policy, PolicyEngine, load_policy, save_policy
from .store import Store
from .upstream import Upstream, UpstreamPool

__all__ = ["Sentry"]

log = logging.getLogger("phi_guard_sentry")


class Sentry:
    def __init__(self, config: ServerConfig) -> None:
        self.config = config
        self.store = Store(config.data_dir)
        self.policy_path = config.data_path("policy.json")
        self.engine = PolicyEngine(load_policy(self.policy_path))
        self.events = EventLog(config.data_path("logs"), self.store.key(), config.log_retention_days)
        self.dns = DNSService(
            engine=lambda: self.engine,
            upstreams=UpstreamPool([Upstream.parse(u) for u in config.upstreams]),
            events=self.events,
            allowed_clients=tuple(config.allowed_clients),
            rate_limit=config.rate_limit_qps,
            cache=AnswerCache(config.cache_entries),
        )
        self._lock = threading.Lock()
        self._stop: asyncio.Event | None = None

    # -- policy ------------------------------------------------------------
    @property
    def policy(self) -> Policy:
        return self.engine.policy

    def update_policy(self, policy: Policy, actor: str, summary: str) -> None:
        """Save, then switch every new lookup to the new policy at once."""
        with self._lock:
            save_policy(policy, self.policy_path)
            self.engine = PolicyEngine(policy)
        self.store.audit.append("policy_changed", actor=actor, summary=summary[:500])

    def reload(self) -> None:
        self.engine = PolicyEngine(load_policy(self.policy_path))
        self.store.audit.append("policy_reloaded", actor="system")
        log.info("Policy reloaded from %s", self.policy_path)

    def status(self) -> dict[str, Any]:
        return {
            "listening": self.dns.listening,
            "upstreams": self.dns.upstreams.health(),
            "stats": self.dns.stats.to_dict(),
            "cache": {"entries": len(self.dns.cache), "hits": self.dns.cache.hits, "misses": self.dns.cache.misses},
            "log_dropped": self.events.dropped,
            "mode": self.policy.mode,
            "groups": len(self.policy.groups),
        }

    # -- running -----------------------------------------------------------
    async def run(self) -> None:
        import uvicorn

        from .admin.app import create_admin_app
        from .portal import create_portal_app

        self._stop = asyncio.Event()
        loop = asyncio.get_running_loop()
        for sig, handler in (
            (signal.SIGTERM, self._stop.set),
            (signal.SIGINT, self._stop.set),
            (signal.SIGHUP, self.reload),
        ):
            with contextlib.suppress(NotImplementedError, AttributeError, RuntimeError):
                loop.add_signal_handler(sig, handler)

        self.events.start()
        self.store.audit.append("sentry_started", actor="system")
        await self.dns.start([parse_hostport(x, 53) for x in self.config.dns_listen])

        servers: list[_QuietServer] = []
        host, port = parse_hostport(self.config.admin_listen, 8443)
        cert = self.config.resolve(self.config.admin_tls_cert)
        key = self.config.resolve(self.config.admin_tls_key)
        tls = cert is not None and key is not None
        admin_cfg = uvicorn.Config(
            create_admin_app(self, secure_cookies=tls),
            host=host,
            port=port,
            log_level="warning",
            ssl_certfile=str(cert) if tls else None,
            ssl_keyfile=str(key) if tls else None,
            server_header=False,
        )
        servers.append(_QuietServer(admin_cfg))
        log.info("Admin console on %s://%s:%d", "https" if tls else "http", host, port)
        if self.config.portal_listen:
            phost, pport = parse_hostport(self.config.portal_listen, 8080)
            servers.append(
                _QuietServer(
                    uvicorn.Config(
                        create_portal_app(self), host=phost, port=pport, log_level="warning", server_header=False
                    )
                )
            )
            log.info("Staff information page on http://%s:%d", phost, pport)
        tasks = [asyncio.create_task(s.serve()) for s in servers]
        tasks.append(asyncio.create_task(self._housekeeping()))
        try:
            await self._stop.wait()
        finally:
            for s in servers:
                s.should_exit = True
            await self.dns.stop()
            await asyncio.gather(*tasks[:-1], return_exceptions=True)
            tasks[-1].cancel()
            self.events.stop()
            self.store.audit.append("sentry_stopped", actor="system")

    def stop(self) -> None:
        if self._stop is not None:
            self._stop.set()

    async def _housekeeping(self) -> None:
        while True:
            await asyncio.sleep(3600)
            removed = await asyncio.to_thread(self.events.prune)
            if removed:
                self.store.audit.append("logs_pruned", actor="system", files=removed)


def _quiet_server_class() -> Any:
    import uvicorn

    class QuietServer(uvicorn.Server):
        """uvicorn wants to own the process's signals; here the sentry owns them."""

        @contextlib.contextmanager
        def capture_signals(self) -> Generator[None, None, None]:
            yield

    return QuietServer


class _QuietServer:
    def __init__(self, config: Any) -> None:
        self._server = _quiet_server_class()(config)

    @property
    def should_exit(self) -> bool:
        return bool(self._server.should_exit)

    @should_exit.setter
    def should_exit(self, value: bool) -> None:
        self._server.should_exit = value

    async def serve(self) -> None:
        await self._server.serve()


def default_data_dir() -> Path:
    return Path("/var/lib/phi-guard-sentry")
