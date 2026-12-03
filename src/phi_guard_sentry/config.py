"""Server settings (``sentry.json``): where to listen and where to forward.

These are deliberately *not* editable from the web console.  Changing what the
sentry listens on, or where it sends lookups, needs access to the machine.
The policy (what to block) lives separately in ``<data_dir>/policy.json`` and
is edited from the console.
"""

from __future__ import annotations

import ipaddress
import json
import os
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from .dns_server import DEFAULT_ALLOWED_CLIENTS
from .upstream import Upstream

__all__ = ["ConfigError", "ServerConfig", "load_config", "parse_hostport"]

DEFAULT_UPSTREAMS = ["tls://9.9.9.9#dns.quad9.net", "tls://149.112.112.112#dns.quad9.net"]


class ConfigError(ValueError):
    pass


def parse_hostport(value: str, default_port: int) -> tuple[str, int]:
    value = value.strip()
    if value.startswith("["):
        host, _, rest = value[1:].partition("]")
        port = int(rest[1:]) if rest.startswith(":") else default_port
    elif value.count(":") == 1:
        host, p = value.split(":")
        port = int(p)
    else:
        host, port = value, default_port
    ipaddress.ip_address(host)
    if not 0 <= port <= 65535:
        raise ValueError(f"bad port in {value!r}")
    return host, port


@dataclass
class ServerConfig:
    data_dir: str = "/var/lib/phi-guard-sentry"
    dns_listen: list[str] = field(default_factory=lambda: ["0.0.0.0:53", "[::]:53"])
    upstreams: list[str] = field(default_factory=lambda: list(DEFAULT_UPSTREAMS))
    allowed_clients: list[str] = field(default_factory=lambda: list(DEFAULT_ALLOWED_CLIENTS))
    rate_limit_qps: float = 200.0
    cache_entries: int = 10000
    admin_listen: str = "0.0.0.0:8443"
    admin_tls_cert: str | None = "tls/admin.crt"
    admin_tls_key: str | None = "tls/admin.key"
    allow_insecure_admin: bool = False
    portal_listen: str | None = "0.0.0.0:8080"
    log_retention_days: int = 90

    def data_path(self, *parts: str) -> Path:
        return Path(self.data_dir).joinpath(*parts)

    def resolve(self, value: str | None) -> Path | None:
        """A path from the config, relative to the data folder unless absolute."""
        if not value:
            return None
        p = Path(value)
        return p if p.is_absolute() else self.data_path(value)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ServerConfig:
        known = set(cls.__dataclass_fields__)
        unknown = set(data) - known
        if unknown:
            raise ConfigError(f"Unknown setting {sorted(unknown)[0]!r} in sentry.json.")
        cfg = cls(**data)
        cfg.validate()
        return cfg

    def validate(self) -> None:
        try:
            for item in self.dns_listen:
                parse_hostport(item, 53)
            parse_hostport(self.admin_listen, 8443)
            if self.portal_listen:
                parse_hostport(self.portal_listen, 8080)
        except ValueError as exc:
            raise ConfigError(f"A listen address is not 'IP:port': {exc}") from exc
        try:
            for spec in self.upstreams:
                Upstream.parse(spec)
        except ValueError as exc:
            raise ConfigError(str(exc)) from exc
        if not self.upstreams:
            raise ConfigError("At least one upstream DNS server is needed.")
        try:
            for net in self.allowed_clients:
                ipaddress.ip_network(net, strict=False)
        except ValueError as exc:
            raise ConfigError(f"allowed_clients: {exc}") from exc
        has_tls = bool(self.admin_tls_cert and self.admin_tls_key)
        host, _ = parse_hostport(self.admin_listen, 8443)
        if not has_tls and not ipaddress.ip_address(host).is_loopback and not self.allow_insecure_admin:
            raise ConfigError(
                "The admin console would be reachable from the network without encryption. "
                "Set admin_tls_cert and admin_tls_key (run 'phi-guard-sentry gen-cert'), or listen on 127.0.0.1."
            )


def load_config(path: str | os.PathLike[str]) -> ServerConfig:
    p = Path(path)
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise ConfigError(f"{p} does not exist. Run 'phi-guard-sentry init' first.") from exc
    except ValueError as exc:
        raise ConfigError(f"{p} is not valid JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise ConfigError("sentry.json must be a JSON object.")
    return ServerConfig.from_dict(data)
