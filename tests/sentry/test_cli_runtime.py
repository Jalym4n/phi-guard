from __future__ import annotations

import asyncio
import json
import socket
import ssl
import time
import urllib.request

import pytest
from dnslib import DNSRecord

from phi_guard_sentry import cli
from phi_guard_sentry.config import ConfigError, ServerConfig, load_config, parse_hostport
from phi_guard_sentry.runtime import Sentry
from phi_guard_sentry.store import Store


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def test_init_writes_everything(tmp_path, capsys):
    cfg_path = tmp_path / "etc" / "sentry.json"
    rc = cli.main(
        [
            "--config",
            str(cfg_path),
            "init",
            "--dir",
            str(tmp_path / "data"),
            "--host",
            "10.0.0.2",
            "--host",
            "sentry.lan",
            "--organisation",
            "Lakeview",
            "--dns-port",
            "5353",
        ]
    )
    out = capsys.readouterr().out
    assert rc == 0 and "Admin password" in out
    password = out.split("Admin password")[1].splitlines()[1].strip()
    cfg = load_config(cfg_path)
    assert cfg.dns_listen == ["0.0.0.0:5353", "[::]:5353"]
    store = Store(cfg.data_dir)
    assert store.check_password(password) and not store.check_password("nope")
    assert (tmp_path / "data" / "tls" / "admin.crt").exists()
    assert oct((tmp_path / "data" / "tls" / "admin.key").stat().st_mode & 0o777) == "0o600"
    assert oct((tmp_path / "data" / "secret.key").stat().st_mode & 0o777) == "0o600"
    assert json.loads((tmp_path / "data" / "policy.json").read_text())["organisation"] == "Lakeview"
    assert cli.main(["--config", str(cfg_path), "init", "--dir", str(tmp_path / "data")]) == 1  # will not overwrite
    from cryptography import x509

    cert = x509.load_pem_x509_certificate((tmp_path / "data" / "tls" / "admin.crt").read_bytes())
    san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    assert "sentry.lan" in san.get_values_for_type(x509.DNSName)


def test_check_export_firewall_categories(tmp_path, capsys):
    assert cli.main(["check", "chatgpt.com"]) == 2
    assert "blocked" in capsys.readouterr().out
    assert cli.main(["check", "example.com"]) == 0
    assert cli.main(["categories", "-v"]) == 0 and "ai_chat" in capsys.readouterr().out
    out = tmp_path / "x.rpz"
    assert cli.main(["export", "rpz", "--out", str(out)]) == 0 and "CNAME ." in out.read_text()
    capsys.readouterr()
    assert cli.main(["export", "domains"]) == 0 and "*.claude.ai" in capsys.readouterr().out
    assert cli.main(["firewall", "routeros", "--sentry", "10.0.0.2", "--lan", "10.0.0.0/24"]) == 0
    assert "/ip firewall filter" in capsys.readouterr().out
    assert cli.main(["firewall", "nftables", "--sentry", "nope", "--lan", "10.0.0.0/24"]) == 1
    assert cli.main(["--config", str(tmp_path / "missing.json"), "check", "x.com"]) == 1
    assert cli.main(["check", "not a domain"]) == 1


def test_config_validation(tmp_path):
    with pytest.raises(ConfigError, match="without encryption"):
        ServerConfig(admin_listen="0.0.0.0:8443", admin_tls_cert=None, admin_tls_key=None).validate()
    ServerConfig(
        admin_listen="0.0.0.0:8443", admin_tls_cert=None, admin_tls_key=None, allow_insecure_admin=True
    ).validate()
    ServerConfig(admin_listen="127.0.0.1:8443", admin_tls_cert=None, admin_tls_key=None).validate()
    for bad in [
        {"dns_listen": ["nope"]},
        {"upstreams": ["dns.google"]},
        {"upstreams": []},
        {"allowed_clients": ["x"]},
        {"surprise": 1},
    ]:
        with pytest.raises(ConfigError):
            ServerConfig.from_dict(bad)
    p = tmp_path / "c.json"
    p.write_text("[]")
    with pytest.raises(ConfigError):
        load_config(p)
    p.write_text("{")
    with pytest.raises(ConfigError):
        load_config(p)
    with pytest.raises(ConfigError):
        load_config(tmp_path / "none.json")
    assert parse_hostport("[::]:53", 1) == ("::", 53) and parse_hostport("10.0.0.1", 9) == ("10.0.0.1", 9)
    assert ServerConfig(data_dir="/d").resolve("tls/a") == ServerConfig(data_dir="/d").data_path("tls", "a")
    assert ServerConfig().resolve(None) is None


def test_store_passwords_and_feed(tmp_path):
    s = Store(tmp_path)
    assert not s.has_password() and not s.check_password("anything at all")
    with pytest.raises(ValueError):
        s.set_password("short")
    first = s.feed_token()
    assert first == s.feed_token() and s.rotate_feed_token() != first
    with pytest.raises(ValueError):
        s.decide_request("x", "maybe")
    assert s.decide_request("x", "approved") is None
    (tmp_path / "requests.json").write_text("{bad")
    assert s.requests() == []
    (tmp_path / "secret.key").write_bytes(b"short")
    with pytest.raises(ValueError):
        Store(tmp_path).key()


def test_full_service_runs_end_to_end(tmp_path, upstream, capsys):
    """Start the real service (DNS + HTTPS admin + staff page) on free ports and use all three."""
    cfg_path = tmp_path / "sentry.json"
    assert cli.main(["--config", str(cfg_path), "init", "--dir", str(tmp_path / "data"), "--host", "127.0.0.1"]) == 0
    password = capsys.readouterr().out.split("Admin password")[1].splitlines()[1].strip()
    cfg = load_config(cfg_path)
    dns_port, admin_port, portal_port = free_port(), free_port(), free_port()
    cfg.dns_listen = [f"127.0.0.1:{dns_port}"]
    cfg.upstreams = [f"udp://127.0.0.1:{upstream.port}"]
    cfg.admin_listen = f"127.0.0.1:{admin_port}"
    cfg.portal_listen = f"127.0.0.1:{portal_port}"
    sentry = Sentry(cfg)

    async def scenario():
        task = asyncio.create_task(sentry.run())
        loop = asyncio.get_running_loop()

        def client_side():
            deadline = time.time() + 10
            while time.time() < deadline:
                try:
                    socket.create_connection(("127.0.0.1", admin_port), timeout=0.2).close()
                    socket.create_connection(("127.0.0.1", portal_port), timeout=0.2).close()
                    break
                except OSError:
                    time.sleep(0.1)
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.settimeout(3)
                s.sendto(bytes(DNSRecord.question("api.openai.com").pack()), ("127.0.0.1", dns_port))
                dns_answer = DNSRecord.parse(s.recv(4096))
            ctx = ssl.create_default_context(cafile=str(tmp_path / "data" / "tls" / "admin.crt"))
            req = urllib.request.Request(
                f"https://127.0.0.1:{admin_port}/api/login",
                data=json.dumps({"password": password}).encode(),
                headers={"Content-Type": "application/json"},
            )
            with urllib.request.urlopen(req, context=ctx, timeout=5) as r:
                login_status = r.status
            with urllib.request.urlopen(f"http://127.0.0.1:{portal_port}/", timeout=5) as r:
                portal = r.read().decode()
            return dns_answer, login_status, portal

        result = await loop.run_in_executor(None, client_side)
        sentry.reload()
        sentry.stop()
        await asyncio.wait_for(task, 10)
        return result

    dns_answer, login_status, portal = asyncio.run(scenario())
    assert str(dns_answer.rr[0].rdata) == "0.0.0.0"
    assert login_status == 200
    assert "Why don't AI sites open here?" in portal
    events = [e["event"] for e in sentry.store.audit.entries()]
    assert events[-1] == "sentry_stopped" and "sentry_started" in events and "admin_login" in events
    assert cli.main(["--config", str(cfg_path), "verify-log"]) == 0
    assert "OK" in capsys.readouterr().out
    assert cli.main(["--config", str(cfg_path), "stats", "--days", "2"]) == 0
    assert '"block": 1' in capsys.readouterr().out
    assert cli.main(["--config", str(cfg_path), "check", "api.openai.com"]) == 2


def test_set_password_and_gen_cert(tmp_path, capsys, monkeypatch):
    cfg_path = tmp_path / "sentry.json"
    cli.main(["--config", str(cfg_path), "init", "--dir", str(tmp_path / "data")])
    assert cli.main(["--config", str(cfg_path), "set-password", "--random"]) == 0
    new = capsys.readouterr().out.split("New admin password: ")[1].split()[0]
    assert Store(tmp_path / "data").check_password(new)
    answers = iter(["a long enough password", "different password!!"])
    monkeypatch.setattr("getpass.getpass", lambda prompt="": next(answers))
    assert cli.main(["--config", str(cfg_path), "set-password"]) == 1
    answers = iter(["short", "short"])
    assert cli.main(["--config", str(cfg_path), "set-password"]) == 1
    answers = iter(["a long enough password", "a long enough password"])
    assert cli.main(["--config", str(cfg_path), "set-password"]) == 0
    assert cli.main(["gen-cert", "--out-dir", str(tmp_path / "c"), "--host", "::1"]) == 0
    assert (tmp_path / "c" / "admin.crt").exists()
    # Tampering is reported by verify-log.
    audit = tmp_path / "data" / "admin-audit.jsonl"
    audit.write_text(audit.read_text().replace("cli", "CLI", 1))
    assert cli.main(["--config", str(cfg_path), "verify-log"]) == 1
