"""Command line for phi-guard Sentry.

phi-guard-sentry init --dir /var/lib/phi-guard-sentry --host sentry.clinic.lan --host 10.0.0.2
phi-guard-sentry run
phi-guard-sentry check chatgpt.com --client 10.0.20.15
phi-guard-sentry export rpz --out phi-guard-ai.rpz
phi-guard-sentry firewall nftables --sentry 10.0.0.2 --lan 10.0.0.0/24
phi-guard-sentry verify-log
"""

from __future__ import annotations

import argparse
import asyncio
import getpass
import json
import logging
import os
import secrets
import sys
from pathlib import Path

from . import __version__
from .catalog import CATALOG_REVIEWED, CATEGORIES
from .config import ConfigError, ServerConfig, load_config
from .exports import FORMATS, export
from .firewall import FIREWALL_FORMATS, FirewallInput, firewall_rules
from .policy import Policy, PolicyEngine, PolicyError, load_policy, save_policy

DEFAULT_CONFIG = "/etc/phi-guard-sentry/sentry.json"


def _config_path(args: argparse.Namespace) -> Path:
    return Path(args.config or os.environ.get("PHI_GUARD_SENTRY_CONFIG") or DEFAULT_CONFIG)


def _engine(args: argparse.Namespace) -> PolicyEngine:
    """The configured policy if there is one, else the built-in defaults."""
    path = _config_path(args)
    if path.exists():
        cfg = load_config(path)
        return PolicyEngine(load_policy(cfg.data_path("policy.json")))
    if args.config:
        raise ConfigError(f"{path} does not exist.")
    return PolicyEngine(Policy())


def _random_password() -> str:
    words = secrets.token_urlsafe(18)
    return "-".join(words[i : i + 6] for i in range(0, 24, 6))


def cmd_init(args: argparse.Namespace) -> int:
    from .store import Store
    from .tls import generate_self_signed

    cfg_path = _config_path(args)
    if cfg_path.exists() and not args.force:
        print(f"{cfg_path} already exists. Use --force to overwrite it.", file=sys.stderr)
        return 1
    data_dir = Path(args.dir).resolve()
    cfg = ServerConfig(data_dir=str(data_dir))
    if args.dns_port != 53:
        cfg.dns_listen = [f"0.0.0.0:{args.dns_port}", f"[::]:{args.dns_port}"]
    if args.upstream:
        cfg.upstreams = args.upstream
    cfg.validate()
    store = Store(data_dir)
    store.key()
    generate_self_signed(data_dir / "tls" / "admin.crt", data_dir / "tls" / "admin.key", args.host or ["localhost"])
    policy_path = data_dir / "policy.json"
    if not policy_path.exists():
        save_policy(Policy(organisation=args.organisation or ""), policy_path)
    cfg_path.parent.mkdir(parents=True, exist_ok=True)
    cfg_path.write_text(json.dumps(cfg.to_dict(), indent=2) + "\n", encoding="utf-8")
    password = None
    if not store.has_password():
        password = _random_password()
        store.set_password(password)
    store.audit.append("initialised", actor="cli")
    print(f"Configuration written to {cfg_path}")
    print(f"Data folder: {data_dir}")
    if password:
        print("\nAdmin password (shown once; change it with 'phi-guard-sentry set-password'):")
        print(f"    {password}\n")
    host = (args.host or ["localhost"])[0]
    print(f"Next: run 'phi-guard-sentry run --config {cfg_path}', then open https://{host}:8443")
    return 0


def cmd_run(args: argparse.Namespace) -> int:
    from .runtime import Sentry

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    cfg = load_config(_config_path(args))
    sentry = Sentry(cfg)
    try:
        asyncio.run(sentry.run())
    except PermissionError:
        print(
            "Permission denied opening port 53. Run as root, in Docker, or grant CAP_NET_BIND_SERVICE.", file=sys.stderr
        )
        return 1
    return 0


def cmd_set_password(args: argparse.Namespace) -> int:
    from .store import Store

    cfg = load_config(_config_path(args))
    store = Store(cfg.data_dir)
    if args.random:
        password = _random_password()
        print(f"New admin password: {password}")
    else:
        password = getpass.getpass("New admin password (12+ characters): ")
        if getpass.getpass("Again: ") != password:
            print("The passwords do not match.", file=sys.stderr)
            return 1
    try:
        store.set_password(password)
    except ValueError as exc:
        print(exc, file=sys.stderr)
        return 1
    store.audit.append("password_changed", actor="cli")
    print("Password changed. Existing sessions end when the sentry restarts.")
    return 0


def cmd_check(args: argparse.Namespace) -> int:
    from .domains import normalize_rule

    engine = _engine(args)
    name = normalize_rule(args.domain)
    d = engine.decide(name, args.client)
    print(d.explain(name))
    return 2 if d.blocks else 0


def cmd_categories(args: argparse.Namespace) -> int:
    print(f"AI service catalogue, reviewed {CATALOG_REVIEWED}\n")
    for c in CATEGORIES:
        print(f"{c.id:<15} {c.default_action:<8} {len(c.domains):>3} entries  {c.name}")
        if args.verbose:
            print("    " + " ".join(c.domains))
    return 0


def cmd_export(args: argparse.Namespace) -> int:
    _, text = export(_engine(args), args.format)
    if args.out:
        Path(args.out).write_text(text, encoding="utf-8")
        print(f"Wrote {args.out}")
    else:
        sys.stdout.write(text)
    return 0


def cmd_firewall(args: argparse.Namespace) -> int:
    inp = FirewallInput(args.sentry, args.lan, args.sentry6, not args.no_doh_ips)
    sys.stdout.write(firewall_rules(args.format, inp))
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    from .eventlog import EventLog
    from .store import Store

    cfg = load_config(_config_path(args))
    store = Store(cfg.data_dir)
    bad = 0
    for r in EventLog(cfg.data_path("logs"), store.key()).verify():
        print(
            f"{'OK     ' if r['ok'] else 'BROKEN '} {r['file']}" + ("" if r["ok"] else f" (line {r['first_bad_line']})")
        )
        bad += not r["ok"]
    ok, line = store.audit.verify()
    print(f"{'OK     ' if ok else 'BROKEN '} admin-audit.jsonl" + ("" if ok else f" (line {line})"))
    return 0 if ok and not bad else 1


def cmd_stats(args: argparse.Namespace) -> int:
    from .eventlog import EventLog
    from .store import Store

    cfg = load_config(_config_path(args))
    summary = EventLog(cfg.data_path("logs"), Store(cfg.data_dir).key()).summary(args.days)
    print(json.dumps(summary, indent=2))
    return 0


def cmd_gen_cert(args: argparse.Namespace) -> int:
    from .tls import generate_self_signed

    out = Path(args.out_dir)
    generate_self_signed(out / "admin.crt", out / "admin.key", args.host)
    print(f"Wrote {out / 'admin.crt'} and {out / 'admin.key'}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="phi-guard-sentry", description="Network-wide control of AI sites and APIs.")
    p.add_argument("--version", action="version", version=f"phi-guard-sentry {__version__}")
    p.add_argument("--config", help=f"path to sentry.json (default: $PHI_GUARD_SENTRY_CONFIG or {DEFAULT_CONFIG})")
    sub = p.add_subparsers(dest="command", required=True)

    s = sub.add_parser("init", help="create the configuration, data folder, certificate and admin password")
    s.add_argument("--dir", default="/var/lib/phi-guard-sentry", help="data folder")
    s.add_argument("--host", action="append", help="name or IP of this machine, for the admin certificate (repeat)")
    s.add_argument("--organisation", help="shown on the staff page")
    s.add_argument("--upstream", action="append", help="upstream DNS server, e.g. tls://9.9.9.9#dns.quad9.net (repeat)")
    s.add_argument("--dns-port", type=int, default=53)
    s.add_argument("--force", action="store_true")
    s.set_defaults(func=cmd_init)

    s = sub.add_parser("run", help="start the DNS service, admin console and staff page")
    s.set_defaults(func=cmd_run)

    s = sub.add_parser("set-password", help="change the admin password")
    s.add_argument("--random", action="store_true", help="generate and print a strong password")
    s.set_defaults(func=cmd_set_password)

    s = sub.add_parser("check", help="explain what happens to a name (exit code 2 if blocked)")
    s.add_argument("domain")
    s.add_argument("--client", help="device IP address, to apply its group")
    s.set_defaults(func=cmd_check)

    s = sub.add_parser("categories", help="list the AI service categories")
    s.add_argument("-v", "--verbose", action="store_true")
    s.set_defaults(func=cmd_categories)

    s = sub.add_parser("export", help="block list for an existing DNS server or firewall")
    s.add_argument("format", choices=list(FORMATS))
    s.add_argument("--out")
    s.set_defaults(func=cmd_export)

    s = sub.add_parser("firewall", help="firewall rules that stop devices going around the sentry")
    s.add_argument("format", choices=list(FIREWALL_FORMATS))
    s.add_argument("--sentry", required=True, help="the sentry's IPv4 address")
    s.add_argument("--sentry6", help="the sentry's IPv6 address")
    s.add_argument("--lan", action="append", required=True, help="a local network, e.g. 10.0.0.0/24 (repeat)")
    s.add_argument("--no-doh-ips", action="store_true", help="do not block public DNS-over-HTTPS server addresses")
    s.set_defaults(func=cmd_firewall)

    s = sub.add_parser("verify-log", help="check the decision logs and admin audit log for tampering")
    s.set_defaults(func=cmd_verify)

    s = sub.add_parser("stats", help="summary of AI lookups")
    s.add_argument("--days", type=int, default=7)
    s.set_defaults(func=cmd_stats)

    s = sub.add_parser("gen-cert", help="make a new self-signed certificate for the admin console")
    s.add_argument("--out-dir", required=True)
    s.add_argument("--host", action="append", required=True)
    s.set_defaults(func=cmd_gen_cert)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return int(args.func(args))
    except (ConfigError, PolicyError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
