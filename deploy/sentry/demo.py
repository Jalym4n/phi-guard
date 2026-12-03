"""Start a demo sentry filled with SYNTHETIC activity, for screenshots and trying the console.

    python deploy/sentry/demo.py /tmp/sentry-demo

Nothing here is real: device addresses, requests and activity are invented.
DNS listens on 127.0.0.1:5353, the console on https://127.0.0.1:8443 (password
"demo-password-123"), the staff page on http://127.0.0.1:8080.  Lookups that
are not blocked are forwarded to the upstream given with --upstream
(default 9.9.9.9 over TLS).
"""

from __future__ import annotations

import argparse
import asyncio
import random
from datetime import datetime, timedelta, timezone
from pathlib import Path

from phi_guard_sentry.config import ServerConfig
from phi_guard_sentry.policy import Policy, save_policy
from phi_guard_sentry.runtime import Sentry
from phi_guard_sentry.store import Store
from phi_guard_sentry.tls import generate_self_signed

PASSWORD = "demo-password-123"

POLICY = {
    "organisation": "Lakeview Family Health (demo)",
    "categories": {"ai_writing": "monitor"},
    "approved_tools": [
        {
            "name": "Clinic AI workstation",
            "url": "https://10.0.10.5",
            "note": "Runs on site. Remove patient details first.",
        },
        {
            "name": "phi-guard Studio",
            "url": "",
            "note": "Removes patient details from text and documents before any AI use.",
        },
    ],
    "groups": [
        {
            "name": "AI workstation",
            "networks": ["10.0.10.5/32"],
            "categories": {"ai_api": "allow"},
            "note": "Approved on-site AI",
        },
        {"name": "Clinical staff", "networks": ["10.0.10.0/24", "10.0.20.0/24"]},
        {"name": "Guest Wi-Fi", "networks": ["10.0.99.0/24"], "mode": "monitor"},
    ],
}

TRIES = [
    ("chatgpt.com", 30),
    ("claude.ai", 9),
    ("gemini.google.com", 12),
    ("copilot.microsoft.com", 10),
    ("api.openai.com", 6),
    ("perplexity.ai", 5),
    ("otter.ai", 4),
    ("grammarly.com", 14),
    ("chatpdf.com", 3),
    ("meta.ai", 2),
    ("dns.google", 3),
    ("mask.icloud.com", 8),
    ("poe.com", 1),
]


def seed(sentry: Sentry, days: int = 7) -> None:
    rnd = random.Random(7)
    devices = [f"10.0.20.{n}" for n in (11, 14, 23, 31, 42)] + ["10.0.10.5", "10.0.99.17", "10.0.99.40"]
    names = [n for n, w in TRIES for _ in range(w)]
    now = datetime.now(timezone.utc)
    events = []
    for _ in range(420):
        name = rnd.choice(names)
        ip = rnd.choice(devices)
        if name == "api.openai.com" and rnd.random() < 0.7:
            ip = "10.0.10.5"
        when = now - timedelta(days=rnd.randrange(days), minutes=rnd.randrange(60 * 9), hours=rnd.randrange(3))
        when = min(when, now)
        e = sentry.events.record(
            sentry.engine.decide(name, ip), name, rnd.choice(["A", "A", "AAAA", "HTTPS"]), ip, sentry.policy.client_ids
        )
        e["ts"] = when.isoformat(timespec="seconds")
        events.append(e)
    # Rewrite the day files in time order with the synthetic timestamps.
    for path in sentry.events.files():
        path.unlink()
    sentry.events._chain.clear()
    sentry.events.recent.clear()
    events.sort(key=lambda e: e["ts"])
    sentry.events._write(events)
    sentry.store.add_request(
        "notebooklm.google.com", "Summarise the new diabetes guideline PDF for the team", "ext 204", "device-a1b2c3d4e5"
    )
    sentry.store.add_request(
        "chatpdf.com", "Read a referral for Mrs Jane Whitfield, DOB 1950-02-03", "", "device-9f8e7d6c5b"
    )


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("data_dir")
    ap.add_argument("--upstream", default="tls://9.9.9.9#dns.quad9.net")
    args = ap.parse_args()
    data = Path(args.data_dir)
    cfg = ServerConfig(
        data_dir=str(data),
        dns_listen=["127.0.0.1:5353"],
        upstreams=[args.upstream],
        admin_listen="127.0.0.1:8443",
        portal_listen="127.0.0.1:8080",
    )
    generate_self_signed(data / "tls" / "admin.crt", data / "tls" / "admin.key", ["127.0.0.1", "localhost"])
    save_policy(Policy.from_dict(POLICY), data / "policy.json")
    Store(data).set_password(PASSWORD)
    sentry = Sentry(cfg)
    seed(sentry)
    print(f"Demo sentry: console https://127.0.0.1:8443 (password {PASSWORD}), staff page http://127.0.0.1:8080")
    asyncio.run(sentry.run())


if __name__ == "__main__":
    main()
