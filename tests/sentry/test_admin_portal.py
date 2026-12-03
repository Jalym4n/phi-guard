from __future__ import annotations

import pytest

pytest.importorskip("fastapi")
from fastapi.testclient import TestClient

from phi_guard_sentry.admin.app import create_admin_app
from phi_guard_sentry.config import ServerConfig
from phi_guard_sentry.policy import Policy
from phi_guard_sentry.portal import create_portal_app
from phi_guard_sentry.runtime import Sentry

PASSWORD = "correct horse battery"


@pytest.fixture
def sentry(tmp_path, upstream):
    cfg = ServerConfig(
        data_dir=str(tmp_path / "data"),
        dns_listen=["127.0.0.1:0"],
        upstreams=[f"udp://127.0.0.1:{upstream.port}"],
        admin_listen="127.0.0.1:0",
        admin_tls_cert=None,
        admin_tls_key=None,
        portal_listen="127.0.0.1:0",
    )
    s = Sentry(cfg)
    s.store.set_password(PASSWORD)
    return s


@pytest.fixture
def admin(sentry):
    client = TestClient(create_admin_app(sentry, secure_cookies=False))
    return client


def login(client) -> dict[str, str]:
    r = client.post("/api/login", json={"password": PASSWORD})
    assert r.status_code == 200
    return {"X-CSRF-Token": r.json()["csrf"]}


def test_pages_and_headers(admin):
    r = admin.get("/")
    assert r.status_code == 200 and "phi-guard Sentry" in r.text
    assert "script-src 'self'" in r.headers["content-security-policy"]
    assert r.headers["x-frame-options"] == "DENY" and r.headers["cache-control"] == "no-store"
    assert admin.get("/app.js").headers["content-type"].startswith("text/javascript")
    assert admin.get("/app.css").status_code == 200
    assert admin.get("/docs").status_code == 404 and admin.get("/openapi.json").status_code == 404


def test_login_required_and_lockout(admin, sentry):
    for path in [
        "/api/status",
        "/api/policy",
        "/api/events",
        "/api/summary",
        "/api/requests",
        "/api/verify",
        "/api/exports",
    ]:
        assert admin.get(path).status_code == 401, path
    for _ in range(5):
        assert admin.post("/api/login", json={"password": "wrong password!"}).status_code == 401
    assert (
        admin.post("/api/login", json={"password": PASSWORD}).status_code == 429
    )  # locked out even with the right one
    events = [e["event"] for e in sentry.store.audit.entries()]
    assert events.count("admin_login_failed") == 5


def test_session_cookie_flags_and_csrf(admin):
    r = admin.post("/api/login", json={"password": PASSWORD})
    cookie = r.headers["set-cookie"].lower()
    assert "httponly" in cookie and "samesite=strict" in cookie
    assert admin.get("/api/session").json()["csrf"] == r.json()["csrf"]
    # Changing anything without the CSRF header is refused.
    assert admin.put("/api/policy", json=Policy().to_dict()).status_code == 403
    assert admin.post("/api/logout", headers={"X-CSRF-Token": "nope"}).status_code == 403
    assert admin.post("/api/logout", headers={"X-CSRF-Token": r.json()["csrf"]}).status_code == 200
    assert admin.get("/api/status").status_code == 401


def test_secure_cookie_and_hsts_with_tls(sentry):
    client = TestClient(create_admin_app(sentry, secure_cookies=True), base_url="https://testserver")
    r = client.post("/api/login", json={"password": PASSWORD})
    assert "secure" in r.headers["set-cookie"].lower()
    assert "max-age" in r.headers["strict-transport-security"]


def test_policy_update_applies_live_and_is_audited(admin, sentry):
    h = login(admin)
    assert sentry.engine.decide("api.anthropic.com").action == "block"
    data = admin.get("/api/policy").json()
    data["categories"]["ai_api"] = "allow"
    data["block"] = ["example-ai.test"]
    r = admin.put("/api/policy", json=data, headers=h)
    assert r.status_code == 200 and "ai_api block -> allow" in r.json()["changed"]
    assert sentry.engine.decide("api.anthropic.com").action == "allow"
    assert sentry.engine.decide("example-ai.test").action == "block"
    assert sentry.policy_path.exists()
    entry = [e for e in sentry.store.audit.entries() if e["event"] == "policy_changed"][-1]
    assert "block +example-ai.test" in entry["summary"]
    bad = admin.put("/api/policy", json={"mode": "loud", "allow": ["not a domain"]}, headers=h)
    assert bad.status_code == 422 and len(bad.json()["problems"]) == 2
    assert admin.put("/api/policy", content=b"{", headers={**h, "Content-Type": "application/json"}).status_code == 400
    assert (
        admin.put(
            "/api/policy", json={**data, "groups": [{"name": "G", "networks": ["10.9.0.0/16"]}]}, headers=h
        ).json()["changed"]
        == "groups changed"
    )


def test_check_catalog_status_events(admin, sentry):
    import asyncio

    from dnslib import DNSRecord

    login(admin)
    asyncio.run(sentry.dns.handle(bytes(DNSRecord.question("chatgpt.com").pack()), "10.0.0.5"))
    asyncio.run(sentry.dns.handle(bytes(DNSRecord.question("grammarly.com").pack()), "10.0.0.6"))
    r = admin.get("/api/check", params={"domain": "https://chatgpt.com/c/1", "client": "10.0.0.5"}).json()
    assert r["action"] == "block" and r["domain"] == "chatgpt.com" and "AI chat" in r["explanation"]
    assert admin.get("/api/check", params={"domain": "bad domain"}).status_code == 400
    cat = admin.get("/api/catalog").json()
    assert {c["id"] for c in cat["categories"]} >= {"ai_chat", "ai_api", "dns_bypass"}
    st = admin.get("/api/status").json()
    assert st["stats"]["blocked"] == 1 and st["open_requests"] == 0
    ev = admin.get("/api/events").json()["events"]
    assert {e["domain"] for e in ev} == {"chatgpt.com", "grammarly.com"} and "hash" not in ev[0]
    assert [e["domain"] for e in admin.get("/api/events", params={"action": "block"}).json()["events"]] == [
        "chatgpt.com"
    ]
    assert admin.get("/api/events", params={"q": "gramm"}).json()["events"][0]["domain"] == "grammarly.com"
    assert admin.get("/api/events", params={"limit": 1}).json()["events"].__len__() == 1
    summary = admin.get("/api/summary").json()
    assert summary["actions"] == {"block": 1, "monitor": 1}
    v = admin.get("/api/verify").json()
    assert v["admin_audit"]["ok"] and all(d["ok"] for d in v["decision_logs"])
    assert admin.get("/api/admin-audit").json()["entries"][0]["event"] == "admin_login"


def test_exports_feeds_and_firewall(admin, sentry):
    h = login(admin)
    ex = admin.get("/api/exports").json()
    assert len(ex["formats"]) == 8 and ex["feed_path"].startswith("/feeds/")
    r = admin.get("/api/exports/rpz")
    assert "attachment" in r.headers["content-disposition"] and "chatgpt.com CNAME ." in r.text
    assert admin.get("/api/exports/nope").status_code == 404
    # Feeds need no login, only the secret path.
    anon = TestClient(create_admin_app(sentry, secure_cookies=False))
    assert "*.chatgpt.com" in anon.get(ex["feed_path"] + "domains").text
    assert anon.get(ex["feed_path"] + "phi-guard-ai.rpz").status_code == 404
    assert anon.get(ex["feed_path"] + "rpz.txt").status_code == 200
    assert anon.get("/feeds/wrong/domains").status_code == 404
    assert anon.get(ex["feed_path"] + "zzz").status_code == 404
    new = admin.post("/api/feed-token", headers=h).json()["feed_path"]
    assert new != ex["feed_path"] and anon.get(ex["feed_path"] + "domains").status_code == 404
    fw = admin.post(
        "/api/firewall", json={"format": "nftables", "sentry_ipv4": "10.0.0.2", "lan": ["10.0.0.0/24"]}, headers=h
    )
    assert "table inet phi_guard_sentry" in fw.json()["rules"]
    assert (
        admin.post(
            "/api/firewall", json={"format": "nftables", "sentry_ipv4": "nope", "lan": []}, headers=h
        ).status_code
        == 400
    )


def test_requests_flow_with_phi_scrubbed(admin, sentry):
    portal = TestClient(create_portal_app(sentry))
    r = portal.post(
        "/request",
        data={
            "domain": "https://notebooklm.google.com/x",
            "reason": "Summarise referral, DOB 1950-02-03, call 416-555-0199",
            "contact": "ext 204",
        },
    )
    assert r.status_code == 200 and "notebooklm.google.com" in r.text
    item = sentry.store.requests()[0]
    assert "1950-02-03" not in item["reason"] and "416-555-0199" not in item["reason"]
    assert item["client"].startswith("device-")
    h = login(admin)
    assert admin.get("/api/status").json()["open_requests"] == 1
    assert admin.post(f"/api/requests/{item['id']}", json={"status": "maybe"}, headers=h).status_code == 400
    assert admin.post("/api/requests/nope", json={"status": "approved"}, headers=h).status_code == 404
    assert (
        admin.post(f"/api/requests/{item['id']}", json={"status": "approved", "scope": "Nope"}, headers=h).status_code
        == 400
    )
    ok = admin.post(f"/api/requests/{item['id']}", json={"status": "approved"}, headers=h)
    assert ok.json()["status"] == "approved"
    assert sentry.engine.decide("notebooklm.google.com").action == "allow"
    # A second request, approved for one group only.
    data = sentry.policy.to_dict()
    data.pop("version")
    data["groups"] = [{"name": "Clinical", "networks": ["10.0.20.0/24"]}]
    data["block"] = ["perplexity.ai"]
    sentry.update_policy(Policy.from_dict(data), "test", "x")
    portal.post("/request", data={"domain": "perplexity.ai", "reason": "literature search"})
    item2 = sentry.store.requests()[0]
    admin.post(f"/api/requests/{item2['id']}", json={"status": "approved", "scope": "Clinical"}, headers=h)
    assert sentry.engine.decide("perplexity.ai", "10.0.20.9").action == "allow"
    assert sentry.engine.decide("perplexity.ai", "10.0.0.9").action == "block"
    portal.post("/request", data={"domain": "poe.com", "reason": "x"})
    item3 = sentry.store.requests()[0]
    assert admin.post(f"/api/requests/{item3['id']}", json={"status": "denied"}, headers=h).json()["status"] == "denied"
    assert sentry.engine.decide("poe.com").action == "block"


def test_portal_pages(sentry):
    data = sentry.policy.to_dict()
    data.pop("version")
    data.update(
        organisation="Lakeview <Clinic>",
        approved_tools=[
            {"name": "Clinic AI workstation", "url": "https://10.0.10.5", "note": "Remove patient details first"}
        ],
        groups=[{"name": "Guest", "networks": ["10.0.99.0/24"], "mode": "monitor"}],
    )
    sentry.update_policy(Policy.from_dict(data), "test", "x")
    portal = TestClient(create_portal_app(sentry))
    r = portal.get("/")
    assert r.status_code == 200 and "Lakeview &lt;Clinic&gt;" in r.text and "Clinic AI workstation" in r.text
    assert "default-src 'none'" in r.headers["content-security-policy"] and "<script" not in r.text
    assert "AI chat assistants" in r.text
    blocked = portal.get("/", headers={"host": "chatgpt.com"})
    assert "chatgpt.com is blocked on this network" in blocked.text
    assert "is blocked on this network" not in portal.get("/", headers={"host": "10.0.0.2:8080"}).text
    assert "<strong>blocked</strong>" in portal.get("/check", params={"domain": "claude.ai"}).text
    assert "not blocked" in portal.get("/check", params={"domain": "ontario.ca"}).text
    assert "visits are recorded" in portal.get("/check", params={"domain": "grammarly.com"}).text
    assert "not a domain name" in portal.get("/check", params={"domain": "<script>"}).text
    assert "&lt;script&gt;" in portal.get("/check", params={"domain": "<script>"}).text
    assert portal.get("/portal.css").headers["content-type"].startswith("text/css")
    assert portal.post("/request", data={"domain": "x", "reason": "y"}).status_code == 400
    for _ in range(5):  # the invalid request above does not count against the limit
        assert portal.post("/request", data={"domain": "poe.com", "reason": "y"}).status_code == 200
    assert portal.post("/request", data={"domain": "poe.com", "reason": "y"}).status_code == 429


def test_portal_guest_and_off_notes(tmp_path, upstream):
    from fastapi.testclient import TestClient as TC

    cfg = ServerConfig(
        data_dir=str(tmp_path / "d"),
        upstreams=[f"udp://127.0.0.1:{upstream.port}"],
        admin_tls_cert=None,
        admin_tls_key=None,
        admin_listen="127.0.0.1:0",
    )
    s = Sentry(cfg)
    s.update_policy(Policy(mode="monitor"), "t", "x")
    assert "not blocked yet" in TC(create_portal_app(s)).get("/").text
    s.update_policy(Policy(mode="off"), "t", "x")
    assert "turned off" in TC(create_portal_app(s)).get("/").text
