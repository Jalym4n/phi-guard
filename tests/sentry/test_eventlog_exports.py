from __future__ import annotations

import json
import re
from datetime import datetime, timedelta, timezone

import pytest
from dnslib import DNSRecord

from phi_guard_sentry.eventlog import EventLog, Stats
from phi_guard_sentry.exports import FORMATS, export
from phi_guard_sentry.firewall import DOH_IPV4, FIREWALL_FORMATS, FirewallInput, firewall_rules
from phi_guard_sentry.policy import Policy, PolicyEngine


def test_client_labels(tmp_path):
    log = EventLog(tmp_path, key=b"a" * 32)
    assert log.client_label("10.0.0.5", "ip") == "10.0.0.5"
    pseud = log.client_label("10.0.0.5", "pseudonym")
    assert re.fullmatch(r"device-[0-9a-f]{10}", pseud or "")
    assert pseud == log.client_label("10.0.0.5", "pseudonym")
    assert pseud != log.client_label("10.0.0.6", "pseudonym")
    assert pseud != EventLog(tmp_path, key=b"b" * 32).client_label("10.0.0.5", "pseudonym")
    assert log.client_label("10.0.0.5", "none") is None
    assert log.client_label(None, "ip") is None


def test_background_writer_summary_and_tamper(tmp_path):
    engine = PolicyEngine(Policy())
    log = EventLog(tmp_path, key=b"a" * 32)
    log.start()
    for i in range(30):
        name = "chatgpt.com" if i % 3 else "grammarly.com"
        log.record(engine.decide(name), name, "A", f"10.0.0.{i % 4}", "ip")
    log.flush()
    s = log.summary(days=7)
    assert s["actions"] == {"block": 20, "monitor": 10}
    assert s["top_domains"][0] == ["chatgpt.com", 20] or s["top_domains"][0] == ("chatgpt.com", 20)
    assert len(s["per_day"]) == 7 and len(s["top_devices"]) == 4
    assert len(log.recent) == 30
    assert all(v["ok"] for v in log.verify())
    log.stop()
    # Tamper with one line: verification names it.
    path = log.files()[0]
    lines = path.read_text().splitlines()
    entry = json.loads(lines[4])
    entry["action"] = "allow"
    lines[4] = json.dumps(entry)
    path.write_text("\n".join(lines) + "\n")
    result = EventLog(tmp_path, key=b"a" * 32).verify()
    assert result[0]["ok"] is False and result[0]["first_bad_line"] == 5


def test_chain_continues_after_restart(tmp_path):
    engine = PolicyEngine(Policy())
    EventLog(tmp_path, key=b"a" * 32).record(engine.decide("claude.ai"), "claude.ai", "A", None, "none")
    log2 = EventLog(tmp_path, key=b"a" * 32)
    log2.record(engine.decide("claude.ai"), "claude.ai", "A", None, "none")
    lines = [json.loads(x) for x in log2.files()[0].read_text().splitlines()]
    assert [x["seq"] for x in lines] == [1, 2] and lines[0]["client"] is None
    assert all(v["ok"] for v in log2.verify())


def test_prune_old_files(tmp_path):
    log = EventLog(tmp_path, key=b"a" * 32, retention_days=30)
    old = datetime.now(timezone.utc).date() - timedelta(days=45)
    log.path_for(old).write_text("")
    (tmp_path / "decisions-notadate.jsonl").write_text("")
    log.path_for(datetime.now(timezone.utc).date()).write_text("")
    assert log.prune() == [log.path_for(old).name]
    assert EventLog(tmp_path, key=b"a" * 32, retention_days=0).prune() == []


def test_entries_skip_bad_json(tmp_path):
    log = EventLog(tmp_path, key=b"a" * 32)
    log.path_for(datetime.now(timezone.utc).date()).write_text('{"action":"block"}\nnot json\n\n')
    assert list(log.entries()) == [{"action": "block"}]


def test_stats_dict():
    s = Stats()
    s.by_category["ai_chat"] += 2
    d = s.to_dict()
    assert d["by_category"] == {"ai_chat": 2} and d["uptime_s"] >= 0


ENGINE = PolicyEngine(
    Policy.from_dict({"categories": {"ai_api": "allow"}, "allow": ["chat.deepseek.com"], "block": ["example-ai.test"]})
)


@pytest.mark.parametrize("fmt", list(FORMATS))
def test_every_export_builds(fmt):
    filename, text = export(ENGINE, fmt)
    assert filename == FORMATS[fmt][0]
    plain = text.replace("\\.", ".")
    assert "chatgpt.com" in plain and "example-ai.test" in plain
    if fmt != "domains":
        assert "phi-guard Sentry" in text


def test_rpz_is_a_valid_zone_with_passthru():
    _, text = export(ENGINE, "rpz")
    assert "chatgpt.com CNAME ." in text and "*.chatgpt.com CNAME ." in text
    assert "api.openai.com CNAME rpz-passthru." in text
    assert "chat.deepseek.com CNAME rpz-passthru." in text
    from dnslib import RR

    body = "\n".join(line for line in text.splitlines() if line and not line.startswith(";"))
    records = RR.fromZone(body, origin="phi-guard-ai.")
    assert len(records) > 100


def test_format_specific_details():
    assert '"api.openai.com." always_transparent' in export(ENGINE, "unbound")[1]
    assert '"chatgpt.com." always_null' in export(ENGINE, "unbound")[1]
    assert '"mask.icloud.com." always_nxdomain' in export(ENGINE, "unbound")[1]
    dm = export(ENGINE, "dnsmasq")[1]
    assert (
        "address=/chatgpt.com/0.0.0.0" in dm
        and "server=/api.openai.com/#" in dm
        and "address=/mask.icloud.com/\n" in dm
    )
    nx = PolicyEngine(Policy(block_response="nxdomain"))
    assert '"chatgpt.com." always_nxdomain' in export(nx, "unbound")[1]
    assert "address=/chatgpt.com/\n" in export(nx, "dnsmasq")[1]
    ab = export(ENGINE, "adblock")[1]
    assert "||chatgpt.com^" in ab and "@@||api.openai.com^" in ab
    full = PolicyEngine(Policy())
    assert "/(^|\\.)bedrock-runtime\\.[a-z0-9-]*\\.amazonaws\\.com$/" in export(full, "adblock")[1]
    rx = export(full, "regex")[1]
    pattern = next(line for line in rx.splitlines() if "chatgpt" in line)
    assert re.search(pattern, "ab.chatgpt.com") and not re.search(pattern, "notchatgpt.com")
    assert "bedrock-runtime.*.amazonaws.com" in export(full, "rpz")[1]  # listed as a note
    ps = export(ENGINE, "windows-dns")[1]
    assert "Add-DnsServerQueryResolutionPolicy -Name 'phiguard-ai_chat-1'".replace("_", "-") in ps
    assert "-Action ALLOW" in ps and "api.openai.com,*.api.openai.com" in ps
    hosts = export(full, "hosts")[1]
    assert "0.0.0.0 chatgpt.com" in hosts and "0.0.0.0 www.chatgpt.com" in hosts
    dom = export(full, "domains")[1]
    assert not any(line.startswith("#") for line in dom.splitlines()) and "*.chatgpt.com" in dom
    with pytest.raises(ValueError):
        export(full, "nope")


def test_export_contains_no_allowed_categories():
    rules = dict(ENGINE.export_plan()[0])
    assert "grammarly.com" not in rules  # monitor, not block
    assert "api.anthropic.com" not in rules  # ai_api allowed


@pytest.mark.parametrize("fmt", list(FIREWALL_FORMATS))
def test_firewall_formats(fmt):
    inp = FirewallInput(sentry_ipv4="10.0.0.2", lan=["10.0.0.0/24", "fd00::/64"], sentry_ipv6="fd00::2")
    text = firewall_rules(fmt, inp)
    assert "10.0.0.2" in text and "REVIEW" in text.upper()
    assert DOH_IPV4[0] in text
    assert "853" in text


def test_firewall_nft_details_and_validation():
    text = firewall_rules("nftables", FirewallInput("10.0.0.2", ["10.0.0.0/24"], block_doh_ips=False))
    assert "ip saddr { 10.0.0.0/24 } udp dport { 53, 853 } reject" in text
    assert "doh_v4" not in text and "ip6 saddr" not in text
    ipt = firewall_rules("iptables", FirewallInput("10.0.0.2", ["10.0.0.0/24"]))
    assert ipt.splitlines()[-1].startswith("iptables -I FORWARD -s 10.0.0.2")  # inserted last = first rule
    for bad in [("fd00::1", ["10.0.0.0/24"], None), ("10.0.0.2", [], None), ("10.0.0.2", ["10.0.0.0/24"], "10.0.0.3")]:
        with pytest.raises(ValueError):
            FirewallInput(bad[0], bad[1], bad[2])
    with pytest.raises(ValueError):
        firewall_rules("cisco", FirewallInput("10.0.0.2", ["10.0.0.0/24"]))


def test_block_reply_roundtrip_with_dnslib():
    # Sanity: the question helper used across tests produces parseable packets.
    assert DNSRecord.parse(bytes(DNSRecord.question("x.example").pack())).q.qname == "x.example."
