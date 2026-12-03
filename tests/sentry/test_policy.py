from __future__ import annotations

import json

import pytest

from phi_guard_sentry.catalog import CATEGORIES, SIGNAL_DOMAINS
from phi_guard_sentry.domains import DomainError, DomainSet, is_valid_rule, normalize_name, normalize_rule
from phi_guard_sentry.policy import Policy, PolicyEngine, PolicyError, load_policy, save_policy

# Everyday clinic and business names that must never be caught by the AI lists.
NEVER_BLOCKED = """
google.com www.google.com mail.google.com docs.google.com drive.google.com accounts.google.com
www.googleapis.com storage.googleapis.com fonts.googleapis.com oauth2.googleapis.com
microsoft.com login.microsoftonline.com outlook.office365.com outlook.office.com teams.microsoft.com
www.office.com m365.cloud.microsoft graph.microsoft.com windowsupdate.com update.microsoft.com
www.bing.com apple.com www.icloud.com p23-contacts.icloud.com gs.apple.com mesu.apple.com
github.com api.github.com raw.githubusercontent.com objects.githubusercontent.com
s3.amazonaws.com ec2.ca-central-1.amazonaws.com dynamodb.us-east-1.amazonaws.com
portal.azure.com management.azure.com blob.core.windows.net
zoom.us teams.live.com webex.com ontario.ca www.ontario.ca health.gov.on.ca canada.ca
oscar-emr.com accuroemr.com telushealth.com epic.com oracle.com cerner.com cognisantmd.com
srfax.com efax.com ringcentral.com docusign.net adobe.com acrobat.adobe.com
wikipedia.org uptodate.com pubmed.ncbi.nlm.nih.gov cdc.gov who.int cma.ca cpso.on.ca
x.com twitter.com facebook.com instagram.com linkedin.com youtube.com amazon.ca
openai-news.example.org notopenai.com chatgptx.example.com
""".split()

MUST_BLOCK = """
chatgpt.com ab.chatgpt.com cdn.oaistatic.com chat.openai.com claude.ai www.claude.ai
gemini.google.com copilot.microsoft.com perplexity.ai www.perplexity.ai meta.ai grok.com chat.deepseek.com
api.openai.com api.anthropic.com generativelanguage.googleapis.com us-central1-aiplatform.googleapis.com
myresource.openai.azure.com bedrock-runtime.ca-central-1.amazonaws.com api.mistral.ai openrouter.ai
api.individual.githubcopilot.com api2.cursor.sh otter.ai app.fireflies.ai poe.com huggingface.co
dns.google cloudflare-dns.com mozilla.cloudflare-dns.com use-application-dns.net mask.icloud.com
""".split()


def test_normalize():
    assert normalize_name("ChatGPT.COM.") == "chatgpt.com"
    assert normalize_rule("https://chatgpt.com/c/123") == "chatgpt.com"
    assert normalize_rule("*.openai.com") == "openai.com"
    assert normalize_name("bücher.example") == "xn--bcher-kva.example"
    for bad in ["", "com", "*.com", "exa mple.com", "*.*", "foo.*", "-bad.com", "a" * 64 + ".com"]:
        with pytest.raises(DomainError):
            normalize_rule(bad)
    assert is_valid_rule("bedrock-runtime.*.amazonaws.com")
    assert not is_valid_rule("foo.*.*")


def test_domainset_most_specific_wins():
    ds = DomainSet([("openai.com", "chat"), ("api.openai.com", "api"), ("*-aiplatform.googleapis.com", "vertex")])
    assert ds.match("x.api.openai.com").value == "api"  # type: ignore[union-attr]
    assert ds.match("openai.com").value == "chat"  # type: ignore[union-attr]
    assert ds.match("notopenai.com") is None
    assert ds.match("europe-west4-aiplatform.googleapis.com").value == "vertex"  # type: ignore[union-attr]
    assert ds.match("storage.googleapis.com") is None
    assert len(ds) == 3 and "openai.com" in ds and "*-aiplatform.googleapis.com" in ds


def test_catalog_is_well_formed():
    seen: dict[str, str] = {}
    for cat in CATEGORIES:
        assert cat.default_action in ("allow", "monitor", "block")
        for d in cat.domains:
            assert is_valid_rule(d), d
            assert d not in seen, f"{d} is in {seen.get(d)} and {cat.id}"
            seen[d] = cat.id
    for sig in SIGNAL_DOMAINS:
        assert seen[sig] == "dns_bypass"


@pytest.mark.parametrize("name", NEVER_BLOCKED)
def test_everyday_names_are_not_matched(name):
    assert PolicyEngine(Policy()).decide(name, "10.0.0.5").action == "none"


@pytest.mark.parametrize("name", MUST_BLOCK)
def test_ai_names_are_blocked_by_default(name):
    assert PolicyEngine(Policy()).decide(name, "10.0.0.5").action == "block"


def test_signals_and_monitor_default():
    e = PolicyEngine(Policy())
    assert e.decide("mask.icloud.com").signal
    assert not e.decide("chatgpt.com").signal
    assert e.decide("grammarly.com").action == "monitor"


def _policy() -> Policy:
    return Policy.from_dict(
        {
            "allow": ["api.openai.com"],
            "block": ["example-ai.test"],
            "groups": [
                {
                    "name": "AI workstation",
                    "networks": ["10.0.10.5/32"],
                    "categories": {"ai_api": "allow"},
                    "block": ["api.mistral.ai"],
                },
                {"name": "Clinical", "networks": ["10.0.10.0/24"], "allow": ["claude.ai"]},
                {"name": "Guest", "networks": ["10.0.99.0/24", "fd00:99::/64"], "mode": "monitor"},
                {"name": "Servers", "networks": ["10.0.50.0/24"], "mode": "off"},
            ],
        }
    )


def test_layers_and_groups():
    e = PolicyEngine(_policy())
    # Most specific network wins: the workstation is also inside "Clinical".
    assert e.group_for("10.0.10.5").name == "AI workstation"  # type: ignore[union-attr]
    assert e.group_for("10.0.10.6").name == "Clinical"  # type: ignore[union-attr]
    assert e.group_for("::ffff:10.0.10.6").name == "Clinical"  # type: ignore[union-attr]
    assert e.group_for("8.8.8.8") is None
    assert e.group_for("not-an-ip") is None
    assert e.decide("api.anthropic.com", "10.0.10.5").action == "allow"
    # A group's explicit block beats its category allow.
    d = e.decide("api.mistral.ai", "10.0.10.5")
    assert (d.action, d.layer) == ("block", "group")
    assert e.decide("api.anthropic.com", "10.0.0.7").action == "block"
    assert e.decide("api.openai.com", "10.0.0.7").action == "allow"  # global allow beats category
    assert e.decide("claude.ai", "10.0.10.40").action == "allow"
    assert e.decide("claude.ai", "10.0.0.40").action == "block"
    d = e.decide("example-ai.test", None)
    assert (d.action, d.category, d.layer) == ("block", "custom", "global")
    assert e.decide("chatgpt.com", "10.0.99.3").action == "monitor"
    assert e.decide("chatgpt.com", "fd00:99::5").action == "monitor"
    d = e.decide("chatgpt.com", "10.0.50.3")
    assert d.action == "none" and d.mode == "off"
    assert "turned off" in d.explain("chatgpt.com")
    assert "would be blocked" in e.decide("chatgpt.com", "10.0.99.3").explain("chatgpt.com")
    assert "global allow list" in e.decide("api.openai.com").explain("api.openai.com")


def test_explain_texts():
    e = PolicyEngine(_policy())
    assert "group has a block rule for api.mistral.ai" in e.decide("api.mistral.ai", "10.0.10.5").explain(
        "api.mistral.ai"
    )
    assert "not on any AI list" in e.decide("example.com").explain("example.com")
    assert "category 'AI chat assistants'" in e.decide("chatgpt.com").explain("chatgpt.com")


def test_validation_reports_every_problem():
    with pytest.raises(PolicyError) as exc:
        Policy.from_dict(
            {
                "mode": "sometimes",
                "categories": {"ai_chat": "maybe", "nope": "block"},
                "allow": ["chatgpt.com", "not a domain"],
                "block": ["chatgpt.com"],
                "groups": [
                    {"name": "", "networks": ["10.0.0.0/33"]},
                    {"name": "A", "networks": ["10.1.0.0/16"], "mode": "x", "extra": 1},
                ],
                "approved_tools": [{"name": "X", "url": "javascript:alert(1)"}, {"url": "https://a"}],
                "block_response": "blockpage",
                "blockpage_ipv4": "::1",
                "surprise": True,
            }
        )
    text = " ".join(exc.value.problems)
    for fragment in [
        "mode must be one of",
        "action must be one of",
        "unknown category 'nope'",
        "is not a domain name",
        "both the allow and block lists",
        "Group 1 needs a name",
        "not a network range",
        "at least one network range",
        "mode must be one of enforce, monitor, off or inherit",
        "unknown setting 'extra'",
        "must start with http",
        "needs a name",
        "must be an IPv4 address",
        "needs blockpage_ipv4",
        "Unknown setting 'surprise'",
    ]:
        assert fragment in text, fragment
    with pytest.raises(PolicyError):
        Policy.from_dict([])  # type: ignore[arg-type]
    with pytest.raises(PolicyError):
        Policy.from_dict(
            {"groups": [{"name": "a", "networks": ["10.0.0.0/8"]}, {"name": "A", "networks": ["10.0.0.0/8"]}]}
        )
    with pytest.raises(PolicyError):
        Policy.from_dict({"groups": {}, "categories": [], "allow": "x"})
    with pytest.raises(PolicyError):
        Policy.from_dict({"groups": ["x"], "blockpage_ipv6": "10.0.0.1", "blockpage_ipv4": "nope"})


def test_roundtrip_and_files(tmp_path):
    p = _policy()
    p.approved_tools = [{"name": "Clinic AI workstation", "url": "https://10.0.10.5", "note": ""}]
    path = tmp_path / "policy.json"
    save_policy(p, path)
    assert load_policy(path) == p
    assert json.loads(path.read_text())["version"] == 1
    assert load_policy(tmp_path / "missing.json") == Policy()
    path.write_text("{oops")
    with pytest.raises(PolicyError):
        load_policy(path)
    assert (
        Policy.from_dict({"groups": [{"name": "g", "networks": ["10.0.0.0/8"], "mode": "inherit"}]}).groups[0].mode
        is None
    )


def test_export_plan_exceptions():
    p = Policy.from_dict({"categories": {"ai_api": "allow"}, "allow": ["chat.deepseek.com"]})
    blocked, exceptions = PolicyEngine(p).export_plan()
    rules = dict(blocked)
    assert rules["openai.com"] == "ai_chat"
    assert "api.openai.com" not in rules
    assert "api.openai.com" in exceptions and "chat.deepseek.com" in exceptions
    assert PolicyEngine(Policy(mode="monitor")).export_plan() == ([], [])
