"""The built-in catalogue of AI services, grouped into categories.

Every entry blocks the name and everything under it (``chatgpt.com`` also
covers ``ab.chatgpt.com``).  The most specific entry wins, so ``api.openai.com``
(AI model APIs) is decided separately from ``openai.com`` (AI chat).

This list is curated by hand and will go out of date: new AI services launch
every week.  Admins add their own entries in the policy, and the catalogue is
dated so a stale copy is easy to spot.  Only services whose *main purpose* is
generative AI are listed; AI features built into allowed apps (Microsoft 365,
Google Workspace, an EMR) cannot be separated by DNS without breaking the app,
and are managed in that app's own admin settings instead.
"""

from __future__ import annotations

from dataclasses import dataclass

__all__ = ["CATALOG_REVIEWED", "CATEGORIES", "SIGNAL_DOMAINS", "Category", "category_by_id"]

CATALOG_REVIEWED = "2026-12-03"


@dataclass(frozen=True)
class Category:
    id: str
    name: str
    description: str
    why: str
    default_action: str
    domains: tuple[str, ...]


def _d(text: str) -> tuple[str, ...]:
    return tuple(sorted({line.strip() for line in text.split() if line.strip()}))


CATEGORIES: tuple[Category, ...] = (
    Category(
        id="ai_chat",
        name="AI chat assistants",
        description="Websites and apps where staff type or paste text into a public AI model.",
        why="The most common way patient details leave a clinic: a note pasted into a chatbot to summarise "
        "or rewrite it. The text is stored by the provider and may be reviewed or used for training.",
        default_action="block",
        domains=_d(
            """
            chatgpt.com openai.com oaistatic.com oaiusercontent.com
            claude.ai claude.com
            gemini.google.com bard.google.com aistudio.google.com notebooklm.google.com
            copilot.microsoft.com copilot.cloud.microsoft sydney.bing.com
            perplexity.ai pplx.ai
            meta.ai
            grok.com x.ai
            deepseek.com
            mistral.ai
            character.ai c.ai
            pi.ai inflection.ai
            chat.qwen.ai kimi.com kimi.moonshot.cn chatglm.cn chat.z.ai doubao.com yiyan.baidu.com
            you.com phind.com duck.ai
            chatpdf.com askyourpdf.com humata.ai
            """
        ),
    ),
    Category(
        id="ai_api",
        name="AI model APIs",
        description="The programming interfaces that apps, scripts and browser extensions use to send text "
        "to AI models.",
        why="Blocking only the websites leaves a side door: any app or script with an API key can still send "
        "documents straight to a model.",
        default_action="block",
        domains=_d(
            """
            api.openai.com
            api.anthropic.com console.anthropic.com platform.claude.com
            generativelanguage.googleapis.com aiplatform.googleapis.com *-aiplatform.googleapis.com
            openai.azure.com services.ai.azure.com
            bedrock-runtime.*.amazonaws.com bedrock.*.amazonaws.com bedrock-agent-runtime.*.amazonaws.com
            api.mistral.ai api.cohere.ai api.cohere.com api.ai21.com
            api.groq.com api.together.xyz api.together.ai api.fireworks.ai api.replicate.com
            api.deepseek.com api.perplexity.ai api.x.ai api.moonshot.ai api.moonshot.cn
            dashscope.aliyuncs.com api.deepinfra.com api.cerebras.ai api.voyageai.com
            api-inference.huggingface.co router.huggingface.co
            openrouter.ai
            """
        ),
    ),
    Category(
        id="ai_coding",
        name="AI coding assistants",
        description="AI tools that write or explain code, including app builders.",
        why="Code and configuration files often contain database extracts, credentials or sample records.",
        default_action="block",
        domains=_d(
            """
            githubcopilot.com copilot-proxy.githubusercontent.com
            cursor.sh cursor.com codeium.com windsurf.com tabnine.com
            bolt.new lovable.dev v0.dev v0.app devin.ai replit.com
            """
        ),
    ),
    Category(
        id="ai_meeting",
        name="AI note-takers and transcription",
        description="Services that record, transcribe or summarise meetings and calls.",
        why="A note-taker that joins a case conference or a phone call with a patient uploads the whole "
        "conversation. Approved clinical scribes should be allowed by name instead.",
        default_action="block",
        domains=_d(
            """
            otter.ai fireflies.ai fathom.video read.ai tldv.io krisp.ai notta.ai tactiq.io avoma.com grain.com
            rev.ai assemblyai.com deepgram.com
            """
        ),
    ),
    Category(
        id="ai_media",
        name="AI image, voice and video",
        description="Generators for pictures, voices, music and video.",
        why="Less likely to carry chart notes, but photos of wounds, IDs or documents uploaded for editing are "
        "patient data too, and voice cloning is used in fraud.",
        default_action="block",
        domains=_d(
            """
            midjourney.com leonardo.ai ideogram.ai runwayml.com elevenlabs.io suno.com suno.ai udio.com pika.art
            heygen.com synthesia.io stability.ai lumalabs.ai klingai.com sora.com krea.ai playground.com
            firefly.adobe.com
            """
        ),
    ),
    Category(
        id="ai_writing",
        name="AI writing helpers",
        description="Grammar, paraphrasing and copywriting tools that send the text being edited to an AI service.",
        why="Some clinics rely on these for everyday spelling help, so the default is to watch and report "
        "rather than block. Switch to Block once you know who uses them.",
        default_action="monitor",
        domains=_d(
            """
            grammarly.com grammarly.io quillbot.com jasper.ai copy.ai writesonic.com wordtune.com rytr.me
            hyperwriteai.com
            """
        ),
    ),
    Category(
        id="ai_aggregators",
        name="Multi-model sites and AI browser extensions",
        description="Sites that resell access to many AI models, and the servers behind AI sidebar extensions.",
        why="These wrap the big models under a different name, so blocking only the well-known brands is not enough.",
        default_action="block",
        domains=_d(
            """
            poe.com huggingface.co hf.space typingmind.com chathub.gg monica.im getmerlin.in sider.ai maxai.me
            janitorai.com
            """
        ),
    ),
    Category(
        id="dns_bypass",
        name="Ways around the sentry (encrypted DNS and private relays)",
        description="Public encrypted-DNS services and Apple's iCloud Private Relay, which would let a device "
        "skip this network's DNS and reach blocked services anyway.",
        why="Without this, a browser setting or a phone feature quietly routes around the policy. Blocking these "
        "names tells Firefox, Chrome, iPhones and Macs to use the network's DNS.",
        default_action="block",
        domains=_d(
            """
            dns.google dns.google.com cloudflare-dns.com one.one.one.one quad9.net
            doh.opendns.com doh.familyshield.opendns.com dns.nextdns.io dns.adguard.com adguard-dns.com
            doh.cleanbrowsing.org doh.mullvad.net dns.mullvad.net dns.controld.com freedns.controld.com
            doh.dns.sb dns.alidns.com doh.pub
            use-application-dns.net mask.icloud.com mask-h2.icloud.com
            """
        ),
    ),
)

#: Names that are a *signal* to devices, not a service.  They always get NXDOMAIN
#: (never a null address) because that is the answer the vendors document.
SIGNAL_DOMAINS: dict[str, str] = {
    "use-application-dns.net": "Firefox checks this name. NXDOMAIN tells it not to switch on DNS-over-HTTPS by itself.",
    "mask.icloud.com": "iPhones and Macs check this name. NXDOMAIN turns iCloud Private Relay off on this network "
    "(the device shows a notice).",
    "mask-h2.icloud.com": "Second iCloud Private Relay name; answered the same way.",
}

_BY_ID = {c.id: c for c in CATEGORIES}


def category_by_id(category_id: str) -> Category | None:
    return _BY_ID.get(category_id)
