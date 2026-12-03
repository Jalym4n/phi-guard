"""The staff information page (plain HTTP, no login, no JavaScript).

Anyone on the network can open ``http://<sentry>:8080`` from a computer or
phone to see:

* why AI sites do not open, in plain words, and which tools are approved;
* whether a particular site is blocked for *their* device;
* a short form to ask for access to a blocked site.  The reason they type is
  passed through phi-guard before it is stored, so a request that mentions a
  patient does not keep the details.

When the policy's block response is ``blockpage``, blocked names point here, so
someone typing ``http://chatgpt.com`` sees an explanation instead of an error.
(HTTPS sites will show a certificate warning instead: the sentry never
intercepts encrypted traffic.)
"""

from __future__ import annotations

import html
import time
from importlib import resources
from typing import TYPE_CHECKING

from fastapi import FastAPI, Form, Request, Response
from fastapi.responses import HTMLResponse

from .catalog import category_by_id
from .domains import DomainError, normalize_name, normalize_rule

if TYPE_CHECKING:
    from .runtime import Sentry

__all__ = ["create_portal_app"]

CSP = "default-src 'none'; style-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"
REQUESTS_PER_HOUR = 5

e = html.escape


def _page(title: str, body: str, org: str) -> str:
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>{e(title)}</title><link rel="stylesheet" href="/portal.css"></head>
<body><main>
<header><p class="brand">{e(org or "This network")} · AI access</p></header>
{body}
<footer>Protected by phi-guard Sentry. This page does not track you; requests store only what you type here.</footer>
</main></body></html>"""


def create_portal_app(sentry: Sentry) -> FastAPI:
    app = FastAPI(title="AI access", docs_url=None, redoc_url=None, openapi_url=None)
    recent_requests: dict[str, list[float]] = {}
    css = (resources.files("phi_guard_sentry.admin") / "static" / "portal.css").read_text(encoding="utf-8")

    @app.middleware("http")
    async def headers(request: Request, call_next):  # type: ignore[no-untyped-def]
        response: Response = await call_next(request)
        response.headers["Content-Security-Policy"] = CSP
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Cache-Control"] = "no-store"
        return response

    def ip_of(request: Request) -> str | None:
        return request.client.host if request.client else None

    def info_sections(request: Request, notice: str = "") -> str:
        policy = sentry.policy
        engine = sentry.engine
        group = engine.group_for(ip_of(request))
        cats = dict(policy.categories)
        if group:
            cats.update(group.categories)
        mode = (group.mode if group and group.mode else None) or policy.mode
        blocked = [category_by_id(c) for c, a in cats.items() if a == "block"]
        watched = [category_by_id(c) for c, a in cats.items() if a == "monitor"]
        items = "".join(f"<li><strong>{e(c.name)}</strong>: {e(c.description)}</li>" for c in blocked if c)
        watched_items = "".join(f"<li>{e(c.name)}</li>" for c in watched if c)
        tools = "".join(
            "<li>"
            + (f'<a href="{e(t["url"])}">{e(t["name"])}</a>' if t.get("url") else f"<strong>{e(t['name'])}</strong>")
            + (f" · {e(t['note'])}" if t.get("note") else "")
            + "</li>"
            for t in policy.approved_tools
        )
        mode_note = {
            "monitor": "<p class='note'>On this part of the network AI sites are not blocked yet, "
            "but visits are recorded.</p>",
            "off": "<p class='note'>AI filtering is turned off on this part of the network.</p>",
        }.get(mode, "")
        return f"""
{notice}
<section><h1>Why don't AI sites open here?</h1><p>{e(policy.message)}</p>{mode_note}
{"<h2>Blocked on this network</h2><ul>" + items + "</ul>" if items and mode == "enforce" else ""}
{"<h2>Allowed, but recorded</h2><ul>" + watched_items + "</ul>" if watched_items else ""}
</section>
{"<section><h2>Approved tools</h2><ul>" + tools + "</ul></section>" if tools else ""}
<section><h2>Check a site</h2>
<form method="get" action="/check"><label for="d">Web address</label>
<div class="row"><input id="d" name="domain" placeholder="example.com" required maxlength="253">
<button>Check</button></div></form>
</section>
<section><h2>Ask for access</h2>
<p>Tell the privacy officer what you need. <strong>Do not include patient names or details.</strong></p>
<form method="post" action="/request">
<label for="rd">Site</label><input id="rd" name="domain" required maxlength="253" placeholder="example.com">
<label for="rr">What do you need it for?</label>
<textarea id="rr" name="reason" required maxlength="1000" rows="3"></textarea>
<label for="rc">Your extension or work email (optional)</label><input id="rc" name="contact" maxlength="120">
<button>Send request</button></form></section>"""

    @app.get("/portal.css", include_in_schema=False)
    def portal_css() -> Response:
        return Response(css, media_type="text/css")

    @app.get("/", response_class=HTMLResponse)
    def home(request: Request) -> str:
        org = sentry.policy.organisation
        host = normalize_name((request.headers.get("host") or "").rsplit(":", 1)[0].strip("[]"))
        notice = ""
        if host and "." in host:
            d = sentry.engine.decide(host, ip_of(request))
            if d.blocks:
                cat = category_by_id(d.category or "")
                notice = (
                    f"<div class='blocked' role='alert'><h1>{e(host)} is blocked on this network</h1>"
                    f"<p>It is in the group <strong>{e(cat.name if cat else 'Custom block list')}</strong>.</p></div>"
                )
        return _page("AI access on this network", info_sections(request, notice), org)

    @app.get("/check", response_class=HTMLResponse)
    def check(request: Request, domain: str = "") -> str:
        org = sentry.policy.organisation
        try:
            name = normalize_rule(domain)
        except DomainError as exc:
            msg = f"<div class='notice warn' role='status'>{e(str(exc))}</div>"
            return _page("Check a site", info_sections(request, msg), org)
        d = sentry.engine.decide(name, ip_of(request))
        cat = category_by_id(d.category or "")
        if d.blocks:
            text = f"<strong>{e(name)}</strong> is <strong>blocked</strong> for this device"
            text += f" ({e(cat.name)})." if cat else "."
            cls = "warn"
        elif d.action == "monitor":
            text = f"<strong>{e(name)}</strong> is allowed, but visits are recorded."
            cls = "info"
        else:
            text = f"<strong>{e(name)}</strong> is not blocked by the AI policy."
            cls = "ok"
        return _page(
            "Check a site", info_sections(request, f"<div class='notice {cls}' role='status'>{text}</div>"), org
        )

    @app.post("/request", response_class=HTMLResponse)
    def make_request(
        request: Request,
        domain: str = Form(..., max_length=253),
        reason: str = Form(..., max_length=1000),
        contact: str = Form("", max_length=120),
    ) -> HTMLResponse:
        org = sentry.policy.organisation
        ip = ip_of(request) or "?"
        now = time.time()
        times = [t for t in recent_requests.get(ip, []) if now - t < 3600]
        if len(times) >= REQUESTS_PER_HOUR:
            msg = (
                "<div class='notice warn' role='status'>Too many requests from this device. Try again in an hour.</div>"
            )
            return HTMLResponse(_page("Ask for access", info_sections(request, msg), org), status_code=429)
        try:
            name = normalize_rule(domain)
        except DomainError as exc:
            msg = f"<div class='notice warn' role='status'>{e(str(exc))}</div>"
            return HTMLResponse(_page("Ask for access", info_sections(request, msg), org), status_code=400)
        times.append(now)
        recent_requests[ip] = times
        client = sentry.events.client_label(ip, sentry.policy.client_ids)
        item = sentry.store.add_request(name, reason.strip(), contact.strip(), client)
        sentry.store.audit.append("access_requested", id=item["id"], domain=name)
        msg = (
            f"<div class='notice ok' role='status'>Thank you. Your request for <strong>{e(name)}</strong> was sent "
            f"(reference {e(item['id'])}).</div>"
        )
        return HTMLResponse(_page("Request sent", info_sections(request, msg), org))

    return app
